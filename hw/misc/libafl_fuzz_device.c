/*
 * LibAFL Fuzz Device — FIFO-style MMIO device for fuzzer input injection
 *
 * This device provides a 4KB MMIO region that behaves as a sequential FIFO.
 * The fuzzer writes input data to the backing buffer, and each guest read
 * (readl/readb/readw) consumes the next N bytes from the buffer regardless
 * of the MMIO offset used. This matches how real hardware status/data
 * registers work — the same register returns different values on each read.
 *
 * This is critical because drivers read the same register (e.g., REG_CONTROL
 * at offset 0x00) multiple times expecting different values. A static buffer
 * would return the same value every time, but a FIFO returns sequential data.
 *
 * The device maps at physical address 0x0a100000 (unused gap in QEMU virt).
 *
 * Copyright 2026 Harvester Fuzzing Team
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "hw/sysbus.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "qapi/error.h"
#include "exec/address-spaces.h"

#define TYPE_LIBAFL_FUZZ_DEVICE "libafl-fuzz-device"
#define LIBAFL_FUZZ_DEVICE(obj) \
    OBJECT_CHECK(LibaflFuzzDeviceState, (obj), TYPE_LIBAFL_FUZZ_DEVICE)

#define FUZZ_DEVICE_SIZE  0x1000      /* 4KB MMIO region */
#define FUZZ_DEVICE_ADDR  0x0a100000  /* Fixed physical address */

/* ------------------------------------------------------------------ */
/* MMIO Event Ring Buffer — records each guest read for host analysis  */
/* ------------------------------------------------------------------ */

#define FUZZ_EVENT_RING_SIZE 256  /* Max events per iteration */

typedef struct FuzzMmioEvent {
    uint64_t offset;    /* MMIO offset within device region */
    uint32_t size;      /* Access size (1, 2, or 4 bytes) */
    uint64_t value;     /* Value returned to guest */
    uint32_t read_pos;  /* FIFO read_pos at time of access */
} FuzzMmioEvent;

typedef struct LibaflFuzzDeviceState {
    SysBusDevice parent_obj;
    MemoryRegion iomem;
    uint8_t data[FUZZ_DEVICE_SIZE];   /* Input buffer */
    uint32_t read_pos;                /* FIFO read position */
    uint32_t data_len;                /* Actual input length */
    /* Response region — independent FIFO for DSP/shared-memory responses */
    uint32_t resp_read_pos;           /* Response FIFO read position */
    uint32_t resp_offset;             /* Start of response data in buffer */
    uint32_t resp_data_len;           /* Length of response data */
    uint32_t resp_mmio_start;         /* MMIO offset range start for response reads */
    uint32_t resp_mmio_end;           /* MMIO offset range end for response reads */
    /* Event ring buffer */
    FuzzMmioEvent events[FUZZ_EVENT_RING_SIZE];
    uint32_t event_count;             /* Number of events recorded this iteration */
} LibaflFuzzDeviceState;

/* Global pointers for direct host-side access by the fuzzer */
static uint8_t *libafl_fuzz_device_buf = NULL;
static uint32_t libafl_fuzz_device_buf_size = 0;
static uint32_t *libafl_fuzz_device_read_pos_ptr = NULL;
static uint32_t *libafl_fuzz_device_data_len_ptr = NULL;

/* Global pointer to the device state for event ring access */
static LibaflFuzzDeviceState *libafl_fuzz_device_state = NULL;

/* Forward declarations — required by -Wmissing-prototypes */
uint8_t *libafl_fuzz_device_get_buf(void);
uint32_t libafl_fuzz_device_get_buf_size(void);
void libafl_fuzz_device_set_data_len(uint32_t len);
void libafl_fuzz_device_reset_read_pos(void);
uint32_t libafl_fuzz_device_event_count(void);
const FuzzMmioEvent *libafl_fuzz_device_get_events(void);
void libafl_fuzz_device_clear_events(void);
/* Response region API */
void libafl_fuzz_device_set_response_region(uint32_t buf_offset,
                                            uint32_t data_len,
                                            uint32_t mmio_start,
                                            uint32_t mmio_end);
void libafl_fuzz_device_reset_response_read_pos(void);

/* ------------------------------------------------------------------ */
/* Host-side API: called from Rust via FFI                            */
/* ------------------------------------------------------------------ */

uint8_t *libafl_fuzz_device_get_buf(void)
{
    return libafl_fuzz_device_buf;
}

uint32_t libafl_fuzz_device_get_buf_size(void)
{
    return libafl_fuzz_device_buf_size;
}

void libafl_fuzz_device_set_data_len(uint32_t len)
{
    if (libafl_fuzz_device_data_len_ptr) {
        *libafl_fuzz_device_data_len_ptr = len;
    }
}

void libafl_fuzz_device_reset_read_pos(void)
{
    if (libafl_fuzz_device_read_pos_ptr) {
        *libafl_fuzz_device_read_pos_ptr = 0;
    }
}

/* ------------------------------------------------------------------ */
/* Response region API: called from Rust via FFI                      */
/* ------------------------------------------------------------------ */

/*
 * Configure the response region within the device buffer.
 *
 * buf_offset: where response data starts in the 4KB buffer
 * data_len:   how many bytes of response data are valid
 * mmio_start: MMIO offset range start (reads in this range use response FIFO)
 * mmio_end:   MMIO offset range end (exclusive)
 *
 * When mmio_start == mmio_end (or both 0), the response region is disabled
 * and all reads use the main FIFO.
 */
void libafl_fuzz_device_set_response_region(uint32_t buf_offset,
                                            uint32_t data_len,
                                            uint32_t mmio_start,
                                            uint32_t mmio_end)
{
    if (libafl_fuzz_device_state) {
        LibaflFuzzDeviceState *s = libafl_fuzz_device_state;
        s->resp_offset = buf_offset;
        s->resp_data_len = data_len;
        s->resp_mmio_start = mmio_start;
        s->resp_mmio_end = mmio_end;
        s->resp_read_pos = 0;
    }
}

void libafl_fuzz_device_reset_response_read_pos(void)
{
    if (libafl_fuzz_device_state) {
        libafl_fuzz_device_state->resp_read_pos = 0;
    }
}

/* ------------------------------------------------------------------ */
/* Event ring buffer API: called from Rust via FFI                    */
/* ------------------------------------------------------------------ */

uint32_t libafl_fuzz_device_event_count(void)
{
    if (libafl_fuzz_device_state) {
        return libafl_fuzz_device_state->event_count;
    }
    return 0;
}

const FuzzMmioEvent *libafl_fuzz_device_get_events(void)
{
    if (libafl_fuzz_device_state) {
        return libafl_fuzz_device_state->events;
    }
    return NULL;
}

void libafl_fuzz_device_clear_events(void)
{
    if (libafl_fuzz_device_state) {
        libafl_fuzz_device_state->event_count = 0;
    }
}

/* ------------------------------------------------------------------ */
/* MMIO MemoryRegionOps — FIFO read, offset-based write               */
/* ------------------------------------------------------------------ */

/*
 * FIFO read: each guest read consumes the next `size` bytes from the
 * buffer starting at read_pos, regardless of the MMIO offset.
 * Returns 0 when the input is exhausted.
 *
 * If a response region is configured (resp_mmio_start != resp_mmio_end)
 * and the read offset falls within [resp_mmio_start, resp_mmio_end),
 * the read consumes from the response FIFO instead of the main FIFO.
 * This allows drivers to read ioctl payload data from one offset range
 * and DSP/shared-memory response data from another, each with independent
 * sequential consumption.
 */
static uint64_t libafl_fuzz_read(void *opaque, hwaddr offset, unsigned size)
{
    LibaflFuzzDeviceState *s = LIBAFL_FUZZ_DEVICE(opaque);
    uint64_t val = 0;
    int is_response = 0;

    /* Check if this read falls in the response MMIO offset range */
    if (s->resp_mmio_start != s->resp_mmio_end &&
        offset >= s->resp_mmio_start && offset < s->resp_mmio_end) {
        /* Response FIFO: consume from data[resp_offset + resp_read_pos] */
        uint32_t abs_pos = s->resp_offset + s->resp_read_pos;
        if (s->resp_read_pos + size <= s->resp_data_len &&
            abs_pos + size <= FUZZ_DEVICE_SIZE) {
            memcpy(&val, &s->data[abs_pos], size);
            s->resp_read_pos += size;
        }
        is_response = 1;
    } else {
        /* Main FIFO: consume from data[read_pos] */
        if (s->read_pos + size <= s->data_len) {
            memcpy(&val, &s->data[s->read_pos], size);
            s->read_pos += size;
        }
    }
    /* else: exhausted — return 0 (driver sees idle/zero) */

    /* Record this read event in the ring buffer */
    if (s->event_count < FUZZ_EVENT_RING_SIZE) {
        FuzzMmioEvent *ev = &s->events[s->event_count];
        ev->offset = offset;
        ev->size = size;
        ev->value = val;
        ev->read_pos = is_response ? s->resp_read_pos : s->read_pos;
        s->event_count++;
    }

    return val;
}

/*
 * Offset-based write: the fuzzer (host side) writes input data into
 * the buffer at the specified offset. Guest writes are also accepted
 * (e.g., driver writing to control registers) but are effectively
 * no-ops for fuzzing since the harness overwrites the buffer each
 * iteration anyway.
 */
static void libafl_fuzz_write(void *opaque, hwaddr offset,
                              uint64_t value, unsigned size)
{
    LibaflFuzzDeviceState *s = LIBAFL_FUZZ_DEVICE(opaque);

    if (offset + size <= FUZZ_DEVICE_SIZE) {
        memcpy(&s->data[offset], &value, size);
    }
}

static const MemoryRegionOps libafl_fuzz_ops = {
    .read = libafl_fuzz_read,
    .write = libafl_fuzz_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .impl = {
        .min_access_size = 1,
        .max_access_size = 4,
    },
    .valid = {
        .min_access_size = 1,
        .max_access_size = 4,
    },
};

/* ------------------------------------------------------------------ */
/* Device lifecycle                                                   */
/* ------------------------------------------------------------------ */

static void libafl_fuzz_device_reset(DeviceState *dev)
{
    LibaflFuzzDeviceState *s = LIBAFL_FUZZ_DEVICE(dev);

    memset(s->data, 0, FUZZ_DEVICE_SIZE);
    s->read_pos = 0;
    s->data_len = 0;
    s->resp_read_pos = 0;
    s->resp_offset = 0;
    s->resp_data_len = 0;
    s->resp_mmio_start = 0;
    s->resp_mmio_end = 0;
    s->event_count = 0;
}

static void libafl_fuzz_device_realize(DeviceState *dev, Error **errp)
{
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);
    LibaflFuzzDeviceState *s = LIBAFL_FUZZ_DEVICE(dev);

    memory_region_init_io(&s->iomem, OBJECT(s), &libafl_fuzz_ops, s,
                          TYPE_LIBAFL_FUZZ_DEVICE, FUZZ_DEVICE_SIZE);
    sysbus_init_mmio(sbd, &s->iomem);

    /*
     * Map the device at a fixed physical address (0x0a100000) in the
     * system address space. The platform bus would assign a dynamic
     * address in 0x0c000000+, but the driver expects 0x0a100000.
     * We add the region directly to system_memory to guarantee placement.
     */
    memory_region_add_subregion(get_system_memory(),
                                FUZZ_DEVICE_ADDR, &s->iomem);

    /* Publish global pointers so the Rust harness can access the buffer
     * directly via FFI without going through QEMU memory dispatch. */
    libafl_fuzz_device_buf = s->data;
    libafl_fuzz_device_buf_size = FUZZ_DEVICE_SIZE;
    libafl_fuzz_device_read_pos_ptr = &s->read_pos;
    libafl_fuzz_device_data_len_ptr = &s->data_len;
    libafl_fuzz_device_state = s;

    qemu_log_mask(LOG_GUEST_ERROR,
                  "libafl-fuzz-device: realized at 0x%08x, buf=%p, size=%u\n",
                  FUZZ_DEVICE_ADDR, s->data, FUZZ_DEVICE_SIZE);
}

static void libafl_fuzz_device_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = libafl_fuzz_device_realize;
    device_class_set_legacy_reset(dc, libafl_fuzz_device_reset);
    dc->desc = "LibAFL FIFO fuzz device for MMIO input injection";
    /* Allow dynamic sysbus attachment from command line */
    dc->user_creatable = true;
}

static const TypeInfo libafl_fuzz_device_info = {
    .name          = TYPE_LIBAFL_FUZZ_DEVICE,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(LibaflFuzzDeviceState),
    .class_init    = libafl_fuzz_device_class_init,
};

static void libafl_fuzz_device_register_types(void)
{
    type_register_static(&libafl_fuzz_device_info);
}

type_init(libafl_fuzz_device_register_types)
