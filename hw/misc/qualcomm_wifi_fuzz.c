/*
 * Qualcomm WiFi PCI Fuzz Device for LibAFL QEMU System-Mode Fuzzing
 *
 * Emulates a Qualcomm WiFi PCI device (WCN6856/QCA6390) for fuzzing
 * WiFi drivers (ath11k, Quest wlan.ko) via DMA payload injection into
 * Copy Engine (CE) rings.
 *
 * Copyright (c) 2026 HARVESTER Authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "hw/pci/pci_device.h"
#include "hw/pci/msix.h"
#include "hw/hw.h"
#include "migration/vmstate.h"
#include "qapi/error.h"
#include "system/dma.h"

#include "qualcomm_wifi_fuzz.h"

/* ── Global state pointer (for FFI access from Rust) ────────────────── */

static QualcommWifiFuzzState *qwf_global_state;

/* ── Forward declarations ───────────────────────────────────────────── */

static void qwf_mhi_handle_status_read(QualcommWifiFuzzState *s,
                                        hwaddr offset, uint64_t *val);
static void qwf_mhi_handle_ctrl_write(QualcommWifiFuzzState *s,
                                       hwaddr offset, uint64_t val);
static void qwf_bhi_handle_read(QualcommWifiFuzzState *s,
                                 hwaddr offset, uint64_t *val);
static void qwf_bhi_handle_write(QualcommWifiFuzzState *s,
                                  hwaddr offset, uint64_t val);
static void qwf_send_wmi_service_ready(QualcommWifiFuzzState *s);
static void qwf_send_wmi_ready(QualcommWifiFuzzState *s);
static void qwf_inject_to_ce_dest(QualcommWifiFuzzState *s, uint32_t ce,
                                   const uint8_t *data, uint32_t len);

/* ═══════════════════════════════════════════════════════════════════════
 * BAR0 MMIO — MHI/BHI registers + fuzz-mode FIFO
 * ═══════════════════════════════════════════════════════════════════════ */

static int qwf_bar0_read_count;

static uint64_t qwf_bar0_read(void *opaque, hwaddr addr, unsigned size)
{
    QualcommWifiFuzzState *s = opaque;
    uint64_t val = 0;

    if (qwf_bar0_read_count < 20) {
        fprintf(stderr, "[QWF] BAR0 READ: addr=0x%lx size=%u\n",
                (unsigned long)addr, size);
        qwf_bar0_read_count++;
    }

    /* Polling loop detection */
    if (addr == s->last_read_addr) {
        s->consecutive_reads++;
        if (s->consecutive_reads >= QWF_POLLING_THRESHOLD) {
            s->hang_detected = true;
        }
    } else {
        s->last_read_addr = addr;
        s->consecutive_reads = 1;
    }

    /* BHI register range */
    if (s->bhi_base && addr >= s->bhi_base &&
        addr < s->bhi_base + 0x100) {
        qwf_bhi_handle_read(s, addr - s->bhi_base, &val);
        return val;
    }

    /* BHIe register range */
    if (s->bhie_base && addr >= s->bhie_base &&
        addr < s->bhie_base + 0x100) {
        hwaddr bhie_off = addr - s->bhie_base;
        if (bhie_off == BHIE_REG_TXVECSTATUS) {
            val = s->firmware_downloaded ? BHIE_TXVECSTATUS_COMPLETE : 0;
        }
        return val;
    }

    /* MHI core registers — always return stable values */
    if (addr < 0x100) {
        qwf_mhi_handle_status_read(s, addr, &val);
        return val;
    }

    /* Fuzz-mode: non-critical registers return fuzz FIFO data */
    if (s->fuzz_mode && s->fuzz_input && s->fuzz_read_pos < s->fuzz_input_len) {
        val = 0;
        uint32_t bytes = (size <= (s->fuzz_input_len - s->fuzz_read_pos))
                         ? size : (s->fuzz_input_len - s->fuzz_read_pos);
        memcpy(&val, s->fuzz_input + s->fuzz_read_pos, bytes);
        s->fuzz_read_pos += size;
        return val;
    }

    return 0;
}

static void qwf_bar0_write(void *opaque, hwaddr addr, uint64_t val,
                            unsigned size)
{
    QualcommWifiFuzzState *s = opaque;

    /* Reset polling detection on writes */
    s->consecutive_reads = 0;

    /* BHIe register range */
    if (s->bhie_base && addr >= s->bhie_base &&
        addr < s->bhie_base + 0x100) {
        qwf_bhi_handle_write(s, addr - s->bhie_base, val);
        return;
    }

    /* BHI register range */
    if (s->bhi_base && addr >= s->bhi_base &&
        addr < s->bhi_base + 0x100) {
        qwf_bhi_handle_write(s, addr - s->bhi_base, val);
        return;
    }

    /* MHI core registers */
    if (addr < 0x100) {
        qwf_mhi_handle_ctrl_write(s, addr, val);
        return;
    }
}

static const MemoryRegionOps qwf_bar0_ops = {
    .read = qwf_bar0_read,
    .write = qwf_bar0_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 4,
        .max_access_size = 4,
    },
    .impl = {
        .min_access_size = 4,
        .max_access_size = 4,
    },
};

/* ═══════════════════════════════════════════════════════════════════════
 * BAR2 MMIO — CE ring configuration registers
 * ═══════════════════════════════════════════════════════════════════════ */

static uint64_t qwf_bar2_read(void *opaque, hwaddr addr, unsigned size)
{
    QualcommWifiFuzzState *s = opaque;
    uint32_t ce = addr / CE_STRIDE;
    uint32_t reg = addr % CE_STRIDE;

    if (ce >= s->ce_count) {
        return 0;
    }

    CeRingState *ring = &s->ce_rings[ce];

    /* Fuzz-mode: head pointer reads can be driven by fuzz input */
    if (s->fuzz_mode && s->fuzz_input &&
        s->fuzz_read_pos < s->fuzz_input_len) {
        if (reg == CE_REG_SRC_RING_HP || reg == CE_REG_DST_RING_HP) {
            uint64_t val = 0;
            uint32_t bytes = (size <= (s->fuzz_input_len - s->fuzz_read_pos))
                             ? size : (s->fuzz_input_len - s->fuzz_read_pos);
            memcpy(&val, s->fuzz_input + s->fuzz_read_pos, bytes);
            s->fuzz_read_pos += size;
            return val;
        }
    }

    switch (reg) {
    case CE_REG_SRC_RING_HP:
        return ring->src_hp;
    case CE_REG_SRC_RING_TP:
        return ring->src_tp;
    case CE_REG_DST_RING_HP:
        return ring->dst_hp;
    case CE_REG_DST_RING_TP:
        return ring->dst_tp;
    case CE_REG_DST_STATUS_HP:
        return ring->dst_status_hp;
    case CE_REG_DST_STATUS_TP:
        return ring->dst_status_tp;
    default:
        return 0;
    }
}

static void qwf_bar2_write(void *opaque, hwaddr addr, uint64_t val,
                            unsigned size)
{
    QualcommWifiFuzzState *s = opaque;
    uint32_t ce = addr / CE_STRIDE;
    uint32_t reg = addr % CE_STRIDE;

    if (ce >= s->ce_count) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "qwf: CE index %u >= ce_count %u\n", ce, s->ce_count);
        return;
    }

    CeRingState *ring = &s->ce_rings[ce];

    switch (reg) {
    case CE_REG_SRC_RING_BASE_LSB:
        ring->src_base = (ring->src_base & 0xFF00000000ULL) | (val & 0xFFFFFFFF);
        break;
    case CE_REG_SRC_RING_BASE_MSB:
        ring->src_base = (ring->src_base & 0xFFFFFFFF) | ((val & 0xFF) << 32);
        break;
    case CE_REG_SRC_RING_SIZE:
        ring->src_size = val;
        break;
    case CE_REG_SRC_RING_HP:
        ring->src_hp = val;
        break;
    case CE_REG_SRC_RING_TP:
        ring->src_tp = val;
        break;

    case CE_REG_DST_RING_BASE_LSB:
        ring->dst_base = (ring->dst_base & 0xFF00000000ULL) | (val & 0xFFFFFFFF);
        break;
    case CE_REG_DST_RING_BASE_MSB:
        ring->dst_base = (ring->dst_base & 0xFFFFFFFF) | ((val & 0xFF) << 32);
        break;
    case CE_REG_DST_RING_SIZE:
        ring->dst_size = val;
        break;
    case CE_REG_DST_RING_HP:
        ring->dst_hp = val;
        break;
    case CE_REG_DST_RING_TP:
        ring->dst_tp = val;
        break;

    case CE_REG_DST_STATUS_BASE_LSB:
        ring->dst_status_base = (ring->dst_status_base & 0xFF00000000ULL)
                                | (val & 0xFFFFFFFF);
        break;
    case CE_REG_DST_STATUS_BASE_MSB:
        ring->dst_status_base = (ring->dst_status_base & 0xFFFFFFFF)
                                | ((val & 0xFF) << 32);
        break;
    case CE_REG_DST_STATUS_SIZE:
        ring->dst_status_size = val;
        break;
    case CE_REG_DST_STATUS_HP:
        ring->dst_status_hp = val;
        break;
    case CE_REG_DST_STATUS_TP:
        ring->dst_status_tp = val;
        break;
    }

    /* Mark CE as configured once dst ring base is set */
    if (ring->dst_base && ring->dst_size) {
        ring->configured = true;
    }
}

static const MemoryRegionOps qwf_bar2_ops = {
    .read = qwf_bar2_read,
    .write = qwf_bar2_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 4,
        .max_access_size = 4,
    },
    .impl = {
        .min_access_size = 4,
        .max_access_size = 4,
    },
};

/* ═══════════════════════════════════════════════════════════════════════
 * MHI Register Handlers
 * ═══════════════════════════════════════════════════════════════════════ */

static void qwf_mhi_handle_status_read(QualcommWifiFuzzState *s,
                                        hwaddr offset, uint64_t *val)
{
    switch (offset) {
    case MHI_REG_MHIREGLEN:
        *val = 0x100;
        break;
    case MHI_REG_MHIVER:
        *val = 0x01000000;
        break;
    case MHI_REG_MHICFG:
        *val = s->ce_count | (s->ce_count << 8);
        break;
    case MHI_REG_CHDBOFF:
        *val = 0x300;
        break;
    case MHI_REG_ERDBOFF:
        *val = 0x380;
        break;
    case MHI_REG_BHIOFF:
        *val = s->bhi_base;
        break;
    case MHI_REG_BHIEOFF:
        *val = s->bhie_base;
        break;
    case MHI_REG_MHISTATUS:
        /* bits[15:8] = mhi_state, bit[0] = READY */
        *val = ((uint32_t)s->mhi_state << 8)
               | (s->mhi_state >= MHI_STATE_READY ? 1 : 0);
        break;
    case MHI_REG_MHICTRL:
        *val = 0;
        break;
    default:
        *val = 0;
        break;
    }
}

static void qwf_mhi_handle_ctrl_write(QualcommWifiFuzzState *s,
                                       hwaddr offset, uint64_t val)
{
    switch (offset) {
    case MHI_REG_MHICTRL:
        if (val & MHI_CTRL_RESET) {
            s->mhi_state = MHI_STATE_RESET;
        } else if (val & MHI_CTRL_START) {
            s->mhi_state = MHI_STATE_M0;
            /* Fire MSI-X to signal M0 transition */
            if (msix_enabled(PCI_DEVICE(s))) {
                msix_notify(PCI_DEVICE(s), 0);
            } else {
                pci_set_irq(PCI_DEVICE(s), 1);
                pci_set_irq(PCI_DEVICE(s), 0);
            }
        }
        break;
    case MHI_REG_CCABAP_LO:
        s->ccabap = (s->ccabap & 0xFFFFFFFF00000000ULL) | (val & 0xFFFFFFFF);
        break;
    case MHI_REG_CCABAP_HI:
        s->ccabap = (s->ccabap & 0xFFFFFFFF) | ((uint64_t)val << 32);
        break;
    case MHI_REG_ECABAP_LO:
        s->ecabap = (s->ecabap & 0xFFFFFFFF00000000ULL) | (val & 0xFFFFFFFF);
        break;
    case MHI_REG_ECABAP_HI:
        s->ecabap = (s->ecabap & 0xFFFFFFFF) | ((uint64_t)val << 32);
        break;
    case MHI_REG_CRCBAP_LO:
        s->crcbap = (s->crcbap & 0xFFFFFFFF00000000ULL) | (val & 0xFFFFFFFF);
        break;
    case MHI_REG_CRCBAP_HI:
        s->crcbap = (s->crcbap & 0xFFFFFFFF) | ((uint64_t)val << 32);
        break;
    default:
        break;
    }
}

/* ═══════════════════════════════════════════════════════════════════════
 * BHI/BHIe Register Handlers
 * ═══════════════════════════════════════════════════════════════════════ */

static void qwf_bhi_handle_read(QualcommWifiFuzzState *s,
                                 hwaddr offset, uint64_t *val)
{
    switch (offset) {
    case BHI_REG_EXECENV:
        *val = (uint32_t)s->exec_env;
        break;
    case BHI_REG_STATUS:
        *val = s->firmware_downloaded ? 0x1 : 0x0;
        break;
    default:
        *val = 0;
        break;
    }
}

static void qwf_bhi_handle_write(QualcommWifiFuzzState *s,
                                  hwaddr offset, uint64_t val)
{
    switch (offset) {
    case BHIE_REG_TXVECDB:
        /* Firmware download doorbell — acknowledge immediately */
        s->firmware_downloaded = true;
        s->exec_env = MHI_EE_AMSS;
        s->mhi_state = MHI_STATE_READY;
        break;
    default:
        break;
    }
}

/* ═══════════════════════════════════════════════════════════════════════
 * WMI Payload Construction & Injection
 * ═══════════════════════════════════════════════════════════════════════ */

/*
 * SRNG destination descriptor layout (from ath11k_buffer_addr):
 *   info0[31:0]  = buffer address lower 32 bits
 *   info1[7:0]   = buffer address upper 8 bits
 *   info1[31:8]  = metadata
 */
#define SRNG_DESC_SIZE      8  /* 2 x uint32_t */

static void qwf_inject_to_ce_dest(QualcommWifiFuzzState *s, uint32_t ce,
                                   const uint8_t *data, uint32_t len)
{
    CeRingState *ring;
    uint32_t desc[2];  /* SRNG dest descriptor: info0, info1 */
    uint64_t buf_addr;
    uint64_t desc_addr;
    uint32_t status_desc[4] = {0};

    if (ce >= s->ce_count) {
        return;
    }

    ring = &s->ce_rings[ce];
    if (!ring->configured || !ring->dst_base) {
        return;
    }

    /* Read SRNG dest descriptor from guest RAM */
    desc_addr = ring->dst_base + (uint64_t)ring->dst_tp * SRNG_DESC_SIZE;
    if (dma_memory_read(&address_space_memory, desc_addr,
                        desc, sizeof(desc), MEMTXATTRS_UNSPECIFIED)) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "qwf: failed to read CE%u dest descriptor at 0x%"
                      PRIx64 "\n", ce, desc_addr);
        return;
    }

    /* Extract 40-bit buffer address */
    buf_addr = (uint64_t)(desc[0]) | ((uint64_t)(desc[1] & 0xFF) << 32);
    if (!buf_addr) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "qwf: CE%u dest descriptor has NULL buffer address\n", ce);
        return;
    }

    /* Clamp payload length */
    if (ring->dst_size && len > ring->dst_size) {
        len = ring->dst_size;
    }

    /* Write payload to guest buffer */
    if (dma_memory_write(&address_space_memory, buf_addr,
                         data, len, MEMTXATTRS_UNSPECIFIED)) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "qwf: failed to write CE%u payload to 0x%"
                      PRIx64 "\n", ce, buf_addr);
        return;
    }

    /* Write status descriptor */
    if (ring->dst_status_base) {
        status_desc[0] = desc[0];       /* buffer address lower */
        status_desc[1] = desc[1];       /* buffer address upper + meta */
        status_desc[2] = len;           /* transfer length */
        status_desc[3] = 0;             /* flags (no errors) */

        uint64_t status_addr = ring->dst_status_base
                               + (uint64_t)ring->dst_status_tp * sizeof(status_desc);
        dma_memory_write(&address_space_memory, status_addr,
                         status_desc, sizeof(status_desc), MEMTXATTRS_UNSPECIFIED);

        ring->dst_status_tp++;
        if (ring->dst_status_size &&
            ring->dst_status_tp >= ring->dst_status_size) {
            ring->dst_status_tp = 0;
        }
    }

    /* Advance destination tail pointer */
    ring->dst_tp++;
    if (ring->dst_size && ring->dst_tp >= ring->dst_size) {
        ring->dst_tp = 0;
    }
}

/* WMI_SERVICE_READY: tag=32, 164B payload + service bitmap TLV */
static void qwf_send_wmi_service_ready(QualcommWifiFuzzState *s)
{
    uint8_t payload[300];
    uint32_t offset = 0;

    memset(payload, 0, sizeof(payload));

    /* WMI command header: cmd_id = WMI_SERVICE_READY_EVENTID (0x1001) */
    uint32_t hdr = 0x1001;
    memcpy(payload + offset, &hdr, 4);
    offset += 4;

    /* Service ready body (160 bytes of zeros = defaults) */
    offset += 160;

    /* Service bitmap TLV: tag=16, len=128 */
    uint32_t tlv_tag_len = (128 << 16) | 16;
    memcpy(payload + offset, &tlv_tag_len, 4);
    offset += 4;

    /* Service bitmap (128 bytes, set common service bits) */
    payload[offset] = 0xFF;  /* Services 0-7 available */
    offset += 128;

    /* Inject into CE2 (WMI service pipe) */
    qwf_inject_to_ce_dest(s, 2, payload, offset);

    if (msix_enabled(PCI_DEVICE(s))) {
        msix_notify(PCI_DEVICE(s), 2);
    } else {
        pci_set_irq(PCI_DEVICE(s), 1);
        pci_set_irq(PCI_DEVICE(s), 0);
    }

    s->wmi_service_ready_sent = true;
}

/* WMI_READY: tag=34, 56B payload with MAC address */
static void qwf_send_wmi_ready(QualcommWifiFuzzState *s)
{
    uint8_t payload[64];
    uint32_t offset = 0;

    memset(payload, 0, sizeof(payload));

    /* WMI command header: cmd_id = WMI_READY_EVENTID (0x1003) */
    uint32_t hdr = 0x1003;
    memcpy(payload + offset, &hdr, 4);
    offset += 4;

    /* WMI ready body: includes MAC address at offset 4 */
    /* MAC: 02:00:00:00:00:01 (locally administered) */
    payload[offset + 0] = 0x02;
    payload[offset + 1] = 0x00;
    payload[offset + 2] = 0x00;
    payload[offset + 3] = 0x00;
    payload[offset + 4] = 0x00;
    payload[offset + 5] = 0x01;
    offset += 52;  /* Rest of ready body (zeros) */

    qwf_inject_to_ce_dest(s, 2, payload, offset);

    if (msix_enabled(PCI_DEVICE(s))) {
        msix_notify(PCI_DEVICE(s), 2);
    } else {
        pci_set_irq(PCI_DEVICE(s), 1);
        pci_set_irq(PCI_DEVICE(s), 0);
    }

    s->wmi_ready_sent = true;
    s->handshake_complete = true;
}

/* ── Handshake retry timer ──────────────────────────────────────────── */

static void qwf_retry_timer_cb(void *opaque)
{
    QualcommWifiFuzzState *s = opaque;

    if (s->handshake_complete) {
        return;
    }

    if (s->retry_count >= 3) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "qwf: WMI handshake failed after 3 retries\n");
        return;
    }

    s->retry_count++;

    if (!s->wmi_service_ready_sent) {
        qwf_send_wmi_service_ready(s);
    } else if (!s->wmi_ready_sent) {
        qwf_send_wmi_ready(s);
    }

    /* Schedule next retry */
    timer_mod(&s->retry_timer,
              qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 100);
}

/* ═══════════════════════════════════════════════════════════════════════
 * FFI Functions
 * ═══════════════════════════════════════════════════════════════════════ */

void qwf_set_fuzz_input(uint8_t *data, uint32_t len)
{
    QualcommWifiFuzzState *s = qwf_global_state;
    if (!s) {
        return;
    }
    s->fuzz_input = data;
    s->fuzz_input_len = len;
    s->fuzz_read_pos = 0;
}

void qwf_reset_fuzz_state(void)
{
    QualcommWifiFuzzState *s = qwf_global_state;
    if (!s) {
        return;
    }
    s->fuzz_input = NULL;
    s->fuzz_input_len = 0;
    s->fuzz_read_pos = 0;
    s->consecutive_reads = 0;
    s->last_read_addr = UINT64_MAX;
    s->hang_detected = false;
    /* CE ring configurations are preserved */
}

int qwf_inject_ce_payload(uint32_t ce_index, const uint8_t *data,
                            uint32_t len)
{
    QualcommWifiFuzzState *s = qwf_global_state;
    if (!s) {
        return -1;
    }
    if (ce_index >= s->ce_count) {
        return -1;
    }
    if (!s->ce_rings[ce_index].configured) {
        return -1;
    }

    qwf_inject_to_ce_dest(s, ce_index, data, len);

    /* Fire MSI-X interrupt for this CE */
    if (msix_enabled(PCI_DEVICE(s))) {
        msix_notify(PCI_DEVICE(s), ce_index);
    } else {
        pci_set_irq(PCI_DEVICE(s), 1);
        pci_set_irq(PCI_DEVICE(s), 0);
    }

    return 0;
}

bool qwf_handshake_complete(void)
{
    QualcommWifiFuzzState *s = qwf_global_state;
    return s ? s->handshake_complete : false;
}

bool qwf_hang_detected(void)
{
    QualcommWifiFuzzState *s = qwf_global_state;
    return s ? s->hang_detected : false;
}

void qwf_force_fuzz_mode(void)
{
    QualcommWifiFuzzState *s = qwf_global_state;
    if (!s) {
        return;
    }
    s->fuzz_mode = true;
    s->handshake_complete = true;
    s->mhi_state = MHI_STATE_M0;
    s->exec_env = MHI_EE_AMSS;
    s->firmware_downloaded = true;
}

/* ═══════════════════════════════════════════════════════════════════════
 * VMState — Snapshot/Restore
 * ═══════════════════════════════════════════════════════════════════════ */

static const VMStateDescription vmstate_ce_ring = {
    .name = "qualcomm-wifi-fuzz/ce-ring",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT64(src_base, CeRingState),
        VMSTATE_UINT32(src_size, CeRingState),
        VMSTATE_UINT32(src_hp, CeRingState),
        VMSTATE_UINT32(src_tp, CeRingState),
        VMSTATE_UINT64(dst_base, CeRingState),
        VMSTATE_UINT32(dst_size, CeRingState),
        VMSTATE_UINT32(dst_hp, CeRingState),
        VMSTATE_UINT32(dst_tp, CeRingState),
        VMSTATE_UINT64(dst_status_base, CeRingState),
        VMSTATE_UINT32(dst_status_size, CeRingState),
        VMSTATE_UINT32(dst_status_hp, CeRingState),
        VMSTATE_UINT32(dst_status_tp, CeRingState),
        VMSTATE_BOOL(configured, CeRingState),
        VMSTATE_END_OF_LIST()
    }
};

static const VMStateDescription vmstate_qwf = {
    .name = "qualcomm-wifi-fuzz",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_PCI_DEVICE(parent_obj, QualcommWifiFuzzState),
        VMSTATE_UINT32(mhi_state, QualcommWifiFuzzState),
        VMSTATE_UINT32(exec_env, QualcommWifiFuzzState),
        VMSTATE_BOOL(firmware_downloaded, QualcommWifiFuzzState),
        VMSTATE_BOOL(handshake_complete, QualcommWifiFuzzState),
        VMSTATE_BOOL(wmi_ready_sent, QualcommWifiFuzzState),
        VMSTATE_BOOL(wmi_service_ready_sent, QualcommWifiFuzzState),
        VMSTATE_UINT64(ccabap, QualcommWifiFuzzState),
        VMSTATE_UINT64(ecabap, QualcommWifiFuzzState),
        VMSTATE_UINT64(crcbap, QualcommWifiFuzzState),
        VMSTATE_BOOL(fuzz_mode, QualcommWifiFuzzState),
        VMSTATE_UINT32(fuzz_read_pos, QualcommWifiFuzzState),
        VMSTATE_UINT64(last_read_addr, QualcommWifiFuzzState),
        VMSTATE_UINT32(consecutive_reads, QualcommWifiFuzzState),
        VMSTATE_BOOL(hang_detected, QualcommWifiFuzzState),
        VMSTATE_STRUCT_ARRAY(ce_rings, QualcommWifiFuzzState,
                             QWF_MAX_CE_RINGS, 1,
                             vmstate_ce_ring, CeRingState),
        VMSTATE_END_OF_LIST()
    }
};

/* ═══════════════════════════════════════════════════════════════════════
 * QOM Device Realization
 * ═══════════════════════════════════════════════════════════════════════ */

static void qwf_realize(PCIDevice *pdev, Error **errp)
{
    QualcommWifiFuzzState *s = QWF(pdev);
    uint8_t *pci_conf = pdev->config;
    int i;

    fprintf(stderr, "[QWF] realize: device_id=0x%04x, ce_count=%u, "
            "bar0_size=0x%x, bar2_size=0x%x, msi_vectors=%u\n",
            pdev->config[PCI_DEVICE_ID] | (pdev->config[PCI_DEVICE_ID + 1] << 8),
            s->ce_count, s->bar0_size, s->bar2_size, s->msi_vectors);

    pci_config_set_interrupt_pin(pci_conf, 1);

    /* BAR0: MHI/BHI registers */
    memory_region_init_io(&s->bar0, OBJECT(s), &qwf_bar0_ops, s,
                          "qwf-bar0", s->bar0_size);
    pci_register_bar(pdev, 0, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->bar0);

    /* BAR2: CE ring registers */
    memory_region_init_io(&s->bar2, OBJECT(s), &qwf_bar2_ops, s,
                          "qwf-bar2", s->bar2_size);
    pci_register_bar(pdev, 2, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->bar2);

    /* MSI-X: use BAR1 for MSI-X table/PBA exclusively */
    fprintf(stderr, "[QWF] realize: initializing MSI-X (%u vectors in BAR1)...\n",
            s->msi_vectors);
    if (msix_init_exclusive_bar(pdev, s->msi_vectors, 1, errp)) {
        fprintf(stderr, "[QWF] realize: MSI-X init FAILED\n");
        return;
    }
    fprintf(stderr, "[QWF] realize: MSI-X init OK, BARs registered\n");

    /* Initialize MHI state */
    s->mhi_state = MHI_STATE_RESET;
    s->exec_env = MHI_EE_PBL;
    s->bhi_base = 0x200;
    s->bhie_base = 0x280;
    s->last_read_addr = UINT64_MAX;

    /* Initialize CE rings */
    for (i = 0; i < QWF_MAX_CE_RINGS; i++) {
        memset(&s->ce_rings[i], 0, sizeof(CeRingState));
    }

    /* Handshake retry timer */
    timer_init_ms(&s->retry_timer, QEMU_CLOCK_VIRTUAL,
                  qwf_retry_timer_cb, s);

    /* If firmware_handshake disabled, go straight to fuzz mode */
    if (!s->firmware_handshake) {
        qwf_force_fuzz_mode();
    }

    /* Register global state for FFI access */
    qwf_global_state = s;
}

static void qwf_exit(PCIDevice *pdev)
{
    QualcommWifiFuzzState *s = QWF(pdev);

    timer_del(&s->retry_timer);
    msix_uninit(pdev, &s->bar0, &s->bar0);

    if (qwf_global_state == s) {
        qwf_global_state = NULL;
    }
}

/* firmware_handshake property getter/setter */
static bool qwf_get_firmware_handshake(Object *obj, Error **errp)
{
    QualcommWifiFuzzState *s = QWF(obj);
    return s->firmware_handshake;
}

static void qwf_set_firmware_handshake(Object *obj, bool value, Error **errp)
{
    QualcommWifiFuzzState *s = QWF(obj);
    s->firmware_handshake = value;
}

static void qwf_instance_init(Object *obj)
{
    QualcommWifiFuzzState *s = QWF(obj);

    s->device_id = 0x1101;       /* WCN6856 default */
    s->bar0_size = 0x200000;     /* 2 MiB */
    s->bar2_size = 0x200000;     /* 2 MiB */
    s->ce_count = 9;
    s->msi_vectors = 32;
    s->firmware_handshake = true;

    object_property_add_uint32_ptr(obj, "device_id",
                                   &s->device_id, OBJ_PROP_FLAG_READWRITE);
    object_property_add_uint32_ptr(obj, "bar0_size",
                                   &s->bar0_size, OBJ_PROP_FLAG_READWRITE);
    object_property_add_uint32_ptr(obj, "bar2_size",
                                   &s->bar2_size, OBJ_PROP_FLAG_READWRITE);
    object_property_add_uint32_ptr(obj, "ce_count",
                                   &s->ce_count, OBJ_PROP_FLAG_READWRITE);
    object_property_add_uint32_ptr(obj, "msi_vectors",
                                   &s->msi_vectors, OBJ_PROP_FLAG_READWRITE);
    object_property_add_bool(obj, "firmware_handshake",
                             qwf_get_firmware_handshake,
                             qwf_set_firmware_handshake);
}

static void qwf_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *k = PCI_DEVICE_CLASS(klass);

    k->realize = qwf_realize;
    k->exit = qwf_exit;
    k->vendor_id = 0x168C;       /* Qualcomm Atheros */
    k->device_id = 0x1101;       /* WCN6856 (default, overridable) */
    k->revision = 0x01;
    k->class_id = PCI_CLASS_NETWORK_OTHER;
    set_bit(DEVICE_CATEGORY_NETWORK, dc->categories);
    dc->desc = "Qualcomm WiFi PCI Fuzz Device (HARVESTER)";
    dc->vmsd = &vmstate_qwf;
}

static const TypeInfo qwf_types[] = {
    {
        .name          = TYPE_QUALCOMM_WIFI_FUZZ,
        .parent        = TYPE_PCI_DEVICE,
        .instance_size = sizeof(QualcommWifiFuzzState),
        .instance_init = qwf_instance_init,
        .class_init    = qwf_class_init,
        .interfaces    = (const InterfaceInfo[]) {
            { INTERFACE_CONVENTIONAL_PCI_DEVICE },
            { },
        },
    }
};

DEFINE_TYPES(qwf_types)
