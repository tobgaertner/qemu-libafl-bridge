/*
 * Qualcomm Adreno A6xx (Adreno 650) GPU Emulation for KGSL Fuzzing
 *
 * Minimal register shim that satisfies the Quest 2 kernel 4.19 KGSL driver's
 * kgsl_core_init() → adreno_probe() → a6xx_gmu_fw_start() → hfi_start()
 * initialization chain. NOT a functional GPU — just enough to make
 * /dev/kgsl-3d0 appear with initialized globals for ioctl fuzzing.
 *
 * Based on rmalmain's Gen8 GPU emulation architecture (quic/qemu ac2521b0)
 * but adapted for A6xx register namespace and standalone SysBus device model.
 *
 * Copyright (c) 2026 - Security Research
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qapi/error.h"
#include "hw/sysbus.h"
#include "hw/qdev-properties.h"
#include "migration/vmstate.h"
#include "hw/qcom/graphics/a6xx_reg.h"

#define TYPE_A6XX_GPU "a6xx-gpu"
OBJECT_DECLARE_SIMPLE_TYPE(A6xxGpuState, A6XX_GPU)

/* Register file covers the full 1MB GPU MMIO region (DWORD indexed) */
#define A6XX_GPU_REGS_SIZE     (0x100000 / 4)
#define A6XX_GPU_MMIO_SIZE     0x100000

#define A6XX_TRACE(s, fmt, ...) \
    do { if ((s)->trace) qemu_log("a6xx-gpu: " fmt, ## __VA_ARGS__); } while (0)

struct A6xxGpuState {
    SysBusDevice parent;

    MemoryRegion iomem;
    uint32_t regs[A6XX_GPU_REGS_SIZE];

    /* Configuration */
    uint32_t chipid;
    bool trace;

    /* HFI state — reserved for future DMA queue message handling.
     * Currently unused: init auto-ACKs via GMU2HOST_INTR_INFO BIT(0).
     * Will be needed if boot requires actual HFI queue responses. */
    uint32_t hfi_seqnum;
};

/* ===== Helper: decode byte address to DWORD index ===== */
static inline uint32_t a6xx_addr_to_idx(hwaddr addr)
{
    return (uint32_t)(addr >> 2);
}

/* ===== GPU Register Read Handler ===== */
static uint64_t a6xx_gpu_read(void *opaque, hwaddr addr, unsigned size)
{
    A6xxGpuState *s = A6XX_GPU(opaque);
    uint32_t idx = a6xx_addr_to_idx(addr);
    uint64_t val = 0;

    switch (idx) {
    /* ---- Chip ID (stored in regs[] for vmstate snapshot correctness) ---- */
    case A6XX_GMU_GENERAL_0:
        val = s->regs[idx];
        break;

    /* ---- GMU Firmware Version ---- */
    case A6XX_GMU_GENERAL_7:
        val = 0x00020000; /* gmu_major=2, gmu_minor=0 (A650) */
        break;

    /* ---- Power Status: always report ON ---- */
    case A6XX_GMU_SPTPRAC_PWR_CLK_STATUS:
        val = A6XX_SPTPRAC_STATUS_ON;
        break;

    case A6XX_GPU_CC_GX_GDSCR:
        val = A6XX_GDSCR_ENABLED | (s->regs[idx] & ~A6XX_GDSCR_ENABLED);
        break;

    case A6XX_GPU_CC_CX_GDSCR:
        val = A6XX_GDSCR_ENABLED;
        break;

    case A6XX_GPU_GMU_CX_GMU_RPMH_POWER_STATE:
        val = A6XX_GPU_HW_ACTIVE;
        break;

    case A6XX_GPU_CC_GX_DOMAIN_MISC:
        val = 0; /* GX domain ready */
        break;

    /* ---- GMU CM3 status ---- */
    case A6XX_GMU_CM3_FW_INIT_RESULT:
        val = s->regs[idx];
        break;

    /* ---- HFI status ---- */
    case A6XX_GMU_HFI_CTRL_STATUS:
        val = s->regs[idx];
        break;

    case A6XX_GMU_HFI_QTBL_INFO:
    case A6XX_GMU_HFI_QTBL_ADDR:
    case A6XX_GMU_HFI_SFR_ADDR:
    case A6XX_GMU_HFI_MMAP_ADDR:
        val = s->regs[idx];
        break;

    /* ---- GMU Interrupts ---- */
    case A6XX_GMU_GMU2HOST_INTR_INFO:
        val = s->regs[idx];
        break;

    case A6XX_GMU_HOST2GMU_INTR_RAW_INFO:
        val = 0;
        break;

    /* ---- RSCC/GMUAO ---- */
    case A6XX_GMU_RSCC_CONTROL_ACK:
        val = s->regs[idx];
        break;

    case A6XX_GMU_AHB_FENCE_STATUS:
        val = 0; /* No AHB fence active */
        break;

    case A6XX_GPU_GMU_AO_GPU_CX_BUSY_STATUS:
    case A6XX_GPU_GMU_AO_GPU_CX_BUSY_STATUS2:
        val = 0; /* Not busy */
        break;

    case A6XX_GMU_RBBM_INT_UNMASKED_STATUS:
        val = 0;
        break;

    case A6XX_GMU_GMU_PWR_COL_KEEPALIVE:
        val = s->regs[idx];
        break;

    /* ---- GBIF ---- */
    case A6XX_GBIF_HALT_ACK:
        val = s->regs[idx];
        break;

    case A6XX_RBBM_GBIF_HALT_ACK:
        val = s->regs[A6XX_RBBM_GBIF_HALT_ACK];
        break;

    /* ---- VBIF Version ---- */
    case A6XX_VBIF_VERSION:
        val = 0x20000000; /* GBIF version */
        break;

    /* ---- RBBM Status: idle ---- */
    case A6XX_RBBM_STATUS:
    case A6XX_RBBM_STATUS3:
        val = 0; /* GPU idle */
        break;

    case A6XX_RBBM_INT_0_STATUS:
        val = 0;
        break;

    case A6XX_RBBM_VBIF_GX_RESET_STATUS:
        val = 0;
        break;

    /* ---- CP Status: idle ---- */
    case A6XX_CP_CP2GMU_STATUS:
        val = 0;
        break;

    case A6XX_CP_HW_FAULT:
        val = 0;
        break;

    case A6XX_CP_INTERRUPT_STATUS:
        val = 0;
        break;

    case A6XX_CP_RB_RPTR:
        val = s->regs[idx];
        break;

    /* ---- General purpose registers ---- */
    case A6XX_GMU_GENERAL_1:
    case A6XX_GMU_GENERAL_6:
        val = s->regs[idx];
        break;

    /* ---- GX SPTPRAC ---- */
    case A6XX_GPU_GMU_GX_SPTPRAC_CLOCK_CONTROL:
    case A6XX_GMU_GX_SPTPRAC_POWER_CONTROL:
        val = s->regs[idx];
        break;

    /* ---- Default: return stored value or 0 ---- */
    default:
        if (idx < A6XX_GPU_REGS_SIZE) {
            val = s->regs[idx];
        }
        A6XX_TRACE(s, "unhandled read @0x%05lx (idx=0x%05x) -> 0x%08lx\n",
                   (unsigned long)addr, idx, (unsigned long)val);
        break;
    }

    A6XX_TRACE(s, "read  @0x%05lx (idx=0x%05x) = 0x%08lx\n",
               (unsigned long)addr, idx, (unsigned long)val);
    return val;
}

/* ===== GPU Register Write Handler ===== */
static void a6xx_gpu_write(void *opaque, hwaddr addr,
                           uint64_t value, unsigned size)
{
    A6xxGpuState *s = A6XX_GPU(opaque);
    uint32_t idx = a6xx_addr_to_idx(addr);
    uint32_t val32 = (uint32_t)value;

    A6XX_TRACE(s, "write @0x%05lx (idx=0x%05x) = 0x%08x\n",
               (unsigned long)addr, idx, val32);

    switch (idx) {
    /* ---- CM3 System Reset ---- */
    case A6XX_GMU_CM3_SYSRESET:
        s->regs[idx] = val32;
        if (!(val32 & 1)) {
            /* Deassert reset: simulate firmware init complete */
            s->regs[A6XX_GMU_CM3_FW_INIT_RESULT] = A6XX_GMU_FW_INIT_DONE;
            /* Clear power/clock off bits */
            s->regs[A6XX_GMU_SPTPRAC_PWR_CLK_STATUS] = A6XX_SPTPRAC_STATUS_ON;
        }
        break;

    /* ---- HFI Control Init ---- */
    case A6XX_GMU_HFI_CTRL_INIT:
        if (val32 & 1) {
            s->regs[A6XX_GMU_HFI_CTRL_STATUS] = 1; /* HFI enabled */
        }
        break;

    /* ---- HFI Queue Table ---- */
    case A6XX_GMU_HFI_QTBL_INFO:
    case A6XX_GMU_HFI_QTBL_ADDR:
    case A6XX_GMU_HFI_SFR_ADDR:
    case A6XX_GMU_HFI_MMAP_ADDR:
        s->regs[idx] = val32;
        break;

    /* ---- HOST2GMU Interrupt (HFI dispatch + OOB) ---- */
    case A6XX_GMU_HOST2GMU_INTR_SET:
        if (val32 & 1) {
            /* BIT(0) = HFI message pending — we auto-ACK everything
             * The real HFI handler would read from DMA queues.
             * For init, the kernel sends messages and polls GMU2HOST_INTR_INFO.
             * We set the HFI IRQ bit to signal completion. */
            s->regs[A6XX_GMU_GMU2HOST_INTR_INFO] |= 1;
        }
        /* OOB requests */
        if (val32 & A6XX_OOB_SET_MASK(A6XX_OOB_GPU)) {
            s->regs[A6XX_GMU_GMU2HOST_INTR_INFO] |=
                A6XX_OOB_CHECK_MASK(A6XX_OOB_GPU);
        }
        if (val32 & A6XX_OOB_SET_MASK(A6XX_OOB_PERFCNTR)) {
            s->regs[A6XX_GMU_GMU2HOST_INTR_INFO] |=
                A6XX_OOB_CHECK_MASK(A6XX_OOB_PERFCNTR);
        }
        if (val32 & A6XX_OOB_SET_MASK(A6XX_OOB_BOOT_SLUMBER)) {
            s->regs[A6XX_GMU_GMU2HOST_INTR_INFO] |=
                A6XX_OOB_CHECK_MASK(A6XX_OOB_BOOT_SLUMBER);
        }
        if (val32 & A6XX_OOB_SET_MASK(A6XX_OOB_DCVS)) {
            s->regs[A6XX_GMU_GMU2HOST_INTR_INFO] |=
                A6XX_OOB_CHECK_MASK(A6XX_OOB_DCVS);
        }
        break;

    /* ---- GMU2HOST Interrupt Clear ---- */
    case A6XX_GMU_GMU2HOST_INTR_CLR:
        s->regs[A6XX_GMU_GMU2HOST_INTR_INFO] &= ~val32;
        break;

    case A6XX_GMU_GMU2HOST_INTR_MASK:
        s->regs[idx] = val32;
        break;

    /* ---- RSCC Control (GMUAO domain) ---- */
    case A6XX_GMU_RSCC_CONTROL_REQ:
        s->regs[idx] = val32;
        /* Mirror request bits to ACK */
        s->regs[A6XX_GMU_RSCC_CONTROL_ACK] = val32;
        break;

    /* ---- GBIF Halt ---- */
    case A6XX_GBIF_HALT:
        s->regs[A6XX_GBIF_HALT_ACK] = val32;
        break;

    case A6XX_RBBM_GBIF_HALT:
        s->regs[A6XX_RBBM_GBIF_HALT_ACK] = val32;
        break;

    /* ---- RBBM Interrupt Clear ---- */
    case A6XX_RBBM_INT_CLEAR_CMD:
        /* Clears are write-to-clear */
        break;

    case A6XX_RBBM_INT_0_MASK:
    case A6XX_RBBM_INT_2_MASK:
        s->regs[idx] = val32;
        break;

    /* ---- SW Reset ---- */
    case A6XX_RBBM_SW_RESET_CMD:
        /* Accept and complete immediately */
        break;

    /* ---- GX SPTPRAC Power/Clock Control ---- */
    case A6XX_GMU_GX_SPTPRAC_POWER_CONTROL:
    case A6XX_GPU_GMU_GX_SPTPRAC_CLOCK_CONTROL:
        s->regs[idx] = val32;
        /* Always report ON */
        s->regs[A6XX_GMU_SPTPRAC_PWR_CLK_STATUS] = A6XX_SPTPRAC_STATUS_ON;
        break;

    /* ---- Power Control registers (accept silently) ---- */
    case A6XX_GMU_PWR_COL_INTER_FRAME_CTRL:
    case A6XX_GMU_PWR_COL_INTER_FRAME_HYST:
    case A6XX_GMU_PWR_COL_SPTPRAC_HYST:
    case A6XX_GMU_GMU_PWR_COL_KEEPALIVE:
    case A6XX_GMU_GPU_NAP_CTRL:
    case A6XX_GMU_RPMH_CTRL:
    case A6XX_GMU_RPMH_HYST_CTRL:
        s->regs[idx] = val32;
        break;

    /* ---- AHB Fence ---- */
    case A6XX_GMU_AO_AHB_FENCE_CTRL:
    case A6XX_GMU_AHB_FENCE_RANGE_0:
    case A6XX_GMU_AHB_FENCE_RANGE_1:
        s->regs[idx] = val32;
        break;

    case A6XX_GMU_AHB_FENCE_STATUS_CLR:
        s->regs[A6XX_GMU_AHB_FENCE_STATUS] = 0;
        break;

    /* ---- General purpose registers ---- */
    case A6XX_GMU_GENERAL_0:
    case A6XX_GMU_GENERAL_1:
    case A6XX_GMU_GENERAL_6:
    case A6XX_GMU_GENERAL_7:
        s->regs[idx] = val32;
        break;

    /* ---- DCVS / Boot options ---- */
    case A6XX_GMU_BOOT_SLUMBER_OPTION:
    case A6XX_GMU_GX_VOTE_IDX:
    case A6XX_GMU_MX_VOTE_IDX:
    case A6XX_GMU_DCVS_ACK_OPTION:
    case A6XX_GMU_DCVS_PERF_SETTING:
    case A6XX_GMU_DCVS_BW_SETTING:
        s->regs[idx] = val32;
        break;

    /* ---- Default: store silently ---- */
    default:
        if (idx < A6XX_GPU_REGS_SIZE) {
            s->regs[idx] = val32;
        }
        A6XX_TRACE(s, "unhandled write @0x%05lx (idx=0x%05x) = 0x%08x\n",
                   (unsigned long)addr, idx, val32);
        break;
    }
}

static const MemoryRegionOps a6xx_gpu_ops = {
    .read = a6xx_gpu_read,
    .write = a6xx_gpu_write,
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

/* ===== vmstate for snapshot support ===== */
static const VMStateDescription vmstate_a6xx_gpu = {
    .name = "a6xx-gpu",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT32_ARRAY(regs, A6xxGpuState, A6XX_GPU_REGS_SIZE),
        VMSTATE_UINT32(hfi_seqnum, A6xxGpuState),
        VMSTATE_END_OF_LIST()
    },
};

/* ===== Device lifecycle ===== */
static void a6xx_gpu_init(Object *obj)
{
    A6xxGpuState *s = A6XX_GPU(obj);

    memory_region_init_io(&s->iomem, obj, &a6xx_gpu_ops, s,
                          TYPE_A6XX_GPU, A6XX_GPU_MMIO_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(obj), &s->iomem);
}

static void a6xx_gpu_realize(DeviceState *dev, Error **errp)
{
    A6xxGpuState *s = A6XX_GPU(dev);

    /* Initialize default register values */
    s->regs[A6XX_GMU_GENERAL_0] = s->chipid;
    s->regs[A6XX_GMU_GENERAL_7] = 0x00020000; /* GMU v2.0 */
    s->regs[A6XX_GMU_SPTPRAC_PWR_CLK_STATUS] = A6XX_SPTPRAC_STATUS_ON;
    s->regs[A6XX_GMU_HFI_CTRL_STATUS] = 0;
    s->regs[A6XX_GMU_CM3_FW_INIT_RESULT] = 0;
    s->hfi_seqnum = 0;

    /*
     * Pre-populate DTCM version registers read by load_gmu_version_info().
     * Without this, gmu->ver.core=0 causes a6xx_gmu_start() to expect
     * FW_INIT_RESULT=0xBABEFACE (legacy path) instead of BIT(8).
     * With ver.core > 0x20010004, the driver uses the modern path
     * expecting val=0x100, mask=0x1FF — matching our BIT(8) response.
     *
     * Also sets ver.hfi to v2.0 so the HFI code takes the v2 path
     * (correct for A650 with gmu_major=2), not the v1 legacy path.
     *
     * DTCM base = 0x1C400, version info at offset 0xFF8-0xFFC.
     * See adreno_a6xx_gmu.c:load_gmu_version_info()
     */
    s->regs[0x1C400 + 0xFF8] = 0x20020000;  /* ver.core: GMU v2.2.0 */
    s->regs[0x1C400 + 0xFF9] = 0x00000000;  /* ver.core_dev */
    s->regs[0x1C400 + 0xFFA] = 0x00000000;  /* ver.pwr */
    s->regs[0x1C400 + 0xFFB] = 0x00000000;  /* ver.pwr_dev */
    s->regs[0x1C400 + 0xFFC] = 0x20000000;  /* ver.hfi: HFI v2.0 */
}

static void a6xx_gpu_reset(DeviceState *dev)
{
    A6xxGpuState *s = A6XX_GPU(dev);

    memset(s->regs, 0, sizeof(s->regs));
    s->regs[A6XX_GMU_GENERAL_0] = s->chipid;
    s->regs[A6XX_GMU_GENERAL_7] = 0x00020000;
    s->regs[A6XX_GMU_SPTPRAC_PWR_CLK_STATUS] = A6XX_SPTPRAC_STATUS_ON;
    s->hfi_seqnum = 0;

    /* DTCM version registers — must match realize() */
    s->regs[0x1C400 + 0xFF8] = 0x20020000;  /* ver.core */
    s->regs[0x1C400 + 0xFFC] = 0x20000000;  /* ver.hfi */
}

static const Property a6xx_gpu_properties[] = {
    DEFINE_PROP_UINT32("chipid", A6xxGpuState, chipid, A6XX_CHIPID_A650),
    DEFINE_PROP_BOOL("trace", A6xxGpuState, trace, false),
};

static void a6xx_gpu_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = a6xx_gpu_realize;
    device_class_set_legacy_reset(dc, a6xx_gpu_reset);
    dc->vmsd = &vmstate_a6xx_gpu;
    device_class_set_props(dc, a6xx_gpu_properties);
    dc->desc = "Adreno A6xx (A650) GPU register shim for KGSL fuzzing";
    /* Allow dynamic sysbus attachment from command line (-device a6xx-gpu) */
    dc->user_creatable = true;
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static const TypeInfo a6xx_gpu_info = {
    .name = TYPE_A6XX_GPU,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(A6xxGpuState),
    .instance_init = a6xx_gpu_init,
    .class_init = a6xx_gpu_class_init,
};

static void a6xx_gpu_register_types(void)
{
    type_register_static(&a6xx_gpu_info);
}

type_init(a6xx_gpu_register_types)
