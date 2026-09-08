/*
 * Qualcomm Adreno gen7 (Adreno 750 / gen7_9_x) GPU emulation for KGSL fuzzing
 *
 * A register shim that satisfies the KGSL driver's
 *   adreno_probe() -> gen7_gmu_device_probe() -> gen7_gmu_boot() -> gen7_hfi_start()
 * initialisation chain far enough for /dev/kgsl-3d0 to appear with driver-initialised state, so
 * that ioctl fuzzing exercises real driver structures instead of ones a harness fabricated by hand.
 * It is NOT a functional GPU: nothing here renders, submits or retires work.
 *
 * TARGET
 * ------
 * Xiaomi "aurora", SM8650 / pineapple. Its shipped device tree says:
 *     qcom,kgsl-3d0@3d00000 {
 *         compatible = "qcom,adreno-gpu-gen7-9-1", "qcom,kgsl-3d0";
 *         qcom,chipid = <0x43051401>;
 *         qcom,gpu-model = "Adreno750v2";
 *     }
 * so the part is gen7_9_1, binding adreno_gen7_9_0_hwsched_gpudev.
 *
 * WHY THIS IS A NEAR-COPY OF gpu-a6xx.c
 * -------------------------------------
 * Because the hardware interface it emulates barely changed. Measured against the driver's own
 * headers before writing a line of this file:
 *
 *   - Of the 43 registers this shim needs, ALL exist in gen7, and 40 sit at byte-identical offsets
 *     to their a6xx counterparts. The three that do not are two the a6xx QEMU header simply never
 *     defined (CM3 ITCM/DTCM, which the a6xx shim hardcoded as 0x1B400/0x1C400 — the same values
 *     gen7 uses) and GFX_PWR_CLK_STATUS, which is gen7's rename of a6xx's SPTPRAC_PWR_CLK_STATUS at
 *     the same offset 0x1f8d0.
 *   - All SIX registers the driver polls in a timeout loop during boot — CM3_FW_INIT_RESULT,
 *     GMU2HOST_INTR_INFO, HFI_CTRL_STATUS, RSCC_CONTROL_ACK, GPU_CX_BUSY_STATUS and
 *     RPMH_POWER_STATE — are at identical offsets. Those are the ones that must return the right
 *     value in the right order or the guest hangs rather than failing cleanly, and they are exactly
 *     the ones that did not move.
 *   - The out-of-band request encoding is identical: set = BIT(30 - req*2), check = BIT(31 - req)
 *     (gen7_gmu_oob_set, adreno_gen7_gmu.c:621).
 *
 * WHAT GEN7 DROPS RELATIVE TO A6XX
 * --------------------------------
 * SPTPRAC (a6xx's GX power/clock block) is gone, along with the GPU_CC GDSCR registers and
 * VBIF_VERSION. Reverse-lookup by offset against the driver's gen7_reg.h finds no gen7 register at
 * any of those addresses, so they are not emulated here rather than being translated.
 *
 * WHAT GEN7 ADDS
 * --------------
 * gen7 loads PDC and RSC microcode that a6xx does not (gen7_load_pdc_ucode, gen7_load_rsc_ucode).
 * RSC writes land in the RSCC range this shim already backs. PDC uses a SEPARATE MMIO resource
 * named "gmu_pdc" in the device tree, and gen7_load_pdc_ucode() returns -ENODEV if it cannot map
 * it, so it is not optional — see the second memory region below.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qapi/error.h"
#include "hw/sysbus.h"
#include "hw/qdev-properties.h"
#include "migration/vmstate.h"
#include "hw/qcom/graphics/gen7_reg.h"

#define TYPE_GEN7_GPU "gen7-gpu"
OBJECT_DECLARE_SIMPLE_TYPE(Gen7GpuState, GEN7_GPU)

/* The driver maps kgsl_3d0_reg_memory as 0x40000 bytes, but GMU/RSCC registers live well above
 * that in the same DWORD index space (RSCC_CONTROL_ACK is 0x23b08, i.e. byte 0x8EC20). Back the
 * whole 1 MB window so every index the driver can form has storage, exactly as the a6xx shim does.
 */
#define GEN7_GPU_MMIO_SIZE     0x100000
#define GEN7_GPU_REGS_SIZE     (GEN7_GPU_MMIO_SIZE / 4)

/* Separate window for the "gmu_pdc" reg resource. Small; the driver writes two registers into it. */
#define GEN7_PDC_MMIO_SIZE     0x10000
#define GEN7_PDC_REGS_SIZE     (GEN7_PDC_MMIO_SIZE / 4)

#define GEN7_TRACE(s, fmt, ...) \
    do { if ((s)->trace) qemu_log("gen7-gpu: " fmt, ## __VA_ARGS__); } while (0)

struct Gen7GpuState {
    SysBusDevice parent;

    MemoryRegion iomem;
    MemoryRegion pdc_iomem;

    uint32_t regs[GEN7_GPU_REGS_SIZE];
    uint32_t pdc_regs[GEN7_PDC_REGS_SIZE];

    uint32_t chipid;
    bool trace;
};

static inline uint32_t gen7_addr_to_idx(hwaddr addr)
{
    return (uint32_t)(addr >> 2);
}

/*
 * Snapshot and debug register windows. The driver sweeps these in large strides when capturing a
 * crash dump, which floods the trace log and tells us nothing. We never produce a snapshot, so
 * reads return 0 and writes are dropped without logging.
 */
static bool gen7_is_snapshot_addr(uint32_t idx)
{
    /*
     * Only the CP DEBUG windows, not the whole CP block.
     *
     * An earlier version blackholed 0x800-0x8ff wholesale, which silently swallowed four registers
     * this file explicitly handles -- CP_RB_RPTR (0x806), CP_CP2GMU_STATUS (0x812),
     * CP_HW_FAULT (0x821) and CP_INTERRUPT_STATUS (0x823). Their case labels became dead code. It
     * happened to be harmless because those handlers return 0 and the blackhole also returns 0, but
     * it would have silently broken the moment one of them needed a real value, and that is exactly
     * the kind of bug that presents as an unexplained guest hang.
     *
     * The debug/ROQ/SQE dump windows the driver sweeps during a snapshot start at 0x830.
     */
    return (idx >= 0x830 && idx <= 0x8ff) || (idx >= 0x18400 && idx <= 0x184ff);
}

static uint64_t gen7_gpu_read(void *opaque, hwaddr addr, unsigned size)
{
    Gen7GpuState *s = GEN7_GPU(opaque);
    uint32_t idx = gen7_addr_to_idx(addr);
    uint64_t val = 0;

    if (gen7_is_snapshot_addr(idx)) {
        return 0;
    }

    switch (idx) {
    /*
     * ---- The six polled registers. These are the load-bearing ones. ----
     * Each is read inside a timed_poll_check() in the driver, so returning the wrong value hangs
     * the guest for the full timeout instead of producing a clean error.
     */

    /* Set once CM3 reset is deasserted; see the write handler. */
    case GEN7_GMU_CM3_FW_INIT_RESULT:
        val = s->regs[idx];
        break;

    /* Raised by the write handler when the host pokes HOST2GMU_INTR_SET. */
    case GEN7_GMU_GMU2HOST_INTR_INFO:
        val = s->regs[idx];
        break;

    /* Set once the host writes HFI_CTRL_INIT. */
    case GEN7_GMU_HFI_CTRL_STATUS:
        val = s->regs[idx];
        break;

    /* Mirrors whatever was written to RSCC_CONTROL_REQ. */
    case GEN7_GMU_RSCC_CONTROL_ACK:
        val = s->regs[idx];
        break;

    /* The driver waits for the CX domain to go quiet. Always report idle. */
    case GEN7_GPU_GMU_AO_GPU_CX_BUSY_STATUS:
        val = 0;
        break;

    /* The driver waits for GPU_HW_ACTIVE after a wake. */
    case GEN7_GPU_GMU_CX_GMU_RPMH_POWER_STATE:
        val = s->regs[idx];
        break;

    /* ---- Power / clock status: report powered and clocked (both "off" bits clear). ---- */
    case GEN7_GMU_GFX_PWR_CLK_STATUS:
        val = s->regs[idx] & ~(GEN7_GX_GDSC_POWER_OFF | GEN7_GX_CLK_OFF);
        break;

    /* ---- Chip identification ---- */
    case GEN7_GMU_GENERAL_0:
        val = s->chipid;
        break;

    /* ---- No AHB fence is ever active here ---- */
    case GEN7_GMU_AHB_FENCE_STATUS:
        val = 0;
        break;

    /* ---- GPU core: always idle, never faulted ---- */
    case GEN7_RBBM_STATUS:
    case GEN7_RBBM_STATUS3:
    case GEN7_RBBM_INT_0_STATUS:
    case GEN7_CP_CP2GMU_STATUS:
    case GEN7_CP_HW_FAULT:
    case GEN7_CP_INTERRUPT_STATUS:
    case GEN7_CP_STATUS_1:
        val = 0;
        break;

    case GEN7_GMU_HOST2GMU_INTR_RAW_INFO:
        val = 0;
        break;

    default:
        val = s->regs[idx];
        GEN7_TRACE(s, "unhandled read  @0x%05lx (idx=0x%05x) -> 0x%08lx\n",
                   (unsigned long)addr, idx, (unsigned long)val);
        return val;
    }

    GEN7_TRACE(s, "read  @0x%05lx (idx=0x%05x) = 0x%08lx\n",
               (unsigned long)addr, idx, (unsigned long)val);
    return val;
}

static void gen7_gpu_write(void *opaque, hwaddr addr, uint64_t value, unsigned size)
{
    Gen7GpuState *s = GEN7_GPU(opaque);
    uint32_t idx = gen7_addr_to_idx(addr);
    uint32_t val32 = (uint32_t)value;

    if (gen7_is_snapshot_addr(idx)) {
        return;
    }

    GEN7_TRACE(s, "write @0x%05lx (idx=0x%05x) = 0x%08x\n",
               (unsigned long)addr, idx, val32);

    switch (idx) {
    /*
     * Releasing the CM3 core is the guest saying "run the GMU firmware". There is no firmware to
     * run, so report the result the driver waits for. This is the single most important transition
     * in the file: without it gen7_gmu_device_start() times out.
     */
    case GEN7_GMU_CM3_SYSRESET:
        s->regs[idx] = val32;
        if (!(val32 & 1)) {
            s->regs[GEN7_GMU_CM3_FW_INIT_RESULT] = GEN7_GMU_FW_INIT_DONE;
            s->regs[GEN7_GMU_GFX_PWR_CLK_STATUS] = 0;
        }
        break;

    /* Bringing up the HFI channel. */
    case GEN7_GMU_HFI_CTRL_INIT:
        s->regs[idx] = val32;
        if (val32 & 1) {
            s->regs[GEN7_GMU_HFI_CTRL_STATUS] = 1;
        }
        break;

    /*
     * The host doorbell. Two distinct jobs share this register:
     *
     *   bit 0        an HFI message is waiting in the queue in guest memory
     *   OOB set bits an out-of-band power/perfcounter request
     *
     * A real GMU would read the message out of the queue and reply into it. This shim does not
     * parse the queues; it acknowledges. That is sufficient for init, where the driver's checks are
     * "did the interrupt come back", and it is the same simplification the a6xx shim makes.
     *
     * The consequence is worth stating plainly: HFI messages are never actually answered with
     * content, so anything that depends on a reply payload (command submission, and the feature
     * negotiation replies for CLX/DMS that gen7 adds over gen8) will not behave as on hardware.
     * Init does not depend on those payloads; submission does, and submission is out of scope.
     */
    case GEN7_GMU_HOST2GMU_INTR_SET:
        if (val32 & 1) {
            s->regs[GEN7_GMU_GMU2HOST_INTR_INFO] |= 1;
        }
        if (val32 & GEN7_OOB_SET_MASK(GEN7_OOB_GPU)) {
            s->regs[GEN7_GMU_GMU2HOST_INTR_INFO] |= GEN7_OOB_CHECK_MASK(GEN7_OOB_GPU);
        }
        if (val32 & GEN7_OOB_SET_MASK(GEN7_OOB_PERFCNTR)) {
            s->regs[GEN7_GMU_GMU2HOST_INTR_INFO] |= GEN7_OOB_CHECK_MASK(GEN7_OOB_PERFCNTR);
        }
        break;

    case GEN7_GMU_GMU2HOST_INTR_CLR:
        s->regs[GEN7_GMU_GMU2HOST_INTR_INFO] &= ~val32;
        break;

    /* RSCC handshake: the ack simply mirrors the request. */
    case GEN7_GMU_RSCC_CONTROL_REQ:
        s->regs[idx] = val32;
        s->regs[GEN7_GMU_RSCC_CONTROL_ACK] = val32;
        break;

    /* GBIF halt handshakes, both spellings. */
    case GEN7_GBIF_HALT:
        s->regs[idx] = val32;
        s->regs[GEN7_GBIF_HALT_ACK] = val32;
        break;

    case GEN7_RBBM_GBIF_HALT:
        s->regs[idx] = val32;
        s->regs[GEN7_RBBM_GBIF_HALT_ACK] = val32;
        break;

    case GEN7_GMU_AHB_FENCE_STATUS_CLR:
        s->regs[GEN7_GMU_AHB_FENCE_STATUS] = 0;
        break;

    /*
     * Unmasking GPU interrupts is the driver's "wake" edge, and masking them is "slumber". Track
     * the power state so the RPMH_POWER_STATE poll resolves. Mirrors what the Gen8 emulator does on
     * the same register.
     */
    case GEN7_RBBM_INT_0_MASK:
        s->regs[idx] = val32;
        if (val32) {
            s->regs[GEN7_GPU_GMU_CX_GMU_RPMH_POWER_STATE] = GEN7_GPU_HW_ACTIVE;
            s->regs[GEN7_GMU_GFX_PWR_CLK_STATUS] = 0;
        } else {
            s->regs[GEN7_GMU_GFX_PWR_CLK_STATUS] =
                GEN7_GX_GDSC_POWER_OFF | GEN7_GX_CLK_OFF;
        }
        break;

    /* Write-to-clear and reset commands complete instantly. */
    case GEN7_RBBM_INT_CLEAR_CMD:
    case GEN7_RBBM_SW_RESET_CMD:
        break;

    default:
        s->regs[idx] = val32;
        break;
    }
}

static const MemoryRegionOps gen7_gpu_ops = {
    .read = gen7_gpu_read,
    .write = gen7_gpu_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
    .impl  = { .min_access_size = 4, .max_access_size = 4 },
};

/*
 * The "gmu_pdc" window. gen7_load_pdc_ucode() maps this and writes PDC_GPU_SEQ_START_ADDR and
 * PDC_GPU_ENABLE_PDC into it, then returns -ENODEV if the mapping failed. Nothing reads back, so
 * plain backing store is enough — but the region has to exist.
 */
static uint64_t gen7_pdc_read(void *opaque, hwaddr addr, unsigned size)
{
    Gen7GpuState *s = GEN7_GPU(opaque);
    uint32_t idx = gen7_addr_to_idx(addr);

    return idx < GEN7_PDC_REGS_SIZE ? s->pdc_regs[idx] : 0;
}

static void gen7_pdc_write(void *opaque, hwaddr addr, uint64_t value, unsigned size)
{
    Gen7GpuState *s = GEN7_GPU(opaque);
    uint32_t idx = gen7_addr_to_idx(addr);

    if (idx < GEN7_PDC_REGS_SIZE) {
        s->pdc_regs[idx] = (uint32_t)value;
    }
    GEN7_TRACE(s, "pdc write @0x%05lx = 0x%08x\n", (unsigned long)addr, (uint32_t)value);
}

static const MemoryRegionOps gen7_pdc_ops = {
    .read = gen7_pdc_read,
    .write = gen7_pdc_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
    .impl  = { .min_access_size = 4, .max_access_size = 4 },
};

static const VMStateDescription vmstate_gen7_gpu = {
    .name = "gen7-gpu",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT32_ARRAY(regs, Gen7GpuState, GEN7_GPU_REGS_SIZE),
        VMSTATE_UINT32_ARRAY(pdc_regs, Gen7GpuState, GEN7_PDC_REGS_SIZE),
        VMSTATE_END_OF_LIST()
    },
};

static void gen7_gpu_defaults(Gen7GpuState *s)
{
    s->regs[GEN7_GMU_GENERAL_0] = s->chipid;
    s->regs[GEN7_GMU_GFX_PWR_CLK_STATUS] = 0;
    s->regs[GEN7_GMU_HFI_CTRL_STATUS] = 0;
    s->regs[GEN7_GMU_CM3_FW_INIT_RESULT] = 0;
    s->regs[GEN7_GPU_GMU_CX_GMU_RPMH_POWER_STATE] = GEN7_GPU_HW_ACTIVE;

    /*
     * GMU firmware version, read by gen7_gmu_load_gmu_version_info() from a fixed DTCM offset
     * (adreno_gen7_gmu.c:885). Reporting zero would be legal for the aurora part, whose gpucore
     * sets no gmu_fw_version, but a plausible version keeps the driver's logging sane and keeps
     * this shim correct for gen7 parts that DO gate on it.
     */
    s->regs[GEN7_GMU_CM3_DTCM_START + GEN7_GMU_VERSION_CORE_OFFSET] = GEN7_GMU_VERSION_CORE_VALUE;
    s->regs[GEN7_GMU_CM3_DTCM_START + GEN7_GMU_VERSION_HFI_OFFSET]  = GEN7_GMU_VERSION_HFI_VALUE;
}

static void gen7_gpu_instance_init(Object *obj)
{
    Gen7GpuState *s = GEN7_GPU(obj);
    SysBusDevice *sbd = SYS_BUS_DEVICE(obj);

    memory_region_init_io(&s->iomem, obj, &gen7_gpu_ops, s,
                          TYPE_GEN7_GPU, GEN7_GPU_MMIO_SIZE);
    sysbus_init_mmio(sbd, &s->iomem);

    memory_region_init_io(&s->pdc_iomem, obj, &gen7_pdc_ops, s,
                          TYPE_GEN7_GPU "-pdc", GEN7_PDC_MMIO_SIZE);
    sysbus_init_mmio(sbd, &s->pdc_iomem);
}

static void gen7_gpu_realize(DeviceState *dev, Error **errp)
{
    gen7_gpu_defaults(GEN7_GPU(dev));
}

static void gen7_gpu_reset(DeviceState *dev)
{
    Gen7GpuState *s = GEN7_GPU(dev);

    memset(s->regs, 0, sizeof(s->regs));
    memset(s->pdc_regs, 0, sizeof(s->pdc_regs));
    gen7_gpu_defaults(s);
}

static const Property gen7_gpu_properties[] = {
    DEFINE_PROP_UINT32("chipid", Gen7GpuState, chipid, GEN7_CHIPID_ADRENO_750),
    DEFINE_PROP_BOOL("trace", Gen7GpuState, trace, false),
};

static void gen7_gpu_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = gen7_gpu_realize;
    device_class_set_legacy_reset(dc, gen7_gpu_reset);
    dc->vmsd = &vmstate_gen7_gpu;
    device_class_set_props(dc, gen7_gpu_properties);
    dc->desc = "Adreno gen7 (Adreno 750) GPU register shim for KGSL fuzzing";
    dc->user_creatable = true;
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static const TypeInfo gen7_gpu_info = {
    .name = TYPE_GEN7_GPU,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(Gen7GpuState),
    .instance_init = gen7_gpu_instance_init,
    .class_init = gen7_gpu_class_init,
};

static void gen7_gpu_register_types(void)
{
    type_register_static(&gen7_gpu_info);
}

type_init(gen7_gpu_register_types)
