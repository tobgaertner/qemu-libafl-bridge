/*
 * ARM Platform Bus device tree generation helpers
 *
 * Copyright (c) 2014 Linaro Limited
 *
 * Authors:
 *  Alex Graf <agraf@suse.de>
 *  Eric Auger <eric.auger@linaro.org>
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2 or later, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include <libfdt.h>
#ifdef CONFIG_LINUX
#include <linux/vfio.h>
#endif
#include "hw/core/sysbus-fdt.h"
#include "qemu/error-report.h"
#include "system/device_tree.h"
#include "system/tpm.h"
#include "hw/arm/smmuv3.h"
#include "hw/platform-bus.h"
#include "hw/display/ramfb.h"
#include "hw/uefi/var-service-api.h"
#include "hw/arm/fdt.h"

/*
 * internal struct that contains the information to create dynamic
 * sysbus device node
 */
typedef struct PlatformBusFDTData {
    void *fdt; /* device tree handle */
    int irq_start; /* index of the first IRQ usable by platform bus devices */
    const char *pbus_node_name; /* name of the platform bus node */
    PlatformBusDevice *pbus;
} PlatformBusFDTData;

/* struct that allows to match a device and create its FDT node */
typedef struct BindingEntry {
    const char *typename;
    const char *compat;
    int  (*add_fn)(SysBusDevice *sbdev, void *opaque);
    bool (*match_fn)(SysBusDevice *sbdev, const struct BindingEntry *combo);
} BindingEntry;

/* helpers */

typedef struct HostProperty {
    const char *name;
    bool optional;
} HostProperty;

#ifdef CONFIG_TPM
/*
 * add_tpm_tis_fdt_node: Create a DT node for TPM TIS
 *
 * See kernel documentation:
 * Documentation/devicetree/bindings/security/tpm/tpm_tis_mmio.txt
 * Optional interrupt for command completion is not exposed
 */
static int add_tpm_tis_fdt_node(SysBusDevice *sbdev, void *opaque)
{
    PlatformBusFDTData *data = opaque;
    PlatformBusDevice *pbus = data->pbus;
    void *fdt = data->fdt;
    const char *parent_node = data->pbus_node_name;
    char *nodename;
    uint32_t reg_attr[2];
    uint64_t mmio_base;

    mmio_base = platform_bus_get_mmio_addr(pbus, sbdev, 0);
    nodename = g_strdup_printf("%s/tpm_tis@%" PRIx64, parent_node, mmio_base);
    qemu_fdt_add_subnode(fdt, nodename);

    qemu_fdt_setprop_string(fdt, nodename, "compatible", "tcg,tpm-tis-mmio");

    reg_attr[0] = cpu_to_be32(mmio_base);
    reg_attr[1] = cpu_to_be32(0x5000);
    qemu_fdt_setprop(fdt, nodename, "reg", reg_attr, 2 * sizeof(uint32_t));

    g_free(nodename);
    return 0;
}
#endif

static int add_uefi_vars_node(SysBusDevice *sbdev, void *opaque)
{
    PlatformBusFDTData *data = opaque;
    PlatformBusDevice *pbus = data->pbus;
    const char *parent_node = data->pbus_node_name;
    void *fdt = data->fdt;
    uint64_t mmio_base;
    char *nodename;

    mmio_base = platform_bus_get_mmio_addr(pbus, sbdev, 0);
    nodename = g_strdup_printf("%s/%s@%" PRIx64, parent_node,
                               UEFI_VARS_FDT_NODE, mmio_base);
    qemu_fdt_add_subnode(fdt, nodename);
    qemu_fdt_setprop_string(fdt, nodename,
                            "compatible", UEFI_VARS_FDT_COMPAT);
    qemu_fdt_setprop_sized_cells(fdt, nodename, "reg",
                                 1, mmio_base,
                                 1, UEFI_VARS_REGS_SIZE);
    g_free(nodename);
    return 0;
}

static int no_fdt_node(SysBusDevice *sbdev, void *opaque)
{
    return 0;
}

/* Device type based matching */
static bool type_match(SysBusDevice *sbdev, const BindingEntry *entry)
{
    return !strcmp(object_get_typename(OBJECT(sbdev)), entry->typename);
}

#define TYPE_BINDING(type, add_fn) {(type), NULL, (add_fn), NULL}

/*
 * add_a6xx_gpu_fdt_node: Create a DT node for the A6xx GPU register shim
 *
 * Creates a "qcom,kgsl-3d0" compatible node so the Quest 2 kernel's KGSL
 * driver can discover the GPU via device tree matching. The node includes
 * the MMIO resource as "kgsl_3d0_reg_memory" and chip ID property.
 */
static int add_a6xx_gpu_fdt_node(SysBusDevice *sbdev, void *opaque)
{
    PlatformBusFDTData *data = opaque;
    PlatformBusDevice *pbus = data->pbus;
    void *fdt = data->fdt;
    const char *parent_node = data->pbus_node_name;
    char *nodename, *pwrnode, *lvlnode;
    uint32_t reg_attr[2];
    uint64_t mmio_base;
    int irq;

    mmio_base = platform_bus_get_mmio_addr(pbus, sbdev, 0);
    nodename = g_strdup_printf("%s/qcom,kgsl-3d0@%" PRIx64,
                               parent_node, mmio_base);
    qemu_fdt_add_subnode(fdt, nodename);

    /* Compatible string for KGSL driver matching */
    qemu_fdt_setprop_string(fdt, nodename, "compatible", "qcom,kgsl-3d0");

    /* MMIO region — named "kgsl_3d0_reg_memory" by the kernel driver */
    reg_attr[0] = cpu_to_be32(mmio_base);
    reg_attr[1] = cpu_to_be32(0x100000); /* 1MB GPU MMIO */
    qemu_fdt_setprop(fdt, nodename, "reg", reg_attr, 2 * sizeof(uint32_t));
    qemu_fdt_setprop_string(fdt, nodename, "reg-names", "kgsl_3d0_reg_memory");

    /* Chip ID for Adreno 650 */
    qemu_fdt_setprop_cells(fdt, nodename, "qcom,chipid", 0x06050001);

    /* Interrupt — needed by kgsl_request_irq("kgsl_3d0_irq") */
    irq = platform_bus_get_irqn(pbus, sbdev, 0);
    if (irq >= 0) {
        qemu_fdt_setprop_cells(fdt, nodename, "interrupts",
                               0 /* GIC_SPI */, irq + data->irq_start,
                               4 /* IRQ_TYPE_LEVEL_HIGH */);
        qemu_fdt_setprop_string(fdt, nodename, "interrupt-names",
                                "kgsl_3d0_irq");
    }

    /* Mark as QEMU-emulated for CONFIG_QEMU_KGSL_EMU detection */
    qemu_fdt_setprop_string(fdt, nodename, "qcom,qemu-gpu-emu", "true");

    /*
     * kgsl_bus_init() (kgsl_bus.c:166) REQUIRES a DDR bus level table and returns its error
     * straight out of probe when there is none. Copied verbatim from the device:
     *   qcom,bus-table-ddr  = <0x00 0x209a8e 0x2dc6c0 0x5caf6a 0x65ce03
     *                          0x7cb163 0xa3140c 0xbdf5c2 0xdbb3e5 0xfbc520>;
     *   qcom,bus-table-cnoc = <0x00 0x64>;
     * Ten entries, so the pwrlevel's bus-freq/min/max of 9 indexes the last one and passes
     * validate_pwrlevels().
     *
     * The companion "gpu_icc_path" interconnect is deliberately NOT provided: of_icc_get() failing
     * is only fatal when !gmu_core_scales_bandwidth(), and on a GMU part like gen7_9_x the GMU owns
     * bandwidth scaling, so the driver tolerates its absence. Emulating an interconnect provider
     * just to satisfy it would be work for nothing.
     */
    qemu_fdt_setprop_cells(fdt, nodename, "qcom,bus-table-ddr",
                           0x0, 0x209a8e, 0x2dc6c0, 0x5caf6a, 0x65ce03,
                           0x7cb163, 0xa3140c, 0xbdf5c2, 0xdbb3e5, 0xfbc520);
    qemu_fdt_setprop_cells(fdt, nodename, "qcom,bus-table-cnoc", 0x0, 0x64);

    /* Minimal qcom,gpu-pwrlevels — needed by adreno_of_get_pwrlevels().
     * Single dummy power level so the driver doesn't fail during probe. */
    pwrnode = g_strdup_printf("%s/qcom,gpu-pwrlevels", nodename);
    qemu_fdt_add_subnode(fdt, pwrnode);
    qemu_fdt_setprop_cells(fdt, pwrnode, "#address-cells", 1);
    qemu_fdt_setprop_cells(fdt, pwrnode, "#size-cells", 0);

    lvlnode = g_strdup_printf("%s/qcom,gpu-pwrlevel@0", pwrnode);
    qemu_fdt_add_subnode(fdt, lvlnode);
    qemu_fdt_setprop_cells(fdt, lvlnode, "reg", 0);
    qemu_fdt_setprop_cells(fdt, lvlnode, "qcom,gpu-freq", 587000000);
    qemu_fdt_setprop_cells(fdt, lvlnode, "qcom,bus-freq", 1);
    g_free(lvlnode);
    g_free(pwrnode);

    /* Status */
    qemu_fdt_setprop_string(fdt, nodename, "status", "ok");

    g_free(nodename);
    return 0;
}


/*
 * add_gen7_gpu_fdt_node: device tree node for the Adreno gen7 GPU shim
 *
 * The KGSL driver discovers the GPU purely through device tree, so this node is as much a part of
 * the emulation as the register file. Values here are taken from the SHIPPED device tree of the
 * target (Xiaomi aurora, SM8650), extracted with dtc from its vendor_boot dtb, rather than invented:
 *
 *   qcom,kgsl-3d0@3d00000 {
 *       compatible = "qcom,adreno-gpu-gen7-9-1", "qcom,kgsl-3d0";
 *       qcom,chipid = <0x43051401>;
 *       qcom,gpu-model = "Adreno750v2";
 *       reg-names = "kgsl_3d0_reg_memory", "cx_dbgc", "rscc", "cx_misc", ...;
 *       gmu { compatible = "qcom,gen7-gmu";
 *             reg-names = "gmu", "gmu_pdc", "gmu_ao_blk_dec0"; }
 *   }
 *
 * Both compatible strings matter. adreno_probe() walks adreno_gpulist looking for a compatible
 * match to pick the gpucore, and only "qcom,adreno-gpu-gen7-9-1" selects gen7_9_x; "qcom,kgsl-3d0"
 * alone would not match any entry. Once matched it then REQUIRES qcom,chipid from the DT
 * (adreno_get_chipid, adreno.c:544) and fails probe without it.
 *
 * On addressing: the driver's register offsets are DWORD indices relative to the GPU base, and they
 * run past the GPU's own 0x40000 window into the GMU block (CM3_SYSRESET at index 0x1f800 is byte
 * 0x7e000, which on hardware lands inside the GMU window at gpu_base + 0x68000). A single flat 1 MB
 * region therefore backs the whole GPU+GMU index space, which is why the GMU's "gmu" and
 * "gmu_ao_blk_dec0" regs below are expressed as offsets into MMIO region 0 rather than as separate
 * regions. Only "gmu_pdc", which sits far away at 0xb280000 on hardware, needs its own region.
 */
static int add_gen7_gpu_fdt_node(SysBusDevice *sbdev, void *opaque)
{
    PlatformBusFDTData *data = opaque;
    PlatformBusDevice *pbus = data->pbus;
    void *fdt = data->fdt;
    const char *parent_node = data->pbus_node_name;
    char *nodename, *gmunode, *pwrnode, *lvlnode;
    /* reg_attr removed: the GPU node now emits four windows, built inline below */
    uint32_t gmu_reg[6];
    uint64_t mmio_base, pdc_base;
    int irq;

    mmio_base = platform_bus_get_mmio_addr(pbus, sbdev, 0);
    pdc_base  = platform_bus_get_mmio_addr(pbus, sbdev, 1);

    nodename = g_strdup_printf("%s/qcom,kgsl-3d0@%" PRIx64, parent_node, mmio_base);
    qemu_fdt_add_subnode(fdt, nodename);

    /*
     * Two compatibles, gen7-specific first. qemu_fdt_setprop_string writes one string, so the
     * stringlist is built by hand.
     */
    {
        static const char compat[] = "qcom,adreno-gpu-gen7-9-1\0qcom,kgsl-3d0";
        qemu_fdt_setprop(fdt, nodename, "compatible", compat, sizeof(compat));
    }

    /*
     * Four register windows, not one. The driver looks each up BY NAME and several of its accessors
     * do not NULL-check the result:
     *   - "rscc"    gen7_load_rsc_ucode() writes through rscc_virt unconditionally
     *   - "cx_misc" the cx_misc accessors WARN_ONCE on a missing mapping, which is fatal under
     *               panic_on_warn
     * Offsets are the device's own, expressed relative to the GPU base:
     *   kgsl_3d0_reg_memory  0x3d00000 +0x00000  0x40000
     *   cx_dbgc              0x3d61000 +0x61000  0x03000
     *   rscc                 0x3d50000 +0x50000  0x10000
     *   cx_misc              0x3d9e000 +0x9e000  0x02000
     * All four fall inside this device's single 1 MB MMIO region, so they are backed already; what
     * was missing was telling the driver they exist.
     */
    {
        uint32_t gpu_reg[8];

        gpu_reg[0] = cpu_to_be32(mmio_base);            /* kgsl_3d0_reg_memory */
        gpu_reg[1] = cpu_to_be32(0x40000);
        gpu_reg[2] = cpu_to_be32(mmio_base + 0x61000);  /* cx_dbgc */
        gpu_reg[3] = cpu_to_be32(0x3000);
        gpu_reg[4] = cpu_to_be32(mmio_base + 0x50000);  /* rscc */
        gpu_reg[5] = cpu_to_be32(0x10000);
        gpu_reg[6] = cpu_to_be32(mmio_base + 0x9e000);  /* cx_misc */
        gpu_reg[7] = cpu_to_be32(0x2000);
        qemu_fdt_setprop(fdt, nodename, "reg", gpu_reg, sizeof(gpu_reg));
    }
    {
        static const char rnames[] = "kgsl_3d0_reg_memory\0cx_dbgc\0rscc\0cx_misc";
        qemu_fdt_setprop(fdt, nodename, "reg-names", rnames, sizeof(rnames));
    }

    /* Adreno 750 v2, straight from the device's own DT. */
    qemu_fdt_setprop_cells(fdt, nodename, "qcom,chipid", 0x43051401);
    qemu_fdt_setprop_string(fdt, nodename, "qcom,gpu-model", "Adreno750v2");

    irq = platform_bus_get_irqn(pbus, sbdev, 0);
    if (irq >= 0) {
        qemu_fdt_setprop_cells(fdt, nodename, "interrupts",
                               0, irq + data->irq_start, 4);
        qemu_fdt_setprop_string(fdt, nodename, "interrupt-names", "kgsl_3d0_irq");
    }

    qemu_fdt_setprop_string(fdt, nodename, "qcom,qemu-gpu-emu", "true");

    /*
     * kgsl_bus_init() (kgsl_bus.c:166) REQUIRES a DDR bus level table and returns its error
     * straight out of probe when there is none. Copied verbatim from the device:
     *   qcom,bus-table-ddr  = <0x00 0x209a8e 0x2dc6c0 0x5caf6a 0x65ce03
     *                          0x7cb163 0xa3140c 0xbdf5c2 0xdbb3e5 0xfbc520>;
     *   qcom,bus-table-cnoc = <0x00 0x64>;
     * Ten entries, so the pwrlevel's bus-freq/min/max of 9 indexes the last one and passes
     * validate_pwrlevels().
     *
     * The companion "gpu_icc_path" interconnect is deliberately NOT provided: of_icc_get() failing
     * is only fatal when !gmu_core_scales_bandwidth(), and on a GMU part like gen7_9_x the GMU owns
     * bandwidth scaling, so the driver tolerates its absence. Emulating an interconnect provider
     * just to satisfy it would be work for nothing.
     */
    qemu_fdt_setprop_cells(fdt, nodename, "qcom,bus-table-ddr",
                           0x0, 0x209a8e, 0x2dc6c0, 0x5caf6a, 0x65ce03,
                           0x7cb163, 0xa3140c, 0xbdf5c2, 0xdbb3e5, 0xfbc520);
    qemu_fdt_setprop_cells(fdt, nodename, "qcom,bus-table-cnoc", 0x0, 0x64);

    /* adreno_of_get_pwrlevels() fails probe if there is no power level table. */
    pwrnode = g_strdup_printf("%s/qcom,gpu-pwrlevels", nodename);
    qemu_fdt_add_subnode(fdt, pwrnode);
    qemu_fdt_setprop_cells(fdt, pwrnode, "#address-cells", 1);
    qemu_fdt_setprop_cells(fdt, pwrnode, "#size-cells", 0);
    lvlnode = g_strdup_printf("%s/qcom,gpu-pwrlevel@0", pwrnode);
    qemu_fdt_add_subnode(fdt, lvlnode);
    qemu_fdt_setprop_cells(fdt, lvlnode, "reg", 0);
    /*
     * Property set and values taken from the device's own lowest power level:
     *   qcom,gpu-pwrlevel@0 { qcom,gpu-freq = <0x35d2afc0>; qcom,level = <0x180>;
     *                         qcom,bus-freq/min/max = <0x09>; qcom,acd-level = <0x882a5ffd>; }
     * adreno_of_get_pwrlevel() (adreno.c:643-697) treats gpu-freq, level and bus-freq as MANDATORY
     * and fails probe with -EINVAL if any is absent -- omitting qcom,level is what made the first
     * working bind still fail with "Unable to read qcom,level".
     */
    qemu_fdt_setprop_cells(fdt, lvlnode, "qcom,gpu-freq", 0x35d2afc0);
    qemu_fdt_setprop_cells(fdt, lvlnode, "qcom,level", 0x180);
    qemu_fdt_setprop_cells(fdt, lvlnode, "qcom,bus-freq", 9);
    qemu_fdt_setprop_cells(fdt, lvlnode, "qcom,bus-min", 9);
    qemu_fdt_setprop_cells(fdt, lvlnode, "qcom,bus-max", 9);
    qemu_fdt_setprop_cells(fdt, lvlnode, "qcom,acd-level", 0x882a5ffd);
    g_free(lvlnode);
    g_free(pwrnode);

    /*
     * The GMU is a SIBLING node, not a child of the GPU node.
     *
     * This matters and it is easy to get wrong. The shipped device tree puts qcom,gmu@3d69000 at
     * the same /soc level as qcom,kgsl-3d0@3d00000, and the reason is structural: Linux only
     * creates platform devices for children of a node that is itself a bus (simple-bus and
     * friends). A gmu node nested inside the GPU node gets no platform device at all, so
     * gen7_gmu_probe_dev() never runs, never calls component_add(), and adreno_bind() therefore
     * never fires -- adreno_probe() succeeds, kgsl-3d binds, and yet no /sys/class/kgsl device is
     * ever created. That failure is silent: the driver logs nothing.
     *
     * Emitting it as a sibling of the GPU under the platform bus gives it a real platform device.
     * Its register windows still point into this device's MMIO regions, so the accesses land in the
     * emulation regardless of where the node sits in the tree.
     */
    gmunode = g_strdup_printf("%s/qcom,gmu@%" PRIx64, parent_node, mmio_base + 0x69000);
    qemu_fdt_add_subnode(fdt, gmunode);
    qemu_fdt_setprop_string(fdt, gmunode, "compatible", "qcom,gen7-gmu");

    gmu_reg[0] = cpu_to_be32(mmio_base + 0x69000);  /* "gmu" */
    gmu_reg[1] = cpu_to_be32(0x37000);
    gmu_reg[2] = cpu_to_be32(pdc_base);             /* "gmu_pdc" */
    gmu_reg[3] = cpu_to_be32(0x10000);
    gmu_reg[4] = cpu_to_be32(mmio_base + 0x40000);  /* "gmu_ao_blk_dec0" */
    gmu_reg[5] = cpu_to_be32(0x10000);
    qemu_fdt_setprop(fdt, gmunode, "reg", gmu_reg, sizeof(gmu_reg));
    {
        static const char rnames[] = "gmu\0gmu_pdc\0gmu_ao_blk_dec0";
        qemu_fdt_setprop(fdt, gmunode, "reg-names", rnames, sizeof(rnames));
    }
    qemu_fdt_setprop_string(fdt, gmunode, "status", "ok");
    g_free(gmunode);

    qemu_fdt_setprop_string(fdt, nodename, "status", "ok");

    g_free(nodename);
    return 0;
}

/* list of supported dynamic sysbus bindings */
static const BindingEntry bindings[] = {
#ifdef CONFIG_TPM
    TYPE_BINDING(TYPE_TPM_TIS_SYSBUS, add_tpm_tis_fdt_node),
#endif
    /* No generic DT support for smmuv3 dev. Support added for arm virt only */
    TYPE_BINDING(TYPE_ARM_SMMUV3, no_fdt_node),
    TYPE_BINDING(TYPE_RAMFB_DEVICE, no_fdt_node),
    TYPE_BINDING(TYPE_UEFI_VARS_SYSBUS, add_uefi_vars_node),
    TYPE_BINDING("libafl-fuzz-device", no_fdt_node),
    TYPE_BINDING("a6xx-gpu", add_a6xx_gpu_fdt_node),
    TYPE_BINDING("gen7-gpu", add_gen7_gpu_fdt_node),
    TYPE_BINDING("", NULL), /* last element */
};

/* Generic Code */

/**
 * add_fdt_node - add the device tree node of a dynamic sysbus device
 *
 * @sbdev: handle to the sysbus device
 * @opaque: handle to the PlatformBusFDTData
 *
 * Checks the sysbus type belongs to the list of device types that
 * are dynamically instantiable and if so call the node creation
 * function.
 */
static void add_fdt_node(SysBusDevice *sbdev, void *opaque)
{
    int i, ret;

    for (i = 0; i < ARRAY_SIZE(bindings); i++) {
        const BindingEntry *iter = &bindings[i];

        if (type_match(sbdev, iter)) {
            if (!iter->match_fn || iter->match_fn(sbdev, iter)) {
                ret = iter->add_fn(sbdev, opaque);
                assert(!ret);
                return;
            }
        }
    }
    error_report("Device %s can not be dynamically instantiated",
                     qdev_fw_name(DEVICE(sbdev)));
    exit(1);
}

void platform_bus_add_all_fdt_nodes(void *fdt, const char *intc, hwaddr addr,
                                    hwaddr bus_size, int irq_start)
{
    const char platcomp[] = "qemu,platform\0simple-bus";
    PlatformBusDevice *pbus;
    DeviceState *dev;
    gchar *node;

    assert(fdt);

    node = g_strdup_printf("/platform-bus@%"PRIx64, addr);

    /* Create a /platform node that we can put all devices into */
    qemu_fdt_add_subnode(fdt, node);
    qemu_fdt_setprop(fdt, node, "compatible", platcomp, sizeof(platcomp));

    /* Our platform bus region is less than 32bits, so 1 cell is enough for
     * address and size
     */
    qemu_fdt_setprop_cells(fdt, node, "#size-cells", 1);
    qemu_fdt_setprop_cells(fdt, node, "#address-cells", 1);
    qemu_fdt_setprop_cells(fdt, node, "ranges", 0, addr >> 32, addr, bus_size);

    qemu_fdt_setprop_phandle(fdt, node, "interrupt-parent", intc);

    dev = qdev_find_recursive(sysbus_get_default(), TYPE_PLATFORM_BUS_DEVICE);
    pbus = PLATFORM_BUS_DEVICE(dev);

    PlatformBusFDTData data = {
        .fdt = fdt,
        .irq_start = irq_start,
        .pbus_node_name = node,
        .pbus = pbus,
    };

    /* Loop through all dynamic sysbus devices and create their node */
    foreach_dynamic_sysbus_device(add_fdt_node, &data);

    g_free(node);
}
