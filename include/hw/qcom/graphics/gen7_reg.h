/*
 * Adreno gen7 register offsets needed by the QEMU gen7 GPU shim.
 *
 * PROVENANCE: every value below is copied verbatim from the driver's own header,
 *   /home/tobi/workspace/graphics-kernel/gen7_reg.h
 * on branch aurora-kgsl (GRAPHICS.LA.14.0.r7-01000-lanai.0). This file is a SUBSET: it carries only
 * the registers the shim actually handles, so that a reader can see the whole emulated surface in
 * one screen. It was generated mechanically rather than transcribed, because a mistyped offset here
 * would present as a mysterious boot hang in the guest.
 *
 * Offsets are DWORD indices, matching how the driver's kgsl_regmap addresses them; the MMIO handler
 * converts a byte address with (addr >> 2).
 *
 * Note for anyone comparing against a6xx_reg.h: the GMU/HFI/interrupt/RSCC block is at IDENTICAL
 * offsets between a6xx and gen7, including all six registers the driver polls during boot. gen7
 * differs mainly by removing SPTPRAC (a6xx's GX power block) and renaming its status register to
 * GEN7_GMU_GFX_PWR_CLK_STATUS at the same offset 0x1f8d0.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef HW_QCOM_GRAPHICS_GEN7_REG_H
#define HW_QCOM_GRAPHICS_GEN7_REG_H


/* ---- GMU CM3 (firmware core) — ITCM/DTCM are where the kernel writes GMU firmware ---- */
#define GEN7_GMU_CM3_SYSRESET                        0x1f800
#define GEN7_GMU_CM3_BOOT_CONFIG                     0x1f801
#define GEN7_GMU_CM3_FW_INIT_RESULT                  0x1f81c
#define GEN7_GMU_CM3_ITCM_START                      0x1b400
#define GEN7_GMU_CM3_DTCM_START                      0x1c400
#define GEN7_GMU_CM3_CFG                             0x1f82d

/* ---- HFI — the host/GMU message channel. CTRL_STATUS is polled during init. ---- */
#define GEN7_GMU_HFI_CTRL_STATUS                     0x1f980
#define GEN7_GMU_HFI_CTRL_INIT                       0x1f986
#define GEN7_GMU_HFI_QTBL_INFO                       0x1f984
#define GEN7_GMU_HFI_QTBL_ADDR                       0x1f985

/* ---- Interrupts — GMU2HOST_INTR_INFO is polled; HOST2GMU_INTR_SET drives HFI + OOB ---- */
#define GEN7_GMU_GMU2HOST_INTR_INFO                  0x1f992
#define GEN7_GMU_GMU2HOST_INTR_CLR                   0x1f991
#define GEN7_GMU_GMU2HOST_INTR_MASK                  0x1f993
#define GEN7_GMU_HOST2GMU_INTR_SET                   0x1f994
#define GEN7_GMU_HOST2GMU_INTR_CLR                   0x1f995
#define GEN7_GMU_HOST2GMU_INTR_RAW_INFO              0x1f996
#define GEN7_GMU_AO_HOST_INTERRUPT_MASK              0x23b06
#define GEN7_GMU_AO_HOST_INTERRUPT_STATUS            0x23b05
#define GEN7_GMU_AO_HOST_INTERRUPT_CLR               0x23b04

/* ---- RSCC / always-on block — CONTROL_ACK and CX_BUSY_STATUS are polled ---- */
#define GEN7_GMU_RSCC_CONTROL_REQ                    0x23b07
#define GEN7_GMU_RSCC_CONTROL_ACK                    0x23b08
#define GEN7_GPU_GMU_AO_GPU_CX_BUSY_STATUS           0x23b0c
#define GEN7_GPU_GMU_AO_GPU_CX_BUSY_MASK             0x23b0e
#define GEN7_GMU_AO_AHB_FENCE_CTRL                   0x23b10
#define GEN7_GMU_AHB_FENCE_STATUS                    0x23b13
#define GEN7_GMU_AHB_FENCE_STATUS_CLR                0x23b14

/* ---- Power state — RPMH_POWER_STATE is polled; GFX_PWR_CLK_STATUS is gen7's rename of a6xx SPTPRAC ---- */
#define GEN7_GPU_GMU_CX_GMU_RPMH_POWER_STATE         0x1f8ec
#define GEN7_GMU_GFX_PWR_CLK_STATUS                  0x1f8d0
#define GEN7_GMU_PWR_COL_INTER_FRAME_CTRL            0x1f8c0
#define GEN7_GMU_PWR_COL_INTER_FRAME_HYST            0x1f8c1
#define GEN7_GMU_GMU_PWR_COL_KEEPALIVE               0x1f8c3

/* ---- DCVS / boot options ---- */
#define GEN7_GMU_BOOT_SLUMBER_OPTION                 0x1cbf8
#define GEN7_GMU_GX_VOTE_IDX                         0x1cbf9
#define GEN7_GMU_MX_VOTE_IDX                         0x1cbfa
#define GEN7_GMU_DCVS_ACK_OPTION                     0x1cbfc
#define GEN7_GMU_DCVS_PERF_SETTING                   0x1cbfd
#define GEN7_GMU_DCVS_BW_SETTING                     0x1cbfe

/* ---- General-purpose scratch registers used to pass state to the GMU firmware ---- */
#define GEN7_GMU_GENERAL_0                           0x1f9c5
#define GEN7_GMU_GENERAL_1                           0x1f9c6
#define GEN7_GMU_GENERAL_6                           0x1f9cb
#define GEN7_GMU_GENERAL_7                           0x1f9cc
#define GEN7_GMU_GENERAL_8                           0x1f9cd
#define GEN7_GMU_GENERAL_9                           0x1f9ce
#define GEN7_GMU_GENERAL_10                          0x1f9cf
#define GEN7_GMU_GENERAL_11                          0x1f9d0

/* ---- RBBM — the GPU core block ---- */
#define GEN7_RBBM_STATUS                             0x00210
#define GEN7_RBBM_STATUS3                            0x00213
#define GEN7_RBBM_INT_0_STATUS                       0x00201
#define GEN7_RBBM_INT_0_MASK                         0x00038
#define GEN7_RBBM_INT_2_MASK                         0x0003a
#define GEN7_RBBM_INT_CLEAR_CMD                      0x00037
#define GEN7_RBBM_SW_RESET_CMD                       0x00043
#define GEN7_RBBM_GBIF_HALT                          0x00016
#define GEN7_RBBM_GBIF_HALT_ACK                      0x00017
#define GEN7_RBBM_CLOCK_CNTL                         0x000ae

/* ---- GBIF — bus interface ---- */
#define GEN7_GBIF_HALT                               0x03c45
#define GEN7_GBIF_HALT_ACK                           0x03c46

/* ---- CP — command processor; status only, we never execute commands ---- */
#define GEN7_CP_RB_RPTR                              0x00806
#define GEN7_CP_HW_FAULT                             0x00821
#define GEN7_CP_INTERRUPT_STATUS                     0x00823
#define GEN7_CP_CP2GMU_STATUS                        0x00812
#define GEN7_CP_STATUS_1                             0x00825

/* ---- Values, not offsets ---- */

/* chipid of the aurora part, read straight out of the shipped device tree:
 *   qcom,kgsl-3d0@3d00000 { qcom,chipid = <0x43051401>; qcom,gpu-model = "Adreno750v2";
 *                           compatible = "qcom,adreno-gpu-gen7-9-1", "qcom,kgsl-3d0"; }
 */
#define GEN7_CHIPID_ADRENO_750          0x43051401

/* CM3_FW_INIT_RESULT value the driver waits for once reset is deasserted. */
#define GEN7_GMU_FW_INIT_DONE           BIT(8)

/* GEN7_GPU_GMU_CX_GMU_RPMH_POWER_STATE values (see gen7_gmu_power_config). */
#define GEN7_GPU_HW_ACTIVE              0x0
#define GEN7_GPU_HW_IFPC                0x3

/* GFX_PWR_CLK_STATUS bits. Both clear means powered and clocked. */
#define GEN7_GX_GDSC_POWER_OFF          BIT(0)
#define GEN7_GX_CLK_OFF                 BIT(1)

/*
 * Out-of-band request encoding. Identical to a6xx (and to what the a6xx shim implements):
 *   set   = BIT(30 - req * 2)
 *   check = BIT(31 - req)
 * See gen7_gmu_oob_set(), adreno_gen7_gmu.c:621.
 */
#define GEN7_OOB_SET_MASK(req)          (1u << (30 - (req) * 2))
#define GEN7_OOB_CHECK_MASK(req)        (1u << (31 - (req)))
#define GEN7_OOB_GPU                    0
#define GEN7_OOB_PERFCNTR               1

/*
 * GMU firmware version, reported from a fixed offset in the DTCM.
 * gen7_gmu_load_gmu_version_info() (adreno_gen7_gmu.c:885) reads
 *   GEN7_GMU_CM3_DTCM_START + 0xff8 .. + 0xffc
 * and rejects the firmware if ver.core < gpucore->gmu_fw_version. The aurora part
 * (adreno_gpu_core_gen7_9_0/9_1) sets no gmu_fw_version, so the gate is 0 and any value passes;
 * a plausible version is still reported rather than zero, so the driver logs something sane.
 */
#define GEN7_GMU_VERSION_CORE_OFFSET    0xff8
#define GEN7_GMU_VERSION_HFI_OFFSET     0xffc
#define GEN7_GMU_VERSION_CORE_VALUE     0x40000000  /* GMU_VERSION(4, 0, 0) */
#define GEN7_GMU_VERSION_HFI_VALUE      0x20000000  /* HFI v2.0 */

#endif /* HW_QCOM_GRAPHICS_GEN7_REG_H */
