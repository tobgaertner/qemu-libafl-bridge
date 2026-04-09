/*
 * Adreno A6xx (Adreno 650 / SM8250) Register Offsets for QEMU GPU Emulation
 *
 * Sourced from Quest 2 kernel 4.19:
 *   drivers/gpu/msm/a6xx_reg.h
 *   drivers/gpu/msm/adreno_a6xx_gmu.c
 *   drivers/gpu/msm/adreno_a6xx.c
 *
 * All offsets are DWORD-indexed (addr >> 2 from byte address).
 *
 * Copyright (c) 2026 - Security Research
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef QEMU_A6XX_REG_H
#define QEMU_A6XX_REG_H

/* ===== GPU Core Registers (relative to GPU base) ===== */

/* RBBM - GPU core control */
#define A6XX_RBBM_GBIF_CLIENT_QOS_CNTL     0x011   /* a6xx_reg.h */
#define A6XX_RBBM_GBIF_HALT                0x016   /* a6xx_reg.h */
#define A6XX_RBBM_GBIF_HALT_ACK            0x017   /* a6xx_reg.h */
#define A6XX_RBBM_GPR0_CNTL                0x018   /* a6xx_reg.h */
#define A6XX_RBBM_INT_CLEAR_CMD            0x037   /* a6xx_reg.h */
#define A6XX_RBBM_INT_2_MASK               0x03A   /* a6xx_reg.h */
#define A6XX_RBBM_SW_RESET_CMD             0x043   /* a6xx_reg.h */
#define A6XX_RBBM_BLOCK_SW_RESET_CMD       0x045   /* a6xx_reg.h */
#define A6XX_RBBM_BLOCK_SW_RESET_CMD2      0x046   /* a6xx_reg.h */
#define A6XX_RBBM_BLOCK_GX_RETENTION_CNTL  0x050   /* a6xx_reg.h */
#define A6XX_RBBM_CLOCK_CNTL               0x0AE   /* a6xx_reg.h */
#define A6XX_RBBM_CLOCK_CNTL_GMU_GX        0x118   /* a6xx_reg.h */
#define A6XX_RBBM_INT_0_STATUS             0x201   /* a6xx_reg.h */
#define A6XX_RBBM_INT_0_MASK               0x038   /* a6xx_reg.h:447 */
#define A6XX_RBBM_STATUS                   0x210   /* a6xx_reg.h */
#define A6XX_RBBM_STATUS3                  0x213   /* a6xx_reg.h */
#define A6XX_RBBM_VBIF_GX_RESET_STATUS     0x215   /* a6xx_reg.h */
#define A6XX_RBBM_PERFCTR_CNTL             0x500   /* a6xx_reg.h */

/* CP - Command Processor */
#define A6XX_CP_RB_BASE                    0x800   /* a6xx_reg.h */
#define A6XX_CP_RB_BASE_HI                 0x801   /* a6xx_reg.h */
#define A6XX_CP_RB_CNTL                    0x802   /* a6xx_reg.h */
#define A6XX_CP_RB_RPTR_ADDR_LO            0x804   /* a6xx_reg.h */
#define A6XX_CP_RB_RPTR_ADDR_HI            0x805   /* a6xx_reg.h */
#define A6XX_CP_RB_RPTR                    0x806   /* a6xx_reg.h */
#define A6XX_CP_RB_WPTR                    0x807   /* a6xx_reg.h */
#define A6XX_CP_SQE_CNTL                   0x808   /* a6xx_reg.h */
#define A6XX_CP_CP2GMU_STATUS              0x812   /* a6xx_reg.h */
#define A6XX_CP_HW_FAULT                   0x821   /* a6xx_reg.h */
#define A6XX_CP_INTERRUPT_STATUS           0x823   /* a6xx_reg.h */
#define A6XX_CP_PROTECT_STATUS             0x824   /* a6xx_reg.h */
#define A6XX_CP_MISC_CNTL                  0x840   /* a6xx_reg.h */
#define A6XX_CP_CHICKEN_DBG                0x841   /* a6xx_reg.h */
#define A6XX_CP_ADDR_MODE_CNTL             0x842   /* a6xx_reg.h */
#define A6XX_CP_DBG_ECO_CNTL              0x843   /* a6xx_reg.h */
#define A6XX_CP_PROTECT_CNTL               0x84F   /* a6xx_reg.h */
#define A6XX_CP_PROTECT_REG                0x850   /* a6xx_reg.h */
#define A6XX_CP_CONTEXT_SWITCH_CNTL        0x8A0   /* a6xx_reg.h */
#define A6XX_CP_ROQ_THRESHOLDS_1           0x8C1   /* a6xx_reg.h */
#define A6XX_CP_ROQ_THRESHOLDS_2           0x8C2   /* a6xx_reg.h */
#define A6XX_CP_MEM_POOL_SIZE              0x8C3   /* a6xx_reg.h */

/* Security */
#define A6XX_RBBM_SECVID_TSB_TRUSTED_BASE_LO  0xF800  /* a6xx_reg.h */
#define A6XX_RBBM_SECVID_TSB_TRUSTED_BASE_HI  0xF801  /* a6xx_reg.h */
#define A6XX_RBBM_SECVID_TSB_TRUSTED_SIZE      0xF802  /* a6xx_reg.h */
#define A6XX_RBBM_SECVID_TSB_CNTL              0xF803  /* a6xx_reg.h */

/* VBIF/GBIF - Bus Interface */
#define A6XX_VBIF_VERSION                  0x3000  /* a6xx_reg.h */
#define A6XX_GBIF_SCACHE_CNTL1             0x3C02  /* a6xx_reg.h */
#define A6XX_GBIF_QSB_SIDE0               0x3C03  /* a6xx_reg.h */
#define A6XX_GBIF_HALT                     0x3C45  /* a6xx_reg.h */
#define A6XX_GBIF_HALT_ACK                 0x3C46  /* a6xx_reg.h */

/* ===== GMU CX Registers ===== */

/* CM3 Core */
#define A6XX_GMU_CM3_SYSRESET              0x1F800 /* a6xx_reg.h */
#define A6XX_GMU_CM3_BOOT_CONFIG           0x1F801 /* a6xx_reg.h */
#define A6XX_GMU_CX_GMU_WFI_CONFIG        0x1F802 /* a6xx_reg.h */
#define A6XX_GMU_CX_GMU_WDOG_CTRL         0x1F813 /* a6xx_reg.h */
#define A6XX_GMU_CM3_FW_INIT_RESULT        0x1F81C /* a6xx_reg.h */
#define A6XX_GMU_CM3_CFG                   0x1F82D /* a6xx_reg.h */
#define A6XX_GMU_CX_GMU_POWER_COUNTER_ENABLE 0x1F840 /* a6xx_reg.h */

/* Power Control */
#define A6XX_GMU_PWR_COL_INTER_FRAME_CTRL  0x1F8C0 /* a6xx_reg.h */
#define A6XX_GMU_PWR_COL_INTER_FRAME_HYST  0x1F8C1 /* a6xx_reg.h */
#define A6XX_GMU_PWR_COL_SPTPRAC_HYST      0x1F8C2 /* a6xx_reg.h */
#define A6XX_GMU_GMU_PWR_COL_KEEPALIVE     0x1F8C3 /* a6xx_reg.h */
#define A6XX_GMU_SPTPRAC_PWR_CLK_STATUS    0x1F8D0 /* a6xx_reg.h */
#define A6XX_GMU_GPU_NAP_CTRL              0x1F8E4 /* a6xx_reg.h */
#define A6XX_GMU_RPMH_CTRL                 0x1F8E8 /* a6xx_reg.h */
#define A6XX_GMU_RPMH_HYST_CTRL            0x1F8E9 /* a6xx_reg.h */
#define A6XX_GPU_GMU_CX_GMU_RPMH_POWER_STATE 0x1F8EC /* a6xx_reg.h */
#define A6XX_GPU_GMU_CX_GMU_CX_FAL_INTF   0x1F8F0 /* a6xx_reg.h */

/* HFI - Host Firmware Interface */
#define A6XX_GMU_HFI_CTRL_STATUS           0x1F980 /* a6xx_reg.h */
#define A6XX_GMU_HFI_VERSION_INFO          0x1F981 /* a6xx_reg.h */
#define A6XX_GMU_HFI_SFR_ADDR             0x1F982 /* a6xx_reg.h */
#define A6XX_GMU_HFI_MMAP_ADDR            0x1F983 /* a6xx_reg.h */
#define A6XX_GMU_HFI_QTBL_INFO            0x1F984 /* a6xx_reg.h */
#define A6XX_GMU_HFI_QTBL_ADDR            0x1F985 /* a6xx_reg.h */
#define A6XX_GMU_HFI_CTRL_INIT            0x1F986 /* a6xx_reg.h */

/* GMU Interrupts */
#define A6XX_GMU_GMU2HOST_INTR_SET         0x1F990 /* a6xx_reg.h */
#define A6XX_GMU_GMU2HOST_INTR_CLR         0x1F991 /* a6xx_reg.h */
#define A6XX_GMU_GMU2HOST_INTR_INFO        0x1F992 /* a6xx_reg.h */
#define A6XX_GMU_GMU2HOST_INTR_MASK        0x1F993 /* a6xx_reg.h */
#define A6XX_GMU_HOST2GMU_INTR_SET         0x1F994 /* a6xx_reg.h */
#define A6XX_GMU_HOST2GMU_INTR_CLR         0x1F995 /* a6xx_reg.h */
#define A6XX_GMU_HOST2GMU_INTR_RAW_INFO    0x1F996 /* a6xx_reg.h */

/* GMU General Purpose Registers */
#define A6XX_GMU_GENERAL_0                 0x1F9C5 /* a6xx_reg.h - stores chipid */
#define A6XX_GMU_GENERAL_1                 0x1F9C6 /* a6xx_reg.h */
#define A6XX_GMU_GENERAL_6                 0x1F9CB /* a6xx_reg.h */
#define A6XX_GMU_GENERAL_7                 0x1F9CC /* a6xx_reg.h - GMU FW version */

/* ===== GMU AO (Always-On) Registers ===== */
#define A6XX_GMU_AO_INTERRUPT_EN           0x23B03 /* a6xx_reg.h */
#define A6XX_GMU_AO_HOST_INTERRUPT_CLR     0x23B04 /* a6xx_reg.h */
#define A6XX_GMU_AO_HOST_INTERRUPT_STATUS  0x23B05 /* a6xx_reg.h */
#define A6XX_GMU_AO_HOST_INTERRUPT_MASK    0x23B06 /* a6xx_reg.h */
#define A6XX_GMU_RSCC_CONTROL_REQ          0x23B07 /* a6xx_reg.h */
#define A6XX_GMU_RSCC_CONTROL_ACK          0x23B08 /* a6xx_reg.h */
#define A6XX_GPU_GMU_AO_GMU_CGC_MODE_CNTL  0x23B09 /* a6xx_reg.h */
#define A6XX_GPU_GMU_AO_GMU_CGC_DELAY_CNTL 0x23B0A /* a6xx_reg.h */
#define A6XX_GPU_GMU_AO_GMU_CGC_HYST_CNTL  0x23B0B /* a6xx_reg.h */
#define A6XX_GPU_GMU_AO_GPU_CX_BUSY_STATUS 0x23B0C /* a6xx_reg.h */
#define A6XX_GPU_GMU_AO_GPU_CX_BUSY_STATUS2 0x23B0D /* a6xx_reg.h */
#define A6XX_GPU_GMU_AO_GPU_CX_BUSY_MASK  0x23B0E /* a6xx_reg.h */
#define A6XX_GMU_AO_AHB_FENCE_CTRL        0x23B10 /* a6xx_reg.h */
#define A6XX_GMU_AHB_FENCE_RANGE_0         0x23B11 /* a6xx_reg.h */
#define A6XX_GMU_AHB_FENCE_RANGE_1         0x23B12 /* a6xx_reg.h */
#define A6XX_GMU_AHB_FENCE_STATUS          0x23B13 /* a6xx_reg.h */
#define A6XX_GMU_AHB_FENCE_STATUS_CLR      0x23B14 /* a6xx_reg.h */
#define A6XX_GMU_RBBM_INT_UNMASKED_STATUS  0x23B15 /* a6xx_reg.h */
#define A6XX_GMU_AO_SPARE_CNTL            0x23B16 /* a6xx_reg.h */

/* ===== GPU CC (Clock Controller) Registers ===== */
#define A6XX_GPU_CC_GX_GDSCR               0x24403 /* a6xx_reg.h */
#define A6XX_GPU_CC_CX_GDSCR               0x2441B /* a6xx_reg.h */
#define A6XX_GPU_CC_GX_DOMAIN_MISC         0x24542 /* a6xx_reg.h */

/* ===== GX SPTPRAC Registers (in GX domain) ===== */
#define A6XX_GPU_GMU_GX_SPTPRAC_CLOCK_CONTROL 0x1A880 /* a6xx_reg.h */
#define A6XX_GMU_GX_SPTPRAC_POWER_CONTROL  0x1A881 /* a6xx_reg.h */

/* ===== GMU Misc (DCVS, boot options) ===== */
#define A6XX_GMU_NMI_CONTROL_STATUS        0x1CBF0 /* a6xx_reg.h */
#define A6XX_GMU_BOOT_SLUMBER_OPTION       0x1CBF8 /* a6xx_reg.h */
#define A6XX_GMU_GX_VOTE_IDX              0x1CBF9 /* a6xx_reg.h */
#define A6XX_GMU_MX_VOTE_IDX              0x1CBFA /* a6xx_reg.h */
#define A6XX_GMU_DCVS_ACK_OPTION           0x1CBFC /* a6xx_reg.h */
#define A6XX_GMU_DCVS_PERF_SETTING         0x1CBFD /* a6xx_reg.h */
#define A6XX_GMU_DCVS_BW_SETTING           0x1CBFE /* a6xx_reg.h */
#define A6XX_GMU_DCVS_RETURN               0x1CBFF /* a6xx_reg.h */

/* ===== RSCC (Resource State Coordination) ===== */
#define A6XX_RSCC_OFFSET_LEGACY            0x23400 /* adreno_a6xx_gmu.c */

/* ===== Constants ===== */

/* Adreno 650 chip ID */
#define A6XX_CHIPID_A650                   0x06050001

/* SPTPRAC power/clock status bits (a6xx_reg.h) */
#define A6XX_SPTPRAC_POWER_ON              BIT(2)
#define A6XX_SPTPRAC_CLOCK_ON              BIT(3)
/* SPTPRAC status: BIT(3)=POWERON, BIT(2) clear=not poweroff, BIT(4) clear=not clockoff
 * BIT(27-29) = additional status bits. Must have BIT(3) set for sptprac_enable() poll. */
#define A6XX_SPTPRAC_STATUS_ON             (0x38000008) /* power + clock active, BIT(3) set */

/* GDSC status */
#define A6XX_GDSCR_ENABLED                 BIT(31) /* 0x80000000 */

/* GPU power states */
#define A6XX_GPU_HW_ACTIVE                 0x00
#define A6XX_GPU_HW_IFPC                   0x03
#define A6XX_GPU_HW_MINBW                  0x06
#define A6XX_GPU_HW_SLUMBER                0x0F

/* OOB (Out-Of-Band) request encoding for A650 */
#define A6XX_OOB_BOOT_SLUMBER              6
#define A6XX_OOB_DCVS                      7
#define A6XX_OOB_GPU                       0
#define A6XX_OOB_PERFCNTR                  1

#define A6XX_OOB_SET_MASK(req)             (1U << (30 - (req) * 2))
#define A6XX_OOB_CHECK_MASK(req)           (1U << (31 - (req)))

/* HFI message types (kernel 4.19, GMU v2) */
#define A6XX_HFI_MSG_CMD                   0
#define A6XX_HFI_MSG_ACK                   1   /* v2 ACK type */

/* GMU firmware init result */
#define A6XX_GMU_FW_INIT_DONE              BIT(8)

#endif /* QEMU_A6XX_REG_H */
