/*
 * Qualcomm WiFi PCI Fuzz Device for LibAFL QEMU System-Mode Fuzzing
 *
 * Emulates a Qualcomm WiFi PCI device (WCN6856/QCA6390) with:
 *   - MHI/BHI handshake state machine (deterministic boot)
 *   - Copy Engine (CE) ring tracking and DMA payload injection
 *   - Fuzz-mode MMIO reads from LibAFL FIFO
 *   - MSI-X interrupt generation
 *
 * Part of the HARVESTER project (hunter-seeker fuzzer).
 *
 * Copyright (c) 2026 HARVESTER Authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef HW_QUALCOMM_WIFI_FUZZ_H
#define HW_QUALCOMM_WIFI_FUZZ_H

#include "hw/pci/pci_device.h"
#include "hw/pci/msix.h"
#include "qom/object.h"

#define TYPE_QUALCOMM_WIFI_FUZZ "qualcomm-wifi-fuzz"
typedef struct QualcommWifiFuzzState QualcommWifiFuzzState;
DECLARE_INSTANCE_CHECKER(QualcommWifiFuzzState, QWF,
                         TYPE_QUALCOMM_WIFI_FUZZ)

/* ── Limits ─────────────────────────────────────────────────────────── */

#define QWF_MAX_CE_RINGS        12
#define QWF_MAX_MSI_VECTORS     32
#define QWF_MAX_FUZZ_INPUT      (64 * 1024)  /* 64 KiB max fuzz input */
#define QWF_POLLING_THRESHOLD   1000         /* consecutive reads → hang */

/* ── MHI State Machine ──────────────────────────────────────────────── */

typedef enum {
    MHI_STATE_RESET   = 0x0,
    MHI_STATE_READY   = 0x1,
    MHI_STATE_M0      = 0x2,
    MHI_STATE_M1      = 0x3,
    MHI_STATE_M2      = 0x4,
    MHI_STATE_M3      = 0x5,
    MHI_STATE_SYS_ERR = 0xFF,
} MhiState;

typedef enum {
    MHI_EE_PBL   = 0x0,   /* Primary Boot Loader */
    MHI_EE_SBL   = 0x1,   /* Secondary Boot Loader */
    MHI_EE_AMSS  = 0x2,   /* Application Modem Subsystem (firmware) */
    MHI_EE_WFW   = 0x3,   /* WiFi firmware */
} MhiExecEnv;

/* ── MHI Register Offsets (BAR0) ────────────────────────────────────── */

#define MHI_REG_MHIREGLEN   0x00
#define MHI_REG_MHIVER      0x08
#define MHI_REG_MHICFG      0x10
#define MHI_REG_CHDBOFF     0x18
#define MHI_REG_ERDBOFF     0x20
#define MHI_REG_BHIOFF      0x28
#define MHI_REG_BHIEOFF     0x2C
#define MHI_REG_DEBUGOFF    0x30
#define MHI_REG_MHICTRL     0x38
#define MHI_REG_MHISTATUS   0x48
#define MHI_REG_CCABAP_LO   0x58
#define MHI_REG_CCABAP_HI   0x5C
#define MHI_REG_ECABAP_LO   0x60
#define MHI_REG_ECABAP_HI   0x64
#define MHI_REG_CRCBAP_LO   0x68
#define MHI_REG_CRCBAP_HI   0x6C

/* MHI control commands (written to MHICTRL) */
#define MHI_CTRL_RESET      0x1
#define MHI_CTRL_START      0x2

/* ── BHI Register Offsets (relative to BHIOFF) ──────────────────────── */

#define BHI_REG_EXECENV     0x28
#define BHI_REG_STATUS      0x2C

/* ── BHIe Register Offsets (relative to BHIEOFF) ────────────────────── */

#define BHIE_REG_TXVECDB     0x18  /* Firmware download doorbell */
#define BHIE_REG_TXVECSTATUS 0x30  /* Firmware download status */
#define BHIE_TXVECSTATUS_COMPLETE 0x02

/* ── CE Ring Register Offsets (BAR2, 0x4000 stride per CE) ──────────── */

#define CE_STRIDE               0x4000

#define CE_REG_SRC_RING_BASE_LSB    0x00
#define CE_REG_SRC_RING_BASE_MSB    0x04
#define CE_REG_SRC_RING_SIZE        0x08
#define CE_REG_SRC_RING_HP          0x0C  /* Head pointer */
#define CE_REG_SRC_RING_TP          0x10  /* Tail pointer */

#define CE_REG_DST_RING_BASE_LSB    0x100
#define CE_REG_DST_RING_BASE_MSB    0x104
#define CE_REG_DST_RING_SIZE        0x108
#define CE_REG_DST_RING_HP          0x10C
#define CE_REG_DST_RING_TP          0x110

#define CE_REG_DST_STATUS_BASE_LSB  0x200
#define CE_REG_DST_STATUS_BASE_MSB  0x204
#define CE_REG_DST_STATUS_SIZE      0x208
#define CE_REG_DST_STATUS_HP        0x20C
#define CE_REG_DST_STATUS_TP        0x210

/* ── CE Ring State ──────────────────────────────────────────────────── */

typedef struct CeRingState {
    /* Source ring (host → device) */
    uint64_t src_base;
    uint32_t src_size;
    uint32_t src_hp;
    uint32_t src_tp;

    /* Destination ring (device → host, DMA injection target) */
    uint64_t dst_base;
    uint32_t dst_size;
    uint32_t dst_hp;
    uint32_t dst_tp;

    /* Destination status ring */
    uint64_t dst_status_base;
    uint32_t dst_status_size;
    uint32_t dst_status_hp;
    uint32_t dst_status_tp;

    bool configured;
} CeRingState;

/* ── Device State ───────────────────────────────────────────────────── */

struct QualcommWifiFuzzState {
    PCIDevice parent_obj;

    /* BAR memory regions */
    MemoryRegion bar0;   /* MHI/BHI registers */
    MemoryRegion bar2;   /* CE ring registers */

    /* ── Configurable properties ── */
    uint32_t device_id;
    uint32_t bar0_size;
    uint32_t bar2_size;
    uint32_t ce_count;
    uint32_t msi_vectors;
    bool firmware_handshake;

    /* ── MHI/BHI handshake state ── */
    MhiState mhi_state;
    MhiExecEnv exec_env;
    bool firmware_downloaded;
    bool handshake_complete;
    bool wmi_ready_sent;
    bool wmi_service_ready_sent;

    /* Context array base addresses (set by guest) */
    uint64_t ccabap;     /* Channel Context Array Base Address */
    uint64_t ecabap;     /* Event Context Array Base Address */
    uint64_t crcbap;     /* Command Ring Context Base Address */

    /* BHI/BHIe base offsets (relative to BAR0) */
    uint32_t bhi_base;
    uint32_t bhie_base;

    /* Handshake retry timer */
    QEMUTimer retry_timer;
    uint32_t retry_count;

    /* ── CE ring tracking ── */
    CeRingState ce_rings[QWF_MAX_CE_RINGS];

    /* ── Fuzz mode state ── */
    bool fuzz_mode;
    uint8_t *fuzz_input;
    uint32_t fuzz_input_len;
    uint32_t fuzz_read_pos;

    /* ── Polling loop detection ── */
    uint64_t last_read_addr;
    uint32_t consecutive_reads;
    bool hang_detected;
};

/* ── FFI Functions (called from hunter-seeker Rust harness) ─────────── */

/**
 * Set fuzz input buffer for the current iteration.
 * Resets fuzz_read_pos to 0.
 */
void qwf_set_fuzz_input(uint8_t *data, uint32_t len);

/**
 * Reset fuzz state to post-handshake defaults.
 * Preserves CE ring configurations.
 */
void qwf_reset_fuzz_state(void);

/**
 * Inject a DMA payload into a CE destination ring.
 * Reads SRNG descriptor from guest RAM, writes payload to buffer address.
 * Returns 0 on success, -1 on error.
 */
int qwf_inject_ce_payload(uint32_t ce_index, const uint8_t *data,
                           uint32_t len);

/**
 * Check if MHI/WMI handshake has completed.
 */
bool qwf_handshake_complete(void);

/**
 * Check if a polling loop hang has been detected.
 */
bool qwf_hang_detected(void);

/**
 * Force the device into fuzz mode (skip handshake).
 */
void qwf_force_fuzz_mode(void);

#endif /* HW_QUALCOMM_WIFI_FUZZ_H */
