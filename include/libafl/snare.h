/*
 * SNARE — Split-page N-byte Access Race Exposer
 *
 * Type definitions and function declarations for the SNARE page-fault
 * state machine.  This header is self-contained (no QEMU includes) so
 * that it can be compiled in standalone test harnesses and consumed by
 * the Rust FFI layer in hunter-seeker.
 *
 * Created:      2026-03-24
 * Last Updated: 2026-03-24
 */

#ifndef LIBAFL_SNARE_H
#define LIBAFL_SNARE_H

#include <stdint.h>
#include <stdbool.h>

/* ---- Phase Enum -------------------------------------------------------- */

/*
 * SNARE state-machine phases.
 *
 * IDLE    — No active trap; normal guest execution.
 * ARMED   — Payload injected, Page 2 permissions stripped.
 * TRAPPED — Page 2 fault from target thread; vCPU frozen.
 * RESUMED — Mutation complete, permissions restored, resuming.
 */
typedef enum {
    SNARE_IDLE    = 0,
    SNARE_ARMED   = 1,
    SNARE_TRAPPED = 2,
    SNARE_RESUMED = 3,
} SnarePhase;

/* ---- Fault Result Enum ------------------------------------------------- */

/*
 * Return value from snare_handle_page_fault() indicating what action
 * the caller (QEMU integration layer) should take.
 *
 * Defense-in-depth guardrail chain (R4):
 *   NOT_OURS      — Not a Page 2 fault or not ARMED; caller handles normally.
 *   STEP_THROUGH  — Non-target CR3: caller restores perms, steps the
 *                    faulting instruction, re-strips perms (R4-AC1).
 *   SKIP_PREFETCH — Prefetch instruction: caller advances PC past it (R4-AC2).
 *   TRAPPED       — Real load from target: vCPU frozen, yield to
 *                    DoubleFetchMutator (R2-AC2, R2-AC3).
 */
typedef enum {
    SNARE_FAULT_NOT_OURS     = 0,
    SNARE_FAULT_STEP_THROUGH = 1,
    SNARE_FAULT_SKIP_PREFETCH = 2,
    SNARE_FAULT_TRAPPED      = 3,
} SnareFaultResult;

/* Warning threshold for non-target faults per iteration (R4-AC4). */
#define SNARE_NON_TARGET_WARN_THRESHOLD 100

/* Mutation timeout in nanoseconds (R9-AC2: 100ms deadline). */
#define SNARE_MUTATION_TIMEOUT_NS (100ULL * 1000000ULL)  /* 100ms */

/* ---- MutationRequest --------------------------------------------------- */

/*
 * Command struct passed across the FFI boundary (Broker/Command pattern).
 * Populated by C on TRAPPED, read by Rust DoubleFetchMutator.
 *
 * Layout (48 bytes, naturally aligned):
 *   offset  0: faulting_addr  (uint64_t)
 *   offset  8: faulting_pc    (uint64_t)
 *   offset 16: cr3            (uint64_t)
 *   offset 24: page1_phys     (uint64_t)
 *   offset 32: page1_len      (uint32_t)
 *   offset 36: phase          (uint32_t)  — SnarePhase stored as uint32_t
 *                                           for ABI stability
 *   total: 40 bytes
 */
typedef struct MutationRequest {
    uint64_t faulting_addr;   /* Guest physical address that faulted       */
    uint64_t faulting_pc;     /* Guest PC at time of fault                 */
    uint64_t cr3;             /* CR3/TTBR0 that triggered the fault        */
    uint64_t page1_phys;      /* Where to write the mutated data           */
    uint32_t page1_len;       /* Bytes available on Page 1                 */
    uint32_t phase;           /* Current SnarePhase (as uint32_t)          */
} MutationRequest;

/* ---- SnareState -------------------------------------------------------- */

/*
 * Global SNARE state.  A single instance (g_snare) lives in snare.c.
 *
 * Explicit padding fields ensure identical layout between C and Rust
 * regardless of compiler padding decisions.
 *
 * Total size: 192 bytes.
 */
typedef struct SnareState {
    /* State machine */
    uint32_t phase;                   /* offset   0: SnarePhase (as u32)      */
    uint32_t _pad0;                   /* offset   4: alignment padding        */

    /* Target identification */
    uint64_t target_cr3;              /* offset   8                           */
    uint64_t page2_phys;              /* offset  16                           */
    uint64_t page2_size;              /* offset  24                           */

    /* Payload layout */
    uint64_t page1_phys;              /* offset  32                           */
    uint32_t split_offset;            /* offset  40                           */
    uint32_t _pad1;                   /* offset  44: alignment padding        */

    /* Defense-in-depth counters */
    uint64_t non_target_faults;       /* offset  48                           */
    uint64_t prefetch_skips;          /* offset  56                           */
    uint64_t total_traps;             /* offset  64                           */

    /* State transition logging (R2-AC5) */
    uint64_t last_transition_ts;      /* offset  72                           */
    uint64_t last_fault_gva;          /* offset  80                           */
    uint32_t prev_phase;              /* offset  88: previous SnarePhase      */
    uint32_t _pad2;                   /* offset  92: alignment padding        */

    /* FFI bridge */
    MutationRequest pending_request;  /* offset  96: 40 bytes                 */

    /* Mutation completion flag (uint32_t for alignment, used as bool) */
    uint32_t mutation_complete;       /* offset 136                           */
    uint32_t _pad3;                   /* offset 140: alignment to 8-byte      */
} SnareState;
/* Expected total size: 144 bytes */

/* ---- Permission Callback Type ------------------------------------------ */

/*
 * Function pointer type for SoftMMU permission manipulation.
 * strip_permissions: removes TLB read/write on Page 2 (called on arm).
 * restore_permissions: restores TLB read/write on Page 2 (called on disarm).
 *
 * Using function pointers (not weak symbols) so that:
 *   - Tests can install mock callbacks that record calls
 *   - QEMU integration sets real callbacks at startup
 *   - NULL check before calling prevents crashes
 */
typedef void (*snare_perm_fn)(uint64_t page_phys, uint64_t page_size);

/* Register permission manipulation callbacks. Call once at QEMU startup. */
void snare_set_permission_callbacks(snare_perm_fn strip, snare_perm_fn restore);

/* Set SNARE verbose logging (per-trap messages). Default: on (1). */
void snare_set_verbose(int verbose);

/* Check if SNARE verbose logging is enabled. */
int snare_is_verbose(void);

/* ---- Function Declarations --------------------------------------------- */

/*
 * Initialize SNARE for a target ioctl.  Sets target CR3, page addresses,
 * split offset.  Does NOT arm — call snare_arm() after payload injection.
 */
void snare_init(uint64_t target_cr3, uint64_t page1_phys, uint64_t page2_phys,
                uint32_t split_offset, uint64_t page2_size);

/* Tear down: restore permissions if armed, reset state to IDLE. */
void snare_destroy(void);

/* Strip Page 2 permissions, transition IDLE -> ARMED. */
void snare_arm(void);

/*
 * Defensive cleanup: restore Page 2 permissions, transition any state -> IDLE.
 * Called at iteration end regardless of current phase (NFR-3.2).
 */
void snare_disarm(void);

/*
 * Called when a TLB miss occurs on Page 2 while ARMED.
 *
 * Defense-in-depth guardrail chain (evaluated in strict order):
 *   Layer 1: CR3/TTBR check — non-target thread step-through (R4-AC1).
 *   Layer 2: Prefetch filter — skip prefetch instructions (R4-AC2).
 *   Layer 3: Real load — trap and freeze vCPU (R2-AC2, R2-AC3).
 *
 * The `is_prefetch` flag is passed by the caller (QEMU integration layer)
 * which performs architecture-specific instruction decode.  This keeps
 * snare.c free of arch-specific decode logic.
 */
SnareFaultResult snare_handle_page_fault(uint64_t phys_addr, uint64_t fault_pc,
                                          uint64_t cr3, int access_type,
                                          bool is_prefetch);

/*
 * Reset per-iteration counters.  Called at the start of each fuzzing
 * iteration to track per-iteration defense-in-depth statistics.
 * Resets non_target_faults (the R4-AC4 warning fires per iteration).
 */
void snare_new_iteration(void);

/*
 * Called by Rust DoubleFetchMutator when mutation is complete.
 * Restores Page 2 permissions, transitions TRAPPED -> RESUMED.
 */
void snare_mutation_complete(void);

/* Read the pending MutationRequest (called by Rust while TRAPPED). */
const MutationRequest *snare_get_request(void);

/* Read the global SnareState (for diagnostics / FFI inspection). */
const SnareState *snare_get_state(void);

/*
 * Rust-side trap callback.  Weak symbol — overridden by the Rust binary
 * which provides `snare_on_trap_callback` via `#[no_mangle]`.
 *
 * Called synchronously from snare_handle_page_fault() when TRAPPED state
 * is entered.  The callback reads the MutationRequest, applies mutation
 * to Page 1 in guest RAM, and calls snare_mutation_complete().
 *
 * The weak default is a no-op (mutation_complete never called → timeout).
 * When linked with the Rust fuzzer, the strong symbol overrides this.
 */
void snare_on_trap_callback(void);

#endif /* LIBAFL_SNARE_H */
