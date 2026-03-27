/*
 * SNARE -- Split-page N-byte Access Race Exposer
 *
 * Core state machine for active double fetch exploitation.  Manages the
 * IDLE -> ARMED -> TRAPPED -> RESUMED -> IDLE lifecycle and delegates
 * permission manipulation to pluggable function pointer callbacks.
 *
 * This file is self-contained: no QEMU headers required.  Permission
 * manipulation is abstracted via snare_perm_fn callbacks registered by
 * the QEMU integration layer at startup.  Tests install mock callbacks.
 * NULL callbacks are safe (checked before invocation).
 *
 * Task 3.4 adds the Command/Broker pattern: when a real load fault is
 * detected (TRAPPED), the calling thread blocks on a condvar until
 * snare_mutation_complete() is called from the Rust side (or a 100ms
 * timeout fires as a safety net).
 *
 * Created:      2026-03-24
 * Last Updated: 2026-03-25
 */

/* Required for clock_gettime() and CLOCK_MONOTONIC in C11 mode. */
#define _POSIX_C_SOURCE 200112L

/*
 * Include snare.h via the libafl/ prefix for in-tree QEMU builds.
 * For standalone test compilation, pass both -Iinclude and -Iinclude/libafl.
 */
#include "libafl/snare.h"

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <errno.h>

/* Default page size when page2_size is passed as 0. */
#define SNARE_DEFAULT_PAGE_SIZE 4096ULL

/* Warning threshold for trap duration in nanoseconds (R9-AC2: 100us). */
#define SNARE_TRAP_DURATION_WARN_NS (100ULL * 1000ULL)

/* ---- Global State ------------------------------------------------------ */

/* Single global SNARE state instance. */
static SnareState g_snare;

/*
 * Permission manipulation callbacks -- set by QEMU integration via
 * snare_set_permission_callbacks(), NULL by default.  Tests install
 * mock callbacks that record invocations.
 */
static snare_perm_fn g_strip_fn   = NULL;
static snare_perm_fn g_restore_fn = NULL;

/* Verbose logging flag. When 0, per-trap cycle messages are suppressed.
 * Init/error/warning messages always print regardless of this flag. */
static int g_verbose = 1;

/*
 * Weak default for Rust-side trap callback.
 * Overridden when linked with the Rust fuzzer binary.
 */
__attribute__((weak))
void snare_on_trap_callback(void)
{
    /* No-op: mutation_complete never called → condvar timeout. */
}

/*
 * Thread synchronization for the Command/Broker pattern (R2-AC3, R2-AC4).
 * When a real load fault is detected (TRAPPED), the QEMU vCPU thread
 * blocks on g_trap_cond until Rust signals mutation_complete.
 */
static pthread_mutex_t g_trap_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_trap_cond  = PTHREAD_COND_INITIALIZER;

/* ---- Internal Helpers -------------------------------------------------- */

/* Human-readable phase name for logging. */
static const char *phase_name(uint32_t phase)
{
    switch (phase) {
    case SNARE_IDLE:    return "IDLE";
    case SNARE_ARMED:   return "ARMED";
    case SNARE_TRAPPED: return "TRAPPED";
    case SNARE_RESUMED: return "RESUMED";
    default:            return "UNKNOWN";
    }
}

/* Monotonic clock in nanoseconds.  Returns 0 if unavailable. */
static uint64_t get_monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    }
    return 0;
}

/*
 * Transition helper: logs the transition and updates prev_phase,
 * phase, timestamp, and last_fault_gva (R2-AC5).
 */
static void snare_transition(SnarePhase new_phase, uint64_t gva)
{
    g_snare.prev_phase         = g_snare.phase;
    g_snare.phase              = (uint32_t)new_phase;
    g_snare.last_transition_ts = get_monotonic_ns();
    g_snare.last_fault_gva     = gva;

    if (g_verbose) {
        fprintf(stderr, "SNARE: %s -> %s (gva=0x%lx)\n",
                phase_name(g_snare.prev_phase),
                phase_name(g_snare.phase),
                (unsigned long)gva);
    }
}

/*
 * Compute an absolute timespec deadline for pthread_cond_timedwait.
 * Adds timeout_ns nanoseconds to the current CLOCK_REALTIME.
 */
static struct timespec deadline_from_now(uint64_t timeout_ns)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec  += (time_t)(timeout_ns / 1000000000ULL);
    ts.tv_nsec += (long)(timeout_ns % 1000000000ULL);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec  += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return ts;
}

/* ---- Permission Callback Registration ---------------------------------- */

void snare_set_permission_callbacks(snare_perm_fn strip, snare_perm_fn restore)
{
    g_strip_fn   = strip;
    g_restore_fn = restore;
}

void snare_set_verbose(int verbose)
{
    g_verbose = verbose;
}

int snare_is_verbose(void)
{
    return g_verbose;
}


/* ---- Public API -------------------------------------------------------- */

/*
 * snare_init -- Initialize SNARE for a target ioctl.
 *
 * Sets target CR3, page addresses, split offset.  Phase stays IDLE.
 * Does NOT arm -- call snare_arm() after payload injection.
 *
 * If page2_size is 0, defaults to 4096 (one page).
 * If split_offset is 0, logs a warning (R1-AC5: payloads smaller than
 * a page should be padded so control and data fields span two pages).
 */
void snare_init(uint64_t target_cr3, uint64_t page1_phys, uint64_t page2_phys,
                uint32_t split_offset, uint64_t page2_size)
{
    memset(&g_snare, 0, sizeof(g_snare));

    g_snare.target_cr3   = target_cr3;
    g_snare.page1_phys   = page1_phys;
    g_snare.page2_phys   = page2_phys;
    g_snare.split_offset  = split_offset;
    g_snare.page2_size   = (page2_size != 0) ? page2_size : SNARE_DEFAULT_PAGE_SIZE;
    g_snare.phase        = (uint32_t)SNARE_IDLE;

    if (split_offset == 0) {
        fprintf(stderr,
                "SNARE: WARNING: split_offset == 0 -- payload may not span "
                "two pages (R1-AC5). Ensure padding is applied.\n");
    }

    fprintf(stderr,
            "SNARE: init cr3=0x%lx page1=0x%lx page2=0x%lx split=%u "
            "page2_size=%lu\n",
            (unsigned long)target_cr3, (unsigned long)page1_phys,
            (unsigned long)page2_phys, split_offset,
            (unsigned long)g_snare.page2_size);
}

/*
 * snare_destroy -- Tear down SNARE state.
 *
 * If not IDLE, calls snare_disarm() first to restore permissions.
 * Zeros all state.  Does NOT clear the callbacks -- they persist across
 * init/destroy cycles since they are set once at QEMU startup.
 */
void snare_destroy(void)
{
    if (g_snare.phase != (uint32_t)SNARE_IDLE) {
        snare_disarm();
    }
    memset(&g_snare, 0, sizeof(g_snare));
}

/*
 * snare_arm -- Strip Page 2 permissions, transition IDLE -> ARMED.
 *
 * Only valid from IDLE.  Returns early with error log if called from
 * any other state (prevents double-arm / arm-while-trapped).
 */
void snare_arm(void)
{
    if (g_snare.phase != (uint32_t)SNARE_IDLE) {
        fprintf(stderr, "SNARE: ERROR: arm() called from %s (expected IDLE)\n",
                phase_name(g_snare.phase));
        return;
    }

    /* Strip Page 2 TLB permissions (R2-AC1). */
    if (g_strip_fn != NULL) {
        g_strip_fn(g_snare.page2_phys, g_snare.page2_size);
    }

    snare_transition(SNARE_ARMED, 0);
}

/*
 * snare_disarm -- Defensive cleanup from ANY state (NFR-3.2).
 *
 * Restores Page 2 permissions unconditionally, transitions to IDLE,
 * clears mutation_complete flag.  Safe to call multiple times.
 */
void snare_disarm(void)
{
    /* Restore Page 2 TLB permissions regardless of state (NFR-3.2). */
    if (g_restore_fn != NULL) {
        g_restore_fn(g_snare.page2_phys, g_snare.page2_size);
    }

    snare_transition(SNARE_IDLE, 0);
    g_snare.mutation_complete = 0;
}

/*
 * snare_new_iteration -- Reset per-iteration counters.
 *
 * Called at the start of each fuzzing iteration so that per-iteration
 * statistics (e.g. non_target_faults for the R4-AC4 warning) are fresh.
 */
void snare_new_iteration(void)
{
    g_snare.non_target_faults = 0;
    g_snare.prefetch_skips    = 0;
}

/*
 * snare_handle_page_fault -- Handle a TLB miss on Page 2.
 *
 * Defense-in-depth guardrail chain (evaluated in strict order):
 *   0. Check phase is ARMED (drop if not).
 *   0b. Check phys_addr is within Page 2 range (drop if outside).
 *   1. Layer 1 -- CR3/TTBR check: non-target thread -> STEP_THROUGH (R4-AC1).
 *   2. Layer 2 -- Prefetch filter: prefetch instruction -> SKIP_PREFETCH (R4-AC2).
 *   3. Layer 3 -- Real load: trap and freeze vCPU -> TRAPPED (R2-AC2, R2-AC3).
 *
 * On Layer 3 (TRAPPED), the calling thread blocks on a condvar until
 * snare_mutation_complete() is called (Command/Broker pattern, R2-AC3).
 * A 100ms timeout (SNARE_MUTATION_TIMEOUT_NS) acts as a safety net.
 * After waking (signal or timeout), permissions are restored and the
 * state machine transitions TRAPPED -> RESUMED -> IDLE.
 *
 * Returns a SnareFaultResult telling the caller what action to take.
 */
SnareFaultResult snare_handle_page_fault(uint64_t phys_addr, uint64_t fault_pc,
                                          uint64_t cr3, int access_type,
                                          bool is_prefetch)
{
    (void)access_type;  /* Reserved for future read/write distinction. */

    /* Only handle faults while ARMED. */
    if (g_snare.phase != (uint32_t)SNARE_ARMED) {
        return SNARE_FAULT_NOT_OURS;
    }

    /* Check address is within Page 2 range [page2_phys, page2_phys + page2_size). */
    if (phys_addr < g_snare.page2_phys ||
        phys_addr >= g_snare.page2_phys + g_snare.page2_size) {
        return SNARE_FAULT_NOT_OURS;
    }

    /*
     * Layer 1: CR3/TTBR filtering (R4-AC1).
     * Wrong process context -- the caller must temporarily restore
     * permissions, step the faulting instruction, and re-strip.
     * target_cr3 == 0 is a wildcard: match all processes (kernel fuzzing).
     */
    if (g_snare.target_cr3 != 0 && cr3 != g_snare.target_cr3) {
        g_snare.non_target_faults++;
        /* R4-AC4: warn once when threshold is hit within an iteration. */
        if (g_snare.non_target_faults == SNARE_NON_TARGET_WARN_THRESHOLD) {
            fprintf(stderr,
                    "SNARE WARNING: non_target_faults reached %d this iteration\n",
                    SNARE_NON_TARGET_WARN_THRESHOLD);
        }
        return SNARE_FAULT_STEP_THROUGH;
    }

    /*
     * Layer 2: Prefetch filter (R4-AC2).
     * CR3 matches but the instruction is a hardware prefetch (PREFETCHh
     * on x86_64, PRFM on ARM64).  Advance PC past it -- no mutation.
     */
    if (is_prefetch) {
        g_snare.prefetch_skips++;
        return SNARE_FAULT_SKIP_PREFETCH;
    }

    /* Layer 3: Real load -- this is Fetch 2! (R2-AC2, R2-AC3). */
    snare_transition(SNARE_TRAPPED, phys_addr);
    g_snare.total_traps++;

    /* Populate the MutationRequest for the Rust FFI boundary. */
    g_snare.pending_request.faulting_addr = phys_addr;
    g_snare.pending_request.faulting_pc   = fault_pc;
    g_snare.pending_request.cr3           = cr3;
    g_snare.pending_request.page1_phys    = g_snare.page1_phys;
    g_snare.pending_request.page1_len     = g_snare.split_offset;
    g_snare.pending_request.phase         = (uint32_t)SNARE_TRAPPED;

    /*
     * Invoke the Rust-side mutation callback synchronously.
     *
     * In QEMU single-threaded TCG mode, the vCPU and fault handler run on
     * the same thread.  The original Command/Broker design blocked on a
     * condvar waiting for a second thread to call snare_mutation_complete().
     * That deadlocks in single-threaded mode.
     *
     * Fix: call snare_on_trap_callback() synchronously here.  The callback
     * reads the MutationRequest, mutates Page 1, and calls
     * snare_mutation_complete() which sets mutation_complete = 1.
     * The condvar check below then immediately succeeds.
     */
    snare_on_trap_callback();

    /*
     * Block the calling thread until Rust calls snare_mutation_complete()
     * (Command/Broker pattern, R2-AC3).  The condvar wait uses a 100ms
     * timeout (SNARE_MUTATION_TIMEOUT_NS) as a safety net (R9-AC2).
     *
     * In single-threaded mode, mutation_complete should already be set
     * by the synchronous callback above.  The condvar wait is kept for
     * future multi-threaded support.
     */
    pthread_mutex_lock(&g_trap_mutex);

    uint64_t trap_start = get_monotonic_ns();
    struct timespec deadline = deadline_from_now(SNARE_MUTATION_TIMEOUT_NS);

    while (!g_snare.mutation_complete) {
        int rc = pthread_cond_timedwait(&g_trap_cond, &g_trap_mutex,
                                        &deadline);
        if (rc == ETIMEDOUT) {
            if (g_verbose) {
                fprintf(stderr,
                        "SNARE: mutation timeout (100ms) -- forcing resume\n");
            }
            break;
        }
    }

    /* Measure trap duration and warn if > 100us (R9-AC2). */
    uint64_t trap_end = get_monotonic_ns();
    uint64_t trap_duration = (trap_end > trap_start)
                             ? (trap_end - trap_start) : 0;
    if (g_verbose && trap_duration > SNARE_TRAP_DURATION_WARN_NS) {
        fprintf(stderr,
                "SNARE: trap duration %lu ns exceeds 100us threshold\n",
                (unsigned long)trap_duration);
    }

    /* Clear the flag for the next trap cycle (R9-AC6: no stale state). */
    g_snare.mutation_complete = 0;

    pthread_mutex_unlock(&g_trap_mutex);

    /* Restore Page 2 permissions and transition to IDLE. */
    if (g_restore_fn != NULL) {
        g_restore_fn(g_snare.page2_phys, g_snare.page2_size);
    }
    snare_transition(SNARE_RESUMED, phys_addr);
    snare_transition(SNARE_IDLE, 0);

    return SNARE_FAULT_TRAPPED;
}

/*
 * snare_mutation_complete -- Called by Rust DoubleFetchMutator when done.
 *
 * Signals the blocked QEMU vCPU thread via condvar.  The waiting thread
 * (in snare_handle_page_fault) handles permission restoration and state
 * transitions (TRAPPED -> RESUMED -> IDLE).
 *
 * Safe to call from any state: logs an error if not TRAPPED but does
 * not crash (R9-AC6 robustness).
 */
void snare_mutation_complete(void)
{
    if (g_snare.phase != (uint32_t)SNARE_TRAPPED) {
        fprintf(stderr,
                "SNARE: ERROR: mutation_complete() called from %s "
                "(expected TRAPPED)\n",
                phase_name(g_snare.phase));
        return;
    }

    pthread_mutex_lock(&g_trap_mutex);
    g_snare.mutation_complete = 1;
    pthread_cond_signal(&g_trap_cond);
    pthread_mutex_unlock(&g_trap_mutex);
}

/* Read the pending MutationRequest (called by Rust while TRAPPED). */
const MutationRequest *snare_get_request(void)
{
    return &g_snare.pending_request;
}

/* Read the global SnareState (for diagnostics / FFI inspection). */
const SnareState *snare_get_state(void)
{
    return &g_snare;
}
