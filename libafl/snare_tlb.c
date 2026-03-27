/*
 * SNARE TLB Integration — Permission manipulation via QEMU SoftMMU.
 *
 * Implements the bridge between SNARE's abstract permission callbacks
 * and QEMU's TLB infrastructure.  Permission "stripping" is implemented
 * as TLB flush (invalidation): the next access triggers a TLB refill
 * where snare_tlb_on_fill() intercepts the fill and calls into the
 * SNARE state machine.
 *
 * This approach avoids modifying QEMU's page table walker — we only
 * intercept at the TLB entry installation point, which is cleaner and
 * less invasive.
 *
 * Created:      2026-03-25
 * Last Updated: 2026-03-25
 */

#include "libafl/snare_tlb.h"
#include "libafl/snare.h"

#include "qemu/osdep.h"
#include "hw/core/cpu.h"
#include "exec/cputlb.h"
#include "exec/page-protection.h"

#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>

/* Forward declaration for architecture-specific helpers. */
extern uint64_t snare_get_cr3(void *cpu);
extern bool snare_is_prefetch(void *cpu);

/* ---- Tracked stripped range -------------------------------------------- */

/*
 * We track the currently stripped physical range so that snare_tlb_on_fill()
 * can quickly check whether a TLB fill is for a SNARE Page 2 address.
 * Only one range is active at a time (single SNARE instance).
 */
static uint64_t g_stripped_phys_start = 0;
static uint64_t g_stripped_phys_end   = 0;
static bool     g_stripped_active     = false;

/* ---- Permission Callbacks ---------------------------------------------- */

void snare_tlb_strip(uint64_t page_phys, uint64_t page_size)
{
    /* Record the stripped range for fast lookup in on_fill. */
    g_stripped_phys_start = page_phys;
    g_stripped_phys_end   = page_phys + page_size;
    g_stripped_active     = true;

    /*
     * Flush TLB entries across all vCPUs for any virtual address that
     * maps into the target physical range.
     *
     * QEMU's TLB is indexed by virtual address, not physical.  We cannot
     * selectively flush by physical address without scanning all entries.
     * For the single-page SNARE use case, a full flush is acceptable
     * (it happens once per arm, not per access).
     *
     * Use tlb_flush_all_cpus_synced() which schedules the flush on each
     * vCPU's own thread via async_run_on_cpu(), avoiding the cross-CPU
     * tlb_flush() safety issue (tlb_flush requires assert_cpu_is_self).
     *
     * Note: This is called from snare_arm() which runs on the Rust
     * fuzzing thread during iteration setup.  first_cpu is used as the
     * src_cpu for the synced flush.
     */
    if (first_cpu) {
        tlb_flush_all_cpus_synced(first_cpu);
    }

    if (snare_is_verbose()) {
        fprintf(stderr, "SNARE-TLB: stripped phys [0x%lx, 0x%lx)\n",
                (unsigned long)page_phys,
                (unsigned long)(page_phys + page_size));
    }
}

void snare_tlb_restore(uint64_t page_phys, uint64_t page_size)
{
    g_stripped_active = false;

    /*
     * Flush again so stale "stripped" TLB entries (if any were installed
     * as one-shot step-through entries) are evicted.  The next access
     * performs a normal TLB fill without SNARE interception.
     */
    if (first_cpu) {
        tlb_flush_all_cpus_synced(first_cpu);
    }

    if (snare_is_verbose()) {
        fprintf(stderr, "SNARE-TLB: restored phys [0x%lx, 0x%lx)\n",
                (unsigned long)page_phys,
                (unsigned long)(page_phys + page_size));
    }
}

/* ---- Init -------------------------------------------------------------- */

void snare_tlb_init(void)
{
    snare_set_permission_callbacks(snare_tlb_strip, snare_tlb_restore);
    fprintf(stderr, "SNARE-TLB: permission callbacks registered\n");
}

/* ---- TLB Fill Intercept ------------------------------------------------ */

bool snare_tlb_on_fill(void *cpu_opaque, vaddr addr, hwaddr paddr,
                        int type, int prot, int mmu_idx)
{
    SnareFaultResult result;
    uint64_t cr3;
    bool is_prefetch;

    (void)cpu_opaque;
    (void)prot;
    (void)mmu_idx;

    /* Fast path: no active strip → not ours. */
    if (!g_stripped_active) {
        return false;
    }

    /* Check if the physical address is within the stripped range. */
    if (paddr < g_stripped_phys_start || paddr >= g_stripped_phys_end) {
        return false;
    }

    /* Resolve architecture-specific state. */
    cr3 = snare_get_cr3(cpu_opaque);
    is_prefetch = snare_is_prefetch(cpu_opaque);

    /*
     * Call into the SNARE state machine.  This may BLOCK the calling
     * vCPU thread (Command/Broker pattern) until mutation is complete.
     */
    result = snare_handle_page_fault(paddr, 0 /* fault_pc: filled by SNARE */,
                                      cr3, type, is_prefetch);

    switch (result) {
    case SNARE_FAULT_NOT_OURS:
        /* SNARE didn't claim it (e.g., not ARMED). */
        return false;

    case SNARE_FAULT_STEP_THROUGH:
        /*
         * Non-target CR3: we need to let this access through.
         * Return false so the normal TLB fill installs the entry.
         * SNARE has already counted this as a non_target_fault.
         *
         * After the guest instruction executes, the TLB entry will
         * be present.  On the next TLB flush (at iteration end or
         * re-arm), it will be evicted.
         */
        return false;

    case SNARE_FAULT_SKIP_PREFETCH:
        /*
         * Prefetch instruction — the access should be silently dropped.
         * We return true to prevent the TLB entry from being installed.
         * The caller should advance the guest PC past the prefetch.
         *
         * TODO: Implement PC advancement in the caller (cputlb.c
         * integration point).  For now, return false to let the
         * prefetch complete normally (harmless — it just populates
         * the TLB).
         */
        return false;

    case SNARE_FAULT_TRAPPED:
        /*
         * Real load from target CR3!  snare_handle_page_fault() has
         * already blocked until mutation_complete() was called and
         * has restored Page 2 permissions.  The state machine is back
         * to IDLE.
         *
         * Return false so the normal TLB fill proceeds — Page 2 perms
         * are now restored, so the fill will succeed with full
         * read/write access.
         */
        return false;
    }

    /* Unreachable, but satisfy the compiler. */
    return false;
}
