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
     * Flush TLB entries so the next access to Page 2 goes through the
     * TLB fill path where snare_tlb_on_fill() can intercept it.
     *
     * Use tlb_flush() directly instead of tlb_flush_all_cpus_synced().
     * The synced variant uses async_run_on_cpu() which can deadlock in
     * LibAFL mode when the vCPU is between Start/End commands and not
     * processing its event queue.  In single-threaded TCG (which LibAFL
     * uses), there is only one vCPU and the assert_cpu_is_self check is
     * compiled out in release builds (DEBUG_TLB_GATE == 0).
     */
    if (first_cpu) {
        tlb_flush(first_cpu);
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
     *
     * Direct flush — see strip comment for why we avoid the synced variant.
     */
    if (first_cpu) {
        tlb_flush(first_cpu);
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
