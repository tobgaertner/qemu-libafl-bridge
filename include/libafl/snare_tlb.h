/*
 * SNARE TLB Integration — Permission manipulation and fault interception.
 *
 * Bridges SNARE's abstract permission callbacks to QEMU's concrete TLB
 * infrastructure.  Provides:
 *   - snare_tlb_init():    Register permission callbacks with SNARE core.
 *   - snare_tlb_strip():   Remove read/write from a guest physical page.
 *   - snare_tlb_restore(): Re-add read/write to a guest physical page.
 *   - snare_tlb_on_fill(): Intercept TLB fills to detect Page 2 faults.
 *
 * The design keeps all QEMU-specific TLB manipulation in this file,
 * while snare.c remains QEMU-agnostic (testable with mock callbacks).
 *
 * Created:      2026-03-25
 * Last Updated: 2026-03-25
 */

#ifndef LIBAFL_SNARE_TLB_H
#define LIBAFL_SNARE_TLB_H

#include "qemu/osdep.h"
#include "exec/cpu-common.h"
#include "exec/hwaddr.h"
#include "exec/vaddr.h"
#include "exec/mmu-access-type.h"

/*
 * snare_tlb_init -- Register SNARE permission callbacks.
 *
 * Call once during QEMU startup (e.g., from libafl system init).
 * Registers snare_tlb_strip and snare_tlb_restore as the permission
 * manipulation callbacks used by snare_arm() / snare_disarm().
 */
void snare_tlb_init(void);

/*
 * snare_tlb_strip -- Strip read/write permissions for a guest physical page.
 *
 * Flushes all TLB entries covering [page_phys, page_phys + page_size)
 * across all vCPUs.  The next access to any virtual address mapping
 * this physical range will trigger a TLB refill, where snare_tlb_on_fill()
 * can intercept it.
 *
 * This is the snare_perm_fn callback registered for "strip".
 */
void snare_tlb_strip(uint64_t page_phys, uint64_t page_size);

/*
 * snare_tlb_restore -- Restore read/write permissions for a guest physical
 * page.
 *
 * Flushes TLB entries so the next access performs a normal TLB refill
 * (without SNARE interception).  Conceptually the inverse of strip,
 * though both just invalidate — the difference is that after restore,
 * snare_tlb_on_fill() will not re-strip because SNARE is no longer
 * ARMED for this page.
 *
 * This is the snare_perm_fn callback registered for "restore".
 */
void snare_tlb_restore(uint64_t page_phys, uint64_t page_size);

/*
 * snare_tlb_on_fill -- Intercept a TLB fill to check for SNARE Page 2 faults.
 *
 * Called from the QEMU TLB fill path (cputlb.c) AFTER the target's
 * tlb_fill/tlb_fill_align has resolved the physical address but BEFORE
 * the TLB entry is installed.
 *
 * If SNARE is ARMED and the physical address falls within Page 2:
 *   1. Calls snare_handle_page_fault() with the resolved parameters.
 *   2. Based on the SnareFaultResult:
 *      - NOT_OURS:     Returns false; caller proceeds normally.
 *      - STEP_THROUGH: Installs a one-shot TLB entry and returns true.
 *      - SKIP_PREFETCH: Returns true; caller should advance PC.
 *      - TRAPPED:       Blocks until mutation complete, then returns true.
 *   3. After TRAPPED returns, the TLB entry is installed with full perms
 *      (Page 2 permissions restored by snare_handle_page_fault internally).
 *
 * Returns true if SNARE handled the fault (caller should NOT install a
 * stripped TLB entry), false if SNARE did not claim it.
 *
 * Parameters:
 *   cpu       — The faulting vCPU.
 *   addr      — Guest virtual address of the faulting access.
 *   paddr     — Resolved guest physical address.
 *   type      — MMU_DATA_LOAD, MMU_DATA_STORE, or MMU_INST_FETCH.
 *   prot      — Resolved page protection bits (PAGE_READ|PAGE_WRITE|...).
 *   mmu_idx   — MMU index for the access.
 */
bool snare_tlb_on_fill(void *cpu, vaddr addr, hwaddr paddr,
                        int type, int prot, int mmu_idx);

#endif /* LIBAFL_SNARE_TLB_H */
