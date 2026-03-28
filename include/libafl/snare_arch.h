/*
 * SNARE Architecture-Specific Helpers
 *
 * Provides CR3/TTBR0 access and prefetch instruction detection for
 * the SNARE TLB integration layer.  Architecture is selected at
 * compile time via TARGET_ARM / TARGET_I386 / TARGET_X86_64.
 *
 * Created:      2026-03-25
 * Last Updated: 2026-03-25
 */

#ifndef LIBAFL_SNARE_ARCH_H
#define LIBAFL_SNARE_ARCH_H

#include <stdint.h>
#include <stdbool.h>

/*
 * snare_get_cr3 -- Read the page table base register from a CPUState.
 *
 * ARM64: Returns TTBR0_EL1 (or TTBR0_NS for non-secure EL1).
 * x86_64: Returns CR3.
 * Other: Returns 0.
 */
uint64_t snare_get_cr3(void *cpu);

/*
 * snare_get_pc -- Read the program counter from a CPUState.
 *
 * ARM64: Returns env->pc (ELR_EL1 equivalent during translation).
 * x86_64: Returns env->eip.
 * Other: Returns 0.
 */
uint64_t snare_get_pc(void *cpu);

/*
 * snare_is_prefetch -- Check if the current instruction is a prefetch.
 *
 * ARM64: Detects PRFM (prefetch memory) opcodes.
 * x86_64: Detects PREFETCHh (PREFETCHT0/T1/T2/NTA) opcodes.
 * Other: Returns false.
 *
 * NOTE: This is a best-effort heuristic.  It reads the instruction
 * at the current PC and checks for known prefetch encodings.  False
 * negatives are safe (the access is treated as a real load, which
 * triggers SNARE Layer 3 — slightly slower but correct).
 */
bool snare_is_prefetch(void *cpu);

#endif /* LIBAFL_SNARE_ARCH_H */
