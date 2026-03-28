/*
 * SNARE Architecture-Specific Helpers
 *
 * Implements CR3/TTBR0 reading and prefetch instruction detection.
 * Compiled per-target (each QEMU target gets its own copy with the
 * appropriate TARGET_* define).
 *
 * Created:      2026-03-25
 * Last Updated: 2026-03-25
 */

#include "libafl/snare_arch.h"

#include "qemu/osdep.h"
#include "hw/core/cpu.h"

#if defined(TARGET_ARM)
#include "target/arm/cpu.h"
#elif defined(TARGET_I386)
#include "target/i386/cpu.h"
#endif

#include <stdio.h>

/* ---- CR3 / TTBR0 Access ------------------------------------------------ */

uint64_t snare_get_cr3(void *cpu_opaque)
{
    CPUState *cpu = (CPUState *)cpu_opaque;

#if defined(TARGET_ARM)
    /*
     * ARM64 EL1 page table base.  We read TTBR0_EL1 which is the
     * user/kernel page table base (depending on TTBR selection).
     * For EL1 kernel accesses (the common case for driver fuzzing),
     * TTBR1_EL1 is used.  We return TTBR0 for process identification
     * (each process has a unique TTBR0).
     */
    CPUARMState *env = cpu_env(cpu);
    return env->cp15.ttbr0_el[1];

#elif defined(TARGET_I386)
    CPUX86State *env = cpu_env(cpu);
    return env->cr[3];

#else
    (void)cpu;
    fprintf(stderr, "SNARE: snare_get_cr3() not implemented for this target\n");
    return 0;
#endif
}

/* ---- Program Counter Access -------------------------------------------- */

uint64_t snare_get_pc(void *cpu_opaque)
{
    CPUState *cpu = (CPUState *)cpu_opaque;

#if defined(TARGET_ARM)
    CPUARMState *env = cpu_env(cpu);
    return env->pc;

#elif defined(TARGET_I386)
    CPUX86State *env = cpu_env(cpu);
    return env->eip;

#else
    (void)cpu;
    fprintf(stderr, "SNARE: snare_get_pc() not implemented for this target\n");
    return 0;
#endif
}

/* ---- Prefetch Detection ------------------------------------------------ */

/*
 * Read a 32-bit instruction word from guest memory at the current PC.
 * Returns 0 on failure (safe: non-prefetch).
 */
static uint32_t read_insn_at_pc(CPUState *cpu)
{
    /*
     * Use cpu_ldl_code() to read the instruction.  This reads through
     * the TLB (which may trigger a fault if the code page is not mapped),
     * so we use a simpler approach: read from the translated block's
     * host address if available, or return 0 (conservative).
     *
     * For now, return 0 (no prefetch detection).  This is safe:
     * false negatives just mean SNARE treats prefetches as real loads,
     * which triggers Layer 3 instead of Layer 2.  Correct but slightly
     * slower.
     *
     * TODO: Implement proper instruction fetch via cpu_ldl_code() once
     * the integration is validated end-to-end.
     */
    (void)cpu;
    return 0;
}

bool snare_is_prefetch(void *cpu_opaque)
{
    CPUState *cpu = (CPUState *)cpu_opaque;
    uint32_t insn = read_insn_at_pc(cpu);

    if (insn == 0) {
        return false;  /* Conservative: treat as real load. */
    }

#if defined(TARGET_ARM)
    /*
     * AArch64 PRFM (prefetch memory) encoding:
     *   [31:30] = size = 11
     *   [29:27] = 111
     *   [26]    = V = 0
     *   [25:24] = 01 (load/store register)
     *   [23:22] = opc = 10 (prefetch)
     *
     * Mask: 0xFFC00000, Value: 0xF9800000
     * Also check PRFM (literal): mask 0xFF000000, value 0xD8000000
     */
    if ((insn & 0xFFC00000) == 0xF9800000) {
        return true;  /* PRFM (unsigned offset) */
    }
    if ((insn & 0xFF000000) == 0xD8000000) {
        return true;  /* PRFM (literal) */
    }

#elif defined(TARGET_I386)
    /*
     * x86_64 PREFETCH instructions:
     *   0x0F 0x18 /0 = PREFETCHNTA
     *   0x0F 0x18 /1 = PREFETCHT0
     *   0x0F 0x18 /2 = PREFETCHT1
     *   0x0F 0x18 /3 = PREFETCHT2
     *
     * The instruction is variable-length, so we check the first two bytes.
     * insn is read as little-endian 32 bits at PC.
     */
    if ((insn & 0xFFFF) == 0x180F) {
        uint8_t modrm = (insn >> 16) & 0xFF;
        uint8_t reg = (modrm >> 3) & 0x07;
        if (reg <= 3) {
            return true;  /* PREFETCHh */
        }
    }
#endif

    (void)cpu;
    return false;
}
