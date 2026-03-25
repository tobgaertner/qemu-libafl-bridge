/*
 * Standalone type-layout test for SNARE FFI structs.
 *
 * Verifies sizeof and offsetof for every field in MutationRequest and
 * SnareState, plus enum constant values.  This ensures the C layout
 * matches the Rust #[repr(C)] definitions exactly.
 *
 * Compile (from qemu-libafl-bridge/):
 *   gcc -std=c11 -Wall -Werror -o test_snare_types tests/test_snare_types.c \
 *       libafl/snare.c -Iinclude/libafl
 *
 * Created:      2026-03-24
 * Last Updated: 2026-03-24
 */

#include "snare.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

static int failures = 0;
static int passes   = 0;

#define CHECK_EQ(desc, actual, expected)                                      \
    do {                                                                      \
        if ((actual) == (expected)) {                                         \
            printf("  PASS: %s (got %zu)\n", (desc), (size_t)(actual));       \
            passes++;                                                         \
        } else {                                                              \
            printf("  FAIL: %s — expected %zu, got %zu\n",                    \
                   (desc), (size_t)(expected), (size_t)(actual));              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* ---- SnarePhase enum values ---- */

static void test_snare_phase(void)
{
    printf("--- SnarePhase enum values ---\n");
    CHECK_EQ("SNARE_IDLE    == 0", SNARE_IDLE,    0);
    CHECK_EQ("SNARE_ARMED   == 1", SNARE_ARMED,   1);
    CHECK_EQ("SNARE_TRAPPED == 2", SNARE_TRAPPED, 2);
    CHECK_EQ("SNARE_RESUMED == 3", SNARE_RESUMED, 3);
    CHECK_EQ("sizeof(SnarePhase) == 4", sizeof(SnarePhase), 4);
}

/* ---- MutationRequest layout ---- */

static void test_mutation_request(void)
{
    printf("--- MutationRequest layout ---\n");
    CHECK_EQ("sizeof(MutationRequest) == 40",
             sizeof(MutationRequest), 40);

    CHECK_EQ("offsetof(MutationRequest, faulting_addr) ==  0",
             offsetof(MutationRequest, faulting_addr), 0);
    CHECK_EQ("offsetof(MutationRequest, faulting_pc)   ==  8",
             offsetof(MutationRequest, faulting_pc),   8);
    CHECK_EQ("offsetof(MutationRequest, cr3)           == 16",
             offsetof(MutationRequest, cr3),           16);
    CHECK_EQ("offsetof(MutationRequest, page1_phys)    == 24",
             offsetof(MutationRequest, page1_phys),    24);
    CHECK_EQ("offsetof(MutationRequest, page1_len)     == 32",
             offsetof(MutationRequest, page1_len),     32);
    CHECK_EQ("offsetof(MutationRequest, phase)         == 36",
             offsetof(MutationRequest, phase),         36);
}

/* ---- SnareState layout ---- */

static void test_snare_state(void)
{
    printf("--- SnareState layout ---\n");
    CHECK_EQ("sizeof(SnareState) == 144",
             sizeof(SnareState), 144);

    CHECK_EQ("offsetof(SnareState, phase)              ==   0",
             offsetof(SnareState, phase),              0);
    CHECK_EQ("offsetof(SnareState, _pad0)              ==   4",
             offsetof(SnareState, _pad0),              4);
    CHECK_EQ("offsetof(SnareState, target_cr3)         ==   8",
             offsetof(SnareState, target_cr3),         8);
    CHECK_EQ("offsetof(SnareState, page2_phys)         ==  16",
             offsetof(SnareState, page2_phys),         16);
    CHECK_EQ("offsetof(SnareState, page2_size)         ==  24",
             offsetof(SnareState, page2_size),         24);
    CHECK_EQ("offsetof(SnareState, page1_phys)         ==  32",
             offsetof(SnareState, page1_phys),         32);
    CHECK_EQ("offsetof(SnareState, split_offset)       ==  40",
             offsetof(SnareState, split_offset),       40);
    CHECK_EQ("offsetof(SnareState, _pad1)              ==  44",
             offsetof(SnareState, _pad1),              44);
    CHECK_EQ("offsetof(SnareState, non_target_faults)  ==  48",
             offsetof(SnareState, non_target_faults),  48);
    CHECK_EQ("offsetof(SnareState, prefetch_skips)     ==  56",
             offsetof(SnareState, prefetch_skips),     56);
    CHECK_EQ("offsetof(SnareState, total_traps)        ==  64",
             offsetof(SnareState, total_traps),        64);
    CHECK_EQ("offsetof(SnareState, last_transition_ts) ==  72",
             offsetof(SnareState, last_transition_ts), 72);
    CHECK_EQ("offsetof(SnareState, last_fault_gva)     ==  80",
             offsetof(SnareState, last_fault_gva),     80);
    CHECK_EQ("offsetof(SnareState, prev_phase)         ==  88",
             offsetof(SnareState, prev_phase),         88);
    CHECK_EQ("offsetof(SnareState, _pad2)              ==  92",
             offsetof(SnareState, _pad2),              92);
    CHECK_EQ("offsetof(SnareState, pending_request)    ==  96",
             offsetof(SnareState, pending_request),    96);
    CHECK_EQ("offsetof(SnareState, mutation_complete)  == 136",
             offsetof(SnareState, mutation_complete),  136);
    CHECK_EQ("offsetof(SnareState, _pad3)              == 140",
             offsetof(SnareState, _pad3),              140);
}

/* ---- g_snare zeroed via snare_get_state() ---- */

static void test_snare_get_state_zeroed(void)
{
    printf("--- g_snare zeroed via snare_get_state() ---\n");
    const SnareState *s = snare_get_state();
    CHECK_EQ("snare_get_state() != NULL", s != NULL, 1);
    CHECK_EQ("phase == 0 (IDLE)",         s->phase, 0);
    CHECK_EQ("target_cr3 == 0",           s->target_cr3, 0);
    CHECK_EQ("page2_phys == 0",           s->page2_phys, 0);
    CHECK_EQ("page2_size == 0",           s->page2_size, 0);
    CHECK_EQ("page1_phys == 0",           s->page1_phys, 0);
    CHECK_EQ("split_offset == 0",         s->split_offset, 0);
    CHECK_EQ("non_target_faults == 0",    s->non_target_faults, 0);
    CHECK_EQ("prefetch_skips == 0",       s->prefetch_skips, 0);
    CHECK_EQ("total_traps == 0",          s->total_traps, 0);
    CHECK_EQ("mutation_complete == 0",    s->mutation_complete, 0);

    const MutationRequest *r = snare_get_request();
    CHECK_EQ("snare_get_request() != NULL", r != NULL, 1);
    CHECK_EQ("request.faulting_addr == 0",  r->faulting_addr, 0);
    CHECK_EQ("request.phase == 0",          r->phase, 0);
}

int main(void)
{
    printf("=== SNARE Type Layout Tests ===\n\n");

    test_snare_phase();
    printf("\n");
    test_mutation_request();
    printf("\n");
    test_snare_state();
    printf("\n");
    test_snare_get_state_zeroed();

    printf("\n=== Results: %d passed, %d failed ===\n", passes, failures);

    return (failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
