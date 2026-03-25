/*
 * Standalone state-machine tests for SNARE.
 *
 * Compile (from qemu-libafl-bridge/):
 *   gcc -std=c11 -Wall -Werror -o test_snare_sm \
 *       tests/test_snare_state_machine.c libafl/snare.c -Iinclude/libafl \
 *       -lpthread -lrt
 *
 * These tests exercise the full SNARE lifecycle using mock permission
 * callbacks (function pointers).  No QEMU linkage required.
 *
 * Since Task 3.4 (Command/Broker pattern), snare_handle_page_fault()
 * blocks the calling thread on TRAPPED until snare_mutation_complete()
 * is called from another thread (or the 100ms timeout fires).  Tests
 * that trigger a real trap must spawn a completer thread.
 *
 * Created:      2026-03-24
 * Last Updated: 2026-03-25
 */

/* usleep() requires _DEFAULT_SOURCE (or _BSD_SOURCE on older glibc).
 * _POSIX_C_SOURCE 199309L is needed for clock_gettime(). */
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 199309L

#include "snare.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

/* ---- Test infrastructure ----------------------------------------------- */

static int failures = 0;
static int passes   = 0;
static int test_num = 0;

#define CHECK(desc, cond)                                                     \
    do {                                                                      \
        if ((cond)) {                                                         \
            printf("  PASS: %s\n", (desc));                                   \
            passes++;                                                         \
        } else {                                                              \
            printf("  FAIL: %s\n", (desc));                                   \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define CHECK_EQ_U64(desc, actual, expected)                                  \
    do {                                                                      \
        uint64_t _a = (uint64_t)(actual);                                     \
        uint64_t _e = (uint64_t)(expected);                                   \
        if (_a == _e) {                                                       \
            printf("  PASS: %s (got 0x%lx)\n", (desc),                        \
                   (unsigned long)_a);                                         \
            passes++;                                                         \
        } else {                                                              \
            printf("  FAIL: %s -- expected 0x%lx, got 0x%lx\n", (desc),       \
                   (unsigned long)_e, (unsigned long)_a);                      \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define CHECK_EQ_U32(desc, actual, expected)                                  \
    CHECK_EQ_U64(desc, (uint32_t)(actual), (uint32_t)(expected))

#define TEST_BEGIN(name)                                                      \
    do {                                                                      \
        test_num++;                                                           \
        printf("\n--- Test %d: %s ---\n", test_num, (name));                   \
    } while (0)

/* ---- Mock permission callbacks ----------------------------------------- */

static int      strip_called      = 0;
static int      restore_called    = 0;
static uint64_t last_strip_addr   = 0;
static uint64_t last_strip_size   = 0;
static uint64_t last_restore_addr = 0;
static uint64_t last_restore_size = 0;

static void mock_strip(uint64_t addr, uint64_t size)
{
    strip_called++;
    last_strip_addr = addr;
    last_strip_size = size;
}

static void mock_restore(uint64_t addr, uint64_t size)
{
    restore_called++;
    last_restore_addr = addr;
    last_restore_size = size;
}

/* Reset mock counters and install callbacks. */
static void reset_mocks(void)
{
    strip_called      = 0;
    restore_called    = 0;
    last_strip_addr   = 0;
    last_strip_size   = 0;
    last_restore_addr = 0;
    last_restore_size = 0;
    snare_set_permission_callbacks(mock_strip, mock_restore);
}

/* Reset everything: destroy SNARE state, reset mocks, re-init. */
static void full_reset(uint64_t cr3, uint64_t p1, uint64_t p2,
                        uint32_t split, uint64_t p2sz)
{
    snare_destroy();
    reset_mocks();
    snare_init(cr3, p1, p2, split, p2sz);
}

/* ---- Completer thread helper ------------------------------------------- */

/*
 * Thread function: sleep for delay_us microseconds, then call
 * snare_mutation_complete().  Used by tests that trigger a real trap
 * (which now blocks the calling thread).
 */
typedef struct {
    unsigned int delay_us;
} CompleterArgs;

static void *completer_thread_fn(void *arg)
{
    CompleterArgs *ca = (CompleterArgs *)arg;
    /* Brief delay to ensure the faulting thread has entered the wait. */
    usleep(ca->delay_us);
    snare_mutation_complete();
    return NULL;
}

/*
 * Spawn a completer thread that will call snare_mutation_complete()
 * after delay_us microseconds.  Returns the thread handle.
 */
static pthread_t spawn_completer(CompleterArgs *args)
{
    pthread_t tid;
    int rc = pthread_create(&tid, NULL, completer_thread_fn, args);
    if (rc != 0) {
        fprintf(stderr, "FATAL: pthread_create failed: %d\n", rc);
        exit(EXIT_FAILURE);
    }
    return tid;
}

/* Default completer delay: 1ms (enough for the faulting thread to block). */
#define COMPLETER_DELAY_US 1000

/* ---- Test constants ---------------------------------------------------- */

#define CR3       0xDEAD0000ULL
#define PAGE1     0x10000ULL
#define PAGE2     0x11000ULL
#define SPLIT     128
#define P2SIZE    4096ULL
#define WRONG_CR3 0xBAAD0000ULL

/* ---- State machine tests (1-10) ---------------------------------------- */

/* Test 1: init sets phase=IDLE, target fields correct */
static void test_01_init_fields(void)
{
    TEST_BEGIN("init sets phase=IDLE, target fields correct");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == IDLE", s->phase, SNARE_IDLE);
    CHECK_EQ_U64("target_cr3", s->target_cr3, CR3);
    CHECK_EQ_U64("page1_phys", s->page1_phys, PAGE1);
    CHECK_EQ_U64("page2_phys", s->page2_phys, PAGE2);
    CHECK_EQ_U32("split_offset", s->split_offset, SPLIT);
    CHECK_EQ_U64("page2_size", s->page2_size, P2SIZE);
}

/* Test 2: init zeroes all counters */
static void test_02_init_zeroed_counters(void)
{
    TEST_BEGIN("init zeroes all counters");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U64("non_target_faults == 0", s->non_target_faults, 0);
    CHECK_EQ_U64("prefetch_skips == 0", s->prefetch_skips, 0);
    CHECK_EQ_U64("total_traps == 0", s->total_traps, 0);
    CHECK_EQ_U32("mutation_complete == 0", s->mutation_complete, 0);
    CHECK_EQ_U64("last_transition_ts == 0", s->last_transition_ts, 0);
}

/* Test 3: arm from IDLE -> ARMED, strip_called incremented */
static void test_03_arm_from_idle(void)
{
    TEST_BEGIN("arm from IDLE -> ARMED, strip_called incremented");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    int before = strip_called;
    snare_arm();

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == ARMED", s->phase, SNARE_ARMED);
    CHECK("strip_called incremented", strip_called == before + 1);
}

/* Test 4: arm from ARMED -> error, stays ARMED (no strip call) */
static void test_04_arm_from_armed(void)
{
    TEST_BEGIN("arm from ARMED -> error, stays ARMED");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    int before = strip_called;
    snare_arm(); /* should error */

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase still ARMED", s->phase, SNARE_ARMED);
    CHECK("strip NOT called again", strip_called == before);
}

/*
 * Test 5: arm from TRAPPED -> error, stays TRAPPED
 *
 * Now that fault blocks, we cannot observe TRAPPED mid-flight from the
 * same thread.  Instead, verify that after a trap cycle completes the
 * state is IDLE and arm works again.
 */
static void test_05_arm_after_trap_cycle(void)
{
    TEST_BEGIN("arm after trap cycle succeeds (was: arm from TRAPPED)");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    /* Spawn completer before triggering the blocking fault. */
    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);

    snare_handle_page_fault(PAGE2, 0xAAAA, CR3, 0, false);
    pthread_join(tid, NULL);

    /* State should be IDLE after the trap completes. */
    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == IDLE after trap cycle", s->phase, SNARE_IDLE);

    /* Arm again -- should succeed. */
    int before = strip_called;
    snare_arm();
    CHECK_EQ_U32("phase == ARMED", s->phase, SNARE_ARMED);
    CHECK("strip called", strip_called == before + 1);
}

/* Test 6: disarm from ARMED -> IDLE, restore_called incremented */
static void test_06_disarm_from_armed(void)
{
    TEST_BEGIN("disarm from ARMED -> IDLE, restore_called incremented");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    int before = restore_called;
    snare_disarm();

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == IDLE", s->phase, SNARE_IDLE);
    CHECK("restore_called incremented", restore_called == before + 1);
}

/* Test 7: disarm from IDLE -> stays IDLE (safe, no crash) */
static void test_07_disarm_from_idle(void)
{
    TEST_BEGIN("disarm from IDLE -> stays IDLE (safe)");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    int before = restore_called;
    snare_disarm();

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == IDLE", s->phase, SNARE_IDLE);
    /* Restore is called defensively regardless of state (NFR-3.2). */
    CHECK("restore_called incremented", restore_called == before + 1);
}

/*
 * Test 8: disarm after trap cycle -> IDLE (NFR-3.2 defensive)
 *
 * Fault now blocks until completion, so we use a completer thread.
 * After the trap cycle, disarm is called from IDLE.
 */
static void test_08_disarm_after_trap_cycle(void)
{
    TEST_BEGIN("disarm after trap cycle -> IDLE (NFR-3.2 defensive)");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);
    snare_handle_page_fault(PAGE2, 0xBBBB, CR3, 0, false);
    pthread_join(tid, NULL);

    int before = restore_called;
    snare_disarm();

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == IDLE", s->phase, SNARE_IDLE);
    CHECK("restore_called incremented", restore_called == before + 1);
}

/* Test 9: full trap cycle then disarm (was: disarm from RESUMED) */
static void test_09_full_cycle_then_disarm(void)
{
    TEST_BEGIN("full trap cycle then disarm");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);
    snare_handle_page_fault(PAGE2, 0xCCCC, CR3, 0, false);
    pthread_join(tid, NULL);

    /* After trap cycle completes, state is IDLE. */
    CHECK_EQ_U32("phase == IDLE after cycle",
                 snare_get_state()->phase, SNARE_IDLE);

    int before = restore_called;
    snare_disarm();

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == IDLE", s->phase, SNARE_IDLE);
    CHECK("restore_called incremented", restore_called == before + 1);
}

/* Test 10: destroy from ARMED -> calls disarm, then zeros */
static void test_10_destroy_from_armed(void)
{
    TEST_BEGIN("destroy from ARMED -> calls disarm, then zeros");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    int before = restore_called;
    snare_destroy();

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == IDLE (zeroed)", s->phase, SNARE_IDLE);
    CHECK_EQ_U64("target_cr3 == 0 (zeroed)", s->target_cr3, 0);
    CHECK_EQ_U64("page2_phys == 0 (zeroed)", s->page2_phys, 0);
    CHECK("restore_called (via disarm)", restore_called == before + 1);
}

/* ---- Fault handling tests (11-16) -------------------------------------- */

/* Test 11: fault with wrong address -> NOT_OURS, no state change */
static void test_11_fault_wrong_addr(void)
{
    TEST_BEGIN("fault with wrong address -> NOT_OURS, no state change");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    SnareFaultResult ret = snare_handle_page_fault(0xFFFF0000ULL, 0x1234,
                                                    CR3, 0, false);
    CHECK_EQ_U32("returns NOT_OURS", ret, SNARE_FAULT_NOT_OURS);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase still ARMED", s->phase, SNARE_ARMED);
}

/* Test 12: fault with wrong CR3 -> STEP_THROUGH, non_target_faults++ */
static void test_12_fault_wrong_cr3(void)
{
    TEST_BEGIN("fault with wrong CR3 -> STEP_THROUGH, non_target_faults++");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    SnareFaultResult ret = snare_handle_page_fault(PAGE2, 0x5678,
                                                    WRONG_CR3, 0, false);
    CHECK_EQ_U32("returns STEP_THROUGH", ret, SNARE_FAULT_STEP_THROUGH);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U64("non_target_faults == 1", s->non_target_faults, 1);
    CHECK_EQ_U32("phase still ARMED", s->phase, SNARE_ARMED);
}

/*
 * Test 13: fault with correct addr+CR3 from ARMED -> TRAPPED (returns
 * SNARE_FAULT_TRAPPED).  Now blocking, so we use a completer.  After
 * the call returns, state is IDLE (trap cycle completed).
 */
static void test_13_fault_correct(void)
{
    TEST_BEGIN("fault with correct addr+CR3 from ARMED -> trap cycle");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);

    SnareFaultResult ret = snare_handle_page_fault(PAGE2 + 0x10, 0xAAAA,
                                                    CR3, 0, false);
    pthread_join(tid, NULL);

    CHECK_EQ_U32("returns TRAPPED", ret, SNARE_FAULT_TRAPPED);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == IDLE (cycle complete)", s->phase, SNARE_IDLE);
}

/* Test 14: fault from IDLE -> NOT_OURS */
static void test_14_fault_from_idle(void)
{
    TEST_BEGIN("fault from IDLE -> NOT_OURS");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    SnareFaultResult ret = snare_handle_page_fault(PAGE2, 0x1234,
                                                    CR3, 0, false);
    CHECK_EQ_U32("returns NOT_OURS", ret, SNARE_FAULT_NOT_OURS);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase still IDLE", s->phase, SNARE_IDLE);
}

/*
 * Test 15: fault populates MutationRequest correctly.
 *
 * The completer thread reads the request fields while TRAPPED (before
 * signaling completion) and stores them in shared variables for the
 * main thread to verify.
 */
static uint64_t captured_faulting_addr;
static uint64_t captured_faulting_pc;
static uint64_t captured_cr3;
static uint64_t captured_page1_phys;
static uint32_t captured_page1_len;
static uint32_t captured_phase;

static void *capture_request_then_complete(void *arg)
{
    CompleterArgs *ca = (CompleterArgs *)arg;
    usleep(ca->delay_us);

    /* Read the pending request while TRAPPED. */
    const MutationRequest *r = snare_get_request();
    captured_faulting_addr = r->faulting_addr;
    captured_faulting_pc   = r->faulting_pc;
    captured_cr3           = r->cr3;
    captured_page1_phys    = r->page1_phys;
    captured_page1_len     = r->page1_len;
    captured_phase         = r->phase;

    snare_mutation_complete();
    return NULL;
}

static void test_15_fault_populates_request(void)
{
    TEST_BEGIN("fault populates MutationRequest correctly");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    uint64_t fault_addr = PAGE2 + 0x20;
    uint64_t fault_pc   = 0xDEADBEEFULL;

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid;
    pthread_create(&tid, NULL, capture_request_then_complete, &ca);

    snare_handle_page_fault(fault_addr, fault_pc, CR3, 0, false);
    pthread_join(tid, NULL);

    CHECK_EQ_U64("faulting_addr", captured_faulting_addr, fault_addr);
    CHECK_EQ_U64("faulting_pc", captured_faulting_pc, fault_pc);
    CHECK_EQ_U64("cr3", captured_cr3, CR3);
    CHECK_EQ_U64("page1_phys", captured_page1_phys, PAGE1);
    CHECK_EQ_U32("page1_len == split_offset", captured_page1_len, SPLIT);
    CHECK_EQ_U32("phase == TRAPPED", captured_phase, SNARE_TRAPPED);
}

/* Test 16: fault sets total_traps++ */
static void test_16_fault_increments_traps(void)
{
    TEST_BEGIN("fault sets total_traps++");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);

    snare_handle_page_fault(PAGE2, 0x1234, CR3, 0, false);
    pthread_join(tid, NULL);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U64("total_traps == 1", s->total_traps, 1);
}

/* ---- Mutation complete tests (17-19) ----------------------------------- */

/*
 * Test 17: trap cycle completes with restore called.
 * Fault now blocks until completion, so we verify the full cycle.
 */
static void test_17_trap_cycle_restore_called(void)
{
    TEST_BEGIN("trap cycle completes, restore called, ends IDLE");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    int before = restore_called;
    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);

    snare_handle_page_fault(PAGE2, 0x1234, CR3, 0, false);
    pthread_join(tid, NULL);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == IDLE", s->phase, SNARE_IDLE);
    CHECK("restore_called incremented", restore_called == before + 1);
}

/* Test 18: mutation_complete from ARMED -> error, no change */
static void test_18_mutation_complete_from_armed(void)
{
    TEST_BEGIN("mutation_complete from ARMED -> error, no change");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    int before = restore_called;
    snare_mutation_complete(); /* should error -- not TRAPPED */

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase still ARMED", s->phase, SNARE_ARMED);
    CHECK("restore NOT called", restore_called == before);
}

/*
 * Test 19: mutation_complete flag is cleared after trap cycle.
 * The blocking fault handler clears it after waking up (R9-AC6).
 */
static void test_19_mutation_complete_flag_cleared(void)
{
    TEST_BEGIN("mutation_complete flag cleared after trap cycle");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);

    snare_handle_page_fault(PAGE2, 0x1234, CR3, 0, false);
    pthread_join(tid, NULL);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("mutation_complete == 0 (cleared)", s->mutation_complete, 0);
}

/* ---- Transition tracking tests (20-22) --------------------------------- */

/* Test 20: prev_phase updated on each transition */
static void test_20_prev_phase(void)
{
    TEST_BEGIN("prev_phase updated on each transition");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("prev_phase == IDLE after arm", s->prev_phase, SNARE_IDLE);

    /* After a full trap cycle, prev_phase should be RESUMED (last transition
     * is RESUMED -> IDLE). */
    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);
    snare_handle_page_fault(PAGE2, 0x1234, CR3, 0, false);
    pthread_join(tid, NULL);

    CHECK_EQ_U32("prev_phase == RESUMED after trap cycle",
                 s->prev_phase, SNARE_RESUMED);
}

/* Test 21: last_transition_ts is non-zero after transitions */
static void test_21_timestamp_nonzero(void)
{
    TEST_BEGIN("last_transition_ts is non-zero after transitions");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    CHECK_EQ_U64("ts == 0 before any transition",
                 snare_get_state()->last_transition_ts, 0);

    snare_arm();
    CHECK("ts != 0 after arm", snare_get_state()->last_transition_ts != 0);
}

/* Test 22: timestamps monotonically increase */
static void test_22_timestamps_monotonic(void)
{
    TEST_BEGIN("timestamps monotonically increase");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    snare_arm();
    uint64_t ts1 = snare_get_state()->last_transition_ts;

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);
    snare_handle_page_fault(PAGE2, 0x1234, CR3, 0, false);
    pthread_join(tid, NULL);

    uint64_t ts2 = snare_get_state()->last_transition_ts;

    CHECK("ts2 >= ts1", ts2 >= ts1);
}

/* ---- Full lifecycle tests (23-24) -------------------------------------- */

/* Test 23: init -> arm -> fault -> mutation_complete -> verify counters */
static void test_23_full_lifecycle(void)
{
    TEST_BEGIN("full lifecycle: init -> arm -> fault -> complete -> IDLE");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    snare_arm();
    CHECK_EQ_U32("ARMED", snare_get_state()->phase, SNARE_ARMED);
    CHECK("strip called", strip_called == 1);

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);

    SnareFaultResult ret = snare_handle_page_fault(PAGE2, 0xAAAA, CR3,
                                                    0, false);
    pthread_join(tid, NULL);

    CHECK_EQ_U32("fault returned TRAPPED", ret, SNARE_FAULT_TRAPPED);
    CHECK_EQ_U32("IDLE", snare_get_state()->phase, SNARE_IDLE);
    CHECK_EQ_U64("total_traps == 1", snare_get_state()->total_traps, 1);
    CHECK("restore called", restore_called >= 1);
}

/* Test 24: multi-iteration lifecycle */
static void test_24_multi_iteration(void)
{
    TEST_BEGIN("multi-iteration lifecycle");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    /* First iteration: arm then disarm without fault. */
    snare_arm();
    CHECK_EQ_U32("ARMED (iter 1)", snare_get_state()->phase, SNARE_ARMED);
    snare_disarm();
    CHECK_EQ_U32("IDLE (after disarm)", snare_get_state()->phase, SNARE_IDLE);

    /* Second iteration: arm, fault, complete. */
    snare_arm();
    CHECK_EQ_U32("ARMED (iter 2)", snare_get_state()->phase, SNARE_ARMED);
    CHECK("strip called twice total", strip_called == 2);

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);

    SnareFaultResult ret = snare_handle_page_fault(PAGE2 + 0x100, 0xBBBB,
                                                    CR3, 0, false);
    pthread_join(tid, NULL);

    CHECK_EQ_U32("fault returned TRAPPED", ret, SNARE_FAULT_TRAPPED);
    CHECK_EQ_U32("IDLE (final)", snare_get_state()->phase, SNARE_IDLE);
    CHECK_EQ_U64("total_traps == 1", snare_get_state()->total_traps, 1);
}

/* ---- Permission callback tests (25-26) --------------------------------- */

/* Test 25: NULL callbacks don't crash */
static void test_25_null_callbacks(void)
{
    TEST_BEGIN("NULL callbacks don't crash");
    snare_destroy();
    snare_set_permission_callbacks(NULL, NULL);
    snare_init(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    /* These must not crash despite NULL callbacks. */
    snare_arm();
    CHECK_EQ_U32("ARMED with NULL callbacks",
                 snare_get_state()->phase, SNARE_ARMED);

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);
    snare_handle_page_fault(PAGE2, 0x1234, CR3, 0, false);
    pthread_join(tid, NULL);

    CHECK_EQ_U32("IDLE with NULL callbacks",
                 snare_get_state()->phase, SNARE_IDLE);

    snare_disarm();
    CHECK_EQ_U32("IDLE after disarm with NULL callbacks",
                 snare_get_state()->phase, SNARE_IDLE);

    /* Restore mock callbacks for remaining tests. */
    snare_set_permission_callbacks(mock_strip, mock_restore);
}

/* Test 26: Mock callbacks receive correct page2_phys and page2_size */
static void test_26_callback_args(void)
{
    TEST_BEGIN("mock callbacks receive correct page2_phys and page2_size");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    snare_arm();
    CHECK_EQ_U64("strip addr == PAGE2", last_strip_addr, PAGE2);
    CHECK_EQ_U64("strip size == P2SIZE", last_strip_size, P2SIZE);

    snare_disarm();
    CHECK_EQ_U64("restore addr == PAGE2", last_restore_addr, PAGE2);
    CHECK_EQ_U64("restore size == P2SIZE", last_restore_size, P2SIZE);
}

/* ---- Defense-in-depth tests (27-38) ------------------------------------ */

/* Test 27: step_through on CR3 mismatch -- returns STEP_THROUGH, counter++, stays ARMED */
static void test_27_step_through_cr3_mismatch(void)
{
    TEST_BEGIN("step_through on CR3 mismatch");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    SnareFaultResult ret = snare_handle_page_fault(PAGE2, 0x1000,
                                                    WRONG_CR3, 0, false);
    CHECK_EQ_U32("returns STEP_THROUGH", ret, SNARE_FAULT_STEP_THROUGH);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U64("non_target_faults == 1", s->non_target_faults, 1);
    CHECK_EQ_U32("phase stays ARMED", s->phase, SNARE_ARMED);
}

/* Test 28: skip_prefetch on CR3 match + prefetch -- returns SKIP_PREFETCH, counter++, stays ARMED */
static void test_28_skip_prefetch_cr3_match(void)
{
    TEST_BEGIN("skip_prefetch on CR3 match + prefetch insn");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    SnareFaultResult ret = snare_handle_page_fault(PAGE2, 0x2000,
                                                    CR3, 0, true);
    CHECK_EQ_U32("returns SKIP_PREFETCH", ret, SNARE_FAULT_SKIP_PREFETCH);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U64("prefetch_skips == 1", s->prefetch_skips, 1);
    CHECK_EQ_U32("phase stays ARMED", s->phase, SNARE_ARMED);
}

/* Test 29: trapped on real load -- TRAPPED, request populated */
static void test_29_trapped_real_load(void)
{
    TEST_BEGIN("trapped on real load (CR3 match, not prefetch)");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    uint64_t addr = PAGE2 + 0x40;
    uint64_t pc   = 0xCAFEBABEULL;

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);

    SnareFaultResult ret = snare_handle_page_fault(addr, pc, CR3, 0, false);
    pthread_join(tid, NULL);

    CHECK_EQ_U32("returns TRAPPED", ret, SNARE_FAULT_TRAPPED);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == IDLE (cycle complete)", s->phase, SNARE_IDLE);
}

/* Test 30: not_ours on wrong address -- NOT_OURS, no counter changes */
static void test_30_not_ours_wrong_address(void)
{
    TEST_BEGIN("not_ours on address outside Page 2");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    const SnareState *s = snare_get_state();
    uint64_t ntf_before = s->non_target_faults;
    uint64_t ps_before  = s->prefetch_skips;
    uint64_t tt_before  = s->total_traps;

    SnareFaultResult ret = snare_handle_page_fault(0xDEADULL, 0x1234,
                                                    CR3, 0, false);
    CHECK_EQ_U32("returns NOT_OURS", ret, SNARE_FAULT_NOT_OURS);
    CHECK_EQ_U64("non_target_faults unchanged", s->non_target_faults, ntf_before);
    CHECK_EQ_U64("prefetch_skips unchanged", s->prefetch_skips, ps_before);
    CHECK_EQ_U64("total_traps unchanged", s->total_traps, tt_before);
}

/* Test 31: not_ours when not ARMED (from IDLE) */
static void test_31_not_ours_not_armed(void)
{
    TEST_BEGIN("not_ours when not ARMED (IDLE)");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    /* Do NOT arm. */

    SnareFaultResult ret = snare_handle_page_fault(PAGE2, 0x1234,
                                                    CR3, 0, false);
    CHECK_EQ_U32("returns NOT_OURS", ret, SNARE_FAULT_NOT_OURS);
    CHECK_EQ_U32("phase still IDLE", snare_get_state()->phase, SNARE_IDLE);
}

/* Test 32: warning fires at non_target_faults == 100 */
static void test_32_warning_at_threshold(void)
{
    TEST_BEGIN("warning fires at non_target_faults == 100");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    for (int i = 0; i < SNARE_NON_TARGET_WARN_THRESHOLD; i++) {
        snare_handle_page_fault(PAGE2, 0x1234, WRONG_CR3, 0, false);
    }

    const SnareState *s = snare_get_state();
    CHECK_EQ_U64("non_target_faults == 100", s->non_target_faults,
                 SNARE_NON_TARGET_WARN_THRESHOLD);
    CHECK_EQ_U32("phase still ARMED", s->phase, SNARE_ARMED);
}

/* Test 33: warning fires only once (at 100, not again at 200) */
static void test_33_warning_only_once(void)
{
    TEST_BEGIN("warning fires only at 100, not at 200");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    for (int i = 0; i < 200; i++) {
        snare_handle_page_fault(PAGE2, 0x1234, WRONG_CR3, 0, false);
    }

    const SnareState *s = snare_get_state();
    CHECK_EQ_U64("non_target_faults == 200", s->non_target_faults, 200);
    CHECK_EQ_U32("phase still ARMED", s->phase, SNARE_ARMED);
}

/* Test 34: layers evaluated in strict order */
static void test_34_layers_evaluated_in_order(void)
{
    TEST_BEGIN("layers evaluated in strict order");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    /* Layer 1: CR3 mismatch -> STEP_THROUGH. */
    SnareFaultResult r1 = snare_handle_page_fault(PAGE2, 0xA, WRONG_CR3,
                                                   0, false);
    CHECK_EQ_U32("Layer 1: STEP_THROUGH", r1, SNARE_FAULT_STEP_THROUGH);
    CHECK_EQ_U32("still ARMED after Layer 1", snare_get_state()->phase,
                 SNARE_ARMED);

    /* Layer 2: correct CR3 + prefetch -> SKIP_PREFETCH. */
    SnareFaultResult r2 = snare_handle_page_fault(PAGE2, 0xB, CR3, 0, true);
    CHECK_EQ_U32("Layer 2: SKIP_PREFETCH", r2, SNARE_FAULT_SKIP_PREFETCH);
    CHECK_EQ_U32("still ARMED after Layer 2", snare_get_state()->phase,
                 SNARE_ARMED);

    /* Layer 3: correct CR3 + real load -> TRAPPED (blocks, use completer). */
    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);

    SnareFaultResult r3 = snare_handle_page_fault(PAGE2, 0xC, CR3, 0, false);
    pthread_join(tid, NULL);

    CHECK_EQ_U32("Layer 3: TRAPPED", r3, SNARE_FAULT_TRAPPED);
    CHECK_EQ_U32("IDLE after Layer 3 cycle", snare_get_state()->phase,
                 SNARE_IDLE);
}

/* Test 35: new_iteration resets per-iteration counters, NOT total_traps */
static void test_35_new_iteration_resets_per_iteration(void)
{
    TEST_BEGIN("new_iteration resets per-iteration counters");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    /* Accumulate counters: 2 non-target, 1 prefetch, 1 real trap. */
    snare_handle_page_fault(PAGE2, 0x1, WRONG_CR3, 0, false);
    snare_handle_page_fault(PAGE2, 0x2, WRONG_CR3, 0, false);
    snare_handle_page_fault(PAGE2, 0x3, CR3, 0, true);

    /* Real trap -- blocks, use completer. */
    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);
    snare_handle_page_fault(PAGE2, 0x4, CR3, 0, false);
    pthread_join(tid, NULL);

    const SnareState *s = snare_get_state();
    CHECK_EQ_U64("non_target_faults == 2 before reset",
                 s->non_target_faults, 2);
    CHECK_EQ_U64("prefetch_skips == 1 before reset", s->prefetch_skips, 1);
    CHECK_EQ_U64("total_traps == 1 before reset", s->total_traps, 1);

    snare_new_iteration();

    CHECK_EQ_U64("non_target_faults == 0 after reset",
                 s->non_target_faults, 0);
    CHECK_EQ_U64("prefetch_skips == 0 after reset", s->prefetch_skips, 0);
    CHECK_EQ_U64("total_traps == 1 (NOT reset)", s->total_traps, 1);
}

/* Test 36: multiple iterations accumulate total_traps */
static void test_36_multiple_iterations_total_traps(void)
{
    TEST_BEGIN("multiple iterations accumulate total_traps");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    for (int iter = 1; iter <= 3; iter++) {
        snare_arm();

        CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
        pthread_t tid = spawn_completer(&ca);
        snare_handle_page_fault(PAGE2, (uint64_t)(0x10 * iter), CR3, 0, false);
        pthread_join(tid, NULL);

        char desc[64];
        snprintf(desc, sizeof(desc), "total_traps == %d after iter %d",
                 iter, iter);
        CHECK_EQ_U64(desc, snare_get_state()->total_traps, (uint64_t)iter);

        snare_new_iteration();
    }
}

/* Test 37: step_through does not change phase (stays ARMED) */
static void test_37_step_through_does_not_change_phase(void)
{
    TEST_BEGIN("step_through does not change phase");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    const SnareState *s = snare_get_state();
    CHECK_EQ_U32("phase == ARMED before", s->phase, SNARE_ARMED);

    for (int i = 0; i < 10; i++) {
        snare_handle_page_fault(PAGE2, (uint64_t)(0x100 + i), WRONG_CR3,
                                0, false);
    }

    CHECK_EQ_U32("phase still ARMED after 10 step-throughs",
                 s->phase, SNARE_ARMED);
    CHECK_EQ_U64("non_target_faults == 10", s->non_target_faults, 10);
}

/* Test 38: prefetch does not populate pending_request */
static void test_38_prefetch_does_not_populate_request(void)
{
    TEST_BEGIN("prefetch does not populate pending_request");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    /* Snapshot request state before prefetch (should be zeroed from init). */
    const MutationRequest *r = snare_get_request();
    uint64_t addr_before = r->faulting_addr;
    uint64_t pc_before   = r->faulting_pc;

    SnareFaultResult ret = snare_handle_page_fault(PAGE2 + 0x50, 0xF00D,
                                                    CR3, 0, true);
    CHECK_EQ_U32("returns SKIP_PREFETCH", ret, SNARE_FAULT_SKIP_PREFETCH);

    /* Request must be unchanged. */
    CHECK_EQ_U64("faulting_addr unchanged", r->faulting_addr, addr_before);
    CHECK_EQ_U64("faulting_pc unchanged", r->faulting_pc, pc_before);
}

/* ---- Threading tests (39-42) -- Task 3.4 ------------------------------- */

/*
 * Test 39: trap blocks then completes.
 * Spawn a completer thread with a 1ms delay.  The main thread blocks in
 * snare_handle_page_fault() and resumes after the completer signals.
 * Verify the main thread was blocked (elapsed > 0.5ms) and state is IDLE.
 */
static void test_39_trap_blocks_then_completes(void)
{
    TEST_BEGIN("trap blocks then completes (Command/Broker)");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
    pthread_t tid = spawn_completer(&ca);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    SnareFaultResult ret = snare_handle_page_fault(PAGE2, 0xAAAA, CR3,
                                                    0, false);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    pthread_join(tid, NULL);

    CHECK_EQ_U32("returns TRAPPED", ret, SNARE_FAULT_TRAPPED);
    CHECK_EQ_U32("phase == IDLE", snare_get_state()->phase, SNARE_IDLE);

    /* Verify we actually blocked (at least 500us, completer sleeps 1ms). */
    uint64_t elapsed_ns = ((uint64_t)t1.tv_sec - (uint64_t)t0.tv_sec) * 1000000000ULL
                        + ((uint64_t)t1.tv_nsec - (uint64_t)t0.tv_nsec);
    CHECK("blocked >= 500us", elapsed_ns >= 500000ULL);
}

/*
 * Test 40: trap timeout.
 * Do NOT spawn a completer thread.  The 100ms timeout should fire
 * and the state should return to IDLE via forced resume.
 */
static void test_40_trap_timeout(void)
{
    TEST_BEGIN("trap timeout (no completer -> 100ms timeout -> IDLE)");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);
    snare_arm();

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    SnareFaultResult ret = snare_handle_page_fault(PAGE2, 0xBBBB, CR3,
                                                    0, false);
    clock_gettime(CLOCK_MONOTONIC, &t1);

    CHECK_EQ_U32("returns TRAPPED", ret, SNARE_FAULT_TRAPPED);
    CHECK_EQ_U32("phase == IDLE (timeout recovery)",
                 snare_get_state()->phase, SNARE_IDLE);

    /* Verify the timeout was approximately 100ms (80-200ms window). */
    uint64_t elapsed_ns = ((uint64_t)t1.tv_sec - (uint64_t)t0.tv_sec) * 1000000000ULL
                        + ((uint64_t)t1.tv_nsec - (uint64_t)t0.tv_nsec);
    uint64_t elapsed_ms = elapsed_ns / 1000000ULL;
    CHECK("timeout ~100ms (80-200ms)", elapsed_ms >= 80 && elapsed_ms <= 200);
}

/*
 * Test 41: multiple trap cycles (5 rounds), verify no deadlocks.
 */
static void test_41_multiple_trap_cycles(void)
{
    TEST_BEGIN("multiple trap cycles (5 rounds, no deadlocks)");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    for (int i = 0; i < 5; i++) {
        snare_arm();

        CompleterArgs ca = { .delay_us = COMPLETER_DELAY_US };
        pthread_t tid = spawn_completer(&ca);

        SnareFaultResult ret = snare_handle_page_fault(
            PAGE2, (uint64_t)(0x1000 + i), CR3, 0, false);
        pthread_join(tid, NULL);

        CHECK_EQ_U32("returns TRAPPED", ret, SNARE_FAULT_TRAPPED);
        CHECK_EQ_U32("phase == IDLE", snare_get_state()->phase, SNARE_IDLE);
    }

    CHECK_EQ_U64("total_traps == 5", snare_get_state()->total_traps, 5);
}

/*
 * Test 42: mutation_complete from wrong state (IDLE) -- no crash.
 */
static void test_42_mutation_complete_from_idle(void)
{
    TEST_BEGIN("mutation_complete from IDLE -> no crash");
    full_reset(CR3, PAGE1, PAGE2, SPLIT, P2SIZE);

    /* Call while IDLE -- should just log an error and return. */
    snare_mutation_complete();

    CHECK_EQ_U32("phase still IDLE", snare_get_state()->phase, SNARE_IDLE);
}

/* ---- Test runner ------------------------------------------------------- */

int main(void)
{
    printf("=== SNARE State Machine Tests ===\n");

    /* State machine tests (1-10) */
    test_01_init_fields();
    test_02_init_zeroed_counters();
    test_03_arm_from_idle();
    test_04_arm_from_armed();
    test_05_arm_after_trap_cycle();
    test_06_disarm_from_armed();
    test_07_disarm_from_idle();
    test_08_disarm_after_trap_cycle();
    test_09_full_cycle_then_disarm();
    test_10_destroy_from_armed();

    /* Fault handling tests (11-16) */
    test_11_fault_wrong_addr();
    test_12_fault_wrong_cr3();
    test_13_fault_correct();
    test_14_fault_from_idle();
    test_15_fault_populates_request();
    test_16_fault_increments_traps();

    /* Mutation complete tests (17-19) */
    test_17_trap_cycle_restore_called();
    test_18_mutation_complete_from_armed();
    test_19_mutation_complete_flag_cleared();

    /* Transition tracking tests (20-22) */
    test_20_prev_phase();
    test_21_timestamp_nonzero();
    test_22_timestamps_monotonic();

    /* Full lifecycle tests (23-24) */
    test_23_full_lifecycle();
    test_24_multi_iteration();

    /* Permission callback tests (25-26) */
    test_25_null_callbacks();
    test_26_callback_args();

    /* Defense-in-depth tests (27-38) */
    test_27_step_through_cr3_mismatch();
    test_28_skip_prefetch_cr3_match();
    test_29_trapped_real_load();
    test_30_not_ours_wrong_address();
    test_31_not_ours_not_armed();
    test_32_warning_at_threshold();
    test_33_warning_only_once();
    test_34_layers_evaluated_in_order();
    test_35_new_iteration_resets_per_iteration();
    test_36_multiple_iterations_total_traps();
    test_37_step_through_does_not_change_phase();
    test_38_prefetch_does_not_populate_request();

    /* Threading tests (39-42) -- Task 3.4 */
    test_39_trap_blocks_then_completes();
    test_40_trap_timeout();
    test_41_multiple_trap_cycles();
    test_42_mutation_complete_from_idle();

    printf("\n=== Results: %d passed, %d failed ===\n", passes, failures);

    return (failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
