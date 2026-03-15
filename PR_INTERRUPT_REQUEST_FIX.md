# Fix: Clear cpu->interrupt_request on syx snapshot restore

Created: 2026-03-15

## Problem

Non-deterministic crash artifacts during fuzzing. Crashes detected during
campaign runs cannot be reproduced on replay. Observed on wifi-ie (die()
crash from KASAN redzone access), l2cap-conf-rsp (kasan_report timing
artifact), and likely other profiles.

Example: wifi-ie crash `ff56c2c6d01e93fb` — detected as die() during
fuzzing (X4=0xF1F1F1F1, KASAN left redzone pattern), but returns
normally when replayed.

## Root Cause

`syx_snapshot_root_restore()` restores three categories of state:

1. **Device state** (GIC, timers, UART, etc.) via `device_restore_all()`
2. **RAM** (dirty page tracking) via `g_hash_table_foreach(root_restore_rb)`
3. **Block device COW cache** via `syx_cow_cache_flush_highest_layer()`

It does NOT restore `cpu->interrupt_request` — a `uint32_t` field on
`CPUState` (`include/hw/core/cpu.h:508`) that tracks pending interrupt
signals from devices to the vCPU. This field is neither device state
(it's on the CPU, not the GIC) nor memory (it's a host-side QEMU
struct field).

### The sequence

1. **Iteration N**: A kernel timer fires. The GIC signals the CPU by
   calling `cpu_interrupt()`, which sets
   `cpu->interrupt_request |= CPU_INTERRUPT_HARD`.

2. TCG checks `interrupt_request` before each translation block. The
   interrupt is delivered: the kernel timer handler runs, and through
   some kernel path (e.g., touching KASAN shadow memory near a redzone),
   hits `die()`.

3. The harness detects the `die()` breakpoint, records the crash input,
   and calls `restore_fast_snapshot()`.

4. `syx_snapshot_root_restore()` restores GIC state (clearing the
   interrupt at the device level) and RAM, **but `cpu->interrupt_request`
   still has `CPU_INTERRUPT_HARD` set from step 1**.

5. **Iteration N+1**: TCG sees the stale `CPU_INTERRUPT_HARD` flag,
   delivers a spurious interrupt. Depending on exact timing relative to
   instruction execution, this may or may not cause a crash.

6. **On replay**: Fresh QEMU boot, clean `interrupt_request` state.
   Same input executes to completion without the stale interrupt. The
   crash cannot be reproduced.

### Why this also hurts performance

Even when stale interrupts don't cause false crashes, they force TCG to:
- Exit the current translation block early
- Enter the kernel's interrupt handler
- Execute the handler code (wasted cycles)
- Return to the fuzzed code

This overhead is non-trivial. After the fix, wifi-ie improved from
~563 exec/sec to ~762 exec/sec (+35%).

## Fix

Added to `syx_snapshot_root_restore()` in `syx-snapshot.c`, after
`device_restore_all()` and `syx_snapshot_dirty_list_flush()`, before
the periodic TB flush:

```c
CPUState* cpu;
CPU_FOREACH(cpu) {
    qatomic_set(&cpu->interrupt_request, 0);
}
```

### Why this is safe

`device_restore_all()` restores the GIC to its snapshot state. If any
interrupts were legitimately pending at snapshot time, the GIC will
re-assert them on the next `cpu_exec()` entry via its normal signaling
path (which calls `cpu_interrupt()` to set `interrupt_request`).
Clearing `interrupt_request` here simply removes stale signals from
a previous iteration — the GIC remains the authoritative source of
interrupt state.

## Validation

| Test | Before fix | After fix |
|------|-----------|-----------|
| wifi-ie 120s smoke | 563 exec/sec, spurious die() crashes | 762 exec/sec, 0 crashes |
| htt-t2h 60s smoke | 1 unique crash (STATS_CONF, real) | 1 unique crash (STATS_CONF, same) |
| wifi-ie replay | 0/1 reproduced (timing artifact) | N/A (no false crashes to replay) |
| hunter-seeker unit tests | 99 pass | 99 pass |

## Files Changed

- `libafl/syx-snapshot/syx-snapshot.c`: Added interrupt_request clearing
  in `syx_snapshot_root_restore()`
