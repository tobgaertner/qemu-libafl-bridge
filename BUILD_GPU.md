# QEMU A6xx GPU Emulation Build Guide

## Overview

This documents the A6xx (Adreno 650) GPU register shim added to the LibAFL QEMU fork
for KGSL kernel driver fuzzing on Meta Quest 2.

## Files Added

- `hw/qcom/graphics/gpu-a6xx.c` — A6xx GPU MMIO register emulation (~460 LOC)
- `hw/qcom/graphics/meson.build` — Build config
- `hw/qcom/graphics/Kconfig` — `CONFIG_A6XX_GPU`
- `hw/qcom/meson.build` — Parent build config
- `hw/qcom/Kconfig` — Parent Kconfig
- `include/hw/qcom/graphics/a6xx_reg.h` — A6xx register offset definitions (~180 defines)

## Build Integration

- `hw/meson.build` — Added `subdir('qcom')`
- `hw/Kconfig` — Added `source qcom/Kconfig`
- `hw/arm/Kconfig` — Added `select A6XX_GPU` to ARM_VIRT config

## Building

```bash
cd /home/tobi/workspace/harvester/qemu-libafl-bridge
mkdir -p build_gpu && cd build_gpu
../configure --target-list=aarch64-softmmu
ninja -j$(nproc) qemu-system-aarch64
```

## Usage

The `a6xx-gpu` device is a SysBus device. Add to QEMU via device tree or `-device`:

```bash
# Check device is available
./qemu-system-aarch64 -device a6xx-gpu,help

# Properties:
#   chipid  - Adreno chip ID (default: 0x06050001 = Adreno 650)
#   trace   - Enable verbose GPU register trace logging (default: off)
```

## GPU Trace Debugging (NFR-3.3)

The A6xx GPU device supports verbose trace logging of all register accesses,
GMU state transitions, and HFI interactions. This is the `--gpu-trace`
equivalent described in NFR-3.3, implemented as a device property.

### Enabling trace logging

```bash
# Enable via device property (recommended)
qemu-system-aarch64 ... -device a6xx-gpu,trace=on

# Combine with -D to log to a file instead of stderr
qemu-system-aarch64 ... -device a6xx-gpu,trace=on -D /tmp/gpu_trace.log

# Disable (default behavior)
qemu-system-aarch64 ... -device a6xx-gpu
```

### What gets logged

When `trace=on`, the `A6XX_TRACE` macro fires for every MMIO access:

- **All register reads**: offset, DWORD index, returned value
- **All register writes**: offset, DWORD index, written value
- **Unhandled register reads**: marked with `unhandled read` prefix
- **Unhandled register writes**: marked with `unhandled write` prefix

Example output:
```
a6xx-gpu: write @0x7e000 (idx=0x1f800) = 0x00000001
a6xx-gpu: write @0x7e000 (idx=0x1f800) = 0x00000000
a6xx-gpu: read  @0x7e070 (idx=0x1f81c) = 0x00000100
a6xx-gpu: read  @0x7e340 (idx=0x1f8d0) = 0x38000000
a6xx-gpu: unhandled read @0x00100 (idx=0x00040) -> 0x00000000
```

### Debugging kgsl_core_init() failures

1. Boot with `trace=on` and kernel `loglevel=15 initcall_debug`
2. Grep the log for `unhandled` to find missing register implementations
3. Cross-reference the DWORD index with `a6xx_reg.h` to identify the register
4. Check the Quest 2 kernel source for what value the driver expects

### Test

```bash
./hunter-seeker/tests/test_gpu_trace.sh
```

## Architecture

The A6xx GPU device provides:
- 1MB MMIO region covering GPU core, GMU, HFI, RSCC, and GPU CC registers
- Chip ID (A6XX_GMU_GENERAL_0) returns Adreno 650 ID
- Power status registers always report ON
- GMU CM3 reset/init handshake (FW_INIT_RESULT)
- HFI control init handshake (HFI_CTRL_STATUS)
- OOB request handling with auto-ACK
- RSCC control request/ACK mirroring
- GBIF halt/ACK mirroring
- Full vmstate for LibAFL snapshot support

## Design Decision

Instead of porting rmalmain's full qcom-virt machine type (which requires ~2000 LOC of core
QEMU infrastructure patches: device_tree.c extensions, sysbus-of, virt.c modifications),
we created a standalone SysBus device that can be added to the existing `virt` machine.
This avoids touching core QEMU code and keeps the merge clean.
