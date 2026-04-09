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
