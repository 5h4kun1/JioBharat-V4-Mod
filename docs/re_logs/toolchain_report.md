# Toolchain and Executable Verification Report

## 1. `tools\t117_fdl1.bin` Verification
- **DHTB Header Analysis:**
  - **Magic:** `DHTB`
  - **Version:** `01000000` (1.0)
  - **Payload Size:** `6868` bytes (`0x1ad4`)
  - **Total File Size:** `7380` bytes (Header size is 512 bytes, matching Payload + Header = Total).
- **`read_efuse` Support:** 
  - **Yes.** The prebuilt `1.20260403` `t117_fdl1.bin` contains the `read_efuse` sequence. The command magic (`0x6566`) and the efuse registers (`0x40240000` / `0x40241000`) are all present in the binary.
- **`SDRAM_INIT == 2` Support:**
  - **Yes.** The on-demand DDR init is present. Indicators such as the string `DDR init start` and constants like `0x30000000` are embedded in the binary.
- **Git Diff Analysis (`1.20260403..HEAD`):**
  - **`spd_dump.c`**: Added `dump_efuse()` and handler for the `read_efuse` command (`0x6566`). Implements extraction of `chip_id` from serial logs.
  - **`spd_cmd.h`**: No changes.
  - **`t117_fdl/`**: Added `efuse.h` containing base read logic. Modified `Makefile` with `CFLAGS += -DWITH_EFUSE=1`. Added handling for `0x6566` in `main.c` to extract up to 64 efuse entries over serial.
  - **`fphelper_t117/`**: Added `scan_user` command for dialing code discovery (looking for `*#...#` patterns) and `scan_nv1` functions for processing `nv1` dumps.

## 2. Build Requirements
- **`spd_dump.exe`**: 
  - Using MSYS2 `ucrt64`, you will need GCC, GNU `make` (`mingw-w64-ucrt-x86_64-make`), and libusb-1.0 (`mingw-w64-ucrt-x86_64-libusb`).
  - The `Makefile` relies natively on `-lusb-1.0` linking and standard C POSIX capabilities.
- **Custom `t117_fdl1.bin`**:
  - Requires an ARM Cortex-A7 bare-metal cross-compiler like `arm-none-eabi-gcc` or `llvm-mingw`/`clang`.
  - Can be built by overriding the `TOOLCHAIN` variable (`TOOLCHAIN=arm-none-eabi`). Requires `make` and `arm-none-eabi-objcopy` to yield the final `.bin` (as defined in `t117_fdl\Makefile`).
- **`fphelper_t117.exe`**:
  - Exact commands and extracted assets:
    - `./fphelper_t117 flash.bin unpack` -> extracts `init[%u]_%x.bin`, `pinmap.bin`, `keymap.bin`, `tfboot.bin`. Also extracts `ps_addr` internally via `scan_fw`.
    - `./fphelper_t117 user.bin scan_user` -> scans user section for hidden dial codes.
    - `./fphelper_t117 flash.bin {copy|lzdec2|lzdec3} src_offset dst_size output.bin` -> decrypts/decompresses LZ streams.

## 3. Prebuilt Executable Analysis
- **`spd_dump.exe` PE Imports:**
  - Dynamically links against `KERNEL32.dll`, `msvcrt.dll`, and `libusb-1.0.dll`. It is compiled as a standard MinGW executable (using `msvcrt.dll`, unlike newer UCRT).
- **`unpac.exe` (`unpac.c`):**
  - **Usage Flags:** `unpac [-d dir] {list|extract|check} firmware.pac [names]`
  - Used for parsing Spreadtrum `.pac` firmware files, reading the custom `sprd_head_t` / `sprd_file_t` headers and validating CRC16 integrity prior to extracting or listing contained firmwares.