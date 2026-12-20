# Isolated Custom Toolchain & Clean Rebuild Log

Project root: `<BACKUP_DIR>`
Manifest: `manifest\custom_toolchain_manifest.json`

All downloads, extracted toolchains, copied sources, and compiled binaries live strictly inside `JioBharat_Backup\tools\`. No global packages were installed, `C:\msys64` was not modified, `tools\spd_dump64\`, `tools\t117_fdl1.bin`, `source\spreadtrum_flash\`, and `bootrom\*` remain untouched (SHA-256 verified), and the phone was not touched.

---

## 1. Official Downloads & SHA-256 Verification (`tools\toolchain_downloads\`)

| Archive | Official URL | Size | SHA-256 | Verified Against | Extracted To |
|---|---|---:|---|---|---|
| `libusb-1.0.30.7z` | `https://github.com/libusb/libusb/releases/download/v1.0.30/libusb-1.0.30.7z` (`v1.0.30`, `2026-05-17`) | 7,484,182 B | `7fb1dfec805b97983763d7d0ae244320da12add1003d4249c96cc4d586398c79` | GitHub API release `digest` (`MATCH`) | `tools\libusb\` |
| `arm-gnu-toolchain-14.2.rel1-mingw-w64-x86_64-arm-none-eabi.zip` | `https://developer.arm.com/-/media/Files/downloads/gnu/14.2.rel1/binrel/arm-gnu-toolchain-14.2.rel1-mingw-w64-x86_64-arm-none-eabi.zip` | 312,299,563 B | `f074615953f76036e9a51b87f6577fdb4ed8e77d3322a6f68214e92e7859888f` | Official `.sha256asc` (`MATCH`) | `tools\arm-gnu-toolchain\` |

`source\spreadtrum_flash\` (`3d0582579f3521f35a4937b2e871312e4dd6c308`) was copied unmodified to `tools\custom_src\spreadtrum_flash\`. (`git status --short` on `source\spreadtrum_flash` is empty.)

---

## 2. Clean Build: `tools\custom_build\spd_dump.exe`

- **Compiler:** existing `C:\msys64\ucrt64\bin\gcc.exe` (`16.2.0`, unmodified).
- **Headers/import lib:** staged `tools\libusb\include\libusb.h` into `tools\libusb\inc_wrap\libusb-1.0\libusb.h` (so `#include <libusb-1.0/libusb.h>` works with zero source edits) and linked directly against `tools\libusb\MinGW64\static\libusb-1.0.dll.a` (avoiding PowerShell 5.1 splitting `-lusb-1.0` on `.`).
- **Command flags:** `-s -O2 -Wall -Wextra -std=c99 -pedantic -DUSE_LIBUSB=1 -static-libgcc -I<inc_wrap> <spd_dump.c> <libusb-1.0.dll.a>`
- **Warnings / errors:** `0` warnings, `0` errors.
- **Outputs:**
  - `tools\custom_build\spd_dump.exe` — `101,376` B, SHA-256 `138f8b23b5e442eec809ee2a54af77d8e55053c51126f39ae544b5869fa782cd`
  - `tools\custom_build\libusb-1.0.dll` — `243,444` B, SHA-256 `5bd409849825009b6fe25861a6147f76d256aab248f07049d78387e3bff12d94` (copied from `MinGW64\dll\libusb-1.0.dll`)
- **PE imports:** `KERNEL32.dll`, Windows UCRT `api-ms-win-crt-*.dll`, and `libusb-1.0.dll` (no `libgcc_s_seh-1.dll` or `libwinpthread-1.dll`). `libusb-1.0.dll` imports `KERNEL32.dll`, `msvcrt.dll`, `USER32.dll`.
- **Verification:**
  - Strings present: `read_efuse=True`, `dump_efuse=True`, `t117_exec_dist=True`, `read_mem=True`.
  - Smoke test with bare `PATH=C:\Windows\System32` and `--no-such-opt` (runs after `libusb_init(NULL)` without opening any USB device): `rc=1`, `stderr='unknown option'`.

---

## 3. Clean Build: `tools\custom_build\t117_fdl1_clean.bin`

- **Compiler:** `tools\arm-gnu-toolchain\bin\arm-none-eabi-gcc.exe` (`14.2.1 20241119`, Arm GNU Toolchain `14.2.Rel1`).
- **Sources:** `start.s`, `entry.c`, `common.c`, `usbio.c`, `packet.c`, `channel.c`, `main.c`, `sdram_init.c` (unmodified copy under `tools\custom_src\spreadtrum_flash\t117_fdl\`).
- **CFLAGS (C files):** `-Os -Wall -Wextra -funsigned-char -fno-PIE -ffreestanding -mcpu=cortex-a7 -mthumb -mno-unaligned-access -fno-strict-aliasing -fomit-frame-pointer -ffunction-sections -fdata-sections -DCHIP=0 -DWITH_EFUSE=1 -flto` (`start.s` assembled with `-c`).
- **LFLAGS:** `-static -nostartfiles -nodefaultlibs -nostdlib -Wl,-T,ums9117_fdl1.ld -Wl,--gc-sections -Wl,-z,notext -mcpu=cortex-a7 -Os -flto` (`-Wl,-z,notext` accepted by `arm-none-eabi` ld).
- **Output:** `arm-none-eabi-objcopy -O binary -j .text` -> `tools\custom_build\t117_fdl1_clean.bin`.
- **Warnings / errors:** `0` warnings, `0` errors.
- **Size & memory layout (`ums9117_fdl1.ld`):**
  - `.bin` size: **`7,508` B (`0x1d54`)** — only `+128` B over official `7,380` B release, leaving `17,068` B headroom before the `0x2000` stack (`IMAGE_SIZE = 0x8000` = `32,768` B).
  - `.bss`: `0x0040..0x52c4` (`21,124` B, `3,388` B headroom below `0x6000`).
  - Image: `0x6200..0x7f54`; stack: `0x7f60..0x9f60`.
  - SHA-256: `263f66a96810b3cbc9ea8b2440ef98e18c95b29e537a8aa396a08aaec8948165` (MD5 `68362ff21c2d69187619d2a158699e21`).
- **Verification (`arm-none-eabi-objdump` + binary diff):**
  - DHTB v1 header (`+0x000..+0x1ff`, `+0x30 = 0`) and dummy signature descriptor + blob (`+0x200..+0x493`) are **byte-identical** to official `tools\t117_fdl1.bin`.
  - `read_efuse` (`0x6566`) **PRESENT**: `7ab6: movw r2, #25958 @ 0x6566` inside `entry_main`, with literal pool `0x402e0000`, `0x40240000`, `0x40241000`, `0x40241100`.
  - `SDRAM_INIT == 2` **PRESENT**: `7b4a: add.w r3, r3, #0x80000000` -> `7b66: bl sdram_init` (`0x6cac`), `"DDR init start"` string present.
  - **`-mno-unaligned-access` confirmed in `dl_escapedata` (`0x67f4`):** CRC trailer is written with two byte stores (`680c: strb r3, [r4, r5]`, `6812: strb r0, [r4, r5]`) — no unaligned `strh` fault risk on odd packets (fixes commit `0cae853` class of bug).

---

## 4. Untouched Originals Check & Notes

- Verified unchanged:
  - `tools\t117_fdl1.bin` (`062d5e1a...`)
  - `tools\spd_dump64\spd_dump.exe` (`54cdfc83...`)
  - `tools\spd_dump64\libusb-1.0.dll` (`76055314...`)
- **Integration note:** `tools\scripts\safe_spd_wrapper.py` currently denies `read_efuse` (because release `1.20260403` `spd_dump.exe` lacked it). Once ready to run `read_efuse` with `tools\custom_build\spd_dump.exe` + `t117_fdl1_clean.bin` (or the upcoming `0x6e69` SPI-NAND probe build), `safe_spd_wrapper.py` will need `read_efuse` (and any new read-only probe opcode wrapper command) reviewed/added by `@brom-prep` + `@verifier`.
- Ready to implement & compile the read-only `0x6e69` SPI-NAND probe from `logs\spi_nand_probe_spec.md` into `tools\custom_src\` once directed.
