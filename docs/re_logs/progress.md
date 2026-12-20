# JioBharat V4 Firmware Backup Progress Log

Project root: `<BACKUP_DIR>`

## 2026-12-19 — Environment Rebuild, Source Audit, and Chipset Research

### Phase 1: Environment Reconstruction — COMPLETE
- Created directory layout:
  - `tools/`, `firmware/`, `bootrom/`, `partitions/`, `logs/`, `source/`, `manifest/`
- Checked Windows 11 environment (`10.0.26300`, 64-bit) and dependencies:
  - Git `2.52.0.windows.1` installed
  - Python `3.15.2` installed (`cffi`, `cryptography`, `pip`, `pycparser`)
  - Visual Studio Build Tools 2022 (`17.14.45`, complete) with MSVC `14.44.35207` and bundled `cmake.exe` (not on PATH)
  - Visual Studio Build Tools 2026 (`18.12.1`) present but incomplete/canceled
  - MSYS2 (`C:\msys64`) present with `ucrt64\bin\gcc.exe`, no `make`, no `libusb`, no ARM cross-compiler
  - Driver Store contains `sprd_u2s_diag.inf` (`oem380.inf`, `libwdi` WinUSB driver for `USB\VID_1782&PID_4D00`) as well as UNISOC `rdavcom.inf` (`oem373.inf`), `sprdadb.inf` (`oem11.inf`), and `sprdvmdm.inf` (`oem372.inf`)
  - No SPRD/UNISOC phone currently connected (read-only PnP check)
- Cloned official repository:
  - `https://github.com/ilyakurdyukov/spreadtrum_flash` -> `source\spreadtrum_flash`
  - HEAD commit: `3d0582579f3521f35a4937b2e871312e4dd6c308` (`2026-10-07`)
- Downloaded official release `1.20260403` assets into `tools\`:
  - `spd_dump64.zip` (222,505 bytes, SHA-256 `402ce5b3b06681947655f804fa009990922d2905302b65b9905c00f2ffda056b`) — VERIFIED
  - `t117_fdl1.bin` (7,380 bytes, SHA-256 `062d5e1a298c0e378eeefcc67dddba6fd4d6be10a683511c849ec59c17fb7414`) — VERIFIED (identical to `1.20251102`)
  - `nor_fdl1.bin` (5,532 bytes, SHA-256 `53a9c699d16b55413907d08b9c9a66899717b29c70b90113c22e2846970e29b1`) — VERIFIED
- Extracted `spd_dump64.zip` into `tools\spd_dump64\` (original zip preserved untouched):
  - `spd_dump.exe` (90,112 bytes, SHA-256 `54cdfc833003728f459db5c611f7d47c610384be45f4fea7ff7042bd67683c34`) — runnable, PE timestamp `2026-04-01 06:30:56 UTC`
  - `libusb-1.0.dll` (214,745 bytes, SHA-256 `76055314e4e69641fb889e88b858bcc14b50aff06f197e5f8d5a112ba2e13ed7`)
  - `fphelper_t117.exe` (50,176 bytes, SHA-256 `ff062129deec5a010f254f421f9dcb3c6f40918b559410ee6282a74b3dddc407`) — runnable
  - `fphelper.exe` (65,024 bytes, SHA-256 `b704680ea1b73afe78a2e4d1135dfef5a592425f40efc33c1dd255aae08083f0`)
  - `unpac.exe` (41,984 bytes, SHA-256 `5df0cbe1376e665cb74a6754d4aa0c0dd7ac781cde86d7e8a145f4753fc3257a`) — runnable
- Recorded origins and hashes in `manifest\tools_manifest.json`, `manifest\github_releases.json`, and `manifest\environment_manifest.json`.
- No third-party firmware or FDL files were downloaded.

### Phase 2: Platform / Chipset Identification — RESEARCH COMPLETE (Hardware Storage Pending Verification)
- **Confirmed from source (`t117_fdl\entry.c:179`, `spd_dump.c:1325`) & upstream issues**:
  - `0x98180001` is read from register `0x402e00fc` and identifies the **UNISOC UMS9117** family (`(id ^ 0x98180000) >> 16 == 0`), which encompasses chips marketed as **T107 / T117** (and related UMS9117-L/S variants).
  - Both `t117_fdl1.bin` load address `0x6200` and RAM/FDL2 base `0x80000000` / `0x80100000` match the UMS9117 memory map.
  - External sources identify JioBharat V4 (model `JBV191M2`) as using Unisoc T107 (ThreadX/Mocor RTOS), which belongs to the UMS9117 platform.
  - UMS9117 4G feature phones exist with multiple storage technologies (parallel SLC NAND, SPI NAND, and eMMC — e.g., Foresee F35UQA001G, Toshiba/Kioxia TC58NYG1S8HBAI6, FMSH FM25LG01B).
- **Not yet confirmed on this exact handset**:
  - Exact storage chip / bus (SPI NAND vs parallel NAND vs eMMC) and exact NAND/eMMC JEDEC ID.
  - Whether this specific handset enforces secure boot (note: prior log showed `BSL_REP_VER: "SPRD3"` and accepted `t117_fdl1.bin` without `t117_exec_dist`, whereas `t117_fdl1.bin` carries a DHTB header; verifying against `brom.bin` and eFUSEs is recommended).
  - Whether this handset uses a standard DHTB-formatted FDL2 or encrypted FDLs.
  - Note: User's prior boot key is Up (↑) above Call button (other sources mention `*`/Menu for variants — rely on user's tested key first).

### Phase 3: Tool & FDL Audit — COMPLETE
- Confirmed `t117_fdl\main.c` only supports:
  - `BSL_CMD_CONNECT` (`0x00`), `START_DATA` (`0x01`), `MIDST_DATA` (`0x02`), `END_DATA` (`0x03`), `EXEC_DATA` (`0x04`), `CHANGE_BAUD` (`0x09`), `READ_FLASH` (`0x06`, memory-mapped `memcpy` ONLY; `offs` ignored), `OFF_CHG` (`0x13`, no-op ACK), and `0x6566` (`read_efuse`, added in commit `bf34d6e` on `2026-04-20`).
- **Root cause of `partition_list` error `0x0083`**: `BSL_CMD_READ_PARTITION` (`0x2D`) is NOT implemented in `t117_fdl1.bin`, so it hits `default: ret = BSL_REP_UNKNOWN_CMD;` (`0x83`).
- `t117_fdl\README.md` confirms custom FDL1/FDL2 cannot read or write NAND flash yet.
- Binary-vs-source mismatch found: `tools\spd_dump64\spd_dump.exe` (`1.20260403`, PE `2026-04-01`) lacks `read_efuse` (added `2026-04-20` in `bf34d6e`), though all other read commands (`read_mem`, `read_flash`, `read_part`, `part_size`, `partition_list`, `partition_list_4k`, `read_pactime`, `chip_uid`, `t117_exec_dist`, `keep_charge`, `disable_transcode`) are present.
- Upstream PR #46 (unmerged, open) implements a single-chip raw SPI-NAND reader tested only on Foresee F35UQA001G (Nokia 105 4G 2024); maintainer noted UMS9117 uses both parallel and SPI NAND with chip-specific tables and no chip-ID verification is in PR #46.

### Phase 4: Firmware Backup — NOT STARTED (BLOCKED on compatible FDL2)
- No phone operations executed yet (per safety requirements).
- Missing component: a verified, unencrypted, compatible **FDL2** (and ideally official `BMAConfig` XML / `.pac` for JioBharat V4 `JBV191M2` containing its exact flash ID table and `0x8000000x` / `0x9000xxxx` block map).
- Safe immediate read-only milestone available before seeking/verifying an FDL2: re-dump the 32 KB boot ROM (`0xffff0000`, `0x8000`) into `bootrom\brom.bin` using `t117_fdl1.bin` to inspect boot ROM storage initialization and DHTB/secure-boot code.

## 2026-12-19 — First Read-Only Capture & Boot ROM Reverse Engineering

- **Physically confirmed model**: `JBV191M2` (reported by user from phone).
- **Capture session (`logs\spd_session_20261218T191140588127Z.log`, exit `0`, 95.37s)**:
  - `BSL_REP_VER: "SPRD3\0"`, `BSL_REP_VER: "Custom FDL1: CHIP ID = 0x98180001\0"`
  - `bootrom\brom.bin`: `32,768` B (`0x8000`), SHA-256 `1c633df8793137d49b50c3ebb853ba491a29186ae613af3a4ab33fe992b02e7c`
  - `bootrom\chip_id_402e00fc.bin`: `4` B, LE `0x98180001` (UMS9117 family)
  - `bootrom\boot_flag_6008.bin`: `4` B, LE `0x00005a00` (`BOOT_FLAG_USB = 0x5A`)
  - `bootrom\systimer_4023000c.bin`: `4` B, LE `0x000007bf` (`1,983 ms`)
  - Verified in `manifest\bootrom_manifest.json` (`ok=4, warning=0, fail=0`), analyzed in `bootrom\brom_analysis.{json,md}`.
- **Boot ROM RE (`logs\brom_re_report.md`)**:
  - Complete, genuine 32 KB UMS9117 Boot ROM (matches SHA-256 prefix `1c633df8` from upstream Issue #52).
  - Contains full SHA-256, RSA/cert verify, anti-rollback (`0x402e0204`/`0x208`), and AES-256 FDL1 decryption (keyed by `eFUSE[11..18]`).
  - `0x1ef0(0x6200)` conditionally skips signature verification when `0x402e0568 & 1 == 0` OR (`eFUSE[1] & 1 == 0` and ROTPK/key check `0x2394() == 0`) — explains why unsigned `t117_fdl1.bin` ran without `t117_exec_dist`.
  - `NANDC` (`0x21a00000`) supports BOTH parallel SLC NAND (`r4=0`) and SPI-NAND (`r4=3`), selected by `0x402e002c & 3` (`2` = SPI-NAND, `0`/`3` = parallel SLC NAND). `SDIO` (`0x20300000`) implements SD card boot (`CMD8 0x1aa`), NOT eMMC.
  - SPI-NAND Boot ROM uses `SET_FEATURE 0x1F 0xB0 0x09` and `0x6B` Quad Output Read (differs from PR #46's `0x10` / `0x03`) — do NOT run PR #46's `nand.c` blindly.
  - Next read-only step started: capture `0x402e002c` (4 B) and `0x402e0568` (4 B).
