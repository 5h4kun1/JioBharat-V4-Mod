# JioBharat V4 (`JBV191M2`) Independent QA Verification Report

- **Verifier**: `@qa-verifier` (Read-only Binary Disassembly, Cryptographic & Safety QA)
- **Automated Suite**: [`scripts/verify_all_mods.py`](scripts/verify_all_mods.py)
- **Result**: **37 / 39 Automated Checks PASSED** (2 FAILs strictly due to killed `@flasher-cli` leaving `flasher/jiobharat_flasher.py` and `flasher/FLASHER_SAFETY_SPEC.md` absent; **100% of present deliverables PASSED**).
- **Toolchain**: `arm-none-eabi-objdump.exe` / `objcopy.exe` / `nm.exe` (GNU Arm Embedded 14.2) + Python 3.

---

## Executive Summary

| Track | Artifact / Deliverable | Status | Key Verification Result |
| :--- | :--- | :---: | :--- |
| **1. Flasher** | [`flasher/t117_fdl1_mod_safe.bin`](flasher/t117_fdl1_mod_safe.bin) | **PASS** *(1 minor warning)* | `12,056 B`, SHA-256 `d7bc3c90...47acb9d`, matches ELF `.text`, SRAM/BSS safe, `0xB0` ECC off, `0xA0` `0x00->0x38` lock, hardcoded C allowlist verified in Thumb-2 disasm. |
| **1. Flasher** | `flasher/jiobharat_flasher.py` & `FLASHER_SAFETY_SPEC.md` | **MISSING** | `@flasher-cli` is killed (`#86` uncompleted). Needs coordinator action (respawn/complete). |
| **1. Boot Chain** | `clean_base/{00,01,12}_*.bin` | **PASS** | All `DHTB` headers intact, `anti_rollback_ver == 0` (Secure Boot bypass builder intentionally skipped per `#85`). |
| **2. MMIRES** | [`build/mmires/14_mmires_res_240x320_mod.bin`](build/mmires/14_mmires_res_240x320_mod.bin) | **PASS** | Exact `24 MiB`, SHA-256 `8a4cee65...f8fb402`, 42 modules 4B-aligned, valid `128x160` `BMP 0x1003` logos + 12B trailers, `latn.sfon` custom + 11 stock exact match `clean_base`, 36 valid audio clips, 14 languages, 448 `cscs`, pure `0xFF` trailing space (`19,373,308 B`). |
| **3. Tethering** | [`tethering/jiobharat_tether_host.py`](tethering/jiobharat_tether_host.py) & arch doc | **PASS** | `py_compile` OK, `--check --json` exit 0, targets `VID_1782` `PID 0x000B/0x000C` `192.168.40.1/24`, exact `#82` Bug 1 & Bug 2 patches verified in `USER_IMG` mod. |
| **4. OS Suite** | [`build/os/13_user_img_ap_threadx_mod.bin`](build/os/13_user_img_ap_threadx_mod.bin) | **PASS** *(after fix #93)* | Exact `16 MiB`, `payload_size = 0xA8CEA0` unchanged, `cert+0x10C` SHA-256 `84c50667...52648e`, `anti_rollback_ver == 0`, 37/37 manifest patches exact with 0 overlaps, **critical `mod_show_toast` Data Abort ABI bug caught (`#92`) & verified fixed (`#93`)**. |

---

## Detailed Findings by Track

### 1. Safe SPI-NAND FDL1 (`@nand-flasher` `#84`) & Clean Base
- **BIN/ELF Parity**: `t117_fdl1_mod_safe.bin` (`12,056 B`, magic `"DHTB"`) matches `objcopy -O binary -j .text t117_fdl1_mod_safe.elf` bit-for-bit (`d7bc3c90c16f976eaafaa41698f3810329b06f58713b146184f05d1bd47acb9d`).
- **SRAM / Stack Layout**: `.bss` `0x0040..0x56C4` (`<0x5FC0`), `.text` `0x6200..0x9118` (`<0xBFF0`), DMA/staging buffers `0xC000..0xE9FF`, `sp=0x12000` (`13.5 KB` headroom). MMU and D-cache disabled in `start.s`.
- **On-Die ECC & Write-Protect Guards**:
  - `ensure_ecc_disabled()` (`0x6e30`): reads `0x0F 0xB0`, clears bit 4 (`0x1F 0xB0 (val & 0xEF)`), verifies via read-back. Also called in `verify_chip_for_write()` and `nand_safe_verify_block()`.
  - `unlock_bp_bits()` (`0x6ed0`) / `lock_bp_bits()` (`0x6e94`): unlocks `0xA0=0x00` with read-back before op; unconditionally re-locks `0xA0=0x38` with read-back after erase/program (even on failure).
  - JEDEC ID gate strictly enforces `0xE5 0x21` (`DS35M1GA`).
- **Hardcoded C Block Allowlist (Thumb-2 Disassembly Verified)**:
  - `nand_safe_erase_block` (`0x886a..0x8890`): `cmp r0, #3` (`0..3`), `sub r3, r0, #205; cmp r3, #432` (`205..636`), `mvn r7, #980; adds r3, r0, r7; cmp r3, #3` (`981..984`). All other blocks (`4..204`, `637..980`, `985..1023`, `>=1024`) rejected.
  - `nand_safe_prog_page` (`0x8a70..0x8a9a`): rejects `page >= 65536`, checks `swap_be16` len `0x4808` (`2120 B`) and `MAGIC_PROG` `"PROG"`, allows ONLY `0..3`, `205..636`, `981..984`.
- **Minor Hardware-Parity Warning (Non-Blocking for Offline Audit)**:
  - `nand_safe_erase_block` (`nand_dump.c:664`) uses `CFG0_CMD_ONLY` (`0x00000002u`), whereas `2ndbl`'s erase routine (`0x801010f6`) uses `CFG0 = 0x00008102u` (same `0x8100` write-control bits as `CFG0_PROG_RAW = 0x01008178u`). Recommend verifying erase on spare block `981` first or changing erase `CFG0` to `0x00008102u`.
- **Missing Deliverables (`@flasher-cli` killed)**:
  - `flasher/jiobharat_flasher.py` (FAIL: missing)
  - `flasher/FLASHER_SAFETY_SPEC.md` (FAIL: missing)

### 2. Custom MMIRES Package (`@mmires-artist` `#90`)
- `scripts/repack_mmires.py`: `py_compile` OK.
- `build/mmires/14_mmires_res_240x320_mod.bin`: exact `25,165,824 B` (`24.00 MiB`), used `5,792,516 B`, pure `0xFF` trailing padding `19,373,308 B`, SHA-256 `8a4cee65f579998d3cd5cdebac87af5931bbf1627822e98ba9cdf9fbff8fb402`.
- Container integrity: `sres0001` (`ver=0x10, flags=0x10400`), `tres0001` (`off=0x14C, sz=0x57ACD0`), `42` active modules, all module & sub-table offsets strictly 4-byte aligned and non-overlapping.
- Tail directory: `logo[0]` (`0x57AE1C`, `16,344 B`, `128x160` `BMP 0x1003` + 12B trailer), `logo[1]` (`0x57EE00`, `11,464 B`, `128x160` `BMP 0x1003` + 12B trailer), `lang` (`0x581AD4`, `340 B`, 14 langs `English..Assamese`), `cscs` (`0x581C28`, `18,140 B`, exact `448` records to EOF).
- Fonts: `mod01_font00_latn.sfon` replaced (`88,452 B`, valid `"sfon"` v1 `latn` header, verified present in mod image); `mod01_font01..11` match **`clean_base`** 100% byte-for-byte.
- Audio, Animations & Strings: `36/36` audio files have valid MP3/WAV/MIDI headers; `6` animations unpacked; `14` language JSONs intact (`5` differ from raw `mmires_unpacked` because `clean_base` healed raw NAND bit-flips in Hindi, Bengali, Telugu, Gujarati, and Assamese!).

### 3. USB RNDIS Tethering (`@tether-architect` `#81`/`#82` & `@tether-cli` `#89`)
- `tethering/INTERNET_SHARING_ARCHITECTURE.md`: present (`13,814 B`).
- `tethering/jiobharat_tether_host.py`: `py_compile` OK; `--check --json` exits `0` cleanly (detects `VID_1782` `PID 0x000B`/`0x000C`, `192.168.40.1`, DNS; scopes DHCP renew/release strictly to the matched RNDIS adapter).
- Verified ARM veneers in `clean_base/13_user_img_ap_threadx.bin`: `0x884D9590` (`USB_StopService`), `0x884D9598` (`USB_GetCurService`), `0x884D95E0` (`USB_StartService`) — all 32-bit ARM `ldr pc, [pc, #-4]`, called via `blx`.
- Verified exact `#82` bugfixes in `build/os/13_user_img_ap_threadx_mod.bin`:
  - Bug 1 (`0x8851C072`): `d0f82415cde91921` (`ldr.w r1, [r0, #0x524]` before `strd r2, r1, [sp, #0x64]`).
  - Bug 2 (`0x8851BFD6`): `06f7abfe` -> decoded `bl 0x88422D30` (`USBSHARE_Start_v4v6`).

### 4. `USER_IMG` Custom OS Patch Suite (`@os-patcher` `#91` -> Fixed `#93`)
- **Critical Bug Caught (`#92`) & Fixed (`#93`)**:
  - Original `#91` `mod_show_toast()` (`0x883301E0`) called `MMIPUB_OpenAlertWinByTextPtr` (`0x882DF8F6`) with `&win_id` as `r0`, `0x400000F4` as `arg6` (`win_id_ptr` -> `ldr r6, [r0, #0]`), and `1u` as `arg7` (`win_priority_ptr` -> `ldr.w r8, [r0]`), guaranteeing an immediate **Data Abort crash on every toast popup**.
  - Rebuilt `#93` `mod_show_toast()` (`0x883301E0`) verified via `objdump`: passes `r0 = FW_MMIPUB_GET_FOCUS()` (`0x880FF683`), `r1 = NULL` (defaults to `2000ms` at `0x882df994`), `r2 = &msg` (`[sp+0x18]`, `wbuf[24]` at `[sp+0x20]`), `r3 = NULL`, and `[sp+0..0x14] = {0, 0, 0, 0, 0, 0}` via `0x882DF8F7`. Literal pool `[0x880ff683, 0x882df8f7]` 4-byte aligned, zero `0x400000F4` references.
- **Image Integrity**: `16,777,216 B` (`16 MiB`), `DHTB.payload_size = 0xA8CEA0` unchanged, `sign_type = 0`, `anti_rollback_ver = 0`, `cert+0x10C` SHA-256 = `84c50667186dded17f6bc03b865d56f824ec8cc11e1c648a9e80396f0652648e` (exact match to payload SHA-256).
- **Manifest & Caves**: All `37/37` patch entries match `clean_base` (`orig_hex`) and `mod` (`new_hex`) with `0` overlaps. All code/rodata resides in dead `JioAds`/removed-app `ER_RO` caves; RAM state uses `0x81722C04..0x81722C07`; NV persistence uses `0x000B0008` (`MMINV_READ` returns `0` on success, verified at `0x884dba6e`).
- **All 7 Hook `b.w` Targets & Trampolines Verified**:
  - `ParseIdle` (`0x8828EAE0` -> `0x889C6C94`), `MMIAPIPDP_Active` (`0x884B5C32` -> `0x889C6CB4`), `OpenPhotoWin` (`0x88101322` -> `0x889C6CD4`), `OpenVideoWin` (`0x88101394` -> `0x88105A66`), `MMIDC_OpenDC` (`0x880BAA84` -> `0x88141606`, literal `0x8170E8FC` exact), `MMIDC_OpenDV` (`0x880BBC92` -> `0x8814162C`, literal `0x8170E8FC` exact), `ATC_AgpsMdt` (`0x8819F7B4` -> `0x88141654`).
- **Feature Checks**:
  - **Debloat**: `0x885BCB90` compacted to `10` entries (all 4 counts at `0x8813DF1C/DF74/DFDA/DFEA` = `10`); `MMIAPI_PlayJioAds` (`0x88330146`) = `00207047` (`movs r0, #0; bx lr`).
  - **Dialer Codes**: `"##69##"`, `"##696**"`, and `"##80085143**"` exact in `cave_jpl_str` (`0x889C6F3C`); `WIN_CLOSE(5)` & `WIN_CLOSE(6)` match stock `0x8828eb0c`/`0x8828eb10`.
  - **Mobile Data / VoLTE / `AFS0`**: `FW_SET_GPRS_SWITCH` (`0=ON, 1=OFF`) verified at `0x8895C27E`; `FW_DEACTIVE_ALL_PDP(0)` (`0x884B5EA0`) is stock app-context teardown; `AFS0` blocks Camera/AGPS/Data/`##696**` and forces sharing OFF.
  - **Power Saving Mode**: `0x881B8474` = `0x40000C2D` (`"Power saving mode"` confirmed in `strings_00_English.json`); `0x8845FC8A` branches to `0x889C6E50` (`mod_toggle_power_save`); `FW_SET_BL_INFO` (`0x884DBA44`) and `FW_SET_LCD_BRIGHT` (`0x884DBA88`) ABIs match verbatim.

---

## Remaining Action Item
- Respawn/complete **`flasher/jiobharat_flasher.py`** and **`flasher/FLASHER_SAFETY_SPEC.md`** (since `@flasher-cli` was killed before writing them). Re-run `python scripts\verify_all_mods.py` afterward to reach **39 / 39 PASS**.
