# UMS9117 Boot ROM Reverse-Engineering Report (`bootrom\brom.bin`)

Target: `<BACKUP_DIR>\bootrom\brom.bin`
Session log: `logs\spd_session_20261218T191140588127Z.log` (exit `0`, strictly read-only capture)
Scope: Static read-only reverse engineering of captured Boot ROM and 4-byte register snapshots. No phone operations, no modified binaries, no downloads.

---

## 1. Executive Verdict

**`bootrom\brom.bin` is a real, complete, uncorrupted 32 KB UNISOC UMS9117 Boot ROM.**
- Size: `32,768` bytes (`0x8000`), mapped at `0xffff0000..0xffff7fff`.
- SHA-256: `1c633df8793137d49b50c3ebb853ba491a29186ae613af3a4ab33fe992b02e7c` (MD5 `017f589e899d43740d795964e9f6ad04`).
- Active image spans `0x0000..0x6eda` (`28,379` B); `0x7000..0x7fff` is clean zero padding (`0.0000` entropy).
- Companion 4-byte LE register captures (all consistent with UMS9117 USB BSL execution):
  - `chip_id_402e00fc.bin`: `01 00 18 98` → **`0x98180001`** (`AON_APB` Chip ID — UMS9117 family).
  - `boot_flag_6008.bin`: `00 5a 00 00` → **`0x00005a00`** (`(val >> 8) & 0xff == 0x5A` = `BOOT_FLAG_USB`, written by Boot ROM at `0x44d4 -> 0x2486` just before entering USB BSL; matches `t117_fdl/channel.c:4,10-13`). UART1 sets `0x7A` at `0x3ad8 -> 0x2486`.
  - `systimer_4023000c.bin`: `bf 07 00 00` → **`0x000007bf`** (`1,983 ms` elapsed since `t117_fdl1` timer reset/init).

---

## 2. Boot ROM Structure & Key Subsystems (CONFIRMED from disassembly)

| Offset (`0xffffxxxx`) | Mode | Role / Finding |
|---|---|---|
| `0x0000..0x0020` | ARM | Vector table: reset `0xe59ff098` → `ldr pc, [pc, #0x98]` → `0xffff0024` (`0x00a0`); Undef/SVC/PAbt/DAbt/Resv/IRQ/FIQ all `0xeafffffe` (`b .`). Word at `0x0020` = `0xffff69f8`. |
| `0x0024..0x00a4` | ARM | Clears `r0..r14`, sets SVC mode (`0xd3`), `sp = 0x00001ff0` (`0x00a4`), calls `0x1fb6` (early check), branches to `0x00a8` → scatter-init (`0x00b0`) → `0x0124` → `0x2090` (main boot flow). `0x0090` enables I-cache (`SCTLR |= 0x1000`); `0x008c` is `bx r0` trampoline (reached via `0x5fa4` → `0x5fa8`). |
| `0x0144..0x0593` | ARM | SHA-256 implementation (init `0x0144`, compress `0x01bc`, final `0x0494`; H0..H7 IV at `0x0574`; full 64-word `K` table at `0x5fb0..0x60af`). Wrapper `0x25cc`. |
| `0x1618` | ARM | Big-int / RSA verification helper called by `0x26fa` (cert verify) and `0x28d0`/`0x2908` (cert-chain checks). |
| `0x1ba8..0x1ea4` | ARM | **eFUSE driver** (`0x402e0000`, `0x40240000`, `0x40241000`): `0x1ba8` enables AON clock (`0x402e0000 \|= 0x2000`) and pulses reset (`0x402e0008 \|= 0x4000`); `0x1be4` disables clock; `0x1bf8` reads single fuse word (`id < 0x3a`, `EFUSE_BASE + 0x40/0x48/0x50/0x54`, reads `0x40241000 + id*4`) — matches `source\spreadtrum_flash\t117_fdl\efuse.h` register-for-register! `0x1c6c` reads fuse words `1..18` into SRAM `0x2808 + id*4`; `0x1c9c` reads words `0..1` into SRAM `0x2020 + id*4`. |
| `0x1ef0..0x1fb4` | Thumb | **Unified image-verify / decrypt / launch gate** for `0x6200` (entry jumps to `0x6200 + 0x200 = 0x6400`). Called by ALL boot & download paths: SD (`0x201c`, `0x2048`), NAND (`0x208e`), UART BSL exec (`0x3c4e`), USB BSL exec (`0x449a`), and `0x1842`. |
| `0x2090..0x20c0` | Thumb | Main boot dispatch: `0x22d0` (init/clocks), `0x2226` (reads `KEYPAD 0x40250008/0x2c` into `0x2014/0x2018`), `0x2410` (boot-key check), `0x1fc8` (USB/UART download check via `0x22fa`, `0x3a7e`/`0x3b50`, `0x44ea`), then `0x2462` (reads `0x402e002c & 3`) and dispatches through SRAM table `0x2008`. |
| `0x236a..0x23fa` | Thumb | Security-policy helpers reading **`0x402e0568`** and eFUSE cache `0x2808`/`0x2020` (detailed in Section 3). |
| `0x2462..0x2484` | Thumb | Storage boot-mode selector reading **`0x402e002c & 3`** (`1` → return `0`; `2` → `byte[0x2028] = 1` [SPI-NAND]; `0`/`3` → `byte[0x2028] = 0` [parallel SLC NAND]). |
| `0x260a..0x2646` + `0x489c..0x5032` | Thumb | **AES-128/192/256** (`0x489c` key schedule: `0x80→10`, `0xc0→12`, `0x100→14` rounds; `0x5032` decrypt/crypt). Called with `key_len = 0x20` (256-bit) at `0x2842..0x284e`. |
| `0x2648..0x2786`, `0x2788..0x286a`, `0x2874..0x29ce` | Thumb | DHTB / certificate-chain verification (`0x2788`), SHA-256 + RSA (`0x2648`), anti-rollback register write (`0x292a` → `0x402e0204`/`0x208`), and secondary cert-chain check (`0x2962` → `0x2874`). |
| `0x2d52..0x3820` | Thumb | **NANDC (`0x21a00000`) driver** supporting **both** parallel SLC NAND (`r4 = 0`) and SPI-NAND (`r4 = 3`). `DHTB` magic `0x42544844` checked at `0x2c1e` (pool `0x2db8`). |
| `0x3a7e..0x3c54` | Thumb | UART BSL downloader (`0x70100000` / `0x71300000`; sets `0x6008 = 0x7a00`). |
| `0x4048..0x4544` | Thumb | USB BSL downloader (`0x20200000`, EP IN `0x85` / OUT `0x06`; sets `0x6008 = 0x5a00` at `0x44d4`). Handler tables at `0x6b88..0x6bac`. |
| `0x514e..0x57d4` | Thumb | **SDIO / SD card boot** (`0x20300000`, `CMD0`, `CMD8 0x1aa`, `ACMD41`-style poll `0x40ff8000`). Checks `DHTB` magic at `0x5204` (pool `0x5288`), SHA-256 hashes payload at `0x6400` (`0x25cc`), then calls `0x1ef0(0x6200)` via `0x201c`/`0x2048`. |
| `0x6b80` | Data | `"SPRD3\0"` version string. |
| `0x6d90..0x6de7` | Data | 3-char trace tags (`RV1`, `U0D`, `U1D`, `UBD`, `UBE`, `SCF`, `SDF`, `SIF`, `BLF`, `NRF`, `SRF`, `HSF`, `CDG`, `NBL`, `CEL`, `RBS`, `SCS`, `SIS`, `NRS`, `SRS`, `HSS`, `UBT`). |
| `0x6e80..0x6eb3` | Data | USB descriptors: `VID 0x1782`, `PID 0x4D00`, `bcdDevice 0x0202`, Bulk IN `0x85`, Bulk OUT `0x06`, `wMaxPacketSize = 512`. |

**Unambiguous crypto & anti-rollback routines**:
- **SHA-256**: Confirmed full IV (`0x574`) and 64-word `K` table (`0x5fb0`).
- **AES-256 (FDL1 decryption, ref Issue #52)**: **Confirmed present!** Inside `0x2788` (at `0x27ee..0x2852`), after signature check `0x2648` passes, if `0x2378()` (`eFUSE[1] & 4` set), `!(eFUSE[1] & 2)`, `!(eFUSE[1] & 1)`, and SRAM `0x2020/0x2024` match the masked pattern (`(w0 >> 22) == 0x3ff` and `(~w1 & 0x3f) == 0`), it copies 16 bytes from `header + 0x34` into `0x2874`, XORs words `[2]`/`[3]` with `*(header + 0)` (`"DHTB"`) and `*(header + 0x30)` (`payload_size`), and calls `0x260a` → `0x489c`/`0x5032` (AES-256, `0x20`-byte key from `eFUSE[11..18]` at `0x2808 + 0x2c`) in-place on `0x6200 + 0x200`!
- **RSA/cert verify**: `0x2648` hashes the public key (`+0x04`), strips bit 31 of each of the 8 words, compares against eFUSE ROTPK hash (`0x2808 + 0x0c` or `0x2808 + 0x4c`), checks payload SHA-256 against `+0x10c`, and calls `0x1618` (RSA).

*(Note on `0x27be` vs `0x1c6c`: `0x1c6c` reads fuse words `1..18` into `0x2808 + 4..0x48`; if `eFUSE[1] & 2` is set, `0x27be` points `r6` at `0x2808 + 0x4c` — likely an alternate slot or populated only on another path.)*

---

## 3. Why `t117_fdl1.bin` Executed Without `t117_exec_dist` (CONFIRMED mechanism)

USB `BSL_CMD_EXEC_DATA` (`0x4482`) **always** calls `0x1ef0(0x6200)` — it does NOT unconditionally bypass verification. Inside `0x1ef0`:

1. Clears `0x2808` (`0x4c` B), reads eFUSE words `1..18` into `0x2808` (`0x1c6c`).
2. Checks `eFUSE[1] & 1` (`0x1f20`):
   - **If `0`**: calls `0x236a()` = `MEM4(0x402e0568) & 1`.
     - If `0`: calls `0x292a(-1, -1)` (sets `0x402e0204 = 0xffff`, `0x402e0208 = 0xe00003ff`), rechecks `0x236a()` (`0`), **skips `0x2788` signature verify and `0x2962`**, and jumps straight to `0x6400` (`0x1f98 -> 0x1fa8 -> 0x5fa4`).
     - If `1`: calls `0x2394()` (checks eFUSE key/flag words in `0x2020/0x2024` and `0x2808+0x2c`). If `0x2394()` returns `0`, calls `0x292a(-1, -1)` and **still jumps to `0x6400`** without calling `0x2788`! Only if `0x2394()` returns `1` does it call `0x2788(0x6200)` (signature verify + optional AES-256 decrypt), and if `0x2386()` (`MEM4(0x402e0568) & 0x10`) returns `1`, also calls `0x2962(0x6200)`.
   - **If `1`**: calls `0x292a(-1, -1)` and checks `0x236a()`. If `0x402e0568 & 1 == 0`, jumps straight to `0x6400`; if `1`, runs `0x2394()` → `0x2788(0x6200)`.

**Conclusion**: `t117_fdl1.bin` (which carries only a dummy signature per `start.s:38-83`) ran cleanly without `t117_exec_dist 0x314d` **either** because:
- **(A)** `MEM4(0x402e0568) & 1 == 0` (Secure Boot strap/fuse off on this JioBharat V4), **or**
- **(B)** `MEM4(0x402e0568) & 1 == 1`, `eFUSE[1] & 1 == 0`, and `0x2394()` returned `0` (ROTPK/key fuses unburned).

Note: `0x402e0568` is NOT yet read — reading those 4 bytes (`read_mem 0x402e0568 0x4`) immediately distinguishes (A) vs (B) without touching eFUSE (`0x40240000`).

*(Also confirmed: `0x2788` signature verify is conditional, NOT unconditional; and **no** `t117_exec_dist` CVE is needed to load unsigned `t117_fdl1.bin` on this unit.)*

---

## 4. Storage Init Comparison: `brom.bin` vs `t117_fdl` vs PR #46 / `nokia-client`

| Aspect | `brom.bin` (this JioBharat V4) | `source\spreadtrum_flash\t117_fdl\*` | PR #46 / `nokia-client` (`nand.c`) |
|---|---|---|---|
| **NANDC base** | `0x21a00000` (inst RAM `0x21a00220+`, via `0x2f5a`) | None (no NAND driver) | `0x21a00000` (exact match) |
| **Parallel vs SPI support** | **Both!** `0x2462` reads `0x402e002c & 3`: `2` → SPI-NAND (`r4=3`), `0`/`3` → parallel SLC NAND (`r4=0`). `0x2ea6` sets `AP_CKG 0x21500060 \|= 0x300` **only** when `r4 == 3`. | None | **SPI-NAND only** (hardcoded `0x308`). |
| **Clock & reset** | `AP_AHB 0x20e00000 \|= 0x200`, `0x20e00004` bit 7 reset pulse (`0x2dc0`), `AON_APB 0x402e0000 \|= 0x100000`, `0x402e00b0 \|= 0x1000` (`0x2df0`). | Only enables `UART1`/`timer`/`ADI`/DDR clocks in `entry.c`. | Sets `0x20e00000 \|= 0x200`, clears `0x20e00004` bits `[6:4]` and `0x20e00000` bits `8/10/11`, enables same `AON_APB` bits. |
| **IO_MUX / pinmux** | `0x402a0024 \|= 0x1000`; clears `0x402a0154..0x402a0194` (`0x118+0x3c..0x7c`); sets `0x402a0554..0x402a0594 = 0x300000` with overrides `0x402a0558 = 0x301000`, `0x402a0574 = 0x300080` (`0x2e06..0x2e9a`). | None | **Exact byte-for-byte match.** |
| **SPI-NAND init regs (`r4=3`)** | `TIMING0=0x3a493146`, `TIMING1=0x192a0000`, `TIMEOUT=0x81000000`, `CFG3=0x00030005`, `POLY0..3=0x1004/0x1004/0x4013/0x00400010`, `PHY_CFG=6`, `+0xe0/+0xe4=0x100`, `+0xe8=0xbf`, `+0xec=0xc80` (then `0x00040002` in `0x3076`), `+0x180=0x680`, `+0x188=3`, `+0x12c=0x548a`, `CFG1=0x0a1f33ff`, `CFG2=0x2101000b`, `CFG4 \|= 2`. | None | **Exact register-for-register match** (uses final `DLL=0x00040002`). |
| **Parallel NAND regs (`r4=0`)** | `+0xdc=3`, `+0xf8=0x0001017e`, `+0xe0/+0xe4/+0xe8=0x13f`, `+0xec=0`, `TIMING0=0x3a4930c7`, `TIMING1=0x19200000`, `+0x1c=0` (`0x2f26..0x2f50`). | None | Absent. |
| **SPI-NAND read opcode** | `0x300c` sends **`SET_FEATURE 0x1F 0xB0 0x09`** (`0x3686..0x3692`, NOTE: **different from PR #46's `0x10`!**), `0x13` page read, `0x0F 0xC0` poll, then **`0x6B`** (Quad Output Read from Cache, `0x3704`). | None | `SET_FEATURE 0x1F 0xB0 0x10` (on-die ECC), `0x03` (1-bit Read from Cache). |
| **SDIO / eMMC** | `SDIO` at `0x20300000` (`0x528c..0x57d4`): sends `CMD0`, `CMD8 (0x1aa)`, `ACMD41`-style (`0x40ff8000`) → **SD card boot**, NOT eMMC! (No eMMC `CMD1` init seen in `0x5604..0x56be`.) | None | `nokia-client` confirms `0x20300000` is SD/SDIO. |
| **Exact flash chip on this phone** | **Still unknown** — `brom.bin` is identical mask ROM across UMS9117 chips, so it does not hardcode JioBharat V4's JEDEC ID or whether `0x402e002c & 3 == 2` (SPI-NAND) vs parallel SLC NAND. | — | — |

**Key takeaway**: The difference in `SET_FEATURE 0xB0` (`0x09` in `brom.bin` vs `0x10` in PR #46) and read opcode (`0x6B` vs `0x03`) proves again **not** to run PR #46's `nand.c` blindly without first checking `0x402e002c` and reading the JEDEC ID! *(Note: `0x300c` writes `0x09` to feature `0xB0` only on SPI-NAND boot, likely disabling on-die ECC — bit 4 = `0` — because Boot ROM handles `boot0` with controller BCH ECC or raw!)*

---

## 5. CONFIRMED vs HYPOTHESIS

### CONFIRMED
1. `brom.bin` (`1c633df8...`) is a complete 32 KB UMS9117 Boot ROM; `0x98180001` (`0x402e00fc`), `0x00005a00` (`0x6008` = `BOOT_FLAG_USB`), and `1,983 ms` (`0x4023000c`) are valid.
2. `brom.bin` contains full SHA-256, RSA/cert verify (`0x2648`/`0x1618`), anti-rollback (`0x292a`), and **AES-256 FDL1 decryption** (`0x260a -> 0x489c/0x5032`, keyed by `eFUSE[11..18]`).
3. `0x1ef0(0x6200)` conditionally skips signature verification when `0x402e0568 & 1 == 0` OR when `eFUSE[1] & 1 == 0` and `0x2394() == 0` — explaining why unsigned `t117_fdl1.bin` ran without `t117_exec_dist`.
4. `brom.bin` uses `NANDC 0x21a00000` for **both** parallel SLC NAND and SPI-NAND (selected by `0x402e002c & 3`), plus `SDIO 0x20300000` for SD-card boot (`CMD8 0x1aa`). No eMMC boot code or separate SFC base exists in `brom.bin`.
5. `t117_fdl/efuse.h` matches `brom.bin`'s ARM eFUSE driver (`0x1ba8..0x1c68`) register-for-register.
6. `brom.bin`'s SPI-NAND init matches PR #46's clocks, pinmux, and `NANDC` timing registers, except `brom.bin` uses `SET_FEATURE 0xB0 = 0x09` and read opcode `0x6B`.

### HYPOTHESIS / UNVERIFIED
1. Exact value of `0x402e002c` (parallel NAND vs SPI-NAND) and `0x402e0568` (Secure Boot / decrypt enable) on this JioBharat V4 unit — **next 2-word read resolves both immediately**.
2. Whether JioBharat V4's actual flash chip is SPI-NAND (e.g., Foresee `F35UQA001G`, FMSH `FM25LG01B`, etc.) or parallel SLC NAND, and its exact JEDEC ID + geometry (`2048+64` vs `2048+128` vs `4096`).
3. Whether `boot0`..`userdata` partitions use DHTB signatures/encryption (depends on eFUSEs and `0x402e0568`; note Issue #52 saw encrypted FDLs on a different UMS9117 phone).
4. Whether `brom.bin`'s `SDIO 0x20300000` path is only for SD-card recovery/factory boot (almost certainly yes, since `CMD8 0x1aa` is SD 2.0, not eMMC).

---

## 6. Recommended Safest Next Steps Toward Full Read-Only Backup

### Step 1 — Immediate 2-Word Read-Only Snapshot (Zero Toolchain Needed, Existing `t117_fdl1.bin`)
Read the two `AON_APB` status registers that `brom.bin` itself reads unconditionally (`0x402e002c` at `0x1fbc`/`0x2464` and `0x402e0568` at `0x236e`/`0x238a`). Both are 4-byte aligned, even length, and safe with MMU off:
```powershell
python "<BACKUP_DIR>\tools\scripts\safe_spd_wrapper.py" `
  --wait 300 --verbose 1 keep_charge 1 `
  fdl "<BACKUP_DIR>\tools\t117_fdl1.bin" 0x6200 `
  blk_size 0x400 `
  read_mem 0x402e002c 0x4 "<BACKUP_DIR>\bootrom\aon_strap_402e002c.bin" `
  read_mem 0x402e0568 0x4 "<BACKUP_DIR>\bootrom\aon_sec_402e0568.bin"
```
This immediately tells us:
- `0x402e002c & 3 == 2` → **SPI-NAND**; `0` or `3` → **parallel SLC NAND** (or `1` → alternate mode).
- `0x402e0568 & 1` → Secure Boot enabled (`1`) or disabled (`0`); `& 0x10` → FDL1 AES-256 decrypt gate.

### Step 2 — Minimal Read-Only eFUSE + NAND JEDEC `READ_ID` Probe (After Step 1)
To safely identify the exact flash chip without risking any flash write, `SET_FEATURE`, or donor FDL2 auto-format:
1. Build an up-to-date `spd_dump.exe` (MSYS2 `make` + `mingw-w64-ucrt-x86_64-libusb`) and custom `t117_fdl1.bin` (ARMv7-A cross-compiler + `-mno-unaligned-access` per commit `0cae853`) from `source\spreadtrum_flash`.
2. **First read eFUSE** with `read_efuse` (`0x6566`, uses exact `brom.bin`-matched `efuse.h` sequence — purely read-only!). This confirms ROTPK/decrypt/secure-boot fuse state (do **not** share raw eFUSE publicly if unique/sensitive).
3. **Add a read-only `READ_ID` command** (do **not** run PR #46's `SET_FEATURE 0x1F 0xB0 0x10` or any erase/program opcodes!):
   - Using the mode confirmed by `0x402e002c & 3`, initialize **only** `AP_AHB` (`0x20e00000`/`0x04`), `AON_APB` (`0x402e0000`/`0xb0`), `IO_MUX` (`0x402a0024`, `0x154..0x194`, `0x554..0x594`), `AP_CKG` (`0x21500060`/`0x24`), and `NANDC` (`0x21a00000`) with the exact values from `brom.bin` `0x2eb4..0x2f50` & `0x305a..0x3082`.
   - Issue **strictly read-only** JEDEC ID micro-program:
     - If **SPI-NAND** (`r4=3`): `0x9F`, dummy `0x00`, read 2–4 bytes (NO `0x1F` `SET_FEATURE`, NO `0x06` WREN, NO `0xD8`/`0x02`/`0x10`!).
     - If **parallel SLC NAND** (`r4=0`): `0x90`, ALE `0x00`, read 5 bytes (purely read-only!).
   - Return raw ID bytes via `BSL_REP_READ_FLASH` / `BSL_REP_LOG` (even length to stay safe).
4. Once the exact JEDEC ID + bus type are known:
   - **Preferred (Path A)**: Obtain official JioBharat V4 (`JBV191M2` / `JBV191M1`) `.pac` if available, extract `fdl2` + `BMAConfig` XML with `unpac.exe`, and dump read-only with `blk_size 0x400`.
   - **Fallback (Path B — cleanest for read-only safety)**: Extend our custom `t117_fdl1` with a **read-only** page+OOB dumper matched to the exact confirmed JEDEC ID & datasheet (using read-only `0x13` + `0x0F 0xC0` + `0x03`, or RMW/leave `0xB0` untouched — zero writes/erases/auto-format ever!). Remember `brom.bin` reveals full `NANDC` register programming for both modes, and `boot0`..`userdata` offsets can be read directly from the dumped raw image/partition header!
   - **Last resort (Path C)**: A donor FDL2 that supports that exact confirmed JEDEC ID (only for read-only dump, noting the `spreadtrum_flash/README.md:58` `pinmap` caveat and Issue #55's `SCI_FTL_Load` auto-format branch!).

### What NOT to Do Yet
- Do NOT run PR #46's `nand.c` blindly (writes `SET_FEATURE 0xB0 = 0x10` non-RMW, SPI-only, no ID check).
- Do NOT `read_mem` `0x40240000`, `0x21a00000`, `0x20300000`, `0x40600000`, `0x80000000+`, or `0xf0000000..0xfffeffff`.
- Do NOT test random donor FDL2s before confirming `0x402e002c` and the exact JEDEC ID.
- Note: Do not publish raw `brom.bin` or future raw eFUSE dumps publicly without checking sensitivity (even though `brom.bin` is a mask ROM shared across UMS9117 chips, keep backups local).
