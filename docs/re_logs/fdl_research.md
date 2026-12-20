# UMS9117 / `t117_fdl` Technical Research Brief

Project root: `<BACKUP_DIR>`
Local repo: `source\spreadtrum_flash` at HEAD `3d0582579f3521f35a4937b2e871312e4dd6c308` (`2026-10-07`).
Scope: Read-only source audit and public open-source research only. No firmware/FDL binaries were downloaded and no hardware commands were executed.

---

## 1. Local `t117_fdl` Capabilities & Limitations (CONFIRMED)

Source files inspected: `t117_fdl\{Makefile, README.md, channel.c, channel.h, cmd_def.h, common.c, common.h, efuse.h, entry.c, main.c, packet.c, packet.h, sdram_init.c, start.s, ums9117_fdl1.ld, ums9117_fdl2.ld, usbio.c}` and `spd_dump.c`, `spd_cmd.h`.

- **Execution state (`start.s:89-108`)**: Runs in Supervisor mode (`CPSR_c = 0xd3`) with **MMU off** (SCTLR bit 0 cleared), **L1 D-cache off** (bit 2 cleared), and **I-cache off** (bit 12 cleared). VFPv4 enabled (`FPEXC`, `FPSCR = 0x3000000`). No exception vector table is installed — any abort/alignment fault hangs the CPU silently.
- **SRAM layout (`ums9117_fdl1.ld:6-8`, `start.s:105`, `entry.c:195`)**:
  - `.bss`: `0x00000040..0x00005fff` (`BSS_SIZE = 0x5fc0`)
  - `.text/.rodata/.data`: `0x00006200..0x0000e1ff` (`IMAGE_START = 0x6200`, `IMAGE_SIZE = 0x8000`)
  - Stack top set at runtime to `sp = 0x00012000` (inside 75 KB SRAM `0x00000000..0x00012bff`).
- **FDL2 layout (`ums9117_fdl2.ld:6-7`, `entry.c:181`)**: `IMAGE_START = 0x80100000` (`0x300000` window), stack region `0x80000000..0x800fffff`. `.bss` is **not** zeroed on entry (noted in PR #46).
- **On-demand DRAM init (`main.c:26-36`, `common.h:26-28`)**: Default `SDRAM_INIT == 2`. `sdram_init()` is NOT called at boot; it runs only when `BSL_CMD_START_DATA` targets `[0x80000000, 0x84000000)`. Hardcoded for LPDDR2 (`DRAM_LPDDR2 = 0x101`, 64 MB, 533 MHz, `sdram_init.c:21-25,462,686`).
- **Protocol commands implemented (`main.c:182-223`)**:
  - `BSL_CMD_CONNECT` (`0x00`): returns `BSL_REP_ACK` (`0x80`).
  - `BSL_CMD_START_DATA` (`0x01`), `MIDST_DATA` (`0x02`), `END_DATA` (`0x03`), `EXEC_DATA` (`0x04`, skips `0x200`-byte DHTB header!).
  - `BSL_CMD_CHANGE_BAUD` (`0x09`): no-op ACK on USB (`usbio.c:219-222`).
  - `BSL_CMD_READ_FLASH` (`0x06`): **memory-mapped `memcpy` ONLY** (`main.c:88-109`). Ignores `offs` (`// TODO` at line 99-101). Rejects `size >= MAX_PKT_PAYLOAD` (`4088`, `packet.h:8`) with `BSL_REP_INVALID_CMD` (`0x82`). `read_mem` and `read_flash` both send `0x06` (`spd_dump.c:658,754`).
  - `BSL_CMD_OFF_CHG` (`0x13`, used by `keep_charge`): no-op ACK (`0x80`).
  - `0x6566` (`read_efuse`): **in HEAD source only** (commit `bf34d6e`, `2026-04-20`, reads 64 words via `efuse.h`). Not in prebuilt release `1.20260403` `spd_dump.exe` or `t117_fdl1.bin` (`062d5e1a...`).
  - **Not implemented** (returns `BSL_REP_UNKNOWN_CMD = 0x83`): `BSL_CMD_READ_PARTITION` (`0x2D`), `BSL_CMD_POWER_OFF` (`0x17`), `BSL_CMD_NORMAL_RESET` (`0x05`), `BSL_CMD_READ_CHIP_UID` (`0x1A`), `BSL_CMD_READ_START/MIDST/END` (`0x10..0x12`), NAND read/write.
- **Buffer overlap hazard at large `blk_size` (`packet.h:7-15`, `packet.c:14-40,100-105`)**: `dl_send_buf()` returns `packet_temp + 0x1004` (offset `4100`), while `dl_escapedata()` writes escaped bytes starting at `packet_temp + 0`. If `size` is large and bytes contain many `0x7d`/`0x7e`, `dst` can overtake `src` (worst case for `size = 0x800` is `2*(4+2048+2)+2 = 4110 > 4100`). For `blk_size = 0x400` (`1024`), worst case is `2062 << 4100`, strictly non-overlapping.
- **Minor USB EP0 quirk (`usbio.c:96-97`)**: `for (i = 0; i < 8; i++) buf[i++] = MEM1(0x20200020);` double-increments `i` (unrelated to `read_mem` data transfers; FDL1 enumerates fine in practice).
- **USB ZLP asymmetry (`spd_dump.c:408-413` vs `usbio.c:162-188`)**: Host sends a zero-length packet when `enc_len % 512 == 0`; `t117_fdl/usbio.c` does not, though `spd_dump.c:470-475` stops reading immediately upon seeing the closing `0x7e` flag inside `recv_msg1`, avoiding a hang.
- **Original FDL1 slowness (`usbio.c:178-186`, Issue #55)**: Stock FDL1 delays inside its USB TX completion poll loop, which makes loading FDL2 through stock FDL1 extremely slow / appear hung during DDR init. Custom `t117_fdl1.bin` removes that delay.

---

## 2. UMS9117 Memory & Peripheral Map + `read_mem` Safety

Sources:
- `[S1]` Local `source\spreadtrum_flash\t117_fdl\{entry.c, efuse.h, channel.c, usbio.c, sdram_init.c, ums9117_fdl1.ld}`
- `[S2]` `opendumbphone/unisoc-4g/nokia-client` — `research/memory_map.md` (public GitLab API, https://gitlab.com/opendumbphone/unisoc-4g/nokia-client)
- `[S3]` PR #46 `t117_fdl/nand.c` & PR description (https://github.com/ilyakurdyukov/spreadtrum_flash/pull/46)
- `[S4]` `spreadtrum_flash` Issue #47 (https://github.com/ilyakurdyukov/spreadtrum_flash/issues/47)

### CONFIRMED Addresses & Safety Classification

| Range / Address | Size | Block / Register | Source | `read_mem` Safety in `t117_fdl1` (MMU off) |
|---|---|---|---|---|
| `0xffff0000..0xffff7fff` | 32 KB | Boot ROM (BSL) | `[S2]`, `t117_fdl/README.md` | **SAFE (confirmed)** — already dumped by user (32,768 B). |
| `0x402e00fc` | 4 B | `AON_APB` Chip ID (`0x98180001`) | `[S1] entry.c:179` | **SAFE (confirmed)** — read unconditionally at FDL1 startup before any init. |
| `0x4023000c` | 4 B | `AP systimer` (1 ms counter) | `[S1] entry.c:5`, `[S2]` | **SAFE (confirmed)** — clocked by `init_timer()` (`0x402e0000 \|= 0x400`, `0x402e0010 \|= 8`). |
| `0x00006008` | 4 B | `BOOT_FLAG_ADDRESS` (SRAM) | `[S1] channel.c:10-13` | **SAFE (confirmed)** — plain SRAM read during `dl_packet_init()`. |
| `0x00000000..0x00012bff` | 75 KB | Internal SRAM (`.bss`, FDL1 `.text`, stack; DDR training area noted at `0x59a0..0x6200`) | `[S1] ums9117_fdl1.ld`, `[S2]` | **SAFE (SRAM, not MMIO)** — note `0x0040..0x5fff` is FDL1 `.bss` (may overlap `0x59a0..0x5fff`) and `0x6200+` is FDL1 itself. |
| `0x402e0000..0x402effff` | 64 KB | `AON_APB` (clock-enable/reset: `0x00` EB0, `0x08` RST, `0x10`, `0x8c`, `0xac`, `0xb0` EB2, `0xfc` CHIP_ID, `0x1000`, `0x2004`) | `[S1] entry.c, efuse.h, sdram_init.c`, `[S2]`, `[S4]` | **PARTIALLY SAFE** — `0x402e00fc` (4 B) is confirmed safe; Issue #47 also dumped `402e0000` (exact length not specified in post). Avoid sweeping the entire 64 KB window blindly in case of unmapped/write-only/read-to-clear offsets. |
| `0x402b0000..0x402bffff` | 64 KB | `PMU` (`0x00..0xac`, `0xc4`, `0xd0`, `0x130`, `0x17c..0x180`, `0x250`, `0x338..0x35c`, `0x2230`) | `[S1] entry.c:41,127`, `sdram_init.c`, `[S2]` | **UNVERIFIED for full sweep** — specific offsets initialized by `entry.c`; `0x402b0000..0x402b00af` likely readable, unverified for side effects. |
| `0x40240000..0x4024ffff` | 64 KB | `eFuse` (`0x40, 0x48, 0x50, 0x54` control; `0x1000 + id*4` read window, 64 words) | `[S1] efuse.h:2-27`, `[S2]` | **DO NOT `read_mem` directly** — `efuse.h` enables AON clock (`0x402e0000 \|= 0x2000`), toggles reset (`0x402e0008 \|= 0x4000`), and sequences `0x48/0x50/0x40/0x54` before reading `0x40241000+`. Reading unclocked or without sequencing may fault/hang or return bogus zeros. Use `read_efuse` after building from HEAD. |
| `0x40600000` | — | `ADI` bridge (`0x08/0x0c/0x20/0x24/0x28/0x2c/0x30`; indirect regs `0x40608050`, `0x40608c08`, `0x40608c10`, `0x40608e30`, `0x40608e38`) | `[S1] entry.c:13-28,157-173`, `sdram_init.c:706-708` | **DO NOT `read_mem` directly** — `adi_read()` uses indirect address/poll registers (`+0x28`, `+0x2c`); `memcpy` on `0x40608xxx` or `+0x2c` could hang/trigger unintended bus cycles. |
| `0x20e00000..0x20efffff` | 1 MB | `AP_AHB` (`0x00` EB, `0x04` RST, `0x38`, `0x54`, `0xa4/0xb8/0xbc`, `0x3058`) | `[S1] entry.c:56,88`, `sdram_init.c:415-419`, `[S2]`, `[S3]` | **Clocked by `entry.c`**; full sweep unverified. |
| `0x21500000..0x215fffff` | 1 MB | `AP_CKG` (`0x20` core, `0x24` NAND sel, `0x60` NAND cfg) | `[S1] entry.c:90,98`, `[S2]`, `[S3]` | **Clocked by `entry.c`**; full sweep unverified. |
| `0x21a00000..0x21afffff` | 1 MB | `NANDC` (SPI/parallel NAND controller) | `[S2]`, `[S3]` | **DO NOT `read_mem` in FDL1 before clock/reset init** — `AP_AHB_EB` bit 9 and `AP_AHB_RST` bits[6:4] are not initialized by stock `t117_fdl1.bin`; reading unclocked AHB peripheral can hang/abort. |
| `0x20200000..0x20201fff` | — | USB device controller | `[S1] usbio.c` | **DO NOT `read_mem`** — active USB FIFO/endpoint status registers (e.g., reading `0x20200020` pops EP0 FIFO). |
| `0x20300000` | — | `SDIO` / SD card controller | `[S2]`? (No, web/fplinux) | **HYPOTHESIS / unverified** — not listed in `[S2] research/memory_map.md`; seen in external UMS9117 kernel/bring-up sources; do not probe unclocked. |
| `0x20800000..0x208fffff` | 1 MB | `LCDC` (Display controller) | `[S2]` | **DO NOT `read_mem` unclocked.** |
| `0x402a0000..0x402affff` | 64 KB | `IO_MUX` (pin mux, NAND pads) | `[S2]`, `[S3]` | **Not initialized by `t117_fdl1`**; unverified for direct read (wait until inspecting `brom.bin`). |
| `0x40220000..0x4022ffff` | 64 KB | `AP Timer0` | `[S2]` | Unverified in `t117_fdl1`. |
| `0x40250000..0x4025ffff` | 64 KB | `KEYPAD` (5x5 matrix) | `[S2]` | Unverified in `t117_fdl1`. |
| `0x402d0000..` | — | Clock/AXI (`0x220, 0x270, 0x2f8, 0x300`) | `[S1] entry.c:59,81,91-92,99` | Specific offsets touched by `entry.c`; full sweep unverified. |
| `0x403f0000..`, `0x40410014` | — | `ANLG_WRAP_G4`, `ANLG_WRAP_G6` | `[S1] entry.c:32,63-73` | Specific offsets touched by `entry.c`; full sweep unverified. |
| `0x70100000`, `0x71300000` | — | `UART1` base, `AP_APB` enable | `[S1] entry.c:108,112` | Do NOT `read_mem` UART data register (`+0x00`) — active RX/TX FIFO. |
| `0x12000000..0x12007fff` | 32 KB | `GIC-400` | `[S2]` | Do NOT sweep blindly (interrupt acknowledge regs have read side effects). |
| `0x30000000..` | — | `DMC` (DDR controller, `0x00..0x728`, `0x300e32ec`), `0x60830074..80` | `[S1] sdram_init.c` | Uninitialized / unverified before `sdram_init()`. |
| `0x80000000..0x83ffffff` | 64 MB | `DRAM` (aliases up to `0xcfffffff`) | `[S2]`, `[S1] main.c:28` | **DO NOT `read_mem` in FDL1 before DDR init** (`SDRAM_INIT == 2` leaves DRAM off until `START_DATA` into `0x80000000..0x83ffffff`). |
| `0xd0000000..0xefffffff` | 512 MB | `WTL CP sys` (modem subsystem) | `[S2]` | **DO NOT `read_mem`** — modem subsystem likely unpowered/unclocked in FDL1. |
| `0xf0000000..0xfffeffff` | 256 MB | Reserved | `[S2]`, `[S3]` | **HANGS FDL (confirmed in PR #46)** — do NOT `read_mem`. |

Note on `memcpy` access width (`common.c:43-59`): when both `addr` and `pkt + 4` are 4-byte aligned, `t117_fdl` performs 32-bit word loads (`uint32_t *`). Unaligned `addr` falls back to byte loads (`uint8_t *`), which may fault or behave improperly on 32-bit-only peripheral registers. Always use 4-byte-aligned addresses and lengths for any MMIO read.

*(Note: No dedicated non-NAND `SFC` base address was documented in `t117_fdl/*`, `nokia-client/research/memory_map.md`, or PR #46 — UMS9117 drives SPI-NAND through `NANDC` at `0x21a00000` with `INTF_TYPE=3`.)*

---

## 3. Upstream Open-Source Findings

### 3.1 PR #46 — `t117_fdl: raw SPI-NAND reading` (CONFIRMED via GitHub API)
- URL: https://github.com/ilyakurdyukov/spreadtrum_flash/pull/46 (state: **open**, unmerged; author: `JoyHpi34`, head `4fe9195`, base `40c4ab9`; modified `Makefile`, `README.md`, `common.h`, `main.c`, added `nand.c`).
- Tested **only** on Nokia 105 4G 2nd Edition (2024) with **Foresee F35UQA001G** (128 MB SPI-NAND, 2048 B page + 64 B OOB, on-die ECC). Maintainer (`ilyakurdyukov`, `2026-10-05`) declined merging as-is because UMS9117 uses both parallel and SPI NAND, stock FDL2s carry tables for dozens of NAND chips, and PR #46 has no chip-ID check.
- **Exact NANDC / SPI-NAND clock, pinmux, and register details revealed by `t117_fdl/nand.c`**:
  - Base: `NANDC = 0x21a00000`; DRAM scratch `0x80400000` (main), `0x80401000` (staging), `0x80400800` (64 B spare).
  - `AP_AHB`: `0x20e00000 |= 0x200` (bit 9, NANDC AHB clock on); `0x20e00004 &= ~0x70` (release reset bits[6:4]); `0x20e00000 &= ~0xd00` (clear bits 8/10/11).
  - `AON_APB`: `0x402e0000 |= 0x100000` (bit 20); `0x402e00b0 |= 0x1000` (bit 12).
  - `IO_MUX` (NAND pads): `0x402a0024 |= 0x1000`; `0x402a0154..0x402a0194 = 0`; `0x402a0554..0x402a0594 = 0x300000`; overrides `0x402a0558 = 0x301000` (NF_CLE), `0x402a0574 = 0x300080` (NF_DQS).
  - `AP_CKG`: `0x21500060 = 0x308` (`0x300` = SPI mode, `0x08` = source/div); `0x21500024 = 0x2`.
  - `NANDC` init offsets: `+0x14` (`TIMING0 = 0x3a493146`), `+0x18` (`TIMING1 = 0x192a0000`), `+0x34` (`TIMEOUT = 0x81000000`), `+0x38` (`CFG3 = 0x00030005`), `+0xb0..+0xbc` (`POLY0..3`), `+0xdc` (`PHY_CFG = 6`), `+0xe0/+0xe4/+0xe8/+0x180/+0x188/+0x12c` (undocumented), `+0x08` (`CFG1 = 0x0a1f33ff`: `INTF_TYPE=3` SPI, 1K main, 2 sectors, 32 B spare), `+0x0c` (`CFG2 = 0x2101000b`), `+0xec` (`DLL = 0x00040002`), `+0xf8 |= 2` (`CFG4`).
  - Micro-program registers: DMA targets `+0x200/+0x204` (`MAIN_ADDRH/L`), `+0x208/+0x20c` (`SPAR_ADDRH/L`), `+0x210/+0x214` (`STAT_ADDRH/L = ~0u`), instruction RAM `+0x220+` (two 16-bit instructions per 32-bit word), `+0x04` (`CFG0 = 0x01000070`), `+0x00 = 1` (`START`, poll bit 31), `+0x40 & 0xff` (`STATUS0` = SPI-NAND `0xC0` status, `(st >> 4 & 7) == 2` = uncorrectable ECC).
  - Read micro-program sequence: `SET_FEATURE (0x1f, 0xB0, 0x10)` (note: overwrites whole `0xB0` config register rather than RMW — PR notes RMW would be safer for other chips!), `PAGE_READ (0x13)`, `GET_FEATURE (0x0f, 0xC0)` wait loop, `READ_FROM_CACHE (0x03)` col 2048 (spare) then col 0 (main), `GET_FEATURE (0x0f, 0xC0)` into `STATUS0`, `END (0xf000)`.
  - **Safety caveat**: Do NOT run PR #46's `nand.c` blindly on JioBharat V4 — it writes `SET_FEATURE 0xB0 = 0x10` (non-RMW) and hardcodes pinmux/timing/geometry for F35UQA001G without checking the JEDEC ID. Read `brom.bin` first to confirm JioBharat V4's actual controller (SPI-NAND vs parallel SLC NAND vs eMMC) and pinmux!

### 3.2 `opendumbphone/unisoc-4g/nokia-client` (CONFIRMED public via GitLab API)
- URL: https://gitlab.com/opendumbphone/unisoc-4g/nokia-client (public; `nokia-client-dumps` and `ums9117-docs` are private).
- `research/memory_map.md`: full UMS9117 map above, plus note that boot ROM leaves DDR-training data in `[0x59a0..0x6200]`.
- `research/exception_level.md`: `CPSR = 0x13` (SVC), `SCR = 0x0000` (Secure PL1).
- `research/nand_partition_map.md` (Nokia 105 4G 2024 example, **not** JioBharat V4): 128 MB SPI-NAND, 2K pages, 128K blocks; `boot0` (`0x00000001`), `boot1` (`0x00000002`), `kernel` (`0x00000003`), `mmi_app` (`0x00000004`), `mmi_res` (`0x10000004`), `nvcal` (`0x10000001`), `fota` (`0x10000020`), `userdata` (`0x00000008`). Notes: Secure Boot verifies `boot0 -> boot1 -> kernel` via DHTB, while BSL allows uploading unsigned FDL1 on that model.
- `research/kernel_info.md`: ThreadX 4.0, `MOCOR_20A_MP_W22.04.6_P5_Release`, `FM_BASE_20A_THIN_MODEM_W25.24.3`, `ums9117_barphone`.
- `fdl1/nand.c`: same NANDC init/read logic as PR #46 (uses `0x80000000`/`0x80001000` scratch instead of `0x80400000`). No dedicated `READ_ID` (`0x9F`) helper found in `fdl1/main.c` switch listing (`READ_MODE`, `READ_SECURE`, `READ_MVBAR`, `READ_VBAR`, `READ_SCTLR`, `KEY_STATUS`, `PEEK`, `POKE`, `READ_NAND`, `SCHED`, `0x6566`). Note: `fdl1/main.c` is only for reference; do not run `POKE` or unverified binaries.

### 3.3 `spreadtrum_flash` Issues #52, #55, #47, #32 (CONFIRMED via GitHub API)
- **Issue #52** (open, `devkey-il`, `2026-11-24`, Qualix QLYX Q7 4G, UMS9117/T107):
  - `t117_exec_dist 0x314d` + `t117_fdl1.bin` (`1.20260403`) works (`CHIP ID = 0x98180001`, boot ROM dumped).
  - Stock signed FDLs refused exec and appeared encrypted (`ilyakurdyukov` confirmed boot ROM has an optional FDL1 decryption routine).
  - Note: User was able to read partitions with Nokia 2660 `fdl2`, while `write_part` returned `0x89` (dest error / layout mismatch). (We are strictly read-only.)
  - On JioBharat V4, prior session ran `t117_fdl1.bin` *without* `t117_exec_dist` and received `BSL_REP_VER: "SPRD3"` + `Custom FDL1: CHIP ID = 0x98180001`, indicating `t117_exec_dist 0x314d` was not needed for `t117_fdl1.bin` — verify in `brom.bin` and eFUSEs!
- **Issue #55** (open, `mikesamike`, `2026-12-07`, HMD 2660 Flip `TA-1711`, UMS9117/T107, `CHIP ID = 0x98180001`):
  - Borrowed signed FDL1s hung after exec (`CHECK_BAUD FAIL`), whereas `t117_fdl1.bin` (`1.20260403`) loaded and dumped boot ROM.
  - Loading borrowed FDL2 after `t117_fdl1.bin` first gave `0x8b` (`BSL_REP_VERIFY_ERROR`) when `blk_size` was misplaced; putting `blk_size 0x1000` *after* `fdl fdl2.bin 0x801M` transferred FDL2 cleanly, which then returned **`0x84` (`BSL_REP_OPERATION_FAILED`)** because the phone's NAND chip ID was missing from FDL2's NAND table!
  - Stock FDL1 + `t117_exec_dist 0x314d` hung during slow USB transfer of FDL2 (maintainer confirmed bug in stock FDL1).
  - **Read-only NAND ID probing technique**: When no FDL2 recognized the flash chip (`0x84`), the author built 16 single-bit probe FDL2 variants (`make_nand_id_probes.py`, patching the NAND table lookup to hang vs return on 1 bit of the ID key) to read out the 16-bit ID `0xB1A1` (FMSH `FM25LG01B`, 1.8V 1Gbit SPI-NAND, `2048+128`). *(In contrast, building a small custom FDL1/2 that executes SPI-NAND `READ_ID (0x9F)` over NANDC and prints via `BSL_REP_LOG` would be cleaner and only 1 run — no guessing/mutating writes!)*
  - **Critical `blk_size` note**: Reading `boot0/1`, `kernel`, `user`, and `0x9000xxxx` areas with a generic FDL2 required **`blk_size 0x400`** on some areas to avoid `"bad length"`.
  - **Critical safety warning**: Author discovered an auto-format branch after `SCI_FTL_Load` in stock 3210 FDL2 (and NOP'd it when patching for write). Even when reading with a donor FDL2, note the risk of mismatched FDL2 executing `pinmap` init or FTL recovery/auto-format!
  - `0x80000001..0x80000004` and `0x9000xxxx`: `spd_dump` README lists `0x80000001` (`boot0`), `0x80000002` (`boot1`), `0x80000003` (`kernel`), `0x80000004` (`user`); `spd_cmd.h:14-23` lists `0x90000001` (`NV`), `0x90000002` (`PHASE_CHECK`), `0x90000003` (`FLASH`), `0x90000004` (`MMIRES`), `0x90000005` (`ERASE_UDISK` — ID only, not an erase command when passed to `read_flash`), `0x90000006` (`UDISK_IMG`), `0x90000009` (`DSP_CODE`).
  - **DHTB header (`spd_dump.c:695-732`, `t117_fdl/start.s:30-35`)**: Magic `"DHTB"` (`0x42544844` LE), version `1` at `+0x04`, payload size at `+0x30` (total image = `0x200 + payload_size`, plus optional `0x60` + cert/sig trailer if present). `read_flash <id> 0 auto <file>` auto-sizes DHTB and VNTS (`0x53544e56`) images.
- **Issue #47** (closed, `Eggmanplant`, `2026-10-27`, Maxcom MM445, `CHIP ID = 0x98180001`):
  - Custom `t117_fdl1.bin` + borrowed FDL2s timed out until matching FDL was located; also dumped `bootrom` and `0x402e0000`.
- **Issue #32** (open, `julienlancia`, `2025-10-21`, Logicom Posh, UMS9117/T117):
  - `0x84` on borrowed FDL2 indicates flash chip mismatch; maintainer warned T127 FDL2s hang on T107/T117.
  - Engineering menu reported `Manufacture ID: 61, Device ID: cd` (swapped bytes -> Foresee `F35UQA001G`, `0xCD 0x61`, 1Gb SPI-NAND).
  - Maintainer mentioned having written flash chip ID reading code (not yet committed in `source\spreadtrum_flash`).

---

## 4. Odd-Packet-Size Bug Verification (Commit `0cae853`)

- **Commit verified via GitHub API**: `0cae85308d5378bf15ab064a96ba1849a379ca5b` (`t117_fdl: fix hang on odd packet sizes`, inside open PR #46).
- **Presence in local repo/release**: **ABSENT.** `git cat-file -t 0cae853` returned fatal/exit 128 in `source\spreadtrum_flash` (`3d05825`), and release `1.20260403` `t117_fdl1.bin` predates PR #46 (`2026-10`). `t117_fdl/Makefile` does **not** pass `-mno-unaligned-access`.
- **Root cause (CONFIRMED from PR #46 + `packet.c:25` + `start.s:90`)**: With MMU disabled, unaligned halfword stores fault. Clang merges the two byte stores of `WRITE16_BE(src + size, crc)` in `dl_escapedata()` (`packet.c:25`) into `strh`. Whenever a reply packet has an **odd** `size` (`payload_len + 4` is odd, i.e., **odd `payload_len`**), `src + size` is odd-aligned and the `strh` faults, hanging `t117_fdl`.
- **Impact on `read_mem 0xffff0000 0x8000` with `blk_size` 1024 (`0x400`)**: **NOT AFFECTED (CONFIRMED).**
  - `BSL_REP_VER` length is `sizeof("Custom FDL1: CHIP ID = 0x00000000") = 34` (even; `packet_temp + 0x1004 + 38` is 2-byte aligned).
  - `BSL_REP_ACK` length is `0` (even).
  - Each `read_mem` chunk requests `0x400` (1024) bytes (even), and `0x8000 % 0x400 == 0` so all 32 replies have `payload_len = 1024` (even, `src + 1028` is 4-byte aligned).
  - HDLC escaping happens byte-by-byte after the CRC store (`packet.c:30-37`), so an odd post-escape USB transfer length does **not** trigger the fault.
- **Impact on `read_flash`**:
  - **NOT affected** if `blk_size`, final remainder length, and any DHTB `auto` header/payload/signature reads are all **even** (e.g., `blk_size 0x400`, `0x34` header read, `0x60` signature read in `spd_dump.c:689-731`).
  - **AFFECTED** if `t117_fdl1.bin` was compiled without `-mno-unaligned-access` AND an **odd** `blk_size` (e.g. `0x7ff`), **odd** remaining byte count, or **odd-length** `BSL_REP_LOG` string is returned.
- **Mitigation**: Always use an even, 4-byte-aligned `blk_size` (`0x400`, never `> 0x400` on `t117_fdl1` to also avoid the `packet_temp` overlap edge case) and 4-byte-aligned addresses/lengths. If rebuilding `t117_fdl` from source later, add `-mno-unaligned-access` to `CFLAGS` and `LFLAGS`.

---

## 5. CONFIRMED vs HYPOTHESIS Summary

### CONFIRMED (verified from local source or GitHub/GitLab API)
1. `0x98180001` from `0x402e00fc` identifies UNISOC UMS9117 family (`entry.c:179`, `spd_dump.c:1325`).
2. `t117_fdl1.bin` runs with MMU and caches off, no exception handlers (`start.s:89-96`), SRAM stack at `0x12000`, image at `0x6200`.
3. `t117_fdl1.bin` cannot read NAND or partition table (`0x2D` -> `0x83`), does not implement `power_off` (`0x17` -> `0x83`), and release `1.20260403` lacks `read_efuse` (`0x6566`).
4. `read_mem` of `0xffff0000` (`0x8000`), `0x402e00fc` (`4`), `0x4023000c` (`4`), and `0x6008` (`4`) are safe, 4-byte-aligned reads.
5. `read_mem` of `0xf0000000..0xfffeffff` hangs FDL (PR #46). `0x80000000..0x83ffffff` DRAM is uninitialized until `START_DATA` triggers `sdram_init()`. `0x40240000` (eFUSE) requires clock/reset/control sequencing (`efuse.h`).
6. Commit `0cae853` (`-mno-unaligned-access`) is not in local `source\spreadtrum_flash`; even `blk_size 0x400` and even lengths avoid it completely for `read_mem 0xffff0000 0x8000`.
7. Stock FDL2 error `0x84` means NAND chip ID missing from FDL2 table (Issues #32, #55); `t117_exec_dist 0x314d` bypasses stock FDL1 signature check when needed (Issues #52, #55).

### HYPOTHESIS / UNVERIFIED (must verify on this exact JioBharat V4 handset)
1. Whether prebuilt `1.20260403` `t117_fdl1.bin` (7,380 B) was compiled with Clang (affected by `strh` merge on odd lengths) or GCC — treat as affected and enforce even `blk_size` & lengths.
2. Exact JioBharat V4 storage bus (SPI-NAND via `NANDC 0x21a00000`, parallel SLC NAND, or eMMC) and JEDEC ID. PR #46's `nand.c` is NOT safe to assume compatible before inspecting `brom.bin`.
3. Whether `0x59a0..0x61ff` still contains intact DDR-training data after `t117_fdl1` loads (depends on exact `.bss` end in `1.20260403`).
4. Whether `0x402e0000` full range (`0x100` bytes) has any read-side-effect registers (safe expectation, since Issue #47 dumped `402e0000`, but keep optional).
5. Whether JioBharat V4 enforces Secure Boot on FDL2 or encrypts its official FDL1/FDL2 (note: prior run accepted unsigned `t117_fdl1.bin` without `t117_exec_dist`, suggesting FDL1 signature check is off or bypassed differently — verify via `brom.bin` and later eFUSE read).
6. Whether `sdram_init.c`'s LPDDR2 parameters match JioBharat V4's actual DRAM (needed only if later loading a custom FDL2 or using DRAM scratch via `t117_fdl1`).

---

## 6. Exact Safe Read-Only Command Sequence (First Capture Session)

Run from `<BACKUP_DIR>\` (do **not** add `power_off` — `t117_fdl1.bin` returns `0x83` on `0x17`; unplug USB and remove/reinsert battery when done). All addresses and lengths are 4-byte aligned and even; `blk_size 0x400` keeps `packet_temp` non-overlapping and avoids the odd-length `strh` fault.

**Minimum primary capture (32 KB Boot ROM + Chip ID + Boot Flag + Systimer):**
```powershell
.\tools\spd_dump64\spd_dump.exe --wait 300 --verbose 1 `
  keep_charge 1 `
  fdl .\tools\t117_fdl1.bin 0x6200 `
  blk_size 0x400 `
  read_mem 0xffff0000 0x8000 .\bootrom\brom.bin `
  read_mem 0x402e00fc 0x4    .\bootrom\chip_id_402e00fc.bin `
  read_mem 0x00006008 0x4    .\bootrom\boot_flag_6008.bin `
  read_mem 0x4023000c 0x4    .\bootrom\systimer_4023000c.bin
```

*(Prefer invoking the exact same arguments through `tools\scripts\safe_spd_wrapper.py` once verified, so stdout/stderr, SHA-256, and overwrite protection are logged automatically.)*

**Optional second read-only pass (only after primary capture succeeds and hashes are saved):**
- `read_mem 0x000059a0 0x860 .\bootrom\sram_59a0_6200.bin` — plain SRAM (safe, non-MMIO; may hold DDR-training parameters if not overlapped by `.bss`).
- `read_mem 0x402e0000 0x100 .\bootrom\aon_apb_402e0000_100.bin` — optional AON_APB clock/status snapshot (same base dumped in Issue #47; run separately so primary `brom.bin` is never jeopardized).

**Do NOT run in this session:**
- `partition_list` / `partition_list_4k` (unsupported in `t117_fdl1.bin`, fails with `0x83`)
- `power_off` / `reset` (`power_off` fails with `0x83`; `reset` denied by wrapper)
- `read_mem` on `0x4024xxxx` (eFUSE), `0x21axxxxx` (NANDC), `0x2020xxxx` (USB), `0x7010xxxx` (UART), `0x4060xxxx` (ADI), `0x80000000+` (DRAM before init), `0xd0000000+` (CP), or `0xf0000000..0xfffeffff` (reserved — hangs)
- `read_flash` against `t117_fdl1.bin` (it only calls `memcpy` on `addr`, ignoring `offs`)
- Any odd `blk_size` (e.g. `0x7ff`) or `blk_size > 0x400` on `t117_fdl1.bin`
- Any write / erase / repartition / `t117_exec_dist` command (unless a future test specifically needs `t117_exec_dist 0x314d` for a stock signed FDL1).
