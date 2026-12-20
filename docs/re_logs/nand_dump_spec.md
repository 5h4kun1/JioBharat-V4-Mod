# UMS9117 Read-Only SPI-NAND Dump Specification (`t117_fdl1_dump`)

Project root: `<BACKUP_DIR>`
Inputs analyzed (read-only):
- `bootrom\brom.bin` (32,768 B, SHA-256 `1c633df8793137d49b50c3ebb853ba491a29186ae613af3a4ab33fe992b02e7c`, base `0xffff0000`)
- `bootrom\nand_id_probe_v2.bin` (1,012 B, SHA-256 `71348cd6d463b6b3fadf8226b3509654798425b9da57bdcff7789e4eca478d1c`)
- `tools\custom_src\spreadtrum_flash\t117_fdl\{nand_probe_v2.c, main.c, packet.h, packet.c, sdram_init.c, start.s, ums9117_fdl1.ld, Makefile}` and `spd_dump.c`
- `logs\probe_v2_build.md`
- Upstream PR #46 (`JoyHpi34/spreadtrum_flash@4fe9195`, `t117_fdl/nand.c`, fetched via GitHub raw API)
- Linux `drivers/mtd/nand/spi/dosilicon.c` (torvalds/linux master) and `McMCCRU/SNANDer` `src/spi_nand_flash.c`

Safety scope: **100% read-only**. Zero `0x1F` (`SET_FEATURE`), zero `0xFF` (`RESET`), zero `0x06`/`0x02`/`0x32`/`0x34`/`0x10`/`0xD8`/`0x04` (program/erase/WEL/WRDI) opcodes anywhere in Stage A or Stage B. Do NOT modify `source\spreadtrum_flash\`, `tools\spd_dump64\`, `tools\t117_fdl1.bin`, or `bootrom\*`.

---

## 1. Root-Cause Diagnosis: Why Probe v2 `id_dma_*` Timed Out

In Probe v2 (`bootrom\nand_id_probe_v2.bin`), all 11 non-DMA sub-probes completed in `0 ms` (`[seen_int24|seen_not_busy|seen_bit30]`, `int=0x01000000`, `ctrl=0x40000010`), while all 3 spare-only DMA sub-probes (`id_dma_d1`, `id_dma_d0`, `id_dma_d1_2`) timed out identically at `20 ms` (`[seen_bit30|timeout]`, `int=0x00000000`, `ctrl=0xc0000010`, `st0=0`, all 64 B of `dma_d*` remained `0xa5`).

*(Note: `ctrl bit 30` = `0x40000000` is also set on every successful `0 ms` non-DMA command, so it is normal state; the stall indicator is `ctrl bit 31 = 1` (`BUSY`) with `INT bit 24 = 0`.)*

### 1.1 Side-by-Side Comparison: Probe v2 vs `brom.bin` vs PR #46

| Parameter | Probe v2 `id_dma_*` (FAIL, 20 ms) | `brom.bin 0x3662` (SPI-NAND main-only) | `brom.bin 0x319a..0x3336` (SPI-NAND main+spare) | `brom.bin 0x34b4` (BCH ECC helper, `CTRL=8`) | PR #46 `nand.c` (F35UQA001G, PASS) |
|---|---|---|---|---|---|
| `CFG0` (`+0x04`) | `0x01000020` / `0x00000020` | **`0x00000050`** (`0x40 \| 0x10`) | `(sect-1)<<24 \| 0x7c` (`0x40\|0x20\|0x10\|0x08\|0x04`) | `(sect-1)<<24 \| 0x41 \| [0x10] \| [0x20] \| [0x100]` | **`0x01000070`** (`0x01000000 \| 0x40 \| 0x20 \| 0x10`) |
| `CFG0` bit 6 (`0x40`) | **`0` (OFF)** | **`1`** | **`1`** | **`1`** | **`1`** |
| `CFG0` bit 4 (`0x10`, `MAIN_EN`) | **`0` (OFF)** | **`1`** | **`1`** | conditional (`[r4+8] != 0`) | **`1`** |
| `CFG0` bit 5 (`0x20`, `SPARE_EN`) | `1` | `0` | `1` | conditional (`[r4+9] != 0`) | **`1`** |
| `CFG0[31:24]` (`MAIN_SECT-1`) | `0x01` and `0x00` (both failed) | `0x00` (uses `CFG1` sectors) | `(main_sect_num - 1)` | `(main_sect_num - 1)` | `0x01` (2 sectors) |
| `CFG1` (`+0x08`) | `0x0a1f33ff` (unchanged) | `(sect_num<<12) \| (sect_sz-1)` (overwrites `0x0a1f33ff`) | `0x0a1f33ff` (SPI branch; `0x330c` is parallel branch) | `0` (or `main_sz-1 \| spar_sz<<16`) | `0x0a1f33ff` (2 × 1K main, 2 × 32 B spare) |
| `CFG2` (`+0x0c`) | `0x2101000b` | `0x2101000b` | `0x2101000b` | `0` or `(spar_sect-1)<<24 \| ...` | `0x2101000b` |
| `CFG4` (`+0xf8`) | `0x2000003a` (`\|= 2` on reset val) | **`0x0000003a`** (bit 29 = `0`) | **`0x0000003a`** (`0x332c`) | sets bit 14 (`0x4000`) | `\|= 2` (`0x2000003a`?) |
| `MAIN_ADDRH/L` (`+0x200/204`) | **`~0u / ~0u`** | `0 / 0x00006200` (SRAM!) | `0 / [r4+0]` | `0 / [r4+0]` (if `main_en`) | `0 / 0x80400000` (DRAM) |
| `SPAR_ADDRH/L` (`+0x208/20c`) | `0 / 0x0480..0x0500` (64 B aligned) | `~0u / ~0u` | `~0u / ~0u` (`0x3280/3284`) | `0 / [r4+4]` (if `spar_en`) | `0 / 0x80400800` (DRAM) |
| `STAT_ADDRH/L` (`+0x210/214`) | `~0u / ~0u` | `~0u / ~0u` | `~0u / ~0u` | untouched | `~0u / ~0u` |
| RX opcode sequence | `0x5000, 0xe000` (**no `0x6000`, no `0x3000`**) | `0x6b, 0, 0, 0x6000, 0x3200, 0xe000` | `0x6b, col_hi, col_lo, 0x6000, 0x5200, 0xe000, 0x6b, 0, 0, 0x6000, 0x3200, 0xe000` | `0x01f0, 0xff` (`CTRL=8` BCH-only) | `0x03, col_hi, col_lo, 0x6000, 0x5000, 0xe000, 0x03, 0, 0, 0x6000, 0x3000, 0xe000` |
| `CTRL` (`+0x00`) start | `\|= 1` (`0x40000011`) | `= 1` (`0x37d2`) | `\|= 1` (`0x3332`) | `= 8` (`0x3570`) | `= 1` |

*(Correction vs prior notes: `brom.bin 0x34b4` is the **hardware BCH ECC/BCH-only DMA helper** called via `0x2b00 -> 0x35dc` on SRAM `0x6200` + `0x2acc`, NOT parallel NAND I/O. It still independently confirms `CFG0` bit layout.)*

### 1.2 Findings: CONFIRMED vs HYPOTHESIS

#### CONFIRMED (from `brom.bin`, Probe v2 log, and PR #46)
1. **All 3 `id_dma_*` sub-probes omitted `CFG0` bit 6 (`0x40`)**: Every single SPI-NAND DMA read (`0x32f2`, `0x3738`, PR #46 `nand.c:94`) and BCH DMA call (`0x3514`) sets `CFG0 |= 0x40` (DMA/read-mode enable). Probe v2 used `0x01000020` and `0x00000020`.
2. **SRAM IS DMA-reachable by `NANDC` (`0x21a00000`)**: `brom.bin 0x2bac..0x2c22` configures `MAIN_ADDRH = 0, MAIN_ADDRL = 0x00006200` (internal SRAM, **no DRAM init**!), runs `0x3662(r4, page)` with `CFG0 = 0x00000050`, and immediately checks `MEM4(0x6200) == 0x42544844 ("DHTB")`. `brom.bin 0x2b04..0x2b5c` also runs BCH DMA (`0x34b4`) against SRAM `0x6200` and `0x2acc`. Thus DRAM (`0x80400000`) is **not** inherently required for `NANDC` DMA.
3. **`CFG0[31:24]` alone was NOT the cause**: both `0x01000020` (2 sectors) and `0x00000020` (1 sector) timed out identically at `20 ms`.
4. **DMA pointer alignment & `SPAR_ADDRH` were NOT the cause**: `dma_buf_d1` (`0x0480`), `dma_buf_d0` (`0x04c0`), and `dma_buf_d1_2` (`0x0500`) were all 64-byte aligned, with `SPAR_ADDRH = 0` (`+0x208`) and `STAT_ADDRH/L = ~0u` (`+0x210/214`), matching `brom.bin` and PR #46.
5. **Boot ROM never ran `NANDC` init during USB download boot**: Probe v2 `pre_regs` showed `ahb_eb = 0x4050` (bit 9 = `0`), `ckg_24 = 0`, `ckg_60 = 0`, `io_en = 0`, `io_554 = 0x51e001`. So `spi_nandc_init_v2()` brought up `NANDC` from cold reset.
6. **`0x5000`/`0x5200` vs `0x3000`/`0x3200` encoding**: Bit 9 (`0x0200`) selects Quad (x4) output (`0x3200`/`0x5200` paired with `0x6b`), while `0x3000`/`0x5000` (bit 9 = `0`) is 1-bit (x1) output paired with `0x03`. `0x3xxx` is main-area DMA RX; `0x5xxx` is spare-area DMA RX; `0x6000` is the dummy/wait cycle before RX.
7. **On-die `ECC_EN = 1` and `QE = 0` are already set**: `gf_b0 = 0x10` (`0xB0` bit 4 = `1`, bit 0 = `0`), `gf_a0 = 0x38` (`BP[2:0] = 111b`, write-protected). We must use **x1 `0x03` + `0x3000`/`0x5000`**, NOT `0x6b` + `0x3200`/`0x5200`, and emit **zero `0x1F` writes**.

#### HYPOTHESIS (primary candidates for the `id_dma_*` stall — Stage A tests each)
1. **Primary (`HIGH`): Missing `CFG0` bit 6 (`0x40`)** prevented the NANDC DMA/auto-transfer engine from accepting `0x5000` RX bytes, stalling `CTRL bit 31 = 1` until timeout.
2. **Co-factor (`HIGH`): Standalone `0x5000` without `0x3000` / `MAIN_EN` (`0x10`) / valid `MAIN_ADDR`**: Neither `brom.bin` nor PR #46 ever runs `0x5000`/`0x5200` without a paired `0x3000`/`0x3200`, `CFG0 |= 0x10`, and a valid `MAIN_ADDRH/L = 0/<addr>`. The controller may wait for a main transfer to complete the DMA state machine before asserting `INT bit 24`.
3. **Co-factor (`MEDIUM`): Missing `0x6000` dummy instruction before `0x5000`** (every `0x3xxx`/`0x5xxx` in `brom.bin` and PR #46 is preceded by `0x6000`).
4. **Co-factor (`LOW-MEDIUM`): `CFG0` `0x01000070` vs `0x00000050` with `CFG1 = 0x0a1f33ff` and `CFG4 = 0x0000003a`**: Probe v2 left `CFG4` bit 29 set (`0x2000003a`), whereas `brom.bin` explicitly writes `0x3a` (`0x332c`, `0x368c`). Also `CFG0[31:24] = 0x01` (2 sectors) vs `CFG1` sector count (`0x3` -> 4×512 B? Note `brom.bin 0x3662` overwrites `CFG1` to `(sect_num << 12) | (sect_sz - 1)` when using `CFG0 = 0x50`, while `PR #46` keeps `CFG1 = 0x0a1f33ff` with `CFG0 = 0x01000070`).
5. **Fallback (`LOW`): SRAM bank `0x0480` vs `0x6200` / DRAM `0x80400000`**: Unlikely given Finding #2 (`0x6200` works in `brom.bin`), though `0x0000..0x1fff` vs `0x6200+` could hypothetically have different bus routing; Stage A can verify SRAM first, then optionally DRAM `0x80400000` if SRAM DMA fails even with `CFG0 = 0x01000070` / `0x00000050`.

*(Note on `AP_AHB_EB`: Probe v2 `post_regs.ahb_eb = 0x4250` already has bit 9 = `1` and bits 8/10/11 = `0`, so PR #46's `&= ~0xd00` is a no-op here.)*

---

## 2. Dosilicon (`0xE5`) `0xC0` Status Register & `0x9F` Interpretation

### 2.1 Known Dosilicon `0xE5` SPI-NAND Parts (from Linux `dosilicon.c` + `McMCCRU/SNANDer`)

| `0x9F` ID | Part | Vcc | Density | Page + OOB | Block | Planes | ECC | Notes |
|---|---|---|---|---|---|---|---|---|
| `0xE5 0x21` | `DS35M1GA` | **1.8 V** | 1 Gbit (128 MB) | `2048 + 64` B | 128 KB (64 pp) | 1 | 4-bit/512 B | Confirmed in Linux `dosilicon.c` & `SNANDer:1512` |
| `0xE5 0x22` | `DS35M2GA` | **1.8 V** | 2 Gbit (256 MB) | `2048 + 64` B | 128 KB (64 pp) | **2** | 4-bit/512 B | **Plane select flag set (`SNANDer:1535`)!** |
| `0xE5 0x71` | `DS35Q1GA` | 3.3 V | 1 Gbit (128 MB) | `2048 + 64` B | 128 KB | 1 | 4-bit/512 B | 3.3 V sibling (`dosilicon.c`, `SNANDer:1486`) |
| `0xE5 0x72` | `DS35Q2GA` | 3.3 V | 2 Gbit (256 MB) | `2048 + 64` B | 128 KB | **2** | 4-bit/512 B | 3.3 V sibling (`SNANDer:1460`) |
| `0xE5 0xF1` | `DS35Q1GB` | 3.3 V | 1 Gbit (128 MB) | `2048 + 128` B | 128 KB | 1 | 8-bit (check datasheet) | `SNANDer:1499` |
| `0xE5 0xF2` | `DS35Q2GB` | 3.3 V | 2 Gbit (256 MB) | `2048 + 128` B | 128 KB | **2** | 8-bit (check datasheet) | `SNANDer:1473` |
| `0xE5 0xA1`\* | `DS35M1GB`\* | **1.8 V** | 1 Gbit (128 MB) | `2048 + 128` B\* | 128 KB\* | 1\* | 8-bit\* | *Secondary web source only — verify datasheet once Stage A reads `dev_id`!* |
| `0xE5` TBD | `DS35M1GC` / `DS35M2GB` | **1.8 V** | 1–2 Gbit | `2048 + 128` B\* | 128 KB\* | 1–2\* | 8-bit\* | *Verify exact `dev_id` & datasheet after Stage A!* |

- **Critical Stage B warning (2-plane parts)**: In `SNANDer:1535`, `DS35M2GA` / `DS35Q2GA` / `DS35Q2GB` have `SPI_NAND_FLASH_PLANE_SELECT_HAVE`. On standard 2-plane SPI-NANDs, **odd erase blocks (`(page >> 6) & 1 == 1`) require setting column bit 12 (`col |= 0x1000`)** in `0x03` `READ_FROM_CACHE` (otherwise odd blocks alias plane 0!). Stage B MUST check the exact datasheet once Stage A returns `dev_id`!
- **Note on Probe v2 `0x9F` bytes**:
  - `id_s_d0_1` (`0x9F, 1×0x1000`) = `0x00`
  - `id_s_d1_1` (`0x9F, 0x00, 1×0x1000`) = `0xE5`
  - `id_s_d0_4` (`0x9F, 4×0x1000`) = `0xFF`
  - `id_s_d1_4` (`0x9F, 0x00, 4×0x1000`) = `0xE5`
  - Interpretation (**HYPOTHESIS**): `0x1000` reads 1 byte and `0xe200` latches the *last* `0x1000` byte into `STATUS0`, yielding `[b0=0x00, b1=0xE5, b2=<dev_id>, b3=0xFF, b4=0xE5]` (possibly 2-byte/3-byte ID wrapping or dummy-padded). **`b2` (`dev_id`) was never sampled** because Probe v2 jumped from 1 byte to 4 bytes!

### 2.2 Status Register `0xC0` Bit Layout & Why `gf_c0 = 0x20` Right After Boot

**CONFIRMED** (DS35M1GA datasheet summary + `SNANDer:2730-2740`):
- `C0h` bits `[5:4]` (`ECC_S1:ECC_S0`, mask `0x30`):
  - `00b` (`0x00`): **0 bit errors** (clean)
  - `01b` (`0x10`): **1–4 bit errors detected and corrected** (note: verify threshold on 8-bit `DS35M1GB`/`M2GB` parts!)
  - **`10b` (`0x20`)**: **uncorrectable ECC error** (`> 4` bits on `DS35M1GA`; `SNANDer:2737` applies `((status & 0x30) >> 4) == 0x2` to **all 6** `DS35*` chips listed above, and PR #46 `nand.c:111` checks `(st >> 4 & 7) == 2`)
  - `11b` (`0x30`): Reserved (or max-bit-error threshold on some 3-bit-ECCS variants — re-check datasheet once `dev_id` is known)
- `C0h` bit 0 = `OIP` (0 = ready), bit 1 = `WEL`, bit 2 = `E_FAIL`, bit 3 = `P_FAIL`.
- `ECC_Sx` is cleared at the start of every new `0x13` `PAGE READ` (DS35M1GA) and updated when the read completes.

**Why was `gf_c0 = 0x20` before any `0x13` command in Probe v2?**
*(CONFIRMED fact: Boot ROM never clocked `NANDC` in this session, and Probe v2 sent neither `0x13` nor `0xFF`.)*
- **HYPOTHESIS A (most likely)**: Leftover `0xC0` state from a prior warm reset / interrupted boot read, OR an internal power-on auto-read of Block 0 Page 0 whose ECC status landed at `10b` (`0x20`).
- **HYPOTHESIS B**: Variant-specific `0xC0` layout on a newer Dosilicon die (`DS35M1GB`/`M1GC`/`M2GB`) where bit 5 (`0x20`) has a different meaning (e.g., 3-bit `ECCS[6:4] = 010b` = corrected/warning vs uncorrectable, or a power-on default flag).
- **Resolution**: Stage A reads `0x0F 0xC0` **both before AND immediately after** each `0x13` read of Pages 0..3. If Page 0 contains valid `DHTB` at `+0x00` and `0xC0` transitions `0x20 -> 0x00` (or `0x10`), Hypothesis A is confirmed; if `0xC0` stays `0x20` even on a valid `DHTB` page, Hypothesis B is confirmed and Stage B must use the exact datasheet's `ECCS` table for `dev_id`!

---

## 3. `t117_fdl1_dump` Build & Memory Constraints (CONFIRMED)

- **Build copy**: ONLY inside `tools\custom_src\spreadtrum_flash\` (never `source\spreadtrum_flash\`).
- **Flags**: `-Os -mcpu=cortex-a7 -mthumb -mno-unaligned-access -DCHIP=0 -DWITH_EFUSE=1 -DWITH_NAND_DUMP=1 -flto` (zero `strh` in `dl_escapedata`, verified in `logs\probe_v2_build.md`).
- **DHTB v1 + dummy cert (`cert_type = 0`)**: identical to `t117_fdl1_probe_v2.bin` (`start.s:29-83`).
- **Forbidden opcodes audit**: verify generated `.bin`/`.elf` contains **zero** `0x001f`, `0x00ff`, `0x0006`, `0x0002`, `0x0032`, `0x0034`, `0x0010`, `0x00d8`, `0x0004` inside all `inst_*` arrays.
- **`.data` vs `.bss` rule**: keep `static uint32_t nand_need_init = 1u;` and `static uint32_t cur_page = ~0u;` in `.data` (matches PR #46 & Probe v2).
- **`.bss` budget (`0x0040..0x5fff`, `24,512` B)**:
  - Probe v2 used `22,340` B (`2,172` B free), including `probe_v2_resp` (`1,012` B) + `dma_buf_*` (`256` B incl. guard) = `1,268` B.
  - Dropping `WITH_NAND_PROBE_V2` frees `1,268` B → **`~3,440` B free** before `0x6000`.
  - Stage A/B SRAM page buffer (`2048` B main + `128` B spare = **`2,176` B**, `ALIGN(64)`) + Stage A response struct (`~700–1024` B) fits **without** touching `0x59a0..0x6000` (wait: keep Stage A struct `<= 1,024` B and allocate main+spare buffer at `2,176` B; if both exist together, total = `3,200 <= 3,440` B, leaving `~240` B margin — OR keep Stage A response struct local on stack/shared union with the page buffer or reuse `stage_buf` so `.bss` stays `< 0x59a0` with `~1,200+` B headroom!).
  - **Cleanest layout**:
    - `static uint8_t nand_page_buf[2048 + 128] ALIGN(64);` (`2,176` B in `.bss`: `[0..2047]` main, `[2048..2111]` spare0, `[2112..2175]` spare1).
    - Stage A packet payload (`<= 1,024` B) built directly in `dl_send_buf() + 4` (zero extra `.bss` needed! Wait: `dl_send_buf()` returns `packet_temp + 0x1004`, which is valid for payloads `<= 1,024` B, worst-case escaped `2,062 << 4,100`!).
- **CRITICAL `packet_temp` overlap limit (`packet.h:7-15`, `packet.c:100-105`)**:
  - `dl_send_buf()` = `packet_temp + 0x1004` (`4,100`).
  - `dl_escapedata(packet_temp, src, payload_len + 4)` writes up to `2 * payload_len + 14` bytes.
  - Non-overlapping iff `2 * payload_len + 14 <= 4100` → **`payload_len <= 2,043` (`0x7fb`)**.
  - **`blk_size 0x400` (`1,024` B)**: worst-case `2,062 << 4,100` (**SAFE — recommended default**).
  - **`blk_size 0x800` (`2,048` B)**: worst-case `4,110 > 4,100` (**UNSAFE** with unmodified `packet_temp` — can overwrite `src[0..9]` on dense `0x7d`/`0x7e` payloads!).
  - **`blk_size 0x840` (`2,112` B)**: worst-case `4,238 > 4,100` (**UNSAFE** with unmodified `packet_temp`!).
  - *(Optional alternative if faster Stage B is ever desired: bump `packet_temp` to `0x2100` B and `dl_send_buf()` to `packet_temp + 0x1100` (`4,352`, `+252` B `.bss`), making `blk_size 0x840` worst-case `4,238 <= 4,352` safe. Default recommendation remains **`blk_size 0x400`** with unmodified `packet.c`.)*

---

## 4. Stage A Spec: Read-Only JEDEC ID + Page 0..3 Probe (Run First!)

**Goal**: (1) Capture the full `0x9F` JEDEC ID bytes `0..7` in `0 ms` **with zero DMA**, (2) re-verify `0x0F A0/B0/C0` before any page read, (3) pinpoint the exact working DMA config (`CFG0` `0x01000070` vs `0x00000050` vs `0x01000060`, `CFG4 = 0x3a`), and (4) read raw **Page 0..3** (`2048` B main + `128` B spare = `2,176` B/page) using **x1 `0x03`** (`0x3000`/`0x5000`) to confirm:
- exact Dosilicon `dev_id` (`0x21`, `0x22`, `0xA1`, etc.),
- real `0x0F 0xC0` status *after* a `0x13` page read (resolving `gf_c0 = 0x20`),
- OOB size (`64` vs `128` B — checking whether `col = 2112` returns real ECC/data vs `0xFF`/wrapped `col = 2048`),
- `"DHTB"` (`44 48 54 42`) and version `1` at Page 0 `+0x00..+0x07`!

### 4.1 Opcode & Host Command
- **Custom opcode**: `0x6e33` (`"n3"`, Stage A probe). Reject `len != 0` with `BSL_REP_INVALID_CMD` (`0x82`).
- **Response 1 (diagnostic struct)**: `BSL_REP_READ_FLASH` (`0x93`), **even 4-byte-aligned payload `<= 1,024` B** (e.g., `1,008` B).
- **Page 0..3 raw data transfer** (two options — pick **Option 1** for zero new host logic):
  - **Option 1 (recommended)**: After `"n3"` runs the Stage A sequence and caches Page 0 (main `2048` + spare `128`)..Page 3 into a small DMA test + `read_page` engine, expose them via standard `read_flash` (`0x06`) at `0xf0000000` (main) and `0xf0000002` (raw `2048+128` = `2,176` B/page, two 64 B spare reads at `col=2048` and `col=2112`) — host simply calls:
    ```text
    blk_size 0x400 read_flash 0xf0000002 0 0x2200 stage_a_pages0_3.bin
    ```
    (`4 × 2,176 = 8,704 = 0x2200` B; `0x2200 % 0x400 = 0x200`, even and 4-byte aligned!).
  - **Option 2**: Return Page 0 (`2,176` B) as 3 separate `BSL_REP_READ_FLASH` packets (`1024 + 1024 + 128` B) from dedicated `"p0"` command. Option 1 is cleaner because Stage B reuses the exact same `read_flash` path!

### 4.2 Stage A Non-DMA `0x9F` Sweep (`0 ms` each, `CFG0 = 0x00000002`, ZERO DMA)

Run **after** `spi_nandc_init_v2()` (word-wide zero of `NANDC + 0x200..0x27f`, no `0xFF`), keeping `nandc_soft_reset()` before each sub-probe (Probe v2 proved `hard_resets = 0` and `0 ms` per sub-probe):

| Sub-probe | Micro-program (`uint16_t[]`) | Purpose |
|---|---|---|
| `gf_c0_pre`, `gf_b0_pre`, `gf_a0_pre` | `{ 0x000f, reg, 0x1000, 0xe200, 0xf000 }` | Baseline before any `0x13` |
| `id_d0` .. `id_d7` (8 sub-probes) | `{ 0x009f, k × 0x0000, 0x1000, 0xe200, 0xf000 }` for `k = 0..7` | **Unambiguous byte-by-byte `0x9F` bytes `b0..b7`** (guarantees capturing `dev_id` at `b2` and `b3/b4` in `0 ms`!) |
| `id_d1_r2`, `id_d1_r3` (2 sub-probes) | `{ 0x009f, 0x0000, r × 0x1000, 0xe200, 0xf000 }` for `r = 2, 3` | Cross-checks whether `0x1000` advances MISO identically to `0x0000` |

### 4.3 Stage A DMA Test Matrix (SRAM First, `0x03` x1, Zero `0x1F`)

Pre-fill `nand_page_buf` (`2,176` B, `ALIGN(64)`) with `0xa5` before each test. Clear `NANDC + 0x220..0x27f` word-wide (64 B+ — NOTE: Probe v2 only cleared `0x24` B = 18 insts; **Stage A/B `0x13` + `0x03` + `0x0F` programs need up to `28` `uint16_t` insts = `0x38` B! Clear `0x60` B word-wide!**).

Run in order (stop testing alternative DMA configs once one succeeds with `INT bit 24 = 1`, `busy = 0`, and non-`0xa5` data):

1. **Test D1 — `0x5000` + `0x3000` paired, `CFG0 = 0x01000070`, `CFG4 = 0x0000003a`, SRAM** (closest match to PR #46 + `brom.bin 0x368c`, NO `0x1F`, x1 `0x03`, `page = 0`):
   ```c
   static const uint16_t inst_read_p0_full[] = {
       0x0013, 0x0000, 0x0000, 0x0000, 0xe000,                   /* PAGE_READ page 0 */
       0x000f, 0x00c0, 0x1000, 0xe001,                           /* GET_FEATURE 0xC0 wait OIP=0 */
       0x0003, 0x0008, 0x0000, 0x6000, 0x5000, 0xe000,           /* READ_CACHE col 2048 -> spare[0..63] */
       0x0003, 0x0000, 0x0000, 0x6000, 0x3000, 0xe000,           /* READ_CACHE col 0 -> main[0..2047] */
       0x000f, 0x00c0, 0x1000, 0xe200,                           /* GET_FEATURE 0xC0 -> STATUS0 */
       0xf000
   }; /* 26 insts = 52 B -> clear 0x60 B! */
   ```
   - `MAIN_ADDRH/L = 0 / (uint32_t)nand_page_buf`, `SPAR_ADDRH/L = 0 / (uint32_t)(nand_page_buf + 2048)`, `STAT_ADDRH/L = ~0u / ~0u`.
   - `timeout = 50 ms` (page read is `< 1 ms`). Record `rc_flags`, `elapsed_ms`, `int_raw`, `ctrl`, `STATUS0..3`, first 16 B of main (`DHTB` check!) and first 16 B of spare, plus `changed_from_0xa5` counts for main (`0..2047`) and spare (`2048..2111`).
2. **Test D2 — `0x3000` main-only, `CFG0 = 0x00000050`, `CFG4 = 0x0000003a`, SRAM** (exact mirror of `brom.bin 0x3662`, replacing `0x6b/0x3200` with `0x03/0x3000`!):
   - `MAIN_ADDRH/L = 0 / (uint32_t)nand_page_buf`, `SPAR_ADDRH/L = ~0u / ~0u`, `STAT_ADDRH/L = ~0u / ~0u`.
   - Omit the `0x5000` spare instruction. Proves whether main-only DMA works independently of `0x5000`.
   - *(Note: compare `CFG1 = 0x0a1f33ff` vs `0x000031ff` (`brom.bin 0x3682`: `(3<<12)|(512-1)` for 4×512 B) only if `0x0a1f33ff` fails!)*
3. **Test D3 — `0x5000` spare-only WITH `CFG0 = 0x01000060` (`0x40 | 0x20`) + `0x6000` dummy** (isolates Hypothesis 1 vs Hypothesis 2: confirms whether `bit 6` alone fixes `0x5000`!).
4. **Test D4 — Optional `0x5000` second-64B spare probe (`col = 2112` = `0x0840`)** (runs if D1 succeeded!):
   - Uses `inst_read_spare1` (`0x0003, 0x0008, 0x0040, 0x6000, 0x5000, 0xe000` + `0x0003, 0, 0, 0x6000, 0x3000, 0xe000` + `0x0f 0xc0` + `0xf000`) into `nand_page_buf + 2112` (`SPAR_ADDRL`), capturing **OOB bytes `64..127`** without changing `CFG1`!
   - *(Alternative if D1+D4 both work cleanly: read `page 0..3` via `read_flash 0xf0000002 0 0x2200`, which runs D1+D4 per page or uses `col=2048` and `col=2112` separately; always preserve `cur_status` from the `0x0f 0xc0` right after `0x13`!)*
5. **Test D5 — Fallback DRAM DMA (`0x80400000`) ONLY if D1 AND D2 BOTH fail in SRAM**:
   - Gate behind explicit host opt-in (e.g., `0x6e34` or flag byte), NOT unconditional inside `"n3"`!
   - Calls `sdram_init()` (`t117_fdl/sdram_init.c`); **if non-zero, immediately return `BSL_REP_OPERATION_FAILED` (`0x84`) without hanging in `for(;;)`** (unlike stock `main.c:40`).
   - Re-runs D1 targeting `MAIN = 0x80400000`, `SPAR = 0x80400800`.

### 4.4 Stage A `0x0F 0xC0` Check After `0x13`
- Immediately after Test D1/D2 completes, record `STATUS0 & 0xff` (`0x0F 0xC0` captured inside the micro-program) **and** issue one standalone non-DMA `gf_c0_post` (`0x000f, 0x00c0, 0x1000, 0xe200, 0xf000`).
- **Expected result on healthy Page 0**: `0x00` (no errors) or `0x10` (corrected), with `main[0..7] = 44 48 54 42 01 00 00 00` (`"DHTB"`, version `1`)!

*(Also note: Probe v2 `nand_run_insts_v2` did NOT poll `0xC0` with `0xe001` — Stage A `inst_read_p0_full` uses `0xe001`, confirmed in `brom.bin 0x3264` and PR #46 `nand.c:65`! Check `timeout = 50 ms` to stay bounded if `0xe001` ever loops on `OIP`.)*

---

## 5. Stage B Spec: Full-Chip Read-Only Raw SPI-NAND Dump

Run **ONLY after Stage A confirms**:
1. Exact `0x9F` Manufacturer + Device ID (`dev_id`), density (**128 MB vs 256 MB**), plane count (**1 vs 2 planes — critical for `col |= 0x1000`!**), and OOB size (**64 B vs 128 B**).
2. Working DMA `CFG0`/`CFG4`/`MAIN_ADDR`/`SPAR_ADDR` (SRAM `nand_page_buf` preferred; DRAM `0x80400000` if needed).
3. Exact `0xC0` `ECCS` uncorrectable bit mask for the identified Dosilicon `dev_id`.
4. Valid `"DHTB"` at Page 0 `+0x00` (proving `0x13` + `0x03` byte order & column addressing are exact).

### 5.1 Read Interface (`read_flash` `0x06` Hooks)

Reuse PR #46's reserved-address convention (addresses `0xf0000000..0xf0000002` are unmapped and hang direct `read_mem`, confirmed in PR #46 — so they hide zero real memory):
- **`0xf0000000`**: **main area only** (`rec = 2048`, `offset = page * 2048 + col`)
- **`0xf0000001`**: **main + OOB** (`rec = 2048 + oob_size`, where `oob_size` is `64` or `128` as confirmed by Stage A; `offset = page * rec + col`)
  - If `oob_size == 128`, run two `0x5000` spare reads (`col = 2048 -> nand_page_buf + 2048` and `col = 2112 -> nand_page_buf + 2112`) — or test if `CFG1` spare-size can stay untouched (`0x0a1f33ff`) for maximum safety.
- **`0xf0000002`**: Stage A raw `2048 + 128 = 2176` B/page diagnostic mode (always reads both 64 B spare halves).
- **2-plane handling (ONLY if `dev_id` is a 2-plane chip such as `DS35M2GA` `0x22`)**:
  - Per exact datasheet, set `col_hi |= 0x10` (`col |= 0x1000`) on `0x03` `READ_FROM_CACHE` when `(page >> 6) & 1` is `1` (odd erase blocks). Leave `0` on single-plane chips (`DS35M1GA`, `DS35M1GB`).
- **On-die ECC check & non-aborting logging**:
  - Cache `cur_page` and `cur_status` in `.data` (avoids re-reading a page across split `0x400` chunks).
  - If `nand_read_page()` times out (`> 50 ms`), perform 1 `nandc_soft_reset()` + 1 retry; if it still fails, return `BSL_REP_OPERATION_FAILED` (`0x84`) instead of hanging.
  - On uncorrectable ECC (`(st & ecc_mask) == ecc_uncorr_val`, e.g. `((st & 0x30) >> 4) == 2` for `DS35M1GA`/`M2GA`/`Q1GA`/`Q1GB`/`Q2GA`/`Q2GB`), **DO NOT ABORT** — emit one **even-length, 4-byte-aligned** `BSL_REP_LOG` (`0xFF`) packet per affected page (e.g., `"ECC page=0x00000000 st=0x20\n"`, length `28` B — even & 4-byte aligned!), then continue returning the raw bytes so bad blocks and damaged pages are preserved verbatim. `spd_dump.c:536-542` automatically logs every `BSL_REP_LOG` to `stderr` (`logs\spd_session_*.log`) and continues receiving `BSL_REP_READ_FLASH`!
  - *(Verify `CMD_DEF`: check exact `BSL_REP_LOG` macro in `cmd_def.h` — already used in `main.c:167`.)*
- **Note on bounds checking**: Reject `offs + size > num_pages * rec` with `BSL_REP_INVALID_CMD` (`0x82`) once `num_pages` (`65536` for 1 Gbit / `131072` for 2 Gbit) is confirmed by Stage A.
- **Note on `blk_size 0x400`**: Do **NOT** use `blk_size 0x800` or `0x840` unless `packet_temp` and `dl_send_buf()` are enlarged first (see §3). All dump commands use **`blk_size 0x400`**.

### 5.2 Host Commands (Stage B)

For **128 MB (1 Gbit, `65,536` pages)**:
```text
# Pass 1 — Main area (128 MiB = 0x8000000)
spd_dump_dump.exe --wait 300 fdl t117_fdl1_dump.bin 0x6200 ^
  blk_size 0x400 read_flash 0xf0000000 0 0x8000000 dump\nand_main_p1.bin

# Pass 1 — Main + OOB (64 B OOB -> 0x8400000; if 128 B OOB -> 0x8800000)
spd_dump_dump.exe --wait 300 fdl t117_fdl1_dump.bin 0x6200 ^
  blk_size 0x400 read_flash 0xf0000001 0 0x8400000 dump\nand_oob_p1.bin
```

For **256 MB (2 Gbit, `131,072` pages)**:
- Main: `0x10000000` (`256 MiB`)
- Main + 64 B OOB: `0x10800000` (`264 MiB`)
- Main + 128 B OOB: `0x11000000` (`272 MiB`)

**Integrity verification (mandatory before powering off or moving on)**:
1. Capture a **2nd independent pass** (`nand_main_p2.bin` and/or `nand_oob_p2.bin`) and verify **SHA-256 match** (any mismatch indicates read-disturb/marginal cell or USB framing issue — inspect differing pages via logged `BSL_REP_LOG` ECC events).
2. Cross-check that every page's first `2048` B in `nand_oob_p1.bin` is byte-identical to `nand_main_p1.bin`.
3. Note: Even when `ECC_EN = 1`, verify `boot0` at offset `0` starts with `"DHTB"` and matches `bootrom\brom.bin`'s DHTB check.

### 5.3 Transfer-Rate Estimate (USB 2.0 HS Stop-and-Wait)

Baseline measured in PR #46 (Nokia 105 4G 2024, `128 MB`, `blk_size 0x800`): **~3 minutes** (~`728–745 KB/s` effective payload rate, bounded by stop-and-wait USB round-trips, HDLC byte escaping, and single-threaded `send_msg -> recv_msg` loop in `spd_dump`).

At **`blk_size 0x400`**, USB round-trip count doubles (`131,072` packets for 128 MiB vs `65,536` at `0x800`), while SPI-NAND page loads are amortized by `cur_page` caching. Estimated durations (assuming `~350–550 KB/s` at `0x400`, vs `~730 KB/s` at `0x800` if `packet_temp` is expanded):

| Dump Target | Size | Est. @ `blk_size 0x400` (safe default) | Est. @ `blk_size 0x800` (requires `packet_temp` resize) |
|---|---:|---:|---:|
| 1 Gbit Main | `128 MiB` (`0x8000000`) | **~4–6 min** | **~3 min** (PR #46 measured) |
| 1 Gbit Main + 64 B OOB | `132 MiB` (`0x8400000`) | **~4.5–6.5 min** | **~3.2 min** |
| 1 Gbit Main + 128 B OOB | `136 MiB` (`0x8800000`) | **~4.5–7 min** | **~3.3 min** |
| 2 Gbit Main | `256 MiB` (`0x10000000`) | **~8–12 min** | **~6 min** |
| 2 Gbit Main + 64 B OOB | `264 MiB` (`0x10800000`) | **~8.5–13 min** | **~6.3 min** |
| 2 Gbit Main + 128 B OOB | `272 MiB` (`0x11000000`) | **~9–13.5 min** | **~6.5 min** |

*(Note: 1-bit `0x03` transfers are slightly slower per page than quad `0x6b`, ~100–250 µs/page depending on `AP_CKG` clock; USB stop-and-wait remains the dominant cost at `blk_size 0x400`.)*

### 5.4 `sdram_init()` Safety Assessment

- `t117_fdl/sdram_init.c` is hardcoded for **`DRAM_LPDDR2 = 0x101`**, **64 MB (`64 << 20`)**, **533 MHz** (`ddr_clk_array[2]`, lines 21–25, 462, 686).
- **Dosilicon 1.8 V pairing**: UMS9117/T107 feature phones commonly integrate **64 MB SiP LPDDR2** alongside 1.8 V SPI-NAND (`DS35M*`), and `t117_fdl/sdram_init.c` matches `UMS9117` LPDDR2 directly — **however**, `sdram_init()` has NOT yet been executed on this exact `JBV191M2` unit, writes DMC/PHY/PMU registers, and calls `adi_read()` (`0x40608e30`, `0x40608050`) + `ddr_scan_online()` (BIST test pattern!).
- **Recommendation**:
  - **Stage A & Stage B default to SRAM DMA** (`nand_page_buf[2176]` in `.bss`, zero `sdram_init()` call!). We already confirmed `brom.bin` DMAs SPI-NAND directly to SRAM (`0x6200`).
  - Only invoke `sdram_init()` as **Stage A Test D5** (explicitly opted in) if SRAM DMA fails even with `CFG0 = 0x01000070` / `0x00000050` — and patch `data_start()`/D5 so a non-zero return sends `BSL_REP_OPERATION_FAILED` (`0x84`) instead of looping forever.

---

## 6. Summary Checklist Before Building `t117_fdl1_dump.bin`

1. Build ONLY in `tools\custom_src\spreadtrum_flash\` with `-mno-unaligned-access`, `-DCHIP=0`, `-DWITH_EFUSE=1`, `-DWITH_NAND_DUMP=1`, `-flto`.
2. Verify **zero** `strh` in `dl_escapedata` and **zero** forbidden SPI opcodes (`0x1F`, `0xFF`, `0x06`, `0x02`, `0x32`, `0x34`, `0x10`, `0xD8`, `0x04`) in all `inst_*` tables.
3. Clear `NANDC + 0x220..0x27f` (`0x60` B) word-wide before loading any micro-program (Probe v2 only cleared `0x24` B!).
4. Keep `nand_need_init = 1` and `cur_page = ~0u` in `.data`; align `nand_page_buf[2176]` to `64` B; verify `.bss` stays `< 0x6000` (ideally `< 0x59a0` if Stage A struct reuses `dl_send_buf() + 4`).
5. Run **Stage A** first (single short USB session, zero writes, zero `sdram_init()`), decode `0x9F` bytes `0..7`, `0x0F C0` post-`0x13`, `DMA` test results, Page 0 `DHTB`, and OOB `64` vs `128` B — then lock Stage B's exact `num_pages`, `oob_size`, `plane_select`, and `ecc_mask` before dumping the full chip.
6. Also inspect `nand_id_probe_v2.bin` results and `logs\spd_session_*.log` for any unexpected `BSL_REP_LOG` or `0x84` responses.
