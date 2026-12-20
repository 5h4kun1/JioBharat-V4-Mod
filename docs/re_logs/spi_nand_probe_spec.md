# JioBharat V4 (`JBV191M2`) — Strap/Security Decode & Read-Only SPI-NAND Probe Spec

Target device: JioBharat V4 (`JBV191M2`), UNISOC UMS9117 (`CHIP ID = 0x98180001`).
Inputs verified:
- `bootrom\brom.bin` (`32,768` B, SHA-256 `1c633df8793137d49b50c3ebb853ba491a29186ae613af3a4ab33fe992b02e7c`)
- `bootrom\aon_strap_402e002c.bin`: `1e000000` → **`0x0000001e`** (`0b11110`)
- `bootrom\aon_sec_402e0568.bin`: `010100f0` → **`0xf0000101`**
- Session log: `logs\spd_session_20261218T191642289317Z.log` (exit `0`, strictly read-only)

Scope: Specification only. No files in `bootrom\`, `source\`, or `tools\spd_dump64\` modified; no phone touched.

---

## 1. Exact Bit-Level Decode from `bootrom\brom.bin`

### 1.1 `0x402e002c = 0x0000001e` (`0b0001_1110`)

Every instruction in `brom.bin` referencing `0x402e002c` (`[0x402e0000, #0x2c]`):

| Bits | Value | `brom.bin` Site | Exact Meaning (CONFIRMED) |
|---|---:|---|---|
| `[1:0]` | **`2`** (`0b10`) | `0x2464..0x2484` | **SPI-NAND boot mode.** `v == 1` returns `0`; `v == 2` sets `byte[0x2028] = 1` and returns `1`; `0`/`3` sets `byte[0x2028] = 0` (parallel SLC NAND). At `0x2d62..0x2d78`, `byte[0x2028] == 1` selects `r4 = 3` (SPI-NAND) for `nand_init` (`0x2eb4`) and `AP_CKG 0x21500060 \|= 0x300` (`0x2ea6`). |
| `[2]` | **`1`** | `0x234e..0x2350` | `lsls r1, r6, #29; bmi 0x230c` — returns `0` early, skipping the fallback USB/UART wait timeout (`0x0bb8` = 3,000 ms) at `0x2352..0x235a`. |
| `[3]` | **`1`** | *(unused)* | Not tested anywhere in `brom.bin`. |
| `[4]` | **`1`** | `0x2306..0x2308` | `lsls r1, r6, #27; bmi 0x230e` — enables keypad-download check using `KEYPAD 0x40250008/0x2c` cached at SRAM `0x2014/0x2018` (`0x2226`). |
| `[5]` | **`0`** | `0x1fbe..0x1fc4` | `lsls r1, r1, #26; bpl 0x1fc6` — skips reading `0x402e3110`; `0x1fb6` returns `0xffffffff`. |
| `[31:6]` | `0` | *(unused)* | Not tested anywhere in `brom.bin`. |

**Confirmed storage bus on this JioBharat V4**: **SPI-NAND** via `NANDC` (`0x21a00000`), `INTF_TYPE = 3`.

### 1.2 `0x402e0568 = 0xf0000101`

`0x24f4` is the **only** literal pool entry pointing to `0x402e0568` in the entire 32 KB Boot ROM, used solely by `0x236a` and `0x2386`:

| Bits | Value | `brom.bin` Site | Exact Meaning (CONFIRMED) |
|---|---:|---|---|
| `[0]` | **`1`** | `0x236a..0x2376` | `lsls r1, r1, #31` — **Secure Boot enable flag = `1`** (`0x236a()` returns `1`). |
| `[4]` | **`0`** | `0x2386..0x2392` | `lsls r1, r1, #27` — **Secondary cert-chain gate = `0`** (`0x2386()` returns `0`, so `0x1f5e..0x1f68` never calls `0x2962`/`0x2874`). *(Correction to brief note in `logs\brom_re_report.md`: `0x2386` gates `0x2962` secondary cert-chain check; AES-256 decryption `0x260a -> 0x489c/0x5032` is inside `0x2788` at `0x27ee..0x2852`, gated by `eFUSE[1] & 4`, `!(eFUSE[1] & 2)`, `!(eFUSE[1] & 1)`, and `0x2020/0x2024`.)* |
| `[8]` | **`1`** | *(unused)* | Not read anywhere in `brom.bin`. |
| `[31:28]` | **`0xf`** | *(unused)* | Not read anywhere in `brom.bin`. |

### 1.3 Why Unsigned `t117_fdl1.bin` Ran Even With `0x402e0568 & 1 == 1` (PROVEN)

Inside `0x1ef0(0x6200)` (called by USB `BSL_CMD_EXEC_DATA` at `0x449a`):
1. `0x1c6c(0x2808)` reads eFUSE words `1..18` into `0x2808 + id*4`.
2. `0x1f20` tests `eFUSE[1] & 1`:
   - If `0`: calls `0x236a()` (`1`), then calls **`0x2394()`** (`0x1f3e`). If `0x2394()` returns **`0`**, `0x1f46..0x1f4a` calls `0x292a(-1, -1)` and branches to `0x1f98` (**skips `0x2788` signature verify!**) → jumps to `0x6400`.
   - If `1`: calls `0x292a(-1, -1)`, calls `0x236a()` (`1`), then calls **`0x2394()`** (`0x1f7e`). If `0x2394()` returns **`0`**, `0x1f84` branches to `0x1f98` (**skips `0x2788`!**) → jumps to `0x6400`.
3. `0x2394()` (`0x2394..0x23fa`) reads `eFUSE[0]` (`0x2020`) and `eFUSE[1]` (`0x2024`) via `0x1c9c`:
   - If `eFUSE[1] & 2 == 0`: returns `1` **only** if `((eFUSE[0] >> 6) & 0xffff) == 0xffff` (`0x23da..0x23e4`).
   - If `eFUSE[1] & 2 == 1`: returns `1` **only** if `(eFUSE[0] >> 22) == 0x3ff` AND `(~eFUSE[1] & 0x3f) == 0` (`0x23a8..0x23ba`).

Because `tools\t117_fdl1.bin` contains only a dummy signature (`start.s:38-83`) that `0x2788` would reject, **`0x2394()` returning `0` on this handset is mathematically proven** (confirm exact fuse words via `read_efuse` `0x6566` in the next capture — keep raw eFUSE private).

---

## 2. Exact C-Ready Read-Only SPI-NAND Probe Specification

### 2.1 Safety Guarantees
- **Zero DRAM required**: Do **NOT** call `sdram_init()`! `brom.bin` itself DMAs NAND reads directly into SRAM (`0x00006200` at `0x2bb0`/`0x3278`/`0x36e0`). Putting the probe's DMA buffer in `.bss` SRAM (`ALIGN(64)`) leaves DDR completely untouched.
- **Zero flash writes or state changes**:
  - **NO** `0x1F` (`SET_FEATURE`) — do not touch protection (`0xA0`) or ECC/config (`0xB0`)!
  - **NO** `0xFF` (`RESET`) — skip initially so we read the chip's live post-boot `0xA0`/`0xB0`/`0xC0` feature state undisturbed. *(Re-consider `0xFF` only if every sub-probe times out or returns all `0x00`/`0xFF`.)*
  - **NO** `0x06` (`WREN`), `0x02`/`0x32`/`0x34` (`PROGRAM LOAD`), `0x10` (`PROGRAM EXEC`), `0xD8` (`BLOCK ERASE`), or `0x04` (`WRDI`).
  - **ONLY** `0x0F` (`GET_FEATURE` on `0xA0`, `0xB0`, `0xC0`) and `0x9F` (`READ_ID`).
- **BSS budget check** (`ums9117_fdl1.ld`): `BSS_SIZE = 0x5fc0` (`24,512` B). Existing `.bss` is `packet_temp` (`8,196` B) + `usb_recv_buf` (`12,800` B) = `20,996` B (+ small vars ≈ `3,500` B free). A `256`-byte `ALIGN(64)` DMA buffer fits with >3 KB headroom. *(Note: `0x0a1f33ff` configures 2 sectors × 32 B spare = 64 B; `256` B gives a 4× safety guard in case any controller/chip quirk transfers up to 128 B spare.)*
- **Compiler safety**: Build with **`-mno-unaligned-access`** (PR #46 commit `0cae853`) and return a **fixed, 4-byte-aligned, even-length payload** (well below `packet_temp` overlap threshold `0x400`).

### 2.2 Protocol Opcode & Response Format
- Add custom command **`0x6e69`** (`"ni"` — NAND info/ID, mirroring existing `0x6566` `"ef"` for `read_efuse` in `t117_fdl/main.c:216`).
- Request: `type = 0x6e69`, `len = 0` (reject non-zero `len` with `BSL_REP_INVALID_CMD = 0x82`).
- Reply: `BSL_REP_READ_FLASH` (`0x93`), `len = sizeof(nand_probe_resp_t)` = **`400` bytes** (4-byte aligned, even, `< 0x400` so `dl_escapedata` max escaped length = `814 << 4,100`).
- Optional `spd_dump.c` command (in `tools\custom_src\spreadtrum_flash\` only): `read_nand_id <out_file>` sending `0x6e69` (len 0), verifying reply type `0x93` and length `400`, writing raw bytes to `<out_file>` (never overwriting via `safe_spd_wrapper.py`).

### 2.3 Exact `r4 = 3` (SPI-NAND) Register Init (`brom.bin` `0x2dc0..0x2f24`, `0x3068..0x3082`)

Every single register write below matches `brom.bin` `r4 = 3` verbatim:

```c
#define NANDC 0x21a00000u

static void spi_nandc_init(void) {
    /* 1. AP_AHB clock enable + bit-7 soft reset pulse (brom.bin 0x2dc0..0x2de6) */
    MEM4(0x20e00000u) |= 0x200u;     /* AP_AHB_EB: bit 9 = NANDC AHB clock on */
    MEM4(0x20e00004u) |= 0x80u;      /* AP_AHB_RST: assert bit 7 */
    DELAY(256);                      /* brom.bin loops 0..0xff */
    MEM4(0x20e00004u) &= ~0x80u;     /* AP_AHB_RST: release bit 7 */

    /* 2. AON_APB clock enables (brom.bin 0x2df0..0x2e02) */
    MEM4(0x402e0000u) |= 0x100000u;  /* AON_APB_EB0: bit 20 */
    MEM4(0x402e00b0u) |= 0x1000u;    /* AON_APB_EB2: bit 12 */

    /* 3. IO_MUX NAND pad group (brom.bin 0x2e06..0x2e9a; identical to PR #46) */
    MEM4(0x402a0024u) |= 0x1000u;    /* enable NAND pad group */
    for (uint32_t a = 0x402a0154u; a < 0x402a0198u; a += 4)
        MEM4(a) = 0u;                /* 17 pin-ctrl regs -> 0 */
    for (uint32_t a = 0x402a0554u; a < 0x402a0598u; a += 4)
        MEM4(a) = 0x300000u;         /* 17 pad-drive regs -> 0x300000 */
    MEM4(0x402a0558u) = 0x301000u;   /* NF_CLE pad override */
    MEM4(0x402a0574u) = 0x300080u;   /* NF_DQS pad override */

    /* 4. AP_CKG NAND clock = SPI mode (brom.bin 0x2e9c..0x2eb2, r4 = 3) */
    MEM4(0x21500060u) = 0x8u;
    MEM4(0x21500024u) = 0x2u;
    MEM4(0x21500060u) |= 0x300u;     /* final = 0x308 (SPI mode) */

    /* 5. Zero DMA regs + inst RAM 0x21a00200..0x21a0027f (brom.bin 0x2ec8..0x2ecc) */
    memset((void *)(NANDC + 0x200u), 0, 0x80u);

    /* 6. Timing / PHY / ECC-poly regs (brom.bin 0x2ed6..0x2f22, verified w/ r1=NANDC+0xb0) */
    MEM4(NANDC + 0x014u) = 0x3a493146u; /* TIMING0 */
    MEM4(NANDC + 0x018u) = 0x192a0000u; /* TIMING1 */
    MEM4(NANDC + 0x034u) = 0x81000000u; /* TIMEOUT */
    MEM4(NANDC + 0x038u) = 0x00030005u; /* CFG3 */
    MEM4(NANDC + 0x0b0u) = 0x00001004u; /* POLY0 */
    MEM4(NANDC + 0x0b4u) = 0x00001004u; /* POLY1 */
    MEM4(NANDC + 0x0b8u) = 0x00004013u; /* POLY2 */
    MEM4(NANDC + 0x0bcu) = 0x00400010u; /* POLY3 */
    MEM4(NANDC + 0x0dcu) = 0x00000006u; /* PHY_CFG */
    MEM4(NANDC + 0x0e0u) = 0x00000100u;
    MEM4(NANDC + 0x0e4u) = 0x00000100u;
    MEM4(NANDC + 0x0e8u) = 0x000000bfu;
    MEM4(NANDC + 0x0ecu) = 0x00000c80u; /* overwritten in step 7 */
    MEM4(NANDC + 0x180u) = 0x00000680u;
    MEM4(NANDC + 0x188u) = 0x00000003u;
    MEM4(NANDC + 0x12cu) = 0x0000548au;

    /* 7. SPI-NAND CFG1/CFG2/DLL/CFG4 (brom.bin 0x3068..0x3082) */
    MEM4(NANDC + 0x008u) = 0x0a1f33ffu; /* CFG1: INTF_TYPE=3 (SPI), 2x1K main, 2x32B spare */
    MEM4(NANDC + 0x00cu) = 0x2101000bu; /* CFG2 */
    MEM4(NANDC + 0x0ecu) = 0x00040002u; /* DLL */
    MEM4(NANDC + 0x0f8u) |= 0x2u;       /* CFG4: set bit 1 */
}
```

### 2.4 Instruction Packing & Bounded Run Helper (`brom.bin` `0x2f5a..0x2fcc`)

- **Confirmed opcodes** (from `brom.bin` `0x300c..0x3730` + PR #46 `nand.c:236-244`):
  - `0x00XX`: TX 1 command/address/dummy byte `XX` on x1 SI.
  - `0x1000`: RX 1 byte on x1 SO.
  - `0x5000`: DMA RX spare area (`2×32 = 64` B with `CFG1 = 0x0a1f33ff`) on x1 SO into `SPAR_ADDRL`.
  - `0xe000`: Deassert CS.
  - `0xe001`: Deassert CS + poll OIP (bit 0) until ready.
  - `0xe200`: Deassert CS + latch RX byte into `STATUS0` (`NANDC + 0x40`).
  - `0xf000`: End micro-program.
- **Unverified hardware detail (handled cleanly by sub-probes below)**: Whether multiple `0x1000` instructions before one `0xe200` pack 4 bytes into `STATUS0` or overwrite a single byte latch. Therefore the probe runs **both** `STATUS0` captures (`B1..B3`) **and** raw x1 DMA spare captures (`B4a`/`B4b`) into `probe_spare[256]` in SRAM — guaranteeing we get the full multi-byte JEDEC ID in **one** USB session!

```c
static uint8_t probe_spare[256] ALIGN(64);

typedef struct {
    uint32_t rc;          /* 0 = done, 2 = timeout (20 ms) */
    uint32_t int_raw;     /* NANDC + 0x10 before clear */
    uint32_t ctrl;        /* NANDC + 0x00 after completion */
    uint32_t status[4];   /* NANDC + 0x40..0x4c */
} nand_res_t;             /* 28 bytes */

typedef struct {
    uint32_t magic;       /* 0x494e3131 ("11NI") */
    uint32_t version;     /* 1 */
    uint32_t strap_2c;    /* snapshot of 0x402e002c */
    uint32_t sec_568;     /* snapshot of 0x402e0568 */
    /* Sub-probes (all strictly read-only: 0x0F and 0x9F only): */
    nand_res_t gf_a0;     /* GET_FEATURE 0xA0 (block lock) */
    nand_res_t gf_b0;     /* GET_FEATURE 0xB0 (config / ECC enable bit 4) */
    nand_res_t gf_c0;     /* GET_FEATURE 0xC0 (status / OIP) */
    nand_res_t id_s_d1_4; /* 0x9F, 0x00, 4x 0x1000, 0xe200 */
    nand_res_t id_s_d0_4; /* 0x9F,       4x 0x1000, 0xe200 */
    nand_res_t id_s_d1_1; /* 0x9F, 0x00, 1x 0x1000, 0xe200 (byte 0 after dummy) */
    nand_res_t id_s_d0_1; /* 0x9F,       1x 0x1000, 0xe200 (byte 0 no dummy) */
    nand_res_t id_dma_d1; /* 0x9F, 0x00, 0x5000 (spare DMA) */
    nand_res_t id_dma_d0; /* 0x9F,       0x5000 (spare DMA) */
    uint8_t dma_d1[64];   /* first 64 B from id_dma_d1 */
    uint8_t dma_d0[64];   /* first 64 B from id_dma_d0 */
    uint32_t rsv;         /* pad -> total 16 + 9*28 + 128 + 4 = 400 bytes (even, 4-byte aligned) */
} nand_probe_resp_t;      /* sizeof == 400 (worst-case escaped 814 << 4,100) */

```c
static void nandc_int_clear(void) {
    MEM4(NANDC + 0x10u) |= 0x7f00u; /* brom.bin 0x2f8a..0x2f96 */
}

static void nand_run_insts(const uint16_t *insts, unsigned n,
                           uint32_t cfg0, uint32_t spar_addr,
                           nand_res_t *out) {
    unsigned i;
    MEM4(NANDC + 0x200u) = ~0u;
    MEM4(NANDC + 0x204u) = ~0u;
    MEM4(NANDC + 0x208u) = (spar_addr == ~0u) ? ~0u : 0u;
    MEM4(NANDC + 0x20cu) = spar_addr;
    MEM4(NANDC + 0x210u) = ~0u;
    MEM4(NANDC + 0x214u) = ~0u;

    for (i = 0; i < n; i += 2) {
        uint32_t w = insts[i];
        if (i + 1 < n) w |= (uint32_t)insts[i + 1] << 16;
        MEM4(NANDC + 0x220u + 2u * i) = w;
    }

    nandc_int_clear();
    MEM4(NANDC + 0x004u) = cfg0;
    MEM4(NANDC + 0x000u) = 1u; /* START */

    /* Bounded 20 ms wait: exit on DONE IRQ (INT bit 24, brom.bin 0x2fb2)
       OR START bit 31 cleared (PR #46 nand.c:268), after short settle */
    uint32_t t0 = sys_timer_ms();
    uint32_t int_raw = 0, ctrl = 0;
    out->rc = 2u; /* timeout */
    while (sys_timer_ms() - t0 < 20u) {
        int_raw = MEM4(NANDC + 0x10u);
        ctrl = MEM4(NANDC + 0x00u);
        if ((int_raw & 0x01000000u) && !(ctrl & 0x80000000u)) {
            out->rc = 0u;
            break;
        }
    }
    out->int_raw = int_raw;
    out->ctrl = ctrl;
    out->status[0] = MEM4(NANDC + 0x40u);
    out->status[1] = MEM4(NANDC + 0x44u);
    out->status[2] = MEM4(NANDC + 0x48u);
    out->status[3] = MEM4(NANDC + 0x4cu);
    nandc_int_clear();
}
```
Micro-program sequences (note `0x01008176` is `brom.bin`'s non-DMA `CFG0` at `0x3068`; `0x01000070` is PR #46's auto-mode `CFG0` at `nand.c:265` — use `0x01000070` for `gf_*`/`id_dma_*` and double-check `id_s_*` with `0x01000070` because PR #46 proved `0x000f, reg, 0x1000, 0xe200` works under `0x01000070`!):

- `gf_a0`: `{ 0x000f, 0x00a0, 0x1000, 0xe200, 0xf000 }`, `cfg0 = 0x01000070`, `spar_addr = ~0u`
- `gf_b0`: `{ 0x000f, 0x00b0, 0x1000, 0xe200, 0xf000 }`, `cfg0 = 0x01000070`, `spar_addr = ~0u`
- `gf_c0`: `{ 0x000f, 0x00c0, 0x1000, 0xe200, 0xf000 }`, `cfg0 = 0x01000070`, `spar_addr = ~0u`
- `id_s_d1_4`: `{ 0x009f, 0x0000, 0x1000, 0x1000, 0x1000, 0x1000, 0xe200, 0xf000 }`, `0x01000070`, `~0u`
- `id_s_d0_4`: `{ 0x009f, 0x1000, 0x1000, 0x1000, 0x1000, 0xe200, 0xf000 }`, `0x01000070`, `~0u`
- `id_s_d1_1`: `{ 0x009f, 0x0000, 0x1000, 0xe200, 0xf000 }`, `0x01000070`, `~0u`
- `id_s_d0_1`: `{ 0x009f, 0x1000, 0xe200, 0xf000 }`, `0x01000070`, `~0u`
- `id_dma_d1`: `memset(probe_spare, 0xa5, sizeof(probe_spare));` `{ 0x009f, 0x0000, 0x5000, 0xe000, 0xf000 }`, `0x01000070`, `(uint32_t)probe_spare` → `memcpy(resp.dma_d1, probe_spare, 64);`
- `id_dma_d0`: `memset(probe_spare, 0xa5, sizeof(probe_spare));` `{ 0x009f, 0x5000, 0xe000, 0xf000 }`, `0x01000070`, `(uint32_t)probe_spare` → `memcpy(resp.dma_d0, probe_spare, 64);`

*(Pre-fill `probe_spare` with `0xa5` so unchanged bytes are visually obvious vs real `0x00`/`0xFF` flash replies! Remember `invalidate_dcache_range` isn't required since D-cache is off in `start.s:90`.)*

### 2.5 Expected JEDEC Interpretation Examples (for quick lookup after capture)
- `0xCD 0x61` (or `0x61 0xCD` swapped): **Foresee `F35UQA001G`** (1.8V 1 Gbit SPI-NAND, `2048+64`, 1-dummy `0x9F`).
- `0xA1 0xB1` (`0xB1A1`): **FMSH `FM25LG01B`** (1.8V 1 Gbit SPI-NAND, `2048+128`).
- `0xC8 xx`: GigaDevice; `0xEF xx`: Winbond; `0x2C xx`: Micron; `0x98 xx`: Kioxia/Toshiba; `0x0B xx`: XTX; `0xE5 xx`: Dosilicon; `0xD8 xx`: ESMT. Always verify exact part number against its official datasheet before Phase 4!

### 2.6 Note on `entry.c` / `main.c` Integration
- Add `nand_probe.c` to `tools\custom_src\spreadtrum_flash\t117_fdl\` ONLY (never modify `source\spreadtrum_flash\`).
- Guard with `#if WITH_NAND_PROBE` (leave `sdram_init` untouched at `SDRAM_INIT == 2`, so it never fires).
- Run `spi_nandc_init()` once (flag in **`.data`**, not `.bss`, matching PR #46's FDL2 hygiene), only when `0x6e69` arrives.
- Build **both** `read_efuse` (`0x6566`) AND `nand_probe` (`0x6e69`) into the probe `t117_fdl1_probe.bin` so a single USB connect captures eFUSE + `AON` + SPI-NAND JEDEC ID + feature registers `0xA0/0xB0/0xC0`. *(Note: run `read_efuse` FIRST inside the session before `spi_nandc_init()`, so even if a bus quirk ever occurred in NANDC, eFUSE is already saved!)*

---

## 3. Phase 4 Design Plan: Read-Only `READ_PAGE` + `GET_STATUS` (After JEDEC ID Confirmed)

Do **not** implement or run Phase 4 until the probe above confirms the exact JEDEC ID and datasheet geometry:

1. **Match datasheet geometry**: page size (`2048` vs `4096`), spare/OOB size (`64` vs `128` vs `256`), block count (`1024` vs `2048` = 128 MB vs 256 MB), planes (`1` vs `2` — check plane-select bit in column addr!), dummy byte count for `0x03` / `0x6B`, and `0xB0` ECC-enable bit + `0xC0` ECC-status bitfield encoding (`ECCS[2:0]` or `[1:0]`).
2. **Check `gf_b0` first**: If the chip already powers up with on-die ECC enabled (`0xB0 & 0x10 == 0x10`, standard default on most SPI-NANDs), **do NOT send `SET_FEATURE 0x1F 0xB0`** at all during dumping! (If `0xB0` ECC bit is `0` because `boot0`/BROM cleared it, either read raw main+OOB and decode ECC offline, or — only with datasheet confirmation — perform RMW `0xB0 | ecc_bit` and document it explicitly.)
3. **Read-only page micro-program** (x1 `0x03` is slowest-risk vs x4 `0x6B`, ~3 min for 128 MB, zero quad-enable `QE` bit requirement!):
   - `0x0013, (page>>16)&0xff, (page>>8)&0xff, page&0xff, 0xe000` (Page Read to chip cache)
   - `0x000f, 0x00c0, 0x1000, 0xe001` (Poll `OIP == 0`)
   - `0x0003, (oob_col>>8)&0xff, oob_col&0xff, 0x6000, 0x5000, 0xe000` (Read spare to `SPAR_ADDRL`)
   - `0x0003, 0x0000, 0x0000, 0x6000, 0x3000, 0xe000` (Read main to `MAIN_ADDRL`)
   - `0x000f, 0x00c0, 0x1000, 0xe200` (Capture `0xC0` ECC status in `STATUS0`)
   - `0xf000`
   *(Configure `CFG1` main/spare sector geometry to match the datasheet — e.g., `2048+64` vs `2048+128`! Use SRAM buffers if reading 1 sector at a time, OR DRAM `0x80400000` via `sdram_init()` only if verified compatible with JioBharat V4's 64 MB LPDDR2.)*
4. **Full capture protocol**: Dump **both** raw main (`128 MB` / `256 MB`) **and** raw main+OOB (for offline bad-block + ECC + `boot0`/`boot1`/`kernel`/`mmi_res`/`nvcal`/`userdata` verification), log every uncorrectable ECC page via `BSL_REP_LOG` (even length!) without aborting, and **re-dump a second pass** (or spot-check SHA-256 across critical partitions) to confirm read reproducibility.
5. **No `SET_FEATURE`/write/erase/program opcodes** anywhere in the compiled Phase 4 dumper binary (auditable via symbol/instruction inspection before running on hardware).
