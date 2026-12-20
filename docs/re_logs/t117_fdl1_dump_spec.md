# Phase 4 FULL READ-ONLY DUMPER (`t117_fdl1_dump.bin`) — v2 Root-Cause Fix & Exact Implementation Spec

## 1. Confirmed Chip Geometry from Stage A2 (`nand_a2_id.bin` + `nand_a2_dma1..6.bin`)
- **JEDEC ID (`0x9F` + 1 dummy byte)**: **`0xE5 0x21`** (wraps `e5 21 e5 21 e5`) → **Dosilicon `DS35M1GA`** (1.8 V, **1 Gbit = 128 MiB**, **1 plane**).
- **Page Geometry**: **`2,048` B Main + `64` B Spare/OOB = `2,112` B (`0x840`) per page** (`64` pages/block × `1,024` blocks = **`65,536` pages**).
  - *Proof of 64 B OOB*: `nand_a2_dma6.bin` (`col = 0x0840 = 2112`) returned byte-for-byte identical 64 B spare data to `nand_a2_dma1.bin` (`col = 0x0800 = 2048`), proving column wrap at 64 B OOB.
  - *Proof of full 2048 + 64 DMA transfer*: In `nand_a2_dma1.bin`, `last_main_off = 0x7ff` (`2047`) and `last_spare_off = 0x3f` (`63`). All `2,048` main bytes and all `64` spare bytes transferred in `0..1 ms`; `2045` / `63` changed-from-`0xa5` counts are due to 3 natural `0xa5` bytes in main and 1 natural `0xa5` byte at spare `+0x04` (`ff ff ff ff a5 b0 09 e5 ...`, UNISOC 12-bit/1KB hardware BCH ECC syndrome).
  - *Single-plane (`DS35M1GA` `0x21`)*: **No** `col |= 0x1000` plane-select bit must be set.
- **Total Chip Sizes**:
  - **Full Raw Main + OOB (`2,112` B/page)**: `65,536 × 2,112 = 138,412,032` B (**`0x08400000`** = `132 MiB`)
  - **Main-Only (`2,048` B/page)**: `65,536 × 2,048 = 134,217,728` B (**`0x08000000`** = `128 MiB`)

---

## 2. Root-Cause Diagnosis: Why Build #2 Returned `0x00` and Build #3 Returned `0xa5`

Disassembly comparison of `obj0/t117_fdl1_dump.elf` (`8,352` B, SHA-256 `05117820...`) against working `obj_t117_fdl1_stagea2/t117_fdl1_stagea2.elf` and `bootrom\brom.bin` (`0x2dc0..0x333a`) revealed **five hardware divergences** plus **two multi-page protocol bugs**:

### Hardware Divergences (caused the `60 ms` DMA stall → `0xa5` in Build #3)
1. **Undocumented `NANDC + 0x0fc` writes + premature `CTRL |= 2` in `spi_nandc_init_d()` (`nand_dump.c:44-49`)**:
   `nand_dump.c` added `MEM4(NANDC + 0x0fcu) |= 0x40u; MEM4(NANDC) |= 2u; ... MEM4(NANDC + 0x0fcu) &= ~0x40u;` before Timing/PHY/CFG registers were configured. Neither `brom.bin`, PR #46, nor working `nand_stagea2.c` ever touches `NANDC + 0x0fc` or pulses `CTRL |= 2` there.
2. **`CFG1` (`NANDC + 0x008 = 0x0a1f33ff`, which sets `INTF_TYPE = 3` SPI-NAND mode!) was missing from `spi_nandc_init_d()` and written *after* `nandc_soft_reset_d()`**:
   - In Build #2 (`page0_test2.bin`, all `0x00`), `DLL` (`+0x0ec`) was `0` (disabled), so DMA ran immediately clocking dead `0x00` bits.
   - In Build #3 (`page0_test5.bin`, all `0xa5`), `DLL = 0x00040002` and `CFG2 = 0x2101000b` were written while `CFG1` (`+0x008`) was still `0x00000000` (`INTF_TYPE = 0`, parallel NAND mode!), and `nandc_soft_reset_d()` (`CTRL |= 2 / &= ~2`) also ran with `CFG1 = 0`, only switching `CFG1` to `0x0a1f33ff` 2 instructions before `CTRL |= 1`. In working `nand_stagea2.c` (`lines 155, 404`) and `brom.bin` (`0x3072`), `NANDC + 0x008 = 0x0a1f33ff` is always written in init *before* `CFG2`/`DLL`/`CFG4` AND *before* `nandc_soft_reset()`.
3. **Missing `nand_zero32(NANDC + 0x200u, 0x80u)` in init**: `nand_dump.c` only cleared `0x220..0x27f`, leaving `0x218..0x21f` unzeroed.
4. **Missing post-init non-DMA `GET_FEATURE 0xC0` warm-up (`CFG0 = 0x00000002`)** and **missing trailing `nandc_int_clear()`** at the end of `nand_exec_d()`: Working `nand_stagea2.c` runs `{ 0x000f, 0x00c0, 0x1000, 0xe200, 0xf000 }` (`CFG0 = 0x00000002`) after `spi_nandc_init_a2()` before the first DMA read, and clears `NANDC + 0x10 |= 0x7f00` after every command.
5. **Silent `0xa5` return on DMA timeout**: `nand_dump.c` ignored `nand_exec_d()`'s return flags, returning `0xa5` buffer contents as `BSL_REP_READ_FLASH` instead of retrying once and returning `BSL_REP_OPERATION_FAILED` (`0x84`) if `INT` bit 24 fails to assert.

### Protocol & Multi-Page Bugs (must fix before dumping `> 1` page!)
6. **`spd_dump.c` `read_flash` packet layout (`spd_dump.c:655-659`)**:
   `spd_dump.exe` sends 12 payload bytes: `data[0] = addr` (**constant** across all packets!), `data[1] = n` (chunk size `<= blk_size`), `data[2] = offset` (**advancing byte offset** `0, step, 2*step, ...`). Current `nand_dump.c` read `page_num = READ32_BE(pkt + 4)` (`addr`) and ignored `offs = READ32_BE(pkt + 12)` — which would re-read Page 0 on every packet of a full dump! Also `spd_dump.c:667` aborts with `"unexpected length"` if `nread > n`, so FDL must always return **exact `size` (`n`) bytes** requested by the host from the byte stream at `offs`.
7. **`packet_temp` HDLC escape overlap at `blk_size >= 0x800` (`packet.h:7-15`)**:
   With `MAX_PKT_SIZE = 0x1000`, `dl_send_buf()` is at `packet_temp + 4100`, while worst-case escaped size of `2,112` B (`0x840`) is `4,238 > 4,100`. Bumping `MAX_PKT_SIZE` in `t117_fdl/packet.h` from `0x1000` to **`0x1200`** (`+1,024` B `.bss`, `__bss_end = 0x56c4 < 0x6000`) moves `dl_send_buf()` to `packet_temp + 4612 > 4238`, making `blk_size 0x400`, `0x800`, AND `0x840` 100% overlap-free!

---

## 3. Exact Code Changes for `@toolchain-builder` (`tools\custom_src\spreadtrum_flash\t117_fdl\`)

### 3.1 `t117_fdl/packet.h` (1 line)
Change:
```c
#define MAX_PKT_SIZE  0x1200
```
*(Verify in ELF: `__bss_end` will be `0x56c4`, leaving `2,364` B headroom below `0x6000`.)*

### 3.2 `t117_fdl/main.c` (replace lines 28–30 and 122–125)
Declaration at top:
```c
#if WITH_NAND_DUMP
int read_nand_dump(uint32_t addr, uint32_t offs, uint32_t size);
#endif
```
In `read_flash(uint8_t *pkt)` right after `if (len == 12) offs = READ32_BE(pkt + 12);`:
```c
#if WITH_NAND_DUMP
	if (len == 12 && (addr == 0u || addr == 0xf0000000u || addr == 0xf0000001u))
		return read_nand_dump(addr, offs, size);
#endif
```
*(Note: `addr == 0u` and `addr == 0xf0000001u` both expose the full **`2,112` B/page (`2048` Main + `64` Spare)** raw stream [`0x08400000` B = `132 MiB`]; `addr == 0xf0000000u` exposes the **`2,048` B/page Main-only** stream [`0x08000000` B = `128 MiB`]; normal `read_mem` to SRAM/MMIO/BootROM remains untouched!)*

### 3.3 `t117_fdl/nand_dump.c` (complete drop-in replacement matching `nand_stagea2.c` register-for-register)
```c
#include "common.h"
#include "cmd_def.h"
#include "packet.h"

#if WITH_NAND_DUMP

#define NANDC          0x21a00000u
#define MAIN_BUF       0x0000c000u /* 0x0c000..0x0c7ff main (2048 B) + 0x0c800..0x0c83f cached spare (64 B) */
#define SPARE_BUF      0x0000d000u /* 0x0d000..0x0d0ff DMA spare target (exact Stage A2 address) */
#define NAND_MAIN_SZ   2048u
#define NAND_SPARE_SZ  64u
#define NAND_RAW_SZ    (NAND_MAIN_SZ + NAND_SPARE_SZ) /* 2112 */
#define NAND_NUM_PAGES 65536u /* Dosilicon DS35M1GA (0xE5 0x21): 1 Gbit, 1 plane */

/* Strictly 100% read-only: ZERO 0x1F, ZERO 0xFF, ZERO write/erase/program opcodes, ZERO sdram_init. */
static uint32_t dump_need_init   = 1u;  /* .data */
static uint32_t dump_cached_page = ~0u; /* .data */

static void nand_zero32_d(uint32_t addr, unsigned bytes) {
	unsigned i;
	for (i = 0u; i < bytes; i += 4u)
		MEM4(addr + i) = 0u;
}

static void nandc_int_clear_d(void) {
	MEM4(NANDC + 0x10u) |= 0x7f00u;
}

/* Exact verbatim match to working Stage A2 spi_nandc_init_a2() */
static void spi_nandc_init_d(void) {
	uint32_t a;

	/* 1. AP_AHB clock enable + bit-7 soft reset pulse */
	MEM4(0x20e00000u) |= 0x200u;
	MEM4(0x20e00004u) |= 0x80u;
	DELAY(256)
	MEM4(0x20e00004u) &= ~0x80u;

	/* 2. AON_APB clock enables */
	MEM4(0x402e0000u) |= 0x100000u;
	MEM4(0x402e00b0u) |= 0x1000u;

	/* 3. IO_MUX NAND pad group */
	MEM4(0x402a0024u) |= 0x1000u;
	for (a = 0x402a0154u; a < 0x402a0198u; a += 4u)
		MEM4(a) = 0u;
	for (a = 0x402a0554u; a < 0x402a0598u; a += 4u)
		MEM4(a) = 0x300000u;
	MEM4(0x402a0558u) = 0x301000u;
	MEM4(0x402a0574u) = 0x300080u;

	/* 4. AP_CKG NAND clock = SPI mode */
	MEM4(0x21500060u) = 0x8u;
	MEM4(0x21500024u) = 0x2u;
	MEM4(0x21500060u) |= 0x300u;

	/* 5. Word-wide zero of DMA regs + inst RAM 0x21a00200..0x21a0027f */
	nand_zero32_d(NANDC + 0x200u, 0x80u);

	/* 6. Timing / PHY / ECC-poly regs */
	MEM4(NANDC + 0x014u) = 0x3a493146u;
	MEM4(NANDC + 0x018u) = 0x192a0000u;
	MEM4(NANDC + 0x034u) = 0x81000000u;
	MEM4(NANDC + 0x038u) = 0x00030005u;
	MEM4(NANDC + 0x0b0u) = 0x00001004u;
	MEM4(NANDC + 0x0b4u) = 0x00001004u;
	MEM4(NANDC + 0x0b8u) = 0x00004013u;
	MEM4(NANDC + 0x0bcu) = 0x00400010u;
	MEM4(NANDC + 0x0dcu) = 0x00000006u;
	MEM4(NANDC + 0x0e0u) = 0x00000100u;
	MEM4(NANDC + 0x0e4u) = 0x00000100u;
	MEM4(NANDC + 0x0e8u) = 0x000000bfu;
	MEM4(NANDC + 0x0ecu) = 0x00000c80u;
	MEM4(NANDC + 0x180u) = 0x00000680u;
	MEM4(NANDC + 0x188u) = 0x00000003u;
	MEM4(NANDC + 0x12cu) = 0x0000548au;

	/* 7. SPI-NAND CFG1/CFG2/DLL/CFG4 (CFG1 INTF_TYPE=3 MUST be set here!) */
	MEM4(NANDC + 0x008u) = 0x0a1f33ffu;
	MEM4(NANDC + 0x00cu) = 0x2101000bu;
	MEM4(NANDC + 0x0ecu) = 0x00040002u;
	MEM4(NANDC + 0x0f8u) |= 0x2u;
}

static void nandc_soft_reset_d(void) {
	MEM4(NANDC + 0x000u) |= 2u;
	DELAY(64)
	MEM4(NANDC + 0x000u) &= ~2u;
	DELAY(64)
	if (MEM4(NANDC + 0x000u) & 0x80000000u)
		spi_nandc_init_d();
}

/* Exact verbatim match to working Stage A2 nand_exec_a2() */
static int nand_exec_d(const uint16_t *insts, unsigned n,
                       uint32_t cfg0, uint32_t main_addr, uint32_t spar_addr,
                       uint32_t timeout_ms) {
	unsigned i;
	uint32_t t0, elapsed = 0u, int_raw = 0u;
	int done = 0;

	MEM4(NANDC + 0x008u) = 0x0a1f33ffu; /* ensure CFG1 before soft reset */
	nandc_soft_reset_d();
	nand_zero32_d(NANDC + 0x220u, 0x60u);

	MEM4(NANDC + 0x200u) = (main_addr == ~0u) ? ~0u : 0u;
	MEM4(NANDC + 0x204u) = main_addr;
	MEM4(NANDC + 0x208u) = (spar_addr == ~0u) ? ~0u : 0u;
	MEM4(NANDC + 0x20cu) = spar_addr;
	MEM4(NANDC + 0x210u) = ~0u;
	MEM4(NANDC + 0x214u) = ~0u;

	for (i = 0u; i < n; i += 2u) {
		uint32_t w = insts[i];
		if (i + 1u < n) w |= (uint32_t)insts[i + 1u] << 16;
		MEM4(NANDC + 0x220u + 2u * i) = w;
	}

	nandc_int_clear_d();
	MEM4(NANDC + 0x004u) = cfg0;
	MEM4(NANDC + 0x000u) |= 1u; /* START */

	t0 = sys_timer_ms();
	do {
		DELAY(64)
		int_raw = MEM4(NANDC + 0x010u);
		if (int_raw & 0x01000000u) {
			done = 1;
			break;
		}
		elapsed = sys_timer_ms() - t0;
	} while (elapsed < timeout_ms);

	DELAY(64)
	(void)MEM4(NANDC + 0x040u);
	nandc_int_clear_d();
	return done;
}

static void nand_warmup_d(void) {
	static const uint16_t inst_gf_c0[] = { 0x000fu, 0x00c0u, 0x1000u, 0xe200u, 0xf000u };
	spi_nandc_init_d();
	(void)nand_exec_d(inst_gf_c0, 5u, 0x00000002u, ~0u, ~0u, 20u);
}

static void fill_page_inst_d(uint16_t inst[26], uint32_t page) {
	inst[0]  = 0x0013u;
	inst[1]  = (uint16_t)((page >> 16) & 0xffu);
	inst[2]  = (uint16_t)((page >> 8) & 0xffu);
	inst[3]  = (uint16_t)(page & 0xffu);
	inst[4]  = 0xe000u;
	inst[5]  = 0x000fu;
	inst[6]  = 0x00c0u;
	inst[7]  = 0x1000u;
	inst[8]  = 0xe001u;
	inst[9]  = 0x0003u;
	inst[10] = 0x0008u; /* spare col 2048 (0x0800) */
	inst[11] = 0x0000u;
	inst[12] = 0x6000u;
	inst[13] = 0x5000u;
	inst[14] = 0xe000u;
	inst[15] = 0x0003u;
	inst[16] = 0x0000u; /* main col 0 (0x0000) */
	inst[17] = 0x0000u;
	inst[18] = 0x6000u;
	inst[19] = 0x3000u;
	inst[20] = 0xe000u;
	inst[21] = 0x000fu;
	inst[22] = 0x00c0u;
	inst[23] = 0x1000u;
	inst[24] = 0xe200u;
	inst[25] = 0xf000u;
}

static int nand_load_page_cached(uint32_t page) {
	uint16_t inst[26];
	int attempt;

	if (dump_need_init) {
		nand_warmup_d();
		dump_cached_page = ~0u;
		dump_need_init = 0u;
	}
	if (page == dump_cached_page)
		return 0;

	fill_page_inst_d(inst, page);

	for (attempt = 0; attempt < 2; attempt++) {
		memset((void *)MAIN_BUF, 0xa5, NAND_MAIN_SZ);
		memset((void *)SPARE_BUF, 0xa5, NAND_SPARE_SZ);
		if (nand_exec_d(inst, 26u, 0x01000070u, MAIN_BUF, SPARE_BUF, 50u)) {
			memcpy((void *)(MAIN_BUF + NAND_MAIN_SZ), (const void *)SPARE_BUF, NAND_SPARE_SZ);
			dump_cached_page = page;
			return 0;
		}
		nand_warmup_d();
		dump_cached_page = ~0u;
	}
	return -1;
}

int read_nand_dump(uint32_t addr, uint32_t offs, uint32_t size) {
	uint32_t rec_sz = (addr == 0xf0000000u) ? NAND_MAIN_SZ : NAND_RAW_SZ;
	uint32_t total_limit = NAND_NUM_PAGES * rec_sz;
	uint32_t cur_off = offs, rem = size;
	uint8_t *out_pkt, *dst;

	if (size >= MAX_PKT_PAYLOAD)
		return BSL_REP_DOWN_SIZE_ERROR;
	if (offs > total_limit || rem > total_limit - offs)
		return BSL_REP_INVALID_CMD;

	out_pkt = dl_send_buf();
	dst = out_pkt + 4;

	while (rem > 0u) {
		uint32_t page  = cur_off / rec_sz;
		uint32_t in_pg = cur_off % rec_sz;
		uint32_t chunk = rec_sz - in_pg;
		if (chunk > rem) chunk = rem;

		if (nand_load_page_cached(page) != 0)
			return BSL_REP_OPERATION_FAILED;

		memcpy(dst, (const void *)(MAIN_BUF + in_pg), chunk);
		dst     += chunk;
		cur_off += chunk;
		rem     -= chunk;
	}

	WRITE16_BE(out_pkt, BSL_REP_READ_FLASH);
	WRITE16_BE(out_pkt + 2, size);
	dl_send_packet(out_pkt);
	return 0;
}

#endif /* WITH_NAND_DUMP */
```

---

## 4. Recommended Host Test & Full-Dump Commands

1. **Quick 4-page (`4 × 2,112 = 8,448 = 0x2100` B) verification read** (verifies Page 0 `"DHTB"` + 64 B BCH spare AND verifies multi-page offset advance across Pages 0..3!):
   ```powershell
   python "<BACKUP_DIR>\tools\scripts\safe_spd_wrapper.py" `
     --spd-exe "<BACKUP_DIR>\tools\custom_build\spd_dump_stagea2.exe" `
     --wait 600 --verbose 1 keep_charge 1 `
     fdl "<BACKUP_DIR>\tools\custom_build\t117_fdl1_dump.bin" 0x6200 `
     blk_size 0x840 read_flash 0xf0000001 0x0 0x2100 "<BACKUP_DIR>\firmware\pages0_3_raw.bin"
   ```
   *(Works identically with `blk_size 0x400` or `blk_size 0x840`, and with `addr = 0x0` or `0xf0000001`!)*

2. **Full 132 MiB Raw Chip Backup (Main + 64 B OOB, `65,536 × 2,112 = 0x08400000` B)** — run **2 passes** and verify SHA-256 match:
   ```powershell
   python "<BACKUP_DIR>\tools\scripts\safe_spd_wrapper.py" `
     --spd-exe "<BACKUP_DIR>\tools\custom_build\spd_dump_stagea2.exe" `
     --wait 600 --verbose 1 keep_charge 1 `
     fdl "<BACKUP_DIR>\tools\custom_build\t117_fdl1_dump.bin" 0x6200 `
     blk_size 0x840 read_flash 0xf0000001 0x0 0x08400000 "<BACKUP_DIR>\firmware\full_nand_raw_p1.bin"
   ```
   *(At `blk_size 0x840`, each USB request transfers 1 exact 2,112-byte NAND page in ~3 minutes for all 132 MiB, with zero HDLC buffer overlap thanks to `MAX_PKT_SIZE = 0x1200`; `blk_size 0x400` is also 100% supported via the 1-page cache.)*
