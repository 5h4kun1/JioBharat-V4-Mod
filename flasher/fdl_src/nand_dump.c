#include "common.h"
#include "cmd_def.h"
#include "packet.h"

#if WITH_NAND_DUMP

/* Safe Read/Write/Verify SPI-NAND FDL1 for JioBharat V4 (UMS9117 + Dosilicon DS35M1GA).
 *
 * Key safety invariants enforced in C firmware:
 *  1. Disables volatile DS35M1GA on-die 4-bit ECC (Feature 0xB0 bit 4 = 0) before raw 2112-byte
 *     reads/writes so Dosilicon internal ECC never falsely flips bits in UNISOC BCH-12 subpages.
 *  2. Hardcoded C-level physical block write allowlist:
 *       ALLOWED: 0..3 (boot0/boot1), 205..636 (kernel_img/user_img/mmires), 981..984 (spare test).
 *       DENIED:  4..20 (fixnv1/prodinfo/fixnv2), 21..124 (dsp/cm4/deltanv), 125..204 (runningnv/efs),
 *                637..700 (userdata_fs), 701..828 (fota), 829..980 (sys_fs_data), 985..1019 (spare),
 *                1020..1023 (vbm_boot_map), >= 1024 (out of range).
 *  3. Write/Erase strictly require verified JEDEC ID 0xE5 0x21 (DS35M1GA) and explicit magic tags.
 *  4. Feature 0xA0 (block protection) is unlocked to 0x00 ONLY inside an allowed atomic erase/program
 *     operation and ALWAYS re-locked to 0x38 (and verified via GET_FEATURE) before returning.
 *  5. Every erase verifies all 64 pages * 2112 B == 0xFF; every program performs a fresh hardware
 *     PAGE_READ + READ_FROM_CACHE (ECC_EN=0) bit-for-bit compare over all 2112 bytes.
 *  6. ZERO sdram_init(); all DMA/staging buffers live in isolated SRAM below sp=0x12000. */

#define NANDC          0x21a00000u
#define MAIN_BUF       0x0000c000u /* 4 KB isolated unused SRAM (0x0c000..0x0cfff) */
#define SPARE_BUF      0x0000d000u /* 256 B isolated unused SRAM (0x0d000..0x0d0ff) */
#define STAGE_BUF      0x0000d100u /* 4 KB staging window (0x0d100..0x0e0ff) */
#define PROG_MAIN_BUF  0x0000e100u /* 2 KB golden copy for write read-back compare (0x0e100..0x0e8ff) */
#define PROG_SPARE_BUF 0x0000e900u /* 256 B golden copy for spare read-back compare (0x0e900..0x0e9ff) */
/* Stack grows downward from 0x12000 -> 13.5 KB free headroom above 0x0ea00 */

#define NAND_PAGE_MAIN   2048u
#define NAND_PAGE_OOB    64u
#define NAND_PAGE_RAW    (NAND_PAGE_MAIN + NAND_PAGE_OOB) /* 2112 B (0x840) */
#define NAND_BLK_PAGES   64u
#define NAND_TOTAL_BLKS  1024u
#define NAND_TOTAL_PAGES (NAND_TOTAL_BLKS * NAND_BLK_PAGES) /* 65536 pages */
#define NAND_MAX_PAGES   131072u /* read-only probe ceiling */

#define DS35M1GA_MFG     0xe5u
#define DS35M1GA_DEV     0x21u

#define FEAT_PROT_A0     0xa0u
#define FEAT_CONF_B0     0xb0u
#define FEAT_STAT_C0     0xc0u

#define PROT_UNLOCKED    0x00u
#define PROT_LOCKED      0x38u
#define CONF_ECC_EN_BIT  0x10u
#define STAT_OIP_BIT     0x01u
#define STAT_E_FAIL_BIT  0x04u
#define STAT_P_FAIL_BIT  0x08u

#define MAGIC_ERASE      0x45524153u /* "SARE" LE */
#define MAGIC_PROG       0x50524f47u /* "PROG" LE */

#define CFG0_CMD_ONLY    0x00000002u
#define CFG0_ERASE_BLK   0x00008102u /* block erase write-cmd mode (2ndbl 0x801010f6) */
#define CFG0_READ_RAW    0x01000070u /* 2 sectors, main+spare DMA, spare en, read */
#define CFG0_PROG_RAW    0x01008178u /* 2 sectors, main+spare DMA, spare en, write (2ndbl 0x80101c24) */
#define CFG1_SPI_2K_64   0x0a1f33ffu /* INTF_TYPE=3, sect=1024B (0x3ff), spare=32B/sect (0x1f) */

static uint32_t dump_need_init  = 1u;
static uint32_t dump_cur_page   = ~0u;
static uint32_t dump_orig_cfg4  = 0u;
static uint32_t dump_hard_rsts  = 0u;
static uint32_t dump_retries    = 0u;
static uint32_t dump_c0_bins[4];
static uint32_t dump_p0_logged  = 0u;

static uint8_t  dump_mfg        = 0u;
static uint8_t  dump_dev        = 0u;
static uint8_t  dump_b0_before  = 0u;
static uint8_t  dump_b0_after   = 0u;
static uint8_t  dump_ecc_off_ok = 0u;
static uint32_t safe_write_ops  = 0u;
static uint32_t safe_denied_ops = 0u;

static void emit_log_even(const char *s) {
	uint8_t *pkt = dl_send_buf();
	unsigned n = 0u;
	while (s[n] && n < 62u) n++;
	memcpy(pkt + 4, s, n);
	if (n & 1u) pkt[4 + n++] = ' '; /* guarantee even payload length */
	WRITE16_BE(pkt, BSL_REP_LOG);
	WRITE16_BE(pkt + 2, n);
	dl_send_packet(pkt);
}

static void put_hex8(char *dst, uint8_t v) {
	static const char hex[] = "0123456789abcdef";
	dst[0] = hex[(v >> 4) & 0xfu];
	dst[1] = hex[v & 0xfu];
}

static void put_hex16(char *dst, uint16_t v) {
	put_hex8(dst, (uint8_t)(v >> 8));
	put_hex8(dst + 2, (uint8_t)(v & 0xffu));
}

static void put_hex32(char *dst, uint32_t v) {
	put_hex16(dst, (uint16_t)(v >> 16));
	put_hex16(dst + 4, (uint16_t)(v & 0xffffu));
}

static inline uint32_t read_le32(const uint8_t *p) {
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void write_le32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void nand_zero32_d(uint32_t addr, unsigned bytes) {
	unsigned i;
	for (i = 0u; i < bytes; i += 4u)
		MEM4(addr + i) = 0u;
}

static void sram_fill32_d(uint32_t addr, uint32_t val, unsigned bytes) {
	unsigned i;
	for (i = 0u; i < bytes; i += 4u)
		MEM4(addr + i) = val;
}

static void nandc_int_clear_d(void) {
	MEM4(NANDC + 0x10u) |= 0x7f00u;
}

/* Verbatim match to hardware-proven spi_nandc_init_a2() in nand_stagea2.c */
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

	/* 7. SPI-NAND CFG1/CFG2/DLL/CFG4 */
	MEM4(NANDC + 0x008u) = CFG1_SPI_2K_64;
	MEM4(NANDC + 0x00cu) = 0x2101000bu;
	MEM4(NANDC + 0x0ecu) = 0x00040002u;
	MEM4(NANDC + 0x0f8u) |= 0x2u;
}

static int nandc_soft_reset_d(void) {
	MEM4(NANDC + 0x000u) |= 2u;
	DELAY(64)
	MEM4(NANDC + 0x000u) &= ~2u;
	DELAY(64)
	if (MEM4(NANDC + 0x000u) & 0x80000000u) {
		spi_nandc_init_d();
		dump_hard_rsts++;
		return 1;
	}
	return 0;
}

/* Verbatim match to hardware-proven nand_exec_a2() in nand_stagea2.c */
static uint32_t nand_exec_d(const uint16_t *insts, unsigned n,
                            uint32_t cfg0, uint32_t main_addr, uint32_t spar_addr,
                            uint32_t timeout_ms, uint32_t st[4]) {
	unsigned i;
	uint32_t t0, flags, elapsed = 0u, int_raw = 0u, ctrl = 0u;
	int hard_rst = nandc_soft_reset_d();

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

	__asm__ volatile("" ::: "memory");
	nandc_int_clear_d();
	MEM4(NANDC + 0x004u) = cfg0;
	MEM4(NANDC + 0x000u) |= 1u; /* START */

	t0 = sys_timer_ms();
	flags = 0x08u | (hard_rst ? 0x10u : 0u);
	do {
		DELAY(64)
		int_raw = MEM4(NANDC + 0x010u);
		ctrl    = MEM4(NANDC + 0x000u);
		if (int_raw & 0x01000000u) flags |= 0x01u;
		if (!(ctrl & 0x80000000u)) flags |= 0x02u;
		if (ctrl & 0x40000000u)    flags |= 0x04u;
		elapsed = sys_timer_ms() - t0;
		if (flags & 0x01u) {
			flags &= ~0x08u;
			break;
		}
	} while (elapsed < timeout_ms);

	DELAY(64)
	st[0] = MEM4(NANDC + 0x040u);
	st[1] = MEM4(NANDC + 0x044u);
	st[2] = MEM4(NANDC + 0x048u);
	st[3] = MEM4(NANDC + 0x04cu);
	nandc_int_clear_d();
	__asm__ volatile("" ::: "memory");
	return flags;
}

static uint8_t run_nd_byte_d(const uint16_t *insts, unsigned n, uint32_t *out_flags) {
	uint32_t st[4];
	uint32_t fl = nand_exec_d(insts, n, CFG0_CMD_ONLY, ~0u, ~0u, 20u, st);
	if (out_flags) *out_flags = fl;
	return (uint8_t)(st[0] & 0xffu);
}

static int spi_get_feature(uint8_t addr, uint8_t *out_val) {
	uint16_t inst[5] = { 0x000fu, (uint16_t)addr, 0x1000u, 0xe200u, 0xf000u };
	uint32_t fl = 0u;
	uint8_t v = run_nd_byte_d(inst, 5u, &fl);
	if ((fl & 0x03u) != 0x03u)
		return -1;
	*out_val = v;
	return 0;
}

/* Exact microcode from 2ndbl 0x80100e7e..0x80100ee2: { 0x001f, addr, val, 0xe000, 0xf000 } */
static int spi_set_feature(uint8_t addr, uint8_t val) {
	uint16_t inst[5] = { 0x001fu, (uint16_t)addr, (uint16_t)val, 0xe000u, 0xf000u };
	uint32_t st[4];
	uint32_t fl;
	MEM4(NANDC + 0x008u) = CFG1_SPI_2K_64;
	MEM4(NANDC + 0x0f8u) = dump_orig_cfg4;
	fl = nand_exec_d(inst, 5u, CFG0_CMD_ONLY, ~0u, ~0u, 20u, st);
	if ((fl & 0x03u) != 0x03u)
		return -1;
	return 0;
}

static int spi_poll_ready(uint32_t timeout_ms, uint8_t *out_c0) {
	uint32_t t0 = sys_timer_ms();
	uint8_t c0 = 0xffu;
	do {
		if (spi_get_feature(FEAT_STAT_C0, &c0) != 0)
			return -1;
		if (!(c0 & STAT_OIP_BIT)) {
			if (out_c0) *out_c0 = c0;
			return 0;
		}
		DELAY(64)
	} while (sys_timer_ms() - t0 < timeout_ms);
	if (out_c0) *out_c0 = c0;
	return -2;
}

static int ensure_ecc_disabled(void) {
	uint8_t b0 = 0u, b0_chk = 0u;
	if (spi_get_feature(FEAT_CONF_B0, &b0) != 0)
		return -1;
	if (b0 & CONF_ECC_EN_BIT) {
		if (spi_set_feature(FEAT_CONF_B0, (uint8_t)(b0 & ~CONF_ECC_EN_BIT)) != 0)
			return -1;
		if (spi_get_feature(FEAT_CONF_B0, &b0_chk) != 0)
			return -1;
		dump_b0_after = b0_chk;
		if (b0_chk & CONF_ECC_EN_BIT) {
			dump_ecc_off_ok = 0u;
			return -1;
		}
	} else {
		dump_b0_after = b0;
	}
	dump_ecc_off_ok = 1u;
	return 0;
}

static int is_block_write_allowed(uint32_t blk) {
	if (blk <= 3u) return 1;                  /* 0..3: boot0, boot1 */
	if (blk >= 205u && blk <= 636u) return 1; /* 205..316 kernel, 317..444 user, 445..636 mmires */
	if (blk >= 981u && blk <= 984u) return 1; /* 981..984: unused 0xFF spare blocks for self-test */
	return 0; /* HARD DENY: RF/IMEI/fixnv/prodinfo (4..20), dsp/cm4/deltanv (21..124), runningnv/efs (125..204), userdata_fs (637..700), fota (701..828), sys_fs_data (829..980), spare (985..1019), vbm (1020..1023) */
}

static int ensure_dump_init(void) {
	static const uint16_t inst_gf_c0[] = { 0x000fu, 0x00c0u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_id_b1[] = { 0x009fu, 0x0000u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_id_b2[] = { 0x009fu, 0x0000u, 0x0000u, 0x1000u, 0xe200u, 0xf000u };
	uint32_t fl_c0 = 0u, fl_b1 = 0u, fl_b2 = 0u;
	uint8_t c0, mfg, dev, b0_pre = 0u;
	char msg[44];

	if (!dump_need_init) return 0;

	spi_nandc_init_d();
	dump_orig_cfg4 = MEM4(NANDC + 0x0f8u);
	dump_cur_page  = ~0u;
	dump_hard_rsts = 0u;
	dump_retries   = 0u;
	dump_p0_logged = 0u;
	dump_ecc_off_ok = 0u;
	dump_c0_bins[0] = dump_c0_bins[1] = dump_c0_bins[2] = dump_c0_bins[3] = 0u;

	c0  = run_nd_byte_d(inst_gf_c0, 5u, &fl_c0);
	mfg = run_nd_byte_d(inst_id_b1, 5u, &fl_b1);
	dev = run_nd_byte_d(inst_id_b2, 6u, &fl_b2);
	dump_mfg = mfg;
	dump_dev = dev;

	if (((fl_c0 & fl_b1 & fl_b2) & 0x03u) != 0x03u || mfg == 0x00u || mfg == 0xffu) {
		emit_log_even("SAFE:ERR_INIT_ID\n");
		return -1;
	}

	if (spi_get_feature(FEAT_CONF_B0, &b0_pre) != 0) {
		emit_log_even("SAFE:ERR_GET_B0\n");
		return -1;
	}
	dump_b0_before = b0_pre;

	if (ensure_ecc_disabled() != 0) {
		emit_log_even("SAFE:ERR_ECC_OFF\n");
		return -1;
	}

	/* "SAFE:init id=0000 b0=00->00 c0=00\n" -> 34 B (even) */
	memcpy(msg, "SAFE:init id=0000 b0=00->00 c0=00\n", 34u);
	put_hex8(msg + 13, mfg);
	put_hex8(msg + 15, dev);
	put_hex8(msg + 21, dump_b0_before);
	put_hex8(msg + 25, dump_b0_after);
	put_hex8(msg + 31, c0);
	msg[34] = '\0';
	emit_log_even(msg);

	dump_need_init = 0u;
	return 0;
}

static void fill_page_full_inst_d(uint16_t inst[26], uint32_t page) {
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
	inst[10] = 0x0008u; /* col 2048 = 0x0800 */
	inst[11] = 0x0000u;
	inst[12] = 0x6000u;
	inst[13] = 0x5000u;
	inst[14] = 0xe000u;
	inst[15] = 0x0003u;
	inst[16] = 0x0000u; /* col 0 = 0x0000 */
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

static void emit_progress_log(uint32_t page) {
	char msg[52];
	memcpy(msg, "DUMP:pg=00000000 e0=00000000 e1=0000 e2=0000 r=00\n", 50u);
	put_hex32(msg + 8, page);
	put_hex32(msg + 20, dump_c0_bins[0]);
	put_hex16(msg + 32, (uint16_t)(dump_c0_bins[1] > 0xffffu ? 0xffffu : dump_c0_bins[1]));
	put_hex16(msg + 40, (uint16_t)(dump_c0_bins[2] > 0xffffu ? 0xffffu : dump_c0_bins[2]));
	put_hex8(msg + 47, (uint8_t)(dump_retries > 0xffu ? 0xffu : dump_retries));
	msg[50] = '\0';
	emit_log_even(msg);
}

static int dump_load_page_force(uint32_t page, int log_progress) {
	uint16_t inst_full[26];
	uint32_t st[4], flags = 0u;
	int attempt;

	if (page == 0u && dump_cur_page != ~0u && dump_cur_page > 16u && log_progress) {
		dump_c0_bins[0] = dump_c0_bins[1] = dump_c0_bins[2] = dump_c0_bins[3] = 0u;
		dump_retries = 0u;
	}

	fill_page_full_inst_d(inst_full, page);

	for (attempt = 0; attempt < 2; attempt++) {
		if (attempt > 0) dump_retries++;

		MEM4(NANDC + 0x008u) = CFG1_SPI_2K_64;
		MEM4(NANDC + 0x0f8u) = dump_orig_cfg4;

		sram_fill32_d(MAIN_BUF, 0xa5a5a5a5u, NAND_PAGE_MAIN);
		sram_fill32_d(SPARE_BUF, 0xa5a5a5a5u, NAND_PAGE_OOB);

		flags = nand_exec_d(inst_full, 26u, CFG0_READ_RAW, MAIN_BUF, SPARE_BUF, 50u, st);
		if ((flags & 0x03u) == 0x03u) {
			uint32_t w0 = MEM4(MAIN_BUF);
			dump_cur_page = page;
			dump_c0_bins[(st[0] >> 4) & 3u]++;

			if (log_progress && page == 0u && !dump_p0_logged) {
				char p0msg[30];
				memcpy(p0msg, "DUMP:p0_w0=00000000 st=00\n", 26u);
				put_hex32(p0msg + 11, w0);
				put_hex8(p0msg + 23, (uint8_t)(st[0] & 0xffu));
				p0msg[26] = '\0';
				emit_log_even(p0msg);
				dump_p0_logged = 1u;
			}
			if (log_progress && (page & 0x0fffu) == 0x0fffu)
				emit_progress_log(page);
			return 0;
		}
	}

	dump_cur_page = ~0u;
	{
		char errmsg[32];
		memcpy(errmsg, "DUMP:ERR pg=00000000 fl=00\n", 27u);
		put_hex32(errmsg + 12, page);
		put_hex8(errmsg + 24, (uint8_t)(flags & 0xffu));
		errmsg[27] = '\0';
		emit_log_even(errmsg);
	}
	return -1;
}

static int dump_load_page(uint32_t page) {
	if (page == dump_cur_page)
		return 0;
	return dump_load_page_force(page, 1);
}

static void copy_from_cached_page(uint8_t *dst, uint32_t col, uint32_t chunk) {
	uint32_t i;
	for (i = 0u; i < chunk; i++) {
		uint32_t pos = col + i;
		if (pos < NAND_PAGE_MAIN)
			dst[i] = MEM1(MAIN_BUF + pos);
		else
			dst[i] = MEM1(SPARE_BUF + (pos - NAND_PAGE_MAIN));
	}
}

int read_nand_dump(uint32_t mode_addr, uint32_t offs, uint32_t size) {
	uint32_t rec = (mode_addr & 1u) ? NAND_PAGE_RAW : NAND_PAGE_MAIN;
	uint32_t max_bytes = NAND_MAX_PAGES * rec;
	uint32_t done = 0u;
	uint8_t *stage = (uint8_t *)STAGE_BUF;
	uint8_t *out_pkt;

	if (size == 0u || size > 4096u || size >= MAX_PKT_PAYLOAD)
		return BSL_REP_INVALID_CMD;
	if (offs >= max_bytes || size > max_bytes - offs)
		return BSL_REP_INVALID_CMD;

	if (ensure_dump_init() != 0)
		return BSL_REP_OPERATION_FAILED;

	while (done < size) {
		uint32_t pos = offs + done;
		uint32_t page = pos / rec;
		uint32_t col = pos % rec;
		uint32_t chunk = rec - col;
		if (chunk > size - done)
			chunk = size - done;

		if (dump_load_page(page) != 0)
			return BSL_REP_OPERATION_FAILED;

		copy_from_cached_page(stage + done, col, chunk);
		done += chunk;
	}

	out_pkt = dl_send_buf();
	WRITE16_BE(out_pkt, BSL_REP_READ_FLASH);
	WRITE16_BE(out_pkt + 2, size);
	memcpy(out_pkt + 4, stage, size);
	dl_send_packet(out_pkt);
	return 0;
}

#if WITH_NAND_SAFE_FLASH

/* IEEE 802.3 CRC32 (matches Python zlib.crc32) */
static uint32_t crc32_update(uint32_t crc, const uint8_t *data, uint32_t len) {
	uint32_t i, b;
	for (i = 0u; i < len; i++) {
		crc ^= (uint32_t)data[i];
		for (b = 0u; b < 8u; b++)
			crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
	}
	return crc;
}

static int verify_chip_for_write(void) {
	if (ensure_dump_init() != 0)
		return -1;
	if (dump_mfg != DS35M1GA_MFG || dump_dev != DS35M1GA_DEV) {
		emit_log_even("SAFE:ERR_WRONG_CHIP\n");
		return -1;
	}
	if (ensure_ecc_disabled() != 0) {
		emit_log_even("SAFE:ERR_ECC_EN_ON\n");
		return -1;
	}
	return 0;
}

static int lock_bp_bits(uint8_t *out_a0) {
	uint8_t a0 = 0xffu;
	if (spi_set_feature(FEAT_PROT_A0, PROT_LOCKED) != 0)
		return -1;
	if (spi_get_feature(FEAT_PROT_A0, &a0) != 0)
		return -1;
	if (out_a0) *out_a0 = a0;
	return (a0 == PROT_LOCKED) ? 0 : -1;
}

static int unlock_bp_bits(void) {
	uint8_t a0 = 0xffu;
	if (spi_set_feature(FEAT_PROT_A0, PROT_UNLOCKED) != 0)
		return -1;
	if (spi_get_feature(FEAT_PROT_A0, &a0) != 0)
		return -1;
	return (a0 == PROT_UNLOCKED) ? 0 : -1;
}

/* CMD 0x6e73 ("ns"): query chip ID, feature regs (A0/B0/C0), ECC_EN=0 status, op counters */
int nand_safe_info(uint8_t *pkt) {
	uint8_t a0 = 0xffu, b0 = 0xffu, c0 = 0xffu;
	uint8_t *out, *resp;
	unsigned len = READ16_BE(pkt + 2);

	if (len != 0u)
		return BSL_REP_INVALID_CMD;
	if (ensure_dump_init() != 0)
		return BSL_REP_OPERATION_FAILED;

	(void)spi_get_feature(FEAT_PROT_A0, &a0);
	(void)spi_get_feature(FEAT_CONF_B0, &b0);
	(void)spi_get_feature(FEAT_STAT_C0, &c0);

	resp = dl_send_buf();
	WRITE16_BE(resp, BSL_REP_READ_FLASH);
	WRITE16_BE(resp + 2, 32u);
	out = resp + 4;
	out[0] = 'N'; out[1] = 'D'; out[2] = 'S'; out[3] = 'F';
	write_le32(out + 4, 0x00010001u); /* ABI v1.1 */
	out[8]  = dump_mfg;
	out[9]  = dump_dev;
	out[10] = a0;
	out[11] = b0;
	out[12] = dump_b0_before;
	out[13] = c0;
	out[14] = (uint8_t)((!(b0 & CONF_ECC_EN_BIT) && dump_ecc_off_ok) ? 1u : 0u);
	out[15] = (uint8_t)((dump_mfg == DS35M1GA_MFG && dump_dev == DS35M1GA_DEV) ? 1u : 0u);
	write_le32(out + 16, dump_hard_rsts);
	write_le32(out + 20, dump_retries);
	write_le32(out + 24, safe_write_ops);
	write_le32(out + 28, safe_denied_ops);
	dl_send_packet(resp);
	return 0;
}

/* CMD 0x6e65 ("ne"): guarded raw block erase + immediate 64-page 0xFF read-back verify */
int nand_safe_erase_block(uint8_t *pkt) {
	unsigned len = READ16_BE(pkt + 2);
	uint32_t blk, magic, row;
	uint16_t inst[8];
	uint32_t st[4], fl;
	uint8_t c0 = 0xffu, a0_end = 0xffu, b0_now = 0xffu;
	uint32_t bad_pg = 0xffffffffu, bad_off = 0xffffffffu;
	int ok = 0;
	int relock_ok = 0;
	uint32_t pg, i;
	uint8_t *resp, *out;

	if (len != 8u)
		return BSL_REP_INVALID_CMD;

	blk   = read_le32(pkt + 4);
	magic = read_le32(pkt + 8);
	if (magic != MAGIC_ERASE || !is_block_write_allowed(blk)) {
		safe_denied_ops++;
		emit_log_even("SAFE:DENY_ERASE_BLK\n");
		return BSL_REP_OPERATION_FAILED;
	}

	if (verify_chip_for_write() != 0)
		return BSL_REP_OPERATION_FAILED;

	if (unlock_bp_bits() != 0) {
		(void)lock_bp_bits(&a0_end);
		emit_log_even("SAFE:ERR_UNLOCK_A0\n");
		return BSL_REP_OPERATION_FAILED;
	}

	/* 2ndbl 0x801010b0..0x8010110e: WREN(0x06), CS#, BLOCK_ERASE(0xD8), row[23:0], CS#, END */
	row = blk * NAND_BLK_PAGES;
	inst[0] = 0x0006u;
	inst[1] = 0xe000u;
	inst[2] = 0x00d8u;
	inst[3] = (uint16_t)((row >> 16) & 0xffu);
	inst[4] = (uint16_t)((row >> 8) & 0xffu);
	inst[5] = (uint16_t)(row & 0xffu);
	inst[6] = 0xe000u;
	inst[7] = 0xf000u;

	MEM4(NANDC + 0x008u) = CFG1_SPI_2K_64;
	MEM4(NANDC + 0x0f8u) = dump_orig_cfg4;
	fl = nand_exec_d(inst, 8u, CFG0_ERASE_BLK, ~0u, ~0u, 50u, st);
	if ((fl & 0x03u) == 0x03u && spi_poll_ready(100u, &c0) == 0) {
		if (!(c0 & (STAT_OIP_BIT | STAT_E_FAIL_BIT | STAT_P_FAIL_BIT)))
			ok = 1;
	}

	/* ALWAYS re-lock 0xA0 = 0x38 immediately after erase, even on error */
	relock_ok = (lock_bp_bits(&a0_end) == 0);
	dump_cur_page = ~0u;
	safe_write_ops++;

	if (ok && relock_ok) {
		/* Immediate hardware read-back verify: all 64 pages * 2112 B == 0xFF */
		for (pg = 0u; pg < NAND_BLK_PAGES; pg++) {
			uint32_t abs_pg = row + pg;
			if (dump_load_page_force(abs_pg, 0) != 0) {
				ok = 0;
				bad_pg = pg;
				bad_off = 0xffffffffu;
				break;
			}
			for (i = 0u; i < NAND_PAGE_MAIN; i++) {
				if (MEM1(MAIN_BUF + i) != 0xffu) {
					ok = 0;
					bad_pg = pg;
					bad_off = i;
					break;
				}
			}
			if (!ok) break;
			for (i = 0u; i < NAND_PAGE_OOB; i++) {
				if (MEM1(SPARE_BUF + i) != 0xffu) {
					ok = 0;
					bad_pg = pg;
					bad_off = NAND_PAGE_MAIN + i;
					break;
				}
			}
			if (!ok) break;
		}
	} else {
		ok = 0;
	}

	(void)spi_get_feature(FEAT_CONF_B0, &b0_now);
	dump_cur_page = ~0u;

	resp = dl_send_buf();
	WRITE16_BE(resp, BSL_REP_READ_FLASH);
	WRITE16_BE(resp + 2, 16u);
	out = resp + 4;
	out[0] = (uint8_t)(ok && relock_ok ? 1u : 0u);
	out[1] = c0;
	out[2] = a0_end;
	out[3] = b0_now;
	write_le32(out + 4, bad_pg);
	write_le32(out + 8, bad_off);
	write_le32(out + 12, blk);
	dl_send_packet(resp);
	return 0;
}

/* CMD 0x6e70 ("np"): guarded raw 2112-byte page program + re-lock + hardware read-back compare */
int nand_safe_prog_page(uint8_t *pkt) {
	unsigned len = READ16_BE(pkt + 2);
	uint32_t page, blk, magic, i;
	uint16_t inst[22];
	uint32_t st[4], fl;
	uint8_t c0 = 0xffu, a0_end = 0xffu, b0_now = 0xffu;
	uint32_t mismatches = 0u, first_mm = 0xffffffffu;
	int ok = 0;
	int relock_ok = 0;
	uint8_t *resp, *out;

	if (len != (8u + NAND_PAGE_RAW)) /* 2120 B */
		return BSL_REP_INVALID_CMD;

	page  = read_le32(pkt + 4);
	magic = read_le32(pkt + 8);
	blk   = page / NAND_BLK_PAGES;

	if (magic != MAGIC_PROG || page >= NAND_TOTAL_PAGES || !is_block_write_allowed(blk)) {
		safe_denied_ops++;
		emit_log_even("SAFE:DENY_PROG_PAGE\n");
		return BSL_REP_OPERATION_FAILED;
	}

	if (verify_chip_for_write() != 0)
		return BSL_REP_OPERATION_FAILED;

	/* Stage golden copy + DMA source buffers in isolated SRAM */
	memcpy((void *)PROG_MAIN_BUF, pkt + 12, NAND_PAGE_MAIN);
	memcpy((void *)PROG_SPARE_BUF, pkt + 12 + NAND_PAGE_MAIN, NAND_PAGE_OOB);
	memcpy((void *)MAIN_BUF, (void *)PROG_MAIN_BUF, NAND_PAGE_MAIN);
	memcpy((void *)SPARE_BUF, (void *)PROG_SPARE_BUF, NAND_PAGE_OOB);

	if (unlock_bp_bits() != 0) {
		(void)lock_bp_bits(&a0_end);
		emit_log_even("SAFE:ERR_UNLOCK_A0\n");
		return BSL_REP_OPERATION_FAILED;
	}

	/* Exact x1 SPI-NAND PAGE_PROGRAM derived from 2ndbl 0x80101d74..0x8010220a:
	 *   WREN(0x06), CS#, PROGRAM_LOAD_X1(0x02, col=0x0000, TX main DMA 0x2000), CS#,
	 *   PROGRAM_LOAD_RANDOM_X1(0x84, col=0x0800, TX spare DMA 0x4000), CS#,
	 *   PROGRAM_EXECUTE(0x10, row[23:0]), CS#, GET_FEATURE(0x0F, 0xC0, poll OIP 0xe201), END */
	inst[0]  = 0x0006u;
	inst[1]  = 0xe000u;
	inst[2]  = 0x0002u;
	inst[3]  = 0x0000u;
	inst[4]  = 0x0000u;
	inst[5]  = 0x2000u;
	inst[6]  = 0xe000u;
	inst[7]  = 0x0084u;
	inst[8]  = 0x0008u; /* col 2048 = 0x0800 */
	inst[9]  = 0x0000u;
	inst[10] = 0x4000u;
	inst[11] = 0xe000u;
	inst[12] = 0x0010u;
	inst[13] = (uint16_t)((page >> 16) & 0xffu);
	inst[14] = (uint16_t)((page >> 8) & 0xffu);
	inst[15] = (uint16_t)(page & 0xffu);
	inst[16] = 0xe000u;
	inst[17] = 0x000fu;
	inst[18] = 0x00c0u;
	inst[19] = 0x1000u;
	inst[20] = 0xe201u;
	inst[21] = 0xf000u;

	__asm__ volatile("" ::: "memory");
	MEM4(NANDC + 0x008u) = CFG1_SPI_2K_64;
	MEM4(NANDC + 0x0f8u) = dump_orig_cfg4;
	fl = nand_exec_d(inst, 22u, CFG0_PROG_RAW, MAIN_BUF, SPARE_BUF, 50u, st);
	if ((fl & 0x03u) == 0x03u && spi_poll_ready(50u, &c0) == 0) {
		if (!(c0 & (STAT_OIP_BIT | STAT_P_FAIL_BIT | STAT_E_FAIL_BIT)))
			ok = 1;
	}

	/* ALWAYS re-lock 0xA0 = 0x38 immediately after program, even before read-back */
	relock_ok = (lock_bp_bits(&a0_end) == 0);
	dump_cur_page = ~0u;
	safe_write_ops++;

	/* Fresh hardware read-back (0x13 + 0x03, ECC_EN=0) into cleared MAIN_BUF/SPARE_BUF */
	if (dump_load_page_force(page, 0) == 0) {
		for (i = 0u; i < NAND_PAGE_MAIN; i++) {
			if (MEM1(MAIN_BUF + i) != MEM1(PROG_MAIN_BUF + i)) {
				if (first_mm == 0xffffffffu) first_mm = i;
				mismatches++;
			}
		}
		for (i = 0u; i < NAND_PAGE_OOB; i++) {
			if (MEM1(SPARE_BUF + i) != MEM1(PROG_SPARE_BUF + i)) {
				if (first_mm == 0xffffffffu) first_mm = NAND_PAGE_MAIN + i;
				mismatches++;
			}
		}
		if (mismatches != 0u) ok = 0;
	} else {
		ok = 0;
		mismatches = NAND_PAGE_RAW;
		first_mm = 0u;
	}

	(void)spi_get_feature(FEAT_CONF_B0, &b0_now);
	dump_cur_page = ~0u;

	resp = dl_send_buf();
	WRITE16_BE(resp, BSL_REP_READ_FLASH);
	WRITE16_BE(resp + 2, 16u);
	out = resp + 4;
	out[0] = (uint8_t)(ok && relock_ok ? 1u : 0u);
	out[1] = c0;
	out[2] = a0_end;
	out[3] = b0_now;
	write_le32(out + 4, mismatches);
	write_le32(out + 8, first_mm);
	write_le32(out + 12, page);
	dl_send_packet(resp);
	return 0;
}

/* CMD 0x6e76 ("nv"): fresh 64-page * 2112 B hardware read-back CRC32 & 0xFF page count */
int nand_safe_verify_block(uint8_t *pkt) {
	unsigned len = READ16_BE(pkt + 2);
	uint32_t blk, row, pg, i;
	uint32_t crc = 0xffffffffu;
	uint32_t ff_pages = 0u, read_errs = 0u;
	uint8_t a0 = 0xffu, b0 = 0xffu, c0 = 0xffu;
	uint8_t *resp, *out;

	if (len != 4u)
		return BSL_REP_INVALID_CMD;

	blk = read_le32(pkt + 4);
	if (blk >= NAND_TOTAL_BLKS)
		return BSL_REP_INVALID_CMD;

	if (ensure_dump_init() != 0 || ensure_ecc_disabled() != 0)
		return BSL_REP_OPERATION_FAILED;

	dump_cur_page = ~0u;
	row = blk * NAND_BLK_PAGES;
	for (pg = 0u; pg < NAND_BLK_PAGES; pg++) {
		int all_ff = 1;
		if (dump_load_page_force(row + pg, 0) != 0) {
			read_errs++;
			continue;
		}
		crc = crc32_update(crc, (const uint8_t *)MAIN_BUF, NAND_PAGE_MAIN);
		crc = crc32_update(crc, (const uint8_t *)SPARE_BUF, NAND_PAGE_OOB);
		for (i = 0u; i < NAND_PAGE_MAIN; i++) {
			if (MEM1(MAIN_BUF + i) != 0xffu) { all_ff = 0; break; }
		}
		if (all_ff) {
			for (i = 0u; i < NAND_PAGE_OOB; i++) {
				if (MEM1(SPARE_BUF + i) != 0xffu) { all_ff = 0; break; }
			}
		}
		if (all_ff) ff_pages++;
	}
	crc ^= 0xffffffffu;
	dump_cur_page = ~0u;

	(void)spi_get_feature(FEAT_PROT_A0, &a0);
	(void)spi_get_feature(FEAT_CONF_B0, &b0);
	(void)spi_get_feature(FEAT_STAT_C0, &c0);

	resp = dl_send_buf();
	WRITE16_BE(resp, BSL_REP_READ_FLASH);
	WRITE16_BE(resp + 2, 20u);
	out = resp + 4;
	write_le32(out + 0, blk);
	write_le32(out + 4, crc);
	write_le32(out + 8, ff_pages);
	out[12] = a0;
	out[13] = b0;
	out[14] = c0;
	out[15] = (uint8_t)(read_errs == 0u && !(b0 & CONF_ECC_EN_BIT) ? 1u : 0u);
	write_le32(out + 16, read_errs);
	dl_send_packet(resp);
	return 0;
}

#endif /* WITH_NAND_SAFE_FLASH */

#endif /* WITH_NAND_DUMP */
