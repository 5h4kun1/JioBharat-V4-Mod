#include "common.h"
#include "cmd_def.h"
#include "packet.h"

#if WITH_NAND_STAGEA

#define NANDC 0x21a00000u
#define STAGEA_PAGE_MAIN 2048u
#define STAGEA_PAGE_OOB  128u
#define STAGEA_PAGE_REC  (STAGEA_PAGE_MAIN + STAGEA_PAGE_OOB) /* 2176 */
#define STAGEA_NUM_PAGES 4u
#define STAGEA_TOTAL_SZ  (STAGEA_NUM_PAGES * STAGEA_PAGE_REC) /* 8704 = 0x2200 */

/* Stage A: 100% read-only SPI-NAND JEDEC sweep + SRAM DMA matrix + Page 0..3.
 * ZERO 0x1F SET_FEATURE, ZERO 0xFF RESET, ZERO 0x06/0x02/0x32/0x34/0x10/0xD8/0x04,
 * ZERO sdram_init calls. */

static uint32_t stagea_need_init = 1u;   /* .data */
static uint32_t stagea_working_dma = 0u; /* .data: 0=none, 1=D1(0x01000070), 2=D2(0x00000050) */
static uint32_t stagea_d4_ok = 0u;       /* .data: 1 if second 64 B spare (col=2112) succeeded */
static uint32_t stagea_d2_cfg1 = 0x0a1f33ffu; /* .data */
static uint32_t stagea_cur_page = ~0u;   /* .data */

static uint8_t nand_page_buf[STAGEA_PAGE_REC] ALIGN(64); /* 2176 B in .bss */

typedef struct {
	uint32_t rc_flags;   /* bit0=seen_int24, bit1=seen_not_busy, bit2=seen_bit30, bit3=timeout, bit4=hard_reset_done */
	uint32_t elapsed_ms;
	uint32_t int_raw;
	uint32_t st0;
} stagea_nd_t;           /* 16 bytes */

typedef struct {
	uint32_t rc_flags;   /* bit0..4 same, bit5=skipped, bit6=cfg4_3a, bit7=cfg1_31ff */
	uint32_t elapsed_ms;
	uint32_t cfg0_used;
	uint32_t int_raw;
	uint32_t ctrl;
	uint32_t status[4];
	uint32_t pre_c0;
	uint32_t post_c0;
	uint32_t main_changed;
	uint32_t spare_changed;
	uint8_t  head16_main[16];
	uint8_t  head16_spare[16];
} stagea_dma_t;          /* 84 bytes */

typedef struct {
	uint32_t magic;            /* 0x000: 0x494e3131 ("11NI") */
	uint32_t version;          /* 0x004: 3 */
	uint32_t strap_2c;         /* 0x008: 0x402e002c */
	uint32_t sec_568;          /* 0x00c: 0x402e0568 */
	uint32_t hard_resets;      /* 0x010 */
	uint32_t working_dma;      /* 0x014: 0=none, 1=D1, 2=D2 */
	uint8_t  id_bytes_0_7[8];  /* 0x018: quick summary of id_d0..id_d7 (st0 & 0xff) */
	stagea_nd_t gf_c0_pre;     /* 0x020 */
	stagea_nd_t gf_b0_pre;     /* 0x030 */
	stagea_nd_t gf_a0_pre;     /* 0x040 */
	stagea_nd_t id_d0;         /* 0x050 */
	stagea_nd_t id_d1;         /* 0x060 */
	stagea_nd_t id_d2;         /* 0x070 */
	stagea_nd_t id_d3;         /* 0x080 */
	stagea_nd_t id_d4;         /* 0x090 */
	stagea_nd_t id_d5;         /* 0x0a0 */
	stagea_nd_t id_d6;         /* 0x0b0 */
	stagea_nd_t id_d7;         /* 0x0c0 */
	stagea_nd_t id_d1_r2;      /* 0x0d0 */
	stagea_nd_t id_d1_r3;      /* 0x0e0 */
	stagea_nd_t gf_c0_post;    /* 0x0f0 */
	stagea_dma_t d1;           /* 0x100: 0x5000+0x3000, CFG0=0x01000070, CFG4=0x3a */
	stagea_dma_t d2;           /* 0x154: 0x3000-only, CFG0=0x00000050, CFG4=0x3a */
	stagea_dma_t d3;           /* 0x1a8: 0x5000-only (0x9F+0x6000), CFG0=0x01000060, CFG4=0x3a */
	stagea_dma_t d4;           /* 0x1fc: 2nd 64 B spare (col=2112), CFG0=0x01000070, CFG4=0x3a */
	uint8_t  spare0_full[64];  /* 0x250: Page 0 OOB bytes 0..63 from D1 */
	uint8_t  spare1_full[64];  /* 0x290: Page 0 OOB bytes 64..127 from D4 */
	uint8_t  main_head64[64];  /* 0x2d0: Page 0 main bytes 0..63 (DHTB preview) */
	uint32_t post_cfg4;        /* 0x310: CFG4 after init (before explicit 0x3a) */
	uint32_t pre_cfg4;         /* 0x314: CFG4 before init */
	uint32_t d2_cfg1_used;     /* 0x318: CFG1 used for D2 (0x0a1f33ff or 0x000031ff) */
	uint32_t rsv;              /* 0x31c: pad -> 800 bytes (0x320) */
} stagea_resp_t;

_Static_assert(sizeof(stagea_nd_t) == 16, "stagea_nd_t must be 16 B");
_Static_assert(sizeof(stagea_dma_t) == 84, "stagea_dma_t must be 84 B");
_Static_assert(sizeof(stagea_resp_t) == 800, "stagea_resp_t must be 800 B");
_Static_assert(sizeof(stagea_resp_t) <= 1024, "stagea_resp_t must fit <= 1024 B");

static uint32_t stagea_hard_resets = 0u; /* .bss */

static void nand_zero32_a(uint32_t addr, unsigned bytes) {
	unsigned i;
	for (i = 0u; i < bytes; i += 4u)
		MEM4(addr + i) = 0u;
}

static void nandc_int_clear_a(void) {
	MEM4(NANDC + 0x10u) |= 0x7f00u;
}

static void spi_nandc_init_a(void) {
	uint32_t a;

	/* 1. AP_AHB clock enable + bit-7 soft reset pulse (brom.bin 0x2dc0..0x2de6) */
	MEM4(0x20e00000u) |= 0x200u;
	MEM4(0x20e00004u) |= 0x80u;
	DELAY(256)
	MEM4(0x20e00004u) &= ~0x80u;

	/* 2. AON_APB clock enables (brom.bin 0x2df0..0x2e02) */
	MEM4(0x402e0000u) |= 0x100000u;
	MEM4(0x402e00b0u) |= 0x1000u;

	/* 3. IO_MUX NAND pad group (brom.bin 0x2e06..0x2e9a) */
	MEM4(0x402a0024u) |= 0x1000u;
	for (a = 0x402a0154u; a < 0x402a0198u; a += 4u)
		MEM4(a) = 0u;
	for (a = 0x402a0554u; a < 0x402a0598u; a += 4u)
		MEM4(a) = 0x300000u;
	MEM4(0x402a0558u) = 0x301000u;
	MEM4(0x402a0574u) = 0x300080u;

	/* 4. AP_CKG NAND clock = SPI mode (brom.bin 0x2e9c..0x2eb2, r4 = 3) */
	MEM4(0x21500060u) = 0x8u;
	MEM4(0x21500024u) = 0x2u;
	MEM4(0x21500060u) |= 0x300u;

	/* 5. Word-wide zero of DMA regs + inst RAM 0x21a00200..0x21a0027f */
	nand_zero32_a(NANDC + 0x200u, 0x80u);

	/* 6. Timing / PHY / ECC-poly regs (brom.bin 0x2ed6..0x2f22) */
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

	/* 7. SPI-NAND CFG1/CFG2/DLL/CFG4 (brom.bin 0x3068..0x3082) */
	MEM4(NANDC + 0x008u) = 0x0a1f33ffu;
	MEM4(NANDC + 0x00cu) = 0x2101000bu;
	MEM4(NANDC + 0x0ecu) = 0x00040002u;
	MEM4(NANDC + 0x0f8u) |= 0x2u;
}

static int nandc_soft_reset_a(void) {
	MEM4(NANDC + 0x000u) |= 2u;
	DELAY(64)
	MEM4(NANDC + 0x000u) &= ~2u;
	DELAY(64)
	if (MEM4(NANDC + 0x000u) & 0x80000000u) {
		spi_nandc_init_a();
		stagea_hard_resets++;
		return 1;
	}
	return 0;
}

static uint32_t nand_exec_a(const uint16_t *insts, unsigned n,
                            uint32_t cfg0, uint32_t main_addr, uint32_t spar_addr,
                            uint32_t timeout_ms,
                            uint32_t *out_elapsed, uint32_t *out_int,
                            uint32_t *out_ctrl, uint32_t st[4]) {
	unsigned i;
	uint32_t t0, flags, elapsed = 0u, int_raw = 0u, ctrl = 0u;
	int hard_rst = nandc_soft_reset_a();

	/* Clear 0x60 B word-wide at NANDC + 0x220..0x27f (fits >= 26-inst read programs) */
	nand_zero32_a(NANDC + 0x220u, 0x60u);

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

	nandc_int_clear_a();
	MEM4(NANDC + 0x004u) = cfg0;
	MEM4(NANDC + 0x000u) |= 1u; /* START */

	t0 = sys_timer_ms();
	flags = 0x08u | (hard_rst ? 0x10u : 0u);
	do {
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
	*out_elapsed = elapsed;
	*out_int     = MEM4(NANDC + 0x010u);
	*out_ctrl    = MEM4(NANDC + 0x000u);
	st[0] = MEM4(NANDC + 0x040u);
	st[1] = MEM4(NANDC + 0x044u);
	st[2] = MEM4(NANDC + 0x048u);
	st[3] = MEM4(NANDC + 0x04cu);
	nandc_int_clear_a();
	return flags;
}

static void run_nd(const uint16_t *insts, unsigned n, stagea_nd_t *out) {
	uint32_t ctrl = 0u, st[4];
	out->rc_flags = nand_exec_a(insts, n, 0x00000002u, ~0u, ~0u, 20u,
	                            &out->elapsed_ms, &out->int_raw, &ctrl, st);
	out->st0 = st[0];
}

static uint32_t count_not_a5(const uint8_t *buf, unsigned len) {
	unsigned i;
	uint32_t cnt = 0u;
	for (i = 0u; i < len; i++)
		if (buf[i] != 0xa5u) cnt++;
	return cnt;
}

static void fill_page_full_inst(uint16_t inst[26], uint32_t page, uint16_t spare_col_hi, uint16_t spare_col_lo) {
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
	inst[10] = spare_col_hi;
	inst[11] = spare_col_lo;
	inst[12] = 0x6000u;
	inst[13] = 0x5000u;
	inst[14] = 0xe000u;
	inst[15] = 0x0003u;
	inst[16] = 0x0000u;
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

static void fill_page_main_inst(uint16_t inst[20], uint32_t page) {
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
	inst[10] = 0x0000u;
	inst[11] = 0x0000u;
	inst[12] = 0x6000u;
	inst[13] = 0x3000u;
	inst[14] = 0xe000u;
	inst[15] = 0x000fu;
	inst[16] = 0x00c0u;
	inst[17] = 0x1000u;
	inst[18] = 0xe200u;
	inst[19] = 0xf000u;
}

static void run_dma_test(const uint16_t *insts, unsigned n, uint32_t cfg0,
                         uint32_t main_addr, uint32_t spar_addr,
                         const uint8_t *spare_check, uint32_t extra_flags,
                         stagea_dma_t *out) {
	static const uint16_t inst_gf_c0[] = { 0x000fu, 0x00c0u, 0x1000u, 0xe200u, 0xf000u };
	stagea_nd_t pre;
	run_nd(inst_gf_c0, 5u, &pre);
	out->pre_c0 = pre.st0 & 0xffu;

	MEM4(NANDC + 0x0f8u) = 0x0000003au; /* CFG4 = 0x3a (brom.bin 0x332c/0x368c) */
	out->cfg0_used = cfg0;
	out->rc_flags = extra_flags | 0x40u | nand_exec_a(
		insts, n, cfg0, main_addr, spar_addr, 50u,
		&out->elapsed_ms, &out->int_raw, &out->ctrl, out->status);
	out->post_c0 = out->status[0] & 0xffu;
	out->main_changed = (main_addr == ~0u) ? 0u : count_not_a5(nand_page_buf, STAGEA_PAGE_MAIN);
	out->spare_changed = spare_check ? count_not_a5(spare_check, 64u) : 0u;
	if (main_addr != ~0u)
		memcpy(out->head16_main, nand_page_buf, 16u);
	if (spare_check)
		memcpy(out->head16_spare, spare_check, 16u);
}

static int dma_ok(const stagea_dma_t *r, int need_main, int need_spare) {
	if (!(r->rc_flags & 0x01u)) return 0; /* INT bit 24 */
	if (!(r->rc_flags & 0x02u)) return 0; /* not busy */
	if (need_main && !r->main_changed) return 0;
	if (need_spare && !r->spare_changed) return 0;
	return 1;
}

int read_nand_stagea(uint8_t *pkt) {
	static const uint16_t inst_gf_c0[] = { 0x000fu, 0x00c0u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_gf_b0[] = { 0x000fu, 0x00b0u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_gf_a0[] = { 0x000fu, 0x00a0u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_d1_r2[] = { 0x009fu, 0x0000u, 0x1000u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_d1_r3[] = { 0x009fu, 0x0000u, 0x1000u, 0x1000u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_d3[]    = { 0x009fu, 0x0000u, 0x6000u, 0x5000u, 0xe000u, 0xf000u };
	uint16_t inst_id[11];
	uint16_t inst_full[26];
	uint16_t inst_main[20];
	stagea_resp_t resp;
	stagea_nd_t *id_slots[8];
	unsigned k, len = READ16_BE(pkt + 2);

	if (len) return BSL_REP_INVALID_CMD;

	memset(&resp, 0, sizeof(resp));
	resp.magic    = 0x494e3131u; /* "11NI" */
	resp.version  = 3u;
	resp.strap_2c = MEM4(0x402e002cu);
	resp.sec_568  = MEM4(0x402e0568u);

	stagea_hard_resets = 0u;
	stagea_working_dma = 0u;
	stagea_d4_ok = 0u;
	stagea_d2_cfg1 = 0x0a1f33ffu;
	stagea_cur_page = ~0u;

	resp.pre_cfg4 = MEM4(NANDC + 0x0f8u);
	if (stagea_need_init) {
		spi_nandc_init_a();
		stagea_need_init = 0u;
	}
	resp.post_cfg4 = MEM4(NANDC + 0x0f8u);

	/* 1. Baseline GET_FEATURE before any 0x13 page read */
	run_nd(inst_gf_c0, 5u, &resp.gf_c0_pre);
	run_nd(inst_gf_b0, 5u, &resp.gf_b0_pre);
	run_nd(inst_gf_a0, 5u, &resp.gf_a0_pre);

	/* 2. Non-DMA 0x9F byte-by-byte sweep k=0..7 + multi-RX check */
	id_slots[0] = &resp.id_d0; id_slots[1] = &resp.id_d1;
	id_slots[2] = &resp.id_d2; id_slots[3] = &resp.id_d3;
	id_slots[4] = &resp.id_d4; id_slots[5] = &resp.id_d5;
	id_slots[6] = &resp.id_d6; id_slots[7] = &resp.id_d7;
	for (k = 0u; k < 8u; k++) {
		unsigned pos = 0u, j;
		inst_id[pos++] = 0x009fu;
		for (j = 0u; j < k; j++) inst_id[pos++] = 0x0000u;
		inst_id[pos++] = 0x1000u;
		inst_id[pos++] = 0xe200u;
		inst_id[pos++] = 0xf000u;
		run_nd(inst_id, pos, id_slots[k]);
		resp.id_bytes_0_7[k] = (uint8_t)(id_slots[k]->st0 & 0xffu);
	}
	run_nd(inst_d1_r2, 6u, &resp.id_d1_r2);
	run_nd(inst_d1_r3, 7u, &resp.id_d1_r3);

	/* 3. SRAM DMA test matrix (x1 0x03, zero 0x1F, zero 0xFF, zero sdram_init) */
	memset(nand_page_buf, 0xa5, sizeof(nand_page_buf));
	fill_page_full_inst(inst_full, 0u, 0x0008u, 0x0000u); /* col 2048 */
	run_dma_test(inst_full, 26u, 0x01000070u,
	             (uint32_t)(uintptr_t)nand_page_buf,
	             (uint32_t)(uintptr_t)(nand_page_buf + STAGEA_PAGE_MAIN),
	             nand_page_buf + STAGEA_PAGE_MAIN, 0u, &resp.d1);

	if (dma_ok(&resp.d1, 1, 1)) {
		stagea_working_dma = 1u;
		stagea_cur_page = 0u;
		memcpy(resp.main_head64, nand_page_buf, 64u);
		memcpy(resp.spare0_full, nand_page_buf + STAGEA_PAGE_MAIN, 64u);
		resp.d2.rc_flags = 0x20u; /* skipped */
		resp.d3.rc_flags = 0x20u; /* skipped */

		/* D4: second 64 B spare (col=2112 = 0x0840) -> nand_page_buf + 2112 */
		memset(nand_page_buf + STAGEA_PAGE_MAIN + 64u, 0xa5, 64u);
		fill_page_full_inst(inst_full, 0u, 0x0008u, 0x0040u);
		run_dma_test(inst_full, 26u, 0x01000070u,
		             (uint32_t)(uintptr_t)nand_page_buf,
		             (uint32_t)(uintptr_t)(nand_page_buf + STAGEA_PAGE_MAIN + 64u),
		             nand_page_buf + STAGEA_PAGE_MAIN + 64u, 0u, &resp.d4);
		if (dma_ok(&resp.d4, 1, 1)) {
			stagea_d4_ok = 1u;
			memcpy(resp.spare1_full, nand_page_buf + STAGEA_PAGE_MAIN + 64u, 64u);
		}
	} else {
		resp.d4.rc_flags = 0x20u; /* skipped */

		/* D2: main-only 0x3000, CFG0=0x00000050 (brom.bin 0x3662 mirror) */
		memset(nand_page_buf, 0xa5, sizeof(nand_page_buf));
		fill_page_main_inst(inst_main, 0u);
		MEM4(NANDC + 0x008u) = 0x0a1f33ffu;
		run_dma_test(inst_main, 20u, 0x00000050u,
		             (uint32_t)(uintptr_t)nand_page_buf, ~0u, NULL, 0u, &resp.d2);
		if (!dma_ok(&resp.d2, 1, 0)) {
			/* Fallback CFG1 = 0x000031ff (brom.bin 0x3682: 4x512 B) */
			memset(nand_page_buf, 0xa5, sizeof(nand_page_buf));
			MEM4(NANDC + 0x008u) = 0x000031ffu;
			stagea_d2_cfg1 = 0x000031ffu;
			run_dma_test(inst_main, 20u, 0x00000050u,
			             (uint32_t)(uintptr_t)nand_page_buf, ~0u, NULL, 0x80u, &resp.d2);
		}
		if (dma_ok(&resp.d2, 1, 0)) {
			stagea_working_dma = 2u;
			stagea_cur_page = 0u;
			memcpy(resp.main_head64, nand_page_buf, 64u);
		}
		MEM4(NANDC + 0x008u) = 0x0a1f33ffu;

		/* D3: spare-only 0x5000 with CFG0=0x01000060 + 0x6000 dummy */
		memset(nand_page_buf + STAGEA_PAGE_MAIN, 0xa5, 64u);
		run_dma_test(inst_d3, 6u, 0x01000060u, ~0u,
		             (uint32_t)(uintptr_t)(nand_page_buf + STAGEA_PAGE_MAIN),
		             nand_page_buf + STAGEA_PAGE_MAIN, 0u, &resp.d3);
		if (resp.d3.spare_changed)
			memcpy(resp.spare0_full, nand_page_buf + STAGEA_PAGE_MAIN, 64u);
	}

	/* 4. Standalone 0x0F 0xC0 post-read */
	run_nd(inst_gf_c0, 5u, &resp.gf_c0_post);

	resp.hard_resets  = stagea_hard_resets;
	resp.working_dma  = stagea_working_dma;
	resp.d2_cfg1_used = stagea_d2_cfg1;

	pkt = dl_send_buf();
	WRITE16_BE(pkt, BSL_REP_READ_FLASH);
	WRITE16_BE(pkt + 2, sizeof(resp));
	memcpy(pkt + 4, &resp, sizeof(resp));
	dl_send_packet(pkt);
	return 0;
}

static void emit_ecc_log(uint32_t page, uint32_t st) {
	static const char hex[] = "0123456789abcdef";
	char msg[28]; /* exact 28 B: even, 4-byte aligned */
	unsigned i;
	uint8_t *pkt = dl_send_buf();

	memcpy(msg, "ECC page=0x00000000 st=0x00\n", 28u);
	for (i = 0u; i < 8u; i++)
		msg[11u + i] = hex[(page >> (28u - i * 4u)) & 0xfu];
	msg[25] = hex[(st >> 4) & 0xfu];
	msg[26] = hex[st & 0xfu];

	WRITE16_BE(pkt, BSL_REP_LOG);
	WRITE16_BE(pkt + 2, 28u);
	memcpy(pkt + 4, msg, 28u);
	dl_send_packet(pkt);
}

static int stagea_load_page(uint32_t page, int quiet) {
	uint16_t inst_full[26];
	uint16_t inst_main[20];
	uint32_t elapsed, int_raw, ctrl, st[4], flags;
	int attempt;

	if (page == stagea_cur_page) return 0;

	for (attempt = 0; attempt < 2; attempt++) {
		memset(nand_page_buf, 0xa5, sizeof(nand_page_buf));
		MEM4(NANDC + 0x0f8u) = 0x0000003au;
		if (stagea_working_dma == 1u) {
			MEM4(NANDC + 0x008u) = 0x0a1f33ffu;
			fill_page_full_inst(inst_full, page, 0x0008u, 0x0000u);
			flags = nand_exec_a(inst_full, 26u, 0x01000070u,
			                    (uint32_t)(uintptr_t)nand_page_buf,
			                    (uint32_t)(uintptr_t)(nand_page_buf + STAGEA_PAGE_MAIN),
			                    50u, &elapsed, &int_raw, &ctrl, st);
			if ((flags & 0x03u) == 0x03u && stagea_d4_ok) {
				fill_page_full_inst(inst_full, page, 0x0008u, 0x0040u);
				(void)nand_exec_a(inst_full, 26u, 0x01000070u,
				                  (uint32_t)(uintptr_t)nand_page_buf,
				                  (uint32_t)(uintptr_t)(nand_page_buf + STAGEA_PAGE_MAIN + 64u),
				                  50u, &elapsed, &int_raw, &ctrl, st);
			}
		} else if (stagea_working_dma == 2u) {
			MEM4(NANDC + 0x008u) = stagea_d2_cfg1;
			fill_page_main_inst(inst_main, page);
			flags = nand_exec_a(inst_main, 20u, 0x00000050u,
			                    (uint32_t)(uintptr_t)nand_page_buf, ~0u,
			                    50u, &elapsed, &int_raw, &ctrl, st);
		} else {
			return -1;
		}
		if ((flags & 0x03u) == 0x03u) {
			stagea_cur_page = page;
			if (!quiet && (st[0] & 0x30u) == 0x20u)
				emit_ecc_log(page, st[0] & 0xffu);
			return 0;
		}
	}
	return -1;
}

int stagea_read_pages(uint32_t offs, uint32_t size, uint8_t *pkt) {
	uint32_t done = 0u;
	uint8_t *dst;

	if (!stagea_working_dma)
		return BSL_REP_OPERATION_FAILED;
	if (offs > STAGEA_TOTAL_SZ || size > STAGEA_TOTAL_SZ - offs)
		return BSL_REP_INVALID_CMD;

	/* Pass 1: pre-load pages & emit any BSL_REP_LOG before populating dl_send_buf() */
	while (done < size) {
		uint32_t pos = offs + done;
		uint32_t page = pos / STAGEA_PAGE_REC;
		uint32_t col = pos % STAGEA_PAGE_REC;
		uint32_t chunk = STAGEA_PAGE_REC - col;
		if (chunk > size - done) chunk = size - done;
		if (stagea_load_page(page, 0))
			return BSL_REP_OPERATION_FAILED;
		done += chunk;
	}

	/* Pass 2: copy silently into dl_send_buf() (cannot clobber pkt via BSL_REP_LOG) */
	pkt = dl_send_buf();
	WRITE16_BE(pkt, BSL_REP_READ_FLASH);
	WRITE16_BE(pkt + 2, size);
	dst = pkt + 4;
	done = 0u;
	while (done < size) {
		uint32_t pos = offs + done;
		uint32_t page = pos / STAGEA_PAGE_REC;
		uint32_t col = pos % STAGEA_PAGE_REC;
		uint32_t chunk = STAGEA_PAGE_REC - col;
		if (chunk > size - done) chunk = size - done;
		if (stagea_load_page(page, 1))
			return BSL_REP_OPERATION_FAILED;
		memcpy(dst + done, nand_page_buf + col, chunk);
		done += chunk;
	}
	dl_send_packet(pkt);
	return 0;
}

#endif /* WITH_NAND_STAGEA */
