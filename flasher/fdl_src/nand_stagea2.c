#include "common.h"
#include "cmd_def.h"
#include "packet.h"

#if WITH_NAND_STAGEA2

#define NANDC      0x21a00000u
#define MAIN_BUF   0x0000c000u /* 4 KB isolated unused SRAM (0x0c000..0x0cfff) */
#define MAIN_WIN   4096u
#define SPARE_BUF  0x0000d000u /* 256 B isolated unused SRAM (0x0d000..0x0d0ff) */
#define SPARE_WIN  256u

/* Stage A2: 100% read-only, split opcodes (0x6e34 non-DMA sweep, 0x6e35 single DMA step),
 * isolated SRAM DMA buffers @ 0x0c000/0x0d000 (far outside .bss/image/stack),
 * even-length BSL_REP_LOG trace line before every step.
 * ZERO 0x1F SET_FEATURE, ZERO 0xFF RESET, ZERO 0x06/0x02/0x32/0x34/0x10/0xD8/0x04,
 * ZERO sdram_init calls. */

static uint32_t a2_need_init = 1u;     /* .data */
static uint32_t a2_orig_cfg4 = 0u;     /* .data: saved after init (e.g. 0x2000003a) */
static uint32_t a2_hard_resets = 0u;   /* .bss */

typedef struct {
	uint32_t rc_flags;   /* bit0=seen_int24, bit1=seen_not_busy, bit2=seen_bit30, bit3=timeout, bit4=hard_reset_done */
	uint32_t elapsed_ms;
	uint32_t int_raw;
	uint32_t st0;
} stagea2_nd_t;          /* 16 bytes */

typedef struct {
	uint32_t magic;            /* 0x000: 0x494e3131 ("11NI") */
	uint32_t version;          /* 0x004: 4 */
	uint32_t strap_2c;         /* 0x008 */
	uint32_t sec_568;          /* 0x00c */
	uint32_t hard_resets;      /* 0x010 */
	uint32_t post_cfg4;        /* 0x014 */
	uint8_t  id_bytes_0_7[8];  /* 0x018 */
	stagea2_nd_t gf_c0;        /* 0x020 */
	stagea2_nd_t gf_b0;        /* 0x030 */
	stagea2_nd_t gf_a0;        /* 0x040 */
	stagea2_nd_t id_d0;        /* 0x050 */
	stagea2_nd_t id_d1;        /* 0x060 */
	stagea2_nd_t id_d2;        /* 0x070 */
	stagea2_nd_t id_d3;        /* 0x080 */
	stagea2_nd_t id_d4;        /* 0x090 */
	stagea2_nd_t id_d5;        /* 0x0a0 */
	stagea2_nd_t id_d6;        /* 0x0b0 */
	stagea2_nd_t id_d7;        /* 0x0c0 */
	stagea2_nd_t id_d1_r2;     /* 0x0d0 */
	stagea2_nd_t id_d1_r3;     /* 0x0e0 */
} stagea2_id_resp_t;           /* 240 bytes (0x0f0) */

typedef struct {
	uint32_t magic;             /* 0x000: 0x494e3131 ("11NI") */
	uint32_t version;           /* 0x004: 5 */
	uint32_t test_id;           /* 0x008: 1..6 */
	uint32_t hard_resets;       /* 0x00c */
	uint32_t rc_flags;          /* 0x010 */
	uint32_t elapsed_ms;        /* 0x014 */
	uint32_t cfg0_used;         /* 0x018 */
	uint32_t cfg1_used;         /* 0x01c */
	uint32_t pre_cfg4;          /* 0x020 */
	uint32_t post_cfg4;         /* 0x024 */
	uint32_t int_raw;           /* 0x028 */
	uint32_t ctrl;              /* 0x02c */
	uint32_t status[4];         /* 0x030..0x03f */
	uint32_t pre_c0;            /* 0x040 */
	uint32_t post_c0;           /* 0x044 */
	uint32_t main_changed_4k;   /* 0x048 */
	uint32_t last_main_off;     /* 0x04c (0xffffffff if none) */
	uint32_t spare_changed_256; /* 0x050 */
	uint32_t last_spare_off;    /* 0x054 (0xffffffff if none) */
	uint8_t  head64_main[64];   /* 0x058 */
	uint8_t  head64_spare[64];  /* 0x098 */
	uint8_t  spare_64_127[64];  /* 0x0d8 */
	uint32_t rsv;               /* 0x118 */
} stagea2_dma_resp_t;           /* 284 bytes (0x11c) */

_Static_assert(sizeof(stagea2_nd_t) == 16, "stagea2_nd_t must be 16 B");
_Static_assert(sizeof(stagea2_id_resp_t) == 240, "stagea2_id_resp_t must be 240 B");
_Static_assert(sizeof(stagea2_id_resp_t) <= 512, "stagea2_id_resp_t <= 512 B");
_Static_assert(sizeof(stagea2_dma_resp_t) == 284, "stagea2_dma_resp_t must be 284 B");
_Static_assert(sizeof(stagea2_dma_resp_t) <= 512, "stagea2_dma_resp_t <= 512 B");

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

static void nand_zero32_a2(uint32_t addr, unsigned bytes) {
	unsigned i;
	for (i = 0u; i < bytes; i += 4u)
		MEM4(addr + i) = 0u;
}

static void nandc_int_clear_a2(void) {
	MEM4(NANDC + 0x10u) |= 0x7f00u;
}

static void spi_nandc_init_a2(void) {
	uint32_t a;

	/* 1. AP_AHB clock enable + bit-7 soft reset pulse (brom.bin 0x2dc0..0x2de6) */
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
	nand_zero32_a2(NANDC + 0x200u, 0x80u);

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

	/* 7. SPI-NAND CFG1/CFG2/DLL/CFG4 (leave CFG4 bit 29 untouched!) */
	MEM4(NANDC + 0x008u) = 0x0a1f33ffu;
	MEM4(NANDC + 0x00cu) = 0x2101000bu;
	MEM4(NANDC + 0x0ecu) = 0x00040002u;
	MEM4(NANDC + 0x0f8u) |= 0x2u;
}

static void ensure_init_a2(void) {
	if (a2_need_init) {
		emit_log_even("A2:init ");
		spi_nandc_init_a2();
		a2_orig_cfg4 = MEM4(NANDC + 0x0f8u);
		a2_need_init = 0u;
	}
}

static int nandc_soft_reset_a2(void) {
	MEM4(NANDC + 0x000u) |= 2u;
	DELAY(64)
	MEM4(NANDC + 0x000u) &= ~2u;
	DELAY(64)
	if (MEM4(NANDC + 0x000u) & 0x80000000u) {
		spi_nandc_init_a2();
		a2_hard_resets++;
		return 1;
	}
	return 0;
}

static uint32_t nand_exec_a2(const uint16_t *insts, unsigned n,
                             uint32_t cfg0, uint32_t main_addr, uint32_t spar_addr,
                             uint32_t timeout_ms,
                             uint32_t *out_elapsed, uint32_t *out_int,
                             uint32_t *out_ctrl, uint32_t st[4]) {
	unsigned i;
	uint32_t t0, flags, elapsed = 0u, int_raw = 0u, ctrl = 0u;
	int hard_rst = nandc_soft_reset_a2();

	nand_zero32_a2(NANDC + 0x220u, 0x60u);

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

	nandc_int_clear_a2();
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
	*out_elapsed = elapsed;
	*out_int     = MEM4(NANDC + 0x010u);
	*out_ctrl    = MEM4(NANDC + 0x000u);
	st[0] = MEM4(NANDC + 0x040u);
	st[1] = MEM4(NANDC + 0x044u);
	st[2] = MEM4(NANDC + 0x048u);
	st[3] = MEM4(NANDC + 0x04cu);
	nandc_int_clear_a2();
	return flags;
}

static void run_nd_a2(const char *tag, const uint16_t *insts, unsigned n, stagea2_nd_t *out) {
	uint32_t ctrl = 0u, st[4];
	if (tag) emit_log_even(tag);
	out->rc_flags = nand_exec_a2(insts, n, 0x00000002u, ~0u, ~0u, 20u,
	                             &out->elapsed_ms, &out->int_raw, &ctrl, st);
	out->st0 = st[0];
}

int read_nand_id_sweep(uint8_t *pkt) {
	static const uint16_t inst_gf_c0[] = { 0x000fu, 0x00c0u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_gf_b0[] = { 0x000fu, 0x00b0u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_gf_a0[] = { 0x000fu, 0x00a0u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_d1_r2[] = { 0x009fu, 0x0000u, 0x1000u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_d1_r3[] = { 0x009fu, 0x0000u, 0x1000u, 0x1000u, 0x1000u, 0xe200u, 0xf000u };
	static const char *const id_tags[8] = {
		"A2:id_d0", "A2:id_d1", "A2:id_d2", "A2:id_d3",
		"A2:id_d4", "A2:id_d5", "A2:id_d6", "A2:id_d7"
	};
	uint16_t inst_id[11];
	stagea2_id_resp_t resp;
	stagea2_nd_t *slots[8];
	unsigned k, len = READ16_BE(pkt + 2);

	if (len) return BSL_REP_INVALID_CMD;

	memset(&resp, 0, sizeof(resp));
	resp.magic    = 0x494e3131u; /* "11NI" */
	resp.version  = 4u;
	resp.strap_2c = MEM4(0x402e002cu);
	resp.sec_568  = MEM4(0x402e0568u);

	a2_hard_resets = 0u;
	ensure_init_a2();
	resp.post_cfg4 = MEM4(NANDC + 0x0f8u);

	run_nd_a2("A2:gf_c0", inst_gf_c0, 5u, &resp.gf_c0);
	run_nd_a2("A2:gf_b0", inst_gf_b0, 5u, &resp.gf_b0);
	run_nd_a2("A2:gf_a0", inst_gf_a0, 5u, &resp.gf_a0);

	slots[0] = &resp.id_d0; slots[1] = &resp.id_d1;
	slots[2] = &resp.id_d2; slots[3] = &resp.id_d3;
	slots[4] = &resp.id_d4; slots[5] = &resp.id_d5;
	slots[6] = &resp.id_d6; slots[7] = &resp.id_d7;
	for (k = 0u; k < 8u; k++) {
		unsigned pos = 0u, j;
		inst_id[pos++] = 0x009fu;
		for (j = 0u; j < k; j++) inst_id[pos++] = 0x0000u;
		inst_id[pos++] = 0x1000u;
		inst_id[pos++] = 0xe200u;
		inst_id[pos++] = 0xf000u;
		run_nd_a2(id_tags[k], inst_id, pos, slots[k]);
		resp.id_bytes_0_7[k] = (uint8_t)(slots[k]->st0 & 0xffu);
	}
	run_nd_a2("A2:d1_r2", inst_d1_r2, 6u, &resp.id_d1_r2);
	run_nd_a2("A2:d1_r3", inst_d1_r3, 7u, &resp.id_d1_r3);
	emit_log_even("A2:done ");

	resp.hard_resets = a2_hard_resets;

	pkt = dl_send_buf();
	WRITE16_BE(pkt, BSL_REP_READ_FLASH);
	WRITE16_BE(pkt + 2, sizeof(resp));
	memcpy(pkt + 4, &resp, sizeof(resp));
	dl_send_packet(pkt);
	return 0;
}

static void scan_changed(const uint8_t *buf, unsigned len,
                         uint32_t *out_cnt, uint32_t *out_last) {
	unsigned i;
	uint32_t cnt = 0u, last = ~0u;
	for (i = 0u; i < len; i++) {
		if (buf[i] != 0xa5u) {
			cnt++;
			last = i;
		}
	}
	*out_cnt = cnt;
	*out_last = last;
}

int read_nand_dma_step(uint8_t *pkt) {
	static const uint16_t inst_gf_c0[] = { 0x000fu, 0x00c0u, 0x1000u, 0xe200u, 0xf000u };
	static const uint16_t inst_p0_full_0[] = {
		0x0013u, 0x0000u, 0x0000u, 0x0000u, 0xe000u,
		0x000fu, 0x00c0u, 0x1000u, 0xe001u,
		0x0003u, 0x0008u, 0x0000u, 0x6000u, 0x5000u, 0xe000u,
		0x0003u, 0x0000u, 0x0000u, 0x6000u, 0x3000u, 0xe000u,
		0x000fu, 0x00c0u, 0x1000u, 0xe200u,
		0xf000u
	};
	static const uint16_t inst_p0_full_1[] = {
		0x0013u, 0x0000u, 0x0000u, 0x0000u, 0xe000u,
		0x000fu, 0x00c0u, 0x1000u, 0xe001u,
		0x0003u, 0x0008u, 0x0040u, 0x6000u, 0x5000u, 0xe000u,
		0x0003u, 0x0000u, 0x0000u, 0x6000u, 0x3000u, 0xe000u,
		0x000fu, 0x00c0u, 0x1000u, 0xe200u,
		0xf000u
	};
	static const uint16_t inst_p0_main[] = {
		0x0013u, 0x0000u, 0x0000u, 0x0000u, 0xe000u,
		0x000fu, 0x00c0u, 0x1000u, 0xe001u,
		0x0003u, 0x0000u, 0x0000u, 0x6000u, 0x3000u, 0xe000u,
		0x000fu, 0x00c0u, 0x1000u, 0xe200u,
		0xf000u
	};
	static const uint16_t inst_d5[] = {
		0x009fu, 0x0000u, 0x6000u, 0x5000u, 0xe000u, 0xf000u
	};

	unsigned len = READ16_BE(pkt + 2);
	uint32_t id, cfg0, cfg1 = 0x0a1f33ffu, main_addr = MAIN_BUF, spar_addr = SPARE_BUF;
	int use_cfg4_3a = 0;
	const uint16_t *insts;
	unsigned n_insts;
	stagea2_dma_resp_t resp;
	stagea2_nd_t c0;

	if (len != 4u) return BSL_REP_INVALID_CMD;
	id = READ32_BE(pkt + 4);
	if (id < 1u || id > 6u) return BSL_REP_INVALID_CMD;

	memset(&resp, 0, sizeof(resp));
	resp.magic   = 0x494e3131u; /* "11NI" */
	resp.version = 5u;
	resp.test_id = id;

	a2_hard_resets = 0u;
	ensure_init_a2();

	switch (id) {
	case 1u:
		cfg0 = 0x01000070u; use_cfg4_3a = 0;
		insts = inst_p0_full_0; n_insts = 26u;
		break;
	case 2u:
		cfg0 = 0x01000070u; use_cfg4_3a = 1;
		insts = inst_p0_full_0; n_insts = 26u;
		break;
	case 3u:
		cfg0 = 0x00000050u; use_cfg4_3a = 0;
		spar_addr = ~0u;
		insts = inst_p0_main; n_insts = 20u;
		break;
	case 4u:
		cfg0 = 0x00000050u; cfg1 = 0x000031ffu; use_cfg4_3a = 1;
		spar_addr = ~0u;
		insts = inst_p0_main; n_insts = 20u;
		break;
	case 5u:
		cfg0 = 0x01000060u; use_cfg4_3a = 0;
		main_addr = ~0u;
		insts = inst_d5; n_insts = 6u;
		break;
	default: /* case 6u */
		cfg0 = 0x01000070u; use_cfg4_3a = 0;
		insts = inst_p0_full_1; n_insts = 26u;
		break;
	}

	emit_log_even("D:pre_c0");
	run_nd_a2(NULL, inst_gf_c0, 5u, &c0);
	resp.pre_c0 = c0.st0 & 0xffu;

	emit_log_even("D:cfg   ");
	MEM4(NANDC + 0x008u) = cfg1;
	resp.pre_cfg4 = MEM4(NANDC + 0x0f8u);
	if (use_cfg4_3a)
		MEM4(NANDC + 0x0f8u) = 0x0000003au;
	else
		MEM4(NANDC + 0x0f8u) = a2_orig_cfg4;
	resp.post_cfg4 = MEM4(NANDC + 0x0f8u);
	resp.cfg0_used = cfg0;
	resp.cfg1_used = cfg1;

	memset((void *)MAIN_BUF, 0xa5, MAIN_WIN);
	memset((void *)SPARE_BUF, 0xa5, SPARE_WIN);

	emit_log_even("D:exec  ");
	resp.rc_flags = nand_exec_a2(insts, n_insts, cfg0, main_addr, spar_addr, 50u,
	                             &resp.elapsed_ms, &resp.int_raw, &resp.ctrl, resp.status);
	emit_log_even("D:done  ");

	run_nd_a2(NULL, inst_gf_c0, 5u, &c0);
	resp.post_c0 = c0.st0 & 0xffu;
	resp.hard_resets = a2_hard_resets;

	scan_changed((const uint8_t *)MAIN_BUF, MAIN_WIN,
	             &resp.main_changed_4k, &resp.last_main_off);
	scan_changed((const uint8_t *)SPARE_BUF, SPARE_WIN,
	             &resp.spare_changed_256, &resp.last_spare_off);
	memcpy(resp.head64_main, (const void *)MAIN_BUF, 64u);
	memcpy(resp.head64_spare, (const void *)SPARE_BUF, 64u);
	memcpy(resp.spare_64_127, (const void *)(SPARE_BUF + 64u), 64u);

	pkt = dl_send_buf();
	WRITE16_BE(pkt, BSL_REP_READ_FLASH);
	WRITE16_BE(pkt + 2, sizeof(resp));
	memcpy(pkt + 4, &resp, sizeof(resp));
	dl_send_packet(pkt);
	return 0;
}

#endif /* WITH_NAND_STAGEA2 */
