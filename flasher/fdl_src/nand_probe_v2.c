#include "common.h"
#include "cmd_def.h"
#include "packet.h"

#if WITH_NAND_PROBE_V2

#define NANDC 0x21a00000u

/* Probe v2: strictly read-only SPI-NAND probe (ZERO 0x1F SET_FEATURE,
 * ZERO 0xFF RESET, ZERO 0x06/0x02/0x32/0x34/0x10/0xD8/0x04, ZERO sdram_init). */

static uint32_t nand_v2_need_init = 1u; /* .data (not .bss) */
static uint8_t dma_buf_d1[64] ALIGN(64);
static uint8_t dma_buf_d0[64] ALIGN(64);
static uint8_t dma_buf_d1_2[64] ALIGN(64);
static uint8_t dma_buf_guard[64] ALIGN(64) __attribute__((unused));

typedef struct {
	uint32_t ahb_eb;  /* 0x20e00000 */
	uint32_t ahb_rst; /* 0x20e00004 */
	uint32_t ahb_clk; /* 0x20e00054 */
	uint32_t ckg_20;  /* 0x21500020 */
	uint32_t ckg_24;  /* 0x21500024 */
	uint32_t ckg_60;  /* 0x21500060 */
	uint32_t aon_eb0; /* 0x402e0000 */
	uint32_t aon_eb2; /* 0x402e00b0 */
	uint32_t io_en;   /* 0x402a0024 */
	uint32_t io_154;  /* 0x402a0154 */
	uint32_t io_554;  /* 0x402a0554 */
	uint32_t io_558;  /* 0x402a0558 */
	uint32_t io_574;  /* 0x402a0574 */
} sys_regs_snap_t;    /* 52 bytes */

typedef struct {
	uint32_t ctrl;    /* +0x00 */
	uint32_t cfg0;    /* +0x04 */
	uint32_t cfg1;    /* +0x08 */
	uint32_t cfg2;    /* +0x0c */
	uint32_t int_reg; /* +0x10 */
	uint32_t timing0; /* +0x14 */
	uint32_t timing1; /* +0x18 */
	uint32_t timeout; /* +0x34 */
	uint32_t cfg3;    /* +0x38 */
	uint32_t dll;     /* +0xec */
	uint32_t cfg4;    /* +0xf8 */
	uint32_t st[8];   /* +0x40..+0x5c */
} nandc_regs_snap_t;  /* 76 bytes */

typedef struct {
	uint32_t rc_flags;   /* bit0=seen_int24, bit1=seen_not_busy, bit2=seen_bit30, bit3=timeout, bit4=hard_reset_done */
	uint32_t elapsed_ms; /* ms elapsed during wait loop */
	uint32_t pre_ctrl;   /* NANDC + 0x00 before CFG0/START */
	uint32_t pre_int;    /* NANDC + 0x10 before CFG0/START */
	uint32_t pre_st0;    /* NANDC + 0x40 before CFG0/START */
	uint32_t int_raw;    /* NANDC + 0x10 after settle */
	uint32_t ctrl;       /* NANDC + 0x00 after settle */
	uint32_t status[4];  /* NANDC + 0x40..+0x4c after settle */
} nand_res_v2_t;         /* 44 bytes */

typedef struct {
	uint32_t magic;            /* 0x000: 0x494e3131 ("11NI") */
	uint32_t version;          /* 0x004: 2 */
	uint32_t strap_2c;         /* 0x008: 0x402e002c */
	uint32_t sec_568;          /* 0x00c: 0x402e0568 */
	uint32_t hard_resets;      /* 0x010: AP_AHB_RST bit-7 recovery count */
	sys_regs_snap_t pre_regs;  /* 0x014: 52 B */
	sys_regs_snap_t post_regs; /* 0x048: 52 B */
	nandc_regs_snap_t post_nandc; /* 0x07c: 76 B */
	nand_res_v2_t gf_c0;       /* 0x0c8: 0x00000002 */
	nand_res_v2_t gf_b0;       /* 0x0f4: 0x00000002 */
	nand_res_v2_t gf_a0;       /* 0x120: 0x00000002 */
	nand_res_v2_t id_s_d1_4;   /* 0x14c: 0x00000002 */
	nand_res_v2_t id_s_d0_4;   /* 0x178: 0x00000002 */
	nand_res_v2_t id_s_d1_1;   /* 0x1a4: 0x00000002 */
	nand_res_v2_t id_s_d0_1;   /* 0x1d0: 0x00000002 */
	nand_res_v2_t gf_c0_alt;   /* 0x1fc: 0x01008176 */
	nand_res_v2_t gf_a0_alt;   /* 0x228: 0x01008176 */
	nand_res_v2_t id_s_d1_4_alt; /* 0x254: 0x01008176 */
	nand_res_v2_t id_s_d0_4_alt; /* 0x280: 0x01008176 */
	nand_res_v2_t id_dma_d1;   /* 0x2ac: 0x01000020 */
	nand_res_v2_t id_dma_d0;   /* 0x2d8: 0x01000020 */
	nand_res_v2_t id_dma_d1_2; /* 0x304: 0x00000020 */
	uint8_t dma_d1[64];        /* 0x330 */
	uint8_t dma_d0[64];        /* 0x370 */
	uint8_t dma_d1_2[64];      /* 0x3b0 */
	uint32_t rsv;              /* 0x3f0: pad -> 1012 bytes (0x3f4) */
} nand_probe_v2_resp_t;

_Static_assert(sizeof(sys_regs_snap_t) == 52, "sys_regs_snap_t must be 52 B");
_Static_assert(sizeof(nandc_regs_snap_t) == 76, "nandc_regs_snap_t must be 76 B");
_Static_assert(sizeof(nand_res_v2_t) == 44, "nand_res_v2_t must be 44 B");
_Static_assert(sizeof(nand_probe_v2_resp_t) == 1012, "nand_probe_v2_resp_t must be 1012 B");
_Static_assert(sizeof(nand_probe_v2_resp_t) <= 1024, "must fit <= 1024 B");

static nand_probe_v2_resp_t probe_v2_resp ALIGN(4);

static void nand_zero32(uint32_t addr, unsigned bytes) {
	unsigned i;
	for (i = 0u; i < bytes; i += 4u)
		MEM4(addr + i) = 0u;
}

static void snap_sys_regs(sys_regs_snap_t *s) {
	s->ahb_eb  = MEM4(0x20e00000u);
	s->ahb_rst = MEM4(0x20e00004u);
	s->ahb_clk = MEM4(0x20e00054u);
	s->ckg_20  = MEM4(0x21500020u);
	s->ckg_24  = MEM4(0x21500024u);
	s->ckg_60  = MEM4(0x21500060u);
	s->aon_eb0 = MEM4(0x402e0000u);
	s->aon_eb2 = MEM4(0x402e00b0u);
	s->io_en   = MEM4(0x402a0024u);
	s->io_154  = MEM4(0x402a0154u);
	s->io_554  = MEM4(0x402a0554u);
	s->io_558  = MEM4(0x402a0558u);
	s->io_574  = MEM4(0x402a0574u);
}

static void snap_nandc_regs(nandc_regs_snap_t *n) {
	unsigned i;
	n->ctrl    = MEM4(NANDC + 0x000u);
	n->cfg0    = MEM4(NANDC + 0x004u);
	n->cfg1    = MEM4(NANDC + 0x008u);
	n->cfg2    = MEM4(NANDC + 0x00cu);
	n->int_reg = MEM4(NANDC + 0x010u);
	n->timing0 = MEM4(NANDC + 0x014u);
	n->timing1 = MEM4(NANDC + 0x018u);
	n->timeout = MEM4(NANDC + 0x034u);
	n->cfg3    = MEM4(NANDC + 0x038u);
	n->dll     = MEM4(NANDC + 0x0ecu);
	n->cfg4    = MEM4(NANDC + 0x0f8u);
	for (i = 0u; i < 8u; i++)
		n->st[i] = MEM4(NANDC + 0x040u + i * 4u);
}

static void spi_nandc_init_v2(void) {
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
	MEM4(0x402a0558u) = 0x301000u; /* NF_CLE */
	MEM4(0x402a0574u) = 0x300080u; /* NF_DQS */

	/* 4. AP_CKG NAND clock = SPI mode (brom.bin 0x2e9c..0x2eb2, r4 = 3) */
	MEM4(0x21500060u) = 0x8u;
	MEM4(0x21500024u) = 0x2u;
	MEM4(0x21500060u) |= 0x300u; /* final = 0x308 */

	/* 5. Word-wide zero of DMA regs + inst RAM 0x21a00200..0x21a0027f */
	nand_zero32(NANDC + 0x200u, 0x80u);

	/* 6. Timing / PHY / ECC-poly regs (brom.bin 0x2ed6..0x2f22) */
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
	MEM4(NANDC + 0x0ecu) = 0x00000c80u; /* overwritten below */
	MEM4(NANDC + 0x180u) = 0x00000680u;
	MEM4(NANDC + 0x188u) = 0x00000003u;
	MEM4(NANDC + 0x12cu) = 0x0000548au;

	/* 7. SPI-NAND CFG1/CFG2/DLL/CFG4 (brom.bin 0x3068..0x3082) */
	MEM4(NANDC + 0x008u) = 0x0a1f33ffu; /* CFG1: INTF_TYPE=3, 2x1K main, 2x32B spare */
	MEM4(NANDC + 0x00cu) = 0x2101000bu; /* CFG2 */
	MEM4(NANDC + 0x0ecu) = 0x00040002u; /* DLL */
	MEM4(NANDC + 0x0f8u) |= 0x2u;       /* CFG4: set bit 1 */
}

static void nandc_int_clear_v2(void) {
	MEM4(NANDC + 0x10u) |= 0x7f00u;
}

static int nandc_soft_reset(void) {
	MEM4(NANDC + 0x000u) |= 2u;
	DELAY(64)
	MEM4(NANDC + 0x000u) &= ~2u;
	DELAY(64)
	if (MEM4(NANDC + 0x000u) & 0x80000000u) {
		spi_nandc_init_v2();
		probe_v2_resp.hard_resets++;
		return 1;
	}
	return 0;
}

static void nand_run_insts_v2(const uint16_t *insts, unsigned n,
                              uint32_t cfg0, uint32_t spar_addr,
                              nand_res_v2_t *out) {
	unsigned i;
	uint32_t t0, flags, elapsed = 0u, int_raw = 0u, ctrl = 0u;
	int hard_rst = nandc_soft_reset();

	out->pre_ctrl = MEM4(NANDC + 0x000u);
	out->pre_int  = MEM4(NANDC + 0x010u);
	out->pre_st0  = MEM4(NANDC + 0x040u);

	/* Word-wide clear of inst RAM before writing sequence */
	nand_zero32(NANDC + 0x220u, 0x24u);

	MEM4(NANDC + 0x200u) = ~0u;
	MEM4(NANDC + 0x204u) = ~0u;
	MEM4(NANDC + 0x208u) = (spar_addr == ~0u) ? ~0u : 0u;
	MEM4(NANDC + 0x20cu) = spar_addr;
	MEM4(NANDC + 0x210u) = ~0u;
	MEM4(NANDC + 0x214u) = ~0u;

	for (i = 0u; i < n; i += 2u) {
		uint32_t w = insts[i];
		if (i + 1u < n) w |= (uint32_t)insts[i + 1u] << 16;
		MEM4(NANDC + 0x220u + 2u * i) = w;
	}

	nandc_int_clear_v2();
	MEM4(NANDC + 0x004u) = cfg0;
	MEM4(NANDC + 0x000u) |= 1u; /* START (brom.bin 0x30bc) */

	/* Bounded 20 ms wait; break on INT bit 24 (brom.bin 0x2fb2) */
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
	} while (elapsed < 20u);

	DELAY(64)
	out->rc_flags   = flags;
	out->elapsed_ms = elapsed;
	out->int_raw    = MEM4(NANDC + 0x010u);
	out->ctrl       = MEM4(NANDC + 0x000u);
	out->status[0]  = MEM4(NANDC + 0x040u);
	out->status[1]  = MEM4(NANDC + 0x044u);
	out->status[2]  = MEM4(NANDC + 0x048u);
	out->status[3]  = MEM4(NANDC + 0x04cu);
	nandc_int_clear_v2();
}

int read_nand_id_v2(uint8_t *pkt) {
	static const uint16_t inst_gf_c0[]  = { 0x000f, 0x00c0, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_gf_b0[]  = { 0x000f, 0x00b0, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_gf_a0[]  = { 0x000f, 0x00a0, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_s_d1_4[] = { 0x009f, 0x0000, 0x1000, 0x1000, 0x1000, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_s_d0_4[] = { 0x009f, 0x1000, 0x1000, 0x1000, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_s_d1_1[] = { 0x009f, 0x0000, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_s_d0_1[] = { 0x009f, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_dma_d1[] = { 0x009f, 0x0000, 0x5000, 0xe000, 0xf000 };
	static const uint16_t inst_dma_d0[] = { 0x009f, 0x5000, 0xe000, 0xf000 };
	unsigned len = READ16_BE(pkt + 2);

	if (len) return BSL_REP_INVALID_CMD;

	memset(&probe_v2_resp, 0, sizeof(probe_v2_resp));
	probe_v2_resp.magic    = 0x494e3131u; /* "11NI" */
	probe_v2_resp.version  = 2u;
	probe_v2_resp.strap_2c = MEM4(0x402e002cu);
	probe_v2_resp.sec_568  = MEM4(0x402e0568u);

	snap_sys_regs(&probe_v2_resp.pre_regs);
	if (nand_v2_need_init) {
		spi_nandc_init_v2();
		nand_v2_need_init = 0u;
	}
	snap_sys_regs(&probe_v2_resp.post_regs);
	snap_nandc_regs(&probe_v2_resp.post_nandc);

	/* Group 1: non-DMA CFG0 = 0x00000002 (brom.bin 0x3016) */
	nand_run_insts_v2(inst_gf_c0,  5u, 0x00000002u, ~0u, &probe_v2_resp.gf_c0);
	nand_run_insts_v2(inst_gf_b0,  5u, 0x00000002u, ~0u, &probe_v2_resp.gf_b0);
	nand_run_insts_v2(inst_gf_a0,  5u, 0x00000002u, ~0u, &probe_v2_resp.gf_a0);
	nand_run_insts_v2(inst_s_d1_4, 8u, 0x00000002u, ~0u, &probe_v2_resp.id_s_d1_4);
	nand_run_insts_v2(inst_s_d0_4, 7u, 0x00000002u, ~0u, &probe_v2_resp.id_s_d0_4);
	nand_run_insts_v2(inst_s_d1_1, 5u, 0x00000002u, ~0u, &probe_v2_resp.id_s_d1_1);
	nand_run_insts_v2(inst_s_d0_1, 4u, 0x00000002u, ~0u, &probe_v2_resp.id_s_d0_1);

	/* Group 2: non-DMA CFG0 = 0x01008176 (brom.bin 0x3068) */
	nand_run_insts_v2(inst_gf_c0,  5u, 0x01008176u, ~0u, &probe_v2_resp.gf_c0_alt);
	nand_run_insts_v2(inst_gf_a0,  5u, 0x01008176u, ~0u, &probe_v2_resp.gf_a0_alt);
	nand_run_insts_v2(inst_s_d1_4, 8u, 0x01008176u, ~0u, &probe_v2_resp.id_s_d1_4_alt);
	nand_run_insts_v2(inst_s_d0_4, 7u, 0x01008176u, ~0u, &probe_v2_resp.id_s_d0_4_alt);

	/* Group 3: spare-only DMA (0x5000, MAIN_ADDRL = ~0u) */
	memset(dma_buf_d1, 0xa5, sizeof(dma_buf_d1));
	nand_run_insts_v2(inst_dma_d1, 5u, 0x01000020u, (uint32_t)(uintptr_t)dma_buf_d1, &probe_v2_resp.id_dma_d1);
	memcpy(probe_v2_resp.dma_d1, dma_buf_d1, 64u);

	memset(dma_buf_d0, 0xa5, sizeof(dma_buf_d0));
	nand_run_insts_v2(inst_dma_d0, 4u, 0x01000020u, (uint32_t)(uintptr_t)dma_buf_d0, &probe_v2_resp.id_dma_d0);
	memcpy(probe_v2_resp.dma_d0, dma_buf_d0, 64u);

	memset(dma_buf_d1_2, 0xa5, sizeof(dma_buf_d1_2));
	nand_run_insts_v2(inst_dma_d1, 5u, 0x00000020u, (uint32_t)(uintptr_t)dma_buf_d1_2, &probe_v2_resp.id_dma_d1_2);
	memcpy(probe_v2_resp.dma_d1_2, dma_buf_d1_2, 64u);

	pkt = dl_send_buf();
	WRITE16_BE(pkt, BSL_REP_READ_FLASH);
	WRITE16_BE(pkt + 2, sizeof(probe_v2_resp));
	memcpy(pkt + 4, &probe_v2_resp, sizeof(probe_v2_resp));
	dl_send_packet(pkt);
	return 0;
}

#endif /* WITH_NAND_PROBE_V2 */
