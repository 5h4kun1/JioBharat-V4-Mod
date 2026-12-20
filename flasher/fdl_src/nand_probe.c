#include "common.h"
#include "cmd_def.h"
#include "packet.h"

#if WITH_NAND_PROBE

#define NANDC 0x21a00000u

/* Strictly read-only SPI-NAND probe (ZERO 0x1F SET_FEATURE, ZERO 0xFF RESET,
 * ZERO 0x06/0x02/0x32/0x34/0x10/0xD8/0x04, ZERO sdram_init). */

static uint32_t nand_need_init = 1u; /* .data (not .bss) */
static uint8_t probe_spare[256] ALIGN(64);

typedef struct {
	uint32_t rc;        /* 0 = done, 2 = timeout (20 ms) */
	uint32_t int_raw;   /* NANDC + 0x10 before clear */
	uint32_t ctrl;      /* NANDC + 0x00 after completion */
	uint32_t status[4]; /* NANDC + 0x40..0x4c */
} nand_res_t;           /* 28 bytes */

typedef struct {
	uint32_t magic;       /* 0x494e3131 ("11NI") */
	uint32_t version;     /* 1 */
	uint32_t strap_2c;    /* snapshot of 0x402e002c */
	uint32_t sec_568;     /* snapshot of 0x402e0568 */
	nand_res_t gf_a0;     /* GET_FEATURE 0xA0 (block lock) */
	nand_res_t gf_b0;     /* GET_FEATURE 0xB0 (config / ECC enable bit 4) */
	nand_res_t gf_c0;     /* GET_FEATURE 0xC0 (status / OIP) */
	nand_res_t id_s_d1_4; /* 0x9F, 0x00, 4x 0x1000, 0xe200 */
	nand_res_t id_s_d0_4; /* 0x9F,       4x 0x1000, 0xe200 */
	nand_res_t id_s_d1_1; /* 0x9F, 0x00, 1x 0x1000, 0xe200 */
	nand_res_t id_s_d0_1; /* 0x9F,       1x 0x1000, 0xe200 */
	nand_res_t id_dma_d1; /* 0x9F, 0x00, 0x5000 (spare DMA) */
	nand_res_t id_dma_d0; /* 0x9F,       0x5000 (spare DMA) */
	uint8_t dma_d1[64];   /* first 64 B from id_dma_d1 */
	uint8_t dma_d0[64];   /* first 64 B from id_dma_d0 */
	uint32_t rsv;         /* pad -> 400 bytes */
} nand_probe_resp_t;

_Static_assert(sizeof(nand_res_t) == 28, "nand_res_t must be 28 bytes");
_Static_assert(sizeof(nand_probe_resp_t) == 400, "nand_probe_resp_t must be 400 bytes");

static nand_probe_resp_t probe_resp ALIGN(4);

static void spi_nandc_init(void) {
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
	MEM4(0x402a0558u) = 0x301000u; /* NF_CLE pad override */
	MEM4(0x402a0574u) = 0x300080u; /* NF_DQS pad override */

	/* 4. AP_CKG NAND clock = SPI mode (brom.bin 0x2e9c..0x2eb2, r4 = 3) */
	MEM4(0x21500060u) = 0x8u;
	MEM4(0x21500024u) = 0x2u;
	MEM4(0x21500060u) |= 0x300u; /* final = 0x308 */

	/* 5. Zero DMA regs + inst RAM 0x21a00200..0x21a0027f */
	memset((void *)(NANDC + 0x200u), 0, 0x80u);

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

static void nandc_int_clear(void) {
	MEM4(NANDC + 0x10u) |= 0x7f00u;
}

static void nand_run_insts(const uint16_t *insts, unsigned n,
                           uint32_t cfg0, uint32_t spar_addr,
                           nand_res_t *out) {
	unsigned i;
	uint32_t t0, int_raw = 0u, ctrl = 0u;

	MEM4(NANDC + 0x200u) = ~0u;
	MEM4(NANDC + 0x204u) = ~0u;
	MEM4(NANDC + 0x208u) = (spar_addr == ~0u) ? ~0u : 0u;
	MEM4(NANDC + 0x20cu) = spar_addr;
	MEM4(NANDC + 0x210u) = ~0u;
	MEM4(NANDC + 0x214u) = ~0u;

	for (i = 0; i < n; i += 2u) {
		uint32_t w = insts[i];
		if (i + 1u < n) w |= (uint32_t)insts[i + 1u] << 16;
		MEM4(NANDC + 0x220u + 2u * i) = w;
	}

	nandc_int_clear();
	MEM4(NANDC + 0x004u) = cfg0;
	MEM4(NANDC + 0x000u) = 1u; /* START */

	/* Bounded 20 ms wait on DONE IRQ (INT bit 24) && !(START bit 31) */
	t0 = sys_timer_ms();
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

int read_nand_id(uint8_t *pkt) {
	static const uint16_t inst_gf_a0[]    = { 0x000f, 0x00a0, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_gf_b0[]    = { 0x000f, 0x00b0, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_gf_c0[]    = { 0x000f, 0x00c0, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_s_d1_4[]   = { 0x009f, 0x0000, 0x1000, 0x1000, 0x1000, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_s_d0_4[]   = { 0x009f, 0x1000, 0x1000, 0x1000, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_s_d1_1[]   = { 0x009f, 0x0000, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_s_d0_1[]   = { 0x009f, 0x1000, 0xe200, 0xf000 };
	static const uint16_t inst_dma_d1[]   = { 0x009f, 0x0000, 0x5000, 0xe000, 0xf000 };
	static const uint16_t inst_dma_d0[]   = { 0x009f, 0x5000, 0xe000, 0xf000 };
	const uint32_t cfg0 = 0x01000070u;
	unsigned len = READ16_BE(pkt + 2);

	if (len) return BSL_REP_INVALID_CMD;

	memset(&probe_resp, 0, sizeof(probe_resp));
	probe_resp.magic = 0x494e3131u; /* "11NI" */
	probe_resp.version = 1u;
	probe_resp.strap_2c = MEM4(0x402e002cu);
	probe_resp.sec_568 = MEM4(0x402e0568u);

	if (nand_need_init) {
		spi_nandc_init();
		nand_need_init = 0u;
	}

	nand_run_insts(inst_gf_a0,  5u, cfg0, ~0u, &probe_resp.gf_a0);
	nand_run_insts(inst_gf_b0,  5u, cfg0, ~0u, &probe_resp.gf_b0);
	nand_run_insts(inst_gf_c0,  5u, cfg0, ~0u, &probe_resp.gf_c0);
	nand_run_insts(inst_s_d1_4, 8u, cfg0, ~0u, &probe_resp.id_s_d1_4);
	nand_run_insts(inst_s_d0_4, 7u, cfg0, ~0u, &probe_resp.id_s_d0_4);
	nand_run_insts(inst_s_d1_1, 5u, cfg0, ~0u, &probe_resp.id_s_d1_1);
	nand_run_insts(inst_s_d0_1, 4u, cfg0, ~0u, &probe_resp.id_s_d0_1);

	memset(probe_spare, 0xa5, sizeof(probe_spare));
	nand_run_insts(inst_dma_d1, 5u, cfg0, (uint32_t)(uintptr_t)probe_spare, &probe_resp.id_dma_d1);
	memcpy(probe_resp.dma_d1, probe_spare, 64u);

	memset(probe_spare, 0xa5, sizeof(probe_spare));
	nand_run_insts(inst_dma_d0, 4u, cfg0, (uint32_t)(uintptr_t)probe_spare, &probe_resp.id_dma_d0);
	memcpy(probe_resp.dma_d0, probe_spare, 64u);

	pkt = dl_send_buf();
	WRITE16_BE(pkt, BSL_REP_READ_FLASH);
	WRITE16_BE(pkt + 2, sizeof(probe_resp));
	memcpy(pkt + 4, &probe_resp, sizeof(probe_resp));
	dl_send_packet(pkt);
	return 0;
}

#endif /* WITH_NAND_PROBE */
