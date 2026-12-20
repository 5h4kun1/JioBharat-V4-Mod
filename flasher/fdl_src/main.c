#include "common.h"
#include "cmd_def.h"
#include "packet.h"
#include "channel.h"

#if WITH_EFUSE
#include "efuse.h"
#endif

#if WITH_NAND_PROBE
int read_nand_id(uint8_t *pkt);
#endif

#if WITH_NAND_PROBE_V2
int read_nand_id_v2(uint8_t *pkt);
#endif

#if WITH_NAND_STAGEA
int read_nand_stagea(uint8_t *pkt);
int stagea_read_pages(uint32_t offs, uint32_t size, uint8_t *pkt);
#endif

#if WITH_NAND_STAGEA2
int read_nand_id_sweep(uint8_t *pkt);
int read_nand_dma_step(uint8_t *pkt);
#endif

#if WITH_NAND_DUMP
int read_nand_dump(uint32_t mode_addr, uint32_t offs, uint32_t size);
#endif

#if WITH_NAND_SAFE_FLASH
int nand_safe_info(uint8_t *pkt);
int nand_safe_erase_block(uint8_t *pkt);
int nand_safe_prog_page(uint8_t *pkt);
int nand_safe_verify_block(uint8_t *pkt);
#endif

static struct {
	uintptr_t start;
	uint32_t size, recv;
} dl_status;

static int data_start(uint8_t *pkt) {
	unsigned len = READ16_BE(pkt + 2);
	uint32_t addr = READ32_BE(pkt + 4);
	uint32_t size = READ32_BE(pkt + 8);

	if (len != 8)
		return BSL_REP_INVALID_CMD;

	dl_status.start = addr;
	dl_status.size = size;
	dl_status.recv = 0;
#if !FDL2 && SDRAM_INIT == 2
	// init RAM on demand
	if (addr - 0x80000000 < 64 << 20) {
		static int done = 0;
		if (!done && sdram_init()) {
			dl_send_ack(BSL_REP_OPERATION_FAILED);
			for (;;);
		}
		done = 1;
	}
#endif
	return BSL_REP_ACK;
}

static int data_midst(uint8_t *pkt) {
	unsigned len = READ16_BE(pkt + 2);
	unsigned remain = dl_status.size - dl_status.recv;
	uint32_t addr;
	uint8_t *src = pkt + 4;

	if (len > remain)
		return BSL_REP_DOWN_SIZE_ERROR;

	addr = dl_status.start + dl_status.recv;
	dl_status.recv += len;
	memcpy((uint8_t*)addr, src, len);
	return BSL_REP_ACK;
}

static int data_end(void) {
	uint32_t recv = dl_status.recv;
	uint32_t size = dl_status.size;

	if (size != recv)
		return BSL_REP_DOWN_EARLY_END;
	return BSL_REP_ACK;
}

static int data_exec(void) {
	typedef void (*entry_t)(void);
	uintptr_t start = dl_status.start;

	if (start == ~0u)
		return BSL_REP_INVALID_CMD;

	start += 0x200; // skip DHTB header
	((entry_t)start)();
	return BSL_REP_ACK;
}

static int set_baudrate(uint8_t *pkt) {
	unsigned len = READ16_BE(pkt + 2);
	uint32_t baudrate;

	if (len != 4)
		return BSL_REP_INVALID_CMD;

	baudrate = READ32_BE(pkt + 4);
	dl_channel->open(dl_channel, baudrate);
	return BSL_REP_ACK;
}

static int read_flash(uint8_t *pkt) {
	unsigned len = READ16_BE(pkt + 2);
	uint32_t addr = READ32_BE(pkt + 4);
	uint32_t size = READ32_BE(pkt + 8);
	uint32_t offs = -1;

	if ((len != 8 && len != 12) ||
			size >= MAX_PKT_PAYLOAD)
		return BSL_REP_INVALID_CMD;

	if (len == 12) offs = READ32_BE(pkt + 12);

#if WITH_NAND_DUMP
	if (addr == 0xf0000000u || addr == 0xf0000001u ||
	    addr == 0xe0000000u || addr == 0xe0000001u)
		return read_nand_dump(addr, (offs == ~0u) ? 0u : offs, size);
#endif

#if WITH_NAND_STAGEA
	if (addr == 0xf0000002u)
		return stagea_read_pages(offs, size, pkt);
#endif
	if (offs != ~0u) {
		// TODO
	}

	pkt = dl_send_buf();
	WRITE16_BE(pkt, BSL_REP_READ_FLASH);
	WRITE16_BE(pkt + 2, size);
	memcpy(pkt + 4, (void*)addr, size);
	dl_send_packet(pkt);
	return 0;
}

#if WITH_EFUSE
static int read_efuse(uint8_t *pkt) {
	unsigned len = READ16_BE(pkt + 2);
	unsigned i, n;

	if (len) return BSL_REP_INVALID_CMD;

	pkt = dl_send_buf();
	WRITE16_BE(pkt, BSL_REP_READ_FLASH);

	efuse_init();
	n = EFUSE_MAX;
	for (i = 0; i < n; i++)
		((uint32_t*)(pkt + 4))[i] = efuse_read(i, 0);
	efuse_off();

	WRITE16_BE(pkt + 2, n * 4);
	dl_send_packet(pkt);
	return 0;
}
#endif

void dl_main(void) {
	uint8_t *pkt;
#if 0
	static const char version[] = { "Spreadtrum Boot Block version 1.1" };
#else
#if FDL2
#define FDL_NAME "FDL2"
#else
#define FDL_NAME "FDL1"
#endif
	static char version[] = { "Custom " FDL_NAME ": CHIP ID = 0x00000000" };
	{
		uint32_t i = 25, t, a;
		for (t = chip_id; t; t <<= 4) {
			a = t >> 28;
			if (a >= 10) a += 'a' - '0' - 10;
			version[i++] = a + '0';
		}
	}
#endif

	dl_packet_init();
	dl_status.start = ~0;

#if FDL2
	pkt = dl_send_buf();
	WRITE16_BE(pkt, BSL_REP_LOG);
	WRITE16_BE(pkt + 2, sizeof(version));
	memcpy(pkt + 4, version, sizeof(version));
	dl_send_packet(pkt);

	dl_send_ack(BSL_REP_ACK);
#else
	for (;;) {
		int ch = dl_channel->getchar(dl_channel, 1);
		if (ch == HDLC_HEADER) break;
	}

	pkt = dl_send_buf();
	WRITE16_BE(pkt, BSL_REP_VER);
	WRITE16_BE(pkt + 2, sizeof(version));
	memcpy(pkt + 4, version, sizeof(version));
	dl_send_packet(pkt);
#endif

	for (;;) {
		pkt = dl_get_packet();
		int type = READ16_BE(pkt);
		int ret;
		switch (type) {
		case BSL_CMD_CONNECT:
			ret = BSL_REP_ACK;
			break;

		case BSL_CMD_START_DATA:
			ret = data_start(pkt);
			break;

		case BSL_CMD_MIDST_DATA:
			ret = data_midst(pkt);
			break;

		case BSL_CMD_END_DATA:
			ret = data_end();
			break;

		case BSL_CMD_EXEC_DATA:
			ret = data_exec();
			break;

		case BSL_CMD_CHANGE_BAUD:
			ret = set_baudrate(pkt);
			break;

		case BSL_CMD_READ_FLASH:
			ret = read_flash(pkt);
			break;

		case BSL_CMD_OFF_CHG:
			ret = BSL_REP_ACK;
			break;

#if WITH_EFUSE
		case 0x6566: // "ef"
			ret = read_efuse(pkt);
			break;
#endif

#if WITH_NAND_PROBE
		case 0x6e69: // "ni"
			ret = read_nand_id(pkt);
			break;
#endif

#if WITH_NAND_PROBE_V2
		case 0x6e32: // "n2"
			ret = read_nand_id_v2(pkt);
			break;
#endif

#if WITH_NAND_STAGEA
		case 0x6e33: // "n3"
			ret = read_nand_stagea(pkt);
			break;
#endif

#if WITH_NAND_STAGEA2
		case 0x6e34: // "n4"
			ret = read_nand_id_sweep(pkt);
			break;
		case 0x6e35: // "n5"
			ret = read_nand_dma_step(pkt);
			break;
#endif

#if WITH_NAND_SAFE_FLASH
		case 0x6e73: // "ns": status/info + ECC_EN=0 check
			ret = nand_safe_info(pkt);
			break;
		case 0x6e65: // "ne": guarded block erase + 64-page 0xFF read-back
			ret = nand_safe_erase_block(pkt);
			break;
		case 0x6e70: // "np": guarded 2112B page program + re-lock + read-back compare
			ret = nand_safe_prog_page(pkt);
			break;
		case 0x6e76: // "nv": fresh 64-page * 2112B hardware read-back CRC32 verify
			ret = nand_safe_verify_block(pkt);
			break;
#endif

		default:
			ret = BSL_REP_UNKNOWN_CMD;
		}
		if (ret > 0)
			dl_send_ack(ret);
	}
}

