#!/usr/bin/env python3
"""Safe SPI-NAND MMIRES Resource Flasher & Backup CLI for JioBharat V4 (JBV191M2).

Target Hardware:
  - SoC:        UNISOC UMS9117 (T107), CHIP_ID = 0x98180001
  - SPI-NAND:   Dosilicon DS35M1GA 128 MiB 1.8V (JEDEC 0xE5 0x21)
                2048 B main + 64 B OOB = 2112 B/page, 64 pages/block = 128 KiB/block
  - Transport:  USB VID=0x1782, PID=0x4D00 via libusb-1.0.dll (ctypes, stdlib only)
  - FDL1:       flasher/t117_fdl1_mod_safe.bin loaded to SRAM 0x6200 (zero sdram_init)

Strict Host Safety Boundaries:
  1. Immutable Backup Rule: NEVER creates, modifies, or deletes any file inside
     <BACKUP_DIR>.
  2. Strict Block Write Allowlist: Erase (0x6e65) and Page Program (0x6e70) are
     permitted ONLY on:
       - Block 981      : Unused 0xFF spare block (non-destructive hardware self-test)
       - Blocks 445..636: Unsigned 14_mmires_res_240x320 ("sres0001" UI theme/font/audio)
     All Secure-Boot-signed partitions, RF/IMEI NV partitions, FTL filesystems, and VBM
     blocks are unconditionally refused on the host in addition to FDL1 C guards.
  3. On-Die ECC (0xB0) Safety: Verifies DS35M1GA volatile Feature 0xB0 bit 4 (ECC_EN)
     is disabled (0) before every raw read, erase, program, and block CRC32 check.
  4. Atomic Block Protection (0xA0): Verifies Feature 0xA0 returns locked (0x38)
     after every erase and page program operation.
"""

from __future__ import annotations

import argparse
import ctypes
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
from typing import Any
import zlib

MOD_ROOT = Path(__file__).resolve().parents[1]
BACKUP_ROOT = Path(r"<BACKUP_DIR>")

if str(MOD_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(MOD_ROOT / "scripts"))

from bch12_clean_partitions import bch12_correct_subpage, bch12_encode_subpage  # noqa: E402

# Hardware & Geometry Constants
USB_VID = 0x1782
USB_PID = 0x4D00
FDL1_LOAD_ADDR = 0x00006200

NAND_PAGE_MAIN = 2048
NAND_PAGE_OOB = 64
NAND_PAGE_RAW = NAND_PAGE_MAIN + NAND_PAGE_OOB  # 2112 B (0x840)
NAND_BLK_PAGES = 64
NAND_BLK_MAIN = NAND_PAGE_MAIN * NAND_BLK_PAGES  # 131,072 B (128 KiB)
NAND_BLK_RAW = NAND_PAGE_RAW * NAND_BLK_PAGES    # 135,168 B

MMIRES_START_BLK = 445
MMIRES_END_BLK = 636  # inclusive (192 blocks = 24 MiB main)
MMIRES_BLK_COUNT = MMIRES_END_BLK - MMIRES_START_BLK + 1
MMIRES_MAIN_BYTES = MMIRES_BLK_COUNT * NAND_BLK_MAIN  # 25,165,824 B
MMIRES_RAW_BYTES = MMIRES_BLK_COUNT * NAND_BLK_RAW    # 25,952,256 B
SELFTEST_SPARE_BLK = 981

HOST_ALLOWED_WRITE_BLOCKS: frozenset[int] = frozenset(
    {SELFTEST_SPARE_BLK} | set(range(MMIRES_START_BLK, MMIRES_END_BLK + 1))
)

DS35M1GA_MFG = 0xE5
DS35M1GA_DEV = 0x21
PROT_LOCKED = 0x38
CONF_ECC_EN_BIT = 0x10

MAGIC_ERASE = 0x45524153  # "SARE" LE
MAGIC_PROG = 0x50524F47   # "PROG" LE
NDSF_ABI_VER = 0x00010001

# Spreadtrum BSL / HDLC Protocol Constants
HDLC_HEADER = 0x7E
HDLC_ESCAPE = 0x7D

BSL_CMD_CONNECT = 0x0000
BSL_CMD_START_DATA = 0x0001
BSL_CMD_MIDST_DATA = 0x0002
BSL_CMD_END_DATA = 0x0003
BSL_CMD_EXEC_DATA = 0x0004
BSL_CMD_READ_FLASH = 0x0006
BSL_CMD_CHECK_BAUD = 0x007E

BSL_REP_ACK = 0x0080
BSL_REP_VER = 0x0081
BSL_REP_INVALID_CMD = 0x0082
BSL_REP_UNKNOWN_CMD = 0x0083
BSL_REP_OPERATION_FAILED = 0x0084
BSL_REP_READ_FLASH = 0x0093
BSL_REP_LOG = 0x00FF

CMD_NAND_SAFE_INFO = 0x6E73    # "ns"
CMD_NAND_SAFE_ERASE = 0x6E65   # "ne"
CMD_NAND_SAFE_PROG = 0x6E70    # "np"
CMD_NAND_SAFE_VERIFY = 0x6E76  # "nv"

READ_MODE_RAW_2112 = 0xF0000001

# Default Paths (strictly inside MOD_ROOT for all writes)
DEFAULT_FDL1_BIN = MOD_ROOT / "flasher" / "t117_fdl1_mod_safe.bin"
DEFAULT_LOG_DIR = MOD_ROOT / "flasher" / "logs"
DEFAULT_BACKUP_DIR = MOD_ROOT / "backups"
DEFAULT_ECC0_RAW_BACKUP = DEFAULT_BACKUP_DIR / "14_mmires_raw2112_ecc0.bin"
DEFAULT_ECC0_CLEAN_BASE = MOD_ROOT / "clean_base" / "14_mmires_res_240x320_ecc0.bin"
DEFAULT_OFFLINE_CLEAN_BASE = MOD_ROOT / "clean_base" / "14_mmires_res_240x320.bin"
DEFAULT_MOD_MMIRES = MOD_ROOT / "build" / "mmires" / "14_mmires_res_240x320_mod.bin"
DEFAULT_CUSTOM_ASSETS = MOD_ROOT / "custom_assets"
DEFAULT_REPACK_SCRIPT = MOD_ROOT / "scripts" / "repack_mmires.py"

LIBUSB_CANDIDATES = [
    BACKUP_ROOT / "tools" / "custom_build" / "libusb-1.0.dll",
    BACKUP_ROOT / "tools" / "spd_dump64" / "libusb-1.0.dll",
]

# Precomputed stock MMIRES OOB constants:
# Stock MMIRES formats every 1024-byte subpage half-OOB as:
#   ff d4 40 ff + 21-byte UMS9117 BCH-12 parity + ff ff ff ff ff ff ff
SOOB_PREFIX = b"\xff\xd4\x40\xff"
SOOB_SUFFIX = b"\xff" * 7
FF_SUBPAGE_1024 = b"\xff" * 1024
FF_SUBPAGE_SOOB = SOOB_PREFIX + bch12_encode_subpage(FF_SUBPAGE_1024) + SOOB_SUFFIX
FF_PAGE_RAW_2112 = (FF_SUBPAGE_1024 * 2) + (FF_SUBPAGE_SOOB * 2)
ERASED_BLK_RAW_FF = b"\xff" * NAND_BLK_RAW
ERASED_BLK_CRC32 = zlib.crc32(ERASED_BLK_RAW_FF) & 0xFFFFFFFF


class FlasherError(RuntimeError):
    """Raised on any safety check, protocol, or hardware verification failure."""


def assert_safe_output_path(path: Path) -> Path:
    """Guarantee no file is ever written inside the immutable JioBharat_Backup folder."""
    resolved = path.resolve()
    backup_resolved = BACKUP_ROOT.resolve()
    if resolved == backup_resolved or backup_resolved in resolved.parents:
        raise FlasherError(f"SAFETY VIOLATION: Refusing to write inside immutable backup root: {resolved}")
    return resolved


def assert_host_write_allowed(blk: int) -> None:
    """Enforce strict host-level block write allowlist ({981} U {445..636})."""
    if blk not in HOST_ALLOWED_WRITE_BLOCKS:
        raise FlasherError(
            f"SAFETY VIOLATION: Host write allowlist strictly forbids block {blk} "
            f"(allowed: spare block {SELFTEST_SPARE_BLK} and MMIRES blocks {MMIRES_START_BLK}..{MMIRES_END_BLK})"
        )


def encode_mmires_page_raw2112(main_2048: bytes) -> bytes:
    """Encode a 2048-byte MMIRES page into 2112 bytes with exact stock UMS9117 BCH-12 OOB."""
    if len(main_2048) != NAND_PAGE_MAIN:
        raise ValueError(f"Expected 2048-byte main page, got {len(main_2048)}")
    if main_2048 == FF_SUBPAGE_1024 * 2:
        return FF_PAGE_RAW_2112
    s0 = main_2048[:1024]
    s1 = main_2048[1024:]
    oob0 = FF_SUBPAGE_SOOB if s0 == FF_SUBPAGE_1024 else (SOOB_PREFIX + bch12_encode_subpage(s0) + SOOB_SUFFIX)
    oob1 = FF_SUBPAGE_SOOB if s1 == FF_SUBPAGE_1024 else (SOOB_PREFIX + bch12_encode_subpage(s1) + SOOB_SUFFIX)
    return main_2048 + oob0 + oob1


def encode_mmires_image_blocks(main_image: bytes) -> list[tuple[int, bytes, int]]:
    """Encode a 24 MiB (25,165,824 B) MMIRES image into 192 raw (135,168 B) blocks + CRC32."""
    if len(main_image) != MMIRES_MAIN_BYTES:
        raise FlasherError(
            f"Invalid MMIRES image size: got {len(main_image):,} B, expected {MMIRES_MAIN_BYTES:,} B (24 MiB)"
        )
    if main_image[:8] != b"sres0001":
        raise FlasherError(f"Invalid MMIRES magic: expected b'sres0001', got {main_image[:8]!r}")

    ff_blk_main = b"\xff" * NAND_BLK_MAIN
    ff_blk_raw = FF_PAGE_RAW_2112 * NAND_BLK_PAGES
    ff_blk_crc = zlib.crc32(ff_blk_raw) & 0xFFFFFFFF

    blocks: list[tuple[int, bytes, int]] = []
    for idx in range(MMIRES_BLK_COUNT):
        phys_blk = MMIRES_START_BLK + idx
        blk_main = main_image[idx * NAND_BLK_MAIN : (idx + 1) * NAND_BLK_MAIN]
        if blk_main == ff_blk_main:
            blocks.append((phys_blk, ff_blk_raw, ff_blk_crc))
            continue
        pages = [
            encode_mmires_page_raw2112(blk_main[pg * NAND_PAGE_MAIN : (pg + 1) * NAND_PAGE_MAIN])
            for pg in range(NAND_BLK_PAGES)
        ]
        blk_raw = b"".join(pages)
        blk_crc = zlib.crc32(blk_raw) & 0xFFFFFFFF
        blocks.append((phys_blk, blk_raw, blk_crc))
    return blocks


# ---------------------------------------------------------------------------
# Spreadtrum BSL Checksums & HDLC Framing (exact match to spd_dump.c)
# ---------------------------------------------------------------------------

def spd_crc16(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def spd_checksum(data: bytes, final_mode: int) -> int:
    """Exact match to spd_dump.c spd_checksum(..., CHK_FIXZERO=1 / CHK_ORIG=2)."""
    crc = 0
    n = len(data)
    pos = 0
    while n > 1:
        crc += (data[pos + 1] << 8) | data[pos]
        pos += 2
        n -= 2
    if n:
        crc += data[pos]
    if final_mode:
        crc = (crc >> 16) + (crc & 0xFFFF)
        crc += crc >> 16
        crc = (~crc) & 0xFFFF
        if n < final_mode:
            crc = ((crc >> 8) | ((crc & 0xFF) << 8)) & 0xFFFF
    return crc


def hdlc_escape(raw: bytes) -> bytes:
    out = bytearray([HDLC_HEADER])
    for b in raw:
        if b in (HDLC_HEADER, HDLC_ESCAPE):
            out.append(HDLC_ESCAPE)
            out.append(b ^ 0x20)
        else:
            out.append(b)
    out.append(HDLC_HEADER)
    return bytes(out)


# ---------------------------------------------------------------------------
# ctypes libusb-1.0.dll Transport (exact match to libusb.h & spd_dump.c)
# ---------------------------------------------------------------------------

class _LibusbEndpointDescriptor(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8),
        ("bDescriptorType", ctypes.c_uint8),
        ("bEndpointAddress", ctypes.c_uint8),
        ("bmAttributes", ctypes.c_uint8),
        ("wMaxPacketSize", ctypes.c_uint16),
        ("bInterval", ctypes.c_uint8),
        ("bRefresh", ctypes.c_uint8),
        ("bSynchAddress", ctypes.c_uint8),
        ("extra", ctypes.POINTER(ctypes.c_uint8)),
        ("extra_length", ctypes.c_int),
    ]


class _LibusbInterfaceDescriptor(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8),
        ("bDescriptorType", ctypes.c_uint8),
        ("bInterfaceNumber", ctypes.c_uint8),
        ("bAlternateSetting", ctypes.c_uint8),
        ("bNumEndpoints", ctypes.c_uint8),
        ("bInterfaceClass", ctypes.c_uint8),
        ("bInterfaceSubClass", ctypes.c_uint8),
        ("bInterfaceProtocol", ctypes.c_uint8),
        ("iInterface", ctypes.c_uint8),
        ("endpoint", ctypes.POINTER(_LibusbEndpointDescriptor)),
        ("extra", ctypes.POINTER(ctypes.c_uint8)),
        ("extra_length", ctypes.c_int),
    ]


class _LibusbInterface(ctypes.Structure):
    _fields_ = [
        ("altsetting", ctypes.POINTER(_LibusbInterfaceDescriptor)),
        ("num_altsetting", ctypes.c_int),
    ]


class _LibusbConfigDescriptor(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8),
        ("bDescriptorType", ctypes.c_uint8),
        ("wTotalLength", ctypes.c_uint16),
        ("bNumInterfaces", ctypes.c_uint8),
        ("bConfigurationValue", ctypes.c_uint8),
        ("iConfiguration", ctypes.c_uint8),
        ("bmAttributes", ctypes.c_uint8),
        ("MaxPower", ctypes.c_uint8),
        ("interface", ctypes.POINTER(_LibusbInterface)),
        ("extra", ctypes.POINTER(ctypes.c_uint8)),
        ("extra_length", ctypes.c_int),
    ]


LIBUSB_ERROR_TIMEOUT = -7
LIBUSB_ERROR_NO_DEVICE = -4


class SpdUsbSession:
    """Direct libusb-1.0 BSL/HDLC USB session for UMS9117 BootROM and Custom FDL1."""

    def __init__(self, dll_path: Path | None = None, verbose: bool = False) -> None:
        self.verbose = verbose
        self.dll_path = dll_path or self._find_dll()
        self.dll = ctypes.WinDLL(str(self.dll_path))
        self._bind_prototypes()

        self.ctx = ctypes.c_void_p()
        rc = self.dll.libusb_init(ctypes.byref(self.ctx))
        if rc < 0:
            raise FlasherError(f"libusb_init failed: {self._err_name(rc)} ({rc})")

        self.handle: ctypes.c_void_p | None = None
        self.iface_num: int = 0
        self.endp_in: int = -1
        self.endp_out: int = -1
        self.endp_in_blk: int = 512
        self.endp_out_blk: int = 512
        self.use_crc16: bool = True
        self.rx_queue = bytearray()
        self.device_logs: list[str] = []
        self.fdl_version: str = ""

    @staticmethod
    def _find_dll() -> Path:
        for cand in LIBUSB_CANDIDATES:
            if cand.is_file():
                return cand
        raise FlasherError(f"libusb-1.0.dll not found in {LIBUSB_CANDIDATES}")

    def _bind_prototypes(self) -> None:
        d = self.dll
        d.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        d.libusb_init.restype = ctypes.c_int
        d.libusb_exit.argtypes = [ctypes.c_void_p]
        d.libusb_exit.restype = None
        d.libusb_error_name.argtypes = [ctypes.c_int]
        d.libusb_error_name.restype = ctypes.c_char_p

        d.libusb_open_device_with_vid_pid.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint16]
        d.libusb_open_device_with_vid_pid.restype = ctypes.c_void_p
        d.libusb_close.argtypes = [ctypes.c_void_p]
        d.libusb_close.restype = None
        d.libusb_get_device.argtypes = [ctypes.c_void_p]
        d.libusb_get_device.restype = ctypes.c_void_p

        d.libusb_get_config_descriptor.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint8,
            ctypes.POINTER(ctypes.POINTER(_LibusbConfigDescriptor)),
        ]
        d.libusb_get_config_descriptor.restype = ctypes.c_int
        d.libusb_free_config_descriptor.argtypes = [ctypes.POINTER(_LibusbConfigDescriptor)]
        d.libusb_free_config_descriptor.restype = None

        d.libusb_kernel_driver_active.argtypes = [ctypes.c_void_p, ctypes.c_int]
        d.libusb_kernel_driver_active.restype = ctypes.c_int
        d.libusb_detach_kernel_driver.argtypes = [ctypes.c_void_p, ctypes.c_int]
        d.libusb_detach_kernel_driver.restype = ctypes.c_int
        d.libusb_claim_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        d.libusb_claim_interface.restype = ctypes.c_int
        d.libusb_release_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        d.libusb_release_interface.restype = ctypes.c_int

        d.libusb_control_transfer.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint8,
            ctypes.c_uint8,
            ctypes.c_uint16,
            ctypes.c_uint16,
            ctypes.c_void_p,
            ctypes.c_uint16,
            ctypes.c_uint,
        ]
        d.libusb_control_transfer.restype = ctypes.c_int

        d.libusb_bulk_transfer.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint8,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
        ]
        d.libusb_bulk_transfer.restype = ctypes.c_int

    def _err_name(self, code: int) -> str:
        s = self.dll.libusb_error_name(code)
        return s.decode("ascii", errors="replace") if s else f"ERR_{code}"

    def close(self) -> None:
        if self.handle:
            try:
                self.dll.libusb_release_interface(self.handle, self.iface_num)
            except Exception:
                pass
            self.dll.libusb_close(self.handle)
            self.handle = None
        if self.ctx:
            self.dll.libusb_exit(self.ctx)
            self.ctx = ctypes.c_void_p()

    def __enter__(self) -> "SpdUsbSession":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def open_and_claim(self, wait_seconds: int = 180) -> None:
        tries = max(1, wait_seconds * 2)
        for i in range(tries):
            h = self.dll.libusb_open_device_with_vid_pid(self.ctx, USB_VID, USB_PID)
            if h:
                self.handle = ctypes.c_void_p(h)
                break
            if i == 0:
                print(
                    f"[USB] Waiting up to {wait_seconds}s for JioBharat V4 (VID=0x{USB_VID:04X} PID=0x{USB_PID:04X})...",
                    flush=True,
                )
            time.sleep(0.5)
        if not self.handle:
            raise FlasherError(f"Timed out after {wait_seconds}s waiting for USB device 1782:4D00")

        dev = self.dll.libusb_get_device(self.handle)
        if not dev:
            raise FlasherError("libusb_get_device returned NULL")

        cfg_ptr = ctypes.POINTER(_LibusbConfigDescriptor)()
        rc = self.dll.libusb_get_config_descriptor(dev, 0, ctypes.byref(cfg_ptr))
        if rc < 0:
            raise FlasherError(f"libusb_get_config_descriptor failed: {self._err_name(rc)}")

        try:
            cfg = cfg_ptr.contents
            claimed = False
            for k in range(cfg.bNumInterfaces):
                iface = cfg.interface[k]
                if iface.num_altsetting < 1:
                    continue
                alt = iface.altsetting[0]
                ep_in, ep_out = -1, -1
                ep_in_blk, ep_out_blk = 512, 512
                for j in range(alt.bNumEndpoints):
                    ep = alt.endpoint[j]
                    if (ep.bmAttributes & 0x03) == 2:  # Bulk
                        addr = int(ep.bEndpointAddress)
                        if addr & 0x80:
                            ep_in = addr
                            ep_in_blk = int(ep.wMaxPacketSize)
                        else:
                            ep_out = addr
                            ep_out_blk = int(ep.wMaxPacketSize)
                if ep_in >= 0 and ep_out >= 0:
                    inum = int(alt.bInterfaceNumber)
                    kd = self.dll.libusb_kernel_driver_active(self.handle, inum)
                    if kd > 0:
                        self.dll.libusb_detach_kernel_driver(self.handle, inum)
                    rc = self.dll.libusb_claim_interface(self.handle, inum)
                    if rc < 0:
                        raise FlasherError(f"libusb_claim_interface({inum}) failed: {self._err_name(rc)}")
                    self.iface_num = inum
                    self.endp_in = ep_in
                    self.endp_out = ep_out
                    self.endp_in_blk = ep_in_blk
                    self.endp_out_blk = ep_out_blk
                    claimed = True
                    break
            if not claimed:
                raise FlasherError("Could not locate bulk IN/OUT interface on 1782:4D00")
        finally:
            self.dll.libusb_free_config_descriptor(cfg_ptr)

        if self.verbose:
            print(
                f"[USB] Connected 1782:4D00 (iface={self.iface_num}, EP_IN=0x{self.endp_in:02X}/{self.endp_in_blk}, "
                f"EP_OUT=0x{self.endp_out:02X}/{self.endp_out_blk})",
                flush=True,
            )

    def _usb_write_raw(self, payload: bytes, timeout_ms: int = 3000) -> None:
        assert self.handle is not None
        buf = (ctypes.c_uint8 * len(payload)).from_buffer_copy(payload)
        transferred = ctypes.c_int(0)
        rc = self.dll.libusb_bulk_transfer(
            self.handle,
            self.endp_out,
            ctypes.cast(buf, ctypes.c_void_p),
            len(payload),
            ctypes.byref(transferred),
            timeout_ms,
        )
        if rc < 0:
            raise FlasherError(f"libusb_bulk_transfer(OUT) failed: {self._err_name(rc)}")
        if transferred.value != len(payload):
            raise FlasherError(f"Short USB bulk write: {transferred.value}/{len(payload)} B")
        # UMS9117 ZLP rule from spd_dump.c:408
        if self.endp_out_blk == 512 and (len(payload) % 512 == 0):
            dummy = ctypes.c_int(0)
            self.dll.libusb_bulk_transfer(self.handle, self.endp_out, None, 0, ctypes.byref(dummy), timeout_ms)

    def send_cmd(self, cmd_type: int, data: bytes = b"", timeout_ms: int = 3000) -> None:
        if cmd_type == BSL_CMD_CHECK_BAUD:
            n = max(1, len(data))
            self._usb_write_raw(bytes([HDLC_HEADER]) * n, timeout_ms=timeout_ms)
            return
        if len(data) > 0xFFFF:
            raise FlasherError(f"BSL payload too large: {len(data)}")
        header_body = struct.pack(">HH", cmd_type, len(data)) + data
        chk = spd_crc16(header_body) if self.use_crc16 else spd_checksum(header_body, 1)
        raw_frame = header_body + struct.pack(">H", chk)
        enc = hdlc_escape(raw_frame)
        self._usb_write_raw(enc, timeout_ms=timeout_ms)

    def _recv_one_frame(self, timeout_ms: int = 3000) -> tuple[int, bytes] | None:
        assert self.handle is not None
        esc = 0
        head_found = False
        plen = 6
        raw = bytearray()
        rx_buf = (ctypes.c_uint8 * 4096)()
        transferred = ctypes.c_int(0)

        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while True:
            if not self.rx_queue:
                rem_ms = max(20, int((deadline - time.monotonic()) * 1000))
                rc = self.dll.libusb_bulk_transfer(
                    self.handle,
                    self.endp_in,
                    ctypes.cast(rx_buf, ctypes.c_void_p),
                    4096,
                    ctypes.byref(transferred),
                    rem_ms,
                )
                if rc == LIBUSB_ERROR_TIMEOUT:
                    if not raw and not head_found:
                        return None
                    if time.monotonic() >= deadline:
                        return None
                    continue
                if rc == LIBUSB_ERROR_NO_DEVICE:
                    raise FlasherError("USB device disconnected during transfer")
                if rc < 0:
                    raise FlasherError(f"libusb_bulk_transfer(IN) failed: {self._err_name(rc)}")
                if transferred.value == 0:
                    if time.monotonic() >= deadline:
                        return None
                    continue
                self.rx_queue.extend(bytes(rx_buf[: transferred.value]))

            a = self.rx_queue.pop(0)
            if esc and a not in (HDLC_HEADER ^ 0x20, HDLC_ESCAPE ^ 0x20):
                raise FlasherError(f"Invalid HDLC escaped byte: 0x{a:02X}")
            if a == HDLC_HEADER:
                if not head_found:
                    head_found = True
                elif len(raw) == 0:
                    continue
                elif len(raw) < plen:
                    raise FlasherError(f"Truncated HDLC frame ({len(raw)} < {plen})")
                else:
                    break
            elif a == HDLC_ESCAPE:
                esc = 0x20
            else:
                if not head_found:
                    continue
                if len(raw) >= plen:
                    raise FlasherError(f"Oversized HDLC frame (> {plen})")
                raw.append(a ^ esc)
                esc = 0
                if len(raw) == 4:
                    plen = struct.unpack_from(">H", raw, 2)[0] + 6

        exp_chk = spd_crc16(bytes(raw[:-2])) if self.use_crc16 else spd_checksum(bytes(raw[:-2]), 2)
        got_chk = struct.unpack_from(">H", raw, len(raw) - 2)[0]
        if got_chk != exp_chk:
            raise FlasherError(f"BSL checksum mismatch: got 0x{got_chk:04X}, expected 0x{exp_chk:04X}")

        rep_type, payload_len = struct.unpack_from(">HH", raw, 0)
        payload = bytes(raw[4 : 4 + payload_len])
        return rep_type, payload

    def recv_resp(self, timeout_ms: int = 5000) -> tuple[int, bytes] | None:
        while True:
            frame = self._recv_one_frame(timeout_ms=timeout_ms)
            if frame is None:
                return None
            rep_type, payload = frame
            if rep_type == BSL_REP_LOG:
                msg = payload.decode("latin1", errors="replace").rstrip("\x00\r\n ")
                self.device_logs.append(msg)
                if self.verbose:
                    print(f"[FDL1] {msg}", flush=True)
                continue
            return rep_type, payload

    def send_and_expect_ack(self, cmd_type: int, data: bytes = b"", timeout_ms: int = 5000) -> None:
        self.send_cmd(cmd_type, data, timeout_ms=timeout_ms)
        resp = self.recv_resp(timeout_ms=timeout_ms)
        if resp is None:
            raise FlasherError(f"Timeout waiting for ACK to cmd 0x{cmd_type:04X}")
        rep_type, _ = resp
        if rep_type != BSL_REP_ACK:
            raise FlasherError(f"Unexpected response to cmd 0x{cmd_type:04X}: 0x{rep_type:04X}")

    def bootstrap_safe_fdl1(self, fdl1_path: Path, wait_seconds: int = 180) -> None:
        """Connect to BootROM (uploading safe FDL1 to 0x6200) or attach to active Custom FDL1."""
        fdl_bytes = fdl1_path.read_bytes()
        if fdl_bytes[:4] != b"DHTB":
            raise FlasherError(f"FDL1 binary missing DHTB magic: {fdl1_path}")

        self.open_and_claim(wait_seconds=wait_seconds)
        assert self.handle is not None

        # Probe 1: Check raw reply without assuming CRC16 vs fastchk16 and WITHOUT sending EP0
        # SET_CONTROL_LINE_STATE first (because upstream usbio.c resets EP5/EP6 DMA on 0x21/34).
        # Drain any stale bytes first.
        def _recv_raw_frame(timeout_ms: int) -> tuple[int, bytes, bool, bool] | None:
            buf = (ctypes.c_ubyte * 4096)()
            tr = ctypes.c_int(0)
            deadline = time.monotonic() + timeout_ms / 1000.0
            raw = bytearray()
            head_found = False
            esc = 0
            plen = 6
            while True:
                if not self.rx_queue:
                    rem = max(20, int((deadline - time.monotonic()) * 1000))
                    rc_rx = self.dll.libusb_bulk_transfer(
                        self.handle,
                        self.endp_in,
                        ctypes.cast(buf, ctypes.c_void_p),
                        4096,
                        ctypes.byref(tr),
                        rem,
                    )
                    if rc_rx == LIBUSB_ERROR_TIMEOUT:
                        return None
                    if rc_rx == LIBUSB_ERROR_NO_DEVICE:
                        raise FlasherError("USB device disconnected during transfer")
                    if rc_rx < 0 or tr.value == 0:
                        if time.monotonic() >= deadline:
                            return None
                        continue
                    self.rx_queue.extend(bytes(buf[: tr.value]))
                a = self.rx_queue.pop(0)
                if a == HDLC_HEADER:
                    if not head_found:
                        head_found = True
                    elif not raw:
                        continue
                    elif len(raw) >= plen:
                        break
                    else:
                        raw.clear()
                        continue
                elif a == HDLC_ESCAPE:
                    esc = 0x20
                else:
                    if not head_found:
                        continue
                    raw.append(a ^ esc)
                    esc = 0
                    if len(raw) == 4:
                        plen = struct.unpack_from(">H", raw, 2)[0] + 6
            if len(raw) < 6:
                return None
            rep_type, payload_len = struct.unpack_from(">HH", raw, 0)
            payload = bytes(raw[4 : 4 + payload_len])
            got_chk = struct.unpack_from(">H", raw, len(raw) - 2)[0]
            ok_crc16 = (got_chk == spd_crc16(bytes(raw[:-2])))
            ok_fast = (got_chk == spd_checksum(bytes(raw[:-2]), 2))
            return rep_type, payload, ok_crc16, ok_fast

        self.rx_queue.clear()
        while _recv_raw_frame(80) is not None:
            pass

        got_bootrom_in_cmd_mode = False
        rom_ver = ""
        # Send raw 0x7E first (safe for both fresh BootROM and active FDL1)
        self.use_crc16 = False
        self.send_cmd(BSL_CMD_CONNECT, timeout_ms=500)
        p1 = _recv_raw_frame(600)
        if p1 is not None:
            rep_type, payload, ok_crc16, ok_fast = p1
            if ok_fast and rep_type == BSL_REP_ACK:
                self.fdl_version = "Custom FDL1 (already active in SRAM)"
                print("[FDL1] Attached to already-running Custom FDL1 session in SRAM.", flush=True)
                return
            if ok_fast and rep_type == BSL_REP_VER:
                self.fdl_version = payload.decode("latin1", errors="replace").rstrip("\x00")
                print(f"[FDL1] Attached to Custom FDL1 in SRAM: {self.fdl_version!r}", flush=True)
                self.send_and_expect_ack(BSL_CMD_CONNECT)
                return
            if ok_crc16 and rep_type in (BSL_REP_ACK, BSL_REP_VER, 0x0084, 0x008B):
                got_bootrom_in_cmd_mode = True
                if rep_type == BSL_REP_VER:
                    rom_ver = payload.decode("latin1", errors="replace").rstrip("\x00")

        # Drain any trailing reply packets from Probe 1
        while _recv_raw_frame(100) is not None:
            pass
        self.rx_queue.clear()

        # Probe 2: Fresh BootROM connection (CRC16)
        self.use_crc16 = True
        if not got_bootrom_in_cmd_mode:
            rc = self.dll.libusb_control_transfer(self.handle, 0x21, 34, 0x0601, 0, None, 0, 1000)
            if rc < 0:
                raise FlasherError(f"libusb_control_transfer(SET_CONTROL_LINE_STATE) failed: {self._err_name(rc)}")
            self.send_cmd(BSL_CMD_CHECK_BAUD, b"\x7e")
            resp = self.recv_resp(timeout_ms=1000)
            if resp is None:
                # Fallback: BootROM may already be past CHECK_BAUD
                self.send_cmd(BSL_CMD_CONNECT, b"")
                resp = self.recv_resp(timeout_ms=1000)
            if resp is None:
                raise FlasherError("No response from BootROM or FDL1 on 1782:4D00")
            rep_type, ver_payload = resp
            if rep_type == BSL_REP_VER:
                rom_ver = ver_payload.decode("latin1", errors="replace").rstrip("\x00")
            elif rep_type not in (BSL_REP_ACK, 0x0084, 0x008B):
                raise FlasherError(f"Expected BSL_REP_VER from BootROM, got 0x{rep_type:04X}")

        print(f"[ROM] BootROM handshake OK: {rom_ver or 'BootROM active'!r}", flush=True)

        self.send_and_expect_ack(BSL_CMD_CONNECT)

        # Upload t117_fdl1_mod_safe.bin to SRAM 0x6200 in 528-byte chunks (exact spd_dump.c default)
        start_hdr = struct.pack(">II", FDL1_LOAD_ADDR, len(fdl_bytes))
        self.send_and_expect_ack(BSL_CMD_START_DATA, start_hdr)
        step = 528
        for off in range(0, len(fdl_bytes), step):
            self.send_and_expect_ack(BSL_CMD_MIDST_DATA, fdl_bytes[off : off + step])
        self.send_and_expect_ack(BSL_CMD_END_DATA)
        self.send_and_expect_ack(BSL_CMD_EXEC_DATA)

        # Switch from BootROM CRC16 to FDL1 fastchk16 checksum
        self.use_crc16 = False
        self.rx_queue.clear()
        ver_resp = None
        for _ in range(10):
            self.send_cmd(BSL_CMD_CHECK_BAUD, b"\x7e" * 4)
            ver_resp = self.recv_resp(timeout_ms=1000)
            if ver_resp is not None:
                break
        if ver_resp is None or ver_resp[0] != BSL_REP_VER:
            raise FlasherError(f"FDL1 did not send BSL_REP_VER after EXEC_DATA: {ver_resp}")

        self.fdl_version = ver_resp[1].decode("latin1", errors="replace").rstrip("\x00")
        print(f"[FDL1] Started in SRAM: {self.fdl_version!r}", flush=True)
        if "0x98180001" not in self.fdl_version.lower():
            raise FlasherError(f"Unexpected SoC CHIP ID in FDL1 banner: {self.fdl_version!r}")

        self.send_and_expect_ack(BSL_CMD_CONNECT)

    # --- Custom Safe SPI-NAND FDL1 Commands ---

    def query_nand_info(self) -> dict[str, Any]:
        self.send_cmd(CMD_NAND_SAFE_INFO)
        resp = self.recv_resp(timeout_ms=5000)
        if resp is None or resp[0] != BSL_REP_READ_FLASH or len(resp[1]) != 32:
            raise FlasherError(f"CMD_NAND_SAFE_INFO failed: {resp}")
        b = resp[1]
        magic = b[:4]
        abi, = struct.unpack_from("<I", b, 4)
        mfg, dev, a0, b0, b0_before, c0, ecc_off_ok, chip_ok = b[8:16]
        hard_rsts, retries, write_ops, denied_ops = struct.unpack_from("<4I", b, 16)
        info = {
            "magic": magic.decode("ascii", errors="replace"),
            "abi": f"0x{abi:08X}",
            "jedec_id": f"0x{mfg:02X} 0x{dev:02X}",
            "mfg": mfg,
            "dev": dev,
            "a0_prot": f"0x{a0:02X}",
            "a0_raw": a0,
            "b0_conf": f"0x{b0:02X}",
            "b0_raw": b0,
            "b0_before": f"0x{b0_before:02X}",
            "c0_stat": f"0x{c0:02X}",
            "c0_raw": c0,
            "ecc_off_ok": bool(ecc_off_ok),
            "chip_ok": bool(chip_ok),
            "hard_rsts": hard_rsts,
            "retries": retries,
            "write_ops": write_ops,
            "denied_ops": denied_ops,
        }
        if magic != b"NDSF" or abi != NDSF_ABI_VER:
            raise FlasherError(f"Invalid NDSF ABI response: {info}")
        if mfg != DS35M1GA_MFG or dev != DS35M1GA_DEV or not chip_ok:
            raise FlasherError(f"Unexpected SPI-NAND JEDEC ID (expected 0xE5 0x21 DS35M1GA): {info}")
        if (b0 & CONF_ECC_EN_BIT) != 0 or not ecc_off_ok:
            raise FlasherError(f"DS35M1GA volatile on-die ECC (0xB0 bit 4) is NOT disabled: {info}")
        if a0 != PROT_LOCKED:
            raise FlasherError(f"DS35M1GA block protection 0xA0 is not locked (0x38): {info}")
        return info

    def verify_block_hw(self, blk: int) -> dict[str, Any]:
        self.send_cmd(CMD_NAND_SAFE_VERIFY, struct.pack("<I", blk), timeout_ms=10000)
        resp = self.recv_resp(timeout_ms=10000)
        if resp is None or resp[0] != BSL_REP_READ_FLASH or len(resp[1]) != 20:
            raise FlasherError(f"CMD_NAND_SAFE_VERIFY(blk={blk}) failed: {resp}")
        b = resp[1]
        r_blk, crc32, ff_pages = struct.unpack_from("<3I", b, 0)
        a0, b0, c0, ok = b[12:16]
        read_errs, = struct.unpack_from("<I", b, 16)
        if r_blk != blk or not ok or read_errs != 0 or (b0 & CONF_ECC_EN_BIT) != 0:
            raise FlasherError(
                f"Hardware verify error on block {blk}: ok={ok} errs={read_errs} a0=0x{a0:02X} b0=0x{b0:02X}"
            )
        if a0 != PROT_LOCKED:
            raise FlasherError(f"Block {blk} verify saw unlocked 0xA0=0x{a0:02X} (expected 0x38)")
        return {
            "blk": r_blk,
            "crc32": crc32,
            "ff_pages": ff_pages,
            "a0": a0,
            "b0": b0,
            "c0": c0,
            "read_errs": read_errs,
        }

    def erase_block_hw(self, blk: int) -> dict[str, Any]:
        assert_host_write_allowed(blk)
        payload = struct.pack("<II", blk, MAGIC_ERASE)
        self.send_cmd(CMD_NAND_SAFE_ERASE, payload, timeout_ms=10000)
        resp = self.recv_resp(timeout_ms=10000)
        if resp is None or resp[0] != BSL_REP_READ_FLASH or len(resp[1]) != 16:
            raise FlasherError(f"CMD_NAND_SAFE_ERASE(blk={blk}) failed: {resp}")
        b = resp[1]
        ok, c0, a0_end, b0_now = b[0:4]
        bad_pg, bad_off, r_blk = struct.unpack_from("<3I", b, 4)
        res = {
            "blk": r_blk,
            "ok": bool(ok),
            "c0": f"0x{c0:02X}",
            "a0_end": f"0x{a0_end:02X}",
            "b0_now": f"0x{b0_now:02X}",
            "bad_pg": bad_pg,
            "bad_off": bad_off,
        }
        if r_blk != blk or not ok or a0_end != PROT_LOCKED or (b0_now & CONF_ECC_EN_BIT) != 0:
            raise FlasherError(f"Block {blk} erase/relock/0xFF-verify failed: {res}")
        return res

    def prog_page_hw(self, abs_page: int, raw_2112: bytes) -> dict[str, Any]:
        if len(raw_2112) != NAND_PAGE_RAW:
            raise FlasherError(f"prog_page_hw expects 2112 B, got {len(raw_2112)}")
        blk = abs_page // NAND_BLK_PAGES
        assert_host_write_allowed(blk)
        payload = struct.pack("<II", abs_page, MAGIC_PROG) + raw_2112
        self.send_cmd(CMD_NAND_SAFE_PROG, payload, timeout_ms=10000)
        resp = self.recv_resp(timeout_ms=10000)
        if resp is None or resp[0] != BSL_REP_READ_FLASH or len(resp[1]) != 16:
            raise FlasherError(f"CMD_NAND_SAFE_PROG(page={abs_page}) failed: {resp}")
        b = resp[1]
        ok, c0, a0_end, b0_now = b[0:4]
        mismatches, first_mm, r_page = struct.unpack_from("<3I", b, 4)
        res = {
            "page": r_page,
            "ok": bool(ok),
            "c0": f"0x{c0:02X}",
            "a0_end": f"0x{a0_end:02X}",
            "b0_now": f"0x{b0_now:02X}",
            "mismatches": mismatches,
            "first_mm": first_mm,
        }
        if r_page != abs_page or not ok or mismatches != 0 or a0_end != PROT_LOCKED or (b0_now & CONF_ECC_EN_BIT) != 0:
            raise FlasherError(f"Page {abs_page} (blk {blk}) program/relock/readback failed: {res}")
        return res

    def read_raw_page(self, abs_page: int) -> bytes:
        offs = abs_page * NAND_PAGE_RAW
        req = struct.pack(">III", READ_MODE_RAW_2112, NAND_PAGE_RAW, offs)
        self.send_cmd(BSL_CMD_READ_FLASH, req, timeout_ms=5000)
        resp = self.recv_resp(timeout_ms=5000)
        if resp is None or resp[0] != BSL_REP_READ_FLASH or len(resp[1]) != NAND_PAGE_RAW:
            raise FlasherError(f"BSL_CMD_READ_FLASH(page={abs_page}) failed: {resp}")
        return resp[1]


# ---------------------------------------------------------------------------
# High-Level Workflows
# ---------------------------------------------------------------------------

def write_session_log(action: str, summary: dict[str, Any]) -> Path:
    assert_safe_output_path(DEFAULT_LOG_DIR)
    DEFAULT_LOG_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = assert_safe_output_path(DEFAULT_LOG_DIR / f"flasher_{action}_{ts}.json")
    payload = {
        "timestamp_utc": ts,
        "action": action,
        **summary,
    }
    log_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return log_path


def run_self_test(sess: SpdUsbSession, force_spare: bool = False) -> dict[str, Any]:
    info = sess.query_nand_info()
    print(
        f"[INFO] Chip={info['jedec_id']} (DS35M1GA) | A0={info['a0_prot']} (locked) | "
        f"B0={info['b0_before']}->{info['b0_conf']} (ECC_EN=0)",
        flush=True,
    )

    pre = sess.verify_block_hw(SELFTEST_SPARE_BLK)
    print(
        f"[TEST] Block {SELFTEST_SPARE_BLK} pre-check: ff_pages={pre['ff_pages']}/64 crc32=0x{pre['crc32']:08X}",
        flush=True,
    )
    if (pre["ff_pages"] != NAND_BLK_PAGES or pre["crc32"] != ERASED_BLK_CRC32) and not force_spare:
        raise FlasherError(
            f"Spare block {SELFTEST_SPARE_BLK} is not 100% 0xFF (ff_pages={pre['ff_pages']}/64). "
            f"Pass --force-spare-981 only if recovering an interrupted self-test."
        )

    # 1. Erase Block 981 + 64-page 0xFF read-back verify
    sess.erase_block_hw(SELFTEST_SPARE_BLK)
    print(f"[TEST] Block {SELFTEST_SPARE_BLK} erase + 64-page 0xFF read-back + A0=0x38 relock OK.", flush=True)

    # 2. Program 1 deterministic BCH-12 test page + FDL1 & host read-back verify
    test_page_idx = SELFTEST_SPARE_BLK * NAND_BLK_PAGES
    pattern_2048 = bytes(((i * 73 + 0x5A) & 0xFF) for i in range(1024)) + (b"JBV4_SAFE_SELFTEST_OK!" * 46)[:1024]
    pattern_2048 = pattern_2048.ljust(2048, b"\xA5")
    raw_test_2112 = encode_mmires_page_raw2112(pattern_2048)

    sess.prog_page_hw(test_page_idx, raw_test_2112)
    host_readback = sess.read_raw_page(test_page_idx)
    if host_readback != raw_test_2112:
        raise FlasherError("Host read-back of self-test page did not match programmed 2112 bytes!")
    print(
        f"[TEST] Page {test_page_idx} program + hardware & host 2112-byte read-back + A0=0x38 relock OK.",
        flush=True,
    )

    # 3. Restore Block 981 to 100% 0xFF and verify full-block CRC32
    sess.erase_block_hw(SELFTEST_SPARE_BLK)
    post = sess.verify_block_hw(SELFTEST_SPARE_BLK)
    if post["ff_pages"] != NAND_BLK_PAGES or post["crc32"] != ERASED_BLK_CRC32:
        raise FlasherError(f"Post-restore check failed on block {SELFTEST_SPARE_BLK}: {post}")
    post_info = sess.query_nand_info()
    print(
        f"[PASS] Self-test PASSED! Block {SELFTEST_SPARE_BLK} restored to 100% 0xFF "
        f"(CRC32=0x{post['crc32']:08X}, A0={post_info['a0_prot']}).",
        flush=True,
    )
    return {"pre": pre, "post": post, "info": post_info}


def run_refresh_clean_base(sess: SpdUsbSession, rebuild_mod: bool = True) -> dict[str, Any]:
    info = sess.query_nand_info()
    print(
        f"[DUMP] Reading live MMIRES Blocks {MMIRES_START_BLK}..{MMIRES_END_BLK} "
        f"({MMIRES_BLK_COUNT} blocks, {MMIRES_RAW_BYTES:,} B) with ECC_EN=0...",
        flush=True,
    )

    start_page = MMIRES_START_BLK * NAND_BLK_PAGES
    total_pages = MMIRES_BLK_COUNT * NAND_BLK_PAGES
    raw_chunks: list[bytes] = []
    clean_chunks: list[bytes] = []
    corrected_subpages = 0
    corrected_bits = 0
    uncorrectable_subpages = 0
    t0 = time.monotonic()

    for idx in range(total_pages):
        abs_pg = start_page + idx
        raw_pg = sess.read_raw_page(abs_pg)
        raw_chunks.append(raw_pg)

        main = raw_pg[:NAND_PAGE_MAIN]
        oob = raw_pg[NAND_PAGE_MAIN:]
        for s in (0, 1):
            sub_data = main[s * 1024 : (s + 1) * 1024]
            sub_oob = oob[s * 32 : (s + 1) * 32]
            if sub_data == FF_SUBPAGE_1024 and sub_oob == b"\xff" * 32:
                clean_chunks.append(sub_data)
                continue
            corr, d_flips, e_flips, uncorr = bch12_correct_subpage(sub_data, sub_oob[4:25])
            if uncorr:
                uncorrectable_subpages += 1
            elif d_flips or e_flips:
                corrected_subpages += 1
                corrected_bits += d_flips + e_flips
            clean_chunks.append(corr)

        if ((idx + 1) % 1024 == 0) or (idx + 1 == total_pages):
            elapsed = time.monotonic() - t0
            pct = (idx + 1) * 100.0 / total_pages
            print(
                f"  [{pct:5.1f}%] {idx + 1}/{total_pages} pages ({elapsed:.1f}s) | "
                f"BCH corrected={corrected_subpages} uncorrectable={uncorrectable_subpages}",
                flush=True,
            )

    if uncorrectable_subpages != 0:
        raise FlasherError(
            f"Aborting: live ECC_EN=0 MMIRES dump had {uncorrectable_subpages} uncorrectable BCH-12 subpages!"
        )

    raw_bytes = b"".join(raw_chunks)
    clean_bytes = b"".join(clean_chunks)
    if clean_bytes[:8] != b"sres0001" or len(clean_bytes) != MMIRES_MAIN_BYTES:
        raise FlasherError("Live clean MMIRES dump failed sres0001 header/size check!")

    assert_safe_output_path(DEFAULT_BACKUP_DIR).mkdir(parents=True, exist_ok=True)
    raw_out = assert_safe_output_path(DEFAULT_ECC0_RAW_BACKUP)
    if not raw_out.exists():
        raw_out.write_bytes(raw_bytes)
        print(f"[SAVE] Saved golden stock ECC_EN=0 raw MMIRES backup -> {raw_out}", flush=True)
    else:
        snap_out = assert_safe_output_path(DEFAULT_BACKUP_DIR / "14_mmires_raw2112_ecc0_latest.bin")
        snap_out.write_bytes(raw_bytes)
        print(f"[SAVE] Preserved existing golden raw backup; saved latest snapshot -> {snap_out}", flush=True)

    clean_out = assert_safe_output_path(DEFAULT_ECC0_CLEAN_BASE)
    clean_out.parent.mkdir(parents=True, exist_ok=True)
    if not clean_out.exists():
        clean_out.write_bytes(clean_bytes)
        print(f"[SAVE] Saved clean ECC_EN=0 stock MMIRES base -> {clean_out}", flush=True)
    else:
        print(f"[SAVE] Preserved existing stock ECC_EN=0 clean base at {clean_out}", flush=True)

    clean_sha = hashlib.sha256(clean_out.read_bytes()).hexdigest()
    rebuilt_mod_sha = ""
    if rebuild_mod:
        mod_out = assert_safe_output_path(DEFAULT_MOD_MMIRES)
        print("[BUILD] Rebuilding 14_mmires_res_240x320_mod.bin from verified ECC_EN=0 stock base...", flush=True)
        cmd = [
            sys.executable,
            str(DEFAULT_REPACK_SCRIPT),
            "--base",
            str(clean_out),
            "--assets",
            str(DEFAULT_CUSTOM_ASSETS),
            "--out",
            str(mod_out),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise FlasherError(f"repack_mmires.py failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}")
        rebuilt_mod_sha = hashlib.sha256(mod_out.read_bytes()).hexdigest()
        print(f"[BUILD] Rebuilt {mod_out} (SHA-256: {rebuilt_mod_sha})", flush=True)

    return {
        "nand_info": info,
        "pages_read": total_pages,
        "corrected_subpages": corrected_subpages,
        "corrected_bits": corrected_bits,
        "uncorrectable_subpages": uncorrectable_subpages,
        "clean_base_path": str(clean_out),
        "clean_base_sha256": clean_sha,
        "rebuilt_mod_sha256": rebuilt_mod_sha,
    }


def flash_encoded_mmires_blocks(
    sess: SpdUsbSession,
    encoded_blocks: list[tuple[int, bytes, int]],
    label: str,
) -> dict[str, Any]:
    info = sess.query_nand_info()
    print(
        f"[{label}] Scanning live hardware CRC32 across MMIRES Blocks {MMIRES_START_BLK}..{MMIRES_END_BLK}...",
        flush=True,
    )
    to_write: list[tuple[int, bytes, int, int]] = []
    unchanged = 0
    for phys_blk, blk_raw, target_crc in encoded_blocks:
        assert_host_write_allowed(phys_blk)
        hw = sess.verify_block_hw(phys_blk)
        if hw["crc32"] == target_crc:
            unchanged += 1
        else:
            to_write.append((phys_blk, blk_raw, target_crc, hw["crc32"]))

    print(
        f"[{label}] Differential scan complete: {len(to_write)} block(s) to update, "
        f"{unchanged} block(s) already identical (skipped).",
        flush=True,
    )

    flashed_blocks: list[int] = []
    t0 = time.monotonic()
    for idx, (phys_blk, blk_raw, target_crc, old_crc) in enumerate(to_write, start=1):
        assert_host_write_allowed(phys_blk)
        ok_blk = False
        last_err = ""
        for attempt in range(1, 3):
            try:
                sess.erase_block_hw(phys_blk)
                base_pg = phys_blk * NAND_BLK_PAGES
                for pg in range(NAND_BLK_PAGES):
                    pg_raw = blk_raw[pg * NAND_PAGE_RAW : (pg + 1) * NAND_PAGE_RAW]
                    # Skip programming all-0xFF pages if any exist; note stock MMIRES OOB is non-0xFF
                    if pg_raw == b"\xff" * NAND_PAGE_RAW:
                        continue
                    sess.prog_page_hw(base_pg + pg, pg_raw)
                chk = sess.verify_block_hw(phys_blk)
                if chk["crc32"] != target_crc:
                    raise FlasherError(
                        f"Post-write block CRC32 mismatch on blk {phys_blk}: "
                        f"got 0x{chk['crc32']:08X}, expected 0x{target_crc:08X}"
                    )
                ok_blk = True
                break
            except FlasherError as exc:
                last_err = str(exc)
                print(f"  [WARN] Block {phys_blk} attempt {attempt}/2 error: {last_err}", flush=True)
        if not ok_blk:
            raise FlasherError(f"Failed to program/verify MMIRES block {phys_blk} after 2 attempts: {last_err}")

        flashed_blocks.append(phys_blk)
        elapsed = time.monotonic() - t0
        print(
            f"  [{idx}/{len(to_write)}] Block {phys_blk} OK "
            f"(0x{old_crc:08X} -> 0x{target_crc:08X}, A0=0x38 verified, {elapsed:.1f}s)",
            flush=True,
        )

    final_info = sess.query_nand_info()
    print(
        f"[PASS] {label} complete! Updated {len(flashed_blocks)} block(s), skipped {unchanged} identical block(s). "
        f"Final A0={final_info['a0_prot']} (locked), B0={final_info['b0_conf']} (ECC_EN=0).",
        flush=True,
    )
    return {
        "initial_info": info,
        "final_info": final_info,
        "blocks_updated": len(flashed_blocks),
        "blocks_skipped": unchanged,
        "updated_block_list": flashed_blocks,
    }


def dry_run_diff_report(target_path: Path, ref_path: Path, label: str) -> int:
    if not target_path.is_file():
        raise FlasherError(f"Target MMIRES image not found: {target_path}")
    if not ref_path.is_file():
        raise FlasherError(f"Reference MMIRES image not found: {ref_path}")
    target_bytes = target_path.read_bytes()
    ref_bytes = ref_path.read_bytes()
    t_blocks = encode_mmires_image_blocks(target_bytes)
    r_blocks = encode_mmires_image_blocks(ref_bytes)

    changed = [t[0] for t, r in zip(t_blocks, r_blocks) if t[2] != r[2]]
    unchanged = MMIRES_BLK_COUNT - len(changed)
    print(f"[DRY-RUN] {label}")
    print(f"  Target image   : {target_path} ({len(target_bytes):,} B, SHA-256 {hashlib.sha256(target_bytes).hexdigest()})")
    print(f"  Reference base : {ref_path} ({len(ref_bytes):,} B)")
    print(f"  Allowed blocks : MMIRES {MMIRES_START_BLK}..{MMIRES_END_BLK} ({MMIRES_BLK_COUNT} x 128 KiB)")
    print(f"  Blocks changed : {len(changed)} / {MMIRES_BLK_COUNT} ({changed[:10]}{'...' if len(changed) > 10 else ''})")
    print(f"  Blocks skipped : {unchanged} / {MMIRES_BLK_COUNT} (byte-for-byte identical incl. BCH-12 OOB)")
    print("  Hardware state : NO USB transfers and NO flash writes performed (--dry-run).")
    return 0


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="jiobharat_flasher.py",
        description=(
            "Safe SPI-NAND MMIRES theme/resource flasher and ECC_EN=0 backup CLI for JioBharat V4 (JBV191M2). "
            "Strictly restricted to spare self-test block 981 and unsigned MMIRES blocks 445..636."
        ),
    )
    p.add_argument("--fdl1", type=Path, default=DEFAULT_FDL1_BIN, help="Path to t117_fdl1_mod_safe.bin")
    p.add_argument("--wait", type=int, default=180, help="Seconds to wait for 1782:4D00 USB connection")
    p.add_argument("--verbose", action="store_true", help="Print verbose USB and FDL1 log messages")

    sub = p.add_subparsers(dest="subcmd", required=True)

    sub.add_parser("info", help="Connect safe FDL1 and query JEDEC ID, A0 protection, and B0 ECC_EN=0 status")

    p_st = sub.add_parser(
        "self-test",
        help="Run non-destructive erase/program/readback/restore self-test on unused spare block 981",
    )
    p_st.add_argument("--force-spare-981", action="store_true", help="Recover spare block 981 if prior test aborted")

    p_ref = sub.add_parser(
        "refresh-clean-base",
        help="Dump MMIRES blocks 445..636 live with ECC_EN=0 and rebuild 14_mmires_res_240x320_mod.bin",
    )
    p_ref.add_argument("--no-rebuild", action="store_true", help="Only dump clean base without running repack_mmires.py")

    p_fm = sub.add_parser(
        "flash-mmires-only",
        help="Differentially flash and read-back verify custom MMIRES pack (Blocks 445..636 only)",
    )
    p_fm.add_argument("--image", type=Path, default=DEFAULT_MOD_MMIRES, help="Custom MMIRES image to flash")
    p_fm.add_argument("--dry-run", action="store_true", help="Encode BCH-12 OOB and print block diff offline")
    p_fm.add_argument("--confirm", action="store_true", help="Required flag to authorize live MMIRES block writes")
    p_fm.add_argument(
        "--auto-prepare",
        action="store_true",
        help="Automatically run Block 981 self-test + live ECC_EN=0 base refresh + rebuild in the same USB session",
    )

    p_rs = sub.add_parser(
        "restore-stock",
        help="Differentially restore stock MMIRES image to Blocks 445..636 with full CRC32 verification",
    )
    p_rs.add_argument("--image", type=Path, default=None, help="Stock MMIRES image (defaults to ECC_EN=0 clean base)")
    p_rs.add_argument("--dry-run", action="store_true", help="Verify stock image and print offline summary")
    p_rs.add_argument("--confirm", action="store_true", help="Required flag to authorize live stock MMIRES restore")

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.subcmd == "flash-mmires-only" and args.dry_run:
            ref = DEFAULT_ECC0_CLEAN_BASE if DEFAULT_ECC0_CLEAN_BASE.is_file() else DEFAULT_OFFLINE_CLEAN_BASE
            return dry_run_diff_report(args.image, ref, "MMIRES Custom Pack Differential Plan")

        if args.subcmd == "restore-stock":
            stock_img = args.image or (
                DEFAULT_ECC0_CLEAN_BASE if DEFAULT_ECC0_CLEAN_BASE.is_file() else DEFAULT_OFFLINE_CLEAN_BASE
            )
            if args.dry_run:
                ref = DEFAULT_MOD_MMIRES if DEFAULT_MOD_MMIRES.is_file() else stock_img
                return dry_run_diff_report(stock_img, ref, "Stock MMIRES Restore Plan")
            if not args.confirm:
                raise FlasherError("Refusing live flash without --confirm (use --dry-run to preview offline).")

        if args.subcmd == "flash-mmires-only" and not args.confirm:
            raise FlasherError("Refusing live flash without --confirm (use --dry-run to preview offline).")

        if not args.fdl1.is_file():
            raise FlasherError(f"Safe FDL1 binary not found: {args.fdl1}")

        with SpdUsbSession(verbose=args.verbose) as sess:
            sess.bootstrap_safe_fdl1(args.fdl1, wait_seconds=args.wait)

            if args.subcmd == "info":
                info = sess.query_nand_info()
                print(json.dumps(info, indent=2))
                log_p = write_session_log("info", {"info": info, "fdl_logs": sess.device_logs})
                print(f"[LOG] {log_p}")
                return 0

            if args.subcmd == "self-test":
                res = run_self_test(sess, force_spare=args.force_spare_981)
                log_p = write_session_log("self_test", {**res, "fdl_logs": sess.device_logs})
                print(f"[LOG] {log_p}")
                return 0

            if args.subcmd == "refresh-clean-base":
                res = run_refresh_clean_base(sess, rebuild_mod=not args.no_rebuild)
                log_p = write_session_log("refresh_clean_base", {**res, "fdl_logs": sess.device_logs})
                print(f"[LOG] {log_p}")
                return 0

            if args.subcmd == "flash-mmires-only":
                prep_summary: dict[str, Any] = {}
                if args.auto_prepare or not DEFAULT_ECC0_CLEAN_BASE.is_file():
                    if not args.auto_prepare and not DEFAULT_ECC0_CLEAN_BASE.is_file():
                        raise FlasherError(
                            f"Missing {DEFAULT_ECC0_CLEAN_BASE}. Run 'refresh-clean-base' first or pass --auto-prepare."
                        )
                    print("[STEP 1/3] Running non-destructive Block 981 hardware self-test...", flush=True)
                    prep_summary["self_test"] = run_self_test(sess)
                    print("[STEP 2/3] Refreshing golden ECC_EN=0 stock MMIRES base and rebuilding mod pack...", flush=True)
                    prep_summary["refresh"] = run_refresh_clean_base(sess, rebuild_mod=True)
                    print("[STEP 3/3] Encoding and differentially flashing custom MMIRES blocks...", flush=True)

                img_bytes = args.image.read_bytes()
                encoded = encode_mmires_image_blocks(img_bytes)
                flash_res = flash_encoded_mmires_blocks(sess, encoded, "FLASH-MMIRES")
                log_p = write_session_log(
                    "flash_mmires_only",
                    {
                        "image": str(args.image),
                        "image_sha256": hashlib.sha256(img_bytes).hexdigest(),
                        "prepare": prep_summary,
                        "flash": flash_res,
                        "fdl_logs": sess.device_logs,
                    },
                )
                print(f"[LOG] {log_p}")
                print("[DONE] SAFE TO UNPLUG USB CABLE NOW.", flush=True)
                return 0

            if args.subcmd == "restore-stock":
                stock_img = args.image or (
                    DEFAULT_ECC0_CLEAN_BASE if DEFAULT_ECC0_CLEAN_BASE.is_file() else DEFAULT_OFFLINE_CLEAN_BASE
                )
                img_bytes = stock_img.read_bytes()
                encoded = encode_mmires_image_blocks(img_bytes)
                restore_res = flash_encoded_mmires_blocks(sess, encoded, "RESTORE-STOCK-MMIRES")
                log_p = write_session_log(
                    "restore_stock",
                    {
                        "image": str(stock_img),
                        "image_sha256": hashlib.sha256(img_bytes).hexdigest(),
                        "restore": restore_res,
                        "fdl_logs": sess.device_logs,
                    },
                )
                print(f"[LOG] {log_p}")
                print("[DONE] SAFE TO UNPLUG USB CABLE NOW.", flush=True)
                return 0

        return 0
    except FlasherError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
