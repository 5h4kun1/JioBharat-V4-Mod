#!/usr/bin/env python3
"""
repack_mmires.py - Pure-Python Asset Compiler & Repacker for Spreadtrum/UNISOC Mocor 20A `sres0001` (MMIRES)
Target: JioBharat V4 (JBV191M2, 128x160 RGB565 LCD) `14_mmires_res_240x320.bin`

100% offline pure-Python stdlib (optional `ffmpeg` auto-used for WAV->MP3 when replacing ring_type=6 slots,
and optional Pillow fallback if installed). Supports:
  - Top-level Boot / Shutdown Splash Logos (`BMP 0x1003` RGB565 RLE16 + 12-byte logo trailer)
  - Full-screen Animated GIFs (`SGIF` + pure-Python GIF89a LZW encoder) & UI Animations (`SMOVARGB`, `VM`)
  - Wallpapers & UI Icons (`ABMP` encoder with adaptive median-cut palette up to 511 opaque + alpha colors)
  - Scalable Vector Fonts (pure-Python `.ttf` -> Spreadtrum `sfon` FMT=3 compiler + direct `.sfon` drop-in,
    automatically preserving missing stock Unicode glyphs like `₹` U+20B9)
  - Audio (`RING` Type 2 replacer for MP3 `type=6`, WAV `type=5`, MIDI `type=0`)
  - Optional String Overrides (`strings_override.json`, keeping all 14 languages & string IDs index-compatible)
  - Automatic healing of Module 2's raw NAND bit-flipped `Type 3` offset (`0x7b68 -> 0x3668`)
  - Strict 4-byte alignment, updated `tres0001` / `sres0001` sizes & shifted tail offsets, 0xFF-padded to 24 MiB
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zlib
from collections import Counter
from pathlib import Path

WORKSPACE_ROOT = Path(r"<REPO_ROOT>")
DEFAULT_BASE = WORKSPACE_ROOT / "clean_base" / "14_mmires_res_240x320.bin"
DEFAULT_ASSETS = WORKSPACE_ROOT / "custom_assets"
DEFAULT_OUT = WORKSPACE_ROOT / "build" / "mmires" / "14_mmires_res_240x320_mod.bin"
TARGET_PART_SIZE = 24 * 1024 * 1024  # 25,165,824 bytes (0x1800000)

# Named drop-in convenience mappings (custom_assets/<subdir>/<name>)
WALLPAPER_MAP = {
    "wallpaper_1": (39, 0),
    "wallpaper_2": (39, 1),
    "wallpaper_3": (39, 2),
}

SGIF_MAP = {
    "boot_anim": (0, 338),       # 128x160 Power-on animation (SGIF/GIF89a)
    "shutdown_anim": (0, 657),   # 128x160 Power-off animation (SGIF/GIF89a)
}

ANIM_MAP = {
    "progress_24x3": (0, 0),     # VM_RLE16
    "spinner_24x24": (0, 1),     # SMOVARGB
    "bar_104x8": (0, 2),         # SMOVARGB
    "spinner_48x48": (0, 3),     # SMOVARGB (replaces Jio color ring spinner)
    "charging_24x24": (5, 0),    # SMOVARGB (8 frames)
    "power_icon_24x24": (5, 1),  # SMOVARGB (8 frames)
}

AUDIO_MAP = {
    "ringtone": [(0, 0)],                 # Primary default ringtone (stock MP3 485 KB)
    "click_1": [(0, 1)],                  # Short WAV click (22050 Hz)
    "click_2": [(0, 2)],                  # Short WAV click (22050 Hz)
    "short_alert": [(0, 3)],              # Short WAV alert (16000 Hz)
    "notification": [(0, 4)],             # SMS / notification chime (stock WAV 44100 Hz)
    "startup": [(0, 5)],                  # Jio startup/shutdown chime (stock MP3 18 KB)
    "shutter": [(0, 6)],                  # Shutter / beep (stock WAV 32000 Hz)
    "alarm": [(0, 9)],                    # Long alarm/alert (stock WAV 48000 Hz)
    "ringtone_2": [(0, 10)],              # Secondary ringtone (stock MP3)
    "ringtone_3": [(0, 11)],              # Secondary ringtone (stock MP3)
    "ringtone_4": [(0, 12)],              # Secondary ringtone (stock MP3)
    "network_alert_en": [(47, 0)],        # Voice_alert_network Eng (stock MP3)
    "network_alert_hi": [(47, 1)],        # Voice_alert_network Hindi (stock MP3)
    "midi_tone_1": [(0, 7)],
    "midi_tone_2": [(0, 13)],
}


def align4(n: int) -> int:
    return (n + 3) & ~3


def align2(n: int) -> int:
    return (n + 1) & ~1


def rgb888_to_rgb565(r: int, g: int, b: int) -> int:
    return ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3)


def rgb565_to_rgb888(c: int) -> tuple[int, int, int]:
    r5 = (c >> 11) & 0x1F
    g6 = (c >> 5) & 0x3F
    b5 = c & 0x1F
    return ((r5 << 3) | (r5 >> 2), (g6 << 2) | (g6 >> 4), (b5 << 3) | (b5 >> 2))


# ---------------------------------------------------------------------------
# Pure-Python PNG Reader & Image Resize Helper
# ---------------------------------------------------------------------------

def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def read_png_rgba(path: Path) -> tuple[int, int, bytes]:
    """Read PNG (color types 0, 2, 3, 4, 6; 8-bit or 16-bit; filters 0..4; optional tRNS) to RGBA8888."""
    raw = path.read_bytes()
    if raw[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"Not a valid PNG: {path}")

    pos = 8
    width = height = bit_depth = color_type = interlace = 0
    plte = b""
    trns = b""
    idat_parts: list[bytes] = []

    while pos + 8 <= len(raw):
        length, ctype = struct.unpack_from(">I4s", raw, pos)
        pos += 8
        cdata = raw[pos : pos + length]
        pos += length + 4  # skip CRC
        if ctype == b"IHDR":
            width, height, bit_depth, color_type, _comp, _filt, interlace = struct.unpack(">IIBBBBB", cdata)
        elif ctype == b"PLTE":
            plte = cdata
        elif ctype == b"tRNS":
            trns = cdata
        elif ctype == b"IDAT":
            idat_parts.append(cdata)
        elif ctype == b"IEND":
            break

    if interlace != 0:
        try:
            from PIL import Image  # type: ignore
            im = Image.open(path).convert("RGBA")
            return im.width, im.height, im.tobytes()
        except Exception as exc:
            raise ValueError(f"Interlaced PNG unsupported without Pillow: {path}") from exc

    if bit_depth not in (8, 16) or color_type not in (0, 2, 3, 4, 6):
        try:
            from PIL import Image  # type: ignore
            im = Image.open(path).convert("RGBA")
            return im.width, im.height, im.tobytes()
        except Exception as exc:
            raise ValueError(f"Unsupported PNG bit_depth={bit_depth} color_type={color_type}: {path}") from exc

    channels_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    ch = channels_map[color_type]
    bps = bit_depth // 8
    bpp = ch * bps
    stride = width * bpp

    decompressed = zlib.decompress(b"".join(idat_parts))
    rows: list[bytearray] = []
    dp = 0
    prev = bytearray(stride)
    for _y in range(height):
        ftype = decompressed[dp]
        dp += 1
        row = bytearray(decompressed[dp : dp + stride])
        dp += stride
        if ftype == 1:  # Sub
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif ftype == 2:  # Up
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif ftype == 3:  # Average
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                b = prev[i]
                row[i] = (row[i] + ((a + b) >> 1)) & 0xFF
        elif ftype == 4:  # Paeth
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + _paeth(a, b, c)) & 0xFF
        elif ftype != 0:
            raise ValueError(f"Unknown PNG filter {ftype} in {path}")
        rows.append(row)
        prev = row

    out = bytearray(width * height * 4)
    op = 0
    if color_type == 6 and bit_depth == 8:
        for row in rows:
            out[op : op + stride] = row
            op += stride
    elif color_type == 2 and bit_depth == 8:
        trns_rgb = struct.unpack(">HHH", trns[:6]) if len(trns) >= 6 else None
        for row in rows:
            for x in range(width):
                r, g, b = row[x * 3], row[x * 3 + 1], row[x * 3 + 2]
                a = 0 if (trns_rgb is not None and (r, g, b) == trns_rgb) else 255
                out[op : op + 4] = bytes((r, g, b, a))
                op += 4
    elif color_type == 3 and bit_depth == 8:
        for row in rows:
            for x in range(width):
                idx = row[x]
                r, g, b = plte[idx * 3 : idx * 3 + 3] if (idx * 3 + 3) <= len(plte) else (0, 0, 0)
                a = trns[idx] if idx < len(trns) else 255
                out[op : op + 4] = bytes((r, g, b, a))
                op += 4
    elif color_type == 0 and bit_depth == 8:
        trns_g = struct.unpack(">H", trns[:2])[0] if len(trns) >= 2 else None
        for row in rows:
            for x in range(width):
                g = row[x]
                a = 0 if (trns_g is not None and g == trns_g) else 255
                out[op : op + 4] = bytes((g, g, g, a))
                op += 4
    elif color_type == 4 and bit_depth == 8:
        for row in rows:
            for x in range(width):
                g, a = row[x * 2], row[x * 2 + 1]
                out[op : op + 4] = bytes((g, g, g, a))
                op += 4
    else:  # 16-bit -> downsample high byte
        for row in rows:
            for x in range(width):
                base = x * bpp
                if color_type == 6:
                    r, g, b, a = row[base], row[base + 2], row[base + 4], row[base + 6]
                elif color_type == 2:
                    r, g, b, a = row[base], row[base + 2], row[base + 4], 255
                elif color_type == 4:
                    r = g = b = row[base]
                    a = row[base + 2]
                else:
                    r = g = b = row[base]
                    a = 255
                out[op : op + 4] = bytes((r, g, b, a))
                op += 4

    return width, height, bytes(out)


def resize_rgba_bilinear(src_w: int, src_h: int, src: bytes, dst_w: int, dst_h: int) -> bytes:
    if src_w == dst_w and src_h == dst_h:
        return src
    dst = bytearray(dst_w * dst_h * 4)
    sx_ratio = src_w / dst_w
    sy_ratio = src_h / dst_h
    for y in range(dst_h):
        fy = (y + 0.5) * sy_ratio - 0.5
        fy = max(0.0, min(src_h - 1.0, fy))
        y0 = int(fy)
        y1 = min(src_h - 1, y0 + 1)
        wy = fy - y0
        iwy = 1.0 - wy
        for x in range(dst_w):
            fx = (x + 0.5) * sx_ratio - 0.5
            fx = max(0.0, min(src_w - 1.0, fx))
            x0 = int(fx)
            x1 = min(src_w - 1, x0 + 1)
            wx = fx - x0
            iwx = 1.0 - wx

            p00 = (y0 * src_w + x0) * 4
            p10 = (y0 * src_w + x1) * 4
            p01 = (y1 * src_w + x0) * 4
            p11 = (y1 * src_w + x1) * 4
            di = (y * dst_w + x) * 4
            for c in range(4):
                v0 = src[p00 + c] * iwx + src[p10 + c] * wx
                v1 = src[p01 + c] * iwx + src[p11 + c] * wx
                dst[di + c] = max(0, min(255, int(v0 * iwy + v1 * wy + 0.5)))
    return bytes(dst)


def load_png_resized(path: Path, target_w: int, target_h: int) -> bytes:
    w, h, rgba = read_png_rgba(path)
    if (w, h) != (target_w, target_h):
        rgba = resize_rgba_bilinear(w, h, rgba, target_w, target_h)
    return rgba


# ---------------------------------------------------------------------------
# BMP 0x1003 RGB565 RLE16 Encoder (Top-level logos & UI BMPs)
# ---------------------------------------------------------------------------

def encode_rle16_scanlines(width: int, height: int, rgba: bytes, bottom_up: bool = True) -> bytes:
    """Encode RGB565 pixels into Spreadtrum RLE16 (`0x1003`) scanlines: (lit_cnt, rep_cnt) + (0,0) EOL."""
    out = bytearray()
    y_order = range(height - 1, -1, -1) if bottom_up else range(height)

    for y in y_order:
        row_off = y * width * 4
        pixels = [
            rgb888_to_rgb565(rgba[row_off + x * 4], rgba[row_off + x * 4 + 1], rgba[row_off + x * 4 + 2])
            for x in range(width)
        ]
        x = 0
        n = width
        while x < n:
            lit: list[int] = []
            rep_val = 0
            rep_cnt = 0
            while x < n and len(lit) < 255:
                # Look ahead for a run of >= 2 identical pixels
                j = x + 1
                while j < n and pixels[j] == pixels[x] and (j - x) < 255:
                    j += 1
                run = j - x
                if run >= 2 or len(lit) == 255:
                    rep_val = pixels[x]
                    rep_cnt = run
                    x = j
                    break
                lit.append(pixels[x])
                x += 1
            if not lit and rep_cnt == 0:
                break
            out.append(len(lit))
            out.append(rep_cnt)
            for px in lit:
                out.extend(struct.pack("<H", px))
            if rep_cnt > 0:
                out.extend(struct.pack("<H", rep_val))
        out.extend(b"\x00\x00")  # End of scanline
    return bytes(out)


def encode_bmp_0x1003(width: int, height: int, rgba: bytes) -> bytes:
    """Encode RGBA buffer as a 66-byte header Spreadtrum BMP 0x1003 RGB565 RLE16 image."""
    rle_body = encode_rle16_scanlines(width, height, rgba, bottom_up=True)
    file_size = 66 + len(rle_body)
    bfh = struct.pack("<2sIII", b"BM", file_size, 0, 66)
    bih = struct.pack(
        "<IiiHHIIIIII",
        40,              # biSize
        width,           # biWidth
        height,          # biHeight (positive = bottom-up)
        1,               # biPlanes
        16,              # biBitCount
        0x1003,          # biCompression (Spreadtrum RLE16 RGB565)
        width * height * 2,  # biSizeImage
        2834, 2834,      # XPelsPerMeter, YPelsPerMeter (72 dpi, matches stock)
        0, 0,            # ClrUsed, ClrImportant
    )
    masks = struct.pack("<III", 0xF800, 0x07E0, 0x001F)
    return bfh + bih + masks + rle_body


# ---------------------------------------------------------------------------
# ABMP Palette Quantizer & Bitstream Encoder (Wallpapers, Icons, SMOVARGB)
# ---------------------------------------------------------------------------

def _median_cut_quantize(colors: Counter[tuple[int, int, int, int]], max_colors: int) -> list[tuple[int, int, int, int]]:
    """Deterministic weighted median-cut quantizer over (r, g, b, a) or (r, g, b)."""
    if len(colors) <= max_colors:
        return [c for c, _ in colors.most_common()]

    buckets: list[list[tuple[tuple[int, int, int, int], int]]] = [list(colors.items())]
    while len(buckets) < max_colors:
        # Pick bucket with largest weighted range
        best_idx = -1
        best_score = -1
        best_ch = 0
        for bi, b in enumerate(buckets):
            if len(b) <= 1:
                continue
            mins = [min(c[ch] for c, _ in b) for ch in range(4)]
            maxs = [max(c[ch] for c, _ in b) for ch in range(4)]
            ranges = [maxs[ch] - mins[ch] for ch in range(4)]
            ch = ranges.index(max(ranges))
            score = ranges[ch] * (len(b) ** 0.5)
            if ranges[ch] > 0 and score > best_score:
                best_score = score
                best_idx = bi
                best_ch = ch
        if best_idx < 0:
            break
        b = buckets.pop(best_idx)
        b.sort(key=lambda item: item[0][best_ch])
        total_w = sum(w for _, w in b)
        half = total_w // 2
        acc = 0
        split = len(b) // 2
        for si, (_, w) in enumerate(b):
            acc += w
            if acc >= half and 0 < si < len(b) - 1:
                split = si + 1
                break
        buckets.append(b[:split])
        buckets.append(b[split:])

    pal: list[tuple[int, int, int, int]] = []
    for b in buckets:
        tw = sum(w for _, w in b)
        if tw == 0:
            continue
        r = sum(c[0] * w for c, w in b) // tw
        g = sum(c[1] * w for c, w in b) // tw
        bl = sum(c[2] * w for c, w in b) // tw
        a = sum(c[3] * w for c, w in b) // tw
        pal.append((r, g, bl, a))
    return pal


class BitWriterBE16:
    """Packs N-bit integers LSB-first into BIG-ENDIAN 16-bit words (exact inverse of unpack_mmires.BitReaderLE16)."""

    def __init__(self) -> None:
        self.out = bytearray()
        self.bit_buf = 0
        self.bits_in = 0

    def write_bits(self, val: int, n: int) -> None:
        if n == 0:
            return
        self.bit_buf |= (val & ((1 << n) - 1)) << self.bits_in
        self.bits_in += n
        while self.bits_in >= 16:
            w = self.bit_buf & 0xFFFF
            self.out.append((w >> 8) & 0xFF)
            self.out.append(w & 0xFF)
            self.bit_buf >>= 16
            self.bits_in -= 16

    def finish(self) -> bytes:
        if self.bits_in > 0:
            w = self.bit_buf & 0xFFFF
            self.out.append((w >> 8) & 0xFF)
            self.out.append(w & 0xFF)
            self.bit_buf = 0
            self.bits_in = 0
        return bytes(self.out)


def encode_abmp(width: int, height: int, rgba: bytes, max_colors: int = 511, allow_crop: bool = False) -> bytes:
    """Encode RGBA buffer into Spreadtrum `ABMP` container (100% compatible with unpack_mmires & Mocor)."""
    # Compute optional transparent crop margins
    ct = cb = cl = cr = 0
    if allow_crop:
        min_x, min_y, max_x, max_y = width, height, -1, -1
        for y in range(height):
            ro = y * width * 4
            for x in range(width):
                if rgba[ro + x * 4 + 3] >= 8:
                    if x < min_x: min_x = x
                    if x > max_x: max_x = x
                    if y < min_y: min_y = y
                    if y > max_y: max_y = y
        if max_x < 0:
            # Fully transparent image
            return struct.pack(">4sHHHHBBBB", b"ABMP", width, height, 1, 0, height, 0, width, 0)
        ct, cb, cl, cr = min_y, height - 1 - max_y, min_x, width - 1 - max_x

    inner_w = width - cl - cr
    inner_h = height - ct - cb

    # Split pixels into transparent (idx 0), opaque RGB565, and semi-transparent (RGB565, alpha)
    opaque_counts: Counter[tuple[int, int, int, int]] = Counter()
    alpha_counts: Counter[tuple[int, int, int, int]] = Counter()
    grid_keys: list[tuple[int, int, int, int]] = []

    for iy in range(inner_h):
        ro = (ct + iy) * width * 4
        for ix in range(inner_w):
            p = ro + (cl + ix) * 4
            r, g, b, a = rgba[p], rgba[p + 1], rgba[p + 2], rgba[p + 3]
            if a < 8:
                key = (0, 0, 0, 0)
            else:
                c565 = rgb888_to_rgb565(r, g, b)
                rr, gg, bb = rgb565_to_rgb888(c565)
                if a >= 250:
                    key = (rr, gg, bb, 255)
                    opaque_counts[key] += 1
                else:
                    # Quantize alpha gently to keep palette compact
                    aa = max(8, min(249, (a // 8) * 8 + 4))
                    key = (rr, gg, bb, aa)
                    alpha_counts[key] += 1
            grid_keys.append(key)

    total_unique = len(opaque_counts) + len(alpha_counts)
    if total_unique <= max_colors:
        opaque_pal = [c for c, _ in opaque_counts.most_common()]
        alpha_pal = [c for c, _ in alpha_counts.most_common()]
    else:
        # Allocate budget proportionally between opaque and alpha colors
        if alpha_counts:
            alpha_budget = max(16, min(len(alpha_counts), int(max_colors * len(alpha_counts) / total_unique)))
            opaque_budget = max(1, max_colors - alpha_budget)
        else:
            alpha_budget = 0
            opaque_budget = max_colors
        opaque_pal = _median_cut_quantize(opaque_counts, opaque_budget) if opaque_counts else []
        alpha_pal = _median_cut_quantize(alpha_counts, alpha_budget) if alpha_counts else []

    # Snap palette entries to exact RGB565 round-trip values and deduplicate
    opaque_565: list[int] = []
    opaque_seen: set[int] = set()
    for r, g, b, _a in opaque_pal:
        c565 = rgb888_to_rgb565(r, g, b)
        if c565 not in opaque_seen:
            opaque_seen.add(c565)
            opaque_565.append(c565)

    alpha_entries: list[tuple[int, int]] = []
    alpha_seen: set[tuple[int, int]] = set()
    for r, g, b, a in alpha_pal:
        c565 = rgb888_to_rgb565(r, g, b)
        pair = (c565, max(8, min(254, a)))
        if pair not in alpha_seen:
            alpha_seen.add(pair)
            alpha_entries.append(pair)

    if not opaque_565 and not alpha_entries:
        # Mocor's ABMP decoder crashes/renders red static on nc=1, bpp=0 (16-byte empty bitstream).
        # Always include at least 1 dummy opaque color so nc>=2 and bpp>=1.
        opaque_565.append(0x0000)

    nc = 1 + len(opaque_565)
    ac = len(alpha_entries)
    total_colors = nc + ac
    bpp = max(1, (total_colors - 1).bit_length())

    # Build fast lookup cache mapping unique pixel key -> palette index
    opaque_rgb = [rgb565_to_rgb888(c) for c in opaque_565]
    alpha_rgba = [(*rgb565_to_rgb888(c), a) for c, a in alpha_entries]

    key_to_idx: dict[tuple[int, int, int, int], int] = {(0, 0, 0, 0): 0}
    for k in opaque_counts:
        kr, kg, kb, _ = k
        best_i = 0
        best_d = 1 << 30
        for i, (pr, pg, pb) in enumerate(opaque_rgb):
            d = (kr - pr) * (kr - pr) + (kg - pg) * (kg - pg) + (kb - pb) * (kb - pb)
            if d < best_d:
                best_d = d
                best_i = i
                if d == 0:
                    break
        key_to_idx[k] = 1 + best_i
    for k in alpha_counts:
        kr, kg, kb, ka = k
        best_i = 0
        best_d = 1 << 30
        for i, (pr, pg, pb, pa) in enumerate(alpha_rgba):
            d = (kr - pr) * (kr - pr) + (kg - pg) * (kg - pg) + (kb - pb) * (kb - pb) + 2 * (ka - pa) * (ka - pa)
            if d < best_d:
                best_d = d
                best_i = i
                if d == 0:
                    break
        key_to_idx[k] = nc + best_i

    # Build header + palette
    out = bytearray(struct.pack(">4sHHHHBBBB", b"ABMP", width, height, nc, ac, ct, cb, cl, cr))
    for c565 in opaque_565:
        out.extend(struct.pack(">H", c565))
    for c565, _a in alpha_entries:
        out.extend(struct.pack(">H", c565))
    for _c565, a in alpha_entries:
        out.append(a)
    if len(out) & 1:
        out.append(0xFF)  # 16-bit alignment pad

    # Pack bitstream
    bw = BitWriterBE16()
    for k in grid_keys:
        bw.write_bits(key_to_idx[k], bpp)
    out.extend(bw.finish())
    return bytes(out)


# ---------------------------------------------------------------------------
# Animation Encoders: SMOVARGB, VM_RLE16, and SGIF (GIF89a pure-Python LZW)
# ---------------------------------------------------------------------------

def encode_smovargb(frames_rgba: list[bytes], width: int, height: int, max_colors: int = 127) -> bytes:
    """Encode list of RGBA frames into Spreadtrum `SMOVARGB` animation."""
    nframes = len(frames_rgba)
    header_sz = 16 + nframes * 4
    cur_off = align4(header_sz)
    foffs: list[int] = []
    chunks: list[bytes] = []
    for rgba in frames_rgba:
        abmp = encode_abmp(width, height, rgba, max_colors=max_colors, allow_crop=False)
        padded = abmp + b"\x00" * (align4(len(abmp)) - len(abmp))
        foffs.append(cur_off)
        chunks.append(padded)
        cur_off += len(padded)

    out = bytearray(b"SMOVARGB")
    out.extend(struct.pack(">HHHH", 0x0018, nframes, 0, 0))
    for fo in foffs:
        out.extend(struct.pack(">I", fo))
    while len(out) < align4(header_sz):
        out.append(0)
    for ch in chunks:
        out.extend(ch)
    return bytes(out)


def encode_vm_rle16(frames_rgba: list[bytes], width: int, height: int) -> bytes:
    """Encode list of RGBA frames into Spreadtrum `VM` multi-frame RLE16 animation."""
    nframes = len(frames_rgba)
    rle_frames = [encode_rle16_scanlines(width, height, rgba, bottom_up=True) for rgba in frames_rgba]
    header_sz = 66 + 4 + nframes * 8
    cur_off = header_sz
    descs: list[tuple[int, int]] = []
    for rf in rle_frames:
        descs.append((len(rf), cur_off))
        cur_off += len(rf)
    total_sz = cur_off
    bfh = struct.pack("<2sIII", b"VM", total_sz, 0, 66)
    bih = struct.pack(
        "<IiiHHIIIIII",
        40, width, height, 1, 16, 0x1003,
        width * height * 2, 2834, 2834, 0, 0,
    )
    masks = struct.pack("<III", 0xF800, 0x07E0, 0x001F)
    out = bytearray(bfh + bih + masks)
    out.extend(struct.pack("<I", nframes))
    for fsz, fo in descs:
        out.extend(struct.pack("<II", fsz, fo))
    for rf in rle_frames:
        out.extend(rf)
    return bytes(out)


def _lzw_encode_gif(indices: bytes, min_code_size: int = 8) -> bytes:
    """Pure-Python GIF LZW encoder producing sub-block-framed bytes."""
    clear_code = 1 << min_code_size
    eoi_code = clear_code + 1
    next_code = eoi_code + 1
    code_size = min_code_size + 1
    max_code = (1 << code_size) - 1

    bit_buf = 0
    bit_cnt = 0
    raw = bytearray()

    def emit(code: int) -> None:
        nonlocal bit_buf, bit_cnt
        bit_buf |= code << bit_cnt
        bit_cnt += code_size
        while bit_cnt >= 8:
            raw.append(bit_buf & 0xFF)
            bit_buf >>= 8
            bit_cnt -= 8

    # Dictionary maps tuple/bytes prefix -> code; using integer key (prev << 8) | sym is much faster!
    table: dict[int, int] = {}
    emit(clear_code)
    if indices:
        prefix = indices[0]
        for sym in indices[1:]:
            key = (prefix << 8) | sym
            hit = table.get(key)
            if hit is not None:
                prefix = hit
            else:
                emit(prefix)
                if next_code < 4096:
                    table[key] = next_code
                    if next_code > max_code and code_size < 12:
                        code_size += 1
                        max_code = (1 << code_size) - 1
                    next_code += 1
                else:
                    emit(clear_code)
                    table.clear()
                    code_size = min_code_size + 1
                    max_code = (1 << code_size) - 1
                    next_code = eoi_code + 1
                prefix = sym
        emit(prefix)
    emit(eoi_code)
    if bit_cnt > 0:
        raw.append(bit_buf & 0xFF)

    # Split into GIF sub-blocks (max 255 bytes each)
    sub = bytearray([min_code_size])
    for i in range(0, len(raw), 255):
        chunk = raw[i : i + 255]
        sub.append(len(chunk))
        sub.extend(chunk)
    sub.append(0)
    return bytes(sub)


def encode_gif89a_from_rgba(frames_rgba: list[bytes], width: int, height: int, delay_cs: int = 8, loop: int = 1) -> bytes:
    """Pure-Python animated GIF89a encoder with global 256-color quantized palette."""
    # Sample pixels across all frames to build a compact global palette
    counts: Counter[tuple[int, int, int, int]] = Counter()
    step = max(1, (width * height * len(frames_rgba)) // 60000)
    idx_px = 0
    for rgba in frames_rgba:
        for i in range(0, len(rgba), 4):
            if idx_px % step == 0:
                # Bucket slightly to accelerate median cut while keeping dark gradients smooth
                r, g, b = rgba[i] & 0xFC, rgba[i + 1] & 0xFC, rgba[i + 2] & 0xFC
                counts[(r, g, b, 255)] += 1
            idx_px += 1

    pal_raw = _median_cut_quantize(counts, 256)
    palette = [(c[0], c[1], c[2]) for c in pal_raw[:256]]
    while len(palette) < 256:
        palette.append((0, 0, 0))

    # Nearest-color cache
    color_cache: dict[tuple[int, int, int], int] = {}

    def map_rgb(r: int, g: int, b: int) -> int:
        k = (r & 0xFC, g & 0xFC, b & 0xFC)
        hit = color_cache.get(k)
        if hit is not None:
            return hit
        best_i = 0
        best_d = 1 << 30
        kr, kg, kb = k
        for i, (pr, pg, pb) in enumerate(palette):
            d = (kr - pr) * (kr - pr) + (kg - pg) * (kg - pg) + (kb - pb) * (kb - pb)
            if d < best_d:
                best_d = d
                best_i = i
                if d == 0:
                    break
        color_cache[k] = best_i
        return best_i

    out = bytearray()
    out.extend(b"GIF89a")
    out.extend(struct.pack("<HHBBB", width, height, 0xF7, 0, 0))  # GCT flag, 8-bit, 256 colors
    for r, g, b in palette:
        out.extend(bytes((r, g, b)))
    # NETSCAPE2.0 looping extension (loop=0 infinite, loop=1 play once/twice)
    out.extend(b"\x21\xFF\x0BNETSCAPE2.0\x03\x01")
    out.extend(struct.pack("<H", loop))
    out.append(0)

    for rgba in frames_rgba:
        # Graphic Control Extension (delay in 1/100s)
        out.extend(struct.pack("<BBBBHBB", 0x21, 0xF9, 0x04, 0x04, delay_cs, 0x00, 0x00))
        # Image Descriptor
        out.extend(struct.pack("<BHHHHB", 0x2C, 0, 0, width, height, 0x00))
        indices = bytes(map_rgb(rgba[i], rgba[i + 1], rgba[i + 2]) for i in range(0, len(rgba), 4))
        out.extend(_lzw_encode_gif(indices, min_code_size=8))

    out.append(0x3B)  # GIF Trailer
    return bytes(out)


def wrap_sgif(gif_bytes: bytes, width: int, height: int) -> bytes:
    """Wrap standard GIF89a into Spreadtrum 12-byte `SGIF` container.
    NOTE: Stock JBV191M2 SGIF header stores `(1, height=160, width=128, 0)` matching `GIF89a` LSDesc.
    """
    return b"SGIF" + struct.pack(">HHHH", 1, height, width, 0) + gif_bytes


# ---------------------------------------------------------------------------
# Pure-Python TrueType (.ttf) -> Spreadtrum `sfon` (FMT=3) Compiler
# ---------------------------------------------------------------------------

def _parse_sfon_stock(blob: bytes) -> dict:
    """Parse stock Spreadtrum `sfon` v1 FMT=3 font into reusable cmap + raw glyph records."""
    magic, ver, stag, fver, nstr, flags, upem, cmap_off, gdef, gsub, gpos, kern, s0 = struct.unpack_from(
        ">4sI4sHHHHIIIII I", blob, 0
    )
    if magic != b"sfon" or fver != 3:
        raise ValueError(f"Unsupported stock sfon: magic={magic!r} fver={fver}")

    # Parse cmap Format 4
    cver, ccnt = struct.unpack_from(">HH", blob, cmap_off)
    suboff = None
    for i in range(ccnt):
        pid, eid, off = struct.unpack_from(">HHI", blob, cmap_off + 4 + i * 8)
        if (pid == 3 and eid == 1) or suboff is None:
            suboff = cmap_off + off
    cmap: dict[int, int] = {}
    fmt, _clen, _lang, segX2 = struct.unpack_from(">HHHH", blob, suboff)
    if fmt == 4:
        sc = segX2 // 2
        p = suboff + 14
        end_c = struct.unpack_from(f">{sc}H", blob, p); p += sc * 2 + 2
        start_c = struct.unpack_from(f">{sc}H", blob, p); p += sc * 2
        id_delta = struct.unpack_from(f">{sc}h", blob, p); p += sc * 2
        ro_pos = p
        id_ro = struct.unpack_from(f">{sc}H", blob, p)
        for i in range(sc):
            if end_c[i] == 0xFFFF:
                break
            for cp in range(start_c[i], end_c[i] + 1):
                if id_ro[i] == 0:
                    gid = (cp + id_delta[i]) & 0xFFFF
                else:
                    gv, = struct.unpack_from(">H", blob, ro_pos + i * 2 + id_ro[i] + (cp - start_c[i]) * 2)
                    gid = (gv + id_delta[i]) & 0xFFFF if gv else 0
                if gid:
                    cmap[cp] = gid

    # Parse strike 0 header + glyph offsets
    shdr = bytearray(blob[s0 : s0 + 34])
    num_glyphs, _const32, num_ranges = struct.unpack_from(">HIH", shdr, 26)
    p = s0 + 34
    end_gids = struct.unpack_from(f">{num_ranges}H", blob, p); p += num_ranges * 2
    start_gids = struct.unpack_from(f">{num_ranges}H", blob, p); p += num_ranges * 2
    base_idxs = struct.unpack_from(f">{num_ranges}H", blob, p); p += num_ranges * 2
    rel_offs = struct.unpack_from(f">{num_glyphs}I", blob, p); p += num_glyphs * 4

    glyph_blobs: dict[int, bytes] = {}
    for r in range(num_ranges):
        for gid in range(start_gids[r], end_gids[r] + 1):
            idx = base_idxs[r] + (gid - start_gids[r])
            goff = s0 + 32 + rel_offs[idx]
            gend = (s0 + 32 + rel_offs[idx + 1]) if idx + 1 < num_glyphs else len(blob)
            glyph_blobs[gid] = blob[goff:gend]

    return {
        "stag": stag,
        "flags": flags,
        "upem": upem,
        "shdr": bytes(shdr),
        "default_adv_u8": shdr[16],
        "cmap": cmap,
        "glyph_blobs": glyph_blobs,
    }


def _sfon_extract_comp_refs(gblob: bytes) -> list[int]:
    """Return referenced component GIDs if a raw sfon glyph record is composite."""
    if not gblob:
        return []
    p = 0
    gf = gblob[p]; p += 1
    if gf & 8:
        p += 1
    if not (gf & 1):
        return []
    ncomp, = struct.unpack_from(">H", gblob, p); p += 2
    refs: list[int] = []
    for _ in range(ncomp):
        if p + 4 > len(gblob):
            break
        cflags, cgid = struct.unpack_from(">HH", gblob, p); p += 4
        refs.append(cgid)
        p += 4 if (cflags & 1) else 2  # dx, dy
        if cflags & 0x08:
            p += 2
        elif cflags & 0x40:
            p += 4
        elif cflags & 0x80:
            p += 8
    return refs


def _parse_ttf_tables(ttf: bytes) -> dict[bytes, bytes]:
    _sfnt, num_tables = struct.unpack_from(">IH", ttf, 0)
    tables: dict[bytes, bytes] = {}
    for i in range(num_tables):
        tag, _csum, off, length = struct.unpack_from(">4sIII", ttf, 12 + i * 16)
        tables[tag] = ttf[off : off + length]
    return tables


def _encode_sfon_simple_glyph(
    contours: list[list[tuple[int, int, int]]],
    adv_u8: int,
    default_adv_u8: int,
) -> bytes:
    """Encode simple quadratic TrueType contours `[(x, y, on_curve), ...]` into sfon FMT=3 glyph record."""
    out = bytearray()
    if adv_u8 == default_adv_u8:
        out.append(0x02)  # simple, default advance
    else:
        out.append(0x0A)  # simple, explicit advance
        out.append(max(1, min(255, adv_u8)))

    if not contours:
        out.extend(bytes((0x03, 0, 0)))  # empty glyph (space)
        return bytes(out)

    pts: list[tuple[int, int, int]] = []
    ends: list[int] = []
    for cont in contours:
        if len(cont) >= 2:
            pts.extend(cont)
            ends.append(len(pts) - 1)

    if not pts:
        out.extend(bytes((0x03, 0, 0)))
        return bytes(out)

    npts = len(pts)
    ncont = len(ends)
    fp = 0
    if npts <= 255:
        fp |= 1
    if ncont <= 255:
        fp |= 2
    if ends[-1] <= 255:
        fp |= 4
    out.append(fp)
    out.extend(bytes((npts,)) if (fp & 1) else struct.pack(">H", npts))
    out.extend(bytes((ncont,)) if (fp & 2) else struct.pack(">H", ncont))

    flags: list[int] = []
    dx_buf = bytearray()
    dy_buf = bytearray()
    px = py = 0
    for x, y, on_c in pts:
        f = 0x01 if on_c else 0x00
        dx = x - px
        dy = y - py
        px, py = x, y
        if dx == 0:
            f |= 0x10
        elif -255 <= dx <= 255:
            f |= 0x02 | (0x10 if dx > 0 else 0x00)
            dx_buf.append(abs(dx))
        else:
            dx_buf.extend(struct.pack(">h", max(-32768, min(32767, dx))))
        if dy == 0:
            f |= 0x20
        elif -255 <= dy <= 255:
            f |= 0x04 | (0x20 if dy > 0 else 0x00)
            dy_buf.append(abs(dy))
        else:
            dy_buf.extend(struct.pack(">h", max(-32768, min(32767, dy))))
        flags.append(f)

    # Emit flags (no repeat compression needed, keeps encoder trivial & bug-free; very compact already)
    out.extend(bytes(flags))
    out.extend(dx_buf)
    out.extend(dy_buf)
    for e in ends:
        out.extend(bytes((e,)) if (fp & 4) else struct.pack(">H", e))
    return bytes(out)


def _decode_ttf_glyph_contours(
    gid: int,
    glyf: bytes,
    loca_offs: list[int],
    scale: float,
    depth: int = 0,
) -> list[list[tuple[int, int, int]]]:
    """Decode TTF simple or composite glyph into scaled list of contours `[(x, y, on_curve), ...]`."""
    if depth > 4 or gid + 1 >= len(loca_offs):
        return []
    start, end = loca_offs[gid], loca_offs[gid + 1]
    if start >= end or start + 10 > len(glyf):
        return []
    ncont, = struct.unpack_from(">h", glyf, start)
    p = start + 10

    if ncont >= 0:
        if ncont == 0:
            return []
        end_pts = struct.unpack_from(f">{ncont}H", glyf, p)
        p += ncont * 2
        instr_len, = struct.unpack_from(">H", glyf, p)
        p += 2 + instr_len
        total_pts = end_pts[-1] + 1
        flags: list[int] = []
        while len(flags) < total_pts:
            f = glyf[p]; p += 1
            flags.append(f)
            if f & 0x08:
                rep = glyf[p]; p += 1
                flags.extend([f] * rep)
        xs: list[int] = []
        x = 0
        for f in flags:
            if f & 0x02:
                dx = glyf[p]; p += 1
                x += dx if (f & 0x10) else -dx
            elif not (f & 0x10):
                dx, = struct.unpack_from(">h", glyf, p); p += 2
                x += dx
            xs.append(x)
        ys: list[int] = []
        y = 0
        for f in flags:
            if f & 0x04:
                dy = glyf[p]; p += 1
                y += dy if (f & 0x20) else -dy
            elif not (f & 0x20):
                dy, = struct.unpack_from(">h", glyf, p); p += 2
                y += dy
            ys.append(y)
        contours: list[list[tuple[int, int, int]]] = []
        prev_end = -1
        for ep in end_pts:
            c = [
                (int(round(xs[i] * scale)), int(round(ys[i] * scale)), 1 if (flags[i] & 1) else 0)
                for i in range(prev_end + 1, ep + 1)
            ]
            if c:
                contours.append(c)
            prev_end = ep
        return contours

    # Composite glyph -> flatten into simple contours
    contours = []
    MORE_COMPONENTS = 0x0020
    ARG_1_AND_2_ARE_WORDS = 0x0001
    ARGS_ARE_XY_VALUES = 0x0002
    WE_HAVE_A_SCALE = 0x0008
    WE_HAVE_AN_X_AND_Y_SCALE = 0x0040
    WE_HAVE_A_TWO_BY_TWO = 0x0080

    while True:
        if p + 4 > len(glyf):
            break
        cflags, cgid = struct.unpack_from(">HH", glyf, p); p += 4
        if cflags & ARG_1_AND_2_ARE_WORDS:
            a1, a2 = struct.unpack_from(">hh", glyf, p); p += 4
        else:
            a1, a2 = struct.unpack_from(">bb", glyf, p); p += 2
        m00 = m11 = 1.0
        m01 = m10 = 0.0
        if cflags & WE_HAVE_A_SCALE:
            s, = struct.unpack_from(">h", glyf, p); p += 2
            m00 = m11 = s / 16384.0
        elif cflags & WE_HAVE_AN_X_AND_Y_SCALE:
            sx, sy = struct.unpack_from(">hh", glyf, p); p += 4
            m00, m11 = sx / 16384.0, sy / 16384.0
        elif cflags & WE_HAVE_A_TWO_BY_TWO:
            m00, m01, m10, m11 = [v / 16384.0 for v in struct.unpack_from(">hhhh", glyf, p)]
            p += 8
        dx = a1 * scale if (cflags & ARGS_ARE_XY_VALUES) else 0.0
        dy = a2 * scale if (cflags & ARGS_ARE_XY_VALUES) else 0.0
        sub = _decode_ttf_glyph_contours(cgid, glyf, loca_offs, scale, depth + 1)
        for cont in sub:
            contours.append([
                (int(round(x * m00 + y * m10 + dx)), int(round(x * m01 + y * m11 + dy)), on_c)
                for x, y, on_c in cont
            ])
        if not (cflags & MORE_COMPONENTS):
            break
    return contours


def _build_cmap_fmt4(cmap: dict[int, int]) -> bytes:
    """Build standard OpenType cmap table (version=0, platform=3, encoding=1, Format 4)."""
    cps = sorted(cp for cp in cmap if 0 <= cp <= 0xFFFE and cmap[cp] > 0)
    # Group contiguous codepoints where (gid - cp) is constant
    segs: list[tuple[int, int, int]] = []
    for cp in cps:
        gid = cmap[cp]
        delta = (gid - cp) & 0xFFFF
        if delta >= 0x8000:
            delta -= 0x10000
        if segs and cp == segs[-1][1] + 1 and delta == segs[-1][2]:
            segs[-1] = (segs[-1][0], cp, delta)
        else:
            segs.append((cp, cp, delta))
    segs.append((0xFFFF, 0xFFFF, 1))

    seg_count = len(segs)
    segX2 = seg_count * 2
    search_range = 2 * (1 << (seg_count.bit_length() - 1))
    entry_selector = seg_count.bit_length() - 1
    range_shift = segX2 - search_range

    sub_len = 16 + seg_count * 8
    sub = bytearray(struct.pack(">HHHHHHH", 4, sub_len, 0, segX2, search_range, entry_selector, range_shift))
    for _s, e, _d in segs:
        sub.extend(struct.pack(">H", e))
    sub.extend(b"\x00\x00")  # reservedPad
    for s, _e, _d in segs:
        sub.extend(struct.pack(">H", s))
    for _s, _e, d in segs:
        sub.extend(struct.pack(">h", d))
    for _ in segs:
        sub.extend(b"\x00\x00")  # idRangeOffset = 0

    hdr = struct.pack(">HHHH I", 0, 1, 3, 1, 12)
    return hdr + bytes(sub)


def compile_ttf_to_sfon(ttf_path: Path, stock_sfon_blob: bytes) -> bytes:
    """Compile any TrueType `.ttf` font into Spreadtrum `sfon` FMT=3, preserving all stock codepoints."""
    stock = _parse_sfon_stock(stock_sfon_blob)
    ttf = ttf_path.read_bytes()
    tables = _parse_ttf_tables(ttf)
    required = (b"head", b"hhea", b"maxp", b"hmtx", b"loca", b"glyf", b"cmap")
    missing = [t.decode() for t in required if t not in tables]
    if missing:
        raise ValueError(f"TTF missing required tables {missing}: {ttf_path}")

    upem, = struct.unpack_from(">H", tables[b"head"], 18)
    idx_to_loc_fmt, = struct.unpack_from(">h", tables[b"head"], 50)
    num_hmetrics, = struct.unpack_from(">H", tables[b"hhea"], 34)
    num_ttf_glyphs, = struct.unpack_from(">H", tables[b"maxp"], 4)

    loca_raw = tables[b"loca"]
    if idx_to_loc_fmt == 0:
        loca_offs = [v * 2 for v in struct.unpack_from(f">{num_ttf_glyphs + 1}H", loca_raw, 0)]
    else:
        loca_offs = list(struct.unpack_from(f">{num_ttf_glyphs + 1}I", loca_raw, 0))

    hmtx_raw = tables[b"hmtx"]
    adv_widths: list[int] = []
    for i in range(num_ttf_glyphs):
        idx = min(i, num_hmetrics - 1)
        aw, = struct.unpack_from(">H", hmtx_raw, idx * 4)
        adv_widths.append(aw)

    # Parse TTF cmap (prefer Format 4 BMP, or Format 12 filtered to BMP)
    cmap_raw = tables[b"cmap"]
    _cv, n_enc = struct.unpack_from(">HH", cmap_raw, 0)
    ttf_cmap: dict[int, int] = {}
    chosen_off = None
    for i in range(n_enc):
        pid, eid, soff = struct.unpack_from(">HHI", cmap_raw, 4 + i * 8)
        if (pid == 3 and eid in (1, 10)) or pid == 0:
            fmt, = struct.unpack_from(">H", cmap_raw, soff)
            if fmt == 4 and chosen_off is None:
                chosen_off = soff
            elif fmt == 12:
                chosen_off = soff
    if chosen_off is None:
        raise ValueError(f"TTF has no supported Unicode cmap (fmt 4/12): {ttf_path}")
    cfmt, = struct.unpack_from(">H", cmap_raw, chosen_off)
    if cfmt == 4:
        _f, _l, _lg, segX2 = struct.unpack_from(">HHHH", cmap_raw, chosen_off)
        sc = segX2 // 2
        p = chosen_off + 14
        ec = struct.unpack_from(f">{sc}H", cmap_raw, p); p += sc * 2 + 2
        st = struct.unpack_from(f">{sc}H", cmap_raw, p); p += sc * 2
        idd = struct.unpack_from(f">{sc}h", cmap_raw, p); p += sc * 2
        rop = p
        iro = struct.unpack_from(f">{sc}H", cmap_raw, p)
        for i in range(sc):
            if ec[i] == 0xFFFF:
                break
            for cp in range(st[i], ec[i] + 1):
                if iro[i] == 0:
                    g = (cp + idd[i]) & 0xFFFF
                else:
                    gv, = struct.unpack_from(">H", cmap_raw, rop + i * 2 + iro[i] + (cp - st[i]) * 2)
                    g = (gv + idd[i]) & 0xFFFF if gv else 0
                if g and cp <= 0xFFFE:
                    ttf_cmap[cp] = g
    elif cfmt == 12:
        ngroups, = struct.unpack_from(">I", cmap_raw, chosen_off + 12)
        for i in range(ngroups):
            s_cp, e_cp, s_gid = struct.unpack_from(">III", cmap_raw, chosen_off + 16 + i * 12)
            for cp in range(s_cp, min(e_cp, 0xFFFE) + 1):
                ttf_cmap[cp] = s_gid + (cp - s_cp)

    # Start with ALL stock glyph records and stock cmap so every single stock GID & composite ref stays intact!
    target_upem = stock["upem"]  # 1000
    scale = target_upem / upem
    # Auto-normalize fonts with oversized cap-height (e.g., Besans.ttf 'H' = 1214 vs normal ~700)
    # so glyphs render at normal UI height without vertical clipping on the 128x160 LCD.
    h_gid = ttf_cmap.get(ord("H"))
    if h_gid is not None and h_gid + 1 < len(loca_offs) and loca_offs[h_gid + 1] > loca_offs[h_gid]:
        _nc, _x0, hy0, _x1, hy1 = struct.unpack_from(">hhhhh", tables[b"glyf"], loca_offs[h_gid])
        scaled_h = (hy1 - hy0) * scale
        if scaled_h > 780.0:
            norm = 700.0 / scaled_h
            scale *= norm
            print(f"  [FONT] Normalizing oversized cap-height ('H'={scaled_h:.0f} -> 700, factor={norm:.3f}x)")
    default_adv = stock["default_adv_u8"]

    final_glyphs: dict[int, bytes] = dict(stock["glyph_blobs"])
    final_cmap: dict[int, int] = dict(stock["cmap"])

    replaced_cps = 0
    adv_norm = (scale * upem) / target_upem
    for cp, ttf_gid in sorted(ttf_cmap.items()):
        if cp not in final_cmap:
            continue
        stock_gid = final_cmap[cp]
        contours = _decode_ttf_glyph_contours(ttf_gid, tables[b"glyf"], loca_offs, scale)
        adv_u8 = max(1, min(255, int(round(adv_widths[ttf_gid] * adv_norm * 32.0 / upem))))
        final_glyphs[stock_gid] = _encode_sfon_simple_glyph(contours, adv_u8, default_adv)
        replaced_cps += 1

    # Also ensure every composite reference in untouched stock glyphs is still valid
    # (note: accented Latin glyphs that were composite in stock might reference 'A','e','o', etc.,
    # which we replaced cleanly with simple outlines — still valid! And all stock GIDs remain present.)

    # Build contiguous GID ranges
    sorted_gids = sorted(final_glyphs.keys())
    ranges: list[tuple[int, int, int]] = []  # (start_gid, end_gid, base_idx)
    idx = 0
    for gid in sorted_gids:
        if ranges and gid == ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], gid, ranges[-1][2])
        else:
            ranges.append((gid, gid, idx))
        idx += 1

    num_glyphs = len(sorted_gids)
    num_ranges = len(ranges)

    # Build cmap + header
    cmap_tbl = _build_cmap_fmt4(final_cmap)
    cmap_off = 0x2C
    strike_off = align4(cmap_off + len(cmap_tbl))
    top_hdr = struct.pack(
        ">4sI4sHHHHIIIII I",
        b"sfon",
        1,
        stock["stag"],
        3,
        1,
        stock["flags"],
        target_upem,
        cmap_off,
        0, 0, 0, 0,
        strike_off,
    )

    shdr = bytearray(stock["shdr"])
    struct.pack_into(">HIH", shdr, 26, num_glyphs, 32, num_ranges)

    tbl_sz = num_ranges * 6 + num_glyphs * 4
    data_start_rel = 34 + tbl_sz - 32  # offsets are relative to strike_off + 32!

    gdata = bytearray()
    rel_offs: list[int] = []
    for gid in sorted_gids:
        rel_offs.append(data_start_rel + len(gdata))
        gdata.extend(final_glyphs[gid])

    out = bytearray(top_hdr)
    out.extend(cmap_tbl)
    while len(out) < strike_off:
        out.append(0)
    out.extend(shdr)
    for _s, e, _b in ranges:
        out.extend(struct.pack(">H", e))
    for s, _e, _b in ranges:
        out.extend(struct.pack(">H", s))
    for _s, _e, b in ranges:
        out.extend(struct.pack(">H", b))
    for ro in rel_offs:
        out.extend(struct.pack(">I", ro))
    out.extend(gdata)

    # Self-verify compiled sfon parses & every glyph decodes completely
    _verify_sfon_binary(bytes(out))
    print(f"  [FONT] Compiled {ttf_path.name} -> latn.sfon ({len(out):,} B, {replaced_cps} codepoints replaced, {num_glyphs} total glyphs)")
    return bytes(out)


def _verify_sfon_binary(blob: bytes) -> None:
    parsed = _parse_sfon_stock(blob)
    for gid, gb in parsed["glyph_blobs"].items():
        p = 0
        gf = gb[p]; p += 1
        if gf & 8:
            p += 1
        if gf & 1:
            continue
        fp = gb[p]; p += 1
        npts = gb[p] if (fp & 1) else struct.unpack_from(">H", gb, p)[0]
        p += 1 if (fp & 1) else 2
        ncont = gb[p] if (fp & 2) else struct.unpack_from(">H", gb, p)[0]
        p += 1 if (fp & 2) else 2
        if npts == 0 or ncont == 0:
            assert p == len(gb), f"sfon glyph {gid} trailing bytes"
            continue
        flags: list[int] = []
        while len(flags) < npts:
            f = gb[p]; p += 1
            flags.append(f)
            if f & 8:
                rep = gb[p]; p += 1
                flags.extend([f] * rep)
        for f in flags:
            if f & 2:
                p += 1
            elif not (f & 16):
                p += 2
        for f in flags:
            if f & 4:
                p += 1
            elif not (f & 32):
                p += 2
        p += ncont * (1 if (fp & 4) else 2)
        assert p == len(gb), f"sfon glyph {gid} consumed {p} != {len(gb)}"


# ---------------------------------------------------------------------------
# Audio Loader & Optional ffmpeg Transcoder
# ---------------------------------------------------------------------------

def detect_audio_type(blob: bytes, ext: str) -> int:
    if blob[:3] == b"ID3" or (len(blob) >= 2 and blob[0] == 0xFF and (blob[1] & 0xE0) == 0xE0):
        return 6  # MP3
    if blob[:4] == b"RIFF" and blob[8:12] == b"WAVE":
        return 5  # WAV
    if blob[:4] == b"MThd":
        return 0  # MIDI
    if ext == ".mp3":
        return 6
    if ext == ".wav":
        return 5
    if ext in (".mid", ".midi"):
        return 0
    return 5


def load_audio_for_slot(path: Path, stock_ring_type: int) -> tuple[int, bytes]:
    ext = path.suffix.lower()
    raw = path.read_bytes()
    actual_type = detect_audio_type(raw, ext)
    if actual_type == stock_ring_type:
        return actual_type, raw

    # If replacing an MP3 (type=6) slot with a WAV, transcode to genuine MP3 via ffmpeg if available
    if stock_ring_type == 6 and actual_type == 5:
        ffmpeg = shutil.which("ffmpeg")
        if ffmpeg:
            with tempfile.NamedTemporaryFile(suffix=".mp3", delete=False) as tf:
                tmp_mp3 = Path(tf.name)
            try:
                cmd = [
                    ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                    "-i", str(path), "-ar", "22050", "-ac", "1", "-b:a", "48k",
                    "-id3v2_version", "3", str(tmp_mp3),
                ]
                res = subprocess.run(cmd, capture_output=True, text=True)
                if res.returncode == 0 and tmp_mp3.stat().st_size > 128:
                    return 6, tmp_mp3.read_bytes()
            finally:
                if tmp_mp3.exists():
                    tmp_mp3.unlink()

    return actual_type, raw


# ---------------------------------------------------------------------------
# String Table Encoder (Preserves all 14 languages & ID indices)
# ---------------------------------------------------------------------------

def encode_string_entry(text: str, orig_enc: str = "auto") -> bytes:
    if not text:
        return b"\x00"
    is_ascii = all(ord(ch) < 128 for ch in text)
    if is_ascii and orig_enc != "utf16le_0x0080":
        return text.encode("ascii") + b"\x00"
    payload = text.encode("utf-16le")
    return struct.pack("<BBH", 0x80, 0x00, len(payload)) + payload


# ---------------------------------------------------------------------------
# Module Parser & Rebuilder
# ---------------------------------------------------------------------------

def parse_module_subtables(data: bytes, m_abs: int, mod_size: int) -> list[tuple[int, int, int, bytes]]:
    """Return 8 entries `(orig_off, count, orig_size, raw_bytes)`, healing Module 2's NAND bit-flip."""
    raw_st = [struct.unpack_from("<III", data, m_abs + t * 12) for t in range(8)]
    res: list[tuple[int, int, int, bytes]] = []
    for t in range(8):
        o, c, s = raw_st[t]
        if c > 0 and (o >= mod_size or o + s > mod_size):
            prev_end = res[t - 1][0] + res[t - 1][2] if t > 0 else 0x60
            # Find true end: next valid non-empty sub-table offset, else mod_size
            next_bound = mod_size
            for nt in range(t + 1, 8):
                no, nc, ns = raw_st[nt]
                if nc > 0 and prev_end < no <= mod_size:
                    next_bound = no
                    break
            true_s = max(s, next_bound - prev_end)
            print(f"  [HEAL] Sub-table Type {t} (off=0x{o:x}, sz=0x{s:x}) out of bounds (mod_size=0x{mod_size:x}) -> (off=0x{prev_end:x}, sz=0x{true_s:x})")
            o, s = prev_end, true_s
        blob = data[m_abs + o : m_abs + o + s] if (c > 0 or s > 0) else b""
        res.append((o, c, s, blob))
    return res


def rebase_type0_img(old_blob: bytes, old_off: int, new_off: int, count: int, replacements: dict[int, bytes]) -> bytes:
    """Rebuild Type 0 IMG sub-table with optional index->blob replacements (4B aligned)."""
    meta_off, tbl_off = struct.unpack_from("<II", old_blob, 0)
    meta_rel = meta_off - old_off
    tbl_rel = tbl_off - old_off

    metas: list[tuple[int, int, int, int]] = []
    blobs: list[bytes] = []
    for idx in range(count):
        w, h, fmt, isz = struct.unpack_from("<HHII", old_blob, meta_rel + idx * 12)
        doff, = struct.unpack_from("<I", old_blob, tbl_rel + idx * 4)
        if idx in replacements:
            new_b = replacements[idx]
            blobs.append(new_b)
            metas.append((w, h, fmt, len(new_b)))
        else:
            d_rel = doff - old_off
            blobs.append(old_blob[d_rel : d_rel + isz])
            metas.append((w, h, fmt, isz))

    new_meta_off = new_off + 8
    new_tbl_off = new_meta_off + count * 12
    data_rel = align4(8 + count * 12 + count * 4)
    out = bytearray(struct.pack("<II", new_meta_off, new_tbl_off))
    for w, h, fmt, isz in metas:
        out.extend(struct.pack("<HHII", w, h, fmt, isz))
    tbl_pos = len(out)
    out.extend(b"\x00" * (count * 4))
    while len(out) < data_rel:
        out.append(0)
    for idx, b in enumerate(blobs):
        # Match stock 4B alignment between images
        while len(out) & 3:
            out.append(0)
        struct.pack_into("<I", out, tbl_pos + idx * 4, new_off + len(out))
        out.extend(b)
    return bytes(out)


def rebase_type1_anim(old_blob: bytes, old_off: int, new_off: int, count: int, replacements: dict[int, tuple[int, bytes]]) -> bytes:
    """Rebuild Type 1 ANIM sub-table. replacements[idx] = (nframes, anim_blob)."""
    meta_off, tbl_off = struct.unpack_from("<II", old_blob, 0)
    meta_rel = meta_off - old_off
    tbl_rel = tbl_off - old_off

    metas: list[tuple[int, int, int, int, int]] = []
    blobs: list[bytes] = []
    for idx in range(count):
        w, h, fmt, nfr, asz = struct.unpack_from("<HHHHI", old_blob, meta_rel + idx * 12)
        aoff, = struct.unpack_from("<I", old_blob, tbl_rel + idx * 4)
        if idx in replacements:
            new_nfr, new_b = replacements[idx]
            blobs.append(new_b)
            metas.append((w, h, fmt, new_nfr, len(new_b)))
        else:
            a_rel = aoff - old_off
            blobs.append(old_blob[a_rel : a_rel + asz])
            metas.append((w, h, fmt, nfr, asz))

    new_meta_off = new_off + 8
    new_tbl_off = new_meta_off + count * 12
    data_rel = align4(8 + count * 12 + count * 4)
    out = bytearray(struct.pack("<II", new_meta_off, new_tbl_off))
    for w, h, fmt, nfr, asz in metas:
        out.extend(struct.pack("<HHHHI", w, h, fmt, nfr, asz))
    tbl_pos = len(out)
    out.extend(b"\x00" * (count * 4))
    while len(out) < data_rel:
        out.append(0)
    for idx, b in enumerate(blobs):
        while len(out) & 3:
            out.append(0)
        struct.pack_into("<I", out, tbl_pos + idx * 4, new_off + len(out))
        out.extend(b)
    return bytes(out)


def rebase_type2_ring(old_blob: bytes, old_off: int, new_off: int, count: int, replacements: dict[int, tuple[int, bytes]]) -> bytes:
    """Rebuild Type 2 RING sub-table. replacements[idx] = (ring_type, audio_bytes)."""
    entries: list[tuple[int, bytes]] = []
    for idx in range(count):
        rt, rsz, ro = struct.unpack_from("<III", old_blob, idx * 12)
        if idx in replacements:
            entries.append(replacements[idx])
        else:
            r_rel = ro - old_off
            entries.append((rt, old_blob[r_rel : r_rel + rsz]))

    out = bytearray(count * 12)
    for idx, (rt, b) in enumerate(entries):
        while len(out) & 3:
            out.append(0)
        struct.pack_into("<III", out, idx * 12, rt, len(b), new_off + len(out))
        out.extend(b)
    return bytes(out)


def rebase_type3_text(old_blob: bytes, old_off: int, new_off: int, count: int, num_langs: int, overrides: dict[tuple[int, int], str] | None = None) -> bytes:
    """Rebase (and optionally patch strings in) Type 3 TEXT sub-table."""
    if not overrides:
        # Fast exact pointer delta rebase
        delta = new_off - old_off
        if delta == 0:
            return old_blob
        buf = bytearray(old_blob)
        for li in range(num_langs):
            loff, lsz = struct.unpack_from("<II", buf, li * 8)
            if loff == 0 and lsz == 0:
                continue
            struct.pack_into("<II", buf, li * 8, loff + delta, lsz)
            l_rel = loff - old_off
            for si in range(count):
                so, = struct.unpack_from("<I", buf, l_rel + si * 4)
                if so != 0:
                    struct.pack_into("<I", buf, l_rel + si * 4, so + delta)
        return bytes(buf)

    # Full rebuild when strings are overridden
    out = bytearray(num_langs * 8)
    lang_entries = [struct.unpack_from("<II", old_blob, li * 8) for li in range(num_langs)]
    for li in range(num_langs):
        loff, lsz = lang_entries[li]
        if loff == 0 and lsz == 0:
            continue
        l_rel = loff - old_off
        old_offs = struct.unpack_from(f"<{count}I", old_blob, l_rel)
        # Estimate end of this language's pool
        pool_end = len(old_blob)
        for nli in range(li + 1, num_langs):
            nloff, _ = lang_entries[nli]
            if nloff > loff:
                first_s, = struct.unpack_from("<I", old_blob, nloff - old_off)
                if old_offs[0] < first_s <= old_off + len(old_blob):
                    pool_end = first_s - old_off
                    break
        str_blobs: list[bytes] = []
        for si in range(count):
            if (li, si) in overrides:
                raw_s = encode_string_entry(overrides[(li, si)])
            else:
                sr_start = old_offs[si] - old_off
                sr_end = (old_offs[si + 1] - old_off) if (si + 1 < count and old_offs[si] <= old_offs[si + 1]) else pool_end
                raw_s = old_blob[sr_start:sr_end]
            str_blobs.append(raw_s)

        while len(out) & 3:
            out.append(0)
        new_loff_rel = len(out)
        tbl_pos = new_loff_rel
        out.extend(b"\x00" * (count * 4))
        pool_start_rel = len(out)
        for si, sb in enumerate(str_blobs):
            struct.pack_into("<I", out, tbl_pos + si * 4, new_off + len(out))
            out.extend(sb)
        pool_sz = len(out) - new_loff_rel
        struct.pack_into("<II", out, li * 8, new_off + new_loff_rel, pool_sz)
    return bytes(out)


def rebase_type4_font(old_blob: bytes, old_off: int, new_off: int, count: int, num_langs: int, replacements: dict[int, bytes]) -> bytes:
    """Rebuild Type 4 FONT sub-table. replacements[font_id] = sfon_bytes."""
    fids: list[int] = []
    lang_blobs: list[list[tuple[int, bytes]]] = []
    unique_blobs: dict[int, bytes] = {}

    for idx in range(count):
        fid, fdesc_off = struct.unpack_from("<II", old_blob, idx * 8)
        fids.append(fid)
        d_rel = fdesc_off - old_off
        pairs = [struct.unpack_from("<II", old_blob, d_rel + li * 8) for li in range(num_langs)]
        if fid in replacements:
            unique_blobs[fid] = replacements[fid]
            lang_blobs.append([(fid, replacements[fid])] * num_langs)
        else:
            # Deduplicate identical offsets within this font slot
            uniq_keys: dict[tuple[int, int], bytes] = {}
            row: list[tuple[int, bytes]] = []
            for fsz, foff in pairs:
                if fsz == 0:
                    row.append((-1, b""))
                else:
                    k = (fsz, foff)
                    if k not in uniq_keys:
                        f_rel = foff - old_off
                        uniq_keys[k] = old_blob[f_rel : f_rel + fsz]
                    row.append((foff, uniq_keys[k]))
            lang_blobs.append(row)

    out = bytearray(count * 8)
    desc_positions: list[int] = []
    for idx, fid in enumerate(fids):
        while len(out) & 3:
            out.append(0)
        dpos = len(out)
        desc_positions.append(dpos)
        struct.pack_into("<II", out, idx * 8, fid, new_off + dpos)
        out.extend(b"\x00" * (num_langs * 8))

    written_cache: dict[tuple[int, int], int] = {}
    for idx, row in enumerate(lang_blobs):
        dpos = desc_positions[idx]
        for li, (key_off, fblob) in enumerate(row):
            if not fblob:
                struct.pack_into("<II", out, dpos + li * 8, 0, 0)
                continue
            ck = (id(fblob), len(fblob))
            if ck not in written_cache:
                while len(out) & 3:
                    out.append(0)
                written_cache[ck] = new_off + len(out)
                out.extend(fblob)
            struct.pack_into("<II", out, dpos + li * 8, len(fblob), written_cache[ck])
    return bytes(out)


def rebase_type5_data(old_blob: bytes, old_off: int, new_off: int, count: int) -> bytes:
    delta = new_off - old_off
    if delta == 0:
        return old_blob
    buf = bytearray(old_blob)
    for idx in range(count):
        dt, ds, do = struct.unpack_from("<III", buf, idx * 12)
        struct.pack_into("<III", buf, idx * 12, dt, ds, do + delta)
    return bytes(buf)


def rebuild_module(
    data: bytes,
    m_abs: int,
    mod_size: int,
    num_langs: int,
    img_reps: dict[int, bytes] | None = None,
    anim_reps: dict[int, tuple[int, bytes]] | None = None,
    ring_reps: dict[int, tuple[int, bytes]] | None = None,
    text_overrides: dict[tuple[int, int], str] | None = None,
    font_reps: dict[int, bytes] | None = None,
) -> bytes:
    subtables = parse_module_subtables(data, m_abs, mod_size)
    hdr = bytearray(0x60)
    body = bytearray()

    for t in range(8):
        old_o, cnt, old_s, blob = subtables[t]
        new_o = align4(0x60 + len(body))
        while 0x60 + len(body) < new_o:
            body.append(0)
        if cnt == 0:
            struct.pack_into("<III", hdr, t * 12, new_o, 0, 0)
            continue

        if t == 0:
            new_b = rebase_type0_img(blob, old_o, new_o, cnt, img_reps or {})
        elif t == 1:
            new_b = rebase_type1_anim(blob, old_o, new_o, cnt, anim_reps or {})
        elif t == 2:
            new_b = rebase_type2_ring(blob, old_o, new_o, cnt, ring_reps or {})
        elif t == 3:
            new_b = rebase_type3_text(blob, old_o, new_o, cnt, num_langs, text_overrides)
        elif t == 4:
            new_b = rebase_type4_font(blob, old_o, new_o, cnt, num_langs, font_reps or {})
        elif t == 5:
            new_b = rebase_type5_data(blob, old_o, new_o, cnt)
        else:
            new_b = blob  # Type 6 COLOR & Type 7 RECT have no internal offsets

        struct.pack_into("<III", hdr, t * 12, new_o, cnt, len(new_b))
        body.extend(new_b)

    while (0x60 + len(body)) & 3:
        body.append(0)
    return bytes(hdr + body)


# ---------------------------------------------------------------------------
# Asset Discovery from `custom_assets/`
# ---------------------------------------------------------------------------

def _collect_frame_pngs(folder: Path) -> list[Path]:
    return sorted(p for p in folder.iterdir() if p.is_file() and p.suffix.lower() == ".png")


def _find_first_file(folder: Path, stem: str, exts: tuple[str, ...]) -> Path | None:
    if not folder.is_dir():
        return None
    for ext in exts:
        p = folder / f"{stem}{ext}"
        if p.is_file():
            return p
    return None


def _read_stock_img_info(data: bytes, m_abs: int, idx: int) -> tuple[int, int, int, bytes]:
    o0, _c0, _s0 = struct.unpack_from("<III", data, m_abs)
    meta_off, tbl_off = struct.unpack_from("<II", data, m_abs + o0)
    w, h, fmt, isz = struct.unpack_from("<HHII", data, m_abs + meta_off + idx * 12)
    doff, = struct.unpack_from("<I", data, m_abs + tbl_off + idx * 4)
    return w, h, fmt, data[m_abs + doff : m_abs + doff + isz]


def _read_stock_anim_info(data: bytes, m_abs: int, idx: int) -> tuple[int, int, int, int, bytes]:
    o1, _c1, _s1 = struct.unpack_from("<III", data, m_abs + 12)
    meta_off, tbl_off = struct.unpack_from("<II", data, m_abs + o1)
    w, h, fmt, nfr, asz = struct.unpack_from("<HHHHI", data, m_abs + meta_off + idx * 12)
    aoff, = struct.unpack_from("<I", data, m_abs + tbl_off + idx * 4)
    return w, h, fmt, nfr, data[m_abs + aoff : m_abs + aoff + asz]


def _read_stock_ring_type(data: bytes, m_abs: int, idx: int) -> int:
    o2, _c2, _s2 = struct.unpack_from("<III", data, m_abs + 24)
    rt, _rsz, _roff = struct.unpack_from("<III", data, m_abs + o2 + idx * 12)
    return rt


def repack_mmires(base_path: Path, assets_dir: Path, out_path: Path, dry_run: bool = False) -> dict:
    print(f"=== MMIRES Repacker ===")
    print(f"Base  : {base_path}")
    print(f"Assets: {assets_dir}")
    print(f"Out   : {out_path}")

    raw_full = base_path.read_bytes()
    if raw_full[:8] != b"sres0001":
        raise ValueError(f"Invalid sres0001 magic in {base_path}")

    sres_hdr = bytearray(raw_full[:0x14C])
    tres_off = struct.unpack_from("<I", sres_hdr, 16)[0]
    tres_sz = struct.unpack_from("<I", sres_hdr, 20)[0]

    # Top directory entries (logo[0], logo[1], lang, cscs)
    top_tags = []
    for off in range(0x11C, 0x14C, 12):
        tag = sres_hdr[off : off + 4].decode("ascii")
        toff, tsz = struct.unpack_from("<II", sres_hdr, off + 4)
        top_tags.append((off, tag, toff, tsz))

    logo_blobs: list[bytes] = []
    logo_trailers: list[bytes] = []
    lang_blob = b""
    cscs_blob = b""
    for _off, tag, toff, tsz in top_tags:
        b = raw_full[toff : toff + tsz]
        if tag == "logo":
            logo_blobs.append(b)
            logo_trailers.append(raw_full[toff + tsz : toff + tsz + 12])
        elif tag == "lang":
            lang_blob = b
        elif tag == "cscs":
            cscs_blob = b

    num_langs = (len(lang_blob) - 4) // 24

    # Parse tres0001 header & module offsets
    tres_hdr_prefix = bytearray(raw_full[tres_off : tres_off + 0x318])
    mod_slots: list[tuple[int, int]] = []  # (mod_id, rel_off)
    for mid in range(128):
        ro, = struct.unpack_from("<I", tres_hdr_prefix, 0x14 + mid * 4)
        if ro != 0:
            mod_slots.append((mid, ro))
    mod_abs_map: dict[int, tuple[int, int]] = {}
    for i, (mid, ro) in enumerate(mod_slots):
        next_ro = mod_slots[i + 1][1] if i + 1 < len(mod_slots) else tres_sz
        mod_abs_map[mid] = (tres_off + ro, next_ro - ro)

    # Track modifications per module
    img_reps: dict[int, dict[int, bytes]] = {}
    anim_reps: dict[int, dict[int, tuple[int, bytes]]] = {}
    ring_reps: dict[int, dict[int, tuple[int, bytes]]] = {}
    text_overrides: dict[int, dict[tuple[int, int], str]] = {}
    font_reps: dict[int, dict[int, bytes]] = {}
    stats: dict[str, int] = {"logos": 0, "wallpapers": 0, "images": 0, "animations": 0, "audio": 0, "fonts": 0, "strings": 0}

    # --- 1. Top-level Boot & Shutdown Logos ---
    logos_dir = assets_dir / "logos"
    for li, fname in ((0, "boot_logo.png"), (1, "shutdown_logo.png")):
        lp = logos_dir / fname
        if lp.is_file():
            w, h = 128, 160
            rgba = load_png_resized(lp, w, h)
            bmp = encode_bmp_0x1003(w, h, rgba)
            logo_blobs[li] = bmp
            logo_trailers[li] = struct.pack("<HHII", w, h, 1, len(bmp))
            stats["logos"] += 1
            print(f"  [LOGO] logo[{li}] <- {lp.name} ({w}x{h} BMP 0x1003, {len(bmp):,} B)")

    # --- 2. Wallpapers (Module 39 ABMP) ---
    wp_dir = assets_dir / "wallpapers"
    for stem, (mid, idx) in WALLPAPER_MAP.items():
        wp = _find_first_file(wp_dir, stem, (".png",))
        if wp:
            m_abs, _ = mod_abs_map[mid]
            sw, sh, _fmt, _sb = _read_stock_img_info(raw_full, m_abs, idx)
            rgba = load_png_resized(wp, sw, sh)
            abmp = encode_abmp(sw, sh, rgba, max_colors=511, allow_crop=False)
            img_reps.setdefault(mid, {})[idx] = abmp
            stats["wallpapers"] += 1
            print(f"  [WALL] mod{mid:02d} img{idx:04d} <- {wp.name} ({sw}x{sh} ABMP, {len(abmp):,} B)")

    # --- 3. Full-Screen SGIF Boot/Shutdown Animations ---
    anims_dir = assets_dir / "animations"
    for stem, (mid, idx) in SGIF_MAP.items():
        m_abs, _ = mod_abs_map[mid]
        sw, sh, _fmt, sblob = _read_stock_img_info(raw_full, m_abs, idx)
        # Note: SGIF header stores actual GIF display (h=160, w=128) -> width=128, height=160
        if sblob[:4] == b"SGIF":
            _, gh, gw, _ = struct.unpack_from(">HHHH", sblob, 4)
            tw, th = gw, gh  # 128, 160
        else:
            tw, th = sw, sh
        gif_file = _find_first_file(anims_dir, stem, (".gif",))
        frame_dir = anims_dir / stem
        if gif_file:
            gif_bytes = gif_file.read_bytes()
            sgif = wrap_sgif(gif_bytes, tw, th)
            img_reps.setdefault(mid, {})[idx] = sgif
            stats["animations"] += 1
            print(f"  [SGIF] mod{mid:02d} img{idx:04d} <- {gif_file.name} ({tw}x{th}, {len(sgif):,} B)")
        elif frame_dir.is_dir():
            fpngs = _collect_frame_pngs(frame_dir)
            if fpngs:
                frames = [load_png_resized(p, tw, th) for p in fpngs]
                gif_bytes = encode_gif89a_from_rgba(frames, tw, th, delay_cs=7, loop=1)
                sgif = wrap_sgif(gif_bytes, tw, th)
                img_reps.setdefault(mid, {})[idx] = sgif
                stats["animations"] += 1
                print(f"  [SGIF] mod{mid:02d} img{idx:04d} <- {frame_dir.name}/ ({len(frames)} frames, {tw}x{th}, {len(sgif):,} B)")

    # --- 4. Generic IMG Drop-Ins (`custom_assets/images/modXX_imgYYYY.png` or `.gif`) ---
    imgs_dir = assets_dir / "images"
    if imgs_dir.is_dir():
        for p in sorted(imgs_dir.iterdir()):
            m = re.match(r"mod(\d+)_img(\d+)", p.stem, re.IGNORECASE)
            if not m or not p.is_file():
                continue
            mid, idx = int(m.group(1)), int(m.group(2))
            if mid not in mod_abs_map:
                continue
            m_abs, _ = mod_abs_map[mid]
            sw, sh, _fmt, sblob = _read_stock_img_info(raw_full, m_abs, idx)
            if sblob[:2] == b"BM" and p.suffix.lower() == ".png":
                rgba = load_png_resized(p, sw, sh)
                enc = encode_bmp_0x1003(sw, sh, rgba)
            elif sblob[:4] in (b"ABMP", b"ABMR") and p.suffix.lower() == ".png":
                rgba = load_png_resized(p, sw, sh)
                enc = encode_abmp(sw, sh, rgba, max_colors=511 if sw * sh > 4096 else 255)
            elif sblob[:4] == b"SGIF" and p.suffix.lower() == ".gif":
                _, gh, gw, _ = struct.unpack_from(">HHHH", sblob, 4)
                enc = wrap_sgif(p.read_bytes(), gw, gh)
            else:
                continue
            img_reps.setdefault(mid, {})[idx] = enc
            stats["images"] += 1
            print(f"  [IMG ] mod{mid:02d} img{idx:04d} <- {p.name} ({len(enc):,} B)")

    # --- 5. Structured ANIM (`SMOVARGB` / `VM`) Drop-Ins ---
    if anims_dir.is_dir():
        candidates: list[tuple[int, int, Path]] = []
        for stem, (mid, idx) in ANIM_MAP.items():
            fd = anims_dir / stem
            if fd.is_dir():
                candidates.append((mid, idx, fd))
        for fd in sorted(anims_dir.iterdir()):
            if not fd.is_dir():
                continue
            m = re.match(r"mod(\d+)_anim(\d+)", fd.name, re.IGNORECASE)
            if m:
                candidates.append((int(m.group(1)), int(m.group(2)), fd))

        seen_anim: set[tuple[int, int]] = set()
        for mid, idx, fd in candidates:
            if (mid, idx) in seen_anim or mid not in mod_abs_map:
                continue
            fpngs = _collect_frame_pngs(fd)
            if not fpngs:
                continue
            seen_anim.add((mid, idx))
            m_abs, _ = mod_abs_map[mid]
            aw, ah, _fmt, _nfr, sblob = _read_stock_anim_info(raw_full, m_abs, idx)
            frames = [load_png_resized(p, aw, ah) for p in fpngs]
            if sblob[:8] == b"SMOVARGB":
                enc = encode_smovargb(frames, aw, ah, max_colors=127)
                kind = "SMOVARGB"
            elif sblob[:2] == b"VM":
                enc = encode_vm_rle16(frames, aw, ah)
                kind = "VM_RLE16"
            else:
                continue
            anim_reps.setdefault(mid, {})[idx] = (len(frames), enc)
            stats["animations"] += 1
            print(f"  [ANIM] mod{mid:02d} anim{idx:02d} <- {fd.name}/ ({len(frames)} frames, {aw}x{ah} {kind}, {len(enc):,} B)")

    # --- 6. Audio (`RING` Type 2) Drop-Ins ---
    sounds_dir = assets_dir / "sounds"
    if sounds_dir.is_dir():
        audio_exts = (".mp3", ".wav", ".mid", ".midi")
        # Named slots
        for stem, targets in AUDIO_MAP.items():
            ap = _find_first_file(sounds_dir, stem, audio_exts)
            if not ap:
                continue
            for mid, idx in targets:
                m_abs, _ = mod_abs_map[mid]
                stock_rt = _read_stock_ring_type(raw_full, m_abs, idx)
                new_rt, new_bytes = load_audio_for_slot(ap, stock_rt)
                ring_reps.setdefault(mid, {})[idx] = (new_rt, new_bytes)
                stats["audio"] += 1
                print(f"  [RING] mod{mid:02d} ring{idx:03d} <- {ap.name} (type={new_rt}, {len(new_bytes):,} B)")
        # Generic modXX_ringYYY.*
        for ap in sorted(sounds_dir.iterdir()):
            if not ap.is_file() or ap.suffix.lower() not in audio_exts:
                continue
            m = re.match(r"mod(\d+)_ring(\d+)", ap.stem, re.IGNORECASE)
            if not m:
                continue
            mid, idx = int(m.group(1)), int(m.group(2))
            if mid not in mod_abs_map:
                continue
            m_abs, _ = mod_abs_map[mid]
            stock_rt = _read_stock_ring_type(raw_full, m_abs, idx)
            new_rt, new_bytes = load_audio_for_slot(ap, stock_rt)
            ring_reps.setdefault(mid, {})[idx] = (new_rt, new_bytes)
            stats["audio"] += 1
            print(f"  [RING] mod{mid:02d} ring{idx:03d} <- {ap.name} (type={new_rt}, {len(new_bytes):,} B)")

    # --- 7. Fonts (`sfon` drop-in OR `.ttf` compiler for Module 1 font_id=0 `latn.sfon`) ---
    fonts_dir = assets_dir / "fonts"
    if fonts_dir.is_dir():
        m1_abs, _ = mod_abs_map[1]
        o4, c4, _s4 = struct.unpack_from("<III", raw_full, m1_abs + 4 * 12)
        stock_font0_blob = b""
        for idx in range(c4):
            fid, fdesc = struct.unpack_from("<II", raw_full, m1_abs + o4 + idx * 8)
            if fid == 0:
                fsz, foff = struct.unpack_from("<II", raw_full, m1_abs + fdesc)
                stock_font0_blob = raw_full[m1_abs + foff : m1_abs + foff + fsz]
                break

        direct_sfon = fonts_dir / "mod01_font00_latn.sfon"
        ttf_candidates = sorted(p for p in fonts_dir.iterdir() if p.is_file() and p.suffix.lower() == ".ttf")
        if direct_sfon.is_file():
            sb = direct_sfon.read_bytes()
            _verify_sfon_binary(sb)
            font_reps.setdefault(1, {})[0] = sb
            stats["fonts"] += 1
            print(f"  [FONT] mod01 font00 <- {direct_sfon.name} ({len(sb):,} B, verified)")
        elif ttf_candidates and stock_font0_blob:
            sb = compile_ttf_to_sfon(ttf_candidates[0], stock_font0_blob)
            font_reps.setdefault(1, {})[0] = sb
            stats["fonts"] += 1

        # Generic mod01_fontXX_*.sfon overrides
        for fp in sorted(fonts_dir.iterdir()):
            m = re.match(r"mod01_font(\d+)", fp.stem, re.IGNORECASE)
            if not m or fp.suffix.lower() != ".sfon":
                continue
            fid = int(m.group(1))
            if fid == 0 and 0 in font_reps.get(1, {}):
                continue
            sb = fp.read_bytes()
            _verify_sfon_binary(sb)
            font_reps.setdefault(1, {})[fid] = sb
            stats["fonts"] += 1
            print(f"  [FONT] mod01 font{fid:02d} <- {fp.name} ({len(sb):,} B, verified)")

    # --- 8. Optional Strings Override (`custom_assets/strings_override.json`) ---
    # Format: {"0": {"mod_00": {"123": "New Text"}}} where outer key is lang_index (0..13)
    str_ov_path = assets_dir / "strings_override.json"
    if str_ov_path.is_file():
        ov_data = json.loads(str_ov_path.read_text(encoding="utf-8"))
        for li_str, mod_dict in ov_data.items():
            li = int(li_str)
            for mk, sdict in mod_dict.items():
                mid = int(mk.replace("mod_", ""))
                for si_str, text in sdict.items():
                    text_overrides.setdefault(mid, {})[(li, int(si_str))] = str(text)
                    stats["strings"] += 1
        print(f"  [TEXT] Loaded {stats['strings']} string override(s) from {str_ov_path.name}")

    # --- 9. Rebuild All Modules Contiguously (Healing Module 2!) ---
    tres_body = bytearray()
    new_mod_rels: dict[int, int] = {}
    for mid, _old_ro in mod_slots:
        m_abs, m_sz = mod_abs_map[mid]
        needs_rebuild = (
            mid in img_reps
            or mid in anim_reps
            or mid in ring_reps
            or mid in text_overrides
            or mid in font_reps
            or mid == 2  # Heal raw NAND bit-flipped Type 3 offset in Module 2
        )
        new_rel = align4(0x318 + len(tres_body))
        while 0x318 + len(tres_body) < new_rel:
            tres_body.append(0)
        new_mod_rels[mid] = new_rel

        if needs_rebuild:
            m_bytes = rebuild_module(
                raw_full, m_abs, m_sz, num_langs,
                img_reps=img_reps.get(mid),
                anim_reps=anim_reps.get(mid),
                ring_reps=ring_reps.get(mid),
                text_overrides=text_overrides.get(mid),
                font_reps=font_reps.get(mid),
            )
            tres_body.extend(m_bytes)
        else:
            tres_body.extend(raw_full[m_abs : m_abs + m_sz])

    while (0x318 + len(tres_body)) & 3:
        tres_body.append(0)

    new_tres_sz = 0x318 + len(tres_body)
    struct.pack_into("<I", tres_hdr_prefix, 0x10, new_tres_sz)
    for mid, new_rel in new_mod_rels.items():
        struct.pack_into("<I", tres_hdr_prefix, 0x14 + mid * 4, new_rel)

    # --- 10. Assemble Tail Sections (`logo[0]`, `logo[1]`, `lang`, `cscs`) & Update `sres0001` ---
    out = bytearray(sres_hdr)
    out.extend(tres_hdr_prefix)
    out.extend(tres_body)

    # Align before logo[0]
    while len(out) & 3:
        out.append(0)

    logo_meta: list[tuple[int, int]] = []
    for li, lblob in enumerate(logo_blobs):
        loff = len(out)
        out.extend(lblob)
        out.extend(logo_trailers[li])  # Exact 12-byte (w, h, 1, bmp_size) trailer
        while len(out) & 3:
            out.append(0)
        logo_meta.append((loff, len(lblob)))

    lang_off = len(out)
    out.extend(lang_blob)
    while len(out) & 3:
        out.append(0)

    cscs_off = len(out)
    out.extend(cscs_blob)

    used_sz = len(out)
    if used_sz > TARGET_PART_SIZE:
        raise RuntimeError(f"Repacked MMIRES ({used_sz:,} B) exceeds 24 MiB partition ({TARGET_PART_SIZE:,} B)!")

    # Patch sres0001 header & top directory tags
    struct.pack_into("<I", out, 20, new_tres_sz)
    li_cursor = 0
    for slot_off, tag, _old_off, _old_sz in top_tags:
        if tag == "logo":
            toff, tsz = logo_meta[li_cursor]
            li_cursor += 1
        elif tag == "lang":
            toff, tsz = lang_off, len(lang_blob)
        elif tag == "cscs":
            toff, tsz = cscs_off, len(cscs_blob)
        else:
            continue
        struct.pack_into("<II", out, slot_off + 4, toff, tsz)

    # Pad to exact 24 MiB with 0xFF
    out.extend(b"\xFF" * (TARGET_PART_SIZE - used_sz))
    sha = hashlib.sha256(out).hexdigest()
    headroom = TARGET_PART_SIZE - used_sz

    print(f"\nUsed space : {used_sz:,} B ({used_sz / (1024 * 1024):.2f} MiB)")
    print(f"Free 0xFF  : {headroom:,} B ({headroom / (1024 * 1024):.2f} MiB)")
    print(f"Total size : {len(out):,} B (exact 24.00 MiB)")
    print(f"SHA-256    : {sha}")
    print(f"Applied    : {stats}")

    if not dry_run:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(bytes(out))
        print(f"Saved      : {out_path}")

    return {
        "out_path": str(out_path),
        "used_bytes": used_sz,
        "free_bytes": headroom,
        "total_bytes": len(out),
        "sha256": sha,
        "stats": stats,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Repack Spreadtrum/UNISOC Mocor sres0001 MMIRES partition.")
    parser.add_argument("--base", default=str(DEFAULT_BASE), help="Base 14_mmires_res_240x320.bin")
    parser.add_argument("--assets", default=str(DEFAULT_ASSETS), help="custom_assets directory")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="Output repacked partition path")
    parser.add_argument("--dry-run", action="store_true", help="Build and verify in memory without writing file")
    args = parser.parse_args()
    repack_mmires(Path(args.base), Path(args.assets), Path(args.out), dry_run=args.dry_run)


if __name__ == "__main__":
    main()
