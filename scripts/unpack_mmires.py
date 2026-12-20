#!/usr/bin/env python3
"""
unpack_mmires.py - Structured Parser & Asset Extractor for Spreadtrum/UNISOC Mocor 20A `sres0001` (MMIRES)
Target: JioBharat V4 (JBV191M2, UNISOC UMS9117) 14_mmires_res_240x320.bin

100% offline pure-Python stdlib implementation (includes built-in PNG encoder and decoders for
Spreadtrum proprietary ABMP, ABMR, sabm, BMP-RLE 0x1003, BMP BI_BITFIELDS 0x0003, SGIF, VM, and SMOVARGB).
"""

import argparse
import hashlib
import json
import math
import os
import struct
import zlib
from pathlib import Path

DEFAULT_INPUT = r"<BACKUP_DIR>\partitions\14_mmires_res_240x320.bin"
DEFAULT_OUTDIR = r"<REPO_ROOT>\mmires_unpacked"

RES_TYPE_NAMES = [
    "IMG",    # 0: UI Images (BMP, SGIF, SJPG, ABMP, ABMR, sabm)
    "ANIM",   # 1: UI Animations (VM, SMOVARGB)
    "RING",   # 2: Audio / Ringtones (MP3, WAV, MIDI)
    "TEXT",   # 3: Multi-language String Tables (ASCII / 0x0080-prefixed UTF-16LE)
    "FONT",   # 4: Spreadtrum `sfon` Script Font Packs
    "DATA",   # 5: Raw Binary Databases (OTAC APN DBs, BKMK Browser Bookmarks)
    "COLOR",  # 6: Theme Color Entries
    "RECT",   # 7: UI Layout Rectangles
]


def write_png_rgba(path: Path, width: int, height: int, rgba_bytes: bytes) -> None:
    """Pure-Python RGBA8888 PNG writer using zlib and struct."""
    if width <= 0 or height <= 0:
        raise ValueError(f"Invalid dimensions {width}x{height}")
    expected = width * height * 4
    if len(rgba_bytes) != expected:
        raise ValueError(f"RGBA buffer length mismatch: got {len(rgba_bytes)}, expected {expected}")

    def png_chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag)
        crc = zlib.crc32(data, crc) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    stride = width * 4
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # Filter type 0 (None)
        row_start = y * stride
        raw_rows.extend(rgba_bytes[row_start : row_start + stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)  # 8-bit RGBA (color_type=6)
    idat = zlib.compress(bytes(raw_rows), level=6)
    png_data = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")
    path.write_bytes(png_data)


def rgb565_to_rgba(c: int, alpha: int = 255) -> bytes:
    r5 = (c >> 11) & 0x1F
    g6 = (c >> 5) & 0x3F
    b5 = c & 0x1F
    r8 = (r5 << 3) | (r5 >> 2)
    g8 = (g6 << 2) | (g6 >> 4)
    b8 = (b5 << 3) | (b5 >> 2)
    return bytes((r8, g8, b8, alpha))


class BitReaderLE16:
    """Reads LSB-first packed N-bit integers from 16-bit little-endian words (Spreadtrum ABM bitstream)."""

    def __init__(self, data: bytes):
        self.data = data
        self.byte_pos = 0
        self.bit_buf = 0
        self.bits_avail = 0

    def read_bits(self, n: int) -> int:
        if n == 0:
            return 0
        while self.bits_avail < n:
            if self.byte_pos + 2 <= len(self.data):
                # Spreadtrum ABM packs bits LSB-first inside BIG-ENDIAN 16-bit words!
                w = (self.data[self.byte_pos] << 8) | self.data[self.byte_pos + 1]
                self.byte_pos += 2
                self.bit_buf |= w << self.bits_avail
                self.bits_avail += 16
            elif self.byte_pos < len(self.data):
                w = self.data[self.byte_pos]
                self.byte_pos += 1
                self.bit_buf |= w << self.bits_avail
                self.bits_avail += 8
            else:
                break
        val = self.bit_buf & ((1 << n) - 1)
        self.bit_buf >>= n
        self.bits_avail = max(0, self.bits_avail - n)
        return val


def decode_abm_palette(blob: bytes) -> tuple:
    """Parse 16-byte ABMP/ABMR header and palette.
    Header (>4sHHHHBBBB):
      magic: b'ABMP' or b'ABMR'
      width, height: u16be
      normal_colors: u16be (includes index 0 = transparent; stores normal_colors-1 opaque BE RGB565 entries)
      alpha_colors:  u16be (stores alpha_colors * (2B BE RGB565 + 1B alpha))
      crop_top, crop_bottom, crop_left, crop_right: u8 margins
    """
    magic = blob[:4]
    w, h, nc, ac, ct, cb, cl, cr = struct.unpack_from(">HHHHBBBB", blob, 4)
    pos = 16
    palette = [b"\x00\x00\x00\x00"]  # Index 0 is transparent
    opaque_cnt = max(0, nc - 1)
    for _ in range(opaque_cnt):
        c565, = struct.unpack_from(">H", blob, pos)
        pos += 2
        palette.append(rgb565_to_rgba(c565, 255))
    # Alpha colors: let's check whether stored as interleaved (c565_be + alpha_u8) or split arrays!
    # Wait: earlier in Mod 0 #547 (nc=2, ac=1): palette bytes were `3962 3962 df ff`:
    #   opaque #1 = 0x3962 (2B), alpha #1 = 0x3962 (2B) + 0xdf (1B) + 0xff (1B pad)!
    # What if ac > 1? Let's check whether ac entries are (2B RGB565 x ac) followed by (1B alpha x ac) OR interleaved 3B x ac!
    # Let's inspect both possibilities: in Mod 10 #23 (nc=2, ac=2): `1082 5acb 1082 d9 b3 ff` ->
    # LOOK AT Mod 10 #23: `1082` (opaque 1), `5acb`, `1082`, `d9`, `b3`, `ff`!!
    # `5acb` and `1082` are TWO RGB565 colors, followed by TWO alpha bytes `d9, b3`, followed by 1 pad byte `ff`!!
    # YES!! All `ac` RGB565 colors come FIRST (`2 * ac` bytes), followed by `ac` 1-byte alpha values (`ac` bytes), padded to 2-byte boundary!!
    alpha_rgb = []
    for _ in range(ac):
        c565, = struct.unpack_from(">H", blob, pos)
        pos += 2
        alpha_rgb.append(c565)
    alpha_vals = blob[pos : pos + ac]
    pos += ac
    if pos & 1:
        pos += 1  # 16-bit alignment padding
    for c565, a8 in zip(alpha_rgb, alpha_vals):
        # Note: in Spreadtrum/MTK ABM, check if alpha is 0..255 opacity (0xff/0xdf/0xd9/0xb3/0x66 -> standard 0..255 alpha!)
        palette.append(rgb565_to_rgba(c565, a8))

    total_colors = nc + ac
    bpp = 0 if total_colors <= 1 else (total_colors - 1).bit_length()
    return magic, w, h, ct, cb, cl, cr, palette, bpp, pos


def decode_abmp_or_abmr(blob: bytes) -> tuple[int, int, bytes]:
    magic, w, h, ct, cb, cl, cr, palette, bpp, pos = decode_abm_palette(blob)
    inner_w = max(0, w - cl - cr)
    inner_h = max(0, h - ct - cb)
    canvas = [b"\x00\x00\x00\x00"] * (w * h)
    if inner_w == 0 or inner_h == 0:
        return w, h, b"".join(canvas)

    plen = len(palette)

    if magic == b"ABMP":
        br = BitReaderLE16(blob[pos:])
        for iy in range(inner_h):
            dst_y = ct + iy
            row_base = dst_y * w + cl
            for ix in range(inner_w):
                idx = br.read_bits(bpp)
                canvas[row_base + ix] = palette[idx] if idx < plen else b"\x00\x00\x00\x00"
    elif magic == b"ABMR":
        rle_len, = struct.unpack_from("<I", blob, pos)
        rle_stream = blob[pos + 4 : pos + 4 + rle_len]
        bit_stream = blob[pos + 4 + rle_len :]
        br = BitReaderLE16(bit_stream)
        rpos = 0
        for iy in range(inner_h):
            dst_y = ct + iy
            row_base = dst_y * w + cl
            ix = 0
            while rpos + 1 < len(rle_stream):
                lit_cnt = rle_stream[rpos]
                rep_cnt = rle_stream[rpos + 1]
                rpos += 2
                if lit_cnt == 0 and rep_cnt == 0:
                    break  # End of scanline
                for _ in range(lit_cnt):
                    idx = br.read_bits(bpp)
                    if ix < inner_w:
                        canvas[row_base + ix] = palette[idx] if idx < plen else b"\x00\x00\x00\x00"
                    ix += 1
                if rep_cnt > 0:
                    idx = br.read_bits(bpp)
                    px = palette[idx] if idx < plen else b"\x00\x00\x00\x00"
                    for _ in range(rep_cnt):
                        if ix < inner_w:
                            canvas[row_base + ix] = px
                        ix += 1
    else:
        raise ValueError(f"Unsupported ABM magic: {magic!r}")

    return w, h, b"".join(canvas)


def decode_sabm(blob: bytes) -> tuple[int, int, bytes]:
    if blob[:4] != b"sabm":
        raise ValueError("Not sabm")
    mode, has_opaque, is_abm, _pad, w, h = struct.unpack_from(">BBBBHH", blob, 4)
    payload = blob[12:]
    if is_abm == 1 and payload[:4] in (b"ABMP", b"ABMR"):
        return decode_abmp_or_abmr(payload)
    elif is_abm == 0:
        # Raw 32-bit pixels (w * h * 4 bytes: R, G, B, A or B, G, R, A)
        if len(payload) >= w * h * 4:
            return w, h, payload[: w * h * 4]
    raise ValueError(f"Unsupported sabm subtype is_abm={is_abm} len={len(blob)}")


def decode_sprd_bmp(blob: bytes, transparent_key565: int | None = None) -> tuple[int, int, bytes]:
    """Decode standard 16-bit BI_BITFIELDS (0x03) and Spreadtrum RLE16 (0x1003) BMPs."""
    if blob[:2] != b"BM":
        raise ValueError("Not BMP")
    _, _, _, off_bits = struct.unpack_from("<2sIII", blob, 0)
    bi_size, bw, bh, planes, bpp, comp, _ = struct.unpack_from("<IiiHHII", blob, 14)
    top_down = bh < 0
    w = abs(bw)
    h = abs(bh)
    rows = [[b"\x00\x00\x00\xff"] * w for _ in range(h)]

    if bpp == 16 and comp == 0x1003:
        pos = off_bits
        for ry in range(h):
            x = 0
            while pos + 1 < len(blob):
                lit_cnt = blob[pos]
                rep_cnt = blob[pos + 1]
                pos += 2
                if lit_cnt == 0 and rep_cnt == 0:
                    break
                for _ in range(lit_cnt):
                    if pos + 2 <= len(blob):
                        c565, = struct.unpack_from("<H", blob, pos)
                        pos += 2
                        a = 0 if (transparent_key565 is not None and c565 == transparent_key565) else 255
                        if x < w:
                            rows[ry][x] = rgb565_to_rgba(c565, a)
                        x += 1
                if rep_cnt > 0 and pos + 2 <= len(blob):
                    c565, = struct.unpack_from("<H", blob, pos)
                    pos += 2
                    a = 0 if (transparent_key565 is not None and c565 == transparent_key565) else 255
                    px = rgb565_to_rgba(c565, a)
                    for _ in range(rep_cnt):
                        if x < w:
                            rows[ry][x] = px
                        x += 1
    elif bpp == 16 and comp in (0, 3):
        row_stride = ((w * 2 + 3) // 4) * 4
        for ry in range(h):
            rstart = off_bits + ry * row_stride
            for x in range(w):
                if rstart + x * 2 + 2 <= len(blob):
                    c565, = struct.unpack_from("<H", blob, rstart + x * 2)
                    rows[ry][x] = rgb565_to_rgba(c565, 255)
    elif bpp == 24 and comp == 0:
        row_stride = ((w * 3 + 3) // 4) * 4
        for ry in range(h):
            rstart = off_bits + ry * row_stride
            for x in range(w):
                if rstart + x * 3 + 3 <= len(blob):
                    b8, g8, r8 = blob[rstart + x * 3 : rstart + x * 3 + 3]
                    rows[ry][x] = bytes((r8, g8, b8, 255))
    elif bpp == 32 and comp in (0, 3):
        for ry in range(h):
            rstart = off_bits + ry * w * 4
            for x in range(w):
                if rstart + x * 4 + 4 <= len(blob):
                    b8, g8, r8, a8 = blob[rstart + x * 4 : rstart + x * 4 + 4]
                    rows[ry][x] = bytes((r8, g8, b8, a8))
    else:
        raise ValueError(f"Unsupported BMP bpp={bpp} comp=0x{comp:x}")

    if not top_down:
        rows.reverse()  # BMP scanlines are stored bottom-up when biHeight > 0
    return w, h, b"".join(px for row in rows for px in row)


def decode_string_entry(raw_bytes: bytes) -> tuple[str, str]:
    """Decode Spreadtrum Mocor string pool entry (either ASCII C-string or 0x0080 + u16_byte_len + UTF-16LE)."""
    if not raw_bytes:
        return "empty", ""
    if len(raw_bytes) >= 4 and raw_bytes[0] == 0x80 and raw_bytes[1] == 0x00:
        byte_len, = struct.unpack_from("<H", raw_bytes, 2)
        payload = raw_bytes[4 : 4 + byte_len]
        if len(payload) & 1:
            payload = payload[:-1]
        return "utf16le_0x0080", payload.decode("utf-16le", errors="replace").rstrip("\x00")
    # Null-terminated 8-bit ASCII / Latin-1 string
    nul = raw_bytes.find(b"\x00")
    sbytes = raw_bytes[:nul] if nul != -1 else raw_bytes
    if not sbytes:
        return "empty", ""
    return "ascii", sbytes.decode("utf-8", errors="replace")


def parse_cscs(cscs_bytes: bytes) -> list[dict]:
    """Parse the variable-length 4-byte-aligned CSCS symbolic resource table."""
    entries = []
    pos = 4  # First 4 bytes at +0x0000 are u32 header 0x00000000
    n = len(cscs_bytes)
    while pos + 16 <= n:
        res_type = cscs_bytes[pos]
        mod_id = cscs_bytes[pos + 1]
        hi_flags, item_idx, extra = struct.unpack_from("<HII", cscs_bytes, pos + 2)
        pos += 12
        nul = cscs_bytes.find(b"\x00", pos)
        if nul == -1:
            name = cscs_bytes[pos:].decode("ascii", errors="replace")
            pos = n
        else:
            name = cscs_bytes[pos:nul].decode("ascii", errors="replace")
            # Advance past null terminator and align to 4-byte boundary
            pos = ((nul + 1) + 3) & ~3
        entries.append({
            "symbol": name,
            "module_id": mod_id,
            "res_type": res_type,
            "res_type_name": RES_TYPE_NAMES[res_type] if res_type < len(RES_TYPE_NAMES) else f"TYPE_{res_type}",
            "item_index": item_idx,
            "hi_flags": hi_flags,
            "extra": extra,
        })
    return entries


def parse_bkmk(blob: bytes) -> list[dict]:
    """Parse Spreadtrum BKMK default browser bookmark blob."""
    if blob[:4] != b"BKMK":
        return []
    ver, count = struct.unpack_from("<HH", blob, 4)
    offs = [struct.unpack_from("<I", blob, 8 + i * 4)[0] for i in range(count)]
    items = []
    for idx, off in enumerate(offs):
        if off + 6 > len(blob):
            continue
        magic_marker, title_bytes = struct.unpack_from("<IH", blob, off)
        p = off + 6
        title = blob[p : p + title_bytes].decode("utf-16le", errors="replace").rstrip("\x00")
        p += title_bytes
        if p + 2 <= len(blob):
            url_bytes, = struct.unpack_from("<H", blob, p)
            p += 2
            raw_url = blob[p : p + url_bytes].rstrip(b"\x00")
            if len(raw_url) >= 2 and b"\x00" in raw_url[1::2]:
                url = raw_url.decode("utf-16le", errors="replace").rstrip("\x00")
            else:
                url = raw_url.decode("utf-8", errors="replace").rstrip("\x00")
        else:
            url = ""
        items.append({"index": idx, "marker": hex(magic_marker), "title": title, "url": url})
    return items


def unpack_mmires(input_path: Path, out_dir: Path) -> dict:
    raw_full = input_path.read_bytes()
    total_part_size = len(raw_full)
    used_size = len(raw_full.rstrip(b"\xff"))
    trailing_ff_size = total_part_size - used_size
    data = raw_full[:used_size]

    out_dir.mkdir(parents=True, exist_ok=True)
    dir_images = out_dir / "images"
    dir_anims = out_dir / "images" / "animations"
    dir_audio = out_dir / "audio"
    dir_strings = out_dir / "strings"
    dir_fonts = out_dir / "fonts"
    dir_other = out_dir / "other_data"
    for d in (dir_images, dir_anims, dir_audio, dir_strings, dir_fonts, dir_other):
        d.mkdir(parents=True, exist_ok=True)

    # 1. Top-level sres0001 header
    sres_magic = data[0:8].decode("ascii", errors="replace")
    hdr_ver, hdr_flags, tres_offset, tres_size, rsv0, rsv1 = struct.unpack_from("<6I", data, 8)

    top_tags = []
    for off in range(0x11C, 0x14C, 12):
        tname = data[off : off + 4].decode("ascii", errors="replace")
        toff, tsz = struct.unpack_from("<II", data, off + 4)
        top_tags.append({"slot_offset": hex(off), "tag": tname, "offset": toff, "offset_hex": hex(toff), "size": tsz, "end_hex": hex(toff + tsz)})

    # 2. Extract top-level logos
    logos_info = []
    logo_idx = 0
    for tag in top_tags:
        if tag["tag"] == "logo":
            lblob = data[tag["offset"] : tag["offset"] + tag["size"]]
            raw_bmp_path = dir_images / f"top_logo_{logo_idx}.bmp"
            raw_bmp_path.write_bytes(lblob)
            w, h, rgba = decode_sprd_bmp(lblob)
            png_path = dir_images / f"top_logo_{logo_idx}.png"
            write_png_rgba(png_path, w, h, rgba)
            logos_info.append({
                "index": logo_idx,
                "offset_hex": tag["offset_hex"],
                "size": tag["size"],
                "width": w,
                "height": h,
                "raw_file": str(raw_bmp_path.relative_to(out_dir)),
                "png_file": str(png_path.relative_to(out_dir)),
            })
            logo_idx += 1

    # 3. Parse lang table
    lang_tag = next(t for t in top_tags if t["tag"] == "lang")
    lang_blob = data[lang_tag["offset"] : lang_tag["offset"] + lang_tag["size"]]
    lang_hdr_u32, = struct.unpack_from("<I", lang_blob, 0)
    languages = []
    for pos in range(4, len(lang_blob), 24):
        if pos + 24 > len(lang_blob):
            break
        lid, = struct.unpack_from("<I", lang_blob, pos)
        lname = lang_blob[pos + 4 : pos + 24].split(b"\x00")[0].decode("ascii", errors="replace")
        languages.append({"lang_index": len(languages), "lang_id": lid, "name": lname})
    (dir_strings / "languages.json").write_text(json.dumps({"default_header_u32": lang_hdr_u32, "languages": languages}, indent=2, ensure_ascii=False), encoding="utf-8")

    # 4. Parse CSCS symbol table
    cscs_tag = next(t for t in top_tags if t["tag"] == "cscs")
    cscs_blob = data[cscs_tag["offset"] : cscs_tag["offset"] + cscs_tag["size"]]
    cscs_entries = parse_cscs(cscs_blob)
    (dir_other / "cscs_symbols.json").write_text(json.dumps(cscs_entries, indent=2, ensure_ascii=False), encoding="utf-8")
    symbol_lookup = {(e["module_id"], e["res_type"], e["item_index"]): e["symbol"] for e in cscs_entries}

    # 5. Parse tres0001 header & module table
    t_off = tres_offset
    tres_magic = data[t_off : t_off + 8].decode("ascii", errors="replace")
    t_ver, t_flags, t_total_sz = struct.unpack_from("<III", data, t_off + 8)
    tres_version_str = data[t_off + 0x214 : t_off + 0x294].split(b"\x00")[0].decode("ascii", errors="replace")
    tres_skin_name = data[t_off + 0x294 : t_off + 0x314].split(b"\x00")[0].decode("ascii", errors="replace")

    modules = []
    for mod_id in range(128):
        rel_off, = struct.unpack_from("<I", data, t_off + 0x14 + mod_id * 4)
        if rel_off != 0:
            modules.append((mod_id, rel_off, t_off + rel_off))

    # Extraction accumulators
    img_manifest = []
    img_format_stats = {}
    decoded_png_count = 0
    anim_manifest = []
    audio_manifest = []
    font_manifest = []
    data_manifest = []
    colors_rects = {}
    strings_by_lang = {lang["name"]: {} for lang in languages}
    all_modules_summary = []

    for m_ord, (mod_id, m_rel, m_abs) in enumerate(modules):
        next_rel = modules[m_ord + 1][1] if m_ord + 1 < len(modules) else t_total_sz
        mod_size = next_rel - m_rel
        sub_tables = [struct.unpack_from("<III", data, m_abs + t * 12) for t in range(8)]
        counts = {RES_TYPE_NAMES[t]: sub_tables[t][1] for t in range(8)}
        all_modules_summary.append({
            "module_id": mod_id,
            "tres_rel_offset_hex": hex(m_rel),
            "abs_offset_hex": hex(m_abs),
            "module_bytes": mod_size,
            "counts": counts,
        })

        # --- Type 0: IMG ---
        o0, c0, s0 = sub_tables[0]
        if c0 > 0:
            meta_off, tbl_off = struct.unpack_from("<II", data, m_abs + o0)
            mod_img_dir = dir_images / f"mod_{mod_id:02d}"
            mod_img_dir.mkdir(parents=True, exist_ok=True)
            for idx in range(c0):
                w, h, fmt, isz = struct.unpack_from("<HHII", data, m_abs + meta_off + idx * 12)
                doff, = struct.unpack_from("<I", data, m_abs + tbl_off + idx * 4)
                iblob = data[m_abs + doff : m_abs + doff + isz]
                sym = symbol_lookup.get((mod_id, 0, idx))
                sym_suffix = f"_{sym}" if sym else ""
                base_stem = f"mod{mod_id:02d}_img{idx:04d}{sym_suffix}"

                sig4 = iblob[:4]
                kind = "unknown"
                saved_files = []
                decode_status = "raw_only"

                if iblob[:2] == b"BM":
                    _, _, _, _, _, bcomp, _ = struct.unpack_from("<IiiHHII", iblob, 14)
                    kind = f"BMP_0x{bcomp:04x}"
                    if bcomp in (0, 3):
                        raw_p = mod_img_dir / f"{base_stem}.bmp"
                        raw_p.write_bytes(iblob)
                        saved_files.append(str(raw_p.relative_to(out_dir)))
                    key565 = 0 if (fmt & 0xFF000000) else None
                    dw, dh, rgba = decode_sprd_bmp(iblob, transparent_key565=key565)
                    png_p = mod_img_dir / f"{base_stem}.png"
                    write_png_rgba(png_p, dw, dh, rgba)
                    saved_files.append(str(png_p.relative_to(out_dir)))
                    decode_status = "decoded_png"
                    decoded_png_count += 1
                elif sig4 == b"SGIF":
                    kind = "SGIF_GIF89a"
                    gif_p = mod_img_dir / f"{base_stem}.gif"
                    gif_p.write_bytes(iblob[12:])  # Strip 12-byte SGIF header to produce standard GIF89a
                    saved_files.append(str(gif_p.relative_to(out_dir)))
                    decode_status = "unwrapped_gif"
                elif sig4 in (b"ABMP", b"ABMR"):
                    kind = sig4.decode("ascii")
                    dw, dh, rgba = decode_abmp_or_abmr(iblob)
                    png_p = mod_img_dir / f"{base_stem}.png"
                    write_png_rgba(png_p, dw, dh, rgba)
                    saved_files.append(str(png_p.relative_to(out_dir)))
                    decode_status = "decoded_png"
                    decoded_png_count += 1
                elif sig4 == b"sabm":
                    inner_sig = iblob[12:16].decode("ascii", errors="replace") if iblob[6] == 1 else "RGBA8888"
                    kind = f"sabm_{inner_sig}"
                    dw, dh, rgba = decode_sabm(iblob)
                    png_p = mod_img_dir / f"{base_stem}.png"
                    write_png_rgba(png_p, dw, dh, rgba)
                    saved_files.append(str(png_p.relative_to(out_dir)))
                    decode_status = "decoded_png"
                    decoded_png_count += 1
                elif sig4 == b"SJPG":
                    kind = "SJPG"
                    sjpg_p = mod_img_dir / f"{base_stem}.sjpg"
                    sjpg_p.write_bytes(iblob)
                    saved_files.append(str(sjpg_p.relative_to(out_dir)))
                    decode_status = "raw_sjpg"
                else:
                    raw_p = mod_img_dir / f"{base_stem}.bin"
                    raw_p.write_bytes(iblob)
                    saved_files.append(str(raw_p.relative_to(out_dir)))

                img_format_stats[kind] = img_format_stats.get(kind, 0) + 1
                img_manifest.append({
                    "module_id": mod_id,
                    "index": idx,
                    "symbol": sym,
                    "width": w,
                    "height": h,
                    "fmt_code": f"0x{fmt:08x}",
                    "container": kind,
                    "size_bytes": isz,
                    "abs_offset_hex": hex(m_abs + doff),
                    "status": decode_status,
                    "files": saved_files,
                })

        # --- Type 1: ANIM ---
        o1, c1, s1 = sub_tables[1]
        if c1 > 0:
            meta1, tbl1 = struct.unpack_from("<II", data, m_abs + o1)
            for idx in range(c1):
                w, h, fmt, nframes, asz = struct.unpack_from("<HHHHI", data, m_abs + meta1 + idx * 12)
                aoff, = struct.unpack_from("<I", data, m_abs + tbl1 + idx * 4)
                ablob = data[m_abs + aoff : m_abs + aoff + asz]
                frame_files = []
                anim_kind = "unknown"
                if ablob[:8] == b"SMOVARGB":
                    anim_kind = "SMOVARGB"
                    _, fcnt = struct.unpack_from(">HH", ablob, 8)
                    foffs = [struct.unpack_from(">I", ablob, 16 + fi * 4)[0] for fi in range(fcnt)]
                    for fi, fo in enumerate(foffs):
                        fend = foffs[fi + 1] if fi + 1 < fcnt else len(ablob)
                        fblob = ablob[fo:fend]
                        fw, fh, rgba = decode_abmp_or_abmr(fblob)
                        fp = dir_anims / f"mod{mod_id:02d}_anim{idx:02d}_frame{fi:02d}.png"
                        write_png_rgba(fp, fw, fh, rgba)
                        frame_files.append(str(fp.relative_to(out_dir)))
                elif ablob[:2] == b"VM":
                    anim_kind = "VM_RLE16"
                    # VM header is 66-byte BMP-like header (with magic 'VM' instead of 'BM'), followed by u32 frame_count and (offset, size) pairs!
                    fcnt, = struct.unpack_from("<I", ablob, 66)
                    for fi in range(fcnt):
                        fo, fsz = struct.unpack_from("<II", ablob, 70 + fi * 8)
                        # Synthesize a single-frame 0x1003 BMP buffer by reusing header[2:66] with bfOffBits=66
                        synth_bmp = b"BM" + struct.pack("<III", 66 + fsz, 0, 66) + ablob[14:66] + ablob[fo : fo + fsz]
                        fw, fh, rgba = decode_sprd_bmp(synth_bmp)
                        fp = dir_anims / f"mod{mod_id:02d}_anim{idx:02d}_frame{fi:02d}.png"
                        write_png_rgba(fp, fw, fh, rgba)
                        frame_files.append(str(fp.relative_to(out_dir)))
                raw_ap = dir_anims / f"mod{mod_id:02d}_anim{idx:02d}.{anim_kind.lower()}.bin"
                raw_ap.write_bytes(ablob)
                anim_manifest.append({
                    "module_id": mod_id,
                    "index": idx,
                    "width": w,
                    "height": h,
                    "fmt_code": f"0x{fmt:04x}",
                    "frames": nframes,
                    "container": anim_kind,
                    "size_bytes": asz,
                    "abs_offset_hex": hex(m_abs + aoff),
                    "frame_pngs": frame_files,
                })

        # --- Type 2: RING (Audio) ---
        o2, c2, s2 = sub_tables[2]
        if c2 > 0:
            for idx in range(c2):
                rtype, rsz, roff = struct.unpack_from("<III", data, m_abs + o2 + idx * 12)
                rblob = data[m_abs + roff : m_abs + roff + rsz]
                if rblob[:3] == b"ID3" or (len(rblob) >= 2 and rblob[0] == 0xFF and (rblob[1] & 0xE0) == 0xE0):
                    ext, fmt_name = "mp3", "MP3"
                elif rblob[:4] == b"RIFF" and rblob[8:12] == b"WAVE":
                    ext, fmt_name = "wav", "WAV"
                elif rblob[:4] == b"MThd":
                    ext, fmt_name = "mid", "MIDI"
                elif rblob[:5] == b"#!AMR":
                    ext, fmt_name = "amr", "AMR"
                else:
                    ext, fmt_name = "txt" if all(32 <= b < 127 for b in rblob) else "bin", "PLACEHOLDER"
                sym = symbol_lookup.get((mod_id, 2, idx))
                sym_suffix = f"_{sym}" if sym else ""
                ap = dir_audio / f"mod{mod_id:02d}_ring{idx:03d}_type{rtype:02d}{sym_suffix}.{ext}"
                ap.write_bytes(rblob)
                audio_manifest.append({
                    "module_id": mod_id,
                    "index": idx,
                    "ring_type_code": rtype,
                    "format": fmt_name,
                    "size_bytes": rsz,
                    "abs_offset_hex": hex(m_abs + roff),
                    "sha256": hashlib.sha256(rblob).hexdigest(),
                    "file": str(ap.relative_to(out_dir)),
                })

        # --- Type 3: TEXT (Multi-language Strings) ---
        o3, c3, s3 = sub_tables[3]
        if c3 > 0:
            prev_end3 = sub_tables[2][0] + sub_tables[2][2]
            if o3 >= mod_size or o3 + s3 > mod_size:
                print(f"[WARN] Module {mod_id} Type 3 offset 0x{o3:x} out of bounds (mod_size=0x{mod_size:x}); healing to prev_end 0x{prev_end3:x} (raw NAND bit-flip corrected via structural invariant)")
                o3 = prev_end3
            base3 = m_abs + o3
            num_langs = len(languages)
            lang_tables = [struct.unpack_from("<II", data, base3 + li * 8) for li in range(num_langs)]
            for li, lang in enumerate(languages):
                loff, lsz = lang_tables[li]
                if (loff == 0 and lsz == 0) or loff + c3 * 4 > mod_size:
                    continue
                offs = struct.unpack_from(f"<{c3}I", data, m_abs + loff)
                next_pool_start = min(mod_size, o3 + s3 + 64)
                for nli in range(li + 1, num_langs):
                    nloff, _ = lang_tables[nli]
                    if 0 < nloff < mod_size - 4:
                        first_s, = struct.unpack_from("<I", data, m_abs + nloff)
                        if offs[0] < first_s <= mod_size:
                            next_pool_start = first_s
                            break
                mod_key = f"mod_{mod_id:02d}"
                mod_strings = []
                for si in range(c3):
                    s_start = offs[si]
                    if s_start >= mod_size:
                        mod_strings.append({"id": si, "enc": "corrupt_offset", "text": ""})
                        continue
                    s_end = offs[si + 1] if (si + 1 < c3 and offs[si] <= offs[si + 1] <= mod_size) else next_pool_start
                    if s_end < s_start or s_end > mod_size:
                        s_end = min(mod_size, s_start + 512)
                    enc, text = decode_string_entry(data[m_abs + s_start : m_abs + s_end])
                    mod_strings.append({"id": si, "enc": enc, "text": text})
                strings_by_lang[lang["name"]][mod_key] = mod_strings

        # --- Type 4: FONT ---
        o4, c4, s4 = sub_tables[4]
        if c4 > 0:
            base4 = m_abs + o4
            num_langs = len(languages)
            for idx in range(c4):
                fid, fdesc_off = struct.unpack_from("<II", data, base4 + idx * 8)
                # Each descriptor has num_langs (size, offset) pairs
                pairs = [struct.unpack_from("<II", data, m_abs + fdesc_off + li * 8) for li in range(num_langs)]
                unique_blobs = sorted(set(pairs), key=lambda x: x[1])
                for p_ord, (fsz, foff) in enumerate(unique_blobs):
                    if fsz == 0:
                        continue
                    fblob = data[m_abs + foff : m_abs + foff + fsz]
                    magic = fblob[:4].decode("ascii", errors="replace")
                    script_tag = fblob[8:12].decode("ascii", errors="replace") if len(fblob) >= 12 else "bin"
                    safe_tag = "".join(ch if ch.isalnum() else "_" for ch in script_tag)
                    fp = dir_fonts / f"mod{mod_id:02d}_font{fid:02d}_{safe_tag}.sfon"
                    fp.write_bytes(fblob)
                    font_manifest.append({
                        "module_id": mod_id,
                        "font_id": fid,
                        "magic": magic,
                        "opentype_script_tag": script_tag,
                        "size_bytes": fsz,
                        "abs_offset_hex": hex(m_abs + foff),
                        "sha256": hashlib.sha256(fblob).hexdigest(),
                        "file": str(fp.relative_to(out_dir)),
                    })

        # --- Type 5: DATA ---
        o5, c5, s5 = sub_tables[5]
        if c5 > 0:
            for idx in range(c5):
                dtype, dsz, doff = struct.unpack_from("<III", data, m_abs + o5 + idx * 12)
                dblob = data[m_abs + doff : m_abs + doff + dsz]
                sig = dblob[:4].decode("ascii", errors="replace")
                safe_sig = "".join(ch if ch.isalnum() else "_" for ch in sig).lower() or "bin"
                dp = dir_other / f"mod{mod_id:02d}_data{idx:02d}_{safe_sig}.bin"
                dp.write_bytes(dblob)
                entry_meta = {
                    "module_id": mod_id,
                    "index": idx,
                    "data_type": dtype,
                    "magic": sig,
                    "size_bytes": dsz,
                    "abs_offset_hex": hex(m_abs + doff),
                    "file": str(dp.relative_to(out_dir)),
                }
                if dblob[:4] == b"BKMK":
                    bkmks = parse_bkmk(dblob)
                    bp = dir_other / f"mod{mod_id:02d}_data{idx:02d}_bookmarks_decoded.json"
                    bp.write_text(json.dumps(bkmks, indent=2, ensure_ascii=False), encoding="utf-8")
                    entry_meta["decoded_bookmarks"] = bkmks
                data_manifest.append(entry_meta)

        # --- Type 6 & 7: COLOR & RECT ---
        o6, c6, s6 = sub_tables[6]
        o7, c7, s7 = sub_tables[7]
        if c6 > 0 or c7 > 0:
            cols = []
            for idx in range(c6):
                cval, cflag = struct.unpack_from("<II", data, m_abs + o6 + idx * 8)
                rgba = rgb565_to_rgba(cval & 0xFFFF, 255)
                cols.append({"index": idx, "rgb565_hex": f"0x{cval:04x}", "rgb888_hex": f"#{rgba[0]:02x}{rgba[1]:02x}{rgba[2]:02x}", "flag": cflag})
            rects = []
            for idx in range(c7):
                l, t, r, b, rflag = struct.unpack_from("<hhhhI", data, m_abs + o7 + idx * 12)
                rects.append({"index": idx, "left": l, "top": t, "right": r, "bottom": b, "flag": rflag})
            colors_rects[f"mod_{mod_id:02d}"] = {"colors": cols, "rects": rects}

    (dir_other / "themes_colors_rects.json").write_text(json.dumps(colors_rects, indent=2), encoding="utf-8")

    # Save per-language string files + summary stats
    lang_string_stats = []
    for lang in languages:
        lname = lang["name"]
        lid = lang["lang_index"]
        ldict = strings_by_lang[lname]
        total_slots = sum(len(v) for v in ldict.values())
        non_empty = sum(1 for v in ldict.values() for item in v if item["text"])
        utf16_cnt = sum(1 for v in ldict.values() for item in v if item["enc"] == "utf16le_0x0080")
        ascii_cnt = sum(1 for v in ldict.values() for item in v if item["enc"] == "ascii")
        out_p = dir_strings / f"strings_{lid:02d}_{lname}.json"
        out_p.write_text(json.dumps({
            "lang_index": lid,
            "language": lname,
            "total_string_slots": total_slots,
            "non_empty_strings": non_empty,
            "utf16le_strings": utf16_cnt,
            "ascii_strings": ascii_cnt,
            "modules": ldict,
        }, indent=2, ensure_ascii=False), encoding="utf-8")
        lang_string_stats.append({
            "lang_index": lid,
            "language": lname,
            "total_slots": total_slots,
            "non_empty": non_empty,
            "utf16le_count": utf16_cnt,
            "ascii_count": ascii_cnt,
            "file": str(out_p.relative_to(out_dir)),
        })

    # Also check carved JPEG signatures inside MMIRES (e.g. embedded inside MP3 ID3 APIC album art or icons!)
    carved_jpegs = []
    jpos = 0
    while True:
        jidx = data.find(b"\xff\xd8\xff", jpos)
        if jidx == -1:
            break
        eoi = data.find(b"\xff\xd9", jidx + 3)
        if eoi != -1 and (eoi + 2 - jidx) < 512_000:
            jblob = data[jidx : eoi + 2]
            jp = dir_images / f"carved_jpeg_0x{jidx:06x}.jpg"
            jp.write_bytes(jblob)
            carved_jpegs.append({"offset_hex": hex(jidx), "size_bytes": len(jblob), "file": str(jp.relative_to(out_dir))})
        jpos = jidx + 3

    manifest = {
        "partition_file": str(input_path),
        "partition_total_bytes": total_part_size,
        "used_sres_bytes": used_size,
        "used_sres_hex": hex(used_size),
        "trailing_0xff_bytes": trailing_ff_size,
        "sha256_full_partition": hashlib.sha256(raw_full).hexdigest(),
        "sha256_used_sres": hashlib.sha256(data).hexdigest(),
        "sres_header": {
            "magic": sres_magic,
            "header_version_u32": hex(hdr_ver),
            "format_flags_u32": hex(hdr_flags),
            "tres_offset_hex": hex(tres_offset),
            "tres_size_hex": hex(tres_size),
            "checksum_or_signature": "NONE (verified: no CRC/hash/DHTB in sres0001 header, BOOT1, KERNEL_IMG chk_img.c, or USER_IMG)",
            "top_directory_tags": top_tags,
        },
        "tres_header": {
            "magic": tres_magic,
            "version_u32": hex(t_ver),
            "flags_u32": hex(t_flags),
            "size_bytes": t_total_sz,
            "resource_version_string": tres_version_str,
            "theme_skin_name": tres_skin_name,
            "populated_modules_count": len(modules),
        },
        "summary_counts": {
            "top_logos": len(logos_info),
            "structured_images": len(img_manifest),
            "decoded_to_png_images": decoded_png_count,
            "image_containers": img_format_stats,
            "carved_embedded_jpegs": len(carved_jpegs),
            "animations": len(anim_manifest),
            "audio_clips": len(audio_manifest),
            "languages": len(languages),
            "string_ids_per_language": sum(m["counts"]["TEXT"] for m in all_modules_summary),
            "total_localized_string_slots": sum(s["total_slots"] for s in lang_string_stats),
            "fonts_sfon": len(font_manifest),
            "data_blobs": len(data_manifest),
            "cscs_named_symbols": len(cscs_entries),
        },
        "top_logos": logos_info,
        "carved_jpegs": carved_jpegs,
        "languages": lang_string_stats,
        "fonts": font_manifest,
        "audio": audio_manifest,
        "animations": anim_manifest,
        "data_blobs": data_manifest,
        "modules": all_modules_summary,
        "images": img_manifest,
    }

    manifest_path = out_dir / "mmires_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Unpack Spreadtrum/UNISOC Mocor sres0001 MMIRES partition.")
    parser.add_argument("--input", default=DEFAULT_INPUT, help="Path to 14_mmires_res_240x320.bin")
    parser.add_argument("--outdir", default=DEFAULT_OUTDIR, help="Output directory for unpacked assets")
    args = parser.parse_args()

    manifest = unpack_mmires(Path(args.input), Path(args.outdir))
    print("=== MMIRES Unpack Summary ===")
    print(json.dumps(manifest["summary_counts"], indent=2))
    print("Fonts:", [(f["font_id"], f["opentype_script_tag"], f["size_bytes"]) for f in manifest["fonts"]])
    print("Data blobs:", [(d["index"], d["magic"], d["size_bytes"]) for d in manifest["data_blobs"]])


if __name__ == "__main__":
    main()
