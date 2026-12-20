#!/usr/bin/env python3
"""
build_apple_pro_bw_full.py - Full System-Wide Apple Pro Pure Black & White Theme Builder
Target: JioBharat V4 (JBV191M2, 128x160 RGB565 LCD) MMIRES (`14_mmires_res_240x320.bin`)

1. Renders 26 brand-new 4x-supersampled Apple Pro SF-Symbol Pure B&W Main Menu icons
   (mod00_img0424..0431 & mod00_img0658..0675) on sleek dark obsidian squircle tiles.
2. Converts ALL remaining colored ABMP / BMP_0x1003 UI icons across all 27 active modules
   (mod_00..mod_56, EXCLUDING mod_39 wallpapers and chroma-keyed signal icons) into
   high-contrast OLED Pure Black & White Apple Pro monochrome.
3. Generates high-res preview mockups (Main Menu 3x3 on dark wallpaper + full 26-icon grid)
   in the artifact directory for user approval before flashing.
"""

from __future__ import annotations

import json
import math
import shutil
import sys
from pathlib import Path

WORKSPACE = Path(r"<REPO_ROOT>")
UNPACKED = WORKSPACE / "mmires_unpacked"
ASSETS = WORKSPACE / "custom_assets"
IMGS_OUT = ASSETS / "images"
PREVIEWS = WORKSPACE / "build" / "previews" / "apple_pro_bw"
ARTIFACTS = Path(r"<USER_HOME>\.gemini\antigravity\brain\69c7c861-c401-4131-a947-8784eac5ed0d")

sys.path.insert(0, str(WORKSPACE / "scripts"))
import repack_mmires as rm  # noqa: E402
import build_bw_apple_ui as bw  # noqa: E402


# ---------------------------------------------------------------------------
# Apple Pro SF-Symbol Glyph SDFs (normalized to [-1, 1] inside 28x28 squircle)
# ---------------------------------------------------------------------------

def glyph_phone(x: float, y: float) -> float:
    # Classic Apple curved handset: rotated arc + two rounded earpieces
    ang = -math.pi * 0.25
    rx = x * math.cos(ang) - y * math.sin(ang)
    ry = x * math.sin(ang) + y * math.cos(ang)
    # Curved spine along bottom
    d_arc = abs(math.hypot(rx, ry - 0.52) - 0.78) - 0.14
    if ry > 0.18 or abs(rx) > 0.62:
        d_arc = 1.0
    d_ear1 = bw.sdf_rounded_box(rx, ry, -0.44, -0.02, 0.19, 0.26, 0.11)
    d_ear2 = bw.sdf_rounded_box(rx, ry, 0.44, -0.02, 0.19, 0.26, 0.11)
    return min(d_arc, d_ear1, d_ear2)


def glyph_contacts(x: float, y: float) -> float:
    # Minimalist Apple person silhouette (head circle + shoulders arc)
    d_head = math.hypot(x, y + 0.30) - 0.24
    # Rounded shoulders pill clipped to lower half
    d_body = math.hypot(x * 0.85, (y - 0.48) * 1.15) - 0.44
    if y < 0.06:
        d_body = max(d_body, 0.06 - y)
    if y > 0.62:
        d_body = max(d_body, y - 0.62)
    return min(d_head, d_body)


def glyph_messages(x: float, y: float) -> float:
    # Apple iMessage speech bubble
    d_bub = math.hypot(x * 0.90, (y + 0.06) * 1.12) - 0.56
    d_tail = bw.sdf_triangle(x, y, (-0.34, 0.28), (-0.08, 0.40), (-0.48, 0.62))
    return min(d_bub, d_tail)


def glyph_tools(x: float, y: float) -> float:
    # Crisp Apple diagonal wrench
    ang = math.pi * 0.25
    rx = x * math.cos(ang) - y * math.sin(ang)
    ry = x * math.sin(ang) + y * math.cos(ang)
    d_shaft = bw.sdf_rounded_box(rx, ry, 0.0, 0.18, 0.13, 0.46, 0.08)
    d_head = math.hypot(rx, ry + 0.36) - 0.30
    d_notch = bw.sdf_rounded_box(rx, ry, 0.0, -0.52, 0.12, 0.22, 0.04)
    return min(d_shaft, max(d_head, -d_notch))


def glyph_media(x: float, y: float) -> float:
    # Sleek Apple TV / Media play triangle inside thin rounded frame
    d_tri = bw.sdf_triangle(x, y, (-0.28, -0.44), (-0.28, 0.44), (0.48, 0.0))
    return d_tri


def glyph_notes(x: float, y: float) -> float:
    # Apple Notes minimalist lined page
    d_box = bw.sdf_rounded_box(x, y, 0.0, 0.0, 0.48, 0.56, 0.12)
    d_hdr = bw.sdf_rounded_box(x, y, 0.0, -0.34, 0.46, 0.16, 0.08)
    d_l1 = bw.sdf_segment(x, y, -0.26, -0.02, 0.26, -0.02) - 0.065
    d_l2 = bw.sdf_segment(x, y, -0.26, 0.22, 0.18, 0.22) - 0.065
    # Hollow box with header + lines
    d_frame = abs(d_box) - 0.075
    return min(d_frame, d_hdr, d_l1, d_l2)


def glyph_files(x: float, y: float) -> float:
    # Apple Files clean folder
    d_body = bw.sdf_rounded_box(x, y, 0.0, 0.10, 0.56, 0.40, 0.12)
    d_tab = bw.sdf_rounded_box(x, y, -0.24, -0.28, 0.28, 0.18, 0.09)
    return min(d_body, d_tab)


def glyph_browser(x: float, y: float) -> float:
    # Apple Safari-inspired compass ring + diagonal needle
    d_ring = abs(math.hypot(x, y) - 0.54) - 0.085
    ang = math.pi * 0.25
    rx = x * math.cos(ang) - y * math.sin(ang)
    ry = x * math.sin(ang) + y * math.cos(ang)
    d_n1 = bw.sdf_triangle(rx, ry, (0.0, -0.42), (-0.13, 0.0), (0.13, 0.0))
    d_n2 = bw.sdf_triangle(rx, ry, (0.0, 0.42), (-0.13, 0.0), (0.13, 0.0))
    return min(d_ring, d_n1, d_n2)


def glyph_settings(x: float, y: float) -> float:
    # Apple precision 8-tooth gear
    r = math.hypot(x, y)
    a = math.atan2(y, x)
    tooth = 0.09 * math.cos(8.0 * a)
    d_outer = r - (0.48 + tooth)
    d_hole = 0.20 - r
    return max(d_outer, d_hole)


def glyph_clock(x: float, y: float) -> float:
    # Apple Clock ring + crisp 10:10 hands
    d_ring = abs(math.hypot(x, y) - 0.54) - 0.085
    d_h1 = bw.sdf_segment(x, y, 0.0, 0.0, -0.24, -0.22) - 0.07
    d_h2 = bw.sdf_segment(x, y, 0.0, 0.0, 0.30, -0.26) - 0.065
    d_c = math.hypot(x, y) - 0.09
    return min(d_ring, d_h1, d_h2, d_c)


def glyph_camera(x: float, y: float) -> float:
    # Apple iOS Camera silhouette + circular lens cutout
    d_body = bw.sdf_rounded_box(x, y, 0.0, 0.08, 0.58, 0.38, 0.12)
    d_top = bw.sdf_rounded_box(x, y, 0.0, -0.32, 0.24, 0.14, 0.06)
    d_cam = min(d_body, d_top)
    d_lens_cut = 0.24 - math.hypot(x, y - 0.08)
    d_lens_dot = math.hypot(x, y - 0.08) - 0.11
    return min(max(d_cam, d_lens_cut), d_lens_dot)


def glyph_gallery(x: float, y: float) -> float:
    # Apple Photos rounded frame + mountain peaks + sun
    d_frame = abs(bw.sdf_rounded_box(x, y, 0.0, 0.0, 0.54, 0.44, 0.11)) - 0.075
    d_m1 = bw.sdf_triangle(x, y, (-0.42, 0.34), (-0.08, -0.06), (0.24, 0.34))
    d_m2 = bw.sdf_triangle(x, y, (0.04, 0.34), (0.26, 0.06), (0.44, 0.34))
    d_sun = math.hypot(x - 0.24, y + 0.18) - 0.11
    return min(d_frame, d_m1, d_m2, d_sun)


def glyph_music(x: float, y: float) -> float:
    # Apple Music eighth-note pair
    d_n1 = math.hypot(x + 0.28, y - 0.36) - 0.17
    d_n2 = math.hypot(x - 0.26, y - 0.24) - 0.17
    d_s1 = bw.sdf_segment(x, y, -0.14, 0.34, -0.14, -0.36) - 0.065
    d_s2 = bw.sdf_segment(x, y, 0.40, 0.22, 0.40, -0.46) - 0.065
    d_beam = bw.sdf_segment(x, y, -0.14, -0.36, 0.40, -0.46) - 0.095
    return min(d_n1, d_n2, d_s1, d_s2, d_beam)


def glyph_star(x: float, y: float) -> float:
    # Minimalist 4-point cinema sparkle
    r = math.hypot(x, y)
    d1 = bw.sdf_triangle(x, y, (0.0, -0.58), (-0.16, 0.0), (0.16, 0.0))
    d2 = bw.sdf_triangle(x, y, (0.0, 0.58), (-0.16, 0.0), (0.16, 0.0))
    d3 = bw.sdf_triangle(x, y, (-0.58, 0.0), (0.0, -0.16), (0.0, 0.16))
    d4 = bw.sdf_triangle(x, y, (0.58, 0.0), (0.0, -0.16), (0.0, 0.16))
    return min(d1, d2, d3, d4, r - 0.16)


def glyph_chat_dots(x: float, y: float) -> float:
    d_b = glyph_messages(x, y)
    d_d1 = math.hypot(x + 0.24, y + 0.06) - 0.075
    d_d2 = math.hypot(x, y + 0.06) - 0.075
    d_d3 = math.hypot(x - 0.24, y + 0.06) - 0.075
    return max(d_b, -min(d_d1, d_d2, d_d3))


def glyph_pay(x: float, y: float) -> float:
    # Apple Wallet minimalist card
    d_card = abs(bw.sdf_rounded_box(x, y, 0.0, 0.0, 0.56, 0.38, 0.10)) - 0.075
    d_stripe = bw.sdf_rounded_box(x, y, 0.0, -0.12, 0.52, 0.07, 0.02)
    return min(d_card, d_stripe)


def glyph_tv(x: float, y: float) -> float:
    # Apple TV screen + stand
    d_scr = abs(bw.sdf_rounded_box(x, y, 0.0, -0.06, 0.56, 0.38, 0.10)) - 0.075
    d_play = bw.sdf_triangle(x, y, (-0.14, -0.22), (-0.14, 0.10), (0.20, -0.06))
    d_stand = bw.sdf_segment(x, y, -0.22, 0.46, 0.22, 0.46) - 0.06
    return min(d_scr, d_play, d_stand)


def glyph_games(x: float, y: float) -> float:
    # Minimalist game controller silhouette
    d_body = bw.sdf_rounded_box(x, y, 0.0, 0.0, 0.56, 0.30, 0.22)
    d_plus1 = bw.sdf_segment(x, y, -0.34, 0.0, -0.14, 0.0) - 0.055
    d_plus2 = bw.sdf_segment(x, y, -0.24, -0.10, -0.24, 0.10) - 0.055
    d_b1 = math.hypot(x - 0.22, y - 0.07) - 0.065
    d_b2 = math.hypot(x - 0.34, y + 0.06) - 0.065
    return max(d_body, -min(d_plus1, d_plus2, d_b1, d_b2))


def glyph_shield(x: float, y: float) -> float:
    # Minimalist Apple privacy/kids shield
    d_top = bw.sdf_rounded_box(x, y, 0.0, -0.14, 0.44, 0.30, 0.10)
    d_bot = bw.sdf_triangle(x, y, (-0.44, 0.08), (0.44, 0.08), (0.0, 0.56))
    return abs(min(d_top, d_bot)) - 0.085


def glyph_dot_jio(x: float, y: float) -> float:
    # Minimalist concentric monochrome ring for Jio hub
    d_r1 = abs(math.hypot(x, y) - 0.44) - 0.085
    d_c = math.hypot(x, y) - 0.16
    return min(d_r1, d_c)


def render_apple_pro_icon(glyph_fn, muted: bool = False, size: int = 28, ss: int = 4) -> bytes:
    """Render a 28x28 Apple Pro Pure Black & White dark obsidian squircle tile + crisp white SF glyph."""
    cx = cy = size * 0.5
    tile_half = size * 0.5 - 1.2
    glyph_scale = size * 0.33

    # Primary core apps: bright crisp pure white glyph on pitch obsidian tile
    # Muted Jio apps: sleek dim monochrome silver-white so they blend cleanly with zero clutter
    rim_v = 0.24 if muted else 0.44
    tile_top_v = 0.09 if muted else 0.14
    tile_bot_v = 0.03 if muted else 0.05
    glyph_v = 0.68 if muted else 1.00

    def sample(px: float, py: float):
        d_tile = bw.sdf_squircle(px, py, cx, cy, tile_half, tile_half, p=4.5)
        if d_tile > 0.7:
            return (0.0, 0.0, 0.0, 0.0)
        tile_a = 1.0 - bw.smoothstep(-0.35, 0.45, d_tile)

        # Subtle vertical obsidian gradient + crisp Apple hairline border
        ty = bw.clamp01((py - 1.2) / (size - 2.4))
        base_v = tile_top_v * (1.0 - ty) + tile_bot_v * ty
        rim = 1.0 - bw.smoothstep(0.0, 0.95, abs(d_tile + 0.55))
        v = max(base_v, rim * rim_v)

        # Crisp centered SF-Symbol vector glyph
        gx = (px - cx) / glyph_scale
        gy = (py - cy) / glyph_scale
        d_g = glyph_fn(gx, gy) * glyph_scale
        if d_g < 0.8:
            g_cov = 1.0 - bw.smoothstep(-0.38, 0.42, d_g)
            v = v * (1.0 - g_cov) + glyph_v * g_cov

        return (v, v, v, tile_a)

    return bw.render_supersampled(size, size, ss, sample)


# ---------------------------------------------------------------------------
# System-Wide OLED Apple Pro Monochrome Converter for Remaining Colored Assets
# ---------------------------------------------------------------------------

def convert_rgba_apple_pro_bw(rgba: bytes) -> bytes:
    """Convert colored RGBA8888 UI icon to high-contrast OLED Pure Black & White Apple Pro."""
    out = bytearray(len(rgba))
    for i in range(0, len(rgba), 4):
        a = rgba[i + 3]
        if a == 0:
            continue
        r, g, b = rgba[i], rgba[i + 1], rgba[i + 2]
        # Perceptual luminance in [0, 1]
        lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255.0
        # Saturation measures whether pixel was a colored background vs white/black glyph
        mx = max(r, g, b)
        mn = min(r, g, b)
        sat = (mx - mn) / max(1, mx)

        if sat > 0.35 and lum < 0.78:
            # Colored stock fills (Jio blue/green/orange/purple/red) -> sleek Apple Pro dark obsidian
            v = 0.06 + 0.18 * (lum / 0.78)
        else:
            # White/grey/black details -> crisp high-contrast OLED S-curve
            v = bw.smoothstep(0.12, 0.86, lum)
            if lum > 0.82:
                v = 1.0
        iv = int(round(bw.clamp01(v) * 255.0))
        out[i] = iv
        out[i + 1] = iv
        out[i + 2] = iv
        out[i + 3] = a
    return bytes(out)


def main() -> None:
    PREVIEWS.mkdir(parents=True, exist_ok=True)
    IMGS_OUT.mkdir(parents=True, exist_ok=True)

    # 1. Generate all 26 Brand-New Apple Pro Pure B&W Main Menu Icons (424..431 & 658..675)
    mainmenu_specs = [
        # Page 1 Jio slots (muted sleek monochrome Apple Pro tiles — zero red static!)
        (424, glyph_music, True, "JioSaavn"),
        (425, glyph_star, True, "JioCinema"),
        (426, glyph_chat_dots, True, "JioChat"),
        (427, glyph_pay, True, "JioPay"),
        (428, glyph_tv, True, "JioTV"),
        (429, glyph_gallery, True, "JioPhotos"),
        (430, glyph_games, True, "JioGames"),
        (431, glyph_shield, True, "KidsMode"),
        # Core 18 Main Menu Icons (bright razor-sharp pure white SF-Symbols on obsidian squircle)
        (658, glyph_phone, False, "Call Logs"),
        (659, glyph_contacts, False, "Contacts"),
        (660, glyph_messages, False, "Messages"),
        (661, glyph_tools, False, "Tools"),
        (662, glyph_music, True, "Music/Saavn"),
        (663, glyph_star, True, "Cinema"),
        (664, glyph_dot_jio, True, "Jio"),
        (665, glyph_media, False, "Multimedia"),
        (666, glyph_notes, False, "Notes"),
        (667, glyph_files, False, "Files"),
        (668, glyph_pay, True, "Pay"),
        (669, glyph_chat_dots, True, "Chat"),
        (670, glyph_browser, False, "Browser"),
        (671, glyph_settings, False, "Settings"),
        (672, glyph_tv, True, "TV"),
        (673, glyph_clock, False, "Clock"),
        (674, glyph_camera, False, "Camera"),
        (675, glyph_gallery, False, "Gallery"),
    ]

    rendered_icons: dict[int, bytes] = {}
    for idx, gfn, muted, label in mainmenu_specs:
        rgba = render_apple_pro_icon(gfn, muted=muted, size=28, ss=4)
        rendered_icons[idx] = rgba
        bw.write_png_rgba(IMGS_OUT / f"mod00_img{idx:04d}.png", 28, 28, rgba)
    print(f"  [OK] Rendered {len(mainmenu_specs)} brand-new Apple Pro Pure B&W Main Menu icons (28x28)")

    # 2. Convert ALL remaining colored ABMP / BMP_0x1003 UI icons across ALL modules (excl. mod_39 wallpapers!)
    # Protect our custom hand-crafted mod_00 assets so we don't overwrite them
    protected_mod00 = set(rendered_icons.keys()) | {
        110, 149, 150, 151, 152, 194,  # Squircle selectors & iOS radio/checkboxes
        338, 657,                       # Luffy boot/shutdown SGIF
        534,                            # Keep SOS emergency icon red/white
        651, 652, 653, 654, 655,        # MagSafe Apple Watch charging rings
    }

    inv = json.loads((UNPACKED / "mmires_manifest.json").read_text(encoding="utf-8"))
    converted = 0
    for x in inv["images"]:
        mid = x["module_id"]
        idx = x["index"]
        if mid == 39:
            continue  # NEVER touch wallpapers!
        if mid == 0 and idx in protected_mod00:
            continue
        cont = x.get("container")
        if cont not in ("ABMP", "BMP_0x1003"):
            continue
        files = x.get("files") or []
        if not files:
            continue
        src = UNPACKED / files[0]
        if not src.is_file():
            continue
        w, h, rgba = rm.read_png_rgba(src)
        # Skip magenta chroma-keyed icons and already-monochrome icons
        has_color = False
        has_mag = False
        for i in range(0, len(rgba), 4):
            if rgba[i + 3] == 0:
                continue
            r, g, b = rgba[i], rgba[i + 1], rgba[i + 2]
            if r > 240 and g < 20 and b > 240:
                has_mag = True
                break
            if abs(r - g) > 12 or abs(g - b) > 12 or abs(r - b) > 12:
                has_color = True
        if has_mag or not has_color:
            continue

        bw_rgba = convert_rgba_apple_pro_bw(rgba)
        bw.write_png_rgba(IMGS_OUT / f"mod{mid:02d}_img{idx:04d}.png", w, h, bw_rgba)
        converted += 1

    print(f"  [OK] Converted {converted} additional colored UI icons across all modules to Pure B&W Apple Pro")

    # 3. Render High-Res Preview 1: Full 26-Icon Apple Pro Pure B&W Grid (6x5 @ 2x scale)
    ids = [s[0] for s in mainmenu_specs]
    cols, cell = 6, 68
    rows = (len(ids) + cols - 1) // cols
    W, H = cols * cell, rows * cell
    grid = bytearray(W * H * 4)
    for i in range(0, len(grid), 4):
        grid[i] = grid[i + 1] = grid[i + 2] = 0
        grid[i + 3] = 255
    for pos, idx in enumerate(ids):
        r, c = divmod(pos, cols)
        rgba = rendered_icons[idx]
        x0 = c * cell + (cell - 56) // 2
        y0 = r * cell + (cell - 56) // 2
        for y in range(28):
            for x in range(28):
                si = (y * 28 + x) * 4
                sr, sg, sb, sa = rgba[si], rgba[si + 1], rgba[si + 2], rgba[si + 3]
                if sa == 0:
                    continue
                af = sa / 255.0
                for dy in range(2):
                    for dx in range(2):
                        di = ((y0 + y * 2 + dy) * W + (x0 + x * 2 + dx)) * 4
                        grid[di] = int(sr * af + grid[di] * (1 - af))
                        grid[di + 1] = int(sg * af + grid[di + 1] * (1 - af))
                        grid[di + 2] = int(sb * af + grid[di + 2] * (1 - af))
    p_grid = PREVIEWS / "preview_apple_pro_icons.png"
    bw.write_png_rgba(p_grid, W, H, bytes(grid))
    shutil.copy2(p_grid, ARTIFACTS / "preview_apple_pro_icons.png")

    # 4. Render High-Res Preview 2: Simulated 128x160 Phone 3x3 Main Menu (3x scale = 384x480)
    # Shows Core 3x3 icons (Phone, Contacts, Messages, Tools, Multimedia, Notes, Files, Settings, Camera)
    # with the Apple Squircle Focus Ring on top of dark OLED background!
    mw, mh = 128, 160
    menu_canvas = bytearray(mw * mh * 4)
    for i in range(0, len(menu_canvas), 4):
        menu_canvas[i] = menu_canvas[i + 1] = menu_canvas[i + 2] = 6
        menu_canvas[i + 3] = 255

    def blit(dst: bytearray, dw: int, dh: int, src: bytes, sw: int, sh: int, x0: int, y0: int):
        for y in range(sh):
            ty = y0 + y
            if ty < 0 or ty >= dh:
                continue
            for x in range(sw):
                tx = x0 + x
                if tx < 0 or tx >= dw:
                    continue
                si = (y * sw + x) * 4
                sa = src[si + 3]
                if sa == 0:
                    continue
                af = sa / 255.0
                di = (ty * dw + tx) * 4
                dst[di] = int(src[si] * af + dst[di] * (1 - af))
                dst[di + 1] = int(src[si + 1] * af + dst[di + 1] * (1 - af))
                dst[di + 2] = int(src[si + 2] * af + dst[di + 2] * (1 - af))

    demo_9 = [658, 659, 660, 674, 675, 665, 667, 661, 671]
    sq_w, sq_h, sq_rgba = rm.read_png_rgba(IMGS_OUT / "mod00_img0194.png")
    xs = [12, 50, 88]
    ys = [24, 64, 104]
    for i, idx in enumerate(demo_9):
        rr, cc = divmod(i, 3)
        blit(menu_canvas, mw, mh, rendered_icons[idx], 28, 28, xs[cc], ys[rr])
        if i == 0:
            blit(menu_canvas, mw, mh, sq_rgba, sq_w, sq_h, xs[cc] - 4, ys[rr] - 4)

    # Upscale 3x crisp
    ow, oh, up_menu = bw.upscale_nearest_on_black(bytes(menu_canvas), mw, mh, 3, pad=0)
    p_menu = PREVIEWS / "preview_apple_pro_menu_3x.png"
    bw.write_png_rgba(p_menu, ow, oh, up_menu)
    shutil.copy2(p_menu, ARTIFACTS / "preview_apple_pro_menu_3x.png")
    print("  [OK] Saved & copied Apple Pro Pure B&W previews to artifact directory!")


if __name__ == "__main__":
    main()
