#!/usr/bin/env python3
"""
build_liquid_glass_theme.py
Creates pre-rendered `128x160` Liquid Glass inspired visual assets for JioBharat V4 (`MMIRES`),
translating `rdev/liquid-glass-react` optical aesthetics (frosted refraction, specular rim highlights,
and subtle chromatic edge dispersion) into crisp static RGB565 `ABMP` wallpapers + `SMOVARGB` spinner.

Leaves user's approved boot/shutdown Luffy 21s animation, Besans.ttf font,
goated lock/unlock audio (RING[5]), custom SMS tone (RING[4]), and cosmetic Jio debloat untouched.
"""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

WORKSPACE = Path(r"<REPO_ROOT>")
CUSTOM_ASSETS = WORKSPACE / "custom_assets"
PREVIEW_DIR = WORKSPACE / "build" / "previews" / "liquid_glass"


def write_png_rgba(path: Path, w: int, h: int, rgba: bytes) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(data, zlib.crc32(tag)) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = bytearray()
    stride = w * 4
    for y in range(h):
        raw.append(0)
        raw.extend(rgba[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b""))


def clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if v < lo else (hi if v > hi else v)


def smoothstep(edge0: float, edge1: float, x: float) -> float:
    t = clamp((x - edge0) / (edge1 - edge0))
    return t * t * (3.0 - 2.0 * t)


def sd_rounded_box(px: float, py: float, bx: float, by: float, r: float) -> float:
    qx = abs(px) - bx + r
    qy = abs(py) - by + r
    out = math.hypot(max(qx, 0.0), max(qy, 0.0))
    return out + min(max(qx, qy), 0.0) - r


def ambient_bg(nx: float, ny: float, variant: int) -> tuple[float, float, float]:
    """Rich OLED-friendly dark ambient backdrop with smooth glowing orbs for glass to refract."""
    if variant == 1:
        # Deep midnight + cyan orb (upper-left) + violet orb (lower-right) + soft blue center glow
        r, g, b = 0.015, 0.025, 0.055
        d1 = math.hypot((nx - 0.22) * 1.1, ny - 0.30)
        g1 = math.exp(-d1 * d1 * 6.5)
        r += g1 * 0.04; g += g1 * 0.42; b += g1 * 0.72
        d2 = math.hypot((nx - 0.80) * 1.1, ny - 0.70)
        g2 = math.exp(-d2 * d2 * 5.8)
        r += g2 * 0.36; g += g2 * 0.14; b += g2 * 0.68
        d3 = math.hypot(nx - 0.50, (ny - 0.48) * 0.9)
        g3 = math.exp(-d3 * d3 * 8.0)
        r += g3 * 0.08; g += g3 * 0.22; b += g3 * 0.45
    elif variant == 2:
        # Midnight Prism: pure dark slate + aurora emerald/cyan/magenta diagonal bands
        r, g, b = 0.01, 0.015, 0.03
        band = math.sin((nx * 1.3 + ny * 0.95) * math.pi * 2.0) * 0.5 + 0.5
        d1 = math.hypot(nx - 0.32, ny - 0.35)
        d2 = math.hypot(nx - 0.72, ny - 0.65)
        g1 = math.exp(-d1 * d1 * 5.0)
        g2 = math.exp(-d2 * d2 * 5.5)
        r += g1 * 0.05 + g2 * 0.42 + band * 0.02
        g += g1 * 0.50 + g2 * 0.12 + band * 0.05
        b += g1 * 0.65 + g2 * 0.58 + band * 0.08
    else:
        # Minimal Frosted Ring: pure black + subtle icy silver/blue halo
        r, g, b = 0.01, 0.012, 0.02
        dc = abs(math.hypot((nx - 0.5) * 1.0, (ny - 0.48) * 1.25) - 0.28)
        glow = math.exp(-dc * dc * 38.0)
        r += glow * 0.20; g += glow * 0.38; b += glow * 0.62
        core = math.exp(-((nx - 0.5) ** 2 + (ny - 0.48) ** 2) * 8.0)
        r += core * 0.04; g += core * 0.09; b += core * 0.18
    return (clamp(r), clamp(g), clamp(b))


def render_wallpaper(w: int, h: int, variant: int) -> bytes:
    """Render 128x160 (or scaled preview) Liquid Glass wallpaper with chromatic refraction & specular rim."""
    out = bytearray(w * h * 4)
    p = 0
    for y in range(h):
        ny = (y + 0.5) / h
        for x in range(w):
            nx = (x + 0.5) / w
            r, g, b = ambient_bg(nx, ny, variant)

            if variant == 1:
                # Floating rounded Liquid Glass capsule in upper-center (clean backdrop for idle clock!)
                sdf = sd_rounded_box(nx - 0.5, (ny - 0.36) * 1.25, 0.39, 0.22, 0.11)
                soft_shadow = smoothstep(0.08, 0.0, sdf) * (1.0 - smoothstep(0.0, -0.005, sdf))
                r *= (1.0 - soft_shadow * 0.35)
                g *= (1.0 - soft_shadow * 0.35)
                b *= (1.0 - soft_shadow * 0.35)

                if sdf < 0.006:
                    # Inside glass: radial magnification refraction + RGB chromatic edge shift
                    inside = clamp(-sdf / 0.10)
                    disp = (1.0 - inside) ** 2 * 0.045
                    dx = (nx - 0.5) * disp
                    dy = (ny - 0.36) * disp
                    rr, _, _ = ambient_bg(nx - dx * 1.35, ny - dy * 1.35, variant)
                    _, gg, _ = ambient_bg(nx - dx * 0.90, ny - dy * 0.90, variant)
                    _, _, bb = ambient_bg(nx - dx * 0.45, ny - dy * 0.45, variant)
                    # Frosted glass tint (subtle milky translucency)
                    mask = smoothstep(0.006, -0.008, sdf)
                    frost = 0.09
                    gr = rr * 0.88 + frost * 0.85
                    gg = gg * 0.88 + frost * 0.92
                    gb = bb * 0.92 + frost * 1.05
                    # Crisp specular rim + subtle chromatic top-left / bottom-right highlight
                    edge = math.exp(-abs(sdf) * 85.0)
                    tl = clamp((- (nx - 0.5) - (ny - 0.36)) * 1.4 + 0.35)
                    br = clamp(((nx - 0.5) + (ny - 0.36)) * 1.4 + 0.20)
                    gr += edge * (0.48 * tl + 0.26 * br)
                    gg += edge * (0.62 * tl + 0.18 * br)
                    gb += edge * (0.72 * tl + 0.38 * br)
                    # Soft top specular sheen inside glass
                    sheen = smoothstep(0.45, 0.18, ny) * smoothstep(-0.005, -0.06, sdf) * 0.10
                    gr += sheen; gg += sheen; gb += sheen * 1.1
                    r = r * (1.0 - mask) + gr * mask
                    g = g * (1.0 - mask) + gg * mask
                    b = b * (1.0 - mask) + gb * mask

            elif variant == 2:
                # Two overlapping translucent Liquid Glass panes
                for cx, cy, bw, bh, rr0 in ((0.42, 0.38, 0.34, 0.28, 0.09), (0.60, 0.62, 0.32, 0.24, 0.09)):
                    sdf = sd_rounded_box(nx - cx, (ny - cy) * 1.25, bw, bh, rr0)
                    if sdf < 0.006:
                        mask = smoothstep(0.006, -0.008, sdf)
                        inside = clamp(-sdf / 0.08)
                        disp = (1.0 - inside) ** 2 * 0.04
                        rr, _, _ = ambient_bg(nx - (nx - cx) * disp * 1.4, ny - (ny - cy) * disp * 1.4, variant)
                        _, gg, _ = ambient_bg(nx - (nx - cx) * disp * 0.9, ny - (ny - cy) * disp * 0.9, variant)
                        _, _, bb = ambient_bg(nx - (nx - cx) * disp * 0.4, ny - (ny - cy) * disp * 0.4, variant)
                        edge = math.exp(-abs(sdf) * 88.0)
                        gr = rr * 0.85 + 0.07 + edge * 0.38
                        gg = gg * 0.85 + 0.08 + edge * 0.50
                        gb = bb * 0.90 + 0.10 + edge * 0.66
                        r = r * (1.0 - mask * 0.88) + gr * (mask * 0.88)
                        g = g * (1.0 - mask * 0.88) + gg * (mask * 0.88)
                        b = b * (1.0 - mask * 0.88) + gb * (mask * 0.88)

            else:
                # Minimal frosted glass ring (subtle circular lens rim)
                d = math.hypot((nx - 0.5), (ny - 0.48) * 1.25)
                ring_d = abs(d - 0.28) - 0.055
                if ring_d < 0.008:
                    mask = smoothstep(0.008, -0.006, ring_d)
                    edge = math.exp(-abs(ring_d) * 95.0)
                    gr = r * 0.8 + 0.09 + edge * 0.46
                    gg = g * 0.8 + 0.12 + edge * 0.60
                    gb = b * 0.85 + 0.16 + edge * 0.78
                    r = r * (1.0 - mask) + gr * mask
                    g = g * (1.0 - mask) + gg * mask
                    b = b * (1.0 - mask) + gb * mask

            out[p : p + 4] = bytes((
                int(clamp(r) * 255.0 + 0.5),
                int(clamp(g) * 255.0 + 0.5),
                int(clamp(b) * 255.0 + 0.5),
                255,
            ))
            p += 4
    return bytes(out)


def render_spinner_frame(size: int, frame_idx: int, total_frames: int = 4) -> bytes:
    """Crisp translucent Liquid Glass glowing arc spinner (48x48 RGBA)."""
    out = bytearray(size * size * 4)
    ang0 = (frame_idx / total_frames) * 2.0 * math.pi
    p = 0
    for y in range(size):
        ny = (y + 0.5) / size - 0.5
        for x in range(size):
            nx = (x + 0.5) / size - 0.5
            d = math.hypot(nx, ny)
            ring = math.exp(-((d - 0.36) / 0.055) ** 2)
            ang = math.atan2(ny, nx)
            diff = (ang - ang0) % (2.0 * math.pi)
            arc = math.exp(-diff * 1.45)
            # Faint glass track + bright frosted cyan/white moving highlight
            alpha = clamp(ring * (0.20 + 0.80 * arc))
            cr = 0.55 + 0.45 * arc
            cg = 0.82 + 0.18 * arc
            cb = 1.0
            out[p : p + 4] = bytes((
                int(clamp(cr) * 255),
                int(clamp(cg) * 255),
                int(clamp(cb) * 255),
                int(alpha * 255),
            ))
            p += 4
    return bytes(out)


def main() -> None:
    PREVIEW_DIR.mkdir(parents=True, exist_ok=True)
    # 1. Generate 3x previews + 128x160 wallpapers staged in preview dir (DO NOT overwrite custom_assets yet until approved!)
    for idx, label in ((1, "wallpaper_1_capsule"), (2, "wallpaper_2_prism"), (3, "wallpaper_3_ring")):
        rgba_128 = render_wallpaper(128, 160, idx)
        write_png_rgba(PREVIEW_DIR / f"wallpaper_{idx}.png", 128, 160, rgba_128)
        rgba_3x = render_wallpaper(256, 320, idx)
        write_png_rgba(PREVIEW_DIR / f"preview_{label}.png", 256, 320, rgba_3x)
        print(f"[LIQUID-GLASS] Rendered {label} (128x160 + 2x preview)")

    # 2. Generate 4-frame Liquid Glass spinner_48x48 preview
    sp_dir = PREVIEW_DIR / "spinner_48x48"
    sp_dir.mkdir(parents=True, exist_ok=True)
    for fi in range(4):
        s_rgba = render_spinner_frame(48, fi, 4)
        write_png_rgba(sp_dir / f"frame_{fi:02d}.png", 48, 48, s_rgba)
    print("[LIQUID-GLASS] Rendered 4-frame spinner_48x48")

    # 3. Also copy previews to conversation artifact dir for instant viewing
    art_dir = Path(r"<USER_HOME>\.gemini\antigravity\brain\69c7c861-c401-4131-a947-8784eac5ed0d")
    for idx, label in ((1, "wallpaper_1_capsule"), (2, "wallpaper_2_prism"), (3, "wallpaper_3_ring")):
        src = PREVIEW_DIR / f"preview_{label}.png"
        (art_dir / f"lg_{label}.png").write_bytes(src.read_bytes())
    print(f"[PREVIEW] Staged 3 Liquid Glass previews in {art_dir}")


if __name__ == "__main__":
    main()
