#!/usr/bin/env python3
"""
build_bw_apple_ui.py - Apple-Grade Pure Black & White UI Animation & Chrome Generator
Target: JioBharat V4 (JBV191M2, 128x160 RGB565 LCD) MMIRES (`14_mmires_res_240x320.bin`)

Generates 4x-supersampled anti-aliased, high-frame-count pure monochrome (Black & White)
Apple-style UI animations, MagSafe/Watch charging rings, and crisp iOS UI chrome, plus
enlarged animated GIF & contact-sheet previews for user inspection before flashing.
"""

from __future__ import annotations

import math
import os
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

WORKSPACE = Path(r"<REPO_ROOT>")
ASSETS = WORKSPACE / "custom_assets"
PREVIEWS = WORKSPACE / "build" / "previews" / "bw_apple"
ARTIFACTS = Path(r"<USER_HOME>\.gemini\antigravity\brain\69c7c861-c401-4131-a947-8784eac5ed0d")
FFMPEG = Path(r"<USER_HOME>\AppData\Local\Microsoft\WinGet\Links\ffmpeg.EXE")

sys.path.insert(0, str(WORKSPACE / "scripts"))
import repack_mmires as rm  # noqa: E402


# ---------------------------------------------------------------------------
# Pure-Python PNG Writer & Supersampled Drawing Primitives
# ---------------------------------------------------------------------------

def write_png_rgba(path: Path, width: int, height: int, rgba: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)

    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    stride = width * 4
    for y in range(height):
        raw_rows.append(0)  # Filter None
        raw_rows.extend(rgba[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw_rows), 9))
        + chunk(b"IEND", b"")
    )
    path.write_bytes(png)


def clamp01(v: float) -> float:
    return 0.0 if v < 0.0 else (1.0 if v > 1.0 else v)


def smoothstep(e0: float, e1: float, x: float) -> float:
    t = clamp01((x - e0) / (e1 - e0)) if e1 != e0 else (1.0 if x >= e1 else 0.0)
    return t * t * (3.0 - 2.0 * t)


def ease_in_out_cubic(t: float) -> float:
    t = clamp01(t)
    return 4.0 * t * t * t if t < 0.5 else 1.0 - ((-2.0 * t + 2.0) ** 3) / 2.0


def ease_out_quint(t: float) -> float:
    t = clamp01(t)
    return 1.0 - (1.0 - t) ** 5


def sdf_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    c1 = vx * wx + vy * wy
    if c1 <= 0.0:
        return math.hypot(px - ax, py - ay)
    c2 = vx * vx + vy * vy
    if c2 <= c1:
        return math.hypot(px - bx, py - by)
    b = c1 / c2
    return math.hypot(px - (ax + b * vx), py - (ay + b * vy))


def sdf_rounded_box(px: float, py: float, cx: float, cy: float, hx: float, hy: float, r: float) -> float:
    qx = abs(px - cx) - (hx - r)
    qy = abs(py - cy) - (hy - r)
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r


def sdf_squircle(px: float, py: float, cx: float, cy: float, half_w: float, half_h: float, p: float = 4.2) -> float:
    """Apple-style continuous curvature superellipse distance approximation."""
    nx = abs(px - cx) / max(half_w, 1e-6)
    ny = abs(py - cy) / max(half_h, 1e-6)
    val = (nx ** p + ny ** p) ** (1.0 / p)
    return (val - 1.0) * min(half_w, half_h)


def render_supersampled(width: int, height: int, ss: int, sample_fn) -> bytes:
    """Render RGBA8888 image with ss x ss stratified supersampling."""
    out = bytearray(width * height * 4)
    inv_ss = 1.0 / ss
    inv_n = 1.0 / (ss * ss)
    idx = 0
    for y in range(height):
        for x in range(width):
            sr = sg = sb = sa = 0.0
            for sy in range(ss):
                py = y + (sy + 0.5) * inv_ss
                for sx in range(ss):
                    px = x + (sx + 0.5) * inv_ss
                    r, g, b, a = sample_fn(px, py)
                    # Premultiplied accumulation for clean anti-aliased edges
                    sr += r * a
                    sg += g * a
                    sb += b * a
                    sa += a
            a_avg = clamp01(sa * inv_n)
            if a_avg > 1e-4:
                r_avg = clamp01((sr * inv_n) / a_avg)
                g_avg = clamp01((sg * inv_n) / a_avg)
                b_avg = clamp01((sb * inv_n) / a_avg)
            else:
                r_avg = g_avg = b_avg = 0.0
            out[idx] = int(round(r_avg * 255.0))
            out[idx + 1] = int(round(g_avg * 255.0))
            out[idx + 2] = int(round(b_avg * 255.0))
            out[idx + 3] = int(round(a_avg * 255.0))
            idx += 4
    return bytes(out)


def composite_over(bg: tuple[float, float, float, float], fg: tuple[float, float, float, float]) -> tuple[float, float, float, float]:
    fr, fg_c, fb, fa = fg
    br, bg_c, bb, ba = bg
    out_a = fa + ba * (1.0 - fa)
    if out_a <= 1e-6:
        return (0.0, 0.0, 0.0, 0.0)
    out_r = (fr * fa + br * ba * (1.0 - fa)) / out_a
    out_g = (fg_c * fa + bg_c * ba * (1.0 - fa)) / out_a
    out_b = (fb * fa + bb * ba * (1.0 - fa)) / out_a
    return (out_r, out_g, out_b, out_a)


def point_in_triangle(px: float, py: float, ax: float, ay: float, bx: float, by: float, cx: float, cy: float) -> bool:
    d1 = (px - bx) * (ay - by) - (ax - bx) * (py - by)
    d2 = (px - cx) * (by - cy) - (bx - cx) * (py - cy)
    d3 = (px - ax) * (cy - ay) - (cx - ax) * (py - ay)
    has_neg = (d1 < 0) or (d2 < 0) or (d3 < 0)
    has_pos = (d1 > 0) or (d2 > 0) or (d3 > 0)
    return not (has_neg and has_pos)


def sdf_triangle(px: float, py: float, a: tuple[float, float], b: tuple[float, float], c: tuple[float, float]) -> float:
    inside = point_in_triangle(px, py, a[0], a[1], b[0], b[1], c[0], c[1])
    d = min(
        sdf_segment(px, py, a[0], a[1], b[0], b[1]),
        sdf_segment(px, py, b[0], b[1], c[0], c[1]),
        sdf_segment(px, py, c[0], c[1], a[0], a[1]),
    )
    return -d if inside else d


def sdf_lightning_bolt(px: float, py: float, cx: float, cy: float, scale: float) -> float:
    """Crisp Apple Watch SF-Symbol lightning bolt (seamless boolean union of two triangles)."""
    x = (px - cx) / scale
    y = (py - cy) / scale
    t1 = ((0.18, -0.98), (-0.54, 0.14), (0.14, 0.14))
    t2 = ((-0.14, -0.14), (0.54, -0.14), (-0.18, 0.98))
    return min(sdf_triangle(x, y, *t1), sdf_triangle(x, y, *t2)) * scale


# ---------------------------------------------------------------------------
# 1. Apple iOS 12-Spoke Activity Indicator (48x48 & 24x24, 12 smooth frames)
# ---------------------------------------------------------------------------

def build_apple_spinner(size: int, nframes: int, out_dir: Path, ss: int = 4) -> list[bytes]:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cx = cy = size * 0.5
    r_inner = size * 0.22
    r_outer = size * 0.44
    stroke = max(1.05, size * 0.044)
    n_spokes = 12
    frames: list[bytes] = []

    for fi in range(nframes):
        # Active bright spoke index rotates clockwise smoothly
        head = (fi / nframes) * n_spokes

        def sample(px: float, py: float, head=head):
            best_alpha = 0.0
            for k in range(n_spokes):
                ang = (k / n_spokes) * 2.0 * math.pi - math.pi * 0.5
                ca, sa_v = math.cos(ang), math.sin(ang)
                ax, ay = cx + ca * r_inner, cy + sa_v * r_inner
                bx, by = cx + ca * r_outer, cy + sa_v * r_outer
                d = sdf_segment(px, py, ax, ay, bx, by) - stroke
                if d < 0.75:
                    cov = 1.0 - smoothstep(-0.35, 0.45, d)
                    # Clockwise distance behind head in [0, n_spokes)
                    lag = (head - k) % n_spokes
                    # Authentic Apple iOS smooth exponential luminance falloff
                    lum = 0.14 + 0.86 * math.exp(-lag * 0.24)
                    a = cov * lum
                    if a > best_alpha:
                        best_alpha = a
            if best_alpha < 0.02:
                return (0.0, 0.0, 0.0, 0.0)
            return (1.0, 1.0, 1.0, best_alpha)

        rgba = render_supersampled(size, size, ss, sample)
        frames.append(rgba)
        write_png_rgba(out_dir / f"frame_{fi:02d}.png", size, size, rgba)
    return frames


# ---------------------------------------------------------------------------
# 2. Apple macOS/iOS Sleek Monochrome Progress Bar (104x8, 16 frames)
# ---------------------------------------------------------------------------

def build_apple_bar_104x8(nframes: int, out_dir: Path, ss: int = 4) -> list[bytes]:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    w, h = 104, 8
    frames: list[bytes] = []

    for fi in range(nframes):
        u = fi / nframes
        # Smooth Apple eased ping-pong / endless sweep with breathing pill width
        eased = ease_in_out_cubic(u)
        pill_len = 30.0 + 10.0 * math.sin(u * math.pi)
        # Sweep from left off-edge to right off-edge seamlessly
        pos = -pill_len * 0.6 + eased * (w + pill_len * 1.2)
        p_left = pos - pill_len * 0.5
        p_right = pos + pill_len * 0.5

        def sample(px: float, py: float, p_left=p_left, p_right=p_right):
            # Outer capsule track
            d_track = sdf_rounded_box(px, py, w * 0.5, h * 0.5, w * 0.5 - 0.5, h * 0.5 - 0.5, h * 0.5 - 0.5)
            if d_track > 0.6:
                return (0.0, 0.0, 0.0, 1.0)
            # Base dark obsidian track with crisp hairline rim
            track_a = 1.0 - smoothstep(-0.4, 0.4, d_track)
            rim = 1.0 - smoothstep(0.0, 0.9, abs(d_track + 0.45))
            base_v = 0.07 + 0.16 * rim
            col = base_v * track_a

            # Inner luminous pure-white capsule sweeping smoothly
            d_inner = sdf_rounded_box(px, py, w * 0.5, h * 0.5, w * 0.5 - 1.5, h * 0.5 - 1.5, max(0.5, h * 0.5 - 1.5))
            if d_inner < 0.6:
                inner_mask = 1.0 - smoothstep(-0.4, 0.4, d_inner)
                cx_p = (p_left + p_right) * 0.5
                hx_p = (p_right - p_left) * 0.5
                d_pill = sdf_rounded_box(px, py, cx_p, h * 0.5, hx_p, h * 0.5 - 1.4, max(0.5, h * 0.5 - 1.4))
                # Core pure white + soft Apple specular halo
                core = 1.0 - smoothstep(-0.5, 0.6, d_pill)
                glow = math.exp(-max(0.0, d_pill) * 0.28) * 0.35
                v = clamp01(col + inner_mask * max(core, glow))
                return (v, v, v, 1.0)
            return (col, col, col, 1.0)

        rgba = render_supersampled(w, h, ss, sample)
        frames.append(rgba)
        write_png_rgba(out_dir / f"frame_{fi:02d}.png", w, h, rgba)
    return frames


# ---------------------------------------------------------------------------
# 3. Minimalist Apple Micro Progress Bar (24x3, 12 frames, VM_RLE16)
# ---------------------------------------------------------------------------

def build_apple_progress_24x3(nframes: int, out_dir: Path, ss: int = 4) -> list[bytes]:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    w, h = 24, 3
    frames: list[bytes] = []

    for fi in range(nframes):
        u = fi / nframes
        eased = ease_in_out_cubic(u)
        cx_p = -3.0 + eased * (w + 6.0)
        half_p = 4.5

        def sample(px: float, py: float, cx_p=cx_p):
            dist = abs(px - cx_p) - half_p
            v_bar = 1.0 - smoothstep(-0.6, 1.8, dist)
            # Subtle vertical crispness
            vy = 1.0 if 0.35 <= py <= h - 0.35 else 0.72
            v = clamp01(0.10 + 0.90 * v_bar * vy)
            return (v, v, v, 1.0)

        rgba = render_supersampled(w, h, ss, sample)
        frames.append(rgba)
        write_png_rgba(out_dir / f"frame_{fi:02d}.png", w, h, rgba)
    return frames


# ---------------------------------------------------------------------------
# 4. Apple Orbital Comet Spinner (mod05_anim00, 24x24, 12 frames)
# ---------------------------------------------------------------------------

def build_apple_orbital_spinner(size: int, nframes: int, out_dir: Path, with_lock: bool = False, ss: int = 4) -> list[bytes]:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cx = cy = size * 0.5
    radius = size * 0.39
    ring_half = 1.35 if not with_lock else 1.15
    frames: list[bytes] = []

    for fi in range(nframes):
        head_ang = (fi / nframes) * 2.0 * math.pi - math.pi * 0.5

        def sample(px: float, py: float, head_ang=head_ang):
            dx, dy = px - cx, py - cy
            dist = math.hypot(dx, dy)
            d_ring = abs(dist - radius) - ring_half
            res = (0.0, 0.0, 0.0, 0.0)

            if d_ring < 0.8:
                cov = 1.0 - smoothstep(-0.4, 0.45, d_ring)
                ang = math.atan2(dy, dx)
                # Clockwise angular lag behind head in [0, 2*pi)
                lag = (head_ang - ang) % (2.0 * math.pi)
                # Sleek 260-degree tapered comet arc + subtle 16% full track
                arc_len = 2.0 * math.pi * 0.72
                if lag <= arc_len:
                    t = 1.0 - lag / arc_len
                    # Rounded head cap feel
                    lum = 0.18 + 0.82 * (t ** 1.65)
                else:
                    lum = 0.16
                # Smoothly round the leading head tip
                hx = cx + math.cos(head_ang) * radius
                hy = cy + math.sin(head_ang) * radius
                d_cap = math.hypot(px - hx, py - hy) - ring_half
                if d_cap < 0.6:
                    cap_cov = 1.0 - smoothstep(-0.35, 0.4, d_cap)
                    lum = max(lum, cap_cov)
                res = (1.0, 1.0, 1.0, cov * lum)

            if with_lock:
                # Crisp Apple SF-Symbol pure-white padlock centered inside orbital ring
                # Lock body: rounded rect centered at (cx, cy+2.1), half=(3.6, 2.8)
                d_body = sdf_rounded_box(px, py, cx, cy + 2.0, 3.6, 2.7, 1.0)
                # Lock shackle: upper arc centered at (cx, cy-1.2), radius 2.25, stroke 0.75
                sh_dx, sh_dy = px - cx, py - (cy - 1.1)
                if sh_dy <= 0.4:
                    d_shackle = abs(math.hypot(sh_dx, sh_dy) - 2.2) - 0.72
                else:
                    # Two vertical legs down into body
                    d_shackle = min(
                        sdf_segment(px, py, cx - 2.2, cy - 1.1, cx - 2.2, cy + 0.2),
                        sdf_segment(px, py, cx + 2.2, cy - 1.1, cx + 2.2, cy + 0.2),
                    ) - 0.72
                d_lock = min(d_body, d_shackle)
                if d_lock < 0.7:
                    l_cov = 1.0 - smoothstep(-0.35, 0.4, d_lock)
                    # Subtle keyhole cutout inside body for razor-sharp Apple icon detail
                    d_key = math.hypot(px - cx, py - (cy + 1.85)) - 0.85
                    d_slot = sdf_segment(px, py, cx, cy + 2.0, cx, cy + 3.2) - 0.45
                    k_cut = 1.0 - smoothstep(-0.3, 0.35, min(d_key, d_slot))
                    val = 1.0 - 0.88 * k_cut
                    res = composite_over(res, (val, val, val, l_cov))

            return res

        rgba = render_supersampled(size, size, ss, sample)
        frames.append(rgba)
        write_png_rgba(out_dir / f"frame_{fi:02d}.png", size, size, rgba)
    return frames


# ---------------------------------------------------------------------------
# 5. Apple Watch / MagSafe Pure B&W Charging Rings (72x72 SGIF, 24 frames @ 20fps)
# ---------------------------------------------------------------------------

def build_apple_charging_ring_gif(
    out_gif: Path,
    base_pct: float,
    nframes: int = 24,
    size: int = 72,
    ss: int = 3,
    static_full: bool = False,
) -> list[bytes]:
    cx = cy = size * 0.5
    radius = 27.0
    ring_half = 3.2
    bolt_scale = 13.5
    frames: list[bytes] = []

    count = 1 if static_full else nframes
    for fi in range(count):
        if static_full:
            sweep_pct = 1.0
            bolt_pulse = 1.0
        else:
            u = fi / nframes
            # Smooth Apple Watch ring fill from base_pct -> 1.0 then subtle settle
            if u < 0.72:
                t = ease_in_out_cubic(u / 0.72)
                sweep_pct = base_pct + (1.0 - base_pct) * t
            else:
                # Hold full with gentle luminance shimmer before looping smoothly
                t = (u - 0.72) / 0.28
                sweep_pct = 1.0 - (1.0 - base_pct) * ease_in_out_cubic(t)
            bolt_pulse = 0.82 + 0.18 * math.sin(u * 2.0 * math.pi)

        sweep_ang = max(0.08, sweep_pct) * 2.0 * math.pi
        start_ang = -math.pi * 0.5
        end_ang = start_ang + sweep_ang
        sx_cap = cx + math.cos(start_ang) * radius
        sy_cap = cy + math.sin(start_ang) * radius
        ex_cap = cx + math.cos(end_ang) * radius
        ey_cap = cy + math.sin(end_ang) * radius

        def sample(px: float, py: float, sweep_ang=sweep_ang, sx_cap=sx_cap, sy_cap=sy_cap, ex_cap=ex_cap, ey_cap=ey_cap, bolt_pulse=bolt_pulse):
            dx, dy = px - cx, py - cy
            dist = math.hypot(dx, dy)
            v = 0.0  # Pure OLED black background

            # Background subtle dark grey circular track
            d_track = abs(dist - radius) - ring_half
            if d_track < 1.2:
                track_cov = 1.0 - smoothstep(-0.45, 0.5, d_track)
                v = max(v, 0.16 * track_cov)

                # Active pure-white arc with rounded caps
                ang = (math.atan2(dy, dx) - start_ang) % (2.0 * math.pi)
                in_arc = ang <= sweep_ang
                d_caps = min(math.hypot(px - sx_cap, py - sy_cap), math.hypot(px - ex_cap, py - ey_cap)) - ring_half
                if in_arc:
                    # Uniform crisp pure white when 100% static, subtle luminous gradient when animating
                    if static_full:
                        arc_lum = 1.0
                    else:
                        frac = ang / max(sweep_ang, 1e-4)
                        arc_lum = 0.72 + 0.28 * (frac ** 1.3)
                    v = max(v, arc_lum * track_cov)
                if d_caps < 0.7:
                    cap_cov = 1.0 - smoothstep(-0.4, 0.45, d_caps)
                    v = max(v, cap_cov)

            # Soft ambient halo near leading tip for Apple MagSafe polish
            if not static_full:
                d_tip = math.hypot(px - ex_cap, py - ey_cap)
                if d_tip < 10.0:
                    halo = math.exp(-(d_tip * d_tip) / 22.0) * 0.22
                    v = clamp01(v + halo)

            # Centered Apple SF-Symbol pure-white lightning bolt
            d_bolt = sdf_lightning_bolt(px, py, cx, cy, bolt_scale)
            if d_bolt < 1.2:
                b_cov = 1.0 - smoothstep(-0.4, 0.45, d_bolt)
                v = max(v, b_cov * bolt_pulse)

            return (v, v, v, 1.0)

        rgba = render_supersampled(size, size, ss, sample)
        frames.append(rgba)

    if static_full:
        write_png_rgba(out_gif, size, size, frames[0])
    else:
        gif_bytes = rm.encode_gif89a_from_rgba(frames, size, size, delay_cs=5, loop=0)
        out_gif.parent.mkdir(parents=True, exist_ok=True)
        out_gif.write_bytes(gif_bytes)
    return frames


# ---------------------------------------------------------------------------
# 6. Pure B&W Apple UI Chrome (Squircle Selectors, iOS Radio & Checkboxes)
# ---------------------------------------------------------------------------

def build_squircle_selector(size: int, out_png: Path, stroke: float = 1.5, ss: int = 4) -> bytes:
    cx = cy = size * 0.5
    half = size * 0.5 - 1.2

    def sample(px: float, py: float):
        d = sdf_squircle(px, py, cx, cy, half, half, p=4.5)
        # Subtle dark tint inside + razor-sharp pure white hairline border
        if d > 0.7:
            return (0.0, 0.0, 0.0, 0.0)
        border = 1.0 - smoothstep(stroke * 0.5 - 0.35, stroke * 0.5 + 0.4, abs(d + stroke * 0.5))
        if border > 0.05:
            return (1.0, 1.0, 1.0, border)
        # Subtle frosted white whisper inside top edge only (keeps icon crystal clear)
        inner_glow = clamp01(1.0 - abs(d) / 4.0) * 0.14
        if inner_glow > 0.02:
            return (1.0, 1.0, 1.0, inner_glow)
        return (0.0, 0.0, 0.0, 0.0)

    rgba = render_supersampled(size, size, ss, sample)
    write_png_rgba(out_png, size, size, rgba)
    return rgba


def build_radio_icon(size: int, selected: bool, out_png: Path, ss: int = 4) -> bytes:
    cx = cy = size * 0.5
    r_outer = size * 0.42

    def sample(px: float, py: float):
        dist = math.hypot(px - cx, py - cy)
        if selected:
            # Solid pure-white circle with crisp black inner ring & white core (Apple monochrome radio)
            d_out = dist - r_outer
            if d_out > 0.6:
                return (0.0, 0.0, 0.0, 0.0)
            a_out = 1.0 - smoothstep(-0.35, 0.4, d_out)
            # Crisp black dot/ring cutout
            d_ring = abs(dist - r_outer * 0.54) - 0.85
            ring_cut = 1.0 - smoothstep(-0.3, 0.35, d_ring)
            v = 1.0 - 0.92 * ring_cut
            return (v, v, v, a_out)
        else:
            d_ring = abs(dist - r_outer) - 0.72
            if d_ring > 0.6:
                return (0.0, 0.0, 0.0, 0.0)
            a = (1.0 - smoothstep(-0.35, 0.4, d_ring)) * 0.78
            return (1.0, 1.0, 1.0, a)

    rgba = render_supersampled(size, size, ss, sample)
    write_png_rgba(out_png, size, size, rgba)
    return rgba


def build_checkbox_icon(size: int, selected: bool, out_png: Path, ss: int = 4) -> bytes:
    cx = cy = size * 0.5
    half = size * 0.40
    rad = 2.6

    def sample(px: float, py: float):
        d_box = sdf_rounded_box(px, py, cx, cy, half, half, rad)
        if selected:
            if d_box > 0.6:
                return (0.0, 0.0, 0.0, 0.0)
            a = 1.0 - smoothstep(-0.35, 0.4, d_box)
            # Razor-sharp black Apple checkmark inside pure-white badge
            d_chk = min(
                sdf_segment(px, py, cx - 2.6, cy + 0.1, cx - 0.7, cy + 2.1),
                sdf_segment(px, py, cx - 0.7, cy + 2.1, cx + 2.9, cy - 2.1),
            ) - 0.82
            chk = 1.0 - smoothstep(-0.3, 0.35, d_chk)
            v = 1.0 - 0.96 * chk
            return (v, v, v, a)
        else:
            d_rim = abs(d_box) - 0.72
            if d_rim > 0.6:
                return (0.0, 0.0, 0.0, 0.0)
            a = (1.0 - smoothstep(-0.35, 0.4, d_rim)) * 0.78
            return (1.0, 1.0, 1.0, a)

    rgba = render_supersampled(size, size, ss, sample)
    write_png_rgba(out_png, size, size, rgba)
    return rgba


# ---------------------------------------------------------------------------
# 7. Enlarged Animated Preview & Contact Sheet Renderer
# ---------------------------------------------------------------------------

def upscale_nearest_on_black(rgba: bytes, w: int, h: int, scale: int, pad: int = 12) -> tuple[int, int, bytes]:
    ow, oh = w * scale + pad * 2, h * scale + pad * 2
    out = bytearray(ow * oh * 4)
    # Fill pitch black opaque
    for i in range(0, len(out), 4):
        out[i + 3] = 255
    for y in range(h):
        for x in range(w):
            si = (y * w + x) * 4
            r, g, b, a = rgba[si], rgba[si + 1], rgba[si + 2], rgba[si + 3]
            af = a / 255.0
            cr = int(round(r * af))
            cg = int(round(g * af))
            cb = int(round(b * af))
            for dy in range(scale):
                ry = pad + y * scale + dy
                row_off = ry * ow * 4
                for dx in range(scale):
                    di = row_off + (pad + x * scale + dx) * 4
                    out[di] = cr
                    out[di + 1] = cg
                    out[di + 2] = cb
                    out[di + 3] = 255
    return ow, oh, bytes(out)


def build_combined_showcase_gif(
    spinner48: list[bytes],
    bar104: list[bytes],
    orbital24: list[bytes],
    lock24: list[bytes],
    charge72: list[bytes],
    squircle36: bytes,
    radio_on: bytes,
    radio_off: bytes,
    chk_on: bytes,
    chk_off: bytes,
    out_gif: Path,
) -> None:
    """Build a crisp 384x480 (3x phone-scale) live animated Apple B&W UI showcase GIF."""
    W, H = 384, 480
    N = 24  # Common smooth cycle
    frames: list[bytes] = []

    def blit_scaled(canvas: bytearray, rgba: bytes, sw: int, sh: int, dx0: int, dy0: int, sc: int) -> None:
        for y in range(sh):
            for x in range(sw):
                si = (y * sw + x) * 4
                r, g, b, a = rgba[si], rgba[si + 1], rgba[si + 2], rgba[si + 3]
                if a == 0:
                    continue
                af = a / 255.0
                for sy in range(sc):
                    ty = dy0 + y * sc + sy
                    if ty < 0 or ty >= H:
                        continue
                    for sx in range(sc):
                        tx = dx0 + x * sc + sx
                        if tx < 0 or tx >= W:
                            continue
                        di = (ty * W + tx) * 4
                        canvas[di] = int(round(r * af + canvas[di] * (1.0 - af)))
                        canvas[di + 1] = int(round(g * af + canvas[di + 1] * (1.0 - af)))
                        canvas[di + 2] = int(round(b * af + canvas[di + 2] * (1.0 - af)))
                        canvas[di + 3] = 255

    def draw_card(canvas: bytearray, x0: int, y0: int, cw: int, ch: int) -> None:
        for y in range(y0, y0 + ch):
            for x in range(x0, x0 + cw):
                on_edge = (x == x0 or x == x0 + cw - 1 or y == y0 or y == y0 + ch - 1)
                di = (y * W + x) * 4
                v = 44 if on_edge else 10
                canvas[di] = canvas[di + 1] = canvas[di + 2] = v
                canvas[di + 3] = 255

    for fi in range(N):
        canvas = bytearray(W * H * 4)
        for i in range(0, len(canvas), 4):
            canvas[i + 3] = 255  # Pure OLED black

        # Layout 4 sleek monochrome Apple cards
        draw_card(canvas, 16, 16, 168, 176)    # Top-left: iOS 12-spoke spinner (48x48 @ 2x)
        draw_card(canvas, 200, 16, 168, 176)   # Top-right: MagSafe Charging Ring (72x72 @ 2x)
        draw_card(canvas, 16, 208, 352, 92)    # Middle: macOS/iOS Progress Bar (104x8 @ 3x)
        draw_card(canvas, 16, 316, 352, 148)   # Bottom: Orbital, Lock, Squircle, Radio, Checkboxes

        # Blit live frames
        s48 = spinner48[fi % len(spinner48)]
        blit_scaled(canvas, s48, 48, 48, 16 + (168 - 96) // 2, 16 + (176 - 96) // 2, 2)

        c72 = charge72[fi % len(charge72)]
        blit_scaled(canvas, c72, 72, 72, 200 + (168 - 144) // 2, 16 + (176 - 144) // 2, 2)

        b104 = bar104[(fi * len(bar104) // N) % len(bar104)]
        blit_scaled(canvas, b104, 104, 8, 16 + (352 - 312) // 2, 208 + (92 - 24) // 2, 3)

        o24 = orbital24[fi % len(orbital24)]
        l24 = lock24[fi % len(lock24)]
        blit_scaled(canvas, o24, 24, 24, 34, 354, 3)
        blit_scaled(canvas, l24, 24, 24, 122, 354, 3)
        blit_scaled(canvas, squircle36, 36, 36, 208, 354, 2)

        # Radio + Checkboxes column on right
        blit_scaled(canvas, radio_on, 14, 14, 300, 342, 2)
        blit_scaled(canvas, radio_off, 14, 14, 334, 342, 2)
        blit_scaled(canvas, chk_on, 14, 14, 300, 388, 2)
        blit_scaled(canvas, chk_off, 14, 14, 334, 388, 2)

        frames.append(bytes(canvas))

    gif_bytes = rm.encode_gif89a_from_rgba(frames, W, H, delay_cs=6, loop=0)
    out_gif.parent.mkdir(parents=True, exist_ok=True)
    out_gif.write_bytes(gif_bytes)


def main() -> None:
    PREVIEWS.mkdir(parents=True, exist_ok=True)
    print("=== Building Apple-Grade Pure Black & White UI Animations & Chrome ===")

    # 1. All 6 ANIM slots (SMOVARGB / VM_RLE16)
    s48 = build_apple_spinner(48, 12, ASSETS / "animations" / "spinner_48x48", ss=4)
    print("  [OK] spinner_48x48: 12 smooth iOS spokes (48x48 SMOVARGB)")

    s24 = build_apple_spinner(24, 12, ASSETS / "animations" / "spinner_24x24", ss=4)
    print("  [OK] spinner_24x24: 12 smooth mini iOS spokes (24x24 SMOVARGB)")

    b104 = build_apple_bar_104x8(16, ASSETS / "animations" / "bar_104x8", ss=4)
    print("  [OK] bar_104x8: 16 eased capsule sweep frames (104x8 SMOVARGB)")

    p24 = build_apple_progress_24x3(12, ASSETS / "animations" / "progress_24x3", ss=4)
    print("  [OK] progress_24x3: 12 eased micro bar frames (24x3 VM_RLE16)")

    o24 = build_apple_orbital_spinner(24, 12, ASSETS / "animations" / "charging_24x24", with_lock=False, ss=4)
    print("  [OK] charging_24x24 (mod05_anim00): 12 orbital comet frames (24x24 SMOVARGB)")

    l24 = build_apple_orbital_spinner(24, 12, ASSETS / "animations" / "power_icon_24x24", with_lock=True, ss=4)
    print("  [OK] power_icon_24x24 (mod05_anim01): 12 SF-padlock orbital frames (24x24 SMOVARGB)")

    # 2. Power-Off Charging Animations (72x72 SGIF, 24 smooth frames @ 20 FPS + 100% static)
    imgs_dir = ASSETS / "images"
    imgs_dir.mkdir(parents=True, exist_ok=True)
    c0 = build_apple_charging_ring_gif(imgs_dir / "mod00_img0651.gif", base_pct=0.08, nframes=24, ss=3)
    build_apple_charging_ring_gif(imgs_dir / "mod00_img0653.gif", base_pct=0.25, nframes=24, ss=3)
    build_apple_charging_ring_gif(imgs_dir / "mod00_img0654.gif", base_pct=0.50, nframes=24, ss=3)
    build_apple_charging_ring_gif(imgs_dir / "mod00_img0655.gif", base_pct=0.75, nframes=24, ss=3)
    build_apple_charging_ring_gif(imgs_dir / "mod00_img0652.png", base_pct=1.00, static_full=True, ss=4)
    print("  [OK] Power-off charging SGIFs (0651, 0653, 0654, 0655 @ 24 frames 20fps + 0652 100%)")

    # 3. Pure B&W Apple UI Chrome (Squircle Selectors, iOS Radio & Checkboxes)
    sq36 = build_squircle_selector(36, imgs_dir / "mod00_img0194.png", stroke=1.5, ss=4)
    build_squircle_selector(22, imgs_dir / "mod00_img0110.png", stroke=1.2, ss=4)
    r_on = build_radio_icon(14, True, imgs_dir / "mod00_img0149.png", ss=4)
    r_off = build_radio_icon(14, False, imgs_dir / "mod00_img0150.png", ss=4)
    c_on = build_checkbox_icon(14, True, imgs_dir / "mod00_img0151.png", ss=4)
    c_off = build_checkbox_icon(14, False, imgs_dir / "mod00_img0152.png", ss=4)
    print("  [OK] Pure B&W UI Chrome: squircle selectors (0194, 0110) + iOS radio/checkboxes (0149..0152)")

    # 4. Generate High-Res Animated Preview GIFs & copy to Artifacts dir
    showcase_gif = PREVIEWS / "preview_bw_apple_showcase.gif"
    build_combined_showcase_gif(s48, b104, o24, l24, c0, sq36, r_on, r_off, c_on, c_off, showcase_gif)
    shutil.copy2(showcase_gif, ARTIFACTS / "preview_bw_apple_showcase.gif")

    # Also build individual zoomed previews for carousel clarity
    for name, frames, w, h, sc, delay in [
        ("preview_bw_spinner_48.gif", s48, 48, 48, 4, 6),
        ("preview_bw_charging_72.gif", c0, 72, 72, 3, 5),
        ("preview_bw_bar_104.gif", b104, 104, 8, 3, 6),
    ]:
        up = [upscale_nearest_on_black(f, w, h, sc, pad=16) for f in frames]
        ow, oh = up[0][0], up[0][1]
        gbytes = rm.encode_gif89a_from_rgba([u[2] for u in up], ow, oh, delay_cs=delay, loop=0)
        p_out = PREVIEWS / name
        p_out.write_bytes(gbytes)
        shutil.copy2(p_out, ARTIFACTS / name)

    print("  [OK] Rendered & copied animated GIF previews to artifact directory!")


if __name__ == "__main__":
    main()
