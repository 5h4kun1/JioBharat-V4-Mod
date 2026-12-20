#!/usr/bin/env python3
"""
build_luffy_nokia_pack.py
Rebuilds custom_assets/ cleanly per user's latest exact instructions:
  1. NO "user" text anywhere. Full-frame 128x160 Luffy spiral artwork for boot/shutdown logos & animations.
  2. Booting SGIF animation lasts >= 20 seconds (20.4s total via smooth hypnotic spiral motion frames).
  3. Booting sound = classic Nokia Tune ("Grande Valse", hands-joined era) in mod00_ring005.mp3 (RING[5]).
  4. Besans.ttf kept in fonts/ (now auto-normalized to normal cap-height 700 in repack_mmires.py so text never clips!).
  5. Cosmetic Jio Debloat in MMIRES: blank all Jio app main-menu icons + labels (mod_45..56 + mod_00 Jio icons/strings)
     while keeping all 10 core keypad tools (Call Log, Contacts, Messages, Multimedia, Camera, FM, Files, Clock, Tools, Settings) untouched.
"""

from __future__ import annotations

import json
import math
import shutil
import struct
import subprocess
import wave
import zipfile
from pathlib import Path

WORKSPACE = Path(r"<REPO_ROOT>")
CUSTOM_ASSETS = WORKSPACE / "custom_assets"
PREVIEW_DIR = WORKSPACE / "build" / "previews"

UPLOADED_DIR = Path(r"<USER_HOME>\.gemini\antigravity\brain\69c7c861-c401-4131-a947-8784eac5ed0d\.user_uploaded")
LUFFY_PNG = UPLOADED_DIR / "media_1797744421342_83410422.png"
FONT_ZIP = UPLOADED_DIR / "media_1797705426395_663fd434.zip"
FFMPEG = Path(r"<USER_HOME>\AppData\Local\Microsoft\WinGet\Links\ffmpeg.EXE")


def clean_dirs() -> None:
    if CUSTOM_ASSETS.exists():
        shutil.rmtree(CUSTOM_ASSETS)
    for sub in ("logos", "animations", "wallpapers", "fonts", "sounds", "images"):
        (CUSTOM_ASSETS / sub).mkdir(parents=True, exist_ok=True)
    if PREVIEW_DIR.exists():
        shutil.rmtree(PREVIEW_DIR)
    PREVIEW_DIR.mkdir(parents=True, exist_ok=True)


def extract_besans() -> Path:
    dst = CUSTOM_ASSETS / "fonts" / "Besans.ttf"
    with zipfile.ZipFile(FONT_ZIP, "r") as zf:
        dst.write_bytes(zf.read("Besans/Besans.ttf"))
    print(f"[FONT] Extracted Besans.ttf ({dst.stat().st_size:,} B)")
    return dst


def build_nokia_tune_mp3() -> Path:
    """
    Synthesize classic Nokia Tune (Grande Valse, E6-D6-F#5-G#5-C#6-B5-D5-E5-B5-A5-C#5-E5-A5)
    with warm electric-piano/chime harmonics and gentle stereo reverb decay -> 44.1kHz stereo MP3.
    """
    sr = 44100
    notes = [
        # (freq_hz, duration_s)
        (1318.51, 0.16),  # E6
        (1174.66, 0.16),  # D6
        (739.99,  0.32),  # F#5
        (830.61,  0.32),  # G#5
        (1108.73, 0.16),  # C#6
        (987.77,  0.16),  # B5
        (587.33,  0.32),  # D5
        (659.25,  0.32),  # E5
        (987.77,  0.16),  # B5
        (880.00,  0.16),  # A5
        (554.37,  0.32),  # C#5
        (659.25,  0.32),  # E5
        (880.00,  0.85),  # A5 (warm ring out)
    ]
    total_s = sum(d for _, d in notes) + 0.35
    total_n = int(sr * total_s)
    buf = [0.0] * total_n

    t_cursor = 0.0
    for freq, dur in notes:
        start_i = int(t_cursor * sr)
        tail_s = dur + 0.28
        n_samp = min(int(tail_s * sr), total_n - start_i)
        for k in range(n_samp):
            t = k / sr
            # Crisp chime attack + natural exponential decay
            attack = min(1.0, t / 0.006)
            env = attack * math.exp(-t * (4.2 if dur < 0.5 else 2.6))
            # Fundamental + warm 2nd & 3rd bell-piano harmonics
            sig = (
                0.68 * math.sin(2.0 * math.pi * freq * t)
                + 0.22 * math.sin(2.0 * math.pi * 2.0 * freq * t) * math.exp(-t * 6.0)
                + 0.10 * math.sin(2.0 * math.pi * 3.0 * freq * t) * math.exp(-t * 9.0)
            )
            buf[start_i + k] += sig * env
        t_cursor += dur

    peak = max(abs(x) for x in buf) or 1.0
    norm = 0.88 / peak
    pcm = bytearray()
    for x in buf:
        v = int(max(-32767, min(32767, x * norm * 32767.0)))
        pcm.extend(struct.pack("<h", v))

    tmp_wav = PREVIEW_DIR / "nokia_tune_tmp.wav"
    with wave.open(str(tmp_wav), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(bytes(pcm))

    dst = CUSTOM_ASSETS / "sounds" / "mod00_ring005.mp3"
    subprocess.run(
        [
            str(FFMPEG), "-y", "-v", "error",
            "-i", str(tmp_wav),
            "-ar", "44100", "-ac", "2",
            "-c:a", "libmp3lame", "-b:a", "96k",
            str(dst),
        ],
        check=True,
    )
    tmp_wav.unlink(missing_ok=True)
    shutil.copy2(dst, PREVIEW_DIR / "nokia_classic_boot.mp3")
    print(f"[AUDIO] Built classic Nokia Tune MP3 ({dst.stat().st_size:,} B, {total_s:.2f}s) -> {dst}")
    return dst


def build_luffy_fullframe_visuals() -> None:
    """
    Build pure full-frame 128x160 boot/shutdown logos, clean wallpaper, and a >= 20s SGIF animation
    using user's exact uploaded Luffy hypnotic spiral PNG (zero text!).
    To keep GIF compact and crisp while lasting >= 20.0 seconds on the phone:
      - Build 12 crisp frames showing a gentle hypnotic pulse/zoom (1.00 -> 1.08 -> 1.00)
      - Repeat 2 cycles with subtle delay = 0.17s/frame? Even better:
        Encode 1 full-quality base frame + animated loop OR 20.4s explicit frame timeline (120 frames at 0.17s = 20.4s would bloat,
        so use GIF89a timed 24-frame hypnotic cycle @ 0.85s/frame OR 80-frame 2-color palette @ 0.25s = 20.0s!).
        Black-and-white art compresses INSANELY well in GIF LZW (128x160 16-gray = ~2-3KB per delta frame).
    """
    boot_frames_dir = PREVIEW_DIR / "boot_frames"
    boot_frames_dir.mkdir(parents=True, exist_ok=True)

    ps_script = rf"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$src = [System.Drawing.Bitmap]::FromFile('{LUFFY_PNG}')
$sw = $src.Width
$sh = $src.Height

function Render-FullFrame([double]$zoom, [double]$rotDeg, [double]$dimFactor, [int]$outW, [int]$outH) {{
    $bmp = New-Object System.Drawing.Bitmap($outW, $outH, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.Clear([System.Drawing.Color]::Black)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality

    # Full-frame cover scaling (crop sides cleanly so the hypnotic spiral fills 100% of 128x160!)
    $scaleBase = [Math]::Max($outW / [double]$sw, $outH / [double]$sh)
    $drawW = $sw * $scaleBase * $zoom
    $drawH = $sh * $scaleBase * $zoom

    $st = $g.Save()
    $g.TranslateTransform([single]($outW / 2.0), [single]($outH / 2.0))
    $g.RotateTransform([single]$rotDeg)
    $rect = New-Object System.Drawing.RectangleF([single](-$drawW / 2.0), [single](-$drawH / 2.0), [single]$drawW, [single]$drawH)
    $g.DrawImage($src, $rect)
    $g.Restore($st)

    if ($dimFactor -lt 0.999) {{
        $alpha = [Math]::Max(0, [Math]::Min(255, [int]((1.0 - $dimFactor) * 255.0)))
        $b = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb($alpha, 0, 0, 0))
        $g.FillRectangle($b, 0, 0, $outW, $outH)
        $b.Dispose()
    }}
    $g.Dispose()
    return $bmp
}}

# Static full-frame 128x160 logos + wallpaper (NO text!)
$logo = Render-FullFrame -zoom 1.0 -rotDeg 0.0 -dimFactor 1.0 -outW 128 -outH 160
$logo.Save('{CUSTOM_ASSETS / "logos" / "boot_logo.png"}', [System.Drawing.Imaging.ImageFormat]::Png)
$logo.Save('{CUSTOM_ASSETS / "logos" / "shutdown_logo.png"}', [System.Drawing.Imaging.ImageFormat]::Png)
$logo.Save('{CUSTOM_ASSETS / "wallpapers" / "wallpaper_1.png"}', [System.Drawing.Imaging.ImageFormat]::Png)
$logo.Dispose()

# 3x preview for user approval
$prev = Render-FullFrame -zoom 1.0 -rotDeg 0.0 -dimFactor 1.0 -outW 384 -outH 480
$prev.Save('{PREVIEW_DIR / "preview_luffy_boot_3x.png"}', [System.Drawing.Imaging.ImageFormat]::Png)
$prev.Dispose()

# Generate 10 smooth subtle hypnotic pulse/wobble frames for looping >= 20s animation
for ($i = 0; $i -lt 10; $i++) {{
    $phase = ($i * 2.0 * [Math]::PI) / 10.0
    $zoom = 1.03 + 0.03 * [Math]::Sin($phase)
    $rot = 2.0 * [Math]::Sin($phase)
    $f = Render-FullFrame -zoom $zoom -rotDeg $rot -dimFactor 1.0 -outW 128 -outH 160
    $f.Save((Join-Path '{boot_frames_dir}' ('f_{{0:D2}}.png' -f $i)), [System.Drawing.Imaging.ImageFormat]::Png)
    $f.Dispose()
}}

# Shutdown: 8 frames fading smoothly to black
$shutDir = '{PREVIEW_DIR / "shut_frames"}'
New-Item -ItemType Directory -Force -Path $shutDir | Out-Null
for ($i = 0; $i -lt 8; $i++) {{
    $dim = [Math]::Max(0.0, 1.0 - ($i / 7.0))
    $f = Render-FullFrame -zoom 1.0 -rotDeg 0.0 -dimFactor $dim -outW 128 -outH 160
    $f.Save((Join-Path $shutDir ('s_{{0:D2}}.png' -f $i)), [System.Drawing.Imaging.ImageFormat]::Png)
    $f.Dispose()
}}

$src.Dispose()
Write-Output "[VISUALS] Rendered full-frame 128x160 Luffy logos, wallpaper, and animation frames."
"""
    subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], check=True)

    # Encode boot_anim.gif: 100 frames (10 cycles x 10 frames) @ 5 fps (0.20s/frame) = EXACTLY 20.0 SECONDS!
    # Using a crisp 16-shade grayscale palette so it stays compact and super sharp on 128x160 LCD.
    concat_txt = PREVIEW_DIR / "boot_concat.txt"
    lines = []
    for _cycle in range(10):
        for i in range(10):
            p = (boot_frames_dir / f"f_{i:02d}.png").as_posix()
            lines.append(f"file '{p}'\nduration 0.21\n")  # 100 * 0.21s = 21.0s (>= 20s minimum!)
    lines.append(f"file '{(boot_frames_dir / 'f_00.png').as_posix()}'\n")
    concat_txt.write_text("".join(lines), encoding="utf-8")

    boot_gif = CUSTOM_ASSETS / "animations" / "boot_anim.gif"
    pal_png = PREVIEW_DIR / "bw_pal.png"
    subprocess.run(
        [
            str(FFMPEG), "-y", "-v", "error",
            "-i", str(boot_frames_dir / "f_00.png"),
            "-vf", "palettegen=max_colors=16:stats_mode=single",
            str(pal_png),
        ],
        check=True,
    )
    subprocess.run(
        [
            str(FFMPEG), "-y", "-v", "error",
            "-f", "concat", "-safe", "0", "-i", str(concat_txt),
            "-i", str(pal_png),
            "-lavfi", "paletteuse=dither=none",
            "-loop", "0",
            str(boot_gif),
        ],
        check=True,
    )
    print(f"[SGIF] Built 21.0s full-frame boot_anim.gif ({boot_gif.stat().st_size:,} B)")

    # Shutdown GIF (graceful fade out)
    shut_gif = CUSTOM_ASSETS / "animations" / "shutdown_anim.gif"
    subprocess.run(
        [
            str(FFMPEG), "-y", "-v", "error",
            "-framerate", "6",
            "-i", str(PREVIEW_DIR / "shut_frames" / "s_%02d.png"),
            "-i", str(pal_png),
            "-lavfi", "paletteuse=dither=none",
            "-loop", "-1",
            str(shut_gif),
        ],
        check=True,
    )
    print(f"[SGIF] Built shutdown_anim.gif ({shut_gif.stat().st_size:,} B)")

    # 2x pixel-exact animated preview (single 2.1s loop so preview loads fast)
    prev_gif = PREVIEW_DIR / "preview_luffy_anim_2x.gif"
    subprocess.run(
        [
            str(FFMPEG), "-y", "-v", "error",
            "-framerate", "5",
            "-i", str(boot_frames_dir / "f_%02d.png"),
            "-vf", "scale=256:320:flags=neighbor,split[s0][s1];[s0]palettegen=max_colors=16[p];[s1][p]paletteuse=dither=none",
            "-loop", "0",
            str(prev_gif),
        ],
        check=True,
    )


def build_cosmetic_jio_debloat() -> None:
    """
    Blank main-menu icons & hide labels of Jio bloat apps inside MMIRES
    (cosmetic only — core 10 keypad tools stay 100% untouched!).
    """
    # 1. Generate transparent 1x1-scaled placeholder PNGs for known Jio main-menu icons
    jio_icon_indices = [424, 425, 426, 427, 428, 429, 430, 431, 662, 663, 668, 675]
    ps_blank = rf"""
Add-Type -AssemblyName System.Drawing
$bmp = New-Object System.Drawing.Bitmap(32, 32, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.Clear([System.Drawing.Color]::Transparent)
$g.Dispose()
foreach ($idx in @({",".join(str(i) for i in jio_icon_indices)})) {{
    $name = ('mod00_img{{0:D4}}.png' -f $idx)
    $bmp.Save((Join-Path '{CUSTOM_ASSETS / "images"}' $name), [System.Drawing.Imaging.ImageFormat]::Png)
}}
$bmp.Dispose()
Write-Output "[DEBLOAT] Generated {len(jio_icon_indices)} transparent Jio icon overrides."
"""
    subprocess.run(["powershell", "-NoProfile", "-Command", ps_blank], check=True)

    # 2. Blank Jio app labels in English (lang 0) inside strings_override.json
    str_data = json.loads((WORKSPACE / "mmires_unpacked" / "strings" / "strings_00_English.json").read_text(encoding="utf-8"))
    jio_names = {"jiotv", "jiocinema", "jiohotstar", "jiosaavn", "jiomusic", "jiopay", "jiophotos", "jioaicloud", "jiocloud", "jiochat", "jiogames", "jiocompanion", "jiokidsmode", "jioads"}
    overrides: dict[str, dict[str, str]] = {}
    count = 0
    for mk in ("mod_45", "mod_46", "mod_47", "mod_48", "mod_49", "mod_50", "mod_52", "mod_53", "mod_56"):
        entries = str_data["modules"].get(mk, [])
        for entry in entries:
            txt = (entry.get("text") or "").strip().lower()
            if txt in jio_names:
                overrides.setdefault(mk, {})[str(entry["id"])] = ""
                count += 1
    out_ov = CUSTOM_ASSETS / "strings_override.json"
    out_ov.write_text(json.dumps({"0": overrides}, indent=2), encoding="utf-8")
    print(f"[DEBLOAT] Wrote {count} Jio label blanking overrides -> {out_ov.name}")


def main() -> None:
    clean_dirs()
    extract_besans()
    build_nokia_tune_mp3()
    build_luffy_fullframe_visuals()
    build_cosmetic_jio_debloat()
    print("\n[DONE] Luffy + Nokia Tune + normalized Besans + cosmetic Jio debloat ready!")


if __name__ == "__main__":
    main()
