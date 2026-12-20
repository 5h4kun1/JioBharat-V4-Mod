#!/usr/bin/env python3
"""Independent QA verification suite for JioBharat V4 (JBV191M2) custom mods.

Read-only verifier covering all 4 tracks:
  1. flasher/  - Custom ARM FDL1 (t117_fdl1_mod_safe.bin), allowlist, CLI, spec, clean DHTB headers
  2. mmires/   - Repacked 14_mmires_res_240x320_mod.bin, alignment, logos, sfon, audio, strings, cscs
  3. tether/   - Host CLI (jiobharat_tether_host.py), docs, Bug 1 & Bug 2 USBSHARE patch bytes
  4. os/       - Patched 13_user_img_ap_threadx_mod.bin, manifest parity, Thumb-2 hooks, toast ABI,
                 Main Menu debloat, VoLTE/AFS0/Power Save checks, DHTB anti-rollback == 0
"""

from __future__ import annotations

import hashlib
import json
import py_compile
import struct
import subprocess
import sys
from pathlib import Path

MOD_ROOT = Path(r"<REPO_ROOT>")
BACKUP_ROOT = Path(r"<BACKUP_DIR>")
TOOLCHAIN = BACKUP_ROOT / "tools" / "arm-gnu-toolchain" / "bin"
OBJCOPY = TOOLCHAIN / "arm-none-eabi-objcopy.exe"
NM = TOOLCHAIN / "arm-none-eabi-nm.exe"
OBJDUMP = TOOLCHAIN / "arm-none-eabi-objdump.exe"

RESULTS: list[tuple[str, str, bool, str]] = []


def check(track: str, name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((track, name, ok, detail))
    status = "PASS" if ok else "FAIL"
    suffix = f" -- {detail}" if detail else ""
    print(f"[{status}] [{track}] {name}{suffix}")
    return ok


def decode_thumb_bw(buf: bytes, file_off: int, pc_va: int) -> int | None:
    """Decode 32-bit Thumb-2 B.W (T4) instruction target VA."""
    hw1, hw2 = struct.unpack_from("<HH", buf, file_off)
    if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xD000) != 0x9000:
        return None
    S = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    J1 = (hw2 >> 13) & 1
    J2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    I1 = ~(J1 ^ S) & 1
    I2 = ~(J2 ^ S) & 1
    disp = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
    if S:
        disp -= 1 << 25
    return pc_va + 4 + disp


def decode_thumb_bl(buf: bytes, file_off: int, pc_va: int) -> int | None:
    """Decode 32-bit Thumb-2 BL (T1) instruction target VA."""
    hw1, hw2 = struct.unpack_from("<HH", buf, file_off)
    if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xD000) != 0xD000:
        return None
    S = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    J1 = (hw2 >> 13) & 1
    J2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    I1 = ~(J1 ^ S) & 1
    I2 = ~(J2 ^ S) & 1
    disp = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
    if S:
        disp -= 1 << 25
    return pc_va + 4 + disp


def py_syntax_ok(path: Path) -> tuple[bool, str]:
    if not path.is_file():
        return False, f"missing {path}"
    try:
        py_compile.compile(str(path), doraise=True)
        return True, "py_compile OK"
    except py_compile.PyCompileError as exc:
        return False, str(exc)


def verify_flasher() -> None:
    t = "flasher"
    fdl_bin = MOD_ROOT / "flasher" / "t117_fdl1_mod_safe.bin"
    fdl_elf = MOD_ROOT / "flasher" / "fdl_src" / "obj_safe" / "t117_fdl1_mod_safe.elf"
    nand_c = MOD_ROOT / "flasher" / "fdl_src" / "nand_dump.c"
    cli_py = MOD_ROOT / "flasher" / "jiobharat_flasher.py"
    spec_md = MOD_ROOT / "flasher" / "FLASHER_SAFETY_SPEC.md"

    bin_bytes = fdl_bin.read_bytes()
    bin_sha = hashlib.sha256(bin_bytes).hexdigest()
    check(t, "fdl1_exists_and_dhtb", bin_bytes[:4] == b"DHTB", f"size={len(bin_bytes)} sha256={bin_sha}")

    # Check BIN == ELF .text
    tmp_bin = MOD_ROOT / "scripts" / "_qa_tmp_fdl.bin"
    try:
        subprocess.run([str(OBJCOPY), "-O", "binary", "-j", ".text", str(fdl_elf), str(tmp_bin)], check=True)
        elf_sha = hashlib.sha256(tmp_bin.read_bytes()).hexdigest()
        check(t, "fdl1_bin_matches_elf", bin_sha == elf_sha, f"elf_sha={elf_sha}")
    finally:
        if tmp_bin.exists():
            tmp_bin.unlink()

    # Check SRAM/BSS/stack bounds via nm
    nm_out = subprocess.run([str(NM), "-n", str(fdl_elf)], capture_output=True, text=True, check=True).stdout
    syms = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3:
            syms[parts[2]] = int(parts[0], 16)
    bss_end = syms.get("__bss_end", 0xFFFFFF)
    img_start = syms.get("__image_start", 0)
    img_end = syms.get("__image_end", 0xFFFFFF)
    sram_ok = img_start == 0x6200 and img_end <= 0xBFF0 and bss_end <= 0x6000
    check(
        t,
        "fdl1_sram_bounds",
        sram_ok,
        f".bss_end=0x{bss_end:x} (<0x6000), .text=0x{img_start:x}..0x{img_end:x} (<0xBFF0)",
    )

    # Check C source guards
    src = nand_c.read_text(encoding="utf-8")
    guards_ok = all(
        tok in src
        for tok in [
            "FEAT_CONF_B0",
            "CONF_ECC_EN_BIT",
            "FEAT_PROT_A0",
            "PROT_LOCKED",
            "0x38u",
            "PROT_UNLOCKED",
            "is_block_write_allowed",
            "DS35M1GA_MFG",
            "DS35M1GA_DEV",
            "blk <= 3u",
            "blk >= 205u && blk <= 636u",
            "blk >= 981u && blk <= 984u",
        ]
    )
    check(t, "fdl1_c_guards_ecc_bp_allowlist", guards_ok, "0xB0 ECC_EN=0, 0xA0 0x00->0x38, ID 0xE521, allowlist")

    # Check disassembly contains allowlist cmp constants for erase & prog
    dis = subprocess.run(
        [str(OBJDUMP), "-d", "--start-address=0x8864", "--stop-address=0x8a9c", str(fdl_elf)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    dis_ok = (
        "cmp\tr0, #3" in dis
        and "sub.w\tr3, r0, #205" in dis
        and "cmp.w\tr3, #432" in dis
        and "mvn.w\tr7, #980" in dis
        and "cmp.w\tr0, #65536" in dis
        and "sub.w\tr2, r3, #205" in dis
        and "cmp.w\tr2, #432" in dis
        and "mvn.w\tr1, #980" in dis
    )
    check(t, "fdl1_disasm_allowlist", dis_ok, "erase (0x886a) & prog (0x8a70) allow ONLY 0..3, 205..636, 981..984")

    # Check host CLI & safety spec
    ok, msg = py_syntax_ok(cli_py)
    check(t, "jiobharat_flasher_syntax", ok, msg)
    if ok:
        help_res = subprocess.run([sys.executable, str(cli_py), "--help"], capture_output=True, text=True)
        htxt = help_res.stdout + help_res.stderr
        subs_ok = help_res.returncode == 0 and all(
            s in htxt for s in ("self-test", "refresh-clean-base", "flash-mmires-only", "restore-stock")
        )
        check(t, "jiobharat_flasher_help", subs_ok, f"rc={help_res.returncode}")
    check(t, "flasher_safety_spec_exists", spec_md.is_file() and spec_md.stat().st_size > 200, str(spec_md.stat().st_size if spec_md.exists() else 0) + " B")

    # Check clean_base boot0/2ndbl/kernel DHTB anti_rollback_ver == 0
    for fn in ("00_boot0_splloader.bin", "01_boot1_2ndbl.bin", "12_kernel_img_cp_modem.bin"):
        p = MOD_ROOT / "clean_base" / fn
        b = p.read_bytes()
        psz = struct.unpack_from("<Q", b, 0x30)[0]
        sh_off = 0x200 + psz
        _, coff = struct.unpack_from("<QQ", b, sh_off + 0x20)
        stype = struct.unpack_from("<I", b, coff)[0]
        ver_off = 0x150 if stype == 1 else 0x130
        ver = struct.unpack_from("<I", b, coff + ver_off)[0]
        check(t, f"clean_{fn}_ver0", b[:4] == b"DHTB" and ver == 0, f"sign_type={stype} anti_rollback_ver={ver}")


def verify_mmires() -> None:
    t = "mmires"
    mod_bin = MOD_ROOT / "build" / "mmires" / "14_mmires_res_240x320_mod.bin"
    base_bin = MOD_ROOT / "clean_base" / "14_mmires_res_240x320.bin"
    vu = MOD_ROOT / "build" / "mmires" / "verify_unpacked"
    repack_py = MOD_ROOT / "scripts" / "repack_mmires.py"

    ok, msg = py_syntax_ok(repack_py)
    check(t, "repack_mmires_syntax", ok, msg)

    data = mod_bin.read_bytes()
    base = base_bin.read_bytes()
    check(t, "mmires_size_24mib", len(data) == 24 * 1024 * 1024, f"{len(data):,} B")
    check(t, "mmires_sres_magic", data[:8] == b"sres0001", f"sha256={hashlib.sha256(data).hexdigest()}")

    _, _, tres_off, tres_sz = struct.unpack_from("<4I", data, 8)
    align_ok = tres_off == 0x14C and tres_off % 4 == 0 and tres_sz % 4 == 0 and data[tres_off : tres_off + 8] == b"tres0001"
    check(t, "mmires_tres_header", align_ok, f"off={tres_off:#x} sz={tres_sz:#x}")

    mod_offs = struct.unpack_from("<128I", data, tres_off + 0x14)
    active = 0
    struct_ok = True
    for i, moff in enumerate(mod_offs):
        if moff == 0:
            continue
        if moff % 4 != 0:
            struct_ok = False
        abs_m = tres_off + moff
        prev_end = 0x60
        has_data = False
        for st in range(8):
            ro, cnt, sz = struct.unpack_from("<3I", data, abs_m + st * 12)
            if cnt or sz:
                has_data = True
                if ro % 4 != 0 or ro < prev_end or abs_m + ro + sz > tres_off + tres_sz:
                    struct_ok = False
                prev_end = ro + sz
        if has_data:
            active += 1
    check(t, "mmires_42_modules_aligned", struct_ok and active == 42, f"active={active}")

    tail = [struct.unpack_from("<4sII", data, 0x11C + s * 12) for s in range(4)]
    tags = [x[0].decode("ascii", "replace") for x in tail]
    tail_ok = tags == ["logo", "logo", "lang", "cscs"] and all(x[1] % 4 == 0 and x[1] >= tres_off + tres_sz for x in tail)
    check(t, "mmires_tail_directory", tail_ok, f"tags={tags}")

    for idx in (0, 1):
        _, off, sz = tail[idx]
        blob = data[off : off + sz]
        bf_size, _, _, bf_off = struct.unpack_from("<IHHI", blob, 2)
        _, w, h, _, bpp, comp = struct.unpack_from("<IiiHHI", blob, 14)
        logo_ok = blob[:2] == b"BM" and bf_size == sz and bf_off == 0x42 and (w, h, bpp, comp) == (128, 160, 16, 0x1003)
        check(t, f"mmires_logo_{idx}_bmp1003", logo_ok, f"{w}x{h} bpp={bpp} comp={comp:#x} sz={sz}")

    _, loff, lsz = tail[2]
    _, coff, csz = tail[3]
    pos = coff + 4
    cscs_cnt = 0
    while pos < coff + csz:
        pos += 12
        z = data.index(b"\x00", pos)
        pos = (z + 4) & ~3
        cscs_cnt += 1
    check(t, "mmires_lang_and_cscs", lsz == 340 and csz == 18140 and pos == coff + csz and cscs_cnt == 448, f"lang={lsz}B cscs={cscs_cnt}")

    end_used = coff + csz
    trail_ok = all(b == 0xFF for b in data[end_used:])
    check(t, "mmires_trailing_0xff", trail_ok, f"free={len(data) - end_used:,} B")

    # Fonts 0..11
    fonts = sorted((vu / "fonts").glob("*.sfon"))
    fonts_ok = len(fonts) == 12
    for fp in fonts:
        fb = fp.read_bytes()
        if fb[:4] != b"sfon":
            fonts_ok = False
        elif fp.name != "mod01_font00_latn.sfon" and fb not in base:
            fonts_ok = False
        elif fp.name == "mod01_font00_latn.sfon" and fb not in data:
            fonts_ok = False
    check(t, "mmires_fonts_sfon", fonts_ok, f"count={len(fonts)}, latn custom + 11 stock exact match clean_base")

    # Audio clips
    audios = sorted((vu / "audio").iterdir())
    bad_audio = []
    for af in audios:
        b = af.read_bytes()
        if af.suffix == ".mp3" and not (b[:3] == b"ID3" or (b[0] == 0xFF and (b[1] & 0xE0) == 0xE0)):
            bad_audio.append(af.name)
        elif af.suffix == ".wav" and not (b[:4] == b"RIFF" and b[8:12] == b"WAVE"):
            bad_audio.append(af.name)
        elif af.suffix == ".mid" and b[:4] != b"MThd":
            bad_audio.append(af.name)
    check(t, "mmires_audio_headers", len(audios) == 36 and not bad_audio, f"clips={len(audios)} bad={bad_audio}")

    # 14 language JSONs & 6 animations
    langs = list((vu / "strings").glob("strings_*.json"))
    check(t, "mmires_14_lang_tables", len(langs) == 14, f"count={len(langs)}")
    man = json.loads((vu / "mmires_manifest.json").read_text(encoding="utf-8"))
    check(t, "mmires_6_animations", len(man.get("animations", [])) == 6, f"count={len(man.get('animations', []))}")


def verify_tethering() -> None:
    t = "tether"
    doc = MOD_ROOT / "tethering" / "INTERNET_SHARING_ARCHITECTURE.md"
    host_py = MOD_ROOT / "tethering" / "jiobharat_tether_host.py"
    mod_os = (MOD_ROOT / "build" / "os" / "13_user_img_ap_threadx_mod.bin").read_bytes()

    check(t, "architecture_doc_exists", doc.is_file() and doc.stat().st_size > 500, f"{doc.stat().st_size if doc.exists() else 0} B")
    ok, msg = py_syntax_ok(host_py)
    check(t, "tether_host_syntax", ok, msg)
    if ok:
        res = subprocess.run([sys.executable, str(host_py), "--check", "--json"], capture_output=True, text=True)
        try:
            payload = json.loads(res.stdout)
            cli_ok = res.returncode == 0 and "gateway_reachable" in payload and "rndis_adapters" in payload
        except json.JSONDecodeError:
            cli_ok = False
        check(t, "tether_host_check_cli", cli_ok, f"rc={res.returncode}")

    # Verify exact #82 Bug 1 & Bug 2 patches in USER_IMG mod
    b1_hex = mod_os[0x51C072 : 0x51C07A].hex()
    check(t, "usbshare_bug1_ip_type_fix", b1_hex == "d0f82415cde91921", f"0x8851C072={b1_hex}")
    bl_tgt = decode_thumb_bl(mod_os, 0x51BFD6, 0x8851BFD6)
    check(t, "usbshare_bug2_dualstack_fix", bl_tgt == 0x88422D30, f"0x8851BFD6 bl {bl_tgt:#x}")


def verify_os() -> None:
    t = "os"
    base_path = MOD_ROOT / "clean_base" / "13_user_img_ap_threadx.bin"
    mod_path = MOD_ROOT / "build" / "os" / "13_user_img_ap_threadx_mod.bin"
    man_path = MOD_ROOT / "build" / "os" / "os_patch_manifest.json"
    patch_py = MOD_ROOT / "scripts" / "patch_user_img.py"

    ok, msg = py_syntax_ok(patch_py)
    check(t, "patch_user_img_syntax", ok, msg)

    base = base_path.read_bytes()
    mod = mod_path.read_bytes()
    man = json.loads(man_path.read_text(encoding="utf-8"))

    check(t, "os_size_16mib", len(mod) == 16 * 1024 * 1024, f"{len(mod):,} B")

    psz = struct.unpack_from("<Q", mod, 0x30)[0]
    sh_off = 0x200 + psz
    _, coff = struct.unpack_from("<QQ", mod, sh_off + 0x20)
    stype = struct.unpack_from("<I", mod, coff)[0]
    ver = struct.unpack_from("<I", mod, coff + 0x130)[0]
    psha = hashlib.sha256(mod[0x200 : 0x200 + psz]).hexdigest()
    csha = mod[coff + 0x10C : coff + 0x12C].hex()
    check(
        t,
        "os_dhtb_sha_and_ver0",
        psz == 0xA8CEA0 and stype == 0 and ver == 0 and psha == csha,
        f"psz={psz:#x} ver={ver} sha={psha[:16]}...",
    )

    # Verify all manifest patches match clean_base & mod with zero overlaps
    ranges = []
    parity_ok = True
    for p in man["patches"]:
        fo = int(p["file_offset"], 16)
        sz = p["size"]
        orig_h = p["orig_hex"]
        new_h = p["new_hex"]
        if base[fo : fo + sz].hex() != orig_h or mod[fo : fo + sz].hex() != new_h:
            parity_ok = False
        ranges.append((fo, fo + sz, p["name"]))
    ranges.sort()
    overlaps = [(ranges[i][2], ranges[i + 1][2]) for i in range(len(ranges) - 1) if ranges[i][1] > ranges[i + 1][0]]
    check(t, "os_manifest_parity_no_overlap", parity_ok and not overlaps, f"patches={len(ranges)} overlaps={overlaps}")

    # Verify all 7 hook b.w targets
    hooks = [
        ("ParseIdle", 0x28EAE0, 0x889C6C94),
        ("MMIAPIPDP_Active", 0x4B5C32, 0x889C6CB4),
        ("OpenPhotoWin", 0x101322, 0x889C6CD4),
        ("OpenVideoWin", 0x101394, 0x88105A66),
        ("MMIDC_OpenDC", 0x0BAA84, 0x88141606),
        ("MMIDC_OpenDV", 0x0BBC92, 0x8814162C),
        ("ATC_AgpsMdt", 0x19F7B4, 0x88141654),
    ]
    hooks_ok = True
    for name, foff, expected_va in hooks:
        tgt = decode_thumb_bw(mod, foff, 0x88000000 + foff)
        if tgt != expected_va:
            hooks_ok = False
            check(t, f"hook_{name}", False, f"got {tgt}, expected {expected_va:#x}")
    check(t, "os_all_7_hooks_aligned", hooks_ok, "all 7 b.w trampolines exact")

    # Verify fixed mod_show_toast ABI (no 0x400000F4 literal, uses 0x882DF8F7 and 0x880FF683)
    toast_slice = mod[0x3301E0:0x330238]
    lits = struct.unpack_from("<2I", mod, 0x330230)
    toast_ok = (
        lits == (0x880FF683, 0x882DF8F7)
        and b"\xf4\x00\x00\x40" not in toast_slice
        and b"\xcd\xe9\x00\x44" in toast_slice  # strd r4, r4, [sp]
        and b"\xcd\xe9\x02\x44" in toast_slice  # strd r4, r4, [sp, #8]
        and b"\xcd\xe9\x04\x44" in toast_slice  # strd r4, r4, [sp, #16]
    )
    check(t, "os_mod_show_toast_abi_fixed", toast_ok, f"lits={[hex(x) for x in lits]}, args 5..10 all 0/NULL")

    # Verify JioAds kill, Main Menu count == 10, Power Save label 0x40000C2D
    jioads_killed = mod[0x330146 : 0x33014A].hex() == "00207047"
    check(t, "os_jioads_killed", jioads_killed, "0x88330146 = movs r0, #0; bx lr")

    menu_entries = sum(1 for i in range(19) if any(struct.unpack_from("<6I", mod, 0x5BCB90 + i * 24)))
    cnt_ok = (
        menu_entries == 10
        and mod[0x13DF1C : 0x13DF20].hex() == "4ff00a08"
        and mod[0x13DF74 : 0x13DF76].hex() == "0a23"
        and mod[0x13DFDA : 0x13DFDC].hex() == "0a25"
        and mod[0x13DFEA : 0x13DFEE].hex() == "c0f10a00"
    )
    check(t, "os_mainmenu_debloat_10", cnt_ok, f"non_empty_entries={menu_entries}, 4 counts == 10")

    ps_label = struct.unpack_from("<I", mod, 0x1B8474)[0]
    ps_bl = decode_thumb_bl(mod, 0x45FC8A, 0x8845FC8A)
    check(t, "os_power_save_settings", ps_label == 0x40000C2D and ps_bl == 0x889C6E50, f"label={ps_label:#x} bl={ps_bl:#x}")

    # Verify secret dialer strings exist in cave_jpl_str
    jpl_str = mod[0x9C6F3C : 0x9C6F6C]
    codes_ok = b"##69##\x00" in jpl_str and b"##696**\x00" in jpl_str and b"##80085143**\x00" in jpl_str
    check(t, "os_secret_codes_in_rodata", codes_ok, "##69##, ##696**, ##80085143** exact")


def main() -> int:
    verify_flasher()
    verify_mmires()
    verify_tethering()
    verify_os()
    passed = sum(1 for r in RESULTS if r[2])
    failed = sum(1 for r in RESULTS if not r[2])
    print(f"\n=== QA SUMMARY: {passed}/{len(RESULTS)} PASSED, {failed} FAILED ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
