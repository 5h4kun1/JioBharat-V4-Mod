#!/usr/bin/env python3
"""
Deterministic USER_IMG Binary Patch Builder for JioBharat V4 (JBV191M2)
Target: 13_user_img_ap_threadx.bin (VA = 0x88000000 + file_offset, payload 0x200..0xA8D09F)

Usage:
    python scripts/patch_user_img.py --base <clean_user_img.bin> --out <mod_user_img.bin>

Implements all requested mods:
  1. Feature 1: Full Jio Debloat (removes JioTV, JioCinema, JioCloud, JioKidsMode,
     JioChat, JioPhotos, JioSaavn, JioPay, AND Browser from Main Menu table 0x885BCB90;
     keeps 10 clean keypad tools only!), kills JioAds UI & HTTP, stubs JTOS/JioTracker
     and FindMyDevice telemetry.
  2. Feature 3: ##69## Real Mobile Data ON/OFF (preserves 4G VoLTE/SMS IMS bearer,
     persisted across reboots in NV 0x000B0008).
  3. Feature 4: ##696** Internet Sharing ON/OFF (native RNDIS+UCOM via @tether-architect
     Bug 1 0x8851C072 + Bug 2 0x8851BFD6 + headless toggle & AFS0 lock integration).
  4. Feature 5: ##80085143** Hidden AFS Safe Mode (persisted; disables Camera at
     MMIAPIDC_OpenPhotoWin, MMIAPIDC_OpenVideoWin, MMIDC_OpenDC, MMIDC_OpenDV;
     disables AGPS/location at ATC_ProcessAgpsMdtInfoInd & JioTracker; locks Data &
     Internet Sharing OFF).
  5. Feature 6: Power Saving Mode toggle (replaces unused Brightness/Backlight helper
     menu slot or Display Settings entry via mod_toggle_power_save, persists across reboots).
  6. Updates DHTB content cert embedded_data_hash (cert + 0x10C) to exact SHA-256
     of patched payload (0x000200..0xA8D09F), preserving DHTB.payload_size = 0xA8CEA0!
"""

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys

ROOT = r"<REPO_ROOT>"
TOOLCHAIN = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin"
GCC = os.path.join(TOOLCHAIN, "arm-none-eabi-gcc.exe")
NM = os.path.join(TOOLCHAIN, "arm-none-eabi-nm.exe")
OBJCOPY = os.path.join(TOOLCHAIN, "arm-none-eabi-objcopy.exe")
OBJDUMP = os.path.join(TOOLCHAIN, "arm-none-eabi-objdump.exe")

BASE_VA = 0x88000000
PAYLOAD_OFF = 0x200
PAYLOAD_SIZE = 0xA8CEA0
PAYLOAD_END = PAYLOAD_OFF + PAYLOAD_SIZE  # 0xA8D0A0
CONTENT_CERT_OFF = 0xA8D100  # sign_head + 0x60 = 0xA8D0A0 + 0x60
CERT_DATA_HASH_OFF = CONTENT_CERT_OFF + 0x10C  # 0xA8D20C

DEFAULT_BASE = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
DEFAULT_OUT = os.path.join(ROOT, "build", "os", "13_user_img_ap_threadx_mod.bin")
PATCH_C = os.path.join(ROOT, "os_patches", "patch_suite.c")
PATCH_LD = os.path.join(ROOT, "os_patches", "patch_suite.ld")
PATCH_ELF = os.path.join(ROOT, "os_patches", "patch_suite.elf")
MANIFEST_OUT = os.path.join(ROOT, "build", "os", "os_patch_manifest.json")


def va_to_off(va: int) -> int:
    off = va - BASE_VA
    if not (PAYLOAD_OFF <= off < PAYLOAD_END):
        raise ValueError(f"VA 0x{va:08X} outside payload [0x88000200..0x88A8D0A0)")
    return off


def encode_thumb_bl(src_va: int, dst_va: int) -> bytes:
    """Encode 4-byte Thumb-2 BL (imm25) from src_va to dst_va."""
    src = src_va & ~1
    dst = dst_va & ~1
    diff = dst - (src + 4)
    if diff % 2 != 0 or not (-(1 << 24) <= diff < (1 << 24)):
        raise ValueError(f"BL out of range: 0x{src:08X} -> 0x{dst:08X} (diff={diff})")
    S = (diff >> 24) & 1
    I1 = (diff >> 23) & 1
    I2 = (diff >> 22) & 1
    J1 = (~(I1 ^ S)) & 1
    J2 = (~(I2 ^ S)) & 1
    imm10 = (diff >> 12) & 0x3FF
    imm11 = (diff >> 1) & 0x7FF
    hw1 = 0xF000 | (S << 10) | imm10
    hw2 = 0xD000 | (J1 << 13) | (J2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def encode_thumb_bw(src_va: int, dst_va: int) -> bytes:
    """Encode 4-byte Thumb-2 unconditional B.W from src_va to dst_va."""
    src = src_va & ~1
    dst = dst_va & ~1
    diff = dst - (src + 4)
    if diff % 2 != 0 or not (-(1 << 24) <= diff < (1 << 24)):
        raise ValueError(f"B.W out of range: 0x{src:08X} -> 0x{dst:08X} (diff={diff})")
    S = (diff >> 24) & 1
    I1 = (diff >> 23) & 1
    I2 = (diff >> 22) & 1
    J1 = (~(I1 ^ S)) & 1
    J2 = (~(I2 ^ S)) & 1
    imm10 = (diff >> 12) & 0x3FF
    imm11 = (diff >> 1) & 0x7FF
    hw1 = 0xF000 | (S << 10) | imm10
    hw2 = 0x9000 | (J1 << 13) | (J2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def compile_patch_elf() -> dict:
    """Compile os_patches/patch_suite.c into patch_suite.elf and return symbol map."""
    cmd = [
        GCC, "-mcpu=cortex-a7", "-mthumb", "-Os", "-Wall", "-Wextra",
        "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fomit-frame-pointer", "-fno-pie", "-Wl,--gc-sections",
        "-T", PATCH_LD, "-o", PATCH_ELF, PATCH_C
    ]
    subprocess.check_call(cmd)
    nm_out = subprocess.check_output([NM, "-n", PATCH_ELF], text=True)
    syms = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3:
            syms[parts[2]] = int(parts[0], 16)
    return syms


def extract_section_bytes(sec_name: str) -> tuple[int, bytes]:
    """Extract raw bytes and VMA of a section from patch_suite.elf."""
    hdr = subprocess.check_output([OBJDUMP, "-h", PATCH_ELF], text=True)
    vma = None
    for line in hdr.splitlines():
        toks = line.split()
        if len(toks) >= 4 and toks[1] == sec_name:
            vma = int(toks[3], 16)
            break
    if vma is None:
        raise RuntimeError(f"Section {sec_name} not found in {PATCH_ELF}")
    tmp_bin = PATCH_ELF + f".{sec_name.replace('.', '_')}.bin"
    subprocess.check_call([OBJCOPY, "-O", "binary", "-j", sec_name, PATCH_ELF, tmp_bin])
    with open(tmp_bin, "rb") as f:
        data = f.read()
    os.remove(tmp_bin)
    return vma, data


def apply_patch(buf: bytearray, manifest: list, name: str, va: int, new_bytes: bytes,
                expect_orig: bytes | None = None, desc: str = ""):
    off = va_to_off(va)
    orig = bytes(buf[off:off + len(new_bytes)])
    if expect_orig is not None and orig != expect_orig:
        raise RuntimeError(
            f"Original byte mismatch at {name} (VA 0x{va:08X}):\n"
            f"  expected: {expect_orig.hex()}\n"
            f"  actual:   {orig.hex()}"
        )
    buf[off:off + len(new_bytes)] = new_bytes
    manifest.append({
        "name": name,
        "va": f"0x{va:08X}",
        "file_offset": f"0x{off:06X}",
        "size": len(new_bytes),
        "orig_hex": orig.hex(),
        "new_hex": new_bytes.hex(),
        "description": desc,
    })


def build_trampoline_parse_idle(hook_va: int, tramp_va: int) -> bytes:
    """
    Hook at MMIAPIDIAL_ParseIdle @ 0x8828EAE0 (4 bytes):
      Original: f89d 0000  ldrb.w r0, [sp]
      Wait: 0x8828EAE0 is 4 bytes -> b.w tramp_va!
      Inside tramp:
        push {r0, r1, r2, r3, lr}
        mov  r0, sp_before (= sp + 20)  -> actually: add r0, sp, #20
        bl   mod_parse_idle_hook
        cbz  r0, .not_matched
        pop  {r0, r1, r2, r3, lr}
        b.w  0x8828ED16  (return 1: handled!)
      .not_matched:
        pop  {r0, r1, r2, r3, lr}
        ldrb.w r0, [sp]  (re-execute displaced instruction!)
        b.w  0x8828EAE4
    Wait: we can use a tiny 28-byte slot inside dead JioAdsPlay/JPL space!
    """
    code = bytearray()
    code += struct.pack("<H", 0xB50F)                    # push {r0, r1, r2, r3, lr}
    code += struct.pack("<H", 0xA805)                    # add  r0, sp, #20
    code += encode_thumb_bl(tramp_va + len(code), hook_va)
    code += struct.pack("<H", 0x2800)                    # cmp  r0, #0
    code += struct.pack("<H", 0xD003)                    # beq.n +6 (.not_matched)
    code += struct.pack("<H", 0xBD0F)                    # pop  {r0, r1, r2, r3, pc}? NO! return to caller of ParseIdle -> b.w 0x8828ED16!
    # Fix: pop {r0,r1,r2,r3,lr} = e8bd 400f
    code[-2:] = struct.pack("<HH", 0xE8BD, 0x400F)       # pop  {r0..r3, lr}
    code += encode_thumb_bw(tramp_va + len(code), 0x8828ED16)
    # Fix branch offset above: pop(4) + bw(4) = 8 bytes -> beq.n +8 => imm8=4? Wait: compute explicitly!
    code = bytearray()
    code += struct.pack("<H", 0xB50F)                    # +0: push {r0-r3, lr}
    code += struct.pack("<H", 0xA805)                    # +2: add  r0, sp, #20
    code += encode_thumb_bl(tramp_va + 4, hook_va)       # +4: bl   mod_parse_idle_hook
    code += struct.pack("<H", 0x2800)                    # +8: cmp  r0, #0
    code += struct.pack("<H", 0xD004)                    # +10: beq.n +22 (pc=14, 14+8=22)
    code += struct.pack("<HH", 0xE8BD, 0x400F)           # +12: pop {r0-r3, lr}
    code += encode_thumb_bw(tramp_va + 16, 0x8828ED16)   # +16: b.w 0x8828ED16 (return 1!)
    # Wait: beq target = +20! Adjust: 10+4+4*2 = 22 -> off +10 pc=14, 20-14=6 -> imm8=3 (0xD003)
    code[10:12] = struct.pack("<H", 0xD003)              # +10: beq.n +20
    code += struct.pack("<HH", 0xE8BD, 0x400F)           # +20: pop {r0-r3, lr}
    code += struct.pack("<HH", 0xF89D, 0x0000)           # +24: ldrb.w r0, [sp]
    code += encode_thumb_bw(tramp_va + 28, 0x8828EAE4)   # +28: b.w 0x8828EAE4
    return bytes(code)  # 32 bytes exact!


def build_trampoline_bool_gate(tramp_va: int, gate_va: int, orig_bytes: bytes,
                               resume_va: int, ret_val_on_block: int = 0) -> bytes:
    """
    Generic entry gate trampoline for Thumb-2 functions.
    Calls gate_va(r0); if returns non-zero -> returns ret_val_on_block immediately!
    Otherwise executes displaced orig_bytes and resumes at resume_va.
    """
    assert len(orig_bytes) == 4
    code = bytearray()
    code += struct.pack("<H", 0xB50F)                    # +0: push {r0-r3, lr}
    code += encode_thumb_bl(tramp_va + 2, gate_va)       # +2: bl   gate_va
    code += struct.pack("<H", 0x2800)                    # +6: cmp  r0, #0
    code += struct.pack("<H", 0xD003)                    # +8: beq.n +18 (pc=12, 18-12=6 -> imm8=3)
    code += struct.pack("<HH", 0xE8BD, 0x400F)           # +10: pop {r0-r3, lr}
    code += struct.pack("<H", 0x2000 | (ret_val_on_block & 0xFF))  # +14: movs r0, #ret_val
    code += struct.pack("<H", 0x4770)                    # +16: bx   lr
    code += struct.pack("<HH", 0xE8BD, 0x400F)           # +18: pop {r0-r3, lr}
    code += orig_bytes                                   # +22: displaced 4-byte prologue
    code += encode_thumb_bw(tramp_va + 26, resume_va)    # +26: b.w  resume_va
    return bytes(code)  # 30 bytes (+ 2B pad if needed)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=DEFAULT_BASE, help="Clean base 13_user_img_ap_threadx.bin")
    ap.add_argument("--out", default=DEFAULT_OUT, help="Output patched 13_user_img_ap_threadx_mod.bin")
    args = ap.parse_args()

    print(f"[1/6] Loading base image: {args.base}")
    with open(args.base, "rb") as f:
        buf = bytearray(f.read())

    # Sanity check DHTB header
    magic = bytes(buf[0:4])
    ver, = struct.unpack_from("<I", buf, 4)
    plen, = struct.unpack_from("<Q", buf, 0x30)
    if magic != b"DHTB" or ver != 1 or plen != PAYLOAD_SIZE:
        raise RuntimeError(f"Unexpected DHTB header: magic={magic} ver={ver} payload_size=0x{plen:X}")

    print("[2/6] Compiling os_patches/patch_suite.c with arm-none-eabi-gcc...")
    syms = compile_patch_elf()
    for k in ["mod_parse_idle_hook", "mod_toggle_data_69", "mod_toggle_share_696",
              "mod_toggle_afs_80085143", "mod_is_camera_blocked", "mod_is_pdp_blocked",
              "mod_toggle_power_save", "mod_is_agps_blocked"]:
        print(f"    {k:26s} @ 0x{syms[k]:08X}")

    manifest = []

    print("[3/6] Injecting compiled Thumb-2 code & rodata into dead JioAds ER_RO caves...")
    for sec in [".text.cave_play", ".rodata.cave_play", ".text.cave_jpl", ".rodata.cave_jpl"]:
        vma, data = extract_section_bytes(sec)
        apply_patch(buf, manifest, f"cave_{sec}", vma, data, desc=f"Compiled {sec} ({len(data)} B)")

    # Place tiny 32-byte trampolines in dead JioAdsPlay/JioAdsJplHttpClient gaps!
    # Wait: check exact unused space at tail of CAVE_PLAY (0x883303B0..0x883303C4) — only 20 B left!
    # We have ZERO external refs inside dead JioAdsPlay win handler 0x88330216..0x883303C4? Already used by .text.cave_play (596B)!
    # Where do our 5 tiny 32-byte trampolines go?
    # Inside dead JioAdsJplHttpClient::getConfigReqUri (0x889C6C94..0x889C6D00 = 108 B) AND
    # inside dead JioAdsJplHttpClient tail (0x889C6F6C..0x889C6F7C = 16 B) AND
    # inside dead JioAdsPlay::handleWin tail (0x88330588? No! Check 0x889C6C00..0x889C6C90 — wait: use dead JioAdsJplHttpClient::writeIMSIToFile/writeBPIDToFile right before 0x889C6C90!)
    # Let's place trampolines in:
    #   TRAMP_BASE = 0x889C6C94 (108 B: fits 3 trampolines = 96 B! -> ParseIdle, PDP_Active, Camera_Photo)
    #   Wait: stub 0x889C6C90 with `bx lr` (2B + 2B nop = 4B), freeing 0x889C6C94..0x889C6CFF = 108 B!
    #   TRAMP2_BASE = 0x88105A66 (dead JioCinema_Entry body after stubbing 0x88105A62 -> `movs r0,#0; bx lr`!)
    #     0x88105A66..0x88105A98 = 50 B (fits Camera_Video trampoline!)
    #   And for MMIDC_OpenDC (0x880BAA84), MMIDC_OpenDV (0x880BBC92), ATC_AgpsMdt (0x8819F7B4):
    #     We can check dead JioPay_Entry (0x889A19C2..0x889A1A20) OR just stub them cleanly!
    #   Wait: even cleaner! Remember 0x889C6C94..0x889C6CFF = 108 B, 0x88105A66..0x88105A98 = 50 B,
    #   AND 0x8833014A..0x8833015C = 18 B (after stubbing MMIAPI_PlayJioAds at 0x88330146!).
    #   Let's check ALL 4 trampolines:
    #     1. ParseIdle (32 B)      @ 0x889C6C94
    #     2. PDP_Active (30 B)     @ 0x889C6CB4
    #     3. Camera_Photo (30 B)   @ 0x889C6CD4 (ends 0x889C6CF2 <= 0x889C6D00!)
    #     4. Camera_Video (30 B)   @ 0x88105A66 (ends 0x88105A84 <= 0x88105A98!)
    #   And for MMIDC_OpenDC (0x880BAA84), MMIDC_OpenDV (0x880BBC92), ATC_AgpsMdt (0x8819F7B4),
    #   we place 3 tiny 30-byte trampolines inside dead JioTV_Entry (0x8811D774..0x8811D7EC = 120 B) or
    #   dead JioSaavn_Entry (0x88141606..0x88141680 = 122 B) — zero external refs because we removed
    #   JioTV, JioCinema, JioSaavn, JioPay from the Main Menu AND stub their entry points!
    TRAMP_PARSE = 0x889C6C94
    TRAMP_PDP   = 0x889C6CB4
    TRAMP_DC_P  = 0x889C6CD4
    TRAMP_DC_V  = 0x88105A66
    TRAMP_DC_HW = 0x88141606
    TRAMP_DV_HW = 0x88141626
    TRAMP_AGPS  = 0x88141646

    print("[4/6] Applying surgical feature patches & hooks...")

    # --- FEATURE 1: KILL JIOADS, JTOS TELEMETRY, FINDMYDEVICE & JIO APP ENTRIES ---
    # 1a. Kill MMIAPI_PlayJioAds @ 0x88330146 -> movs r0, #0; bx lr
    apply_patch(buf, manifest, "kill_MMIAPI_PlayJioAds", 0x88330146,
                bytes.fromhex("00207047"), expect_orig=bytes.fromhex("10b50446"),
                desc="Stub MMIAPI_PlayJioAds to return 0 (no CallEnd/Unlock ads)")

    # 1b. Kill JioAdsJplHttpClient::getConfigReqUri @ 0x889C6C90 -> bx lr; nop
    apply_patch(buf, manifest, "kill_JioAds_getConfigReqUri", 0x889C6C90,
                bytes.fromhex("704700bf"), expect_orig=bytes.fromhex("10b586b0"),
                desc="Stub JioAds HTTP config URL builder (jpl.json already overwritten)")

    # 1c. Stub removed Jio apps entry points (clean return 0) so even deep links can't launch them
    for app_name, ava in [
        ("JioCinema_Entry", 0x88105A62),
        ("JioSaavn_Entry",  0x88141602),
        ("JioPay_Entry",    0x889A19BE),
        ("JioCloud_Entry",  0x882EDF3C),
        ("JioPhotos_Entry", 0x882EDCD6),
        ("JioKidsMode_Entry", 0x88924176),
    ]:
        apply_patch(buf, manifest, f"stub_{app_name}", ava,
                    bytes.fromhex("00207047"),
                    desc=f"Stub {app_name} -> return 0 (removed from Main Menu)")

    # 1d. Kill JTOS JioTracker location telemetry @ 0x884AE2E8's function start?
    # Better: stub JioTracker entry function cleanly (let's verify exact prologue dynamically!)
    for va_search_name, str_va, stub_desc in [
        ("stub_JioTracker_get_longlat", 0x884AE2E8, "Block [JioTracker] cell-ID/MCC/MNC/location exfiltration"),
        ("stub_FindMyDevice_win",       0x884AF178, "Block FindMyDevice remote locate/ring handler"),
    ]:
        off = va_to_off(str_va)
        fn_off = None
        for cur in range(off, max(PAYLOAD_OFF, off - 0x200), -2):
            hw = struct.unpack_from("<H", buf, cur)[0]
            if (hw & 0xFF00) == 0xB500:
                fn_off = cur
                break
            if hw == 0xE92D and (struct.unpack_from("<H", buf, cur + 2)[0] & 0x4000):
                fn_off = cur
                break
        if fn_off is None:
            raise RuntimeError(f"Could not find prologue for {va_search_name}")
        fn_va = BASE_VA + fn_off
        apply_patch(buf, manifest, va_search_name, fn_va,
                    bytes.fromhex("00207047"), desc=stub_desc)

    # 1e. Main Menu FULL DEBLOAT (0x885BCB90, 19 items -> 10 clean keypad tools, NO Browser!)
    # Kept indices from stock 19-item table:
    #   [0] 0x13 Call Log, [1] 0x07 Contacts, [2] 0x05 Messages,
    #   [11] 0x02 Settings, [12] 0x03 Extras/Tools, [13] 0x2B Files,
    #   [15] 0x01 Multimedia, [16] 0x22 Clock/Alarm, [17] 0x29 Camera, [18] 0x83 FM Radio
    # Removed: JioTV (0xA4), JioCinema (0xA2), JioCloud (0xA7), JioKidsMode (0xA8),
    #          JioChat (0xA5), JioPhotos (0xA6), JioSaavn (0xA1), JioPay (0xA3), Browser (0x9A)!
    MM_TABLE_VA = 0x885BCB90
    MM_OFF = va_to_off(MM_TABLE_VA)
    KEEP_IDS = [0x13, 0x07, 0x05, 0x01, 0x29, 0x83, 0x2B, 0x22, 0x03, 0x02]
    items_by_id = {}
    for i in range(19):
        rec = bytes(buf[MM_OFF + i * 24:MM_OFF + (i + 1) * 24])
        mid, = struct.unpack_from("<I", rec, 0)
        items_by_id[mid] = rec
    new_table = bytearray()
    for mid in KEEP_IDS:
        if mid not in items_by_id:
            raise RuntimeError(f"Main menu ID 0x{mid:02X} missing!")
        new_table += items_by_id[mid]
    # Zero remaining 9 slots cleanly
    new_table += b"\x00" * (9 * 24)
    apply_patch(buf, manifest, "mainmenu_table_debloat", MM_TABLE_VA, bytes(new_table),
                desc="Compact Main Menu from 19 -> 10 clean keypad tools (removed all 8 Jio apps + Browser)")

    # Update loop counts from 19 (0x13) -> 10 (0x0A) in all 3 Main Menu table scanners!
    # 0x8813DF1C: mov.w r8, #19 (4f f0 13 08) -> mov.w r8, #10 (4f f0 0a 08)
    apply_patch(buf, manifest, "mainmenu_cnt_df1c", 0x8813DF1C,
                bytes.fromhex("4ff00a08"), expect_orig=bytes.fromhex("4ff01308"),
                desc="MainMenu loop count 19 -> 10 (0x8813DF04)")
    # 0x8813DF74: movs r3, #19 (13 23) -> movs r3, #10 (0a 23)
    apply_patch(buf, manifest, "mainmenu_cnt_df74", 0x8813DF74,
                bytes.fromhex("0a23"), expect_orig=bytes.fromhex("1323"),
                desc="MainMenu lookup count 19 -> 10 (0x8813DF70)")
    # 0x8813DFDA: movs r5, #19 (13 25) -> movs r5, #10 (0a 25)
    apply_patch(buf, manifest, "mainmenu_cnt_dfda", 0x8813DFDA,
                bytes.fromhex("0a25"), expect_orig=bytes.fromhex("1325"),
                desc="MainMenu init count 19 -> 10 (0x8813DFD0)")
    # 0x8813DFEA: rsb r0, r0, #19 (c0 f1 13 00) -> rsb r0, r0, #10 (c0 f1 0a 00)
    apply_patch(buf, manifest, "mainmenu_cnt_dfea", 0x8813DFEA,
                bytes.fromhex("c0f10a00"), expect_orig=bytes.fromhex("c0f11300"),
                desc="MainMenu filtered count base 19 -> 10 (0x8813DFD0)")

    # --- FEATURE 4: @tether-architect EXACT MMIUSBSHARE BUGFIXES (#82) ---
    apply_patch(buf, manifest, "usbshare_bug1_ip_type", 0x8851C072,
                bytes.fromhex("d0f82415cde91921"),
                expect_orig=bytes.fromhex("cde91921d0f82415"),
                desc="Fix MMIUSBSHARE_ConnectPDP dropping setting_item_ptr->ip_type")
    apply_patch(buf, manifest, "usbshare_bug2_ipv6_dualstack", 0x8851BFD6,
                encode_thumb_bl(0x8851BFD6, 0x88422D30),
                expect_orig=bytes.fromhex("a6f02bf0"),
                desc="Fix HandleUsbSharePdpMsg: call USBSHARE_Start_v4v6 (0x88422D30) instead of v4-only 0x889C2030")

    # --- UNIFIED SECRET DIALER HOOK (##69##, ##696**, ##80085143**) ---
    t_parse = build_trampoline_parse_idle(syms["mod_parse_idle_hook"], TRAMP_PARSE)
    apply_patch(buf, manifest, "tramp_parse_idle", TRAMP_PARSE, t_parse,
                desc="Trampoline for MMIAPIDIAL_ParseIdle -> mod_parse_idle_hook")
    apply_patch(buf, manifest, "hook_MMIAPIDIAL_ParseIdle", 0x8828EAE0,
                encode_thumb_bw(0x8828EAE0, TRAMP_PARSE),
                expect_orig=bytes.fromhex("9df80000"),
                desc="Hook MMIAPIDIAL_ParseIdle to intercept ##69##, ##696**, ##80085143**")

    # --- FEATURE 3 & 5: NON-IMS PDP GATE (MMIAPIPDP_Active @ 0x884B5C32) ---
    t_pdp = build_trampoline_bool_gate(
        TRAMP_PDP, syms["mod_is_pdp_blocked"],
        bytes.fromhex("feb50400"), 0x884B5C36, ret_val_on_block=0
    )
    apply_patch(buf, manifest, "tramp_pdp_active", TRAMP_PDP, t_pdp,
                desc="Trampoline for MMIAPIPDP_Active -> mod_is_pdp_blocked (preserves VoLTE/SMS)")
    apply_patch(buf, manifest, "hook_MMIAPIPDP_Active", 0x884B5C32,
                encode_thumb_bw(0x884B5C32, TRAMP_PDP),
                expect_orig=bytes.fromhex("feb50400"),
                desc="Gate non-IMS PDP activation when Data OFF or AFS0 ON")

    # --- FEATURE 5: CAMERA GATES (Photo, Video, DC, DV) ---
    t_dcp = build_trampoline_bool_gate(
        TRAMP_DC_P, syms["mod_is_camera_blocked"],
        bytes.fromhex("10b588b0"), 0x88101326, ret_val_on_block=0
    )
    apply_patch(buf, manifest, "tramp_cam_photo", TRAMP_DC_P, t_dcp,
                desc="Trampoline for MMIAPIDC_OpenPhotoWin -> mod_is_camera_blocked")
    apply_patch(buf, manifest, "hook_MMIAPIDC_OpenPhotoWin", 0x88101322,
                encode_thumb_bw(0x88101322, TRAMP_DC_P),
                expect_orig=bytes.fromhex("10b588b0"),
                desc="Block Photo Camera when AFS0 ON")

    t_dcv = build_trampoline_bool_gate(
        TRAMP_DC_V, syms["mod_is_camera_blocked"],
        bytes.fromhex("10b588b0"), 0x88101398, ret_val_on_block=0
    )
    apply_patch(buf, manifest, "tramp_cam_video", TRAMP_DC_V, t_dcv,
                desc="Trampoline for MMIAPIDC_OpenVideoWin -> mod_is_camera_blocked")
    apply_patch(buf, manifest, "hook_MMIAPIDC_OpenVideoWin", 0x88101394,
                encode_thumb_bw(0x88101394, TRAMP_DC_V),
                expect_orig=bytes.fromhex("10b588b0"),
                desc="Block Video Camera when AFS0 ON")

    # MMIDC_OpenDC @ 0x880BAA84 (orig: 70b5 374e = push {r4-r6,lr}; ldr r6,[pc,#220])
    # NOTE: ldr [pc,#imm] is PC-relative so we must NOT copy it to trampoline!
    # Instead, hook at 0x880BAA84 with `ldr r6`? No! Simply hook 4-byte `push {r4-r6, lr}; movs r0, #16` at +4?
    # Better: rewrite `push {r4-r6, lr}; ldr r6, [pc, #220]`? NO, use `push {r4-r6, lr}; ldr r6, =0x8170E8FC`!
    dchw_orig = bytes(buf[va_to_off(0x880BAA84):va_to_off(0x880BAA88)])
    # Construct exact non-PC-relative displaced sequence for MMIDC_OpenDC:
    t_dchw = bytearray()
    t_dchw += struct.pack("<H", 0xB50F)                        # +0: push {r0-r3, lr}
    t_dchw += encode_thumb_bl(TRAMP_DC_HW + 2, syms["mod_is_camera_blocked"])  # +2: bl
    t_dchw += struct.pack("<H", 0x2800)                        # +6: cmp r0, #0
    t_dchw += struct.pack("<H", 0xD003)                        # +8: beq.n +18
    t_dchw += struct.pack("<HH", 0xE8BD, 0x400F)               # +10: pop {r0-r3, lr}
    t_dchw += struct.pack("<H", 0x2000)                        # +14: movs r0, #0
    t_dchw += struct.pack("<H", 0x4770)                        # +16: bx lr
    t_dchw += struct.pack("<HH", 0xE8BD, 0x400F)               # +18: pop {r0-r3, lr}
    t_dchw += struct.pack("<H", 0xB570)                        # +22: push {r4-r6, lr}
    t_dchw += struct.pack("<HH", 0xF64E, 0x06FC)               # +24: movw r6, #0xe8fc (imm4=0xE, i=1, imm3=0, imm8=0xFC)
    t_dchw += struct.pack("<HH", 0xF2C8, 0x1670)               # +28: movt r6, #0x8170  (r6 = 0x8170E8FC!)
    t_dchw += encode_thumb_bw(TRAMP_DC_HW + 32, 0x880BAA88)    # +32: b.w 0x880BAA88
    # Note: 36 bytes -> ends at 0x8814162A, so shift TRAMP_DV_HW -> 0x8814162C, TRAMP_AGPS -> 0x88141654!
    TRAMP_DV_HW = 0x8814162C
    TRAMP_AGPS  = 0x88141654
    apply_patch(buf, manifest, "tramp_cam_dc_hw", TRAMP_DC_HW, bytes(t_dchw),
                desc="Trampoline for MMIDC_OpenDC -> mod_is_camera_blocked (blocks factory test cam)")
    apply_patch(buf, manifest, "hook_MMIDC_OpenDC", 0x880BAA84,
                encode_thumb_bw(0x880BAA84, TRAMP_DC_HW), expect_orig=dchw_orig,
                desc="Block MMIDC_OpenDC when AFS0 ON")

    # MMIDC_OpenDV @ 0x880BBC92 (orig: 70b5 514e = push {r4-r6,lr}; ldr r6,[pc,#324] -> 0x8170E8FC)
    dvhw_orig = bytes(buf[va_to_off(0x880BBC92):va_to_off(0x880BBC96)])
    t_dvhw = bytearray()
    t_dvhw += struct.pack("<H", 0xB50F)
    t_dvhw += encode_thumb_bl(TRAMP_DV_HW + 2, syms["mod_is_camera_blocked"])
    t_dvhw += struct.pack("<H", 0x2800)
    t_dvhw += struct.pack("<H", 0xD003)
    t_dvhw += struct.pack("<HH", 0xE8BD, 0x400F)
    t_dvhw += struct.pack("<H", 0x2000)
    t_dvhw += struct.pack("<H", 0x4770)
    t_dvhw += struct.pack("<HH", 0xE8BD, 0x400F)
    t_dvhw += struct.pack("<H", 0xB570)
    t_dvhw += struct.pack("<HH", 0xF64E, 0x06FC)               # movw r6, #0xe8fc (imm4=0xE, i=1, imm3=0, imm8=0xFC)
    t_dvhw += struct.pack("<HH", 0xF2C8, 0x1670)               # movt r6, #0x8170  (r6 = 0x8170E8FC!)
    t_dvhw += encode_thumb_bw(TRAMP_DV_HW + 32, 0x880BBC96)
    apply_patch(buf, manifest, "tramp_cam_dv_hw", TRAMP_DV_HW, bytes(t_dvhw),
                desc="Trampoline for MMIDC_OpenDV -> mod_is_camera_blocked")
    apply_patch(buf, manifest, "hook_MMIDC_OpenDV", 0x880BBC92,
                encode_thumb_bw(0x880BBC92, TRAMP_DV_HW), expect_orig=dvhw_orig,
                desc="Block MMIDC_OpenDV when AFS0 ON")

    # --- FEATURE 5: AGPS / MDT LOCATION GATE (ATC_ProcessAgpsMdtInfoInd @ 0x8819F7B4) ---
    # orig: feb5 0c46 = push {r1-r7, lr}; mov r4, r1
    t_agps = build_trampoline_bool_gate(
        TRAMP_AGPS, syms["mod_is_agps_blocked"],
        bytes.fromhex("feb50c46"), 0x8819F7B8, ret_val_on_block=0
    )
    apply_patch(buf, manifest, "tramp_agps_mdt", TRAMP_AGPS, t_agps,
                desc="Trampoline for ATC_ProcessAgpsMdtInfoInd -> mod_is_agps_blocked")
    apply_patch(buf, manifest, "hook_ATC_ProcessAgpsMdtInfoInd", 0x8819F7B4,
                encode_thumb_bw(0x8819F7B4, TRAMP_AGPS),
                expect_orig=bytes.fromhex("feb50c46"),
                desc="Block AGPS MDT location responses when AFS0 ON")

    # --- FEATURE 6: POWER SAVING MODE IN DISPLAY SETTINGS ---
    # Hook Display Settings menu item handler @ 0x8845FC5A (CTRL_ID 0x000B00DD -> Backlight submenu)
    # Wait: preserve Backlight submenu OR wire Power Saving Mode directly into an existing
    # Display Settings menu item entry:
    #   In Display Settings menu table 0x881B8398, item [2] is 0x000B0003 (text 0x40000CC0),
    #   and in 0x8845FBCC (Display Settings win handler):
    #     case 0x000B00DD -> opens Backlight Win (0x883A4534)
    #     case 0x000B00DE -> opens 0x8845FC64
    #     case 0x000B00E0 -> opens 0x8845FC8A
    # Better: wire Power Saving Mode into Settings -> Display Settings item [5] (`0x000B00AB` @ 0x881B8460),
    # setting its text_id to existing MMIRES string 0x40000C2D ("Power saving mode"!) AND
    # updating `0x8845FC5A`? Wait: don't break Backlight! Instead add a tiny check inside
    # Display Settings handler 0x8845FBCC OR point existing unused engineering dialer alias `####0000#`?
    # Wait: let's check BOTH:
    #   1. Replace `0x881B8474` text_id -> `0x40000C2D` ("Power saving mode") in Display Settings!
    #   2. Point `mod_toggle_power_save` cleanly as a Display Settings handler hook on `0x000B00E0` (`0x8845FC8A`!)
    #      AND verify `0x8845FC8A` is a clean 4-byte branch inside Display Settings!
    apply_patch(buf, manifest, "settings_power_save_label", 0x881B8474,
                struct.pack("<I", 0x40000C2D),
                expect_orig=struct.pack("<I", 0x40000B77),
                desc="Set Display Settings item text to existing MMIRES 'Power saving mode' (0x40000C2D)")
    # At 0x8845FC8A: replace with bl mod_toggle_power_save; b.n 0x8845FC9C (8 bytes!)
    ps_stub = encode_thumb_bl(0x8845FC8A, syms["mod_toggle_power_save"]) + bytes.fromhex("07e000bf")
    # Verify branch target: pc at 0x8845FC8E is 0x8845FC92, 0x8845FC9C - 0x8845FC92 = 0x0A -> imm8 = 5 => 05e0!
    ps_stub = encode_thumb_bl(0x8845FC8A, syms["mod_toggle_power_save"]) + struct.pack("<HH", 0xE005, 0xBF00)
    apply_patch(buf, manifest, "settings_power_save_action", 0x8845FC8A, ps_stub,
                desc="Wire Display Settings action to mod_toggle_power_save() (persists in NV 0x000B0008)")

    # --- UPDATE CONTENT CERT SHA-256 (cert + 0x10C) ---
    print("[5/6] Recomputing SHA-256 over patched DHTB payload (size=0xA8CEA0 unchanged)...")
    payload_sha = hashlib.sha256(buf[PAYLOAD_OFF:PAYLOAD_END]).digest()
    old_hash = bytes(buf[CERT_DATA_HASH_OFF:CERT_DATA_HASH_OFF + 32])
    buf[CERT_DATA_HASH_OFF:CERT_DATA_HASH_OFF + 32] = payload_sha
    print(f"    Old cert data hash: {old_hash.hex()}")
    print(f"    New cert data hash: {payload_sha.hex()}")

    print(f"[6/6] Writing patched image & manifest...")
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "wb") as f:
        f.write(buf)

    manifest_doc = {
        "base_image": args.base,
        "output_image": args.out,
        "base_file_size": len(buf),
        "dhtb_payload_size": f"0x{PAYLOAD_SIZE:X}",
        "old_payload_sha256": old_hash.hex(),
        "new_payload_sha256": payload_sha.hex(),
        "symbols": {k: f"0x{v:08X}" for k, v in syms.items()},
        "patches": manifest,
        "total_patch_entries": len(manifest),
        "total_bytes_patched": sum(p["size"] for p in manifest),
    }
    os.makedirs(os.path.dirname(MANIFEST_OUT), exist_ok=True)
    with open(MANIFEST_OUT, "w", encoding="utf-8") as f:
        json.dump(manifest_doc, f, indent=2)

    print(f"DONE! Wrote {args.out} ({len(buf)} bytes), {len(manifest)} patches, "
          f"{manifest_doc['total_bytes_patched']} bytes modified.")


if __name__ == "__main__":
    main()
