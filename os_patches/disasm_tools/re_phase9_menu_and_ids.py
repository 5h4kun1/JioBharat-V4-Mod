import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp9.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()

def disasm(start_va, size):
    off = start_va - 0x88000000
    with open(TMP_BIN, "wb") as f:
        f.write(uimg[off:off + size])
    cmd = [OBJDUMP, "-D", "-b", "binary", "-m", "arm", f"--adjust-vma=0x{start_va:08X}", "-Mforce-thumb", TMP_BIN]
    out = subprocess.check_output(cmd, text=True, errors="replace")
    lines = []
    for ln in out.splitlines():
        if not re.match(r"^\s*[0-9a-fA-F]{8}:", ln):
            continue
        note = ""
        m = re.search(r"(?:;|\@)\s*\(0x([0-9a-fA-F]+)\)", ln)
        if m:
            lit_va = int(m.group(1), 16)
            l_off = lit_va - 0x88000000
            if 0 <= l_off <= len(uimg) - 4:
                val = struct.unpack_from("<I", uimg, l_off)[0]
                note = f"  ==> [0x{val:08X}]"
                s_off = val - 0x88000000
                if 0x200 <= s_off < len(uimg) - 4:
                    end = uimg.find(b"\x00", s_off, s_off + 96)
                    if end != -1 and end > s_off:
                        raw = uimg[s_off:end]
                        if all(32 <= b < 127 for b in raw):
                            note += f' "{raw.decode()}"'
        lines.append(ln + note)
    return "\n".join(lines)

def find_u32_refs(val):
    pk = struct.pack("<I", val)
    return [0x88000000 + m.start() for m in re.finditer(re.escape(pk), uimg[:0xA8D0A0]) if (m.start() & 3) == 0]

print("=== 1. IDENTIFY EVERY SINGLE ONE OF THE 19 MAIN MENU ITEMS BY TARGET FUNCTION ===")
# Print nearest .c string for each b.w target of 0x8898C834..0x8898C878
targets = [
    (0,  0x13, 0x88287bee, "Call Missed / Phone?"),
    (1,  0x07, 0x8897894a, "Call log"),
    (2,  0x05, 0x888b0d52, "Display settings?"),
    (3,  0xA4, 0x88101322, "0xA4"),
    (4,  0xA2, 0x884741e8, "0xA2"),
    (5,  0xA7, 0x88140226, "0xA7"),
    (6,  0xA8, 0x8814021c, "0xA8"),
    (7,  0xA5, 0x882d97b2, "0xA5"),
    (8,  0xA6, 0x88140214, "0xA6"),
    (9,  0xA1, 0x881559e2, "0xA1"),
    (10, 0xA3, 0x88141602, "0xA3"),
    (11, 0x02, 0x88105a62, "0x02"),
    (12, 0x03, 0x889a19be, "0x03"),
    (13, 0x2B, 0x8811b9da, "0x2B"),
    (14, 0x9A, 0x8811d770, "0x9A"),
    (15, 0x01, 0x882edcd6, "0x01"),
    (16, 0x22, 0x882edf3c, "0x22"),
    (17, 0x29, 0x88924176, "0x29"),
    (18, 0x83, 0x8898c7a0, "0x83"),
]
# Wait! Match exact index from 0x885BCB90!
mm_off = 0x5BCB90
for i in range(19):
    mid, tid, iid, sel, fn, ex = struct.unpack_from("<6I", uimg, mm_off + i * 24)
    # Disasm 4 bytes at fn & ~1
    foff = (fn & ~1) - 0x88000000
    d = disasm(fn & ~1, 8).splitlines()
    dest_s = d[0] if d else ""
    # Extract b.w target if any
    m = re.search(r"b\.w\s+0x([0-9a-fA-F]+)", dest_s)
    tva = int(m.group(1), 16) if m else (fn & ~1)
    toff = tva - 0x88000000
    # Find nearest readable string/log near toff
    win = uimg[max(0x200, toff - 0x80):min(0xA8D0A0, toff + 0x400)]
    strs = [s.decode("ascii", "ignore") for s in re.findall(rb"[ -~]{6,55}", win)
            if any(k in s.lower() for k in [b"jio", b"sms", b"pb", b"cl", b"call", b"cam", b"dc", b"fm", b"file", b"fmm", b"set", b"mp3", b"audio", b"video", b"tool", b"game", b"browser", b"chat", b"pay", b"tv", b"cinema", b"saavn", b"photo", b"kids", b"bt", b"alarm", b"calc", b".c"])]
    print(f"  [{i:2d}] id=0x{mid:02X} stub=0x{fn:08X} -> 0x{tva:08X} | {strs[:3]}")

print("\n=== 2. FIND EXACT STRING REFS FOR 'Power saving mode' (0x40000C2D) & 'Screen brightness' (0x40000F82) & 'Backlight' (0x40000F83) ===")
for lbl, tid in [
    ("Power saving mode", 0x40000C2D),
    ("Display settings", 0x40000B62),
    ("Screen brightness (mod0)", 0x40000F82),
    ("Screen brightness (mod11)", 0x400B001A),
    ("Backlight (mod0)", 0x40000F83),
    ("Keypad backlight time (mod11)", 0x400B0018),
    ("Mobile data", 0x40000E98),
]:
    refs = find_u32_refs(tid)
    print(f"  {lbl:30s} (0x{tid:08X}): {[hex(x) for x in refs[:10]]}")

print("\n=== 3. FIND JIOAPPS / JTOS / FINDMYDEVICE / JIOADS INIT FUNCTIONS ===")
# Check refs to "jlwm2m.c", "jio_kidsmode_findmydevice.c", "jtos_telemetry_jiotv", "JioAds"
for pat in [b"JIOADS", b"jlwm2m", b"jtos_telemetry_init", b"FMD", b"findmydevice", b"MMIJIO", b"JioSaavn", b"JioChat", b"JioPay", b"JioTV", b"JioCinema"]:
    cnt = len(re.findall(pat, uimg[:0xA8D0A0], re.I))
    print(f"  {pat.decode():22s}: {cnt} occurrences")

# Check all callers of MMIAPI_PlayJioAds (0x88330146) and jpl_json_caller (0x889C6C90)
print("\n=== 4. INSPECT MMIAPIPDP_Deactive & MMIAPIPDP_ActiveInternal & MMIAPIPHONE_SetGPRSDetach ===")
# Find "MMIAPIPDP_Deactive" string
for pat in [b"MMIAPIPDP_Deactive", b"MMIPDP_Deactive", b"MMIAPICONNECTION_SetGPRSSwitchStatus"]:
    pos = 0
    hits = []
    while True:
        idx = uimg.find(pat, pos, 0xA8D0A0)
        if idx == -1:
            break
        end = uimg.find(b"\x00", idx, idx + 80)
        hits.append((hex(0x88000000 + idx), uimg[idx:end].decode("ascii", "ignore")))
        pos = idx + 1
    print(f"  {pat.decode()}: {hits[:8]}")

# Find all refs to 0x883E4D2E? No, check BL callers of SetGPRSSwitchStatus (0x8895C27E), GetGPRSSwitchStatus (0x8895B700), isGPRSSwitchedOff (0x8895E1BC), MMIAPIPDP_Active (0x884B5C32)
def find_bl_callers(target_va):
    t_off = (target_va & ~1) - 0x88000000
    callers = []
    for off in range(0x200, 0xA8D0A0 - 4, 2):
        hw1 = uimg[off] | (uimg[off+1] << 8)
        if (hw1 & 0xF800) != 0xF000:
            continue
        hw2 = uimg[off+2] | (uimg[off+3] << 8)
        if (hw2 & 0xD000) not in (0xD000, 0xC000):
            continue
        S = (hw1 >> 10) & 1
        imm10 = hw1 & 0x3FF
        J1 = (hw2 >> 13) & 1
        J2 = (hw2 >> 11) & 1
        imm11 = hw2 & 0x7FF
        I1 = (~(J1 ^ S)) & 1
        I2 = (~(J2 ^ S)) & 1
        imm25 = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
        if S:
            imm25 -= (1 << 25)
        if off + 4 + imm25 == t_off:
            callers.append(0x88000000 + off)
    return callers

print("Callers of MMIAPIPDP_Active (0x884B5C32):", [hex(x) for x in find_bl_callers(0x884B5C32)])
print("Callers of MMIAPIDC_OpenPhotoWin (0x88101322):", [hex(x) for x in find_bl_callers(0x88101322)])
print("Callers of MMIAPIDC_OpenVideoWin (0x88101394):", [hex(x) for x in find_bl_callers(0x88101394)])
print("Callers of MMIDC_OpenDC (0x880BAA84):", [hex(x) for x in find_bl_callers(0x880BAA84)])
print("Callers of MMIDC_OpenDV (0x880BBC92):", [hex(x) for x in find_bl_callers(0x880BBC92)])
print("Callers of SetGPRSSwitchStatus (0x8895C27E):", [hex(x) for x in find_bl_callers(0x8895C27E)])
