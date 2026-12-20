import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp7.bin")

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

def find_adr_or_subw_refs(target_va, search_radius=0x1000):
    t_off = target_va - 0x88000000
    start = max(0x200, t_off - search_radius)
    end = min(0xA8D0A0, t_off + search_radius)
    hits = []
    for off in range(start, end, 2):
        hw1 = struct.unpack_from("<H", uimg, off)[0]
        # Thumb-1 ADR Rd, #imm8 (0xA000..0xA7FF)
        if 0xA000 <= hw1 <= 0xA7FF:
            imm = (hw1 & 0xFF) << 2
            pc = (0x88000000 + off + 4) & ~3
            if pc + imm == target_va:
                hits.append((0x88000000 + off, "ADR"))
        # Thumb-2 ADDW/SUBW Rd, PC, #imm12
        elif (hw1 & 0xFBEF) in (0xF20F, 0xF2AF):
            hw2 = struct.unpack_from("<H", uimg, off + 2)[0]
            i = (hw1 >> 10) & 1
            imm3 = (hw2 >> 12) & 7
            imm8 = hw2 & 0xFF
            imm12 = (i << 11) | (imm3 << 8) | imm8
            pc = (0x88000000 + off + 4) & ~3
            val = (pc + imm12) if (hw1 & 0xFBEF) == 0xF20F else (pc - imm12)
            if val == target_va:
                hits.append((0x88000000 + off, "ADDW/SUBW"))
    return hits

print("=== 1. ALL 19 MAIN MENU ITEM HANDLERS (0x8898C7A0..0x8898C880) & 0x8813FD90..0x8813DF70 ===")
print(disasm(0x8898C830, 0x58))
print("--- 0x8898C7A0..0x8898C7B8 ---")
print(disasm(0x8898C7A0, 0x18))
print("--- Check what each handler (0x8898C835..0x8898C879) calls via quick disasm! ---")
# Also inspect 0x88522913 / 0x885BCB90 area and 0x8838931C (mmi_mainmenu_matrix.c)
print("--- 0x8813DEC0..0x8813DF70 (Main Menu populate!) ---")
print(disasm(0x8813DEC0, 0xB0))

print("\n=== 2. FIND EXACT CODE REFS FOR GPRS / PDP / CAMERA / AGPS / BACKLIGHT ===")
checks = [
    ("GetGPRSSwitchStatus", 0x8895BAE8),
    ("SetGPRSSwitchStatus", 0x8895C468),
    ("isGPRSSwitchedOff", 0x8895E474),
    ("SetGPRSDetach", 0x889540C8),
    ("SetGPRSDetachEx", 0x889540F8),
    ("MMIAPIPDP_Active", 0x884B6030),
    ("MMIPDP_ActiveInternal", 0x884B5628),
    ("MMIAPIDC_OpenPhotoWin", 0x881014D4),
    ("MMIAPIDC_OpenVideoWin", 0x881014FC),
    ("MMIDC_OpenDC", 0x880BABE0),
    ("MMIDC_OpenDV", 0x880BBDFC),
    ("ATC_AgpsMdt", 0x8819FA60),
    ("JioTracker_get_longlat", 0x884AE698),
    ("jpl.json", 0x889C6F3C),
    ("s_backlight_ctrol", 0x884D9B08),
]
for name, sva in checks:
    refs = find_adr_or_subw_refs(sva, 0x1000)
    print(f"  {name:24s} (str 0x{sva:08X}): {[(hex(a), t) for a,t in refs]}")

print("\n=== 3. DISASM GPRS SWITCH + PDP_ACTIVE + CAMERA OPENERS ===")
print("--- 0x8895C400..0x8895C468 (near SetGPRSSwitchStatus) ---")
print(disasm(0x8895C3A0, 0xB0))
print("--- 0x8895E380..0x8895E474 (near isGPRSSwitchedOff) ---")
print(disasm(0x8895E3A0, 0xB0))
print("--- 0x88954050..0x889540C8 (SetGPRSDetach) ---")
print(disasm(0x88954050, 0x78))
