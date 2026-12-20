import json
import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
STRINGS_JSON = os.path.join(ROOT, "mmires_unpacked", "strings", "strings_00_English.json")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp4.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(KERNEL_IMG, "rb") as f:
    kimg = f.read()
with open(STRINGS_JSON, "r", encoding="utf-8") as f:
    eng_strings = json.load(f)

def disasm(buf, start_off, size, base_va, thumb=True, img_for_lits=None, img_base_va=0):
    chunk = buf[start_off:start_off + size]
    with open(TMP_BIN, "wb") as f:
        f.write(chunk)
    va = base_va + start_off
    cmd = [OBJDUMP, "-D", "-b", "binary", "-m", "arm", f"--adjust-vma=0x{va:08X}"]
    if thumb:
        cmd.append("-Mforce-thumb")
    cmd.append(TMP_BIN)
    out = subprocess.check_output(cmd, text=True, errors="replace")
    lines = []
    for ln in out.splitlines():
        if not re.match(r"^\s*[0-9a-fA-F]{8}:", ln):
            continue
        note = ""
        if img_for_lits is not None:
            m = re.search(r"(?:;|\@)\s*\(0x([0-9a-fA-F]+)\)", ln)
            if m:
                lit_va = int(m.group(1), 16)
                l_off = lit_va - img_base_va
                if 0 <= l_off <= len(img_for_lits) - 4:
                    val = struct.unpack_from("<I", img_for_lits, l_off)[0]
                    note = f"  ==> [0x{val:08X}]"
                    s_off = val - img_base_va
                    if 0x200 <= s_off < len(img_for_lits) - 4:
                        end = img_for_lits.find(b"\x00", s_off, s_off + 96)
                        if end != -1 and end > s_off:
                            raw = img_for_lits[s_off:end]
                            if all(32 <= b < 127 for b in raw):
                                note += f' "{raw.decode()}"'
        lines.append(ln + note)
    return "\n".join(lines)

def find_bl_callers(buf, base_va, target_va, limit=None):
    t_off = (target_va & ~1) - base_va
    callers = []
    lim = (limit or len(buf)) - 4
    for off in range(0x200, lim, 2):
        hw1 = buf[off] | (buf[off+1] << 8)
        if (hw1 & 0xF800) != 0xF000:
            continue
        hw2 = buf[off+2] | (buf[off+3] << 8)
        if (hw2 & 0xD000) != 0xD000:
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
            callers.append(base_va + off)
    return callers

print("=== 1. LIVE IDLE DIALER PARSER AT 0x8828ED20..0x8828EEE0 & ITS CALLERS ===")
print("BL callers of 0x8828ED20:", [hex(x) for x in find_bl_callers(uimg, 0x88000000, 0x8828ED20, 0xA8D0A0)])
print(disasm(uimg, 0x28ED20, 0x170, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))
for c in find_bl_callers(uimg, 0x88000000, 0x8828ED20, 0xA8D0A0):
    print(f"--- Caller of 0x8828ED20 at 0x{c:08X} ---")
    print(disasm(uimg, (c - 0x88000000) - 0x50, 0x90, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

print("\n=== 2. MMIPUB_OpenAlertWinByTextPtr (0x882DF8F6..0x882DFB60) ===")
print(disasm(uimg, 0x2DF8F6, 0x260, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

print("\n=== 3. KERNEL_IMG VSM MAPPING AT kimg+0x7E1880 & kimg+0x84A340 ===")
print("--- kimg+0x7E1840..0x7E1920 ---")
print(disasm(kimg, 0x7E1840, 0xE0, 0x80A05E00, thumb=True, img_for_lits=kimg, img_base_va=0x80A05E00))
print("--- kimg+0x84A320..0x84A410 ---")
print(disasm(kimg, 0x84A320, 0xF0, 0x80A05E00, thumb=True, img_for_lits=kimg, img_base_va=0x80A05E00))

print("\n=== 4. MAIN MENU DATA FUNCTIONS (0x8813DC80..0x8813E100) ===")
print(disasm(uimg, 0x13DC80, 0x3E0, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

print("\n=== 5. INSPECT MMIRES ENGLISH STRINGS FORMAT & POWER SAVING / MAIN MENU STRINGS ===")
print("Type of eng_strings:", type(eng_strings))
if isinstance(eng_strings, dict):
    keys = list(eng_strings.keys())[:5]
    print("Sample keys:", keys, "val0:", str(eng_strings[keys[0]])[:200])
elif isinstance(eng_strings, list):
    print("Len:", len(eng_strings), "item0:", eng_strings[0])

# Search eng_strings for Power saving, JioTV, JioPay, Browser, Backlight, Brightness, Keypad
def search_mmires_strings(keywords):
    items = eng_strings.items() if isinstance(eng_strings, dict) else enumerate(eng_strings)
    results = []
    for k, v in items:
        txt = v.get("text", "") if isinstance(v, dict) else str(v)
        for kw in keywords:
            if kw.lower() in txt.lower():
                results.append((k, v))
                break
    return results

hits = search_mmires_strings(["power saving", "power save", "jiotv", "jiocinema", "jiopay", "jiosaavn", "jiochat", "jiocloud", "jiophotos", "backlight", "brightness", "contrast"])
for k, v in hits[:50]:
    print(f"  STR[{k}]: {v}")
