import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp13.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(KERNEL_IMG, "rb") as f:
    kimg = f.read()

def disasm(buf, start_va, size, base_va=0x88000000):
    off = start_va - base_va
    with open(TMP_BIN, "wb") as f:
        f.write(buf[off:off + size])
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
            l_off = lit_va - base_va
            if 0 <= l_off <= len(buf) - 4:
                val = struct.unpack_from("<I", buf, l_off)[0]
                note = f"  ==> [0x{val:08X}]"
                s_off = val - base_va
                if 0x200 <= s_off < len(buf) - 4:
                    end = buf.find(b"\x00", s_off, s_off + 96)
                    if end != -1 and end > s_off:
                        raw = buf[s_off:end]
                        if all(32 <= b < 127 for b in raw):
                            note += f' "{raw.decode()}"'
        lines.append(ln + note)
    return "\n".join(lines)

def find_u32_refs(val):
    pk = struct.pack("<I", val)
    return [0x88000000 + m.start() for m in re.finditer(re.escape(pk), uimg[:0xA8D0A0]) if (m.start() & 3) == 0]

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

print("=== 1. CHECK DISPLAY SETTINGS WINDOW & BRIGHTNESS / BACKLIGHT HANDLERS ===")
# Check 0x883A4508 and 0x884605B4 and 0x88A18EC4 (refs to CTRL_ID 0x000B00E1/0x000B00E2)
print("--- 0x884605A0..0x884605C8 ---")
print(disasm(uimg, 0x884605A0, 0x28))
print("--- Disasm 0x884DBE00..0x884DBEA0? Search for BL to SetBackLight/Contrast ---")
# Find "MMISET_Set" or backlight level setting near 0x882E5384 / 0x884DA000 / 0x88958E66
# Remember at 0x8828EA0C: 0x88958E66 calls 0x882E5392 and 0x882E5384!
# Search for NV_MMISET_BACKLIGHT or MMIDEFAULT_SetLcdBackLight / LCD_SetBackLightBrightness
print("--- 0x882E5360..0x882E53B0 ---")
print(disasm(uimg, 0x882E5360, 0x50))

# Find Display Settings menu handler referencing 0x881B8388 or 0x883A4508 (0x000B00E1)
print("--- 0x883A44F0..0x883A4560 ---")
for k in range(0, 0x70, 16):
    ws = struct.unpack_from("<4I", uimg, 0x3A44F0 + k)
    print(f"  0x{0x883A44F0+k:08X}: {ws[0]:08X} {ws[1]:08X} {ws[2]:08X} {ws[3]:08X}")
# Check refs to 0x883A4508 or 0x883A44F8
for cand in range(0x881B8380, 0x881B8418, 4):
    rs = find_u32_refs(cand)
    if rs:
        print(f"  Refs to 0x{cand:08X}: {[hex(x) for x in rs]}")
for cand in [0x883A44EC, 0x883A44F0, 0x883A44F8, 0x883A4500, 0x883A4508, 0x883A4518, 0x883A4528, 0x883A4538]:
    rs = find_u32_refs(cand)
    if rs:
        print(f"  Refs to 0x{cand:08X}: {[hex(x) for x in rs]}")

print("\n=== 2. FIND EXACT SETTINGS WINDOW HANDLER FOR 0x000B00E1 / 0x000B00E2 (Brightness & Backlight) ===")
# In Mocor, MENU_ID is 0x000B00E1 -> search in code for movw #0x00e1 + check 0x000B0000
for off in range(0x200, 0xA8D0A0 - 4, 2):
    # look for literal 0x000B00E1 or 0x000B0000 nearby
    pass
# Better: check WIN_TAB entries near 0x88A18E90..0x88A18F00 (found ref 0x88A18EC4!)
print("--- 0x88A18EA0..0x88A18EF0 ---")
for k in range(0, 0x50, 16):
    ws = struct.unpack_from("<4I", uimg, 0xA18EA0 + k)
    print(f"  0x{0x88A18EA0+k:08X}: {ws[0]:08X} {ws[1]:08X} {ws[2]:08X} {ws[3]:08X}")

# Check 0x88460580..0x88460600 and search for `MMISET_SET_BACKLIGHT` / `0x881B8410`
print("--- 0x881B8410 region (menu table!) references ---")
# A menu table descriptor in Mocor is usually { item_count, item_ptr } or referenced by GUI_MENU_GROUP
for start in range(0x881B8380, 0x881B8430, 4):
    if struct.unpack_from("<I", uimg, start - 0x88000000)[0] == 0x000B0001:
        print(f"  Found 0x000B0001 at 0x{start:08X}")
# Search for string "HandleSetBackLightWinMsg" or "SetBacklight" or "s_brightness" or "MMIDEFAULT_SetLCDBackLight"
for pat in [b"HandleSet", b"BackLight", b"Brightness", b"Contrast", b"TurnOffBT", b"MMIAPIBT_Close", b"MMIBT_Close", b"POWER_SAVING"]:
    hits = [m.group(0).decode("ascii", "ignore") for m in re.finditer(rb"[A-Za-z0-9_]*" + pat + rb"[A-Za-z0-9_]*", uimg[:0xA8D0A0], re.I)]
    uniq = list(dict.fromkeys(hits))
    if uniq:
        print(f"  {pat.decode()}: {uniq[:10]}")

print("\n=== 3. VERIFY SFS/EFS APIs AVAILABLE IN USER_IMG ===")
# Remember 0x8894BCB8 = EFS_NvitemRead?, 0x8894BD9C = EFS_NvitemWrite!
# Let's check 0x8894BCB8 disassembly AND check SFS_CreateFile / MMIAPIFMM_CreateFile wrappers!
print("--- 0x8894BCB8 (NV Read!) ---")
print(disasm(uimg, 0x8894BCB8, 0x58))
# Check 0x880DAxxx / 0x880DBxxx ARM veneers for SFS_CreateFile / SFS_ReadFile / SFS_WriteFile / SFS_CloseFile!
# Notice 0x8894BD9C calls blx 0x880DB178 (EFS_NvitemWrite veneer)!
# Let's check 0x8894BCB8 callers and check `MMIAPISET` display backlight/timeout getters/setters
print("--- 0x8894BD9C..0x8894BDF8 check ---")
print("0x880DB178 ARM:", struct.unpack_from("<2I", uimg, 0x0DB178))

print("\n=== 4. CHECK 0x8833015C..0x88330460 & 0x889C6D00..0x889C7F00 CODE CAVES ===")
# Verify if 0x8833015C..0x8833045F has ANY other callers or refs!
# Also check 0x889C5000..0x889C6C8F (JioAdsJplHttpClient.cxx dead code!)
print("Check 0x889C6F3C (jpl.json string):", uimg[0x9C6F3C:0x9C6F72])
print("Check callers to 0x889C6CF8:", [hex(x) for x in find_bl_callers(0x889C6CF8)])
print("Check refs to 0x88330217:", [hex(x) for x in find_u32_refs(0x88330217)])
# Also check ALL 0x00000000 code-space gaps >= 128B in 0x000200..0x1A0000, 0x200000..0x3A0000, 0x400000..0x5A0000, 0x880000..0xA10000
print("Check zero runs inside 0x8833015C..0x88330460:", sum(1 for x in uimg[0x33015C:0x330460] if x == 0))
# Check actual callers of JioCinema (0x88105A62..0x88107000) or JioAdsPlay (0x8833015C..0x88330460)!
# Notice 0x8833015C is ONLY called by 0x883302B0 (inside JioAds WIN_TAB handler 0x88330216, which is ONLY opened by MMIAPI_PlayJioAds @ 0x88330146!).
# AND when we patch MMIAPI_PlayJioAds (0x88330146) -> movs r0, #0; bx lr, ALL of 0x8833015C..0x883303E8 (652 B) is 100% unreachable dead code inside ER_RO executable space!
# Even better: check 0x88105A62..0x88106800 (JioCinema entry) or 0x8811D770..0x8811E400 (JioTV) or 0x88330216..0x883303E8 + 0x88330580..0x883306E0!
# Let's verify ALL pointers into 0x8833015C..0x883303E8 across BOTH USER_IMG and KERNEL_IMG!
def check_range_refs(a, b):
    uhits = []
    for p in range(0x200, 0xA8D0A0, 4):
        v = struct.unpack_from("<I", uimg, p)[0]
        if a <= v < b:
            uhits.append((hex(0x88000000 + p), hex(v)))
    khits = []
    for p in range(0x200, len(kimg) - 4, 4):
        v = struct.unpack_from("<I", kimg, p)[0]
        if a <= v < b:
            khits.append((hex(p), hex(v)))
    return uhits, khits

print("Refs into 0x8833015C..0x883303EA:", check_range_refs(0x8833015C, 0x883303EA))
print("Refs into 0x88330216..0x883303EA:", check_range_refs(0x88330216, 0x883303EA))
print("Refs into 0x889C6D00..0x889C6F38:", check_range_refs(0x889C6D00, 0x889C6F38))
print("Refs into 0x889C7000..0x889C7600:", check_range_refs(0x889C7000, 0x889C7600))
