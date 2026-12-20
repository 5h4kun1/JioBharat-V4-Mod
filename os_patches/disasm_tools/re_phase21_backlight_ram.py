import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp21.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(KERNEL_IMG, "rb") as f:
    kimg = f.read()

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

def find_u32_refs(buf, base_va, val):
    pk = struct.pack("<I", val)
    return [base_va + m.start() for m in re.finditer(re.escape(pk), buf) if (m.start() & 3) == 0]

print("=== 1. CHECK `0x884DBA5A` (MMIAPISET_GetCurrentContrast! NV 0x000B000C, default 5!) & CALLERS ===")
def find_bl(target_va):
    t_off = (target_va & ~1) - 0x88000000
    hits = []
    for r0, r1 in [(0x000200, 0x1B6000), (0x200000, 0x3A0000), (0x400000, 0x5A0000), (0x880000, 0xA16000)]:
        for off in range(r0, r1 - 4, 2):
            hw1 = uimg[off] | (uimg[off+1] << 8)
            if (hw1 & 0xF800) != 0xF000: continue
            hw2 = uimg[off+2] | (uimg[off+3] << 8)
            if (hw2 & 0xD000) not in (0xD000, 0xC000): continue
            S = (hw1 >> 10) & 1; imm10 = hw1 & 0x3FF; J1 = (hw2 >> 13) & 1; J2 = (hw2 >> 11) & 1; imm11 = hw2 & 0x7FF
            I1 = (~(J1 ^ S)) & 1; I2 = (~(J2 ^ S)) & 1
            imm25 = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
            if S: imm25 -= (1 << 25)
            if off + 4 + imm25 == t_off:
                hits.append(0x88000000 + off)
    return hits

print("Callers of 0x884DBA5A (GetCurrentContrast):", [hex(x) for x in find_bl(0x884DBA5A)])
print("Callers of 0x884DBA7E (SetCurrentContrast?):", [hex(x) for x in find_bl(0x884DBA7E)])
# Disasm 0x884DBA44 -> ALREADY HAVE: MMIAPISET_SetBacklightInfo(MMISET_BACKLIGHT_SET_T *ptr)
#   NV 0x000B0025 = struct { u32 time_ms; u32 is_always_on; } stored in [0x8170A71C + 28]!
# Disasm `0x884DBA7E` — writes NV 0x000B000C from `0x8170A71C`!
# Look at a caller of `0x884DBA5A` to see the exact brightness setter (`MMIAPISET_SetCurrentContrast` / `LCD_SetBackLightBrightness`)!
for c in find_bl(0x884DBA5A)[:2]:
    print(f"--- Caller of 0x884DBA5A @ 0x{c:08X} ---")
    print(disasm(c - 0x20, 0x50))

print("\n=== 2. FIND EXACT `SetLcdBrightness` & `MMISET_SET_BACKLIGHT_TIME` & `MMIAPIDP_SetContrast` ===")
print("--- 0x88466CD8..0x88466D20 ---")
print(disasm(0x88466CD8, 0x48))
# Find 0x884DB900..0x884DB950: no, search for `0x880DA..` ARM veneer for `LCD_SetBackLightBrightness` or `MMIAPISET_SetContrast` near `0x88471010`!
print("--- 0x884DB984 callers: 0x8847CC62 ---")
print(disasm(0x8847CC50, 0x40))

print("\n=== 3. CHECK `0x8171B900` & `0x81722A14` FOR ZERO COLLISIONS IN BOTH USER_IMG & KERNEL_IMG ===")
for cand in [0x8171B900, 0x81722A14, 0x81722BE8]:
    hits = []
    for buf_name, buf, bva in [("uimg", uimg[:0xA8D0A0], 0x88000000), ("kimg", kimg, 0)]:
        for off in range(0x200, len(buf) - 4, 4):
            v = struct.unpack_from("<I", buf, off)[0]
            if cand - 0x40 <= v < cand + 0x40:
                hits.append((buf_name, hex(bva + off), hex(v)))
    print(f"  RAM 0x{cand:08X} neighborhood [cand-0x40, cand+0x40): {hits[:10]}")

print("\n=== 4. CHECK DEAD `0x889C6D00..0x889C6F38` (568 B) + `0x8833015C..0x883303C4` (616 B) + `0x889C56E0..0x889C58E0` ===")
# Wait! Earlier we checked `0x889C6D00..0x889C6F38` (568 B) = 0 ext BL, 0 ext ptr!
# Check `0x889C6CF8..0x889C6F38` (576 B)!
# Check `0x8833015C..0x883303C4` (616 B) = 0 real ext BL, only dead JioAds WIN_TAB ptr `0x883C1E20 -> 0x88330217`!
# Check `0x883303F0..0x88330580` (400 B) = pure dead JioAdsPlay string literals (only used by dead 0x8833015C..0x883303C4)!
# Let's double check if ANY code outside 0x88330146..0x88330580 references 0x883303F0..0x88330580!
# Check 0x88330460 ("JioAdsPlay.c") is referenced at 0x8833013A — so start string/data cave at 0x883304E0 (only referenced by stubbed 0x8833014A)!
# Check `0x8833015C..0x883303C4` (616 B) + `0x889C6CF8..0x889C6F38` (576 B) + `0x883304E0..0x88330588` (168 B) = 1,360 B!
# Also check if `0x889C6F3D..0x889C6F72` (54 B of zeroed jpl.json string) can just be left zeroed!
print("Cave 1: 0x8833015C..0x883303C4 (616 B) — dead JioAdsPlay body!")
print("Cave 2: 0x889C6CF8..0x889C6F38 (576 B) — dead JioAdsJplHttpClient body!")
print("Cave 3: 0x883304E0..0x88330588 (168 B) — dead JioAdsPlay string pool!")

# 5. Double-check `0x884DB906` / `0x884DC480`? Let's check what `0x884DB900` is & check `MMIAPISET_SetBacklightInfo` + `MMIAPISET_SetCurrentContrast`!
print("\n=== 5. CHECK `0x884DC480` & `0x8847CC50` & `0x884D9900` (SET BRIGHTNESS) ===")
print(disasm(0x884DC480, 0x38))
print("--- 0x880E801A (keypad backlight time getter) ---")
print(disasm(0x880E801A, 0x20))
# Check 0x88471D20 (caller of 0x880E801A)
print("--- 0x88471D10..0x88471D40 ---")
print(disasm(0x88471D10, 0x30))
# Check `0x8847CC62` (already queued above) — also check `0x884DE600`? Search for `GPIO_SetLCDBackLight` or `MMIDEFAULT_SetLCDBacklightBrightness`!
# Look at `0x88101342` -> `0x880DB528` (SCI_Sleep), check `0x884D97EC` -> `0x880DB120`.
