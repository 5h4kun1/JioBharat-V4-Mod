import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp16.bin")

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

print("=== 1. CHECK REAL BACKLIGHT BRIGHTNESS & TIMEOUT CALLS IN 0x880E8400..0x880E84C0 & 0x884DBxxx ===")
# Search for NV/backlight helpers! Look at `0x88958E66` which calls `0x882E5384` (NV write 0xB0003!).
# What are the NV items in module 0x0B?
# Let's check 0x882DFC80..0x882DFD00 and `0x8813FF58` / `0x881BBExx` (MMISET_SET_BACKLIGHT_WIN_ID)
# Search for literal `0x884DB`? No, search for `BL` to `LCD_SetBackLight` or check `0x881B8410` (menu table!)
print("--- 0x88310EC0..0x88310F60 (called by Brightness win!) ---")
print(disasm(0x88310EC0, 0x80))
print("--- 0x883110A8..0x88311100 ---")
print(disasm(0x883110A8, 0x58))

# Find the exact function that handles "Screen brightness" (0x40000F82) and "Backlight" (0x40000F83)
# Look in `0x883A44E0..0x883A4560` — those are `WIN_TAB`s! Check 0x8845F9ED (Backlight) and 0x8845FBCD (Brightness)!
# Actually in 0x8845FBCC, pressing OK on 0x000B00DD -> 0x883A4534! What is at 0x8845FC5A..0x8845FC9C?
print("--- 0x8845FC5A..0x8845FC9C ---")
print(disasm(0x8845FC5A, 0x42))

print("\n=== 2. FIND EXACT RAM ADDRESS FOR LCD BACKLIGHT LEVEL & TIMEOUT (0x884D9800..0x884D9A00) ===")
print(disasm(0x884D9800, 0xA0))

print("\n=== 3. VERIFY SFS_CreateFile / SFS_ReadFile / SFS_WriteFile / SFS_CloseFile VENEERS ===")
# Check 0x889C6D00..0x889C6F38 (568 bytes) — AND check JioAdsPlay.c 0x8833015C..0x883303E8 (652 bytes)
# WAIT! Also check 0x889C6000..0x889C6C80 (JioAdsJplHttpClient) and 0x88953EE8 (SetGPRSDetach)!
# Let's check exact byte size of EVERY unused JioAds function!
# Actually, why did `0x8833015C..0x883303EA` have BLs from `0x886400a6..0x8883334a`? Because 0x88600000..0x8887FFFF is UI RESOURCE/BITMAP DATA, NOT CODE!
# False positives in bitmap/GZIP data! Let's filter BL scan to ACTUAL CODE groups (0x000200..0x1B6000, 0x200000..0x3A0000, 0x400000..0x5A0000, 0x880000..0xA16000)!
CODE_RANGES = [(0x000200, 0x1B6000), (0x200000, 0x3A0000), (0x400000, 0x5A0000), (0x880000, 0xA16000)]

def find_code_bl_into(lo_va, hi_va):
    lo = lo_va - 0x88000000
    hi = hi_va - 0x88000000
    hits = []
    for r0, r1 in CODE_RANGES:
        for off in range(r0, r1 - 4, 2):
            if lo <= off < hi:
                continue
            hw1 = uimg[off] | (uimg[off+1] << 8)
            if (hw1 & 0xF800) != 0xF000:
                continue
            hw2 = uimg[off+2] | (uimg[off+3] << 8)
            if (hw2 & 0xD000) not in (0xD000, 0xC000, 0x9000):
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
            dest = off + 4 + imm25
            if lo <= dest < hi:
                hits.append((hex(0x88000000 + off), hex(0x88000000 + dest)))
    return hits

print("Real CODE BL/BW into 0x8833015C..0x883303EA (JioAdsPlay!):", find_code_bl_into(0x8833015C, 0x883303EA))
print("Real CODE BL/BW into 0x889C6CF8..0x889C76CE (JioAdsJplHttpClient!):", find_code_bl_into(0x889C6CF8, 0x889C76CE))
print("Real CODE BL/BW into 0x889C5000..0x889C6C90:", len(find_code_bl_into(0x889C5000, 0x889C6C90)))
print("Real CODE BL/BW into 0x883BFEA8..0x883C067C (2KB zero gap):", find_code_bl_into(0x883BFEA8, 0x883C067C))

print("\n=== 4. CHECK 0x889C6D00..0x889C6F38 & 0x8833015C..0x883303EA & 0x882DF8F6 CALLERS ===")
print("CODE callers of 0x882DF8F6 (MMIPUB_OpenAlertWinByTextPtr):", find_code_bl_into(0x882DF8F6, 0x882DF8F8)[:6])
print("CODE callers of 0x889C6C90 (getConfigReqUri):", find_code_bl_into(0x889C6C90, 0x889C6C92))
print("CODE callers of 0x889C6CF8:", find_code_bl_into(0x889C6CF8, 0x889C6CFA))

print("\n=== 5. INSPECT 0x880461xx..0x880Dxxxx OR 0x884AE300..0x884AE690 (JioTracker) & 0x88958E90..0x88958EC0 (NV) ===")
# Check 0x889C5800..0x889C5880? No, check where MMIAPIFMM_CreateFile is called!
# Remember `0x880E84F4` is inside `MMISET_CleanUserData`! Look at `0x880E8050..0x880E8090`? No, check `MMIAPIFMM` callers:
for nm, s in [("SFS_CreateFile", b"SFS_CreateFile"), ("MMIAPIFMM_OpenFile", b"MMIAPIFMM_OpenFile")]:
    p = uimg.find(s, 0, 0xA8D0A0)
    print(f"  {nm}: {hex(0x88000000+p) if p!=-1 else None}")

# Check safe NV item 0x000B0006..0x000B0008 (auto-call debug flags!) or SFS `D:\@rjio_pal` or `C:\afs_cfg.bin`!
# Even better: check `EFS_NvitemRead` (0x8894BCB8) and `EFS_NvitemWrite` (0x8894BD9C) - what NV IDs exist?
# Wait: `0x000B0003`..`0x000B0008` — remember `0x882E5384` writes `0x000B0003` (1 byte)!
# Check `0x000B0003` (64-byte? no, 1 byte) and `0x000B0008` (1 byte) AND `0x000B0006`/`0x000B0007`!
# Check ALL 1-byte NV items in module 0x0B or check SFS_CreateFile/WriteFile/ReadFile/CloseFile in `0x880DBxxx`!
print("\n=== 6. CHECK ALL FUNCTIONS IN 0x880DB100..0x880DB600 REFERENCED BY JioAdsPlay / MMIPUB ===")
# Remember 0x880DB590 = SCI_TraceLow, 0x880DB5E0 = memset, 0x880DB5C0 = memcpy, 0x880DB5D0 = strlen, 0x880DB5A0 = strncmp
# Check 0x880DB4D0 (called by NV read) & 0x880DB178 (called by NV write) & 0x880DB5B8 (wstrcmp/strcmp)
print("Disasm 0x880DB590..0x880DB5F0 (ARM veneers):")
cmd = [OBJDUMP, "-D", "-b", "binary", "-m", "arm", "--adjust-vma=0x880DB590", TMP_BIN]
with open(TMP_BIN, "wb") as f:
    f.write(uimg[0x0DB590:0x0DB5F0])
out = subprocess.check_output(cmd, text=True, errors="replace")
print("\n".join(ln for ln in out.splitlines() if re.match(r"^\s*880db", ln)))
