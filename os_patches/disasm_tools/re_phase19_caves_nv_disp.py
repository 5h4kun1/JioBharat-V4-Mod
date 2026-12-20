import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp19.bin")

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

# 1. Check 0x8833015C..0x883303C4 (JioAdsPlay body): 616 bytes!
# Wait: Earlier we verified 0x8833015C has only 1 caller (0x883302B0 inside itself!), and 0x88330216 is only in WIN_TAB 0x883C1E20 (opened ONLY by MMIAPI_PlayJioAds!).
# AND check 0x88330590..0x883306E0 (JioAds CTA click handler!)
# AND check `0x889C6C90..0x889C6F38` (680 B — getConfigReqUri + fetchAdInt start) — wait, check ALL callers of `0x889C6CF8..0x889C76CE`!
# WAIT A SECOND! Look at the 6,144-byte **exact JioAdsPlay/JioAdsMngr/JioAdsJplHttpClient** region OR **JioCinema/JioTV** region!
# Wait: let's check `0x889C6CF8`..`0x889C6F38` (576 B) + `0x8833015C`..`0x883303C4` (616 B) = 1,192 B!
# EVEN BETTER: Find a SINGLE contiguous >= 3,000 B region of dead JioAds / JioCinema / JioTV code inside ER_RO Group 0, 1, 2, or 3 with ZERO external callers!
def find_dead_jio_block(start_va, end_va):
    lo = start_va - 0x88000000
    hi = end_va - 0x88000000
    # Scan all code ranges for BL/BW into [lo, hi)
    ext_bls = []
    for r0, r1 in [(0x000200, 0x1B6000), (0x200000, 0x3A0000), (0x400000, 0x5A0000), (0x880000, 0xA16000)]:
        for off in range(r0, r1 - 4, 2):
            if lo <= off < hi:
                continue
            hw1 = uimg[off] | (uimg[off+1] << 8)
            if (hw1 & 0xF800) != 0xF000: continue
            hw2 = uimg[off+2] | (uimg[off+3] << 8)
            if (hw2 & 0xD000) not in (0xD000, 0xC000, 0x9000): continue
            S = (hw1 >> 10) & 1; imm10 = hw1 & 0x3FF; J1 = (hw2 >> 13) & 1; J2 = (hw2 >> 11) & 1; imm11 = hw2 & 0x7FF
            I1 = (~(J1 ^ S)) & 1; I2 = (~(J2 ^ S)) & 1
            imm25 = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
            if S: imm25 -= (1 << 25)
            dest = off + 4 + imm25
            if lo <= dest < hi:
                ext_bls.append((hex(0x88000000 + off), hex(0x88000000 + dest)))
    # Also scan aligned u32 pointers in USER_IMG (code+constdata)
    ext_ptrs = []
    for p in range(0x200, 0xA8D0A0, 4):
        if lo <= p < hi:
            continue
        v = struct.unpack_from("<I", uimg, p)[0]
        if start_va <= v < end_va:
            ext_ptrs.append((hex(0x88000000 + p), hex(v)))
    return ext_bls, ext_ptrs

print("=== 1. VERIFY CONTIGUOUS DEAD JIOADS CODE CAVES ===")
for label, a, b in [
    ("JioAdsPlay body", 0x8833015C, 0x883303C4),
    ("JioAdsJpl getCfg+part", 0x889C6D00, 0x889C6F38),
    ("JioAdsJpl huge block", 0x889C6C90, 0x889C76CE),
    ("JioAdsJpl block 2", 0x889C5000, 0x889C58E0),
    ("JioAdsJpl block 3", 0x889C7050, 0x889C73A0),
    ("JioCinema win handler", 0x88105AA0, 0x88105BC0),
]:
    eb, ep = find_dead_jio_block(a, b)
    print(f"  {label:24s} 0x{a:08X}..0x{b:08X} ({b-a:4d} B): ext_bl={len(eb)} {eb[:3]}, ext_ptr={len(ep)} {ep[:3]}")

print("\n=== 2. FIND EXACT BRIGHTNESS / BACKLIGHT SETTERS (0x884DB910..0x884DB984 & 0x8845F744 & 0x88471010) ===")
print("--- 0x884DB900..0x884DB970 (MMISET SetBacklightTime / SetLcdBrightness!) ---")
print(disasm(0x884DB900, 0x70))
print("--- 0x88466B80..0x88466BC0 (caller of 0x884DB984) ---")
print(disasm(0x88466B80, 0x40))

# Search for `MMIDEFAULT_SetLcdBackLight` / `GPIO_SetLCDBackLight` / `LCD_SetBackLightBrightness` using `0x884D9800` neighbors!
print("--- 0x884DB500..0x884DB5C0 (mmiset_display.c setters!) ---")
print(disasm(0x884DB5A0, 0x38))

print("\n=== 3. FIND ACTUAL SCREEN BRIGHTNESS (`0x000B000A`?) & BLUETOOTH OFF (`MMIAPIBT_Close` / `BT_Stop`) ===")
# Look at `0x88466B92` and `0x88471010` — and look for `SetContrast` / `SetBrightness` in `0x884DB500..0x884DB620`
# Also look at `0x880E8320..0x880E8350` (caller of 0x884DB61C — remember 0x880E8338 is in `MMISET_CleanUserData` / `ResetDisplaySettings`!)
print("--- 0x880E8310..0x880E8360 (Reset display settings — shows ALL display defaults!) ---")
print(disasm(0x880E8310, 0x50))

print("\n=== 4. CHECK `0x8851BF76`..`0x8851C000` & `0x88330000`..`0x88330150` ===")
# Check if `0x8851C014` (`MMIUSBSHARE_ConnectPDP`) sets `g_mobile_data_off`? No, WE write ToggleInternetSharing_696!
# Check exact `MMIAPIFMM_CreateFile` or `EFS_NvitemRead` / `EFS_NvitemWrite`:
# Check 0x884DB5AE (called by 0x884DB640!) and 0x880DB4D0 (ARM veneer called by EFS_NvitemRead)
print("--- 0x884DB5AE..0x884DB600 ---")
print(disasm(0x884DB5AE, 0x52))

print("\n=== 5. CHECK `0x8832FF20` (`id=0xA5`) & `0x8832FA4B` (TO CONFIRM WHAT `id=0xA5` IS!) ===")
print(uimg[0x32FA40:0x32FB00])
for m in re.finditer(rb"[ -~]{6,50}", uimg[0x32FC00:0x330050]):
    print(f"  0x{0x8832FC00+m.start():08X}: {m.group(0).decode('ascii', 'ignore')}")
# And check 0x885C85F4 (WIN_TAB opened by 0x8832FF20!)
print("0x885C85F4 WIN_TAB:", [hex(x) for x in struct.unpack_from("<8I", uimg, 0x5C85F4)])

print("\n=== 6. CHECK UNUSED `0x880E8xxx` OR `0x88958E90..0x88958EC0` FOR 4-BYTE PERSISTENT FLAGS ===")
# Check ALL callers of 0x882E5384 (NV 0x000B0003) and 0x88958E94..0x88958EB6 (NV 0x000B0006..0x000B0008)!
# Actually: check what `0x883A1768` NV items are! Wait: `0x000B0006`, `0x000B0007`, `0x000B0008` are only used by `#*8378*...*1#` lab test codes!
# Let's check `0x8894BD9C` (MMINV_Write): it takes (item_id, buf_ptr)!
# Wait: look at `0x8894BDBC`: `sub.w r0, r4, #0xC300; subs r0, #0x50` -> checks range `0xC350..0xC36B` OR falls through to `0x8894C040`!
# Let's disasm `0x8894C040..0x8894C0F0` to see how `0x000B0006`..`0x000B0008` (module 0x0B!) work in `MMINV_Write`!
print("--- 0x8894C040..0x8894C090 (MMINV_Write module NV handler!) ---")
print(disasm(0x8894C040, 0x50))
