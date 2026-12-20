import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp15.bin")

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

print("=== 1. BRIGHTNESS WINDOW (0x88310FEC) & BACKLIGHT HANDLER (0x8845FA80..0x8845FB80) ===")
print("--- 0x88310FEC..0x883110B0 (Brightness!) ---")
print(disasm(0x88310FEC, 0xC4))
print("--- 0x8845FA80..0x8845FB10 (Backlight!) ---")
print(disasm(0x8845FA80, 0x90))

print("\n=== 2. CHECK 0x8833015C..0x883303EC CODE CAVE & 0x889C6C90..0x889C76D0 DEAD JIOADS ===")
print("Total size of JioAdsPlay body (0x8833015C..0x883303EA):", 0x883303EA - 0x8833015C, "bytes")
# Check ALL references to 0x889C7000..0x889C76D0 or 0x889C6C90..0x889C6F38 (already found [], [])
# Check ALL BL callers into 0x889C6CF8..0x889C76CE (outside self!)
def find_bl_into_range(lo_va, hi_va):
    lo = lo_va - 0x88000000
    hi = hi_va - 0x88000000
    hits = []
    for off in range(0x200, 0xA8D0A0 - 4, 2):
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

print("External BL/BW into 0x889C6D00..0x889C6F38:", find_bl_into_range(0x889C6D00, 0x889C6F38))
print("External BL/BW into 0x889C7000..0x889C76D0:", find_bl_into_range(0x889C7000, 0x889C76D0))
print("External BL/BW into 0x8833015C..0x883303EA:", find_bl_into_range(0x8833015C, 0x883303EA))
print("External BL/BW into 0x88105A98..0x88106A00 (JioCinema):", find_bl_into_range(0x88105A98, 0x88106A00)[:10])

print("\n=== 3. CHECK SAFE PERSISTENCE: UNUSED SFS APIs & FREE NV ITEMS ===")
# Look at 0x883A1768 (NV item length table for 0xC350..0xC36B? Wait: 0xC300+0x50 = 0xC350!)
nv_tbl_off = 0x3A1768
print("NV len table @ 0x883A1768 (28 uint16):", list(struct.unpack_from("<28H", uimg, nv_tbl_off)))
# Also check 0x8894BD9C (EFS_NvitemWrite) callers writing small 1..4 byte flags — e.g. 0x000B0006..0x000B0008!
# Actually SFS_CreateFile / MMIAPIFMM_CreateFile is super clean! Let's find SFS_CreateFile/WriteFile/ReadFile/CloseFile veneers!
# Look at 0x880E8531 ('MMIAPIFMM_CreateFile file_handle:%x') — let's disasm around its ADR!
p_cf = uimg.find(b"MMIAPIFMM_CreateFile file_handle", 0, 0xA8D0A0)
print(f"MMIAPIFMM_CreateFile str @ 0x{0x88000000+p_cf:08X}")
for off in range(max(0x200, p_cf - 0x400), p_cf, 2):
    hw = struct.unpack_from("<H", uimg, off)[0]
    if 0xA000 <= hw <= 0xA7FF:
        if ((0x88000000 + off + 4) & ~3) + ((hw & 0xFF) << 2) == 0x88000000 + p_cf:
            print(f"  ADR at 0x{0x88000000+off:08X}")
print("--- Disasm 0x880E84C0..0x880E8530 ---")
print(disasm(0x880E84C0, 0x70))

# Also check if 0x880DB5D0 (strlen), 0x880DB5A0 (strncmp), 0x880DB5E0 (memset), 0x880DB5C0 (memcpy), 0x880DB590 (printf) are exact!
print("\n=== 4. CHECK 0x882DFD9A (OpenAlertSuccessWin) & 0x882DFDF0 & CUSTOM UTF-16LE ALERT ===")
# Check `0x882DFD9A` calls `0x882DFB26(0, text_id, 0, 0, 0, 0, 1, 0x400000F4)`!
# And `0x882DF8F6` takes `MMI_STRING_T*`! Let's check exact struct MMI_STRING_T layout at `0x882DF900..0x882DFB60`:
# Look at 0x882DFA90 (MMIPUB_OpenAlertWinByTextId):
#   stack args: [sp+0]=0x400000F3-0xE5 (wait time), r2=&str1, r3=&str2!
#   Notice MMIPUB_OpenAlertWinByTextId calls 0x882DF8F6(win_id_ptr, text_id, &str1, &str2, ...)!
# Let's check a caller of 0x882DF8F6 (MMIPUB_OpenAlertWinByTextPtr)!
print("BL callers of 0x882DF8F6:", [hex(x) for x in find_bl_into_range(0x882DF8F6, 0x882DF8F8)[:6]])
print("BL callers of 0x882DFB26:", [hex(x) for x in find_bl_into_range(0x882DFB26, 0x882DFB28)[:6]])
print("BL callers of 0x882DFD9A:", [hex(x) for x in find_bl_into_range(0x882DFD9A, 0x882DFD9C)[:6]])
print("BL callers of 0x882DFD12:", [hex(x) for x in find_bl_into_range(0x882DFD12, 0x882DFD14)[:6]])
print("BL callers of 0x882DFE10:", [hex(x) for x in find_bl_into_range(0x882DFE10, 0x882DFE12)[:6]])
