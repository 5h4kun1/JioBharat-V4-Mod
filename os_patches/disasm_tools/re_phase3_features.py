import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp3.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(KERNEL_IMG, "rb") as f:
    kimg = f.read()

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

print("=== 1. KERNEL_IMG VSM / MMU MAPPING OF 0x88000000 ===")
for pat in [b"VSM", b"vsm_", b"vm_dp", b"MMU", b"user_img", b"0x88000000"]:
    hits = [m.start() for m in re.finditer(re.escape(pat), kimg)]
    print(f"  kimg string {pat!r}: {len(hits)} hits, first 5: {[hex(x) for x in hits[:5]]}")

pk88 = struct.pack("<I", 0x88000000)
pos = 0
hits88 = []
while True:
    idx = kimg.find(pk88, pos)
    if idx == -1:
        break
    if (idx & 3) == 0:
        hits88.append(idx)
    pos = idx + 1
print(f"Aligned 0x88000000 in KERNEL_IMG ({len(hits88)}): {[hex(x) for x in hits88[:15]]}")
# Inspect context of first few code-region literal pools with 0x88000000
for h in hits88[:4]:
    dwords = [hex(struct.unpack_from("<I", kimg, h + k*4)[0]) for k in range(-2, 6) if 0 <= h+k*4 <= len(kimg)-4]
    print(f"  Around kimg+0x{h:06X} (VA 0x{0x80A05E00+h:08X}): {dwords}")
if hits88:
    h0 = hits88[0]
    print(disasm(kimg, max(0x200, h0 - 0x100), 0x120, 0x80A05E00, thumb=True, img_for_lits=kimg, img_base_va=0x80A05E00))

print("\n=== 2. ALL CALLERS OF MMIAPIDIAL_ParseIdle (0x8828EAC6) & 0x880EDF26 ===")
c_parse = find_bl_callers(uimg, 0x88000000, 0x8828EAC6, 0xA8D0A0)
c_edf26 = find_bl_callers(uimg, 0x88000000, 0x880EDF26, 0xA8D0A0)
print("BL callers of 0x8828EAC6:", [hex(x) for x in c_parse])
print("BL callers of 0x880EDF26:", [hex(x) for x in c_edf26])
for caller in c_parse:
    if caller != 0x880EDF6E:
        print(f"--- Caller 0x{caller:08X} ---")
        print(disasm(uimg, (caller - 0x88000000) - 0x50, 0x80, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))
for caller in c_edf26[:3]:
    print(f"--- Caller of 0x880EDF26 at 0x{caller:08X} ---")
    print(disasm(uimg, (caller - 0x88000000) - 0x60, 0x90, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

print("\n=== 3. MMIPUB ALERT POPUP FUNCTIONS AROUND 0x882DFC40..0x882DFE40 ===")
print(disasm(uimg, 0x2DFC40, 0x200, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

print("\n=== 4. MAIN MENU DISASSEMBLY (0x8813FD00..0x88140300) & SOURCE REFS ===")
for pat in [b"mmi_mainmenu", b"mainmenu_"]:
    for m in re.finditer(rb"[A-Za-z0-9_/\\.-]*" + pat + rb"[A-Za-z0-9_/\\.-]*\x00", uimg[:0xA8D0A0]):
        print(f"  0x{0x88000000+m.start():08X}: {m.group(0)[:-1].decode('ascii', 'ignore')}")
print(disasm(uimg, 0x13FD80, 0x380, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

print("\n=== 5. JIOADS BSS (0x81722C04) & CODE REGION (0x88330000..0x88330600) XREFS ===")
for addr in range(0x81722BF0, 0x81722C40, 4):
    pk = struct.pack("<I", addr)
    urefs = [hex(0x88000000 + m.start()) for m in re.finditer(re.escape(pk), uimg[:0xA8D0A0]) if (m.start() & 3) == 0]
    krefs = [hex(m.start()) for m in re.finditer(re.escape(pk), kimg) if (m.start() & 3) == 0]
    if urefs or krefs:
        print(f"  RAM 0x{addr:08X} -> USER_IMG refs: {urefs}, KERNEL_IMG refs: {krefs}")

# Check ALL BL callers and pointer references into 0x88330080..0x88330600 (JioAdsPlay.c)!
for off in range(0x330080, 0x330600, 2):
    hw = struct.unpack_from("<H", uimg, off)[0]
    if (hw & 0xFF00) == 0xB500 or hw == 0xE92D:
        va = 0x88000000 + off
        bls = find_bl_callers(uimg, 0x88000000, va, 0xA8D0A0)
        ptrs = [hex(0x88000000 + p) for p in range(0x200, 0xA8D0A0, 4) if struct.unpack_from("<I", uimg, p)[0] == va + 1]
        kptrs = [hex(p) for p in range(0x200, len(kimg)-4, 4) if struct.unpack_from("<I", kimg, p)[0] == va + 1]
        print(f"  JioAdsPlay fn 0x{va:08X}: BLs={[hex(x) for x in bls]}, uimg_ptrs={ptrs}, kimg_ptrs={kptrs}")
