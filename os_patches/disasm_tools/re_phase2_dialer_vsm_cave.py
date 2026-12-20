import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp2.bin")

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

print("=== 1. KERNEL_IMG ENTRY & VSM MAPPING AROUND file+0x12CC68 ===")
# Check first 16 dwords at KERNEL_IMG 0x200
for off in range(0x200, 0x240, 4):
    print(f"  kimg+0x{off:04X}: 0x{struct.unpack_from('<I', kimg, off)[0]:08X}")
# Recall SECURE_BOOT_AUDIT.md: KERNEL_IMG base is 0x80A05E00 (file+0x200 = 0x80A06000) OR scatterloaded to 0x80000000!
# Let's check what literals sit near file+0x12CC68!
print("Strings around kimg+0x12CC00..0x12CD20:")
for m in re.finditer(rb"[ -~\n]{4,80}\x00", kimg[0x12CC00:0x12CD20]):
    print(f"  kimg+0x{0x12CC00+m.start():06X}: {m.group(0)[:-1]!r}")
# Disassemble kimg+0x12CA80..0x12CC68 with base 0x80A05E00!
print(disasm(kimg, 0x12CA80, 0x220, 0x80A05E00, thumb=True, img_for_lits=kimg, img_base_va=0x80A05E00))

print("\n=== 2. IDLE DIALER KEYSTROKE HANDLER (0x880EDDC0..0x880EDF84) ===")
print(disasm(uimg, 0x0EDDC0, 0x1C8, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

print("\n=== 3. MMIAPIDIAL_ParseIdle TAIL (0x8828ECE0..0x8828ED50) & 0x8826B9E0..0x8826BA20 ===")
print(disasm(uimg, 0x28ECE0, 0x70, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))
print("--- 0x8826B9E0..0x8826BA20 ---")
print(disasm(uimg, 0x26B9E0, 0x40, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

print("\n=== 4. TOAST ALERT POPUP EXAMPLE IN 0x88958E60..0x88958F10 ===")
print(disasm(uimg, 0x958E60, 0xB0, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

print("\n=== 5. SEARCH LARGE 0x00 / 0xFF GAPS AND DEAD JIOADS CODE CAVES IN USER_IMG ===")
# Check runs of 0x00 or 0xFF >= 512 bytes inside payload 0x200..0xA8D0A0
for byte_val in [0x00, 0xFF]:
    pat = bytes([byte_val]) * 512
    pos = 0x200
    gaps = []
    while True:
        idx = uimg.find(pat, pos, 0xA8D0A0)
        if idx == -1:
            break
        end = idx + 512
        while end < 0xA8D0A0 and uimg[end] == byte_val:
            end += 1
        gaps.append((idx, end, end - idx))
        pos = end
    print(f"Runs of 0x{byte_val:02X} >= 512B inside payload (count={len(gaps)}):",
          [(hex(0x88000000+a), hex(0x88000000+b), sz) for a,b,sz in gaps[:15]])

# Check JioAdsJplHttpClient.cxx code region! Find pointers to 0x889C4D10 ("JioAdsJplHttpClient.cxx") or adr near it!
jioads_cxx_off = uimg.find(b"JioAdsJplHttpClient.cxx")
print(f"JioAdsJplHttpClient.cxx string at VA 0x{0x88000000+jioads_cxx_off:08X}")
# Search for literal pointer to 0x88000000 + jioads_cxx_off or nearby strings
for s_pat in [b"JioAdsCore", b"JioAdsMngr", b"fetchAdFromServer", b"JIOADSLOG:"]:
    p = uimg.find(s_pat)
    if p != -1:
        va = 0x88000000 + p
        refs = [hex(0x88000000 + off) for off in range(0x200, 0xA8D0A0, 4) if struct.unpack_from("<I", uimg, off)[0] == va]
        print(f"  {s_pat!r} at 0x{va:08X}, direct aligned literal refs: {refs[:8]}")
