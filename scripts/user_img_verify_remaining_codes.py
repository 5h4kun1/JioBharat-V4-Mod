import struct
import os
import re
import subprocess

BACKUP_DIR = r"<BACKUP_DIR>\partitions"
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
USER_IMG = os.path.join(BACKUP_DIR, "13_user_img_ap_threadx.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()

def disasm_uimg(foff, size):
    va = 0x88000000 + foff
    tmp_bin = r"<REPO_ROOT>\user_img_analysis\_tmp_rem.bin"
    with open(tmp_bin, "wb") as f:
        f.write(uimg[foff:foff+size])
    res = subprocess.run([OBJDUMP, "-D", "-b", "binary", "-m", "arm", f"--adjust-vma=0x{va:08X}", "-Mforce-thumb", tmp_bin], capture_output=True, text=True)
    out = []
    for line in res.stdout.splitlines():
        m = re.search(r"@ \(0x([0-9a-fA-F]+)\)", line)
        note = ""
        if m:
            lva = int(m.group(1), 16)
            lfo = lva - 0x88000000
            if 0 <= lfo <= len(uimg) - 4:
                val = struct.unpack_from("<I", uimg, lfo)[0]
                note = f" ==> [0x{val:08X}]"
                if 0x88000200 <= val < 0x88A8D0A0:
                    so = val - 0x88000000
                    end = uimg.find(b"\x00", so, so+80)
                    if end != -1 and end > so and all(32 <= b < 127 for b in uimg[so:end]):
                        note += f' "{uimg[so:end].decode()}"'
        out.append(line + note)
    return "\n".join(out)

print("=== 1. Check 0x880E8036 (called at 0x8828EB3A) & 0x880E990E (called at 0x8828ED08) ===")
print(disasm_uimg(0x0E8036, 0x70))
print(disasm_uimg(0x0E990E, 0x70))
# Also check who references "####7777#" (0x0E8408) and "####8888#" (0x0E9C38) via ADR!
print("\n=== Disasm before 0x0E8408 (0x0E8000..0x0E8080 & 0x0E8280..0x0E8340) ===")
print(disasm_uimg(0x0E8000, 0x40))
print(disasm_uimg(0x0E98C0, 0x60))
# Search Thumb ADR instructions or nearby code in 0x0E7F00..0x0E8408 and 0x0E9800..0x0E9C38
for base, target, name in [(0x0E7F00, 0x0E8408, "####7777#"), (0x0E9800, 0x0E9C38, "####8888#")]:
    txt = disasm_uimg(base, target - base)
    for line in txt.splitlines():
        if f"{0x88000000+target:08x}" in line.lower() or "blx" in line or "adr" in line:
            if f"{0x88000000+target:08x}" in line.lower():
                print(f"  Hit {name} ADR: {line}")

print("\n=== 2. Check what the 8 #*8378*...# codes toggle (0x88958E66..0x88958EE0) ===")
print(disasm_uimg(0x958E66, 0x90))
# Print strings near 0x958E66..0x959100
for m in re.finditer(rb"[ -~]{5,100}\x00", uimg[0x958E00:0x959200]):
    print(f"  0x{0x958E00+m.start():06X}: {m.group(0)[:-1].decode('ascii','ignore')}")

print("\n=== 3. Check *#*#0574#*#* Handler (0x88433804..0x88434100) Sub-windows & Strings ===")
for m in re.finditer(rb"[ -~]{5,100}\x00", uimg[0x433800:0x434650]):
    s = m.group(0)[:-1].decode("ascii", "ignore")
    if sum(c.isalpha() for c in s) >= 4:
        print(f"  inline 0x{0x433800+m.start():06X}: {s}")
for off in range(0x433800, 0x434650, 4):
    w = struct.unpack_from("<I", uimg, off)[0]
    if 0x88000200 <= w < 0x88A8D0A0:
        fo = w - 0x88000000
        # Check if WIN_TAB
        tag = struct.unpack_from("<I", uimg, fo)[0]
        if tag == 0x0000F001:
            wf, _, wid = struct.unpack_from("<3I", uimg, fo+4)
            print(f"  0x{off:06X} -> WIN_TAB 0x{w:08X} (WIN_ID=0x{wid:08X}, WIN_FUNC=0x{wf:08X})")
        else:
            end = uimg.find(b"\x00", fo, fo+100)
            if end != -1 and end > fo and all(32 <= b < 127 for b in uimg[fo:end]):
                print(f"  0x{off:06X} -> STR 0x{w:08X}: {uimg[fo:end].decode()}")

print("\n=== 4. Check where mode_flag (0x05 vs 0x0B) is used by searching callers of 0x88434974 ===")
# Search Thumb BL to 0x88434974 across USER_IMG!
# Or search who calls 0x8828EAC6!
for fn_va, name in [(0x88434974, "MMIAPIENG_ParseMenuCode"), (0x88434848, "ParseLangCode"), (0x8828EAC6, "MMIAPIDIAL_ParseIdle")]:
    # Scan all 4-byte Thumb BL instructions
    hits = []
    for off in range(0x200, 0xA8D0A0 - 4, 2):
        hw1, hw2 = struct.unpack_from("<2H", uimg, off)
        if (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0xD000:
            s = (hw1 >> 10) & 1
            imm10 = hw1 & 0x3FF
            j1 = (hw2 >> 13) & 1
            j2 = (hw2 >> 11) & 1
            imm11 = hw2 & 0x7FF
            i1 = ~(j1 ^ s) & 1
            i2 = ~(j2 ^ s) & 1
            imm32 = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
            if s:
                imm32 |= ~0x1FFFFFF
            target = (0x88000000 + off + 4 + imm32) & 0xFFFFFFFF
            if target == fn_va:
                hits.append(off)
    print(f"  Callers of {name} (0x{fn_va:08X}): {[hex(0x88000000+h) for h in hits]}")
for h in [0x26b400]: # we'll also disasm around any other caller of 0x88434974!
    pass
