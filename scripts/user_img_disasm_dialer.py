import struct
import os
import re
import subprocess

BACKUP_DIR = r"<BACKUP_DIR>\partitions"
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
USER_IMG = os.path.join(BACKUP_DIR, "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(BACKUP_DIR, "12_kernel_img_cp_modem.bin")
BOOT1 = os.path.join(BACKUP_DIR, "01_boot1_2ndbl.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()

def disasm_uimg(foff, size, thumb=True):
    va = 0x88000000 + foff
    tmp_bin = r"<REPO_ROOT>\user_img_analysis\_tmp_dialer.bin"
    with open(tmp_bin, "wb") as f:
        f.write(uimg[foff:foff+size])
    cmd = [OBJDUMP, "-D", "-b", "binary", "-m", "arm", f"--adjust-vma=0x{va:08X}"]
    if thumb:
        cmd.append("-Mforce-thumb")
    res = subprocess.run(cmd + [tmp_bin], capture_output=True, text=True)
    # Annotate literal loads [pc, #imm] -> value and target string if inside USER_IMG!
    out_lines = []
    for line in res.stdout.splitlines():
        m = re.search(r"; \(0x([0-9a-fA-F]+)\)|@ \(0x([0-9a-fA-F]+)\)", line)
        note = ""
        if m:
            lit_va = int(m.group(1) or m.group(2), 16)
            lit_foff = lit_va - 0x88000000
            if 0 <= lit_foff <= len(uimg) - 4:
                val = struct.unpack_from("<I", uimg, lit_foff)[0]
                note = f"  ==> [0x{val:08X}]"
                if 0x88000200 <= val < 0x88A8D0A0:
                    s_off = val - 0x88000000
                    end = uimg.find(b"\x00", s_off, s_off + 96)
                    if end != -1 and end > s_off:
                        raw = uimg[s_off:end]
                        if all(32 <= b < 127 for b in raw):
                            note += f' STR="{raw.decode()}"'
        out_lines.append(line + note)
    return "\n".join(out_lines)

# Quick check of KERNEL_IMG strings for "userimg" / "demand" / "0x88000000" / "ThreadX" / "Express Logic"
with open(KERNEL_IMG, "rb") as f:
    kimg = f.read()
print("=== Quick KERNEL_IMG Architecture Cross-Check (Read-Only) ===")
for pat in [b"Express Logic", b"ThreadX", b"user_img", b"userimg", b"USER_IMG", b"vm_dp", b"demand"]:
    idx = kimg.find(pat)
    if idx != -1:
        end = kimg.find(b"\x00", idx, idx+100)
        s = kimg[max(0, idx-16): (end if end!=-1 else idx+64)]
        print(f"  Found {pat!r} in KERNEL_IMG at file+0x{idx:06X}: {s!r}")

# Check if 0x88000000 or 0x88000200 appears in KERNEL_IMG!
for val in [0x88000000, 0x88000200]:
    pk = struct.pack("<I", val)
    cnt = kimg.count(pk)
    first = kimg.find(pk)
    print(f"  Value 0x{val:08X} in KERNEL_IMG: {cnt} occurrences (first at file+0x{first:06X})")

# Also check what is at the start of USER_IMG or if KERNEL_IMG has a jump/header table pointing into 0x88xxxxxx!
k_ptrs_to_88 = []
for off in range(0x200, min(len(kimg), 0xB78C80), 4):
    w = struct.unpack_from("<I", kimg, off)[0]
    if 0x88000200 <= w < 0x88A8D0A0:
        k_ptrs_to_88.append((off, w))
print(f"  Pointers in KERNEL_IMG pointing into USER_IMG (0x88000200..0x88A8D0A0): {len(k_ptrs_to_88)} (first 10: {[(hex(a), hex(b)) for a,b in k_ptrs_to_88[:10]]})")

# 1. Disassemble Dialer Dispatch Table Parser around 0x434900..0x434E20
print("\n=== Disassembly of Dialer Table Parser (file+0x4348E0..0x434E00) ===")
print(disasm_uimg(0x4348E0, 0x520))

# 2. Disassemble ALL 16 Dialer Table Handler Functions!
table_off = 0xA16810
print("\n=== Disassembling ALL 16 Dialer Dispatch Table Handlers ===")
seen_fns = set()
for i in range(16):
    ent_off = table_off + i * 16
    str_va, code_id, mode_flag, fn_va = struct.unpack_from("<4I", uimg, ent_off)
    s_off = str_va - 0x88000000
    s_end = uimg.find(b"\x00", s_off, s_off + 32)
    code_str = uimg[s_off:s_end].decode("ascii", "ignore")
    fn_foff = (fn_va & ~1) - 0x88000000
    print(f"\n--- Entry #{i}: code='{code_str}' id=0x{code_id:02X} flag=0x{mode_flag:02X} handler=0x{fn_va:08X} (file+0x{fn_foff:06X}) ---")
    if fn_foff not in seen_fns:
        seen_fns.add(fn_foff)
        print(disasm_uimg(fn_foff, 0x90))

# Also inspect 0x0628C0..0x062990 around #*8378#3# / #*8378#4# handlers to see if #*8378#1# / #*8378#0# handlers sit right next to them!
print("\n=== Disassembly around Engineering Menu Entry Stubs (file+0x0628A0..0x0629A0) ===")
print(disasm_uimg(0x0628A0, 0x120))
