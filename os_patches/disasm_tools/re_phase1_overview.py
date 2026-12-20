import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp.bin")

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

print("=== 1. USER_IMG DHTB HEADER & TRAILER CHECK ===")
print("DHTB magic:", uimg[0:4], "ver:", struct.unpack_from("<I", uimg, 4)[0],
      "payload_size:", hex(struct.unpack_from("<Q", uimg, 0x30)[0]))
non_zero_hdr = [(i, uimg[i]) for i in range(0x200) if uimg[i] != 0]
print("Non-zero bytes in USER_IMG DHTB header (0x000..0x1FF):", non_zero_hdr)

print("\n=== 2. KERNEL_IMG LOAD BASE & VSM MAPPING OF 0x88000000 ===")
# Check KERNEL_IMG entry at file+0x200
w200 = struct.unpack_from("<I", kimg, 0x200)[0]
w220 = struct.unpack_from("<I", kimg, 0x220)[0]
print(f"KERNEL_IMG file+0x200 = 0x{w200:08X}, file+0x220 = 0x{w220:08X}")
# Recall SECURE_BOOT_AUDIT.md: 2ndbl loads KERNEL_IMG DHTB container to 0x80a05e00 (payload+0 = 0x80a06000),
# OR does KERNEL_IMG scatterload to 0x80000000? Let's check pointers around "userimg size:%x" at file+0x12cc68!
idx_u = kimg.find(b"userimg size:%x")
print(f"'userimg size:%x' in KERNEL_IMG at file+0x{idx_u:06X}")
for cand_base in [0x80000000, 0x80000200, 0x80A05E00, 0x80A06000]:
    target_va = cand_base + idx_u - (0x200 if cand_base in (0x80000200, 0x80A06000) else 0)
    pk = struct.pack("<I", target_va)
    hit = kimg.find(pk)
    if hit != -1:
        print(f"  MATCH! String VA 0x{target_va:08X} (base=0x{cand_base:08X}) referenced at KERNEL file+0x{hit:06X}!")
        kbase = cand_base - (0x200 if cand_base in (0x80000200, 0x80A06000) else 0)
        print(disasm(kimg, max(0x200, hit - 0x120), 0x180, kbase, thumb=True, img_for_lits=kimg, img_base_va=kbase))

print("\n=== 3. FIND KERNEL_IMG RW .DATA INITIALIZER FOR 0x8170E8EC (s_browser_proc_tab) ===")
# Earlier doc noted 0x883B5890 and 0x881C1420 are in s_browser_proc_tab at 0x8170E8EC (file+0xB4B2FE in KERNEL_IMG?)
hit_brw = kimg.find(struct.pack("<II", 0x883B5890, 0x881C1420))
print(f"s_browser_proc_tab values (0x883B5890, 0x881C1420) in KERNEL_IMG at file+0x{hit_brw:06X}")
if hit_brw != -1:
    print(f"  Offset delta: 0x8170E8EC - file_off(0x{hit_brw:06X}) = 0x{0x8170E8EC - hit_brw:08X}")

print("\n=== 4. IDLE DIALER CALLER (0x880EDF40..0x880EDFC0) & MMIAPIDIAL_ParseIdle (0x8828E960..0x8828EC30) ===")
print("--- Caller at 0x880EDF40 ---")
print(disasm(uimg, 0x0EDF40, 0x90, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))
print("\n--- MMIAPIDIAL_ParseIdle & helpers (0x8828E960..0x8828EC20) ---")
print(disasm(uimg, 0x28E960, 0x2C0, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

print("\n=== 5. JIOADS FUNCTIONS & BSS GLOBALS (0x88330100..0x88330220 & 0x88A74B00..0x88A75100) ===")
print("--- MMIAPI_PlayJioAds (0x88330120..0x88330200) ---")
print(disasm(uimg, 0x330120, 0xE0, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

# Find all source assertions / strings for JioAdsJplHttpClient.cxx and JioAdsPlay.c
for pat in [b"JioAdsPlay.c", b"JioAdsJplHttpClient.cxx", b"jpl.json", b"EFS_Nvitem", b"SFS_CreateFile"]:
    pos = 0
    hits = []
    while True:
        idx = uimg.find(pat, pos)
        if idx == -1:
            break
        hits.append(hex(0x88000000 + idx))
        pos = idx + 1
    print(f"Pattern {pat!r} hits in USER_IMG:", hits[:10])

print("\n=== 6. EFS_NvitemWrite (0x8894BD9C) & MMIBROWSER_GetDefaultType (0x8896FD16) ===")
print("--- 0x8894BD80..0x8894BE00 ---")
print(disasm(uimg, 0x94BD80, 0x80, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))
print("--- 0x8896FD00..0x8896FD70 ---")
print(disasm(uimg, 0x96FD00, 0x70, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))
