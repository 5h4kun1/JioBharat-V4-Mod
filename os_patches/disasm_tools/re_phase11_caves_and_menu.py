import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp11.bin")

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

print("=== 1. CHECK DEAD JIOADS CODE SPACE AROUND 0x889C6D00..0x889C7F00 ===")
# Remember 0x889C6F3C is jpl.json, 0x889C6C90 is getConfigReqUri!
# And check 0x8833015C..0x88330460 (JioAdsPlay main draw window function!) - it's 772 bytes AND only called by MMIAPI_PlayJioAds!
# Check JioAdsJplHttpClient::fetchAdInt / sendEndCallEvent / sendUnlockScreenEvent
for s in [b"JIOADSLOG: JioAdsJplHttpClient::", b"JIOADSLOG: JioAdsMngr::"]:
    pos = 0
    hits = []
    while True:
        idx = uimg.find(s, pos, 0xA8D0A0)
        if idx == -1:
            break
        end = uimg.find(b"\x00", idx, idx + 120)
        hits.append((hex(0x88000000 + idx), uimg[idx:end].decode("ascii", "ignore")))
        pos = idx + 1
    print(f"  {s.decode()} count={len(hits)}, sample:")
    for a, t in hits[:8]:
        print(f"    {a}: {t}")

print("\n=== 2. FIND SAFE CODE CAVE INSIDE ER_RO CODE GROUP (check 0x88330160..0x88330460 & 0x883BFEA8..0x883C067C) ===")
# Wait: 0x8833015C..0x8833045E is 770 bytes (right after MMIAPI_PlayJioAds), let's check if ANY code calls inside 0x8833015C..0x8833045E or 0x88330216..0x8833045E!
print("Callers of 0x88330146 (MMIAPI_PlayJioAds):", [hex(x) for x in find_bl_callers(0x88330146)])
print("Callers of 0x8833015C:", [hex(x) for x in find_bl_callers(0x8833015C)])
# Also search for 0x00000000 gaps >= 2048B in ER_RO CODE sections (0x000200..0x1B5FFF, 0x200000..0x39FFFF, 0x400000..0x59FFFF, 0x880000..0xA15FFF)
# AND check actual dead code regions in JioTV / JioCinema / JioSaavn / JioAds (where we know exact function entries!)
for fn_name, fn_va in [
    ("JioTV_Entry", 0x8811D770),
    ("JioCinema_Entry", 0x88105A62),
    ("JioSaavn_Entry", 0x88141602),
    ("JioPay_Entry", 0x889A19BE),
    ("JioCloud_Entry", 0x882EDF3C),
    ("JioPhotos_Entry", 0x882EDCD6),
    ("JioKidsMode_Entry", 0x88924176),
]:
    print(f"  {fn_name} (0x{fn_va:08X}) BL callers:", [hex(x) for x in find_bl_callers(fn_va)[:6]])

print("\n=== 3. FIND DEAD JIOAPPS / JIOADS INIT / JTOS / FINDMYDEVICE IN BOOT INIT ===")
# Look for strings around 0x88112D00..0x88113100 (where JioAds is called at 0x88112DE6!)
print("--- 0x88112D90..0x88112E10 (CallEnd / Unlock JioAds caller!) ---")
print(disasm(0x88112D90, 0x80))
print("--- 0x88148410..0x88148460 ---")
print(disasm(0x88148410, 0x50))
print("--- 0x884A5010..0x884A5060 ---")
print(disasm(0x884A5010, 0x50))

print("\n=== 4. CHECK 0x88140214 / 0x8814021C / 0x88140226 (Menu IDs 0x01, 0x02, 0x03) ===")
print(disasm(0x88140210, 0x24))
# Check 0x88140214..0x88140238 targets!
print("--- Check 0x88287BEE (Menu ID 0x05) & 0x884741E8 (Menu ID 0x83) & 0x8811B9DA (Menu ID 0xA5) ---")
print(disasm(0x88287BEE, 0x24))
print(disasm(0x884741E8, 0x24))
print(disasm(0x8811B9DA, 0x24))

print("\n=== 5. CHECK DISPLAY SETTINGS MENU (0x881B8360..0x881B8500) & MMISET BACKLIGHT SETTERS ===")
off_disp = 0x1B8360
for k in range(0, 0x1B8, 0x28):
    vals = struct.unpack_from("<10I", uimg, off_disp + k)
    if any(0x000B0000 <= v <= 0x000BFFFF for v in vals):
        print(f"  0x{0x88000000+off_disp+k:08X}: " + " ".join(f"{v:08X}" for v in vals))

print("\n=== 6. CHECK UNUSED RAM IN 0x817xxxxx (e.g. JioAds globals near 0x81722C04) & END OF USER_IMG ===")
# Find a clean 64-byte block of 0x00 in 0x817xxxxx? No, check KERNEL_IMG .bss/.data or JioAds globals!
print("Refs to 0x81722C04 (JioAds state!):", [hex(x) for x in find_u32_refs(uimg[:0xA8D0A0], 0x88000000, 0x81722C04)])
print("Refs to 0x81722C05:", [hex(x) for x in find_u32_refs(uimg[:0xA8D0A0], 0x88000000, 0x81722C05)])
print("Refs to 0x81722C00:", [hex(x) for x in find_u32_refs(uimg[:0xA8D0A0], 0x88000000, 0x81722C00)])
# Check 0x81722C00..0x81722C10 in KERNEL_IMG too
for addr in [0x81722C00, 0x81722C04, 0x81722C08, 0x8171BBFC, 0x8171BBF0]:
    print(f"  u32 0x{addr:08X}: uimg={[hex(x) for x in find_u32_refs(uimg[:0xA8D0A0], 0x88000000, addr)[:4]]}, kimg={[hex(x) for x in find_u32_refs(kimg, 0, addr)[:4]]}")
