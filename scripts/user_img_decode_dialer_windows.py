import struct
import os
import re
import subprocess

BACKUP_DIR = r"<BACKUP_DIR>\partitions"
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
USER_IMG = os.path.join(BACKUP_DIR, "13_user_img_ap_threadx.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()

def read_cstr(foff, maxlen=120):
    if not (0 <= foff < len(uimg)):
        return None
    end = uimg.find(b"\x00", foff, foff + maxlen)
    if end == -1 or end == foff:
        return None
    raw = uimg[foff:end]
    if all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return raw.decode("ascii").strip()
    return None

def get_nearby_strings_in_func(fn_foff, span=0x600):
    """Scan literal pool & ADR targets near fn_foff for ASCII strings."""
    found = []
    # 1) Direct inline ASCII strings inside [fn_foff .. fn_foff+span]
    for m in re.finditer(rb"[ -~]{5,120}\x00", uimg[fn_foff:min(len(uimg), fn_foff+span)]):
        s = m.group(0)[:-1].decode("ascii", "ignore")
        # Filter out random thumb instruction sequences by requiring spaces, letters, or identifiers
        alpha = sum(1 for c in s if c.isalpha())
        if alpha >= 4:
            found.append((f"inline+0x{fn_foff+m.start():06X}", s))
    # 2) 32-bit pointers in [fn_foff .. fn_foff+span] pointing to ASCII strings in USER_IMG
    start4 = (fn_foff) & ~3
    for off in range(start4, min(0xA8D0A0 - 4, fn_foff + span), 4):
        w = struct.unpack_from("<I", uimg, off)[0]
        if 0x88000200 <= w < 0x88A8D0A0:
            s = read_cstr(w - 0x88000000)
            if s and sum(1 for c in s if c.isalpha()) >= 3:
                found.append((f"ptr@0x{off:06X}->0x{w:08X}", s))
    return found

def parse_wintab(wintab_va):
    foff = wintab_va - 0x88000000
    items = []
    win_func = None
    win_id = None
    for i in range(0, 64, 4):
        tag = struct.unpack_from("<I", uimg, foff + i)[0]
        items.append(tag)
        if tag == 0x0000F001 and i + 4 < 64:
            win_func = struct.unpack_from("<I", uimg, foff + i + 4)[0]
        elif tag == 0x0000F002 and i + 4 < 64:
            win_id = struct.unpack_from("<I", uimg, foff + i + 4)[0]
        elif tag == 0x0000F030:  # END_WIN
            break
    return win_id, win_func, items

# Map each of the 16 entries in 0x88A16810 to its target WIN_TAB (if it calls MMK_CreateWin) and inspect window handler!
win_targets = {
    "*#85#": 0x88A17B78,
    "*#2886#": 0x88A17B14 - 0xBC,
    "####1111#": None,  # calls 4 functions directly: 0x882b6aca, 0x88257e2c, 0x884679f4, 0x884623c0!
    "##666##": 0x88A16E7C - 0x38,
    "#*8378#3#": 0x885A738C,
    "#*8378#4#": 0x885A726C,
    "####2222#": 0x885A738C + 0x34,
    "####1040#": 0x885A726C - 0x6C,
    "*#*#0574#*#*": 0x88A16AA4,
    "#*8378#2#": 0x881B67CC,
    "####0000#": 0x881B67CC,
    "#*8378#5#": 0x885A99D4,
    "#*786646468#": 0x885AA03C,
    "#*8378#8#": 0x88A16AA4 + 0x38,
    "#*786837#": 0x881B67CC + 0x3C,
    "*#6789#": 0x88A16AA4 + 0xA8,
}

print("=== Decoding All 16 Active Table Secret Codes & Their Window Handlers ===")
for code, wva in win_targets.items():
    print(f"\n>>> CODE: {code}")
    if wva is None:
        # Inspect the 4 functions called by ####1111#
        for fn in [0x882b6aca, 0x88257e2c, 0x884679f4, 0x884623c0]:
            strs = get_nearby_strings_in_func(fn - 0x88000000, 0x300)
            print(f"  Direct callee 0x{fn:08X} strings: {strs[:8]}")
        continue
    wid, wfn, raw_items = parse_wintab(wva)
    wfn_str = f"0x{wfn:08X}" if wfn else "None"
    wid_str = f"0x{wid:08X}" if wid else "None"
    print(f"  WIN_TAB=0x{wva:08X} (file+0x{wva-0x88000000:06X}), WIN_ID={wid_str}, WIN_FUNC={wfn_str}")
    if wfn:
        fn_foff = (wfn & ~1) - 0x88000000
        strs = get_nearby_strings_in_func(fn_foff, 0x700)
        for loc, st in strs[:15]:
            print(f"    {loc}: {st}")

# Check ####1111# callee 0x884623c0 disassembly directly too!
def disasm_uimg(foff, size):
    va = 0x88000000 + foff
    tmp_bin = r"<REPO_ROOT>\user_img_analysis\_tmp_w.bin"
    with open(tmp_bin, "wb") as f:
        f.write(uimg[foff:foff+size])
    res = subprocess.run([OBJDUMP, "-D", "-b", "binary", "-m", "arm", f"--adjust-vma=0x{va:08X}", "-Mforce-thumb", tmp_bin], capture_output=True, text=True)
    return res.stdout

print("\n=== Disassembly of ####1111# sub-handler 0x884623c0 (file+0x4623c0) ===")
print(disasm_uimg(0x4623C0, 0x70))

# Disassemble inline dialer parsers around 0x28E780..0x28EF60 (*#06#, *#07#, #*8378*...#)
print("\n=== Disassembly & Strings around 0x28E780..0x28EF60 (*#06#, *#07#, #*8378*...#) ===")
print(disasm_uimg(0x28E880, 0x3A0))
print(disasm_uimg(0x28ECE0, 0x200))
for loc, st in get_nearby_strings_in_func(0x28E800, 0x800):
    print(f"  0x28E800+ str {loc}: {st}")

# Disassemble around 0x0E8380 (####7777#) and 0x0E9BC0 (####8888#) and 0x434680..0x434974 (*#0044# language codes)
print("\n=== Disassembly around ####7777# (file+0x0E8340..0x0E8440) ===")
print(disasm_uimg(0x0E8340, 0xD0))
for loc, st in get_nearby_strings_in_func(0x0E8300, 0x200):
    print(f"  0x0E8300+ str {loc}: {st}")

print("\n=== Disassembly around ####8888# (file+0x0E9B80..0x0E9C60) ===")
print(disasm_uimg(0x0E9B80, 0xF0))
for loc, st in get_nearby_strings_in_func(0x0E9B60, 0x200):
    print(f"  0x0E9B60+ str {loc}: {st}")

print("\n=== Disassembly around Language Codes Parser (file+0x4347A0..0x4348E0) ===")
print(disasm_uimg(0x4347A0, 0x140))

# Search ALL WIN_TABs in 0x5A7000..0x5AA600 (mmieng) to see what other Engineering Menu windows exist in USER_IMG!
print("\n=== All MMIENG WIN_TABs in 0x5A6F00..0x5AA600 (VA 0x885A6F00..0x885AA600) ===")
for off in range(0x5A6F00, 0x5AA600, 4):
    w0, w1, w2, w3 = struct.unpack_from("<4I", uimg, off)
    if w0 == 0x0000F001 and (0x88000200 <= w1 < 0x88A8D0A0) and w2 == 0x0000F002:
        wva = 0x88000000 + off
        # Check if anything in USER_IMG references wva (even with +/- offset via literal pool)
        pk = struct.pack("<I", wva)
        direct_refs = [hex(m.start()) for m in re.finditer(re.escape(pk), uimg[:0xA8D0A0])]
        fn_strs = [s for _, s in get_nearby_strings_in_func((w1 & ~1) - 0x88000000, 0x400)[:4]]
        print(f"  WIN_TAB 0x{wva:08X}: WIN_ID=0x{w3:08X} WIN_FUNC=0x{w1:08X} direct_refs={direct_refs} strs={fn_strs}")
