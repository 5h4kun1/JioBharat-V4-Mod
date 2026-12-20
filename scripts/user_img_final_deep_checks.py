import os
import re
import json
import struct
import subprocess

BASE_VA = 0x88000000
BIN_PATH = r"<BACKUP_DIR>\partitions\13_user_img_ap_threadx.bin"
DELTANV_PATH = r"<BACKUP_DIR>\partitions\09_deltanv.bin"
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
OUT_DIR = r"<REPO_ROOT>\user_img_analysis"

with open(BIN_PATH, "rb") as f:
    data = f.read(0xA8D600)

def read_cstr(off, max_len=200):
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = min(len(data), off + max_len)
    raw = data[off:end]
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return raw.decode("latin1", errors="replace")

def find_all_bytes(needle):
    res = []
    pos = 0
    while True:
        idx = data.find(needle, pos)
        if idx == -1:
            break
        res.append(idx)
        pos = idx + 1
    return res

def find_ptr_refs(va):
    packed = struct.pack("<I", va)
    return [off for off in find_all_bytes(packed) if off % 2 == 0]

def disasm_at(file_off, size=0x180):
    tmp = os.path.join(OUT_DIR, "_tmp_chk.bin")
    with open(tmp, "wb") as f:
        f.write(data[file_off:file_off + size])
    va = BASE_VA + file_off
    cmd = [
        OBJDUMP, "-D", "-b", "binary", "-m", "arm",
        f"--adjust-vma=0x{va:08X}", "-Mforce-thumb", tmp
    ]
    out = subprocess.check_output(cmd, text=True, errors="replace")
    lines = [ln for ln in out.splitlines() if re.match(r"^\s*88[0-9a-fA-F]{6}:", ln)]
    return "\n".join(lines)

print("=== 1. ####8888# WIN_TAB 0x885AD654 & 0x884FCFF8 ===")
print(disasm_at(0x4FCFD0, 0x80))
wtab_off = 0x5AD654
words = struct.unpack_from("<12I", data, wtab_off)
print("WIN_TAB 0x885AD654 words:", [f"0x{w:08X}" for w in words])
# Decode WIN_TAB commands: in Spreadtrum MMI, WIN_FUNC is cmd 0x02 or first entries
for i in range(0, 24):
    w = struct.unpack_from("<I", data, wtab_off + i*4)[0]
    if 0x88000200 <= w <= 0x88A8D000:
        s = read_cstr(w - BASE_VA, 80)
        print(f"  +{i*4:02X}: 0x{w:08X} (Thumb={w&1}) str={s!r}")
    else:
        print(f"  +{i*4:02X}: 0x{w:08X}")
# If word[1] is handler function, disassemble it!
for w in words[:8]:
    if 0x88000201 <= w <= 0x88A8D000 and (w & 1):
        fn_off = (w & ~1) - BASE_VA
        print(f"\n--- Handler 0x{w:08X} ---")
        print(disasm_at(fn_off, 0x100))
        # Check literal pool strings near fn_off
        for p in range(fn_off, min(len(data)-4, fn_off + 0x200), 4):
            val = struct.unpack_from("<I", data, p)[0]
            if 0x88000200 <= val <= 0x88A8D000:
                st = read_cstr(val - BASE_VA, 80)
                if len(st) >= 3 and all(32 <= ord(c) < 127 for c in st):
                    print(f"    lit @0x{BASE_VA+p:08X} -> 0x{val:08X}: {st!r}")

print("\n=== 2. OPERA MINI vs DORADO BROWSER ENTRY & CALLERS ===")
browser_terms = [
    b"OperaMini_Entry", b"OPERAMINI", b"OperaMini",
    b"MMIAPIBROWSER_Entry", b"MMIBROWSER_Enter", b"MMIBROWSER_IsPermitEntry",
    b"HandleJioAdsPlayWindow", b"Browser entry after ad display",
    b"mmi_mainmenu_matrix.c", b"mainmenu_win.c", b"mmibrowser_manager.c",
    b"mmibrowser_api.c", b"od_Adaptor_Task"
]
for term in browser_terms:
    hits = find_all_bytes(term)
    print(f"\nTerm {term.decode('ascii', 'ignore')!r}: {len(hits)} hits")
    for h in hits[:12]:
        s = read_cstr(max(0, data.rfind(b"\x00", max(0, h-80), h)+1), 140)
        refs = find_ptr_refs(BASE_VA + max(0, data.rfind(b"\x00", max(0, h-80), h)+1))
        # also exact h refs
        refs_exact = find_ptr_refs(BASE_VA + h)
        all_refs = sorted(set(refs + refs_exact))
        print(f"  off=0x{h:06X} (VA 0x{BASE_VA+h:08X}): {s!r} | ptr_refs={[hex(BASE_VA+r) for r in all_refs[:8]]}")

print("\n=== 3. CAF / DYNAMIC MODULE LOADING CHECK ===")
caf_terms = [
    b"mmk_modinfo.c", b"cafmodule_gen.c", b"mmi_modu_main.c",
    b".mod", b".dll", b"dynamic_module", b"static_module",
    b"MMK_LoadDynamicMod", b"CAF_MODULE", b"DynamicMod", b"ModInfo"
]
for term in caf_terms:
    hits = find_all_bytes(term)
    print(f"CAF term {term!r}: {len(hits)} hits")
    for h in hits[:10]:
        start = data.rfind(b"\x00", max(0, h-60), h) + 1
        s = read_cstr(start, 120)
        if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in s) and len(s) >= 4:
            refs = find_ptr_refs(BASE_VA + start)
            print(f"  0x{start:06X} (VA 0x{BASE_VA+start:08X}): {s!r} refs={[hex(BASE_VA+r) for r in refs[:5]]}")

print("\n=== 4. JIOADS STRINGS & ARCHITECTURE ===")
for m in re.finditer(b"[ -~]{4,160}", data):
    s = m.group(0)
    sl = s.lower()
    if any(k in sl for k in [b"jioads", b"jpl.json", b"mercury.akamaized", b"playjioads", b"adsmngr", b"adscore"]):
        off = m.start()
        refs = find_ptr_refs(BASE_VA + off)
        print(f"  0x{off:06X} (VA 0x{BASE_VA+off:08X}): {s.decode('ascii')!r} refs={[hex(BASE_VA+r) for r in refs[:4]]}")

print("\n=== 5. AT+ COMMANDS IN USER_IMG ===")
at_cmds = set()
for m in re.finditer(b"AT\\+[A-Z0-9_\\^\\$]{2,24}[=\\?]?", data):
    off = m.start()
    start = data.rfind(b"\x00", max(0, off-10), off) + 1
    full = read_cstr(start, 60)
    if full.startswith("AT+") and len(full) <= 40:
        at_cmds.add((off, full))
print(f"Found {len(at_cmds)} AT+ strings:")
for off, cmd in sorted(at_cmds, key=lambda x: x[1])[:120]:
    print(f"  0x{off:06X}: {cmd}")

print("\n=== 6. DELTANV (09_deltanv.bin) INSPECTION ===")
if os.path.exists(DELTANV_PATH):
    with open(DELTANV_PATH, "rb") as f:
        dnv = f.read()
    non_ff = len(dnv.rstrip(b"\xff"))
    print(f"09_deltanv.bin total={len(dnv)} bytes, non-0xFF={non_ff} bytes (0x{non_ff:X})")
    print("Header hex:", dnv[:64].hex())
    dnv_strs = [m.group(0).decode("ascii") for m in re.finditer(b"[ -~]{4,120}", dnv[:max(non_ff, 4096)])]
    print("DeltaNV strings:", dnv_strs[:60])
