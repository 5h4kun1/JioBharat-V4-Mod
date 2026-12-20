import json
import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
STRINGS_JSON = os.path.join(ROOT, "mmires_unpacked", "strings", "strings_00_English.json")
CSCS_JSON = os.path.join(ROOT, "mmires_unpacked", "other_data", "cscs_symbols.json")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp5.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(KERNEL_IMG, "rb") as f:
    kimg = f.read()
with open(STRINGS_JSON, "r", encoding="utf-8") as f:
    eng_doc = json.load(f)
with open(CSCS_JSON, "r", encoding="utf-8") as f:
    cscs_doc = json.load(f)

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

print("=== 0. BUILD MMIRES TEXT_ID & IMAGE_ID LOOKUP ===")
print("eng_doc keys:", list(eng_doc.keys()))
# Inspect structure of eng_doc
for k in eng_doc:
    v = eng_doc[k]
    if isinstance(v, (list, dict)):
        print(f"  eng_doc[{k!r}]: type={type(v).__name__}, len={len(v)}")
        if isinstance(v, list) and v:
            print("    sample[0]:", v[0])
        elif isinstance(v, dict) and v:
            fk = next(iter(v))
            print(f"    sample[{fk!r}]:", str(v[fk])[:160])

# Look at MMIRES_GetText at 0x8894BC08 to prove exact MMI_TEXT_ID_T bit encoding!
print("\n=== 1. MMIRES_GetText (0x8894BC08) & MMI_STRING_T / MMIPUB (0x882DFB52) & LIVE PARSER (0x88523FE8) ===")
print("--- 0x8894BC08 (MMIRES_GetText) ---")
print(disasm(uimg, 0x94BC08, 0x90, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))
print("--- 0x882DFB52..0x882DFBA0 ---")
print(disasm(uimg, 0x2DFB52, 0x50, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))
print("--- 0x88523FE8 (Live Idle Keystroke Secret Code Dispatcher!) ---")
print(disasm(uimg, 0x523FE8, 0x160, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

print("\n=== 2. DUMP ALL 19 MAIN MENU ITEMS AT 0x885BCB90 (file+0x5BCB90) ===")
# Build module/index text map from eng_doc
text_map = {}
for m_k, m_list in eng_doc["modules"].items():
    mid = int(m_k.split("_")[1])
    for entry in m_list:
        text_map[(mid, entry["id"])] = entry["text"]

# Also check all BL / B.W callers of 0x88434974 (s_eng_menutable parser) and 0x8828EA96 (*#06#)!
def find_all_thumb_branches(target_va):
    t_off = (target_va & ~1) - 0x88000000
    hits = []
    for off in range(0x200, 0xA8D0A0 - 4, 2):
        hw1 = uimg[off] | (uimg[off+1] << 8)
        if (hw1 & 0xF800) != 0xF000:
            continue
        hw2 = uimg[off+2] | (uimg[off+3] << 8)
        if (hw2 & 0x8000) == 0:
            continue
        is_bl = (hw2 & 0xD000) in (0xD000, 0xC000)
        is_bw = (hw2 & 0xD000) == 0x9000
        if not (is_bl or is_bw):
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
            hits.append((0x88000000 + off, "BL" if is_bl else "BW"))
    return hits

print("All branches to 0x8828EAC6 (MMIAPIDIAL_ParseIdle):", [(hex(a), t) for a,t in find_all_thumb_branches(0x8828EAC6)])
print("All branches to 0x88434974 (s_eng_menutable):", [(hex(a), t) for a,t in find_all_thumb_branches(0x88434974)])
print("All branches to 0x8828EA96 (*#06#):", [(hex(a), t) for a,t in find_all_thumb_branches(0x8828EA96)])
# Also check function pointers to 0x8828EAC7 in USER_IMG and KERNEL_IMG!
pk_eac7 = struct.pack("<I", 0x8828EAC7)
print("Ptrs to 0x8828EAC7 in uimg:", [hex(0x88000000+m.start()) for m in re.finditer(re.escape(pk_eac7), uimg)])
print("Ptrs to 0x8828EAC7 in kimg:", [hex(m.start()) for m in re.finditer(re.escape(pk_eac7), kimg)])
# Also check 0x8826CC00..0x8826CE60 (remember USER_IMG_CAPABILITIES.md line 66 mentioned 0x8826CE12!)
print("--- Disasm 0x8826CDD0..0x8826CE60 ---")
print(disasm(uimg, 0x26CDD0, 0x90, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))
# Also disassemble 0x88956F78 (MMIRES_GetText body) to see exact MMI_TEXT_ID_T bit shift!
print("--- Disasm 0x88956F78..0x88956FE0 ---")
print(disasm(uimg, 0x956F78, 0x68, 0x88000000, thumb=True, img_for_lits=uimg, img_base_va=0x88000000))

img_cscs = {}
if isinstance(cscs_doc, list):
    for rec in cscs_doc:
        if isinstance(rec, dict) and rec.get("res_type") == 0:
            img_cscs[(rec.get("module_id"), rec.get("item_index"))] = rec.get("symbol_name")
elif isinstance(cscs_doc, dict):
    for rec in cscs_doc.get("symbols", cscs_doc.get("entries", [])):
        if isinstance(rec, dict) and rec.get("res_type") == 0:
            img_cscs[(rec.get("module_id"), rec.get("item_index"))] = rec.get("symbol_name")

mm_off = 0x5BCB90
for i in range(21):
    w = struct.unpack_from("<6I", uimg, mm_off + i * 24)
    # Decode Spreadtrum resource ID: let's check both (id >> 16) & 0xFF or similar once we see w!
    t_id = w[1]
    i_id = w[2]
    # Try common Mocor resource ID bitfields:
    # Look at 0x400000A0 = mod 0, idx 0xA0! Wait: what module is bit 16..29? Let's test!
    t_mod = (t_id >> 19) & 0x7F if (t_id & 0x40000000) else (t_id >> 16) & 0x3FF
    t_idx = t_id & 0xFFFF
    print(f"  Item[{i:2d}] @ 0x{0x88000000+mm_off+i*24:08X}: menu_id=0x{w[0]:08X} ({w[0]:3d}), w1=0x{w[1]:08X}, w2=0x{w[2]:08X}, w3=0x{w[3]:08X}, w4=0x{w[4]:08X}, w5=0x{w[5]:08X}")

# Check ALL references to 0x885BCB90 in USER_IMG and KERNEL_IMG!
pk_mm = struct.pack("<I", 0x885BCB90)
mm_refs = [hex(0x88000000 + m.start()) for m in re.finditer(re.escape(pk_mm), uimg[:0xA8D0A0])]
print("All literal refs to 0x885BCB90 in USER_IMG:", mm_refs)

print("\n=== 3. KERNEL_IMG VSM STRINGS & MAPPING FUNCTIONS ===")
for m in re.finditer(rb"[ -~]{4,100}\x00", kimg):
    s = m.group(0)[:-1]
    if any(k in s for k in [b"vsm_", b"VSM", b"userimg", b"MMU"]):
        if len(s) < 90:
            pass
vsm_hits = [m.start() for m in re.finditer(rb"[ -~]*vsm_[ -~]*\x00", kimg)]
for h in vsm_hits[:10]:
    end = kimg.find(b"\x00", h)
    print(f"  kimg+0x{h:06X} (VA 0x{0x80A05E00+h:08X}): {kimg[h:end].decode('ascii','ignore')!r}")

print("\n=== 4. LOCATE GPRS / PDP / CAMERA / AGPS / JTOS / FINDMYDEVICE / BACKLIGHT STRINGS IN USER_IMG ===")
search_pats = [
    b"GPRSSwitch", b"GPRSDetach", b"Do Nothing", b"lzk",
    b"MMIAPIPDP_Active", b"MMIPDP_Active", b"mmipdp_",
    b"MMIAPIDC_Open", b"MMIDC_Open", b"mmidc_flow.c",
    b"AgpsMdt", b"ATC_ProcessAgps", b"JioTracker",
    b"jlwm2m.c", b"jtos_telemetry", b"jio_kidsmode_findmydevice",
    b"mmiset_display.c", b"mmiset_menutable.c", b"s_backlight", b"Power saving"
]
for pat in search_pats:
    matches = []
    for m in re.finditer(rb"[ -~]{0,40}" + re.escape(pat) + rb"[ -~]{0,50}", uimg[:0xA8D0A0]):
        matches.append((0x88000000 + m.start(), m.group(0).decode("ascii", "ignore")))
        if len(matches) >= 6:
            break
    print(f"  {pat.decode()}: {[(hex(a), s) for a,s in matches]}")
