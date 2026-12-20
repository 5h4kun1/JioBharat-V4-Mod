import json
import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
STRINGS_JSON = os.path.join(ROOT, "mmires_unpacked", "strings", "strings_00_English.json")
CSCS_JSON = os.path.join(ROOT, "mmires_unpacked", "other_data", "cscs_symbols.json")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp6.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(STRINGS_JSON, "r", encoding="utf-8") as f:
    eng_doc = json.load(f)
with open(CSCS_JSON, "r", encoding="utf-8") as f:
    cscs_doc = json.load(f)

text_map = {}
for m_k, m_list in eng_doc["modules"].items():
    mid = int(m_k.split("_")[1])
    for e in m_list:
        text_map[(mid, e["id"])] = e["text"]

img_cscs = {}
for r in (cscs_doc if isinstance(cscs_doc, list) else cscs_doc.get("symbols", cscs_doc.get("entries", []))):
    if r.get("res_type") == 0:
        img_cscs[(r.get("module_id"), r.get("item_index"))] = r.get("symbol_name")

def decode_res_id(val):
    if (val & 0xC0000000) == 0x40000000:
        mod = (val >> 16) & 0xFF
        idx = val & 0xFFFF
        return mod, idx
    return None, None

def disasm(buf, start_off, size, base_va=0x88000000, thumb=True):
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
        m = re.search(r"(?:;|\@)\s*\(0x([0-9a-fA-F]+)\)", ln)
        if m:
            lit_va = int(m.group(1), 16)
            l_off = lit_va - base_va
            if 0 <= l_off <= len(buf) - 4:
                val = struct.unpack_from("<I", buf, l_off)[0]
                note = f"  ==> [0x{val:08X}]"
                s_off = val - base_va
                if 0x200 <= s_off < len(buf) - 4:
                    end = buf.find(b"\x00", s_off, s_off + 96)
                    if end != -1 and end > s_off:
                        raw = buf[s_off:end]
                        if all(32 <= b < 127 for b in raw):
                            note += f' "{raw.decode()}"'
        lines.append(ln + note)
    return "\n".join(lines)

def find_fn_start(va):
    off = va - 0x88000000
    for cur in range(off, max(0x200, off - 0x200), -2):
        hw = struct.unpack_from("<H", uimg, cur)[0]
        if (hw & 0xFF00) == 0xB500 or hw == 0xE92D:
            return 0x88000000 + cur
    return None

def find_str_va(needle):
    idx = uimg.find(needle, 0, 0xA8D0A0)
    return (0x88000000 + idx) if idx != -1 else None

print("=== 1. ALL 19 MAIN MENU ITEMS AT 0x885BCB90 DECODED ===")
mm_off = 0x5BCB90
for i in range(19):
    menu_id, text_id, icon_id, sel_id, fn_ptr, extra = struct.unpack_from("<6I", uimg, mm_off + i * 24)
    tm, ti = decode_res_id(text_id)
    im, ii = decode_res_id(icon_id)
    t_str = text_map.get((tm, ti), f"?mod{tm}:id{ti}")
    i_sym = img_cscs.get((im, ii), f"mod{im}:img{ii}")
    print(f"  [{i:2d}] @ 0x{0x88000000+mm_off+i*24:08X} | id=0x{menu_id:02X} ({menu_id:3d}) | txt=0x{text_id:08X} '{t_str}' | icon=0x{icon_id:08X} ({i_sym}) | fn=0x{fn_ptr:08X}")

print("\n=== 2. FIND EXACT POWER SAVING & BACKLIGHT STRINGS IN MMIRES ===")
for (mid, idx), txt in sorted(text_map.items()):
    tl = txt.lower()
    if any(k in tl for k in ["power saving", "power save", "powersav", "display", "backlight", "brightness", "camera disabled", "data locked", "internet sharing", "mobile data", "battery saver"]):
        if len(txt) < 40:
            tid = 0x40000000 | (mid << 16) | idx
            print(f"  0x{tid:08X} (mod{mid:02d}[{idx:4d}]): {txt!r}")

print("\n=== 3. FIND FUNCTIONS FOR GPRS / PDP / CAMERA / AGPS / JTOS / FINDMYDEVICE ===")
# Search for ADR/LDR references to key strings by checking nearby code
def show_str_refs(label, str_sub):
    sva = find_str_va(str_sub)
    if not sva:
        print(f"  {label}: NOT FOUND")
        return
    # Search for aligned literal refs first, and also check 0x200 bytes before str_va for ADR
    pk = struct.pack("<I", sva)
    lits = [0x88000000 + m.start() for m in re.finditer(re.escape(pk), uimg[:0xA8D0A0]) if (m.start() & 3) == 0]
    print(f"  {label}: str @ 0x{sva:08X}, lit_refs={[hex(x) for x in lits[:6]]}")

targets = [
    ("GetGPRSSwitchStatus", b"MMIAPICONNECTION_GetGPRSSwitchStatus"),
    ("SetGPRSSwitchStatus", b"MMIAPICONNECTION_SetGPRSSwitchStatus"),
    ("isGPRSSwitchedOff", b"MMIAPICONNECTION_isGPRSSwitchedOff"),
    ("SetGPRSDetach", b"lzk log.MMIAPIPHONE_SetGPRSDetach"),
    ("SetGPRSDetachEx", b"lzk log. MMIAPIPHONE_SetGPRSDetachEx"),
    ("MMIAPIPDP_Active", b"MMIAPIPDP_Active handle_msg_callback"),
    ("MMIAPIPDP_ActiveInternal", b"MMIPDP_ActiveInternalPdp dual_sys"),
    ("MMIAPIDC_OpenPhotoWin", b"[MMIDC] MMIAPIDC_OpenPhotoWin"),
    ("MMIAPIDC_OpenVideoWin", b"[MMIDC] MMIAPIDC_OpenVideoWin"),
    ("MMIDC_OpenDC", b"[MMIDC] MMIDC_OpenDC"),
    ("MMIDC_OpenDV", b"[MMIDC] MMIDC_OpenDV"),
    ("ATC_AgpsMdt", b"ATC: ATC_ProcessAgpsMdtInfoInd"),
    ("JioTracker_get_longlat", b"[JioTracker]Entry: jtos_telemetry_location_get_longlat"),
    ("jpl.json", b"http://mercury.akamaized.net/jioads/jpl/cfg/jpl.json"),
    ("jlwm2m_c", b"Third-party/rjio/pal/src/jlwm2m.c"),
    ("findmydevice_c", b"jio_kidsmode_findmydevice.c"),
    ("s_backlight_ctrol", b"s_backlight_ctrol = %d"),
]
for lbl, sub in targets:
    show_str_refs(lbl, sub)

# Also check the exact functions containing those strings (ARM/Thumb literal pools live right after the function in armlink!)
print("\n--- Check function starts BEFORE key strings (armlink puts literal strings right after functions!) ---")
for lbl, sub in [
    ("GetGPRSSwitchStatus", b"MMIAPICONNECTION_GetGPRSSwitchStatus"),
    ("SetGPRSSwitchStatus", b"MMIAPICONNECTION_SetGPRSSwitchStatus"),
    ("isGPRSSwitchedOff", b"MMIAPICONNECTION_isGPRSSwitchedOff"),
    ("SetGPRSDetach", b"lzk log.MMIAPIPHONE_SetGPRSDetach"),
    ("MMIAPIPDP_Active", b"MMIAPIPDP_Active handle_msg_callback"),
    ("MMIAPIDC_OpenPhotoWin", b"[MMIDC] MMIAPIDC_OpenPhotoWin"),
    ("MMIDC_OpenDC", b"[MMIDC] MMIDC_OpenDC"),
]:
    sva = find_str_va(sub)
    if sva:
        # Print 0x100 bytes before string
        print(f"\n[{lbl}] str @ 0x{sva:08X}:")
        print(disasm(uimg, (sva - 0x88000000) - 0x90, 0x90))
