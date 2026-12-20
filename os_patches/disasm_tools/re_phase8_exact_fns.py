import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP_BIN = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp8.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()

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

def find_fn_start(va):
    off = va - 0x88000000
    # Scan back for push {... lr} or stmdb sp!, {... lr} after a pop/bx/b/pool
    for cur in range(off, max(0x200, off - 0x200), -2):
        hw = struct.unpack_from("<H", uimg, cur)[0]
        if (hw & 0xFF00) == 0xB500:
            return 0x88000000 + cur
        if hw == 0xE92D:
            hw2 = struct.unpack_from("<H", uimg, cur + 2)[0]
            if hw2 & 0x4000:
                return 0x88000000 + cur
    return va - 0x20

targets = [
    ("GetGPRSSwitchStatus", 0x8895b712, 0x80),
    ("SetGPRSSwitchStatus", 0x8895c298, 0xA0),
    ("isGPRSSwitchedOff",   0x8895e1c0, 0x70),
    ("SetGPRSDetach",       0x88953eea, 0x40),
    ("MMIAPIPDP_Active",    0x884b5d9a, 0xC0),
    ("MMIPDP_ActiveInternal", 0x884b5374, 0xC0),
    ("MMIAPIDC_OpenPhotoWin", 0x88101372, 0xA0),
    ("MMIAPIDC_OpenVideoWin", 0x881013e8, 0xA0),
    ("MMIDC_OpenDC",        0x880baaa8, 0x60),
    ("MMIDC_OpenDV",        0x880bbcd8, 0x60),
    ("ATC_AgpsMdt",         0x8819f7c6, 0x70),
    ("JioTracker_get_longlat", 0x884ae2e8, 0x60),
    ("jpl_json_caller",     0x889c6c96, 0x80),
    ("s_backlight_ctrol",   0x884d97c0, 0x60),
]

for name, ref_va, sz in targets:
    fn = find_fn_start(ref_va)
    print(f"\n=== {name} (fn~0x{fn:08X}, ref=0x{ref_va:08X}) ===")
    print(disasm(fn, sz))
