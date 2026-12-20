import os
import re
import struct
import subprocess

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"
TMP = os.path.join(ROOT, "os_patches", "disasm_tools", "_tmp_pdp.bin")

with open(USER_IMG, "rb") as f:
    uimg = f.read()

def disasm(start_va, size):
    off = start_va - 0x88000000
    with open(TMP, "wb") as f:
        f.write(uimg[off:off + size])
    out = subprocess.check_output(
        [OBJDUMP, "-D", "-b", "binary", "-m", "arm", f"--adjust-vma=0x{start_va:08X}", "-Mforce-thumb", TMP],
        text=True, errors="replace"
    )
    return "\n".join(ln for ln in out.splitlines() if re.match(r"^\s*88[0-9a-fA-F]{6}:", ln))

print("=== 0x884B5EA0..0x884B5F20 (DeactiveAllPdp) ===")
print(disasm(0x884B5EA0, 0x80))
print("\n=== 0x8824C1C2..0x8824C1DE (Reference MMIPUB_OpenAlertWinByTextPtr caller) ===")
print(disasm(0x8824C1C2, 0x1C))
print("\n=== 0x882DF8F6..0x882DF92A (Confirm stack args) ===")
print(disasm(0x882DF8F6, 0x34))
