"""Deterministic ARM build script for flasher/t117_fdl1_mod_safe.bin."""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FDL_SRC = ROOT / "fdl_src"
OBJ_DIR = FDL_SRC / "obj_safe"
TOOLCHAIN_BIN = Path(r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin")
GCC = TOOLCHAIN_BIN / "arm-none-eabi-gcc.exe"
OBJCOPY = TOOLCHAIN_BIN / "arm-none-eabi-objcopy.exe"
NM = TOOLCHAIN_BIN / "arm-none-eabi-nm.exe"
OBJDUMP = TOOLCHAIN_BIN / "arm-none-eabi-objdump.exe"
SIZE = TOOLCHAIN_BIN / "arm-none-eabi-size.exe"

SRCS = ["start", "entry", "common", "usbio", "packet", "channel", "main", "sdram_init", "nand_dump"]
LDSCRIPT = FDL_SRC / "ums9117_fdl1.ld"
ELF_OUT = OBJ_DIR / "t117_fdl1_mod_safe.elf"
BIN_OUT = ROOT / "t117_fdl1_mod_safe.bin"

IMAGE_START = 0x6200
IMAGE_LIMIT = 0xBFF0
BSS_LIMIT = 0x6000


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        print("FAILED:", " ".join(cmd), file=sys.stderr)
        if res.stdout:
            print(res.stdout, file=sys.stderr)
        if res.stderr:
            print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res


def main() -> None:
    for tool in (GCC, OBJCOPY, NM, OBJDUMP, SIZE):
        if not tool.exists():
            raise FileNotFoundError(f"Missing ARM toolchain binary: {tool}")

    OBJ_DIR.mkdir(parents=True, exist_ok=True)
    cflags = [
        "-Os",
        "-Wall",
        "-Wextra",
        "-funsigned-char",
        "-fno-PIE",
        "-ffreestanding",
        "-mcpu=cortex-a7",
        "-mthumb",
        "-fno-strict-aliasing",
        "-fomit-frame-pointer",
        "-ffunction-sections",
        "-fdata-sections",
        "-DCHIP=0",
        "-DWITH_EFUSE=1",
        "-DWITH_NAND_DUMP=1",
        "-DWITH_NAND_SAFE_FLASH=1",
        "-flto",
    ]
    objs: list[str] = []
    for name in SRCS:
        obj = OBJ_DIR / f"{name}.o"
        c_file = FDL_SRC / f"{name}.c"
        s_file = FDL_SRC / f"{name}.s"
        if c_file.exists():
            run([str(GCC), *cflags, str(c_file), "-c", "-o", str(obj)], cwd=FDL_SRC)
        elif s_file.exists():
            run([str(GCC), str(s_file), "-c", "-o", str(obj)], cwd=FDL_SRC)
        else:
            raise FileNotFoundError(f"Missing source for {name}")
        objs.append(str(obj))

    lflags = [
        "-static",
        "-nostartfiles",
        "-nodefaultlibs",
        "-nostdlib",
        f"-Wl,-T,{LDSCRIPT}",
        "-Wl,--gc-sections",
        "-Wl,-z,notext",
        "-mcpu=cortex-a7",
    ]
    run([str(GCC), *lflags, *objs, "-o", str(ELF_OUT)], cwd=FDL_SRC)
    run([str(OBJCOPY), "-O", "binary", "-j", ".text", str(ELF_OUT), str(BIN_OUT)], cwd=FDL_SRC)

    size_res = run([str(SIZE), str(ELF_OUT)])
    print(size_res.stdout.strip())

    nm_res = run([str(NM), "-n", str(ELF_OUT)])
    syms: dict[str, int] = {}
    for line in nm_res.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3:
            syms[parts[2]] = int(parts[0], 16)

    bss_start = syms.get("__bss_start", -1)
    bss_end = syms.get("__bss_end", -1)
    img_start = syms.get("__image_start", -1)
    img_end = syms.get("__image_end", -1)
    stk_top = syms.get("__stack_top", -1)
    stk_bot = syms.get("__stack_bottom", -1)
    bin_bytes = BIN_OUT.read_bytes()
    bin_size = len(bin_bytes)
    bin_end = IMAGE_START + bin_size

    print(f"BSS   : 0x{bss_start:06x}..0x{bss_end:06x} (limit 0x{BSS_LIMIT:06x})")
    print(f"IMAGE : 0x{img_start:06x}..0x{img_end:06x} (bin {bin_size} B, end 0x{bin_end:06x}, limit 0x{IMAGE_LIMIT:06x})")
    print(f"STACK : 0x{stk_top:06x}..0x{stk_bot:06x} (runtime sp=0x012000 down to 0x00ea00 = 13.5 KB)")
    print(f"SHA256: {hashlib.sha256(bin_bytes).hexdigest()}")

    assert img_start == IMAGE_START, f"Unexpected __image_start: 0x{img_start:x}"
    assert bss_end <= BSS_LIMIT, f"BSS overflow: 0x{bss_end:x} > 0x{BSS_LIMIT:x}"
    assert bin_end <= IMAGE_LIMIT, f"FDL1 binary overflows SRAM window: 0x{bin_end:x} > 0x{IMAGE_LIMIT:x}"
    assert bin_bytes[:4] == b"DHTB", f"Missing DHTB header in FDL1 binary!"

    print(f"OK: built {BIN_OUT} ({bin_size} bytes, {IMAGE_LIMIT - bin_end} bytes headroom below 0xBFF0)")


if __name__ == "__main__":
    main()
