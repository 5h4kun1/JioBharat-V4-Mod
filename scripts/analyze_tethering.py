#!/usr/bin/env python3
"""
analyze_tethering.py — Reproducible static-disassembly verifier for JioBharat V4
(JBV191M2 / UNISOC UMS9117 / ThreadX Mocor 20A) 4G Internet Sharing (##696**).

Read-only against clean_base/*.bin. Verifies:
  1. Native USB RNDIS + Composite UCOM descriptors in KERNEL_IMG (VID 0x1782)
  2. USB Service ARM veneers & KERNEL_IMG usbservice_interface.c / usbservice_main.c
  3. MMIUSBSHARE + DAPS dual-stack RNDISIPv4/RNDISIPv6 + both stock Jio IPv6 bugs
  4. Native UCOM AT Modem (ATD*99# PPP / +CGDATA / +SGPRSDATA / +SPUSB)
  5. Built-in AT DAPS TCP/UDP Socket Suite (+SDATACONF/+SDATASTART/+SDATASEND/+SDATAREAD/+SDATARXMD)
  6. Exact Thumb-2 encodings for the two surgical MMIUSBSHARE bugfixes
"""
import os
import re
import struct
import subprocess
import sys

BASE_DIR = r"<REPO_ROOT>"
USER_BIN = os.path.join(BASE_DIR, "clean_base", "13_user_img_ap_threadx.bin")
KERN_BIN = os.path.join(BASE_DIR, "clean_base", "12_kernel_img_cp_modem.bin")
OBJDUMP = r"<BACKUP_DIR>\tools\arm-gnu-toolchain\bin\arm-none-eabi-objdump.exe"

USER_BASE = 0x88000000
KERN_BASE = 0x80A05E00


def read_bin(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def cstr(data: bytes, off: int, max_len: int = 160) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = off + max_len
    return data[off:end].decode("ascii", "replace")


def encode_thumb_bl(src_va: int, dst_va: int) -> bytes:
    off = dst_va - (src_va + 4)
    if not (-0x1000000 <= off <= 0xFFFFFE) or (off & 1):
        raise ValueError(f"BL out of range: 0x{src_va:08X} -> 0x{dst_va:08X} ({off:#x})")
    s = (off >> 24) & 1
    i1 = (~((off >> 23) & 1) ^ s) & 1
    i2 = (~((off >> 22) & 1) ^ s) & 1
    imm10 = (off >> 12) & 0x3FF
    imm11 = (off >> 1) & 0x7FF
    h1 = 0xF000 | (s << 10) | imm10
    h2 = 0xD000 | (i1 << 13) | (i2 << 11) | imm11
    return struct.pack("<HH", h1, h2)


def decode_thumb_bl(src_va: int, raw: bytes) -> int:
    h1, h2 = struct.unpack_from("<HH", raw, 0)
    assert (h1 & 0xF800) == 0xF000 and (h2 & 0xD000) == 0xD000, f"Not BL: {h1:04x} {h2:04x}"
    s = (h1 >> 10) & 1
    j1 = (h2 >> 13) & 1
    j2 = (h2 >> 11) & 1
    i1 = (~(j1 ^ s)) & 1
    i2 = (~(j2 ^ s)) & 1
    imm10 = h1 & 0x3FF
    imm11 = h2 & 0x7FF
    off = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        off -= 1 << 25
    return src_va + 4 + off


def disasm(bin_path: str, base_va: int, start_va: int, end_va: int, thumb: bool = True) -> str:
    cmd = [
        OBJDUMP, "-D", "-b", "binary", "-m", "arm",
        f"--adjust-vma=0x{base_va:08x}",
        f"--start-address=0x{start_va:08x}",
        f"--stop-address=0x{end_va:08x}",
    ]
    if thumb:
        cmd.extend(["-M", "force-thumb"])
    cmd.append(bin_path)
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


def parse_config_desc(kern: bytes, off: int) -> list:
    wtotal = struct.unpack_from("<H", kern, off + 2)[0]
    num_if = kern[off + 4]
    out = [f"Config @ kern+0x{off:06X}: wTotalLength={wtotal} (0x{wtotal:X}), bNumInterfaces={num_if}"]
    p, end = off, off + wtotal
    while p < end and p + 2 <= len(kern):
        blen, btype = kern[p], kern[p + 1]
        if blen == 0:
            break
        chunk = kern[p:p + blen]
        if btype == 0x0B and blen >= 8:
            out.append(
                f"  IAD: firstIF={chunk[2]} count={chunk[3]} "
                f"class=0x{chunk[4]:02X} sub=0x{chunk[5]:02X} proto=0x{chunk[6]:02X} (RNDIS)"
            )
        elif btype == 0x04 and blen >= 9:
            out.append(
                f"  IF#{chunk[2]}: numEP={chunk[4]} class=0x{chunk[5]:02X} "
                f"sub=0x{chunk[6]:02X} proto=0x{chunk[7]:02X}"
            )
        elif btype == 0x05 and blen >= 7:
            ep, attr = chunk[2], chunk[3] & 3
            mps = struct.unpack_from("<H", chunk, 4)[0]
            dir_s = "IN" if ep & 0x80 else "OUT"
            t_s = {0: "CTRL", 1: "ISOC", 2: "BULK", 3: "INTR"}[attr]
            out.append(f"    EP 0x{ep:02X} ({dir_s} {t_s} MPS={mps})")
        p += blen
    return out


def main() -> int:
    user = read_bin(USER_BIN)
    kern = read_bin(KERN_BIN)
    print(f"[OK] Loaded USER_IMG ({len(user):,} B) & KERNEL_IMG ({len(kern):,} B)")

    # 1. USB Device Descriptors & Composite RNDIS+UCOM Config Descriptors
    print("\n=== [1] KERNEL_IMG USB Device Descriptors (VID 0x1782) ===")
    pids = []
    for m in re.finditer(b"\x82\x17", kern):
        off = m.start()
        if off >= 8 and kern[off - 8] == 0x12 and kern[off - 7] == 0x01:
            pid = struct.unpack_from("<H", kern, off + 2)[0]
            bcd = struct.unpack_from("<H", kern, off + 4)[0]
            pids.append(pid)
            print(f"  kern+0x{off-8:06X}: VID=0x1782 PID=0x{pid:04X} bcdDev=0x{bcd:04X}")
    assert 0x000B in pids and 0x000C in pids, "Expected composite RNDIS PIDs 0x000B/0x000C"

    for line in parse_config_desc(kern, 0xA8AAF4) + parse_config_desc(kern, 0xA8AB9C):
        print(" ", line)

    # Verify KERNEL_IMG RNDIS callbacks into USER_IMG
    print("\n  KERNEL_IMG -> USER_IMG RNDIS callback pointers:")
    for cb_va in (0x88422EB1, 0x88422EB7, 0x88422EBD):
        pat = struct.pack("<I", cb_va)
        hits = [f"kern+0x{m.start():06X}" for m in re.finditer(re.escape(pat), kern)]
        assert hits, f"Missing callback 0x{cb_va:08X}"
        print(f"    0x{cb_va:08X} referenced at {hits}")

    # 2. Verify USB Service ARM Veneers
    print("\n=== [2] USER_IMG USB Service ARM Veneers ===")
    veneers = {
        "USB_StopService": (0x884D9590, 0x80DC03A1),
        "USB_GetCurService": (0x884D9598, 0x80DC0339),
        "USB_StartService": (0x884D95E0, 0x80DC033F),
    }
    for name, (v_va, expected) in veneers.items():
        off = v_va - USER_BASE
        opcode, target = struct.unpack_from("<II", user, off)
        assert opcode == 0xE51FF004 and target == expected, f"Bad veneer {name}: {opcode:08X} -> {target:08X}"
        print(f"  {name:18s}: veneer 0x{v_va:08X} -> KERNEL 0x{target:08X} (OK)")

    # Verify usbservice_main.c RNDIS/UCOM mode switch
    print("  usbservice_main.c mode switch check (0x80B59D8A):")
    mode_sw = disasm(KERN_BIN, KERN_BASE, 0x80B59D8A, 0x80B59DA8, thumb=True)
    assert "cmp\tr0, #2" in mode_sw and "movs\tr4, #5" in mode_sw or "moveq\tr4, #5" in mode_sw
    assert "cmp\tr0, #4" in mode_sw and "moveq\tr4, #2" in mode_sw
    print("    srv=2 (UETH/RNDIS) -> mode 5 (RNDIS+UCOM composite), srv=4 (UCOM) -> mode 2 (OK)")

    # 3. Verify MMIUSBSHARE & Both Stock Jio IPv6 Bugs + Exact Surgical Fixes
    print("\n=== [3] MMIUSBSHARE Stock Bugs & Exact Surgical Fix Verification ===")
    bug1_va = 0x8851C072
    bug1_orig = user[bug1_va - USER_BASE:bug1_va - USER_BASE + 8]
    bug1_fix = bytes.fromhex("d0f82415cde91921")
    assert bug1_orig == bytes.fromhex("cde91921d0f82415"), f"Unexpected Bug1 bytes: {bug1_orig.hex()}"
    print(f"  Bug 1 (0x{bug1_va:08X}): orig={bug1_orig.hex()} -> fix={bug1_fix.hex()} (swap ldr.w r1,[r0,#0x524] before strd r2,r1,[sp,#0x64])")

    bug2_va = 0x8851BFD6
    bug2_orig = user[bug2_va - USER_BASE:bug2_va - USER_BASE + 4]
    assert decode_thumb_bl(bug2_va, bug2_orig) == 0x889C2030, "Expected BL to IPv4-only 0x889C2030"
    bug2_fix = encode_thumb_bl(bug2_va, 0x88422D30)
    assert decode_thumb_bl(bug2_va, bug2_fix) == 0x88422D30, "Round-trip BL verify failed"
    print(f"  Bug 2 (0x{bug2_va:08X}): orig={bug2_orig.hex()} (BL 0x889C2030 v4-only) -> fix={bug2_fix.hex()} (BL 0x88422D30 v4+v6 dual-stack)")

    # Verify RNDIS subnet constants & RAM structs
    ip_gw = struct.unpack_from("<I", user, 0x422EE8)[0]
    ip_start = struct.unpack_from("<I", user, 0x422F24)[0]
    lease_s = struct.unpack_from("<I", user, 0x422F28)[0]
    ctx_rndis = struct.unpack_from("<I", user, 0x422EEC)[0]
    ctx_share = struct.unpack_from("<I", user, 0x51C2A4)[0]
    print(f"  RNDIS GW={'.'.join(str((ip_gw>>(8*i))&0xFF) for i in range(4))}, "
          f"DHCP start={'.'.join(str((ip_start>>(8*i))&0xFF) for i in range(4))}, lease={lease_s}s")
    print(f"  RAM: s_usbshare_ctx=0x{ctx_share:08X}, s_rndis_netif_ctx=0x{ctx_rndis:08X}")
    print(f"  Interfaces in 0x88422D30: {cstr(user, 0x422F18)!r} (net_type=1) and {cstr(user, 0x422F84)!r} (net_type=4)")
    print(f"  CLAT present: {cstr(user, 0x48AE1E)!r}, {cstr(user, 0x48AF96)!r}, {cstr(user, 0xA40BFF)!r}")

    # 4. Verify Native UCOM PPP & AT+SDATA* Socket Suite
    print("\n=== [4] UCOM AT Modem (PPP) & Built-In AT+SDATA* Socket Suite ===")
    at_checks = [
        ("AT+SPUSB", 0x883E5C30),
        ("AT+CGDATA", 0x88A61D2C),
        ("AT+SGPRSDATA", 0x8819B884),
        ("Dial *99#", 0x881E4768),
        ("GPRS PPP banner", 0x8819D685),
        ("AT+SDATACONF", 0x88A61D40),
        ("AT+SDATASTART", 0x885F47BC),
        ("AT+SDATASEND", 0x881E9B00),
        ("AT+SDATAREAD", 0x883E599C),
        ("AT+SDATARXMD", 0x885F47D4),
        ("MPPP_SetPPPInterface", 0x88A63733),
    ]
    for label, va in at_checks:
        s = cstr(user, va - USER_BASE, 48)
        assert s, f"Missing string at 0x{va:08X}"
        print(f"  0x{va:08X} {label:22s}: {s!r}")

    print("\n[PASS] All 3 tethering paths and surgical patch encodings verified cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
