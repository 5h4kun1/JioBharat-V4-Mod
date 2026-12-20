import os
import re
import struct

ROOT = r"<REPO_ROOT>"
USER_IMG = os.path.join(ROOT, "clean_base", "13_user_img_ap_threadx.bin")
KERNEL_IMG = os.path.join(ROOT, "clean_base", "12_kernel_img_cp_modem.bin")
with open(USER_IMG, "rb") as f:
    uimg = f.read()
with open(KERNEL_IMG, "rb") as f:
    kimg = f.read()

# Check exact dead JioAdsPlay string area 0x883304E0..0x88330588 (168 B)
# Notice 0x883304E0 is only referenced by 0x8833014A (inside stubbed MMIAPI_PlayJioAds!).
# Wait: also check 0x88330524..0x88330588 (D:/jioads/endcall.jpg / screenunlock.jpg UTF-16LE strings only used by dead 0x8833015C!).
# Let's check 0x88330460 ("JioAdsPlay.c") is used by 0x8833013A — keep 0x88330460..0x883304DF untouched!
# Check 0x883304E0..0x88330588 = 168 bytes!
print("Cave PLAY_STR (0x883304E0..0x88330588):", 0x88330588 - 0x883304E0, "bytes")
print("  Check content:", uimg[0x3304E0:0x330588])

# Also check dead JioAdsJplHttpClient::getConfigReqUri string area: 0x889C6F3C..0x889C6F78 (60 B — jpl.json we kill!)
# AND check if `0x889C6C90..0x889C6F38` has 0 callers once 0x889C6C90 is stubbed with `bx lr`!
# Wait: 0x889C6C90..0x889C6F38 = 680 B (112 B bigger than 568 B!).
# Wait: earlier we saw 0x888E22C2 -> 0x889C6CE6 was a FALSE POSITIVE (0x888E22C0 is `bl 0x8824848c`!).
# Let's verify 0x889C6C94..0x889C6F38 (676 B!) has 0 real callers/ptrs!
CODE_RANGES = [(0x000200, 0x1B6000), (0x200000, 0x3A0000), (0x400000, 0x5A0000), (0x880000, 0xA16000)]

def check_cave(name, a, b):
    lo = a - 0x88000000
    hi = b - 0x88000000
    ext_bls = []
    for r0, r1 in CODE_RANGES:
        for off in range(r0, r1 - 4, 2):
            if lo <= off < hi:
                continue
            hw1 = uimg[off] | (uimg[off+1] << 8)
            if (hw1 & 0xF800) != 0xF000: continue
            hw2 = uimg[off+2] | (uimg[off+3] << 8)
            if (hw2 & 0xD000) not in (0xD000, 0xC000, 0x9000): continue
            S = (hw1 >> 10) & 1; imm10 = hw1 & 0x3FF; J1 = (hw2 >> 13) & 1; J2 = (hw2 >> 11) & 1; imm11 = hw2 & 0x7FF
            I1 = (~(J1 ^ S)) & 1; I2 = (~(J2 ^ S)) & 1
            imm25 = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
            if S: imm25 -= (1 << 25)
            dest = off + 4 + imm25
            if lo <= dest < hi:
                ext_bls.append((hex(0x88000000 + off), hex(0x88000000 + dest)))
    ext_ptrs = []
    for p in range(0x200, 0xA8D0A0, 4):
        if lo <= p < hi: continue
        v = struct.unpack_from("<I", uimg, p)[0]
        if a <= v < b:
            ext_ptrs.append((hex(0x88000000 + p), hex(v)))
    print(f"  {name:24s} 0x{a:08X}..0x{b:08X} ({b-a:4d} B): bl={ext_bls[:4]}, ptr={ext_ptrs[:4]}")

check_cave("CAVE_PLAY",     0x8833015C, 0x883303C4)
check_cave("CAVE_PLAY_STR", 0x883304E0, 0x88330588)
check_cave("CAVE_JPL_FULL", 0x889C6C94, 0x889C6F38)
check_cave("CAVE_JPL_STR",  0x889C6F3C, 0x889C6F7C)
check_cave("ZERO_3BED84",   0x883BED84, 0x883BF17C)
# Check 0x883303EC..0x8833045F (115 B) — note 0x883303EC holds 0x81722C04 (used at 0x88330128!) — so DO NOT touch 0x883303EC..0x883304DF!
