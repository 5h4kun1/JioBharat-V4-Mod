import hashlib, os, struct
from sb_analyze_spl import sprd_lzdec3, BACKUP

with open(os.path.join(BACKUP, "partitions", "01_boot1_2ndbl_dhtb_exact.bin"), "rb") as f:
    b2 = f.read()

LOAD = 0x80100000
print(f"2ndbl len = 0x{len(b2):x} ({len(b2)} B), load = 0x{LOAD:08x}")

# Parse 2ndbl init_table!
# Look at file+0x294..0x2c8:
#   file+0x296: a00a -> add r0, pc, #40 -> (0x298 + 40 = 0x2c0 -> VA 0x801002c0!)
r0_off = 0x2c0
r0_va = LOAD + r0_off
sl_rel, fp_rel = struct.unpack_from("<2I", b2, r0_off)
sl = r0_va + sl_rel
fp = r0_va + fp_rel
r7 = sl - 1
print(f"2ndbl init_table: sl=0x{sl:08x}..fp=0x{fp:08x} (count={(fp-sl)//16})")
dec_sections = {}
for entry_va in range(sl, fp, 16):
    src, dst, sz, fn_val = struct.unpack_from("<4I", b2, entry_va - LOAD)
    fn_addr = ((r7 - fn_val) | 1) if (fn_val & 1) else (fn_val | 1)
    print(f"  init @0x{entry_va:08x}: src=0x{src:08x}, dst=0x{dst:08x}, size=0x{sz:08x}, fn=0x{fn_addr:08x}")
    if (fn_addr & ~1) == (LOAD + 0x2c8) and LOAD <= src < LOAD + len(b2):
        dec = sprd_lzdec3(b2, src - LOAD, sz)
        dec_sections[dst] = dec
        print(f"    decompressed 0x{len(dec):x} bytes to 0x{dst:08x}")

# Extract all printable strings (terminated by \0, \n, or \r) >= 4 chars from b2 and dec_sections!
def dump_strings(buf, base_va, tag):
    out = []
    cur = bytearray()
    start = 0
    for i, ch in enumerate(buf):
        if 32 <= ch < 127 or ch in (9,):
            if not cur:
                start = i
            cur.append(ch)
        else:
            if len(cur) >= 4 and ch in (0, 10, 13):
                out.append((start, base_va + start, cur.decode("ascii", errors="replace")))
            cur = bytearray()
    print(f"\n[{tag}] Interesting strings (out of {len(out)} total):")
    kws = ["dhtb", "cert", "hash", "verify", "antiroll", "boot", "kern", "user", "dsp", "cm4", "mmi", "res", "fs", "fota", "nv", "sec", "efuse", "fuse", "rsa", "sha", "aes", "key", "sign", "part", "load", "img", "fail", "err", "suc", "jump", "run"]
    for off, va, s in out:
        sl = s.lower()
        if any(k in sl for k in kws):
            print(f"  +0x{off:05x} (VA 0x{va:08x}): {s!r}")

dump_strings(b2, LOAD, "2ndbl_code")
for dst, dec in dec_sections.items():
    dump_strings(dec, dst, f"2ndbl_data@0x{dst:08x}")

# Also search for 32-bit constants in b2 and dec_sections
targets = {
    0x42544844: "DHTB_MAGIC",
    0x402e0568: "AON_SEC_402E0568",
    0x40240000: "EFUSE_BASE",
    0x40241000: "EFUSE_MEM_BASE",
    0xffff69f8: "BROM_CRYPTO_TBL",
    0x6a09e667: "SHA256_H0",
    0x10000004: "PART_MMIRES",
    0x10000005: "PART_LTE_DSP",
    0x10000006: "PART_G_DSP",
    0x10000007: "PART_USERDATA_FS",
    0x10000013: "PART_CM4",
    0x10000018: "PART_CM4_AB",
    0x10000020: "PART_FOTA",
    0x10000001: "PART_FIXNV1",
    0x10000003: "PART_RUNNV1",
    0x10000017: "PART_IMS_NV",
}
print("\n[2ndbl] Interesting 32-bit literals:")
for off in range(0, len(b2) - 4, 2):
    v = struct.unpack_from("<I", b2, off)[0]
    if v in targets:
        print(f"  file+0x{off:05x} (VA 0x{LOAD+off:08x}): 0x{v:08x} ({targets[v]})")
for dst, dec in dec_sections.items():
    for off in range(0, len(dec) - 4, 2):
        v = struct.unpack_from("<I", dec, off)[0]
        if v in targets:
            print(f"  data+0x{off:05x} (VA 0x{dst+off:08x}): 0x{v:08x} ({targets[v]})")
