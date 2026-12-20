import hashlib
import os
import struct

BACKUP = r"<BACKUP_DIR>"

def sprd_lzdec3(src_buf, src_off, dst_len):
    out = bytearray()
    p = src_off
    while len(out) < dst_len:
        r3 = src_buf[p]
        p += 1
        r4 = r3 & 7
        if r4 == 0:
            r4 = src_buf[p]
            p += 1
        # asrs r5, r3, #4 (unsigned byte -> signed? wait: ldrb loads unsigned 0..255 into r3, so asr #4 == lsr #4!)
        r5 = r3 >> 4
        if r5 == 0:
            r5 = src_buf[p]
            p += 1
        r4 -= 1
        while r4 > 0:
            out.append(src_buf[p])
            p += 1
            r4 -= 1
        if r3 & 8:
            off = src_buf[p]
            p += 1
            cnt = r5 + 2
            # sub r4, r1, off; copy cnt+1? Look at 64fe..6506:
            # bne 6504 -> subs r5, r5, #1; bpl 64fc -> copies r5 bytes! Wait:
            # if r5 starts at old_r5 + 2: first subs makes it old_r5 + 1 (>=0 -> copy 1), ..., down to 0 (>=0 -> copy), then -1 (exit).
            # So total copied = cnt = old_r5 + 2!
            for _ in range(cnt):
                out.append(out[-off])
        else:
            # 64f0: subs r5, r5, #1; strbpl 0; bpl 64f0 -> writes old_r5 zeros!
            for _ in range(r5):
                out.append(0)
    return bytes(out[:dst_len])

def inspect_stage(fn, load_addr):
    path = os.path.join(BACKUP, "partitions", fn)
    with open(path, "rb") as f:
        b = f.read()
    print(f"================ {fn} (len=0x{len(b):x}, load=0x{load_addr:08x}) ================")
    # Print first 0x100 bytes of payload (+0x200..+0x300) as 32-bit words
    print("First 0x90 bytes of payload (+0x200):")
    for off in range(0x200, 0x290, 16):
        words = struct.unpack_from("<4I", b, off)
        va = load_addr + off
        print(f"  file+0x{off:04x} (VA 0x{va:08x}): " + " ".join(f"0x{w:08x}" for w in words))

    # Search for printable ASCII strings >= 4 chars
    strings = []
    cur = bytearray()
    start = 0
    for i, ch in enumerate(b):
        if 32 <= ch < 127:
            if not cur:
                start = i
            cur.append(ch)
        else:
            if len(cur) >= 4 and ch == 0:
                strings.append((start, load_addr + start, cur.decode("ascii")))
            cur = bytearray()
    print(f"Null-terminated strings ({len(strings)} found):")
    for foff, va, s in strings[:80]:
        print(f"  file+0x{foff:05x} (VA 0x{va:08x}): {s!r}")
    if len(strings) > 80:
        print(f"  ... ({len(strings) - 80} more strings; filtering interesting ones):")
        for foff, va, s in strings[80:]:
            sl = s.lower()
            if any(k in sl for k in ["dhtb", "sec", "boot", "rsa", "sha", "hash", "verify", "cert", "efuse", "fuse", "key", "kern", "user", "dsp", "cm4", "mmi", "nand", "ftl", "vbm", "img", "err", "fail", "load"]):
                print(f"  file+0x{foff:05x} (VA 0x{va:08x}): {s!r}")

    # Search for interesting 32-bit constants (4-byte aligned and 2-byte aligned)
    targets = {
        0x42544844: "DHTB_MAGIC",
        0x402e0568: "AON_SEC_402E0568",
        0x402e0000: "AON_APB_BASE",
        0x40240000: "EFUSE_BASE",
        0x40241000: "EFUSE_MEM_BASE",
        0x6a09e667: "SHA256_H0",
        0x428a2f98: "SHA256_K0",
        0x9be0ccb0: "KEY2_HASH_W0_LE",
        0xb0cce09b: "KEY2_HASH_W0_BE",
        0x5f81caf2: "KEY3_HASH_W0_LE",
        0xf2ca815f: "KEY3_HASH_W0_BE",
        0x00006200: "IRAM_6200",
        0x10000004: "PART_MMIRES",
        0x10000005: "PART_LTE_DSP",
        0x10000006: "PART_G_DSP",
        0x10000007: "PART_USERDATA_FS",
        0x10000013: "PART_CM4",
        0x00000003: "PART_3",
        0x00000004: "PART_4",
    }
    print("Interesting 32-bit literals:")
    for off in range(0, len(b) - 4, 2):
        val = struct.unpack_from("<I", b, off)[0]
        if val in targets and val not in (3, 4):
            print(f"  file+0x{off:05x} (VA 0x{load_addr+off:08x}): 0x{val:08x} ({targets[val]})")

    return b

b_spl = inspect_stage("00_boot0_splloader_dhtb_exact.bin", 0x00006200)

# Parse SPL init_table at VA 0x64ac (file+0x2ac)
# At 0x6480: r0 = 0x64ac; ldmia r0, {sl, fp}; sl += r0; fp += r0; r7 = sl - 1
r0_va = 0x64ac
sl_rel, fp_rel = struct.unpack_from("<2I", b_spl, r0_va - 0x6200)
sl = r0_va + sl_rel
fp = r0_va + fp_rel
r7 = sl - 1
print(f"\nSPL init_table: sl=0x{sl:08x}..fp=0x{fp:08x} (count={(fp-sl)//16})")
for entry_va in range(sl, fp, 16):
    src, dst, sz, fn_val = struct.unpack_from("<4I", b_spl, entry_va - 0x6200)
    if fn_val & 1:
        fn_addr = (r7 - fn_val) | 1
    else:
        fn_addr = fn_val | 1
    print(f"  init entry @0x{entry_va:08x}: src=0x{src:08x}, dst=0x{dst:08x}, size=0x{sz:08x}, fn=0x{fn_addr:08x}")
    if (fn_addr & ~1) == 0x64b4 and 0x6200 <= src < 0x6200 + len(b_spl):
        dec = sprd_lzdec3(b_spl, src - 0x6200, sz)
        print(f"    decompressed {len(dec)} bytes for dst 0x{dst:08x}: first64={dec[:64].hex()}")
        # search strings/constants in dec
        for off in range(0, len(dec) - 4, 2):
            v = struct.unpack_from("<I", dec, off)[0]
            if v in (0x42544844, 0x402e0568, 0x40240000, 0x6a09e667, 0x428a2f98):
                print(f"    [in dec @dst+0x{off:x}=0x{dst+off:08x}]: 0x{v:08x}")

print("\n")
# Check 01_boot1_2ndbl load address from its ARM vector / entry stub!
with open(os.path.join(BACKUP, "partitions", "01_boot1_2ndbl_dhtb_exact.bin"), "rb") as f:
    b_2nd = f.read()
print("2ndbl first 0x100 bytes of payload (+0x200..+0x300):")
for off in range(0x200, 0x300, 16):
    words = struct.unpack_from("<4I", b_2nd, off)
    print(f"  file+0x{off:04x}: " + " ".join(f"0x{w:08x}" for w in words))

# Inspect trailing data after exact DHTB in 12_kernel_img and 13_user_img!
print("\n=== Trailing bytes after exact DHTB container in full partitions ===")
for pfn, exact_len in [("01_boot1_2ndbl.bin", 0x2b004), ("12_kernel_img_cp_modem.bin", 0xb78f34), ("13_user_img_ap_threadx.bin", 0xa8d334)]:
    with open(os.path.join(BACKUP, "partitions", pfn), "rb") as f:
        f.seek(exact_len - 0x40)
        chunk = f.read(0x400)
    tail = chunk[0x40:]
    non_ff = [i for i, x in enumerate(tail) if x != 0xff]
    end_idx = max(non_ff) + 1 if non_ff else 0
    print(f"{pfn}: after 0x{exact_len:x}, non_ff_end=+0x{end_idx:x} (abs 0x{exact_len+end_idx:x})")
    if end_idx:
        print(f"  hex (0x{end_idx:x} bytes): {tail[:end_idx].hex()}")
