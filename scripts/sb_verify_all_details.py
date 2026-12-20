import hashlib
import struct
from pathlib import Path

BACKUP = Path(r"<BACKUP_DIR>")
PARTS = BACKUP / "partitions"

# 1. Check 13_user_img_ap_threadx first 1 MiB (0x100000) SHA-256!
user_data = (PARTS / "13_user_img_ap_threadx.bin").read_bytes()
print("=== USER_IMG SHA-256 CHECKS ===")
print("First 0x100000 from 0x200:", hashlib.sha256(user_data[0x200:0x200+0x100000]).hexdigest())
print("Full data_size (0xa8cea0) from 0x200:", hashlib.sha256(user_data[0x200:0x200+0xa8cea0]).hexdigest())
print("Primary cert embedded_data_hash:   cc55619b04fb0acfb44f000083c5e61e4b8ef5d1df14fc77d213be87a0cf842b")
print("Secondary cert embedded_data_hash: 159c38225bfe93af352670de22fa3943d407160fccfd510e55ba5605aef825b8")

# Let's also verify RSA signature on USER_IMG secondary cert at 0xa8d370!
cert2 = user_data[0xa8d370:0xa8d370+0x234]
stype2 = cert2[0]
nbits2 = struct.unpack_from("<I", cert2, 4)[0]
e2 = struct.unpack_from("<I", cert2, 8)[0]
mod2 = int.from_bytes(cert2[12:12+256], "big")
dhash2 = cert2[0x10c:0x12c]
ver2 = struct.unpack_from("<I", cert2, 0x12c)[0]
sig2 = int.from_bytes(cert2[0x134:0x234], "big")
dec2 = pow(sig2, e2, mod2).to_bytes(256, "big")
print(f"USER_IMG secondary cert: stype={stype2}, nbits={nbits2}, e=0x{e2:x}, ver={ver2}")
print(f"  pubkey sha256: {hashlib.sha256(cert2[4:0x10c]).hexdigest()}")
print(f"  dhash2:        {dhash2.hex()}")
print(f"  rsa dec tail:  {dec2[-32:].hex()} (matches dhash2: {dec2[-32:] == dhash2})")

# 2. Check why 2ndbl (01_boot1_2ndbl) embedded_data_hash is e36a9d8c... and KERNEL_IMG is 8c7459d4...!
# Wait: could 2ndbl or KERNEL_IMG or USER_IMG in JioBharat_Backup have been patched or FOTA-updated, OR is there a specific slice/padding, OR let's emulate UNISOC SHA-256!
b1 = (PARTS / "01_boot1_2ndbl_dhtb_exact.bin").read_bytes()
kern = (PARTS / "12_kernel_img_cp_modem_dhtb_exact.bin").read_bytes()

def unisoc_sha256_emulate(msg: bytes) -> str:
    # Exact emulation of 0x80103d08 / 0x80103d48 / 0x80103f46!
    K = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]
    W_buf = [0]*17
    H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
    cnt = [0]*8

    def ror(x, n):
        return ((x >> n) | (x << (32 - n))) & 0xffffffff

    def update(chunk: bytes):
        r5 = len(chunk)
        for r0 in range(7, -1, -1):
            if r0 == 7:
                r1 = (r5 << 3) & 0xffffffff
            elif r0 in (0, 1, 2):
                r1 = 0
            else:
                r2 = (53 - 8 * r0) & 0xffffffff
                r1 = (r5 >> r2) & 0xffffffff
            r7 = r1 & 0xff
            r2_old = cnt[r0]
            r1_sum = r2_old + (r1 & 0xff)
            if r1_sum > 255:
                r1_c = r0 - 1
                while r1_c >= 0:
                    r2_c = cnt[r1_c]
                    cnt[r1_c] = (r2_c + 1) & 0xff
                    if r2_c == 255:
                        r1_c -= 1
                    else:
                        break
            cnt[r0] = (cnt[r0] + r7) & 0xff

        idx = 0
        rem = r5
        while rem != 0:
            # 80103db6:
            r0 = ((cnt[6] << 5) + (cnt[7] >> 3) - rem) & 0x3f
            while rem != 0 and r0 < 64:
                b = chunk[idx]
                idx += 1
                w_idx = r0 >> 2
                shift = 24 - ((r0 & 3) * 8)
                W_buf[w_idx] = (W_buf[w_idx] | (b << shift)) & 0xffffffff
                r0 += 1
                rem -= 1
            if r0 == 64:
                W = [0]*64
                for i in range(16):
                    W[i] = W_buf[i]
                    W_buf[i] = 0
                for i in range(16, 64):
                    s0 = ror(W[i-15], 7) ^ ror(W[i-15], 18) ^ (W[i-15] >> 3)
                    s1 = ror(W[i-2], 17) ^ ror(W[i-2], 19) ^ (W[i-2] >> 10)
                    W[i] = (W[i-16] + s0 + W[i-7] + s1) & 0xffffffff
                a, b, c, d, e, f, g, h = H
                for i in range(64):
                    S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)
                    ch = (e & f) ^ ((~e & 0xffffffff) & g)
                    temp1 = (h + S1 + ch + K[i] + W[i]) & 0xffffffff
                    S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)
                    maj = (a & b) ^ (a & c) ^ (b & c)
                    temp2 = (S0 + maj) & 0xffffffff
                    h = g; g = f; f = e
                    e = (d + temp1) & 0xffffffff
                    d = c; c = b; b = a
                    a = (temp1 + temp2) & 0xffffffff
                H[0] = (H[0] + a) & 0xffffffff
                H[1] = (H[1] + b) & 0xffffffff
                H[2] = (H[2] + c) & 0xffffffff
                H[3] = (H[3] + d) & 0xffffffff
                H[4] = (H[4] + e) & 0xffffffff
                H[5] = (H[5] + f) & 0xffffffff
                H[6] = (H[6] + g) & 0xffffffff
                H[7] = (H[7] + h) & 0xffffffff

    off = 0
    n = len(msg)
    while n - off >= 64:
        update(msg[off:off+64])
        off += 64
    # Final (80103f46):
    if n - off > 0:
        update(msg[off:])
    pad = bytearray(68)
    pad[0] = 0x80  # let's verify *(0x80103ff0 - 4)!
    r0 = (cnt[6] & 1) << 5
    r2 = (-r0 - (cnt[7] >> 3) + 64) & 0xffffffff
    if r2 < 9:
        r2 += 64
    for i in range(8):
        pad[r2 - 8 + i] = cnt[i]
    update(bytes(pad[:r2]))
    return b"".join(x.to_bytes(4, "big") for x in H).hex()

# Check *(0x80103ff0) and *(0x80103ff0 - 4) in 2ndbl!
off_3ff0 = 0x3ff0
ptr_k = struct.unpack_from("<I", b1, off_3ff0)[0]
print(f"2ndbl *(0x80103ff0) = 0x{ptr_k:08x}")
if 0x80100000 <= ptr_k < 0x80100000 + len(b1):
    val_m4 = struct.unpack_from("<I", b1, ptr_k - 0x80100000 - 4)[0]
    print(f"  *(ptr_k - 4) = 0x{val_m4:08x}")
    k0 = struct.unpack_from("<I", b1, ptr_k - 0x80100000)[0]
    print(f"  *(ptr_k)     = 0x{k0:08x}")

print("Emulated SHA-256 on b1[0x200:0x200+0x27180]:", unisoc_sha256_emulate(b1[0x200:0x200+0x27180]))
print("Stdlib   SHA-256 on b1[0x200:0x200+0x27180]:", hashlib.sha256(b1[0x200:0x200+0x27180]).hexdigest())

# 3. Dump 2ndbl's verified-partition table at *(0x80112d7c) + 24!
# Wait: 0x80112d7c is in .data! Remember 2ndbl's init_table unpacked .data!
# Let's unpack 2ndbl into its full memory image (0x80100000 .. 0x80150000) using init_table at 0x801002c0!

# Unpack 2ndbl's compressed .data section using sprd_lzdec3 so we can read *(0x80112d7c) + 24!
def sprd_lzdec3(src: bytes, dst_len: int) -> bytes:
    # From 0x80100238 / 0x6480 ARM scatter decompressor!
    # Wait: let's check init_table at 0x801002c0 first!
    return b""

# Print 2ndbl init_table entries at 0x2c0:
print("\n=== 2NDBL INIT_TABLE AT 0x801002c0 ===")
for i in range(4):
    fn, src, dst, sz = struct.unpack_from("<4I", b1, 0x2c0 + i*16)
    print(f"  [{i}] fn=0x{fn:08x} src=0x{src:08x} dst=0x{dst:08x} sz=0x{sz:08x}")

ptr_2d7c = struct.unpack_from("<I", b1, 0x12d7c)[0]
ptr_2d74 = struct.unpack_from("<I", b1, 0x12d74)[0]
ptr_2d78 = struct.unpack_from("<I", b1, 0x12d78)[0]
print(f"*(0x80112d74)=0x{ptr_2d74:08x}, *(0x80112d78)=0x{ptr_2d78:08x}, *(0x80112d7c)=0x{ptr_2d7c:08x}")

# Let's check if 0x8014xxxx is unpacked or uncompressed copy in init_table!
fn0, src0, dst0, sz0 = struct.unpack_from("<4I", b1, 0x2c0)
print(f"First bytes at src0 (0x{src0:08x}): {b1[src0-0x80100000 : src0-0x80100000+32].hex()}")

# 4. Inspect all 20 partitions in JioBharat_Backup/partitions/ for DHTB or other headers!
print("\n=== ALL PARTITIONS HEADER SCAN ===")
for p in sorted(PARTS.glob("*.bin")):
    if "_dhtb_exact" in p.name:
        continue
    raw = p.read_bytes()
    h16 = raw[:16]
    magic_ascii = "".join(chr(c) if 32 <= c < 127 else "." for c in h16)
    is_dhtb = raw[:8] == b"DHTB\x01\x00\x00\x00"
    extra = ""
    if is_dhtb:
        dsz = struct.unpack_from("<I", raw, 0x30)[0]
        extra = f" [DHTB v1, data_size=0x{dsz:x} ({dsz})]"
    print(f"  {p.name:40s} size={len(raw):10d} (0x{len(raw):07x}) head={h16.hex()} '{magic_ascii}'{extra}")

# 5. Search 12_kernel_img_cp_modem_dhtb_exact.bin (base 0x80a05e00) for Secure Boot / partition verification!
print("\n=== KERNEL_IMG SECURE BOOT & PARTITION VERIFICATION SEARCH ===")
for needle in [
    b"cert type invalid",
    b"cert key invalid",
    b"cert sign invalid",
    b"cert version invalid",
    b"cert is empty",
    b"verify",
    b"DHTB",
    b"MMIRES",
    b"USER_IMG",
    b"DSPCODE",
    b"userdata",
    b"sys_fs",
    struct.pack("<I", 0x402e0568),
    struct.pack("<I", 0x80a05f00),
    struct.pack("<I", 0x40240000),
]:
    pos = 0
    hits = []
    while True:
        idx = kern.find(needle, pos)
        if idx == -1:
            break
        hits.append(idx)
        pos = idx + 1
        if len(hits) >= 10:
            break
    label = needle.decode("latin1") if all(32 <= c < 127 for c in needle) else needle.hex()
    print(f"  needle {label:24s}: {len(hits)} hits -> {[hex(0x80a05e00 + h) for h in hits[:8]]}")
    if all(32 <= c < 127 for c in needle) and hits:
        for h in hits[:5]:
            s_start = max(0, h - 16)
            s_end = min(len(kern), h + 48)
            snippet = "".join(chr(c) if 32 <= c < 127 else "." for c in kern[s_start:s_end])
            print(f"    @0x{0x80a05e00+h:08x} (+0x{h:x}): {snippet}")
