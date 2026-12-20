#!/usr/bin/env python3
"""
UMS9117 Hardware NANDC 12-bit BCH (GF(2^14), prim=0x6111, degree 168 = 21B)
Encoder, Decoder (Berlekamp-Massey + Chien Search), and Clean Partition Extractor.

Proven exact formula for each 1024-byte subpage + 32-byte half-OOB:
  - Input polynomial m(x) feeds data[::-1] (byte 1023 -> byte 0, MSB -> LSB per byte)
  - Generator polynomial g(x) of degree 168 over GF(2^14) with primitive poly 0x6111 (t=12)
  - 21-byte parity = (m(x) * x^168 mod g(x)).to_bytes(21, "big") at soob[4:25]
"""
import hashlib
import json
import pathlib
import struct
import time

PRIM_POLY = 0x6111
GF_M = 14
GF_N = (1 << GF_M) - 1  # 16383
BCH_T = 12
ECC_BITS = GF_M * BCH_T  # 168
ECC_BYTES = ECC_BITS // 8  # 21
MASK_160 = (1 << 160) - 1
MASK_168 = (1 << 168) - 1

# Build GF(2^14) tables
ALOG = [0] * (GF_N * 2 + 2)
LOG = [0] * (GF_N + 1)

def _init_gf():
    x = 1
    for i in range(GF_N):
        ALOG[i] = x
        ALOG[i + GF_N] = x
        LOG[x] = i
        x <<= 1
        if x & (1 << GF_M):
            x ^= PRIM_POLY
    LOG[0] = -1

_init_gf()

def _build_gen_poly():
    roots = set()
    for i in range(1, 2 * BCH_T, 2):
        e = i
        while e not in roots:
            roots.add(e)
            e = (e * 2) % GF_N
    g = [1]
    for r in sorted(roots):
        ng = [0] * (len(g) + 1)
        for idx, c in enumerate(g):
            if c:
                ng[idx] ^= c
                ng[idx + 1] ^= ALOG[LOG[c] + r]
        g = ng
    val = 0
    for c in g:
        assert c in (0, 1)
        val = (val << 1) | c
    assert len(g) - 1 == ECC_BITS
    return val

GEN_POLY = _build_gen_poly()

def _build_enc_table():
    tbl = [0] * 256
    g_low = GEN_POLY & MASK_168
    for b in range(256):
        rem = b << 160
        for _ in range(8):
            if rem & (1 << 167):
                rem = ((rem << 1) & MASK_168) ^ g_low
            else:
                rem = (rem << 1) & MASK_168
        tbl[b] = rem
    return tbl

ENC_TBL = _build_enc_table()

def bch12_encode_subpage(data_1024: bytes) -> bytes:
    """Compute exact 21-byte UMS9117 NANDC BCH-12 parity for a 1024-byte subpage."""
    assert len(data_1024) == 1024
    reg = 0
    tbl = ENC_TBL
    m160 = MASK_160
    for b in reversed(data_1024):
        reg = ((reg & m160) << 8) ^ tbl[(reg >> 160) ^ b]
    return reg.to_bytes(21, "big")

def _compute_syndromes_from_rem(rem_int: int):
    """
    Codeword c(x) = m(x)*x^168 + oob_ecc(x).
    Since m(x)*x^168 = q(x)*g(x) + enc_ecc(x) and g(alpha^j) = 0 for j=1..24,
    c(alpha^j) = (enc_ecc(x) ^ oob_ecc(x)) evaluated at alpha^j!
    That reduces syndrome evaluation from 8360 bits down to ONLY 168 bits!
    """
    syn = [0] * (2 * BCH_T + 1)
    # Collect set bit positions of rem_int (0..167)
    bits = []
    v = rem_int
    pos = 0
    while v:
        if v & 1:
            bits.append(pos)
        v >>= 1
        pos += 1
    if not bits:
        return syn, False
    for j in range(1, 2 * BCH_T, 2):
        s = 0
        for p in bits:
            s ^= ALOG[(j * p) % GF_N]
        syn[j] = s
    # Even syndromes in characteristic 2: S_{2i} = (S_i)^2
    for j in range(2, 2 * BCH_T + 1, 2):
        sh = syn[j // 2]
        syn[j] = ALOG[(LOG[sh] * 2) % GF_N] if sh else 0
    has_err = any(syn[1:])
    return syn, has_err

def _berlekamp_massey(syn):
    """Standard GF(2^14) Berlekamp-Massey returning error locator polynomial C(x)."""
    C = [1] + [0] * (2 * BCH_T)
    B = [1] + [0] * (2 * BCH_T)
    L = 0
    m = 1
    b = 1
    for n in range(1, 2 * BCH_T + 1):
        d = syn[n]
        for i in range(1, L + 1):
            if C[i] and syn[n - i]:
                d ^= ALOG[LOG[C[i]] + LOG[syn[n - i]]]
        if d == 0:
            m += 1
        else:
            T = C[:]
            coef = ALOG[LOG[d] + GF_N - LOG[b]]
            for i in range(0, 2 * BCH_T + 1 - m):
                if B[i]:
                    C[i + m] ^= ALOG[LOG[coef] + LOG[B[i]]]
            if 2 * L <= n - 1:
                L = n - L
                B = T
                b = d
                m = 1
            else:
                m += 1
    return C[: L + 1], L

def bch12_correct_subpage(data_1024: bytes, oob_ecc_21: bytes):
    """
    Verify & correct up to 12 bit errors across (1024B data + 21B ECC).
    Returns (corrected_data_1024, num_data_bitflips, num_ecc_bitflips, uncorrectable).
    """
    if data_1024 == b"\xff" * 1024 and oob_ecc_21 == b"\xff" * 21:
        return data_1024, 0, 0, False
    calc_ecc = bch12_encode_subpage(data_1024)
    if calc_ecc == oob_ecc_21:
        return data_1024, 0, 0, False
    diff_int = int.from_bytes(calc_ecc, "big") ^ int.from_bytes(oob_ecc_21, "big")
    syn, has_err = _compute_syndromes_from_rem(diff_int)
    if not has_err:
        return data_1024, 0, 0, False
    sigma, L = _berlekamp_massey(syn)
    if L == 0 or L > BCH_T:
        return data_1024, 0, 0, True
    # Chien search over codeword bit positions p in [0 .. 8192 + 168 - 1 = 8359]
    # Root of sigma(x) is X_k^{-1} = alpha^{-p} = alpha^{GF_N - p}
    # Evaluate sigma(alpha^{GF_N - p}) for p = 0 .. 8359
    total_bits = 1024 * 8 + ECC_BITS  # 8360
    nonzero_terms = [(i, LOG[sigma[i]]) for i in range(1, L + 1) if sigma[i]]
    err_positions = []
    for p in range(total_bits):
        inv_exp = (GF_N - p) % GF_N
        acc = 1  # sigma[0] == 1
        for deg_i, log_ci in nonzero_terms:
            acc ^= ALOG[(log_ci + deg_i * inv_exp) % GF_N]
        if acc == 0:
            err_positions.append(p)
            if len(err_positions) == L:
                break
    if len(err_positions) != L:
        return data_1024, 0, 0, True
    buf = bytearray(data_1024)
    data_flips = 0
    ecc_flips = 0
    # Mapping of bit position p in codeword c(x) = m(x)*x^168 + ecc(x):
    #   p in [0..167]: ECC parity bit (LSB=0 .. MSB=167)
    #   p in [168..8359]: q = p - 168 in [0..8191]
    #     In bch12_encode_subpage, reversed(data_1024) feeds byte 1023 MSB first down to byte 0 LSB last!
    #     Wait: the LAST byte fed into LFSR is data_1024[0], and its LSB (bit 0) is shifted 0 extra times -> q = 0!
    #     Therefore: q = byte_idx * 8 + bit_in_byte!!
    for p in err_positions:
        if p < ECC_BITS:
            ecc_flips += 1
        else:
            q = p - ECC_BITS
            byte_idx = q >> 3
            bit_idx = q & 7
            buf[byte_idx] ^= (1 << bit_idx)
            data_flips += 1
    return bytes(buf), data_flips, ecc_flips, False

def main():
    t0 = time.time()
    backup_root = pathlib.Path(r"<BACKUP_DIR>")
    mod_root = pathlib.Path(r"<REPO_ROOT>")
    raw_nand = backup_root / "firmware" / "jiobharat_v4_full_raw_2112_verified_passB.bin"
    vbm_json = json.loads((backup_root / "manifest" / "partition_table_vbm.json").read_text(encoding="utf-8"))
    clean_dir = mod_root / "clean_base"
    clean_dir.mkdir(parents=True, exist_ok=True)

    # Self-test: inject 5 random bit flips into data and 2 into ECC and verify recovery!
    test_orig = bytes((i * 73 + 19) & 0xFF for i in range(1024))
    test_ecc = bytearray(bch12_encode_subpage(test_orig))
    test_corrupt = bytearray(test_orig)
    for b_idx, bit in [(0, 0), (17, 5), (512, 3), (999, 7), (1023, 6)]:
        test_corrupt[b_idx] ^= (1 << bit)
    test_ecc[3] ^= 0x10
    test_ecc[19] ^= 0x04
    rec, df, ef, unc = bch12_correct_subpage(bytes(test_corrupt), bytes(test_ecc))
    assert not unc and rec == test_orig and df == 5 and ef == 2, f"Self-test failed: unc={unc}, df={df}, ef={ef}"
    print("[OK] BCH-12 Berlekamp-Massey + Chien search self-test passed (7/7 injected bit errors healed)!")

    # Load partition ranges from VBM JSON
    print("VBM JSON keys:", list(vbm_json.keys()))
    regions = vbm_json.get("partitions") or vbm_json.get("regions") or vbm_json
    if isinstance(regions, dict):
        print("Regions dict keys:", list(regions.keys()))

    # Direct physical block ranges matching partitions\00..14
    targets = [
        ("00_boot0_splloader.bin", 0, 2, True),
        ("01_boot1_2ndbl.bin", 2, 2, True),
        ("12_kernel_img_cp_modem.bin", 205, 112, True),
        ("13_user_img_ap_threadx.bin", 317, 128, True),
        ("14_mmires_res_240x320.bin", 445, 192, False),
    ]

    report = []
    with raw_nand.open("rb") as f:
        for fname, start_blk, num_blks, is_dhtb in targets:
            start_page = start_blk * 64
            num_pages = num_blks * 64
            f.seek(start_page * 2112)
            raw_bytes = f.read(num_pages * 2112)
            out_main = bytearray(num_pages * 2048)
            total_df = 0
            total_ef = 0
            pages_with_flips = 0
            unc_pages = []
            for pg in range(num_pages):
                base = pg * 2112
                m0 = raw_bytes[base : base + 1024]
                m1 = raw_bytes[base + 1024 : base + 2048]
                e0 = raw_bytes[base + 2048 + 4 : base + 2048 + 25]
                e1 = raw_bytes[base + 2048 + 36 : base + 2048 + 57]
                c0, df0, ef0, u0 = bch12_correct_subpage(m0, e0)
                c1, df1, ef1, u1 = bch12_correct_subpage(m1, e1)
                out_main[pg * 2048 : pg * 2048 + 1024] = c0
                out_main[pg * 2048 + 1024 : (pg + 1) * 2048] = c1
                if df0 or ef0 or df1 or ef1:
                    pages_with_flips += 1
                    total_df += df0 + df1
                    total_ef += ef0 + ef1
                if u0 or u1:
                    unc_pages.append((start_blk + pg // 64, pg % 64, u0, u1))

            clean_bytes = bytes(out_main)
            out_path = clean_dir / fname
            out_path.write_bytes(clean_bytes)

            dhtb_ok = None
            expected_sha = None
            actual_sha = None
            if is_dhtb:
                psz = struct.unpack_from("<Q", clean_bytes, 0x30)[0]
                payload = clean_bytes[0x200 : 0x200 + psz]
                sh_off = 0x200 + psz
                _, cert_off = struct.unpack_from("<QQ", clean_bytes, sh_off + 0x20)
                expected_sha = clean_bytes[cert_off + 0x10c : cert_off + 0x12c].hex()
                actual_sha = hashlib.sha256(payload).hexdigest()
                dhtb_ok = (actual_sha == expected_sha)

            rec_info = {
                "file": fname,
                "start_block": start_blk,
                "num_blocks": num_blks,
                "data_bitflips_healed": total_df,
                "ecc_bitflips_healed": total_ef,
                "pages_healed": pages_with_flips,
                "uncorrectable_count": len(unc_pages),
                "uncorrectable_samples": unc_pages[:5],
                "dhtb_sha256_verified": dhtb_ok,
                "expected_payload_sha256": expected_sha,
                "clean_payload_sha256": actual_sha,
                "clean_file_sha256": hashlib.sha256(clean_bytes).hexdigest(),
            }
            report.append(rec_info)
            print(
                f"[{fname}] data_flips={total_df}, ecc_flips={total_ef}, "
                f"pages_healed={pages_with_flips}, uncorr={len(unc_pages)}, dhtb_sha256_match={dhtb_ok}"
            )

    (clean_dir / "bch12_clean_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Done in {time.time() - t0:.2f}s.")

if __name__ == "__main__":
    main()
