import hashlib
import json
import os
import struct

BACKUP = r"<BACKUP_DIR>"

def read_u32_le(buf, off):
    return struct.unpack_from("<I", buf, off)[0]

def read_u64_le(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]

def inspect_small_regs():
    regs = {}
    for fn in ["aon_sec_402e0568.bin", "aon_strap_402e002c.bin", "boot_flag_6008.bin", "chip_id_402e00fc.bin", "systimer_4023000c.bin"]:
        p = os.path.join(BACKUP, "bootrom", fn)
        with open(p, "rb") as f:
            b = f.read()
        regs[fn] = {
            "hex_bytes": b.hex(),
            "u32_le": f"0x{read_u32_le(b, 0):08x}" if len(b) == 4 else None
        }
    return regs

def inspect_efuse():
    p = os.path.join(BACKUP, "bootrom", "efuse.bin")
    with open(p, "rb") as f:
        b = f.read()
    raw_words = [read_u32_le(b, i * 4) for i in range(64)]
    dbl_words = [raw_words[i * 2] | raw_words[i * 2 + 1] for i in range(32)]
    return {
        "sha256": hashlib.sha256(b).hexdigest(),
        "raw_words_hex": [f"0x{w:08x}" for w in raw_words],
        "dbl_words_hex": [f"0x{w:08x}" for w in dbl_words],
        "raw_bytes": b,
        "raw_words": raw_words,
        "dbl_words": dbl_words,
    }

def pkcs1_v15_unpad_public(em_bytes):
    # Expected: 0x00 0x01 0xFF...0xFF 0x00 <payload>
    if len(em_bytes) < 11 or em_bytes[0] != 0x00 or em_bytes[1] != 0x01:
        return None, "bad_header"
    try:
        sep = em_bytes.index(0x00, 2)
    except ValueError:
        return None, "no_separator"
    ps = em_bytes[2:sep]
    if len(ps) < 8 or any(x != 0xFF for x in ps):
        return None, "bad_ff_padding"
    return em_bytes[sep + 1:], "ok"

def parse_dhtb_at(buf, base_off=0, label=""):
    if base_off + 0x200 > len(buf):
        return None
    hdr = buf[base_off:base_off + 0x200]
    if hdr[:4] != b"DHTB":
        return None

    nonzero_hdr_words = {}
    for off in range(0, 0x200, 4):
        v = read_u32_le(hdr, off)
        if v != 0 or off in (0x00, 0x04, 0x28, 0x30, 0x34, 0x38, 0x3c, 0x40):
            nonzero_hdr_words[f"0x{off:03x}"] = f"0x{v:08x}"

    version = read_u32_le(hdr, 0x04)
    data_size = read_u32_le(hdr, 0x30)
    res = {
        "label": label,
        "base_offset": f"0x{base_off:x}",
        "total_buf_len": len(buf),
        "magic": hdr[:4].decode("ascii", errors="replace"),
        "version": version,
        "data_size": data_size,
        "data_size_hex": f"0x{data_size:x}",
        "header_nonzero_words": nonzero_hdr_words,
    }

    payload_off = base_off + 0x200
    if payload_off + data_size > len(buf):
        res["error"] = "payload exceeds buffer"
        return res

    payload = buf[payload_off:payload_off + data_size]
    payload_sha256 = hashlib.sha256(payload).digest()
    res["computed_payload_sha256"] = payload_sha256.hex()
    res["payload_first_32b"] = payload[:32].hex()

    sign_head_off = payload_off + data_size
    rem = len(buf) - sign_head_off
    if rem < 0x60:
        res["has_signature_trailer"] = False
        return res

    sign_head = buf[sign_head_off:sign_head_off + 0x60]
    sh_words = {}
    for off in range(0, 0x60, 4):
        v = read_u32_le(sign_head, off)
        if v != 0 or off in (0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38):
            sh_words[f"0x{off:02x}"] = f"0x{v:08x}"

    sh_data_size = read_u64_le(sign_head, 0x10)
    sh_data_offs = read_u64_le(sign_head, 0x18)
    sh_sign_size = read_u64_le(sign_head, 0x20)
    sh_sign_offs = read_u64_le(sign_head, 0x28)
    sh_cert2_size = read_u64_le(sign_head, 0x30)
    sh_cert2_offs = read_u64_le(sign_head, 0x38)

    res["has_signature_trailer"] = True
    res["sign_head_offset"] = f"0x{sign_head_off - base_off:x}"
    res["sign_head"] = {
        "raw_hex": sign_head.hex(),
        "nonzero_words": sh_words,
        "data_size_u64": f"0x{sh_data_size:x}",
        "data_offs_u64": f"0x{sh_data_offs:x}",
        "sign_size_u64": f"0x{sh_sign_size:x}",
        "sign_offs_u64": f"0x{sh_sign_offs:x}",
        "extra_cert_size_u64": f"0x{sh_cert2_size:x}",
        "extra_cert_offs_u64": f"0x{sh_cert2_offs:x}",
    }

    if sh_sign_offs == 0 or base_off + sh_sign_offs + sh_sign_size > len(buf):
        res["sign_error"] = "sign_offs/sign_size out of range or zero"
        return res

    def parse_cert(cert_off_rel, cert_size):
        c_abs = base_off + cert_off_rel
        c = buf[c_abs:c_abs + cert_size]
        if len(c) < 0x234:
            return {"error": f"cert too short ({len(c)})", "raw_hex": c.hex()}
        sign_type = read_u32_le(c, 0x00)
        key_bits = read_u32_le(c, 0x04)
        key_bytes = key_bits >> 3
        key_blob_size = key_bytes + 8
        e_bytes = c[0x08:0x0c]
        e_int = int.from_bytes(e_bytes, "big")
        n_bytes = c[0x0c:0x0c + key_bytes]
        n_int = int.from_bytes(n_bytes, "big")

        pubkey_blob = c[0x04:0x04 + key_blob_size] # [key_bits(4 LE) || e(4 BE) || N(256 BE)]
        pubkey_sha256 = hashlib.sha256(pubkey_blob).digest()
        pubkey_only_en_sha256 = hashlib.sha256(c[0x08:0x0c + key_bytes]).digest()
        pubkey_n_only_sha256 = hashlib.sha256(n_bytes).digest()

        # Also compute bit-31 stripped words as noted in brom_re_report!
        pk_words_le = [read_u32_le(pubkey_sha256, i * 4) for i in range(8)]
        pk_words_le_mask7f = [w & 0x7fffffff for w in pk_words_le]
        pk_words_be = [struct.unpack_from(">I", pubkey_sha256, i * 4)[0] for i in range(8)]
        pk_words_be_mask7f = [w & 0x7fffffff for w in pk_words_be]

        emb_data_hash = c[0x10c:0x12c]
        next_key_hash = c[0x12c:0x14c] if sign_type == 1 else None
        meta_off = 0x12c + (0x20 if sign_type == 1 else 0)
        extra_type = read_u32_le(c, meta_off)
        anti_rollback_ver = read_u32_le(c, meta_off + 4)
        sig_off = meta_off + 8
        sig_bytes = c[sig_off:sig_off + key_bytes]
        sig_int = int.from_bytes(sig_bytes, "big")

        rsa_ok = False
        unpad_status = "not_run"
        signed_msg_match = False
        decrypted_msg_hex = None
        if n_int > 0 and key_bytes == 256 and len(sig_bytes) == 256:
            em_int = pow(sig_int, e_int, n_int)
            em_bytes = em_int.to_bytes(key_bytes, "big")
            msg, unpad_status = pkcs1_v15_unpad_public(em_bytes)
            if msg is not None:
                decrypted_msg_hex = msg.hex()
                expected_signed_region = c[0x10c:sig_off]
                signed_msg_match = (msg == expected_signed_region)
                rsa_ok = signed_msg_match

        return {
            "offset_rel": f"0x{cert_off_rel:x}",
            "size": cert_size,
            "size_hex": f"0x{cert_size:x}",
            "sign_type": sign_type,
            "key_bits": key_bits,
            "rsa_e_hex_be": e_bytes.hex(),
            "rsa_e_int": e_int,
            "rsa_n_hex_be": n_bytes.hex(),
            "pubkey_blob_sha256": pubkey_sha256.hex(),
            "pubkey_blob_sha256_words_le": [f"0x{w:08x}" for w in pk_words_le],
            "pubkey_blob_sha256_words_le_bit31_cleared": [f"0x{w:08x}" for w in pk_words_le_mask7f],
            "pubkey_blob_sha256_words_be": [f"0x{w:08x}" for w in pk_words_be],
            "pubkey_blob_sha256_words_be_bit31_cleared": [f"0x{w:08x}" for w in pk_words_be_mask7f],
            "pubkey_en_only_sha256": pubkey_only_en_sha256.hex(),
            "pubkey_n_only_sha256": pubkey_n_only_sha256.hex(),
            "embedded_data_hash": emb_data_hash.hex(),
            "embedded_next_key_hash": next_key_hash.hex() if next_key_hash else None,
            "extra_type": extra_type,
            "anti_rollback_version_u32": f"0x{anti_rollback_ver:08x}",
            "anti_rollback_version_int": anti_rollback_ver,
            "signature_hex": sig_bytes.hex(),
            "pkcs1_v15_unpad": unpad_status,
            "decrypted_payload_hex": decrypted_msg_hex,
            "rsa_signature_valid_over_cert_fields": rsa_ok,
        }

    cert1 = parse_cert(sh_sign_offs, sh_sign_size)
    res["primary_cert"] = cert1
    res["payload_hash_matches_cert"] = (cert1.get("embedded_data_hash") == payload_sha256.hex())

    # Check if there is a second cert (e.g. key cert + content cert chain!)
    if sh_cert2_offs and sh_cert2_size and base_off + sh_cert2_offs + sh_cert2_size <= len(buf):
        cert2 = parse_cert(sh_cert2_offs, sh_cert2_size)
        res["secondary_cert"] = cert2
    else:
        # Also check if there are non-0xFF / non-0x00 bytes right after primary_cert!
        after_off = base_off + sh_sign_offs + sh_sign_size
        trailing = buf[after_off:min(len(buf), after_off + 0x300)]
        if trailing and any(x not in (0x00, 0xFF) for x in trailing):
            res["trailing_nonempty_after_cert1_64b"] = trailing[:64].hex()
            if len(trailing) >= 0x234:
                res["possible_adjacent_cert"] = parse_cert(sh_sign_offs + sh_sign_size, 0x254 if read_u32_le(trailing, 0) == 1 else 0x234)

    exact_end = sh_sign_offs + sh_sign_size
    if sh_cert2_offs and sh_cert2_size:
        exact_end = max(exact_end, sh_cert2_offs + sh_cert2_size)
    res["computed_total_container_bytes"] = exact_end
    res["computed_total_container_hex"] = f"0x{exact_end:x}"
    return res

def main():
    regs = inspect_small_regs()
    ef = inspect_efuse()

    print("=== SMALL REGS ===")
    print(json.dumps(regs, indent=2))

    print("\n=== EFUSE RAW (64 words) ===")
    for i in range(0, 64, 4):
        print(f"raw[{i:02d}..{i+3:02d}]: " + " ".join(ef["raw_words_hex"][i:i+4]))

    print("\n=== EFUSE DBL (32 logical words = raw[2i] | raw[2i+1]) ===")
    for i in range(0, 32, 4):
        print(f"dbl[{i:02d}..{i+3:02d}]: " + " ".join(ef["dbl_words_hex"][i:i+4]))

    targets = [
        ("00_boot0_splloader_dhtb_exact", os.path.join(BACKUP, "partitions", "00_boot0_splloader_dhtb_exact.bin")),
        ("00_boot0_splloader_full", os.path.join(BACKUP, "partitions", "00_boot0_splloader.bin")),
        ("01_boot1_2ndbl_dhtb_exact", os.path.join(BACKUP, "partitions", "01_boot1_2ndbl_dhtb_exact.bin")),
        ("12_kernel_img_cp_modem_dhtb_exact", os.path.join(BACKUP, "partitions", "12_kernel_img_cp_modem_dhtb_exact.bin")),
        ("13_user_img_ap_threadx_dhtb_exact", os.path.join(BACKUP, "partitions", "13_user_img_ap_threadx_dhtb_exact.bin")),
        ("t117_fdl1_dump_v2", os.path.join(BACKUP, "tools", "custom_build", "t117_fdl1_dump_v2.bin")),
        ("t117_fdl1_prebuilt", os.path.join(BACKUP, "tools", "t117_fdl1.bin")),
    ]

    parsed = {}
    for name, path in targets:
        with open(path, "rb") as f:
            b = f.read()
        if name == "00_boot0_splloader_full":
            # Find all occurrences of "DHTB" in boot0!
            offs = []
            pos = 0
            while True:
                idx = b.find(b"DHTB", pos)
                if idx < 0:
                    break
                offs.append(idx)
                pos = idx + 4
            print(f"\nboot0 DHTB occurrences: {[hex(x) for x in offs]}")
            parsed[name] = [parse_dhtb_at(b, off, f"{name}@0x{off:x}") for off in offs]
        else:
            parsed[name] = parse_dhtb_at(b, 0, name)

    print("\n=== DHTB PARSE SUMMARY ===")
    for k, v in parsed.items():
        if isinstance(v, list):
            for item in v:
                c1 = item.get("primary_cert", {})
                c2 = item.get("secondary_cert", item.get("possible_adjacent_cert"))
                print(f"- {item['label']}: data_size={item['data_size_hex']}, total={item.get('computed_total_container_hex')}, hdr_words={item['header_nonzero_words']}, sign_head={item.get('sign_head', {}).get('nonzero_words')}, cert1_type={c1.get('sign_type')}, cert1_pk_sha256={c1.get('pubkey_blob_sha256')}, rsa_ok={c1.get('rsa_signature_valid_over_cert_fields')}, data_hash_ok={item.get('payload_hash_matches_cert')}, has_cert2={c2 is not None}")
                if c2:
                    print(f"    cert2: type={c2.get('sign_type')}, pk_sha256={c2.get('pubkey_blob_sha256')}, rsa_ok={c2.get('rsa_signature_valid_over_cert_fields')}, data_hash={c2.get('embedded_data_hash')}")
        else:
            c1 = v.get("primary_cert", {})
            c2 = v.get("secondary_cert", v.get("possible_adjacent_cert"))
            print(f"- {v['label']}: data_size={v['data_size_hex']}, total={v.get('computed_total_container_hex')}, hdr_words={v['header_nonzero_words']}, sign_head={v.get('sign_head', {}).get('nonzero_words')}, cert1_type={c1.get('sign_type')}, cert1_pk_sha256={c1.get('pubkey_blob_sha256')}, rsa_ok={c1.get('rsa_signature_valid_over_cert_fields')}, data_hash_ok={v.get('payload_hash_matches_cert')}, has_cert2={c2 is not None}")
            if c2:
                print(f"    cert2: type={c2.get('sign_type')}, pk_sha256={c2.get('pubkey_blob_sha256')}, rsa_ok={c2.get('rsa_signature_valid_over_cert_fields')}, data_hash={c2.get('embedded_data_hash')}")

    # Partition header sweep across all 20 partitions
    print("\n=== ALL 20 PARTITIONS HEADER SWEEP ===")
    part_dir = os.path.join(BACKUP, "partitions")
    for fn in sorted(os.listdir(part_dir)):
        if not fn.endswith(".bin") or "_dhtb_exact" in fn:
            continue
        p = os.path.join(part_dir, fn)
        with open(p, "rb") as f:
            head = f.read(64)
        dhtb_check = head[:4] == b"DHTB"
        ascii_preview = "".join(chr(x) if 32 <= x < 127 else "." for x in head[:32])
        print(f"{fn:36s} | size={os.path.getsize(p):10d} | DHTB={str(dhtb_check):5s} | head16={head[:16].hex()} | ascii='{ascii_preview}'")

    # Save detailed intermediate dump
    out_tmp = r"<REPO_ROOT>\secure_boot_audit\_tmp_dhtb_efuse.json"
    os.makedirs(os.path.dirname(out_tmp), exist_ok=True)
    ef_clean = {k: v for k, v in ef.items() if k != "raw_bytes"}
    with open(out_tmp, "w", encoding="utf-8") as f:
        json.dump({"regs": regs, "efuse": ef_clean, "dhtb": parsed}, f, indent=2)

if __name__ == "__main__":
    main()
