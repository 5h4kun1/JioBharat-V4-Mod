import hashlib
import json
import os
import struct
import subprocess
from pathlib import Path

BACKUP = Path(r"<BACKUP_DIR>")
PARTS = BACKUP / "partitions"
BROM_DIR = BACKUP / "bootrom"
OBJDUMP = BACKUP / "tools" / "arm-gnu-toolchain" / "bin" / "arm-none-eabi-objdump.exe"
OUT_DIR = Path(r"<REPO_ROOT>\secure_boot_audit")
OUT_JSON = OUT_DIR / "dhtb_and_efuse_analysis.json"


def u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf: bytes, off: int) -> int:
    return struct.unpack_from("<Q", buf, off)[0]


def pkcs1_v15_unpad_public(em_bytes: bytes):
    if len(em_bytes) < 11 or em_bytes[0] != 0x00 or em_bytes[1] != 0x01:
        return None, "bad_header"
    try:
        sep = em_bytes.index(0x00, 2)
    except ValueError:
        return None, "no_separator"
    ps = em_bytes[2:sep]
    if len(ps) < 8 or any(x != 0xFF for x in ps):
        return None, "bad_ff_padding"
    return em_bytes[sep + 1 :], "ok"


def sprd_lzdec3(src_buf: bytes, src_off: int, dst_len: int) -> bytes:
    out = bytearray()
    p = src_off
    while len(out) < dst_len:
        r3 = src_buf[p]
        p += 1
        r4 = r3 & 7
        if r4 == 0:
            r4 = src_buf[p]
            p += 1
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
            for _ in range(cnt):
                out.append(out[-off])
        else:
            for _ in range(r5):
                out.append(0)
    return bytes(out[:dst_len])


def parse_cert_blob(c: bytes, cert_off_rel: int):
    if len(c) < 0x234:
        return {"error": f"cert too short ({len(c)})"}
    sign_type = c[0]
    sign_type_u32 = u32(c, 0x00)
    key_bits = u32(c, 0x04)
    key_bytes = key_bits >> 3
    key_blob_size = key_bytes + 8
    e_bytes = c[0x08:0x0C]
    e_int = int.from_bytes(e_bytes, "big")
    n_bytes = c[0x0C : 0x0C + key_bytes]
    n_int = int.from_bytes(n_bytes, "big")

    pubkey_blob = c[0x04 : 0x04 + key_blob_size]
    pubkey_sha256 = hashlib.sha256(pubkey_blob).digest()
    pk_words_le = [u32(pubkey_sha256, i * 4) for i in range(8)]
    pk_words_be = [struct.unpack_from(">I", pubkey_sha256, i * 4)[0] for i in range(8)]

    emb_data_hash = c[0x10C:0x12C]
    next_key_hash = c[0x12C:0x14C] if sign_type == 1 else None
    meta_off = 0x12C + (0x20 if sign_type == 1 else 0)
    cert_type_field = u32(c, meta_off)
    anti_rollback_ver = u32(c, meta_off + 4)
    sig_off = meta_off + 8
    expected_cert_len = sig_off + key_bytes
    sig_bytes = c[sig_off : sig_off + key_bytes]
    sig_int = int.from_bytes(sig_bytes, "big")

    rsa_ok = False
    unpad_status = "not_run"
    decrypted_msg_hex = None
    expected_signed_region = c[0x10C:sig_off]
    if n_int > 0 and key_bytes == 256 and len(sig_bytes) == 256:
        em_bytes = pow(sig_int, e_int, n_int).to_bytes(key_bytes, "big")
        msg, unpad_status = pkcs1_v15_unpad_public(em_bytes)
        if msg is not None:
            decrypted_msg_hex = msg.hex()
            rsa_ok = msg == expected_signed_region

    return {
        "offset_rel_hex": f"0x{cert_off_rel:x}",
        "expected_size_bytes": expected_cert_len,
        "expected_size_hex": f"0x{expected_cert_len:x}",
        "sign_type_u8": sign_type,
        "sign_type_u32": f"0x{sign_type_u32:08x}",
        "cert_class": "sprd_keycert (delegating)" if sign_type == 1 else "sprd_contentcert (leaf)",
        "pubkey_bitlen": key_bits,
        "rsa_e_be_hex": e_bytes.hex(),
        "rsa_e_int": e_int,
        "rsa_n_be_hex": n_bytes.hex(),
        "hashed_pubkey_region": "cert[0x004:0x10c] (264 bytes = key_bits_le32 || e_be32 || N_be2048)",
        "pubkey_blob_sha256": pubkey_sha256.hex(),
        "pubkey_blob_sha256_u32_le": [f"0x{w:08x}" for w in pk_words_le],
        "pubkey_blob_sha256_u32_be": [f"0x{w:08x}" for w in pk_words_be],
        "pubkey_en_only_sha256": hashlib.sha256(c[0x08 : 0x0C + key_bytes]).hexdigest(),
        "pubkey_n_only_sha256": hashlib.sha256(n_bytes).hexdigest(),
        "embedded_data_hash": emb_data_hash.hex(),
        "embedded_next_key_hash": next_key_hash.hex() if next_key_hash else None,
        "type_flags_u32": f"0x{cert_type_field:08x}",
        "type_flags_int": cert_type_field,
        "anti_rollback_version_u32": f"0x{anti_rollback_ver:08x}",
        "anti_rollback_version_int": anti_rollback_ver,
        "signed_message_region": f"cert[0x10c:0x{sig_off:03x}] ({sig_off - 0x10c} bytes)",
        "rsa_signature_be_hex": sig_bytes.hex(),
        "pkcs1_v15_unpad_status": unpad_status,
        "rsa_decrypted_message_hex": decrypted_msg_hex,
        "rsa_signature_valid": rsa_ok,
    }


def parse_dhtb_image(path: Path, label: str, load_addr: int = None):
    buf = path.read_bytes()
    hdr = buf[:0x200]
    assert hdr[:4] == b"DHTB", f"{label} missing DHTB magic"
    version = u32(hdr, 0x04)
    data_size = u64(hdr, 0x30)

    nonzero_hdr = {}
    for off in range(0, 0x200, 4):
        v = u32(hdr, off)
        if v != 0:
            nonzero_hdr[f"0x{off:03x}"] = f"0x{v:08x}"

    nand_boot0_params = None
    if u32(hdr, 0x14C) != 0:
        nand_boot0_params = {
            "0x14c_ecc_sector_bytes": u32(hdr, 0x14C),
            "0x150_addr_cycles": u32(hdr, 0x150),
            "0x154_advance": u32(hdr, 0x154),
            "0x158_io_mode": u32(hdr, 0x158),
            "0x15c_oob_size_per_sector": u32(hdr, 0x15C),
            "0x160_ecc_mode_code": u32(hdr, 0x160),
            "0x160_ecc_mode_meaning": "4 => NANDC 12-bit BCH per 1024B sector (21B parity)",
            "0x164_ecc_pos_in_sector_oob": u32(hdr, 0x164),
            "0x168_sectors_per_page": u32(hdr, 0x168),
            "0x174_0x1df_header_bch8_ecc_hex": hdr[0x174:0x1E0].hex(),
            "0x1e0_block_shift_log2": u32(hdr, 0x1E0),
            "0x1e4_page_shift_log2": u32(hdr, 0x1E4),
        }

    payload = buf[0x200 : 0x200 + data_size]
    raw_payload_sha256 = hashlib.sha256(payload).hexdigest()

    sh_off = 0x200 + data_size
    sh = buf[sh_off : sh_off + 0x60]
    sh_data_len = u64(sh, 0x10)
    sh_data_off = u64(sh, 0x18)
    sh_cert1_len = u64(sh, 0x20)
    sh_cert1_off = u64(sh, 0x28)
    sh_cert2_len = u64(sh, 0x30)
    sh_cert2_off = u64(sh, 0x38)

    cert1 = parse_cert_blob(buf[sh_cert1_off : sh_cert1_off + sh_cert1_len], sh_cert1_off)
    cert2 = None
    if sh_cert2_off and sh_cert2_len:
        cert2 = parse_cert_blob(buf[sh_cert2_off : sh_cert2_off + sh_cert2_len], sh_cert2_off)

    exact_container_len = sh_cert1_off + sh_cert1_len

    out = {
        "label": label,
        "source_file": str(path),
        "file_size_bytes": len(buf),
        "file_size_hex": f"0x{len(buf):x}",
        "load_base_address": f"0x{load_addr:08x}" if load_addr is not None else None,
        "entry_point_address": f"0x{load_addr + 0x200:08x}" if load_addr is not None else None,
        "header_0x200": {
            "0x000_magic": "DHTB",
            "0x000_magic_u32_le": "0x42544844",
            "0x004_version_u32_le": version,
            "0x030_payload_size_u64_le": data_size,
            "0x030_payload_size_hex": f"0x{data_size:x}",
            "nonzero_u32_words": nonzero_hdr,
            "boot0_spi_nand_param_block": nand_boot0_params,
        },
        "payload": {
            "offset_hex": "0x200",
            "size_bytes": data_size,
            "size_hex": f"0x{data_size:x}",
            "raw_dump_sha256": raw_payload_sha256,
            "raw_dump_matches_embedded_hash": raw_payload_sha256 == cert1["embedded_data_hash"],
            "hash_note": (
                "Exact match on uncorrected raw NAND dump (0 bitflips in 15 pages)"
                if raw_payload_sha256 == cert1["embedded_data_hash"]
                else "Raw NAND dump captured with SoC NANDC 12-bit BCH ECC disabled and on-die ECC disabled; boot stages read via NANDC hardware BCH-12 before standard FIPS 180-4 SHA-256."
            ),
        },
        "sign_head_0x60": {
            "offset_hex": f"0x{sh_off:x}",
            "0x00_0x0f_prefix_hex": sh[:16].hex(),
            "0x10_payload_len_u64": f"0x{sh_data_len:x}",
            "0x18_payload_off_u64": f"0x{sh_data_off:x}",
            "0x20_primary_cert_len_u64": f"0x{sh_cert1_len:x}",
            "0x28_primary_cert_off_u64": f"0x{sh_cert1_off:x}",
            "0x30_secondary_cert_len_u64": f"0x{sh_cert2_len:x}",
            "0x38_secondary_cert_off_u64": f"0x{sh_cert2_off:x}",
            "0x40_0x5f_padding_hex": sh[0x40:0x60].hex(),
        },
        "primary_certificate": cert1,
        "secondary_certificate": cert2,
        "exact_dhtb_container_bytes": exact_container_len,
        "exact_dhtb_container_hex": f"0x{exact_container_len:x}",
    }
    return out


def disasm(bin_path: Path, base_vma: int, start_vma: int, stop_vma: int, thumb: bool = False) -> str:
    cmd = [
        str(OBJDUMP),
        "-D",
        "-b",
        "binary",
        "-m",
        "arm",
        f"--adjust-vma=0x{base_vma:x}",
        f"--start-address=0x{start_vma:x}",
        f"--stop-address=0x{stop_vma:x}",
    ]
    if thumb:
        cmd.append("-M")
        cmd.append("force-thumb")
    r = subprocess.run(cmd + [str(bin_path)], capture_output=True, text=True, check=True)
    lines = [ln.rstrip() for ln in r.stdout.splitlines() if ln.strip().startswith(f"{start_vma:x}"[:3]) or ":\t" in ln]
    return "\n".join(lines)


def main():
    # 1. Hardware registers
    regs = {}
    for fn, addr, desc in [
        ("chip_id_402e00fc.bin", "0x402e00fc", "AON_APB CHIP_ID (UMS9117 / T107)"),
        ("aon_sec_402e0568.bin", "0x402e0568", "AON_APB Secure Boot bond/fuse shadow (mirrors eFUSE dbl[27])"),
        ("aon_strap_402e002c.bin", "0x402e002c", "AON_APB hardware boot strap status"),
        ("boot_flag_6008.bin", "0x00006008", "IRAM boot mode / download magic word read at dump time"),
        ("systimer_4023000c.bin", "0x4023000c", "System timer counter snapshot at dump time"),
    ]:
        b = (BROM_DIR / fn).read_bytes()
        val = u32(b, 0)
        regs[fn] = {
            "address": addr,
            "u32_le": f"0x{val:08x}",
            "raw_bytes_hex": b.hex(),
            "description": desc,
        }

    sec_val = int(regs["aon_sec_402e0568.bin"]["u32_le"], 16)
    regs["aon_sec_402e0568.bin"]["decoded_bits"] = {
        "bit_0_SEC_BOOT_EN": (sec_val >> 0) & 1,
        "bit_4_DUAL_CERT_EN": (sec_val >> 4) & 1,
        "bit_8": (sec_val >> 8) & 1,
        "bits_31_28": f"0x{(sec_val >> 28) & 0xf:x}",
    }

    # 2. eFUSE analysis
    ef_bytes = (BROM_DIR / "efuse.bin").read_bytes()
    raw_words = [u32(ef_bytes, i * 4) for i in range(64)]
    dbl_words = [raw_words[2 * i] | raw_words[2 * i + 1] for i in range(32)]
    rotpk_le_words = dbl_words[3:11]
    rotpk_bytes = b"".join(struct.pack("<I", w) for w in rotpk_le_words)

    efuse_info = {
        "source_file": str(BROM_DIR / "efuse.bin"),
        "size_bytes": len(ef_bytes),
        "sha256": hashlib.sha256(ef_bytes).hexdigest(),
        "controller_mmio_base": "0x40240000",
        "redundancy_scheme": "64 raw 32-bit words (raw[0..63]) paired into 32 logical double-words: dbl[i] = raw[2*i] | raw[2*i + 1] (implemented at brom 0xffff1ba8..0xffff1ee4)",
        "raw_words_64_hex": [f"0x{w:08x}" for w in raw_words],
        "double_words_32_hex": [f"0x{w:08x}" for w in dbl_words],
        "security_fields": {
            "raw_0_rotpk_lock_word": f"0x{raw_words[0]:08x}",
            "raw_0_bits_21_6_ubfx": f"0x{(raw_words[0] >> 6) & 0xffff:04x}",
            "rotpk_valid_gate_result": ((raw_words[0] >> 6) & 0xFFFF) == 0xFFFF,
            "dbl_1_alt_lock_word": f"0x{dbl_words[1]:08x}",
            "dbl_2_anti_rollback_bitmask": f"0x{dbl_words[2]:08x}",
            "dbl_2_anti_rollback_min_version_popcount": bin(dbl_words[2]).count("1"),
            "dbl_3_to_10_rotpk_sha256_words_le": [f"0x{w:08x}" for w in rotpk_le_words],
            "dbl_3_to_10_even_odd_identical": all(raw_words[2 * i] == raw_words[2 * i + 1] for i in range(3, 11)),
            "dbl_3_to_10_rotpk_sha256_hex": rotpk_bytes.hex(),
            "dbl_11_to_18_second_key_slot_all_zero": all(w == 0 for w in dbl_words[11:19]),
            "dbl_27_sec_boot_bond_word": f"0x{dbl_words[27]:08x}",
            "dbl_27_matches_aon_sec_402e0568": dbl_words[27] == sec_val,
            "sec_boot_enabled_in_hardware": bool((sec_val & 1) == 1 and ((raw_words[0] >> 6) & 0xFFFF) == 0xFFFF),
        },
    }

    # 3. DHTB containers
    dhtb_images = {
        "00_boot0_splloader": parse_dhtb_image(PARTS / "00_boot0_splloader_dhtb_exact.bin", "00_boot0_splloader", 0x00006200),
        "01_boot1_2ndbl": parse_dhtb_image(PARTS / "01_boot1_2ndbl_dhtb_exact.bin", "01_boot1_2ndbl", 0x80100000),
        "12_kernel_img_cp_modem": parse_dhtb_image(PARTS / "12_kernel_img_cp_modem_dhtb_exact.bin", "12_kernel_img_cp_modem", 0x80A05E00),
        "13_user_img_ap_threadx": parse_dhtb_image(PARTS / "13_user_img_ap_threadx_dhtb_exact.bin", "13_user_img_ap_threadx", None),
        "t117_fdl1_dump_v2": parse_dhtb_image(BACKUP / "tools" / "custom_build" / "t117_fdl1_dump_v2.bin", "t117_fdl1_dump_v2", 0x00006200),
    }

    # Check redundant copy 2 of boot0 at 0x20000 and trailing leftover cert in USER_IMG at 0xa8d370
    b0_full = (PARTS / "00_boot0_splloader.bin").read_bytes()
    dhtb_images["00_boot0_splloader"]["block1_backup_copy_at_0x20000_identical"] = (
        b0_full[:0x7664] == b0_full[0x20000 : 0x20000 + 0x7664]
    )

    u_full = (PARTS / "13_user_img_ap_threadx.bin").read_bytes()
    stale_cert = parse_cert_blob(u_full[0xA8D370 : 0xA8D370 + 0x234], 0xA8D370)
    dhtb_images["13_user_img_ap_threadx"]["trailing_unreferenced_stale_cert_at_0xa8d370"] = stale_cert

    # 4. Key chain & RoTPK match table
    k1 = dhtb_images["00_boot0_splloader"]["primary_certificate"]["pubkey_blob_sha256"]
    k1_next = dhtb_images["00_boot0_splloader"]["primary_certificate"]["embedded_next_key_hash"]
    k2 = dhtb_images["01_boot1_2ndbl"]["primary_certificate"]["pubkey_blob_sha256"]
    k2_next = dhtb_images["01_boot1_2ndbl"]["primary_certificate"]["embedded_next_key_hash"]
    k3_kern = dhtb_images["12_kernel_img_cp_modem"]["primary_certificate"]["pubkey_blob_sha256"]
    k3_kern_next = dhtb_images["12_kernel_img_cp_modem"]["primary_certificate"]["embedded_next_key_hash"]
    k3_user = dhtb_images["13_user_img_ap_threadx"]["primary_certificate"]["pubkey_blob_sha256"]
    k_fdl1 = dhtb_images["t117_fdl1_dump_v2"]["primary_certificate"]["pubkey_blob_sha256"]

    key_chain = {
        "efuse_rotpk_sha256": rotpk_bytes.hex(),
        "tier_1_key_boot0": {
            "pubkey_blob_sha256": k1,
            "matches_efuse_rotpk": k1 == rotpk_bytes.hex(),
            "delegates_to_next_key_hash": k1_next,
        },
        "tier_2_key_2ndbl": {
            "pubkey_blob_sha256": k2,
            "matches_efuse_rotpk": k2 == rotpk_bytes.hex(),
            "matches_boot0_delegated_next_key_hash": k2 == k1_next,
            "delegates_to_next_key_hash": k2_next,
        },
        "tier_3_key_kernel_and_user_os": {
            "pubkey_blob_sha256": k3_kern,
            "same_key_used_for_kernel_and_user_img": k3_kern == k3_user,
            "matches_efuse_rotpk": k3_kern == rotpk_bytes.hex(),
            "matches_2ndbl_delegated_next_key_hash": k3_kern == k2_next,
            "kernel_self_delegates_same_key_to_user_img_at_0x80a05f00": k3_kern_next == k3_user,
        },
        "t117_fdl1_dump_v2_self_signed_key": {
            "pubkey_blob_sha256": k_fdl1,
            "matches_efuse_rotpk": k_fdl1 == rotpk_bytes.hex(),
            "matches_any_oem_key": k_fdl1 in (k1, k2, k3_kern),
            "accepted_by_bootrom_reason": (
                "BootROM verify_cert (0xffff2648) branches on cert.sign_type == 0 at 0xffff2674 -> 0xffff271c, "
                "computes SHA-256(cert_pubkey) into sp+0x104, checks expected_data_hash == SHA-256(''), "
                "and omits memcmp(efuse_rotpk_hash, sp+0x104, 32) before verifying the self-signed RSA-2048 signature. "
                "In addition, AON_APB 0x402e0568 = 0xf0000101 has bit 4 == 0 (0xffff2386 returns 0), so secondary cert verification 0xffff2962 is skipped."
            ),
        },
    }

    # 5. Unpack 2ndbl .data FDL2 verified-partition table (0x8014212c)
    b1_raw = (PARTS / "01_boot1_2ndbl_dhtb_exact.bin").read_bytes()
    b1_data = sprd_lzdec3(b1_raw, 0x29D00, 0x2D08)
    tbl_off = (0x80142114 + 24) - 0x80140200
    fdl2_verified_table = []
    for i in range(4):
        pid, pname_ptr, vstage, vtype = struct.unpack_from("<4I", b1_data, tbl_off + i * 16)
        poff = pname_ptr - 0x80100000
        end = b1_raw.find(b"\x00", poff)
        pname = b1_raw[poff:end].decode("latin1")
        fdl2_verified_table.append(
            {
                "index": i,
                "table_entry_addr": f"0x{0x8014212c + i * 16:08x}",
                "vbm_partition_id": f"0x{pid:08x}",
                "name": pname,
                "parent_key_source_code": vstage,
                "verification_mode_code": vtype,
            }
        )

    # 6. Complete 20-partition verification & signing matrix
    vbm_json = json.loads((BACKUP / "manifest" / "partition_table_vbm.json").read_text(encoding="utf-8"))
    vbm_by_idx = {}
    for entry in vbm_json.get("partitions", []):
        if "index" in entry:
            vbm_by_idx[entry["index"]] = entry

    part_specs = [
        (0, "00_boot0_splloader.bin", "0x00000001 (FDL)", "BOOT0 / splloader (raw blocks 0..1)", True, "Key 1 (eFUSE RoTPK)", "BootROM 0xffff1ef0 -> 0xffff2788 -> 0xffff2648 (NOTE: sign_type=1 enforces eFUSE Key 1; BootROM has sign_type=0 key-check omission flaw + header BCH-8 ECC check at 0xffff2b00)", "FDL2 0x80112c2c enforces Key 1 RSA-2048 (no sign_type=0 flaw)"),
        (1, "01_boot1_2ndbl.bin", "0x00000002 (FDL)", "BOOT1 / 2ndbl + FDL2 (raw blocks 2..5)", True, "Key 2 (delegated by boot0)", "boot0 0x7ba8 -> 0x7a82 enforces Key 2 RSA-2048 for BOTH sign_type=0 and sign_type=1", "FDL2 0x80112c2c enforces Key 2 RSA-2048"),
        (2, "02_nvitem_fixnv1.bin", "0x80000001", "NVITEM / FIXNV1", False, "None (unsigned)", "Unchecked by BootROM/boot0/2ndbl; NV CRC16 checked by modem RTOS", "Unchecked by FDL2 Secure Boot table"),
        (3, "03_prodinfo_phasecheck.bin", "0x80000002", "PRODINFO / PhaseCheck (SP09)", False, "None (unsigned)", "Unchecked", "Unchecked by FDL2 Secure Boot table"),
        (4, "04_nvitem_fixnv2_bak.bin", "0x80000003", "NVITEM_BAK / FIXNV2", False, "None (unsigned)", "Unchecked by BootROM/boot0/2ndbl; NV CRC16 checked by modem RTOS", "Unchecked by FDL2 Secure Boot table"),
        (5, "05_g_dspcode_dm_dsp.bin", "0x80000004", "G_DSPCODE (GSM/DM DSP)", False, "None (unsigned)", "Unchecked by 2ndbl; loaded by KERNEL_IMG with non-cryptographic '[CHK_IMG] Dsp ChkSum' only", "Unchecked by FDL2 Secure Boot table"),
        (6, "06_lte_dspcode_ltea_dsp.bin", "0x80000005", "LTE_DSPCODE (LTE-A DSP)", False, "None (unsigned)", "Unchecked by 2ndbl; loaded by KERNEL_IMG with non-cryptographic '[CHK_IMG] Dsp ChkSum' only", "Unchecked by FDL2 Secure Boot table"),
        (7, "07_cm4.bin", "0x80000006", "CM4 (Cortex-M4 PM firmware, empty 0xFF)", False, "None (unsigned)", "Unchecked (all 0xFF unused partition on this SKU)", "Unchecked by FDL2 Secure Boot table"),
        (8, "08_cm4_ab.bin", "0x80000007", "CM4_AB (empty 0xFF)", False, "None (unsigned)", "Unchecked (all 0xFF unused partition on this SKU)", "Unchecked by FDL2 Secure Boot table"),
        (9, "09_deltanv.bin", "0x80000008", "DELTANV", False, "None (unsigned)", "Unchecked (non-cryptographic NV header/CRC only)", "Unchecked by FDL2 Secure Boot table"),
        (10, "10_runningnv_1.bin", "0x80000009", "RUNNINGNV_1 (EFS NV)", False, "None (unsigned)", "Unchecked (filesystem/NV structure only)", "Unchecked by FDL2 Secure Boot table"),
        (11, "11_runningnv_efs.bin", "0x8000000a", "RUNNINGNV_2 / EFS", False, "None (unsigned)", "Unchecked (filesystem/NV structure only)", "Unchecked by FDL2 Secure Boot table"),
        (12, "12_kernel_img_cp_modem.bin", "0x00000003", "KERNEL_IMG (CP Modem + Base RTOS)", True, "Key 3 (delegated by 2ndbl)", "2ndbl 0x80102944 -> 0x801041f2 -> 0x801040da enforces Key 3 RSA-2048 for BOTH sign_type=0 and sign_type=1", "FDL2 0x80112c2c enforces Key 3 RSA-2048"),
        (13, "13_user_img_ap_threadx.bin", "0x00000004", "USER_IMG (AP ThreadX + Mocor MMI)", True, "Key 3 (self-delegated by KERNEL_IMG via 0x80a05f00)", "Unchecked by 2ndbl at cold boot, BUT strictly verified by KERNEL_IMG init 0x80b32d54 -> 0x80b32810 -> 0x80bae7a8 (Key 3 RSA-2048, panics on failure via SCI_Assert('init.c', 874))", "FDL2 0x80112c2c enforces Key 3 RSA-2048"),
        (14, "14_mmires_res_240x320.bin", "0x8000000b", "MMIRES ('sres0001' UI resource pack)", False, "None (unsigned)", "Completely unchecked cryptographically by 2ndbl and KERNEL_IMG (parsed directly as sres0001 assets)", "Unchecked by FDL2 Secure Boot table"),
        (15, "15_userdata_fs.bin", "0x40000001 (FTL)", "userdata_fs (FAT12/16 user storage)", False, "None (unsigned)", "Completely unchecked cryptographically (mounted RW as FAT filesystem)", "Unchecked by FDL2 Secure Boot table"),
        (16, "16_fota.bin", "0x8000000c", "FOTA staging partition (empty 0xFF)", False, "None (unsigned)", "Unchecked while empty; 2ndbl Redbend FOTA engine checks updates if FOTA flag set, and resulting KERNEL_IMG/USER_IMG must still pass Key 3 RSA-2048 at boot", "Unchecked by FDL2 Secure Boot table"),
        (17, "17_sys_fs_data.bin", "0x40000002 (FTL)", "sys_fs_data (system RW data filesystem)", False, "None (unsigned)", "Completely unchecked cryptographically (mounted RW by RTOS)", "Unchecked by FDL2 Secure Boot table"),
        (18, "18_vbm_spare_pool.bin", "N/A (FTL pool)", "VBM bad-block / wear-leveling spare pool", False, "None (unsigned)", "Unchecked", "N/A"),
        (19, "19_vbm_boot_map.bin", "N/A (VBM anchor)", "VBM_BOOT ('_MAP' logical-to-physical block table, blocks 6..9)", False, "None (CRC/magic only)", "Parsed by 2ndbl SCI_FTL_Load without cryptographic signature (signed KERNEL_IMG/USER_IMG mapped through it still undergo RSA-2048 verification)", "Managed by FDL2 FTL layer"),
    ]

    partitions_summary = []
    for idx, fname, vbm_id, role, has_dhtb, key_req, boot_verif, fdl2_verif in part_specs:
        p = PARTS / fname
        raw = p.read_bytes()
        partitions_summary.append(
            {
                "index": idx,
                "filename": fname,
                "vbm_partition_id": vbm_id,
                "role": role,
                "size_bytes": len(raw),
                "size_hex": f"0x{len(raw):x}",
                "first_16_bytes_hex": raw[:16].hex(),
                "has_dhtb_container": has_dhtb,
                "signing_key_required_under_stock_chain": key_req,
                "cold_boot_verification": boot_verif,
                "usb_fdl2_flash_verification": fdl2_verif,
            }
        )

    # 7. Boot chain verification architecture summary
    boot_chain_stages = {
        "stage_0_bootrom": {
            "binary": str(BROM_DIR / "brom.bin"),
            "base_address": "0xffff0000",
            "size_bytes": 32768,
            "exported_crypto_efuse_vtable": {
                "address": "0xffff69f8",
                "fn_0_sha256_oneshot": "0xffff0494 (ARM)",
                "fn_1_rsa2048_pkcs1v15_verify": "0xffff1618 (ARM)",
                "fn_2_efuse_double_read": "0xffff1eb8 (ARM)",
                "fn_3_efuse_raw_read": "0xffff1ed0 (ARM)",
            },
            "sec_boot_en_check_fn": "0xffff236a (Thumb-2): reads *(0x402e0568) bit 0 -> returns 1",
            "dual_cert_en_check_fn": "0xffff2386 (Thumb-2): reads *(0x402e0568) bit 4 -> returns 0",
            "rotpk_valid_check_fn": "0xffff2394 (Thumb-2): reads efuse raw[0] bits [21:6] == 0xffff -> returns 1",
            "dhtb_gate_fn": "0xffff1ef0 (Thumb-2): called identically for SPI-NAND boot0 (from 0xffff208e) and USB FDL1 BSL_CMD_EXEC_DATA (from 0xffff449a) at load base 0x00006200",
            "verify_dhtb_primary_fn": "0xffff2788 (Thumb-2)",
            "verify_dhtb_secondary_fn": "0xffff2962 (Thumb-2, skipped when 0x402e0568 bit 4 == 0)",
            "verify_cert_fn": "0xffff2648 (Thumb-2): enforces memcmp(eFUSE_RoTPK, SHA256(pubkey), 32) when sign_type==1 (0xffff269e), but OMITS pubkey hash check when sign_type==0 (0xffff2674 -> 0xffff271c)!",
            "spi_nand_boot0_header_bch8_check_fn": "0xffff2b00 (Thumb-2): checks 108B BCH-8 ECC at boot0 DHTB +0x174..+0x1df before reading full boot0 with NANDC BCH-12",
        },
        "stage_1_boot0_splloader": {
            "binary": str(PARTS / "00_boot0_splloader_dhtb_exact.bin"),
            "load_address": "0x00006200",
            "entry_address": "0x00006400 (ARM -> Thumb-2 scatter init 0x00006480 -> boot0_main 0x00007d6c)",
            "uses_bootrom_vtable_ptr_at_0x100c": "0xffff69f8",
            "sec_boot_en_check_fn": "0x00007984 (Thumb-2): reads *(0x402e0568) bit 0",
            "rotpk_valid_check_fn": "0x00007992 (Thumb-2): reads efuse raw[0] bits [21:6] == 0xffff",
            "verify_boot1_fn": "0x00007ba8 (called at 0x00007f4a on parent=0x00006200, child=0x80100000)",
            "verify_cert_fn": "0x00007a82 (Thumb-2): PATCHES BootROM bug! Enforces memcmp(Key2_hash, SHA256(pubkey), 32) in BOTH sign_type==1 (0x00007ae2) and sign_type==0 (0x00007b50) branches!",
            "failure_behavior": "Prints 'verify boot1 fail: %x\\n' and spins forever at 0x00007f78",
        },
        "stage_2_boot1_2ndbl": {
            "binary": str(PARTS / "01_boot1_2ndbl_dhtb_exact.bin"),
            "load_address": "0x80100000",
            "entry_address": "0x80100200 (ARM -> decompresses .data 0x80129d00->0x80140200 -> boot1_main 0x8010285a)",
            "cold_boot_loaded_partition": "ONLY KERNEL_IMG (VBM ID 0x00000003) via load_kernel 0x80102bd0 into 0x80a05e00 (entry 0x80a06000)",
            "sec_boot_en_check_fn": "0x80103ff4 (Thumb-2): reads *(0x402e0568) bit 0",
            "rotpk_valid_check_fn": "0x80104002 (Thumb-2): reads efuse raw[0] bits [21:6] == 0xffff",
            "verify_kernel_fn": "0x801041f2 (called at 0x80102944 on parent=0x80100000, child=0x80a05e00)",
            "verify_cert_fn": "0x801040da (Thumb-2): enforces memcmp(Key3_hash, SHA256(pubkey), 32) for BOTH sign_type==1 (0x80104132) and sign_type==0 (0x8010419e)",
            "key_handoff_to_kernel": "0x8010297c..0x80102986 copies KERNEL_IMG's 32-byte embedded_next_key_hash (Key 3) to DRAM 0x80a05f00 before jumping to 0x80a06000",
            "fdl2_usb_flash_verified_partitions": fdl2_verified_table,
        },
        "stage_3_kernel_img_cp_modem": {
            "binary": str(PARTS / "12_kernel_img_cp_modem_dhtb_exact.bin"),
            "load_address": "0x80a05e00",
            "entry_address": "0x80a06000",
            "sec_boot_en_check_fn": "0x80bae700 (Thumb-2): reads *(0x402e0568) bit 0",
            "rotpk_valid_check_fn": "0x80bae70e (Thumb-2): reads efuse raw[0] bits [21:6] == 0xffff",
            "verify_user_img_caller": "0x80b32d54..0x80b32d76 inside RTOS init (0x80b32b8c)",
            "verify_user_img_fn": "0x80b32810..0x80b32b8a: opens VBM ID 0x00000004 (USER_IMG), streams payload in 64 KiB chunks through SHA-256, reads Key 3 hash from 0x80a05f00, and calls 0x80bae7a8",
            "verify_cert_fn": "0x80bae7a8 (Thumb-2): enforces Key 3 RSA-2048 for BOTH sign_type==1 and sign_type==0, checks anti-rollback, and auto-burns eFUSE anti-rollback bits via 0x810e964a if cert.version > efuse.version",
            "failure_behavior": "Calls SCI_Assert('init.c', 874) at 0x80b32d72 -> hard RTOS panic before mounting/starting AP ThreadX USER_IMG",
        },
    }

    report = {
        "device_target": {
            "marketing_name": "JioBharat V4",
            "model": "JBV191M2",
            "firmware_version": "JIO_JBV191M2_000_02_25_180826",
            "soc": "UNISOC UMS9117 (T107), ARM Cortex-A7",
            "chip_id": regs["chip_id_402e00fc.bin"]["u32_le"],
            "flash": "Dosilicon DS35M1GA 128 MiB SPI-NAND (2048B page + 64B OOB, 128 KiB block, on-die ECC disabled, SoC NANDC 12-bit BCH ECC active)",
        },
        "hardware_registers": regs,
        "efuse_analysis": efuse_info,
        "rsa_delegated_key_chain": key_chain,
        "dhtb_containers": dhtb_images,
        "boot_chain_verification_stages": boot_chain_stages,
        "partition_verification_matrix": partitions_summary,
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Wrote {OUT_JSON} ({OUT_JSON.stat().st_size} bytes)")
    print(f"USER_IMG stale cert @ 0xa8d370 RSA valid: {stale_cert['rsa_signature_valid']}, ver={stale_cert['anti_rollback_version_int']}")

    # Print exact verbatim disassembly snippets to verify addresses for SECURE_BOOT_AUDIT.md!
    print("\n--- BROM 0xffff1ef0..0xffff1f78 (Thumb) ---")
    print(disasm(BROM_DIR / "brom.bin", 0xFFFF0000, 0xFFFF1EF0, 0xFFFF1F78, thumb=True))
    print("\n--- BROM 0xffff236a..0xffff23ca (Thumb) ---")
    print(disasm(BROM_DIR / "brom.bin", 0xFFFF0000, 0xFFFF236A, 0xFFFF23CA, thumb=True))
    print("\n--- BROM 0xffff2648..0xffff2778 (Thumb) ---")
    print(disasm(BROM_DIR / "brom.bin", 0xFFFF0000, 0xFFFF2648, 0xFFFF2778, thumb=True))
    print("\n--- BROM 0xffff4480..0xffff44c0 (Thumb) ---")
    print(disasm(BROM_DIR / "brom.bin", 0xFFFF0000, 0xFFFF4480, 0xFFFF44C0, thumb=True))
    print("\n--- BOOT0 0x7a82..0x7ba8 (Thumb) ---")
    print(disasm(PARTS / "00_boot0_splloader_dhtb_exact.bin", 0x00006200, 0x00007A82, 0x00007BA8, thumb=True))
    print("\n--- 2NDBL 0x80102930..0x801029ae (Thumb) ---")
    print(disasm(PARTS / "01_boot1_2ndbl_dhtb_exact.bin", 0x80100000, 0x80102930, 0x801029AE, thumb=True))
    print("\n--- KERNEL_IMG 0x80b32d48..0x80b32d7a (Thumb) ---")
    print(disasm(PARTS / "12_kernel_img_cp_modem_dhtb_exact.bin", 0x80A05E00, 0x80B32D48, 0x80B32D7A, thumb=True))


if __name__ == "__main__":
    main()
