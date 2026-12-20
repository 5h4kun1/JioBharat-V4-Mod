#!/usr/bin/env python3
"""
unpack_sprd_ftl.py - Spreadtrum/UNISOC NAND FTL Reconstructor & FAT12/VFAT Extractor
Target: JioBharat V4 (JBV191M2, UNISOC UMS9117 / Dosilicon DS35M1GA 1Gbit SPI-NAND, 2048+64B pages)

Reconstructs clean logical block device images from Spreadtrum BSD/NFTL NAND partitions
using 64-byte OOB tags (dual 1024+32B subpages per 2KB NAND page, 63 data pages/block,
7-bit modular wear-leveling generation counter + intra-block sequential log ordering)
and extracts all directories/files (preserving timestamps) from `15_userdata_fs` and `17_sys_fs_data`,
while also cataloging FTL/VNTS metadata on `10_runningnv_1` and `11_runningnv_efs`.
"""

import argparse
import datetime
import functools
import hashlib
import json
import os
import struct
from pathlib import Path

DEFAULT_RAW = r"<BACKUP_DIR>\firmware\jiobharat_v4_full_raw_2112_verified_passB.bin"
DEFAULT_OUTDIR = r"<REPO_ROOT>\ftl_filesystems"

PAGE_MAIN = 2048
PAGE_OOB = 64
PAGE_RAW = 2112
PAGES_PER_BLOCK = 64
DATA_PAGES_PER_LBN = 63
SUBPAGE_SIZE = 1024
SECTORS_PER_LBN = DATA_PAGES_PER_LBN * 2  # 126 x 1024B logical sectors per Logical Block Number


def compare_ftl_records(a: tuple, b: tuple) -> int:
    """Compare two FTL subpage records (gen, blk, pg, s, ...) using 7-bit modular serial arithmetic.
    Returns <0 if a is older than b, >0 if a is newer than b.
    """
    gen_a, blk_a, pg_a, s_a = a[0], a[1], a[2], a[3]
    gen_b, blk_b, pg_b, s_b = b[0], b[1], b[2], b[3]
    if gen_a != gen_b:
        diff = (gen_a - gen_b) & 0x7F
        return 1 if (0 < diff < 64) else -1
    if blk_a == blk_b:
        if (pg_a, s_a) != (pg_b, s_b):
            return 1 if (pg_a, s_a) > (pg_b, s_b) else -1
        return 0
    return 1 if (blk_a, pg_a, s_a) > (blk_b, pg_b, s_b) else -1


def decode_fat_datetime(date_u16: int, time_u16: int, tenths: int = 0) -> tuple[str, float | None]:
    if date_u16 == 0:
        return "", None
    year = 1980 + ((date_u16 >> 9) & 0x7F)
    month = max(1, min(12, (date_u16 >> 5) & 0x0F))
    day = max(1, min(31, date_u16 & 0x1F))
    hour = min(23, (time_u16 >> 11) & 0x1F)
    minute = min(59, (time_u16 >> 5) & 0x3F)
    second = min(59, (time_u16 & 0x1F) * 2 + (tenths // 100))
    try:
        dt = datetime.datetime(year, month, day, hour, minute, second)
        return dt.strftime("%Y-%m-%d %H:%M:%S"), dt.timestamp()
    except ValueError:
        return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d}", None


def format_fat_attr(attr: int) -> str:
    flags = []
    if attr & 0x01:
        flags.append("RO")
    if attr & 0x02:
        flags.append("HID")
    if attr & 0x04:
        flags.append("SYS")
    if attr & 0x08:
        flags.append("VOL")
    if attr & 0x10:
        flags.append("DIR")
    if attr & 0x20:
        flags.append("ARC")
    return "|".join(flags) if flags else "NONE"


def reconstruct_ftl_partition(
    raw_file,
    name: str,
    start_block: int,
    end_block: int,
    logical_blocks: int | None = None,
) -> tuple[bytearray, dict]:
    num_phys_blocks = end_block - start_block + 1
    erase_counts = []
    block_summaries = []
    sector_history: dict[int, list[tuple]] = {}
    deleted_dir_traces = []
    max_lbn_seen = 0
    total_valid_subpages = 0
    invalid_tags = []

    for blk in range(start_block, end_block + 1):
        raw_file.seek(blk * PAGES_PER_BLOCK * PAGE_RAW)
        bdata = raw_file.read(PAGES_PER_BLOCK * PAGE_RAW)

        # Page 0 is always the Spreadtrum FTL physical eraseblock header
        p0_main = bdata[:PAGE_MAIN]
        p0_oob = bdata[PAGE_MAIN:PAGE_RAW]
        ec = p0_oob[3]
        ec_inv = p0_oob[35]
        ec_valid = (p0_oob[25:29] == b"\x00\xfe\xff\xff") and ((ec ^ ec_inv) == 0xFF)
        if ec_valid:
            erase_counts.append(ec)

        blk_subpages = 0
        blk_lbns = set()
        blk_gens = set()

        for pg in range(1, PAGES_PER_BLOCK):
            p_off = pg * PAGE_RAW
            main = bdata[p_off : p_off + PAGE_MAIN]
            oob = bdata[p_off + PAGE_MAIN : p_off + PAGE_RAW]
            for s in range(2):
                soob = oob[s * 32 : (s + 1) * 32]
                if soob == b"\xff" * 32:
                    continue
                t = soob[25:29]
                h = soob[0:4]
                lpg = t[0]
                w16 = t[1] | (t[2] << 8)
                if t[3] != 0xFF or (w16 & 0x8000) == 0 or (w16 & 0x0003) != 0 or lpg >= DATA_PAGES_PER_LBN:
                    invalid_tags.append({"block": blk, "page": pg, "sub": s, "h": h.hex(), "t": t.hex()})
                    continue
                lbn = (w16 & 0x7FFF) >> 2
                half = (h[3] >> 7) & 1
                gen = h[3] & 0x7F
                lba = (lbn * DATA_PAGES_PER_LBN + lpg) * 2 + half
                sub_data = main[s * SUBPAGE_SIZE : (s + 1) * SUBPAGE_SIZE]

                max_lbn_seen = max(max_lbn_seen, lbn)
                blk_subpages += 1
                total_valid_subpages += 1
                blk_lbns.add(lbn)
                blk_gens.add(gen)
                sector_history.setdefault(lba, []).append((gen, blk, pg, s, sub_data))

                # Record forensic deleted 8.3 entries in any physical subpage
                for e_off in range(0, SUBPAGE_SIZE, 32):
                    ent = sub_data[e_off : e_off + 32]
                    if ent[0] == 0xE5 and ent[11] in (0x10, 0x20, 0x22, 0x30, 0x32) and all(32 <= c < 127 for c in ent[1:11]):
                        cl, fsz = struct.unpack_from("<HI", ent, 26)
                        m_time, m_date = struct.unpack_from("<HH", ent, 22)
                        mtime_str, _ = decode_fat_datetime(m_date, m_time)
                        deleted_dir_traces.append({
                            "lba_1k": lba,
                            "gen": gen,
                            "phys_block": blk,
                            "phys_page": pg,
                            "subpage": s,
                            "deleted_8_3_tail": ent[1:11].decode("ascii"),
                            "attr_hex": f"0x{ent[11]:02x}",
                            "cluster": cl,
                            "size_bytes": fsz,
                            "mtime": mtime_str,
                        })

        block_summaries.append({
            "phys_block": blk,
            "erase_count": ec if ec_valid else None,
            "erase_header_valid": ec_valid,
            "used_subpages": blk_subpages,
            "lbns": sorted(blk_lbns),
            "generations": sorted(blk_gens),
        })

    if logical_blocks is None:
        # Auto-determine from FAT BPB at LBA 0 if present, otherwise max_lbn_seen + 1
        logical_blocks = max_lbn_seen + 1
        if 0 in sector_history:
            lba0_recs = sorted(sector_history[0], key=functools.cmp_to_key(compare_ftl_records))
            bs = lba0_recs[-1][4][:512]
            if bs[510:512] == b"\x55\xaa" and bs[0] in (0xEB, 0xE9):
                bps, _, _, _, _, tot16, _, _, _, _, _, tot32 = struct.unpack_from("<HBHBHHBHHHII", bs, 11)
                tot_sec = tot16 if tot16 else tot32
                if bps == 1024 and tot_sec % SECTORS_PER_LBN == 0:
                    logical_blocks = tot_sec // SECTORS_PER_LBN

    total_logical_sectors = logical_blocks * SECTORS_PER_LBN
    logical_img = bytearray(b"\xff" * (total_logical_sectors * SUBPAGE_SIZE))

    superseded_lbas = []
    for lba, recs in sorted(sector_history.items()):
        if lba >= total_logical_sectors:
            continue
        recs_sorted = sorted(recs, key=functools.cmp_to_key(compare_ftl_records))
        winner = recs_sorted[-1]
        logical_img[lba * SUBPAGE_SIZE : (lba + 1) * SUBPAGE_SIZE] = winner[4]
        if len(recs_sorted) > 1:
            distinct_blocks = sorted(set((r[1], r[0]) for r in recs_sorted))
            changed = any(r[4] != winner[4] for r in recs_sorted[:-1])
            if len(distinct_blocks) > 1 or changed:
                superseded_lbas.append({
                    "lba_1k": lba,
                    "lbn": lba // SECTORS_PER_LBN,
                    "lpg": (lba % SECTORS_PER_LBN) // 2,
                    "half": lba % 2,
                    "total_writes": len(recs_sorted),
                    "content_changed": changed,
                    "winner": {"gen": winner[0], "phys_block": winner[1], "page": winner[2], "sub": winner[3]},
                    "oldest": {"gen": recs_sorted[0][0], "phys_block": recs_sorted[0][1], "page": recs_sorted[0][2], "sub": recs_sorted[0][3]},
                })

    # Deduplicate deleted traces by (lba_1k, deleted_8_3_tail, cluster, size_bytes)
    seen_del = set()
    unique_deleted = []
    for d in deleted_dir_traces:
        k = (d["lba_1k"], d["deleted_8_3_tail"], d["cluster"], d["size_bytes"])
        if k not in seen_del:
            seen_del.add(k)
            unique_deleted.append(d)

    active_blocks = [b for b in block_summaries if b["used_subpages"] > 0]
    meta = {
        "name": name,
        "phys_block_range": [start_block, end_block],
        "num_phys_blocks": num_phys_blocks,
        "num_logical_blocks": logical_blocks,
        "spare_or_log_blocks": num_phys_blocks - logical_blocks,
        "logical_sector_bytes": SUBPAGE_SIZE,
        "total_logical_sectors": total_logical_sectors,
        "logical_image_bytes": len(logical_img),
        "active_phys_blocks": len(active_blocks),
        "free_erased_phys_blocks": num_phys_blocks - len(active_blocks),
        "total_programmed_subpages": total_valid_subpages,
        "mapped_unique_logical_sectors": len(sector_history),
        "unmapped_0xff_logical_sectors": total_logical_sectors - len(sector_history),
        "superseded_logical_sectors_count": len(superseded_lbas),
        "invalid_oob_tags_count": len(invalid_tags),
        "erase_count_min": min(erase_counts) if erase_counts else None,
        "erase_count_max": max(erase_counts) if erase_counts else None,
        "erase_count_avg": round(sum(erase_counts) / len(erase_counts), 2) if erase_counts else None,
        "lba0_head16_hex": bytes(logical_img[:16]).hex(),
        "sha256_logical_image": hashlib.sha256(logical_img).hexdigest(),
        "superseded_samples": superseded_lbas[:40],
        "deleted_8_3_traces": unique_deleted,
        "active_block_details": active_blocks,
    }
    return logical_img, meta


def extract_fat12_volume(img: bytes | bytearray, out_dir: Path) -> dict:
    """Parse 1024B-sector FAT12 + VFAT LFN filesystem and extract all directories & files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    bs = img[:512]
    if bs[510:512] != b"\x55\xaa":
        raise ValueError("Missing 0x55AA boot signature in reconstructed FAT volume")

    oem = bs[3:11].decode("ascii", errors="replace").strip()
    bps, spc, res_sec, nfats, root_ent, tot16, media, spf, spt, heads, hid, tot32 = struct.unpack_from("<HBHBHHBHHHII", bs, 11)
    tot_sec = tot16 if tot16 != 0 else tot32
    vol_id, = struct.unpack_from("<I", bs, 39)
    bpb_label = bs[43:54].decode("ascii", errors="replace").strip()
    fs_type = bs[54:62].decode("ascii", errors="replace").strip()

    fat_off = res_sec * bps
    root_off = (res_sec + nfats * spf) * bps
    root_bytes = root_ent * 32
    root_secs = (root_bytes + bps - 1) // bps
    data_start_sec = res_sec + nfats * spf + root_secs
    total_clusters = (tot_sec - data_start_sec) // spc

    def get_fat12(cl: int) -> int:
        off = fat_off + (cl * 3) // 2
        val, = struct.unpack_from("<H", img, off)
        return (val >> 4) if (cl & 1) else (val & 0xFFF)

    used_clusters = sum(1 for c in range(2, total_clusters + 2) if get_fat12(c) != 0)
    free_clusters = total_clusters - used_clusters

    def get_chain(start_cl: int) -> tuple[bytes, list[int]]:
        buf = bytearray()
        chain = []
        cl = start_cl
        seen = set()
        while 2 <= cl < 0xFF0 and cl not in seen:
            seen.add(cl)
            chain.append(cl)
            sec = data_start_sec + (cl - 2) * spc
            buf.extend(img[sec * bps : (sec + spc) * bps])
            cl = get_fat12(cl)
        return bytes(buf), chain

    volume_label_entry = None
    extracted_dirs = []
    extracted_files = []

    def walk_dir(dir_bytes: bytes, rel_prefix: str, host_dir: Path) -> None:
        nonlocal volume_label_entry
        lfn_parts = []
        for i in range(0, len(dir_bytes), 32):
            ent = dir_bytes[i : i + 32]
            if len(ent) < 32 or ent[0] == 0x00:
                break
            if ent[0] in (0xE5, 0xFF):
                lfn_parts = []
                continue
            attr = ent[11]
            if attr == 0x0F:
                seq = ent[0] & 0x1F
                raw_chars = ent[1:11] + ent[14:26] + ent[28:32]
                u16s = struct.unpack("<13H", raw_chars)
                piece = []
                for code in u16s:
                    if code in (0x0000, 0xFFFF):
                        break
                    piece.append(chr(code))
                lfn_parts.append((seq, "".join(piece)))
                continue
            if attr & 0x08:
                volume_label_entry = ent[0:11].decode("latin1", errors="replace").strip()
                lfn_parts = []
                continue

            if lfn_parts:
                lfn_parts.sort(key=lambda x: x[0])
                fname = "".join(p for _, p in lfn_parts)
            else:
                b0 = b"\xe5" if ent[0] == 0x05 else ent[0:1]
                base = (b0 + ent[1:8]).rstrip(b" ").decode("latin1", errors="replace")
                ext = ent[8:11].rstrip(b" ").decode("latin1", errors="replace")
                nt_res = ent[12]
                if nt_res & 0x08:
                    base = base.lower()
                if nt_res & 0x10:
                    ext = ext.lower()
                fname = f"{base}.{ext}" if ext else base
            lfn_parts = []

            if fname in (".", ".."):
                continue

            c_tenths = ent[13]
            c_time, c_date, a_date, _hi_cl, m_time, m_date, start_cl, fsz = struct.unpack_from("<HHHHHHHI", ent, 14)
            ctime_str, ctime_ts = decode_fat_datetime(c_date, c_time, c_tenths)
            mtime_str, mtime_ts = decode_fat_datetime(m_date, m_time, 0)
            rel_path = f"{rel_prefix}/{fname}" if rel_prefix else f"/{fname}"
            safe_name = fname.replace(":", "_").replace("*", "_").replace("?", "_").replace('"', "_").replace("<", "_").replace(">", "_").replace("|", "_")
            target_path = host_dir / safe_name

            if attr & 0x10:
                target_path.mkdir(parents=True, exist_ok=True)
                sub_bytes, chain = get_chain(start_cl) if start_cl >= 2 else (b"", [])
                extracted_dirs.append({
                    "path": rel_path,
                    "attr_hex": f"0x{attr:02x}",
                    "attr_flags": format_fat_attr(attr),
                    "start_cluster": start_cl,
                    "clusters": len(chain),
                    "ctime": ctime_str,
                    "mtime": mtime_str,
                })
                if sub_bytes:
                    walk_dir(sub_bytes, rel_path, target_path)
                if mtime_ts is not None:
                    try:
                        os.utime(target_path, (mtime_ts, mtime_ts))
                    except OSError:
                        pass
            else:
                chain_bytes, chain = get_chain(start_cl) if (start_cl >= 2 and fsz > 0) else (b"", [])
                file_data = chain_bytes[:fsz]
                target_path.parent.mkdir(parents=True, exist_ok=True)
                target_path.write_bytes(file_data)
                if mtime_ts is not None:
                    try:
                        os.utime(target_path, (mtime_ts, mtime_ts))
                    except OSError:
                        pass
                extracted_files.append({
                    "path": rel_path,
                    "size_bytes": fsz,
                    "attr_hex": f"0x{attr:02x}",
                    "attr_flags": format_fat_attr(attr),
                    "start_cluster": start_cl,
                    "clusters_allocated": len(chain),
                    "ctime": ctime_str,
                    "mtime": mtime_str,
                    "sha256": hashlib.sha256(file_data).hexdigest(),
                })

    walk_dir(bytes(img[root_off : root_off + root_bytes]), "", out_dir)

    return {
        "bpb": {
            "oem_name": oem,
            "fs_type": fs_type,
            "bpb_label": bpb_label,
            "root_dir_volume_label": volume_label_entry,
            "volume_serial_hex": f"0x{vol_id:08x}",
            "bytes_per_sector": bps,
            "sectors_per_cluster": spc,
            "cluster_size_bytes": bps * spc,
            "reserved_sectors": res_sec,
            "num_fats": nfats,
            "sectors_per_fat": spf,
            "max_root_entries": root_ent,
            "total_sectors": tot_sec,
            "total_volume_bytes": tot_sec * bps,
            "data_start_sector": data_start_sec,
            "total_data_clusters": total_clusters,
            "used_clusters": used_clusters,
            "free_clusters": free_clusters,
            "used_data_bytes": used_clusters * bps * spc,
            "free_data_bytes": free_clusters * bps * spc,
        },
        "directories_count": len(extracted_dirs),
        "files_count": len(extracted_files),
        "total_extracted_file_bytes": sum(f["size_bytes"] for f in extracted_files),
        "directories": extracted_dirs,
        "files": extracted_files,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Reconstruct Spreadtrum NAND FTL volumes and extract FAT12 filesystems.")
    parser.add_argument("--raw", default=DEFAULT_RAW, help="Path to 2112B/page full raw NAND dump")
    parser.add_argument("--outdir", default=DEFAULT_OUTDIR, help="Output directory for logical images and extracted trees")
    args = parser.parse_args()

    raw_path = Path(args.raw)
    out_dir = Path(args.outdir)
    out_dir.mkdir(parents=True, exist_ok=True)

    report = {
        "source_raw_dump": str(raw_path),
        "partitions": {},
    }

    with raw_path.open("rb") as rf:
        # 1. Inspect VNTS NV FTL partitions (10_runningnv_1 & 11_runningnv_efs) for reference metadata
        for nv_name, b_start, b_end in [("10_runningnv_1", 125, 156), ("11_runningnv_efs", 157, 204)]:
            nv_img, nv_meta = reconstruct_ftl_partition(rf, nv_name, b_start, b_end)
            nv_meta["vnts_magic_ascii"] = bytes(nv_img[:4]).decode("ascii", errors="replace")
            nv_meta["vnts_header_32b_hex"] = bytes(nv_img[:32]).hex()
            # Drop large arrays for NV summary brevity while preserving stats
            nv_meta.pop("superseded_samples", None)
            nv_meta.pop("deleted_8_3_traces", None)
            report["partitions"][nv_name] = {"ftl": nv_meta}

        # 2. Reconstruct & extract 15_userdata_fs (Blocks 637..700 -> 56 logical blocks)
        ud_img, ud_ftl = reconstruct_ftl_partition(rf, "15_userdata_fs", 637, 700, logical_blocks=56)
        ud_img_path = out_dir / "userdata_fs_logical.img"
        ud_img_path.write_bytes(ud_img)
        ud_fs = extract_fat12_volume(ud_img, out_dir / "userdata_extracted")
        report["partitions"]["15_userdata_fs"] = {
            "logical_image_file": str(ud_img_path),
            "ftl": ud_ftl,
            "filesystem": ud_fs,
        }

        # 3. Reconstruct & extract 17_sys_fs_data (Blocks 829..980 -> 142 logical blocks)
        sys_img, sys_ftl = reconstruct_ftl_partition(rf, "17_sys_fs_data", 829, 980, logical_blocks=142)
        sys_img_path = out_dir / "sys_fs_data_logical.img"
        sys_img_path.write_bytes(sys_img)
        sys_fs = extract_fat12_volume(sys_img, out_dir / "sys_fs_extracted")
        report["partitions"]["17_sys_fs_data"] = {
            "logical_image_file": str(sys_img_path),
            "ftl": sys_ftl,
            "filesystem": sys_fs,
        }

    manifest_path = out_dir / "ftl_manifest.json"
    manifest_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    print("=== Spreadtrum FTL Reconstruction & FAT12 Extraction Summary ===")
    for pname in ["10_runningnv_1", "11_runningnv_efs", "15_userdata_fs", "17_sys_fs_data"]:
        pinfo = report["partitions"][pname]
        ftl = pinfo["ftl"]
        line = (
            f"  {pname:17s}: phys={ftl['num_phys_blocks']:3d} blks -> logical={ftl['num_logical_blocks']:3d} blks "
            f"({ftl['logical_image_bytes']:8d} B), mapped_1k={ftl['mapped_unique_logical_sectors']:4d}/{ftl['total_logical_sectors']:5d}, "
            f"erase_cnt={ftl['erase_count_min']}..{ftl['erase_count_max']}"
        )
        if "filesystem" in pinfo:
            fs = pinfo["filesystem"]
            line += f" | FAT12 dirs={fs['directories_count']:2d}, files={fs['files_count']:2d} ({fs['total_extracted_file_bytes']:,} B)"
        else:
            line += f" | magic={ftl['vnts_magic_ascii']!r}"
        print(line)


if __name__ == "__main__":
    main()
