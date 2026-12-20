# UNISOC / Spreadtrum NAND FTL (`BSD` / `NFTL`) Architecture & Extracted `FAT12` Filesystems Report

**Target Device**: JioBharat V4 (`JBV191M2`, UNISOC UMS9117 / Mocor 20A ThreadX, Dosilicon `DS35M1GA` 1 Gbit SPI-NAND)  
**Raw Flash Format**: `2048`B Main + `64`B OOB per page, `64` pages/block = `128 KiB` + `4 KiB` OOB  
**Reconstructor & FAT Extractor**: `scripts/unpack_sprd_ftl.py`  
**Privacy Note**: All personal user filenames, phone numbers, IMSIs, tokens, memos, browsing history, and device-specific identifiers have been redacted from this public report; only the reverse-engineered FTL/FAT12 structural specification and system file formats are retained.

---

## 1. Executive Summary of FTL Partitions

Four partitions on the JioBharat V4 NAND use Spreadtrum's subpage-log Flash Translation Layer (`BSD` / `NFTL`). Two wrap Spreadtrum's `VNTS` runtime NV item store, and two expose clean `1024`-byte-sector **`FAT12` / VFAT** block devices mounted by Mocor ThreadX as internal drives:

| Partition | Phys Blocks | Phys -> Logical Blks (`LBN`s) | Logical Capacity (`1024`B LBAs) | Erase Counts (`min..max`, avg) | Upper Layer Format | Notes |
|---|---|---|---|---|---|---|
| `10_runningnv_1` | `125..156` (`32`) | `32` -> **`23` LBNs** (`9` spare/log) | `2,898` LBAs (`2,967,552` B) | `5..35` (`28.69`) | `VNTS` Runtime NV | `817` mapped LBAs, `200` superseded updates |
| `11_runningnv_efs` | `157..204` (`48`) | `48` -> **`40` LBNs** (`8` spare/log) | `5,040` LBAs (`5,160,960` B) | `4..130` (`55.94`) | `VNTS` Modem EFS/IMS | `1,375` mapped LBAs, `154` superseded (shows 7-bit `gen` wraparound) |
| **`15_userdata_fs`** | `637..700` (`64`) | `64` -> **`56` LBNs** (`8` spare/log) | **`7,056` LBAs (`7,225,344` B)** | `1..2` (`1.23`) | **`SPRD` FAT12** (`C:\`, 4 KB clusters) | Internal system drive `C:\` |
| **`17_sys_fs_data`** | `829..980` (`152`) | `152` -> **`142` LBNs** (`10` spare/log) | **`17,892` LBAs (`18,321,408` B)** | `32..41` (`38.79`) | **`SPRD` FAT12** (`D:\`, label `JBV191M2`, 16 KB clusters) | Internal user/app drive `D:\` (USB Mass Storage) |

**Zero invalid OOB tags (`invalid_oob_tags_count = 0`)** were encountered across all **18,944 physical pages (37,888 subpages)** of all four FTL partitions.

---

## 2. Reverse-Engineered Spreadtrum NAND FTL Specification

### 2.1 Dual-Subpage Physical Page Split (`2048 + 64` -> `2 x (1024 + 32)`)
Although the Dosilicon `DS35M1GA` SPI-NAND has `2048`-byte main pages and `64`-byte spare OOB areas (with internal on-die ECC disabled so the UMS9117 NAND controller performs host-side BCH ECC), Spreadtrum's FTL divides every physical page into **two completely independent `1024`-byte logical sectors (`s = 0` and `s = 1`)**, each governed by its own `32`-byte half of the OOB:
- **Subpage `s = 0`**: `main[0 : 1024]` + `oob[0 : 32]`
- **Subpage `s = 1`**: `main[1024 : 2048]` + `oob[32 : 64]`

### 2.2 Physical Page `0`: Eraseblock Header (`63` Data Pages per Block!)
In every active (non-free) FTL eraseblock, **Physical Page `0` (`pg = 0`) never stores user data** (`main[0:2048]` is all `0xFF`). Instead, its OOB records the block's **Erase Count (`EC`)** with bitwise-complement integrity protection:

```text
Page 0 OOB Offset   Bytes   Value / Meaning
-----------------   -----   -------------------------------------------------------------
oob[0]              1 B     0xFF (Factory/runtime good-block marker)
oob[1:3]            2 B     16-bit OOB metadata parity over subpage 0 tag
oob[3]              1 B     EC (7-bit Erase Count of this physical block, e.g. 0x26 = 38)
oob[4:25]           21 B    0xFF..FF (Unprogrammed ECC bytes because main[0:1024] is 0xFF)
oob[25:29]          4 B     00 FE FF FF (Dedicated Page-0 FTL Block Header signature!)
oob[29:32]          3 B     FF FF FF
oob[32]             1 B     0xFF
oob[33:35]          2 B     16-bit OOB metadata parity over subpage 1 tag
oob[35]             1 B     0xFF ^ EC (Exact bitwise complement of oob[3] Erase Count!)
oob[36:57]          21 B    0xFF..FF
oob[57:64]          7 B     00 FE FF FF FF FF FF
```
*(Completely free/erased pool blocks in `15_userdata_fs` and `17_sys_fs_data` still hold their Page-0 Erase-Count header right after erase, waiting for log allocation, while their Pages `1..63` are all `0xFF`!)*

### 2.3 Physical Pages `1..63`: 32-Byte Subpage OOB Tag Layout
Because Physical Page `0` is reserved for the block header, **each Logical Block (`LBN`) contains exactly `63` logical 2 KiB pages (`lpg = 0..62`), or `126` logical `1024`-byte sectors** (`129,024` usable bytes per `131,072`-byte physical block).

For each subpage `s in {0, 1}` (`soob = oob[s*32 : (s+1)*32]`) on physical pages `pg = 1..63`:

```text
soob Offset   Size   Field          Formula / Decoding
-----------   ----   ------------   -------------------------------------------------------------
+0x00 (0)     1 B    bad_blk_mark   0xFF = valid good block
+0x01 (1..2)  2 B    oob_ecc16      16-bit parity/ECC protecting FTL OOB metadata bytes
+0x03 (3)     1 B    half_and_gen   Bit 7:     half = (soob[3] >> 7) & 1   (0 = lower 1KB, 1 = upper 1KB)
                                    Bits 6..0: gen  = soob[3] & 0x7F       (7-bit wear-leveling generation 0..127)
+0x04 (4..24) 21 B   hw_bch12_ecc   UMS9117 hardware BCH-12 ECC over the 1024-byte subpage main data
                                    (12 bits * 14 GF bits = 168 bits = 21 bytes;
                                     all-0x00 data -> all-0x00 ECC;
                                     all-0xFF data -> 76dba87b2e175a802c3cce5693fcae3f782ef5d6ad)
+0x19 (25)    1 B    lpg            Logical 2KB page index within LBN: 0..62 (0xFF = unprogrammed)
+0x1A (26..27)2 B    lbn_tag_le     u16le: 0xFFFF = unprogrammed free subpage;
                                    Valid programmed subpage has bit 15 = 1:
                                      LBN = (lbn_tag_le & 0x7FFF) >> 2
                                      status_bits = lbn_tag_le & 0x03 (always 0b00 on valid writes)
+0x1C (28..31)4 B    reserved       FF FF FF FF
```

### 2.4 Exact Logical Sector Mapping & Generation Conflict Resolution

1. **Logical `1024`-Byte Sector Address (`LBA_1024`)**:
   $$\text{LBA}_{1024} = (\text{LBN} \times 63 + \text{LPG}) \times 2 + \text{half}$$
   Notice that `half` comes from `soob[3] >> 7`, **not** from physical subpage slot `s`! When the filesystem updates a single `1024`B FAT or directory sector (`half = 0` or `half = 1`), the FTL appends that single `1024`B update sequentially into the next free subpage (`s = 0`, leaving `s = 1` unprogrammed `0xFFFF`, or packing two consecutive sector writes into `s = 0` and `s = 1`).

2. **Two-Tier Supersede / Wear-Leveling Resolution**:
   - **Rule A — Inter-Block Generation (`gen_new` vs `gen_old` across different physical blocks)**:
     Compare the 7-bit modular serial counter `gen = soob[3] & 0x7F`:
     $$\Delta = (\text{gen}_{\text{candidate}} - \text{gen}_{\text{current}}) \bmod 128$$
     If $1 \le \Delta \le 63$, the candidate belongs to a **newer log/merge block generation** and supersedes the older physical block—even if the older block has a higher physical block number! (Wraparound across `127 -> 0 -> 1` was verified live on `11_runningnv_efs`, where `gen = 1` superseded `gen = 70` with $\Delta = (1 - 70) \bmod 128 = 59 \in [1, 63]$.)
   - **Rule B — Intra-Block Log Order (`gen_candidate == gen_current` inside the same physical log block)**:
     Within a single physical block, updates to hot sectors (FAT sectors and directory sectors) are appended top-to-bottom from `pg = 1, s = 0` toward `pg = 63, s = 1`. Therefore, when `gen` ties, the **higher `(phys_page, subpage)`** wins!

3. **Empirical Verification from Dual Hardware Captures & Stale Directory Sectors**:
   - **`passA` vs `passB` Live Log-Block Rollover (`15_userdata_fs`)**: Between two hardware dump passes, physical log block `685` (which had reached page 63 at `gen = 0x0A` for `LBN 0`) rolled over into freshly allocated block `684` at **`gen = 0x0B`**, and old block `685` was erased (`EC` incremented to `2`)! Both captures reconstruct to logical states that differ solely by a 1-cluster access/mount update.
   - **The `VIDEO_` (`VIDEO_~1.DAT`) Stale Directory Case (`15_userdata_fs`, `LBA 28`)**:
     - Physical block `695` (`gen = 0x00`, higher physical block address!) holds **23 historical log revisions** of `LBA 28` (`/System/video_wallpaper/`), ending at `blk=695/pg=63/s=0` where `VIDEO_~1.DAT` (`video_list.dat`) was marked **deleted (`0xE5`)**!
     - Physical block `684` (`gen = 0x0B`, lower physical block address!) holds **3 newer log revisions** (`pg = 2, 3, 5`), ending at `blk=684/pg=5/s=0` where `video_list.dat` (`24` bytes: `VIDEO_VER.00.02_LE\0...` at `LBA 32`) was **recreated**!
     - A naive linear scan without OOB `gen` decoding reads `blk 695` after `blk 684` and falsely treats `video_list.dat` as deleted (or sees 26 corrupt duplicates). Our FTL reconstructor resolves `blk=684/pg=5/s=0` (`gen = 0x0B > 0x00`) cleanly.
   - **Hot Directory Churn in `17_sys_fs_data`**:
     - `LBA 246` (`/jioads/`): `35` physical copies across `blk=843` (`gen=0x43`) -> superseded by `blk=850/pg=48/s=0` (`gen=0x5C`, current `endcall.jpg` and `screenunlock.jpg`).
     - `LBA 614` (`/System/Mp3_res/`): `blk=929` (`gen=0x00`) -> `blk=840` (`gen=0x01`) -> `blk=911/pg=13/s=0` (`gen=0x02`).

### 2.5 Note on `10_runningnv_1` and `11_runningnv_efs` (`VNTS` Container)
Reconstructing `LBA 0` of both NV partitions reveals Spreadtrum's **`VNTS` (`0x53544E56`)** NV filesystem header (`56 4E 54 53 ...`), which stores key-value calibration, IMEI/IMS, VoLTE, and runtime ThreadX NV items directly on top of the exact same subpage FTL (`23` LBNs for `runningnv_1`, `40` LBNs for `runningnv_efs`).

---

## 3. Reconstructed `FAT12` Volumes & System Directory Architecture

### 3.1 Volume 1: `15_userdata_fs` (Mocor Drive `C:\`)

- **BPB / Geometry**: OEM `"SPRD    "`, **`FAT12`**, `1,024` B/sector, `4` sectors/cluster (**`4,096` B cluster**), `1` reserved sector, `1` FAT (`7` sectors = `LBA 1..7`), `512` root entries (`LBA 8..23`), data start `LBA 24`, `1,758` total clusters (`3` used, `1,755` free = `7.19 MiB` free).
- **System Directory Tree**:
  - `/System/` (`RO|HID|SYS|DIR|ARC`)
  - `/System/video_wallpaper/` (`DIR|ARC`)
  - `/System/video_wallpaper/video_list.dat` (`24` bytes): Contains ASCII header `"VIDEO_VER.00.02_LE\0\0\0\0\0\0"` (empty video-wallpaper playlist initialized on boot).

---

### 3.2 Volume 2: `17_sys_fs_data` (Mocor Drive `D:\`, Label `JBV191M2`)

- **BPB / Geometry**: OEM `"SPRD    "`, **`FAT12`**, Root Volume Label **`JBV191M2`** (device model code!), `1,024` B/sector, `16` sectors/cluster (**`16,384` B cluster**), `1` reserved sector, `1` FAT (`5` sectors = `LBA 1..5`), `512` root entries (`LBA 6..21`), data start `LBA 22`, `1,116` total clusters (`17.43 MiB` total data area).

#### Standard Directory Hierarchy (25 Directories)
1. `/@jg_cfg` (`HID|DIR|ARC`) — JioGames / JioSaavn configuration store
2. `/@rjio_pal` (`DIR|ARC`) — Reliance Jio Platform Abstraction Layer (JioCloud/JioCinema/LwM2M/JioSaavn)
3. `/@rjio_pal/kidsmode` (`DIR|ARC`) — Jio Kids Mode lock/PIN state
4. `/Alarm` (`DIR|ARC`) — Alarm audio storage
5. `/Audio` (`DIR|ARC`) — User MP3 ringtones, songs & call recordings
6. `/DRM_LRO` (`HID|SYS|DIR|ARC`) — OMA DRM local rights objects
7. `/Ebook` (`DIR|ARC`) — Spreadtrum built-in Ebook reader state
8. `/Filearray` (`DIR|ARC`) — Mocor virtual file-array UTF-16LE caches (`D:\...` paths)
9. `/jioads` (`HID|DIR|ARC`) — JioAds cached lockscreen/end-call ad banners & subscriber metadata
10. `/Memo` (`DIR|ARC`) — User text memos & `.BMK` cursor bookmarks
11. `/OperaMiniCustom` (`DIR|ARC`) — Preloaded/active Opera Mini 4 (`reksio` / `mini4`) profile
12. `/OperaMiniCustom/mini4` (`DIR|ARC`)
13. `/OperaMiniCustom/mini4/icons` (`DIR|ARC`)
14. `/OperaMiniCustom/mini4/keychain` (`DIR|ARC`)
15. `/Others` (`DIR|ARC`) — User miscellaneous files
16. `/Photos` (`DIR|ARC`) — Camera & transferred photos
17. `/Photos/_Slt` (`RO|HID|DIR|ARC`) — Mocor `128x160` / `160x128` JPEG gallery thumbnail cache
18. `/System` (`RO|HID|SYS|DIR|ARC`)
19. `/System/moreringset` (`DIR|ARC`)
20. `/System/Mp3_res` (`DIR|ARC`)
21. `/System/Video` (`DIR|ARC`)
22. `/System Volume Information` (`HID|SYS|DIR`) — Created when `D:\` is mounted over USB Mass Storage on Windows
23. `/vCard` (`DIR|ARC`) — Contact vCard exports
24. `/Video` (`DIR|ARC`) — User video folder
25. `/Video/SysTumbNailRes` (`HID|DIR|ARC`) — `24`-bpp BMP thumbnails of played `.3gp`/`.mp4`/`.avi` videos

#### Notable System & App File Formats Observed on `D:\`

| Path Pattern | Attr | Format & Technical Notes |
|---|---|---|
| `/jiochat_sim_id.dat` | `ARC` | ASCII `"9"` + 15-digit SIM IMSI (`[REDACTED]`) |
| `/wallpaper.dat` | `ARC` | Active custom wallpaper cache: `40,960` B (`128x160` raw RGB565) + `11` B metadata footer |
| `/@jg_cfg/jgs_config_v1.dat` | `ARC` | JioGames user profile struct (`98` B) |
| `/@jg_cfg/jgt_config_v1.dat` | `ARC` | Zero-initialized JioGames telemetry config (`104` B) |
| `/@jg_cfg/js_config_v1.dat` | `ARC` | JioSaavn config: MSISDN, language preference, URL-encoded auth token (`[REDACTED]`) |
| `/@rjio_pal/Volume_Controller.dat` | `ARC` | Empty state marker (`0` B) |
| `/@rjio_pal/jc_access_token.dat` | `ARC` | HS256 JWT token (`[REDACTED]`) with `hId`, `pId`, `dwHid`, `dwPid` device/subscriber claims |
| `/@rjio_pal/jc_device_id.dat` | `ARC` | Base64 device token string (`[REDACTED]`) |
| `/@rjio_pal/jiosaavnImg.jpg.dat` | `ARC` | Cached JioSaavn album/promo `JFIF` JPEG |
| `/@rjio_pal/lwm2m_cfg` | `ARC` | OMA LwM2M device-management JSON: `{"lifetime":"86400"}` |
| `/@rjio_pal/kidsmode/kidsmode_config.json` | `ARC` | JSON config (`isKidsModeEnable`, `apv_id`, default `loginPIN: "0000"`, allowed app IDs) |
| `/jioads/bpid.txt` | `ARC` | 10-digit JioAds Billing/Subscriber Profile ID (`[REDACTED]`) |
| `/jioads/imsi.txt` | `ARC` | Null-terminated 15-digit Jio SIM IMSI (`[REDACTED]`) |
| `/jioads/endcall.jpg` | `ARC` | Cached post-call advertisement JPEG banner |
| `/jioads/screenunlock.jpg` | `ARC` | Cached lockscreen-unlock advertisement JPEG banner *(fetched via `jpl.json` endpoint found in `USER_IMG` @ `0x9C6F68`)* |
| `/OperaMiniCustom/mini4/reksio.ini` | `ARC` | Opera Mini 4 (`Bream`/`Reksio`) engine settings (`DirectDownload=TRUE`, `Language File=p*?:lang_en-us.lng`) |
| `/OperaMiniCustom/mini4/trmkii.dat` | `ARC` | Binary proxy config pointing to **`country-IN.mini5.opera-mini.net`** |
| `/OperaMiniCustom/mini4/service.ini` | `ARC` | `#v2` Top Sites feed (`http://topsites.dailyadvent.com/in`) |
| `/OperaMiniCustom/mini4/search.ini` | `ARC` | Search providers (Google `ms-opera-mini`, Yahoo, Wikipedia, eBay, IMDb) |
| `/OperaMiniCustom/mini4/speeddials.ini` | `ARC` | Speed-dial slots & `s*?:icons\file*` mappings |
| `/OperaMiniCustom/mini4/bookmarks.ini` | `ARC` | Opera Mini bookmarks store (`[REDACTED]`) |
| `/OperaMiniCustom/mini4/enteredlinks.ini` | `ARC` | Opera Mini typed URL bar history (`[REDACTED]`) |
| `/OperaMiniCustom/mini4/history.ini` | `ARC` | `#v2` Opera Mini visited pages (`[REDACTED]`) |
| `/OperaMiniCustom/mini4/iconstorage.ini` | `ARC` | URL-to-icon cache index |
| `/OperaMiniCustom/mini4/keychain.ini` | `ARC` | Points `CookiesClient` -> `s*?:keychain/file*` |
| `/OperaMiniCustom/mini4/keychain/file*` | `ARC` | Opera Mini binary cookie/session store |
| `/OperaMiniCustom/mini4/icons/file*` | `ARC` | Standard `16x16` PNG favicons + compact `0x43 0x10 0x10` Opera `16x16` icon blobs |
| `/System/Video/movie_historylist.dat` | `ARC` | `VPHISTORY.10.00.01` JioTV live HLS `.m3u8` stream history format |
| `/System/moreringset/envset.ini` | `ARC` | UTF-16LE custom ringtone path bindings |
| `/System/Mp3_res/MyMusic.lst` | `ARC` | `MUSICARRAY SAVEFILE 01.00.0` UTF-16LE playlist |
| `/System/Mp3_res/listinfo.data` | `ARC` | `MUSICARRAY SAVEFILE` library index |
| `/Ebook/ebook_last.lst` | `ARC` | `EBOOK LAST LIST FILE 09.10.0b.03` |
| `/Filearray/VIRTUALARRAY_*` | `HID|ARC` | UTF-16LE cached file-picker arrays (`D:\...` paths) |
| `/Memo/*.txt` + `*.BMK` | `ARC` | UTF-8 BOM user memos paired with 4-byte cursor bookmark `.BMK` files |
| `/Audio/*.wav` | `ARC` | IMA-ADPCM (`fmt=0x0011`, 8 kHz mono) voice call recordings |
| `/Photos/_Slt/*_128x160` & `*_160x128` | `RO|HID|ARC` | Cached `JFIF` gallery thumbnails matching `/Photos/*` |
| `/Video/SysTumbNailRes/*.bmp` | `HID|ARC` | `24`-bpp BMP thumbnails for played `.3gp`/`.mp4`/`.avi` videos |
| `/System Volume Information/*` | `HID|SYS` | Windows USB Mass Storage mount metadata (`[REDACTED_VOLUME_GUID]`) |

---

## 4. Compatibility Findings for Third-Party Feature-Phone Packages

Testing and inspection of `D:\Others` alongside `USER_IMG` disassembly confirmed:
- **Nokia S40 J2ME (`.jad`/`.jar`)**: Does not execute natively (no J2ME JVM compiled into `USER_IMG`; `.jad` strings belong only to Dorado's OMA download parser).
- **MediaTek MRE (`.vxp`)**: Does not execute natively (MediaTek proprietary format; JioBharat V4 runs UNISOC ARMv7-A Cortex-A7 ThreadX).
- **Native Media Formats**: `.3gp`, `.mp4`, `.avi` video playback, `.mp3` / IMA-ADPCM `.wav` audio, `128x160` RGB565 wallpaper (`D:\wallpaper.dat`), and HTML apps via Opera Mini 4.4 / Dorado Browser are supported out of the box.
