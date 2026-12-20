# UNISOC / Spreadtrum `MMIRES` (`sres0001` / `tres0001`) Binary Format, Asset Inventory & Repacking Guide

**Target Device**: JioBharat V4 (`JBV191M2`, UNISOC UMS9117 / Mocor 20A ThreadX, `128x160` & `240x320` MMI Resource Package)  
**Source Partition**: `14_mmires_res_240x320.bin` (Blocks `445..636`, `192` eraseblocks, `24.00 MiB` = `25,165,824` bytes)  
**Extractor Tool**: `scripts/unpack_mmires.py`  
**Inventory Manifest**: `mmires_unpacked/mmires_manifest.json`

---

## 1. Executive Overview & Partition Geometry

| Property | Value | Notes |
|---|---|---|
| Partition Name (VBM / FDL) | `mmires` (`0x10000004`, attr `0x0100`) | Linear BML raw partition (NOT FTL-managed) |
| Physical Flash Span | Blocks `445..636` (`192` x `128 KiB` blocks) | Physical offset `0x037A0000` (2048B-main view) |
| Total Partition Capacity | `25,165,824` bytes (`24.00 MiB`) | SHA-256: `bd29822ed14321ff91936ddf38348341c0d152527a832393b099991b10e90434` |
| **Exact Used `sres0001` Size** | **`7,149,420` bytes (`0x006D176C`, `6.82 MiB`)** | SHA-256: `bb661b987d70a3b154bce0908d903f09308f7ee083c818aad38b08134319fc2a` |
| **Trailing `0xFF` Free Space** | **`18,016,404` bytes (`17.18 MiB`, 71.59% free)** | Bytes `0x006D176C .. 0x017FFFFF` are pure `0xFF` |
| **Cryptographic / CRC Checksum** | **NONE** | No `DHTB` secure-boot wrapper, no header CRC32/MD5/SHA |
| Resource Skin / Version | `"DEFAULT"` / `"1.0.0"` | Populated across `42` active modules (`57` allocated module headers) |

### Key Modding Discovery: Zero Secure-Boot or Checksum Enforcement on `MMIRES`
1. **No `DHTB` Header**: Unlike `00_boot0_spl.bin`, `01_boot1_2ndbl.bin`, `12_kernel_img_cp_modem.bin`, and `13_user_img_ap_threadx.bin`—all of which carry signed UNISOC `DHTB` (`0x42544844`) secure-boot containers—`14_mmires_res_240x320.bin` begins at offset `0x00000000` directly with raw ASCII `"sres0001"`.
2. **No Bootloader / Kernel Hash Verification**: Cross-checking `01_boot1_2ndbl.bin` and `12_kernel_img_cp_modem.bin` (`chk_img.c`) confirms boot verification checks only `BML_OS_PART` and `BML_DSPCODE`.
3. **No Internal `sres0001` / `tres0001` Checksum**: Neither the 332-byte `sres0001` outer header nor the `tres0001` theme package header contains any CRC, Adler32, or digest field—only structural magic strings, version flags, byte offsets, and byte sizes. **Custom themes, localized strings, fonts, boot logos, and ringtones can be repacked and flashed with `17.18 MiB` of expansion headroom.**

---

## 2. Binary Container Architecture (`sres0001` & `tres0001`)

### 2.1 Top-Level `sres0001` Header (`0x000000 .. 0x00014B`, 332 bytes)

All integer fields in the outer container tables are **32-bit little-endian (`<I`)** unless noted otherwise (individual proprietary image headers use big-endian dimensions).

```text
Offset   Size   Type      Value / Meaning
------   ----   -------   ------------------------------------------------------------
0x0000   8 B    char[8]   "sres0001" (Spreadtrum Resource Container v1 magic)
0x0008   4 B    u32le     0x00000010 (Header format version = 16)
0x000C   4 B    u32le     0x00010400 (Container capability / platform flags)
0x0010   4 B    u32le     0x0000014C (tres_offset: absolute start of "tres0001" block)
0x0014   4 B    u32le     0x006CB5A8 (tres_size: 7,124,392 bytes; ends at 0x006CB6F4)
0x0018   260 B  u8[260]   0x00..00   (Reserved zero slots for optional sections)
0x011C   48 B   Dir[4]    Four 12-byte top-level tail section descriptors:
                            struct TopDirEntry {
                                char tag[4];       // ASCII section tag
                                u32  abs_offset;   // Absolute byte offset in partition
                                u32  byte_size;    // Exact byte length of section
                            };
```

#### Populated Top-Level Tail Sections (`0x006CB6F4 .. 0x006D176C`)

| Dir Slot | Tag | Absolute Offset | Size (Bytes) | End Offset | Description |
|---|---|---|---|---|---|
| `0x011C` | `logo` | `0x006CB6F4` | `3,096` (`0xC18`) | `0x006CC30C` | Primary boot splash (`128x160` RGB565 RLE16 `BMP 0x1003` `"JioBharat"`, padded to `0x6CC318`) |
| `0x0128` | `logo` | `0x006CC318` | `3,096` (`0xC18`) | `0x006CCF30` | Secondary / shutdown splash (`128x160` RGB565 RLE16 `BMP 0x1003` `"JioBharat"`, padded to `0x6CCF3C`) |
| `0x0134` | `lang` | `0x006CCF3C` | `340` (`0x154`) | `0x006CD090` | Language directory (`u32 default_lang = 0` + `14` x `24`-byte `(u32 lang_id, char name[20])` entries) |
| `0x0140` | `cscs` | `0x006CD090` | `18,140` (`0x46DC`) | `0x006D176C` | Symbolic Customer-Specific Config / Resource Name Table (`448` named resource bindings; exact EOF) |

#### `lang` Section Format (`0x006CCF3C`, 340 bytes)
- `+0x00`: `u32le default_language_index` (`0` = English)
- `+0x04`: Array of `14` records (`24` bytes each):
  - `+0x00`: `u32le lang_index` (`1..14` 1-based IDs)
  - `+0x04`: `char lang_name[20]` (null-terminated ASCII)

#### `cscs` Symbolic Resource Binding Table (`0x006CD090`, 18,140 bytes)
- `+0x00`: `u32le reserved` (`0`)
- `+0x04 .. +0x46DB`: `448` variable-length, 4-byte-aligned symbol records:
  - `+0x00`: `u8 res_type` (`0` = `IMG`, `2` = `RING`, `3` = `TEXT`, `5` = `DATA`, `6` = `COLOR`, etc.)
  - `+0x01`: `u8 module_id` (`0..56`, corresponding to `MMI_MODULE_*`)
  - `+0x02`: `u16le flags`
  - `+0x04`: `u32le item_index` (0-based index inside that module's resource sub-table)
  - `+0x08`: `u32le extra_param`
  - `+0x0C`: `char symbol_name[]` (null-terminated ASCII padded with `0x00` to next 4-byte boundary, e.g., `IMAGE_MAINMENU_ICON_FM`, `IMAGE_WALLPAPER_1`, `TXT_COMMON_OK`).
- Extracted in full to `mmires_unpacked/other_data/cscs_symbols.json` and automatically joined onto extracted image filenames!

---

### 2.2 Theme Resource Block `tres0001` (`0x00014C .. 0x006CB6F4`, 7,124,392 bytes)

All module offsets in the `tres0001` header are **relative to the start of `tres0001` (`0x00014C`)**.

```text
tres_rel  abs_off   Size    Type       Value / Meaning
--------  -------   -----   --------   -------------------------------------------------------
+0x0000   0x014C    8 B     char[8]    "tres0001" (Theme Resource Block v1 magic)
+0x0008   0x0154    4 B     u32le      0x00000010 (Version = 16)
+0x000C   0x0158    4 B     u32le      0x00000000 (Flags = 0)
+0x0010   0x015C    4 B     u32le      0x006CB5A8 (Total tres0001 byte size = 7,124,392)
+0x0014   0x0160    512 B   u32le[128] Module offset table (128 slots for MMI_MODULE_0..127).
                                       0x00000000 = unused slot; non-zero = offset from 0x14C.
                                       (57 slots allocated: 42 populated + 15 empty 0x60 stubs)
+0x0214   0x0360    128 B   char[128]  Resource package version string: "1.0.0\0..."
+0x0294   0x03E0    128 B   char[128]  Theme skin identifier string:    "DEFAULT\0..."
+0x0314   0x0460    4 B     u32le      0x00000000 (Header terminator / alignment)
+0x0318   0x0464    ...     Module[]   Module 0 ("MMI_MODULE_COMMON") begins here
```

### 2.3 Per-Module Header (`0x60` = 96 bytes per module)

Every allocated module starts with an **8-entry Resource Type Sub-Table Directory** (`8 x 12 = 96` bytes). Offsets inside a module header are **relative to the start of that module**.

| Type Index | Name | Descriptor Format & Payload Layout | Total Count Across Firmware |
|---|---|---|---|
| `0` | **`IMG`** (Images) | `count` x `4B` (`u32le rel_off`) -> `[u32le size][payload bytes]` (4B-aligned) | **1,438** structured (+ 2 top logos, + 5 carved JPEGs) |
| `1` | **`ANIM`** (Animations) | `count` x `4B` (`u32le rel_off`) -> `12B` header `(u16le w, h, fmt, frames; u32le size)` + `VM`/`SMOVARGB` stream | **6** (`32` total frames) |
| `2` | **`RING`** (Audio/Ringtones) | `count` x `12B` `(u32le ring_type, u32le size, u32le mod_rel_off)` (`0`=MIDI, `5`=WAV, `6`=MP3, `11`=stub) | **36** (`7` MP3, `6` WAV, `22` MIDI, `1` stub) |
| `3` | **`TEXT`** (Localized Strings) | `14` x `8B` `(u32le lang_tbl_rel_off, u32le pool_meta)` -> `14` x `count` `u32le` string offsets | **7,528** IDs x **14** langs = **105,392** slots |
| `4` | **`FONT`** (Script Fonts) | `count` x `12B` `(u32le font_type, u32le size, u32le mod_rel_off)` -> `"sfon"` glyph database | **12** script font packs (`1.08 MiB`) |
| `5` | **`DATA`** (Binary Tables) | `count` x `12B` `(u32le data_type, u32le size, u32le mod_rel_off)` -> `"OTAC"` APN DBs & `"BKMK"` bookmarks | **4** (`3` `OTAC` + `1` `BKMK`) |
| `6` | **`COLOR`** (Theme Colors) | `count` x `4B` (`u32le rgb565_or_argb`) | **55** colors (in Module 0) |
| `7` | **`RECT`** (UI Layouts) | `count` x `8B` `(i16le left, top, right, bottom)` | **3** rects (in Module 0) |

> **Raw SPI-NAND Retention Bit-Flip Note (`Module 2`)**: Because `14_mmires_res_240x320.bin` was sliced directly from raw SPI-NAND main data without applying the 21-byte hardware BCH-12 ECC stored in the 64-byte OOB spare area, raw NAND page `30873` (`Module 2` header) had a retention bit flip in `Type 3` offset (`0x7B68` vs `0x3668`). Because Spreadtrum module sub-tables are strictly contiguous (`offset[t] == offset[t-1] + size[t-1]`, 4-byte aligned), `scripts/unpack_mmires.py` automatically detects and heals raw bit-flipped sub-table pointers.

---

## 3. Proprietary UNISOC / Spreadtrum Image, Animation & String Formats Cracked

All **1,419** proprietary bitmap/alpha resources (plus both boot logos and all 32 animation frames) were decoded directly to standard **32-bit RGBA PNG** in pure Python without external dependencies.

### 3.1 `ABMP` (Spreadtrum Alpha-Indexed Packed Bitmap — 925 standalone + 70 `sabm`-wrapped = 995 images)
Used for almost all UI icons, status-bar glyphs, and wallpapers (`IMAGE_WALLPAPER_1..3`).
- **16-Byte Big-Endian Header**:
  ```text
  +0x00: char[4]  "ABMP"
  +0x04: u16be    width          (full logical canvas width, e.g. 128 or 240)
  +0x06: u16be    height         (full logical canvas height, e.g. 160 or 320)
  +0x08: u16be    normal_colors  (opaque palette count + 1; index 0 is reserved fully transparent!)
  +0x0A: u16be    alpha_colors   (semi-transparent palette entries with per-entry 8-bit alpha)
  +0x0C: u8       crop_top       (transparent top margin skipped in bitstream)
  +0x0D: u8       crop_bottom    (transparent bottom margin skipped in bitstream)
  +0x0E: u8       crop_left      (transparent left margin skipped in bitstream)
  +0x0F: u8       crop_right     (transparent right margin skipped in bitstream)
  ```
- **Palette Section (immediately at `+0x10`)**:
  - Index `0`: Implicitly `(R=0, G=0, B=0, A=0)` when `normal_colors > 0`.
  - Indices `1 .. normal_colors - 1`: `(normal_colors - 1)` big-endian **`u16be` RGB565** opaque colors (`A = 255`).
  - Indices `normal_colors .. normal_colors + alpha_colors - 1`: `alpha_colors` big-endian **`u16be` RGB565** colors, followed immediately by `alpha_colors` **`u8` alpha values** (`0..255`), padded to an even 16-bit boundary (+`1` byte if `alpha_colors` is odd) plus a `2`-byte (`0x0000`) separator word when `alpha_colors > 0`.
- **Packed Pixel Bitstream (CRITICAL ENDIAN RULE)**:
  - Active bounding box: `cw = width - crop_left - crop_right`, `ch = height - crop_top - crop_bottom`.
  - Bits per pixel: `bpp = (total_palette_entries - 1).bit_length()` (supports `1..16` bpp; e.g., `9`-bit indices for 491-color wallpapers).
  - Words are stored as **big-endian 16-bit integers (`u16be`)**, and `bpp`-bit palette indices are shifted out **LSB-first** (`acc |= word << bits; idx = acc & ((1 << bpp) - 1); acc >>= bpp`)! Reading as little-endian bytes shears odd-bpp images every 16 bits.

### 3.2 `ABMR` (RLE-Compressed `ABMP` — 303 standalone + 21 `sabm`-wrapped = 324 images)
- Identical 16-byte header (`"ABMR"`) and identical palette layout to `ABMP`.
- Immediately after the palette:
  - `u32le rle_cmd_bytes`: byte length of the opcode stream.
  - `rle_cmd_bytes` of `(u8 literal_count, u8 repeat_count)` pairs (padded to 2-byte alignment if `rle_cmd_bytes` is odd).
  - Packed `bpp`-bit token stream (`u16be` words, LSB-first): for each `(lit_cnt, rep_cnt)` pair, read `lit_cnt` literal palette indices, then read **1** palette index and emit it `rep_cnt` times until `cw * ch` pixels are filled.

### 3.3 `sabm` (Stretchable / 9-Patch / Raw RGBA Wrapper — 121 images)
- **12-Byte Header**: `("sabm", u8 scale_mode, u8 opaque_flag, u8 is_abm, u8 pad, u16be width, u16be height)`.
  - When `is_abm == 1` (`91` images): bytes `+0x0C..` are a complete `ABMP` (`70`) or `ABMR` (`21`) stream.
  - When `is_abm == 0` (`30` images): bytes `+0x0C..` are raw uncompressed **`RGBA8888`** (`width * height * 4` bytes).

### 3.4 `BMP 0x1003` (Spreadtrum RGB565 RLE16 Bitmap — 2 boot logos + 66 UI images)
- Standard 14-byte `BM` file header + 40-byte `BITMAPINFOHEADER` + 12-byte RGB565 bitmasks (`F800 07E0 001F`, data offset `0x42` = 66 bytes), with proprietary `biCompression = 0x1003`.
- Scanlines are stored **bottom-up** (`y = height - 1` down to `0`). Each scanline is encoded as `(u8 literal_count, u8 repeat_count)` commands:
  - `(0, 0)` = end-of-scanline marker.
  - Otherwise: read `literal_count` `<H` (little-endian RGB565) pixels, then if `repeat_count > 0`, read `1` `<H` RGB565 pixel and repeat it `repeat_count` times.
- (4 additional `BM` images use standard uncompressed `biCompression = 0x0003` `BI_BITFIELDS` RGB565).

### 3.5 `SGIF`, `SJPG`, `SMOVARGB`, and `VM`
- **`SGIF` (18 images)**: 12-byte wrapper `("SGIF", u16be 0x0001, u16be width, u16be height, u16be 0x0000)` followed at `+0x0C` by a standard `GIF89a` animated/transparent GIF (unwrapped cleanly to `.gif`).
- **`SJPG` (1 image: `mod52_img0000.sjpg`)**: 12-byte header `("SJPG", u16be height=160, u16be width=128, u16be quant_profile=3, u16be subsampling_flags=4)` followed by a table-stripped baseline JPEG MCU bitstream (uses Mocor firmware's built-in ROM quantization/Huffman tables).
- **`SMOVARGB` (5 animations, 28 frames)** & **`VM` (1 animation, 4 frames)**:
  - `SMOVARGB`: `"SMOVARGB"` (8B) + `(u16be frames, width, height, flags)` + `frames` x `u32le` frame offset table, where each frame is a self-contained `ABMP` or `ABMR` sprite!
  - `VM`: `"VM"` (2B) + frame offset directory where each frame is a `0x1003` RGB565 RLE16 frame.

### 3.6 Localized String Table Encoding (`Type 3 TEXT`) & Supported Indian Languages
- Every module with strings contains a 14-slot language header (`14 x 8` bytes: `u32le table_rel_off, u32le pool_meta`), followed by 14 pointer arrays (`count x u32le` module-relative string offsets).
- Each target string offset points to:
  - **8-bit ASCII** (if `byte[0] < 0x80` and `byte[1] != 0x00`, or `byte[0] == 0x00` empty string): null-terminated 8-bit string.
  - **Spreadtrum `0x0080` Prefixed UTF-16LE** (if `u16le(0) == 0x0080`): `[0x80, 0x00][u16le utf16_byte_len][utf16_byte_len bytes of UTF-16LE]`.

#### Complete Language & `sfon` Script Font Inventory (12 Indian Languages + English + Greek)

| Lang ID | Language Name (`lang` table) | Total IDs | Non-Empty | UTF-16LE Strings | ASCII Fallbacks | Extracted JSON File | Matching `Module 1` `sfon` Font Pack |
|---|---|---|---|---|---|---|---|
| `0` | **English** (Default) | 7,528 | 7,506 | 4 | 7,502 | `strings/strings_00_English.json` | `mod01_font00_latn.sfon` (`87,415` B) |
| `1` | **Hindi** (हिन्दी) | 7,528 | 7,488 | 3,815 | 3,673 | `strings/strings_01_Hindi.json` | `mod01_font02_deva.sfon` (`132,223` B) |
| `2` | **Urdu** (اردو) | 7,528 | 7,494 | 3,170 | 4,324 | `strings/strings_02_Urdu.json` | `mod01_font01_arab.sfon` (`110,403` B) |
| `3` | **Greece** (Greek — UNISOC SDK leftover) | 7,528 | 7,493 | 2,892 | 4,601 | `strings/strings_03_Greece.json` | `mod01_font03_grek.sfon` (`73,697` B) |
| `4` | **Bengali** (বাংলা) | 7,528 | 7,494 | 3,787 | 3,707 | `strings/strings_04_Bengali.json` | `mod01_font04_beng.sfon` (`117,475` B) |
| `5` | **Telugu** (తెలుగు) | 7,528 | 7,495 | 3,737 | 3,758 | `strings/strings_05_Telugu.json` | `mod01_font06_telu.sfon` (`160,883` B) |
| `6` | **Marathi** (मराठी) | 7,528 | 7,494 | 3,807 | 3,687 | `strings/strings_06_Marathi.json` | Shares `deva` (`mod01_font02_deva.sfon`) |
| `7` | **Tamil** (தமிழ்) | 7,528 | 7,494 | 3,810 | 3,684 | `strings/strings_07_Tamil.json` | `mod01_font05_taml.sfon` (`31,011` B) |
| `8` | **Gujarati** (ગુજરાતી) | 7,528 | 7,494 | 3,798 | 3,696 | `strings/strings_08_Gujarati.json` | `mod01_font07_gujr.sfon` (`111,129` B) |
| `9` | **Kannada** (ಕನ್ನಡ) | 7,528 | 7,492 | 3,794 | 3,698 | `strings/strings_09_Kannada.json` | `mod01_font08_knda.sfon` (`83,856` B) |
| `10` | **Malayalam** (മലയാളം) | 7,528 | 7,495 | 3,792 | 3,703 | `strings/strings_10_Malayalam.json` | `mod01_font09_mlym.sfon` (`57,328` B) |
| `11` | **Oriya / Odia** (ଓଡ଼ିଆ) | 7,528 | 7,492 | 3,782 | 3,710 | `strings/strings_11_Oriya.json` | `mod01_font10_orya.sfon` (`86,769` B) |
| `12` | **Punjabi** (ਪੰਜਾਬੀ) | 7,528 | 7,493 | 3,803 | 3,690 | `strings/strings_12_Punjabi.json` | `mod01_font11_guru.sfon` (`30,889` B) |
| `13` | **Assamese** (অসমীয়া) | 7,528 | 7,495 | 3,806 | 3,689 | `strings/strings_13_Assamese.json` | Shares `beng` (`mod01_font04_beng.sfon`) |

---

## 4. Complete Module & Asset Inventory

### 4.1 Audio & Ringtone Inventory (`mmires_unpacked/audio/`)
- **36 structured `RING` clips** (`34` in `Module 0`, `2` in `Module 47`):
  - **7 MP3s** (`ring_type = 6`): `mod00_ring000_type06.mp3` (`485,504` B Jio primary ringtone), `mod00_ring005_type06.mp3` (`18,467` B Jio boot/alert chime), `mod00_ring010..012_type06.mp3` (`168 KB .. 277 KB` ringtones), and `mod47_ring000..001_type06.mp3` (`26,184` B each).
  - **6 WAVs** (`ring_type = 5`): `mod00_ring001..004_type05.wav`, `mod00_ring006_type05.wav`, `mod00_ring009_type05.wav` (`1.6 KB .. 225.5 KB` UI/keypad/shutter/alert PCM/IMA-ADPCM clips).
  - **22 MIDIs** (`ring_type = 0`): `mod00_ring007_type00.mid`, `mod00_ring013..033_type00.mid` (`115 B .. 987 B` classic polyphonic alerts).
  - **1 Placeholder** (`ring_type = 11`): `mod00_ring008_type11.txt` (`14` B ASCII `"is null temply"`).
- **Where are the SoundPay Voice Clips (`0.mp3` .. `100000.mp3`)?**
  - Verified directly against `13_user_img_ap_threadx.bin` (offsets `0x3EE4D0` and `0x96E010`): `0.mp3`..`90.mp3`, `100.mp3`, `1000.mp3`, `100000.mp3`, `rupees.mp3`, `paisa.mp3`, `and.mp3`, `recv.mp3` are **JioSoundPay `PLAYBACK_URL` dynamic voice-prompt filenames** referenced in the AP firmware (`USER_IMG`) and fetched/played on demand for merchant UPI SoundBox accounts—they are **not** stored inside `14_mmires_res_240x320.bin`.

### 4.2 Binary Data Blobs & Carved JPEGs (`mmires_unpacked/other_data/` & `images/`)
- **`mod00_data00..02_otac.bin`** (`137,390` B, `143,832` B, `132,100` B): Three `"OTAC"` global carrier APN / OTA provisioning databases.
- **`mod00_data03_bkmk.bin`** (`116` B, decoded in `mod00_data03_bookmarks_decoded.json`): `"BKMK"` default browser bookmarks (`0xDEFADEFA` record markers, UTF-16LE title + ASCII URL):
  1. `"twitter"` -> `http://mobile.twitter.com`
  2. `"facebook"` -> `http://m.facebook.com`
- **`themes_colors_rects.json`**: All `55` RGB565/ARGB theme color entries and `3` UI bounding rectangles from `Module 0`.
- **5 Carved Embedded JPEGs (`images/carved_jpeg_0x*.jpg`)**: Five standard `JFIF` thumbnails/frames embedded inside resource/EXIF streams at `0x4DBAA3`, `0x60A3C5`, `0x60FE39`, `0x6159A7`, and `0x670851`.

### 4.3 Populated `MMI_MODULE_*` Breakdown (42 Active Modules)

| Mod ID | Abs Offset | Size (B) | Resources Present | Notable Function / `cscs` Symbols |
|---|---|---|---|---|
| `0` | `0x000464` | 3,816,632 | `IMG:677, ANIM:4, RING:34, TEXT:4292, DATA:4, COLOR:55, RECT:3` | `MMI_MODULE_COMMON` (Main menu icons, Jio apps, status bar, system strings, ringtones) |
| `1` | `0x3A411C` | 1,084,632 | `FONT:12` | `MMI_MODULE_FONT` (All 12 `sfon` Indic/Latin/Arabic/Greek script engines) |
| `2` | `0x4ACDF4` | 24,672 | `IMG:43, TEXT:58` | Call / Dialer UI |
| `4` | `0x4B2EB4` | 3,756 | `TEXT:4` | Core prompt strings |
| `5` | `0x4B3D60` | 61,288 | `IMG:13, ANIM:2, TEXT:65` | Charging / Battery / Power animations |
| `6` | `0x4C2CC8` | 67,520 | `IMG:15, TEXT:106` | Contacts / Phonebook |
| `7` | `0x4D3488` | 137,436 | `IMG:57, TEXT:224` | SMS / Messaging |
| `8..13` | `0x4F4D64` | 408,232 | `IMG:174, TEXT:527` | Call logs, Settings, Profiles, Display, Security |
| `14..25` | `0x55880C` | 570,848 | `IMG:132, TEXT:1230` | Connectivity, Browser, File Manager, Audio Player, FM Radio, Camera |
| `26..36` | `0x5E4048` | 159,664 | `IMG:46, TEXT:138` | Calculator, Alarm, Calendar, Stopwatch, Unit Converter, Torch |
| `39` | `0x6065F8` | 71,816 | `IMG:3` | System Wallpapers (`IMAGE_WALLPAPER_1..3`, `128x160` 9-bit `ABMP` w/ EXIF) |
| `45..50` | `0x618060` | 538,932 | `IMG:149, RING:2, TEXT:603` | Video player, Recorder, Bluetooth, USB, STK, OTA / Jio Custom Applets |
| `52..56` | `0x69B9F4` | 195,744 | `IMG:129, TEXT:231` | Opera Mini stub, JioPay / UPI, Kids Mode, Diagnostics / Engineering UI |

*(15 additional module slots—`3, 27, 30, 31, 33, 35, 37, 38, 40, 41, 42, 43, 44, 51, 54`—contain empty `0x60`-byte zero-count headers.)*

---

## 5. Practical Guide to Repacking & Flashing `MMIRES`

Because `14_mmires_res_240x320.bin` has **no signature and no checksum**, modifying resources is straightforward if you follow four structural rules:

1. **4-Byte Alignment Everywhere**:
   - Every image entry `[u32le byte_size][payload]`, audio payload, font payload, module start offset, and top-level `logo`/`lang`/`cscs` section must be aligned to a **4-byte boundary** (pad trailing bytes with `0x00` inside `tres0001`, and `0xFF` after `cscs`).
2. **Contiguous Sub-Table Pointer Rule Inside Modules**:
   - Mocor's resource loader uses `rel_off` in each module's `0x60`-byte header (`8 x (u32 rel_off, u32 count, u32 byte_size)`). Keep sub-tables `0..7` packed in ascending order with `byte_size` equal to the exact span of that sub-table, and update `tres0001.total_size` (`+0x10`) and `sres0001.tres_size` (`+0x14`) whenever any module grows or shrinks.
3. **Top-Level Tail Directory (`0x11C..0x14B`)**:
   - Whenever `tres_size` changes, shift the absolute offsets of `logo[0]`, `logo[1]`, `lang`, and `cscs` in `sres0001` (`0x11C`, `0x128`, `0x134`, `0x140`) by the exact byte delta.
   - Do **not** reorder resource indices that are referenced by hardcoded C enums in `13_user_img_ap_threadx.bin` or by `cscs` symbol records unless you update `cscs` accordingly.
4. **Flashing Method (FDL / ResearchDownload vs. Hardware SPI Programmer)**:
   - **Via UNISOC USB Download Mode (FDL2 / ResearchDownload)**: Flash the plain `2048`-byte-page linear `mmires.bin` directly. FDL2 automatically computes the hardware BCH-12 ECC bytes (`oob[4:25]` and `oob[36:57]`) and skips bad blocks via BML.
   - **Via External Hardware SPI-NAND Programmer (`2048+64` Raw Mode)**: You **must** either enable or regenerate the UNISOC 21-byte BCH-12 ECC per `1024`B half-page in the 64-byte OOB spare area (`oob[4:25]` for `main[0:1024]`, `oob[36:57]` for `main[1024:2048]`, with erased `0xFF` pages using `FF..FF` OOB); writing modified main pages over old OOB ECC bytes will cause hardware ECC uncorrectable read errors on boot!
