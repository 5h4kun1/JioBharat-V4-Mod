# JioBharat V4 (`JBV191M2`) Device Intelligence & FDL2 Acquisition Paths

**Project root:** `<BACKUP_DIR>\`
**Scope:** Strictly read-only OSINT / documentation. No `.pac`, firmware, or FDL binaries were downloaded; no device commands were executed; no phone was touched.
**Date compiled:** 2026-12-19

> **Key epistemic rule:** Indian e-commerce listings, price-aggregator sites, and GSM repair blogs frequently copy-paste specs across models, confuse megabits (`Mb`) with megabytes (`MB`), or conflate `V3` and `V4`. Every claim below is tagged **CONFIRMED**, **LIKELY / CORROBORATED**, or **UNCONFIRMED / CONFLICTING**. Grounding search links from web search are listed by exact domain and note when a direct page was not fetched.

---

## Executive Summary

| Attribute | Status | Value | Basis |
|---|---|---|---|
| Commercial Name | **CONFIRMED** | JioBharat V4 4G (also marketed with UPI / SoundPay) | Jio (`jio.com`), Reliance Digital, JioMart, Flipkart |
| Exact Model Code | **LIKELY / CORROBORATED** (some cross-listing noise) | `JBV191M2` (`JBV191M1` is JioBharat V3; see Section 1) | Flipkart, DeviceAtlas, retail packaging/SKU refs; **must verify label under battery** |
| OEM / Assembler | **CORROBORATED** | Padget Electronics Pvt. Ltd. (subsidiary of Dixon Technologies), Noida, India | Retail compliance metadata (Flipkart, pricehistory.app, desertcart) |
| Launch | **CONFIRMED** | October 2024 (IMC 2024, MRP ₹1,099, alongside V3) | The Hindu, FoneArena, AckoDrive |
| SoC Family (This Handset) | **CONFIRMED** | **UNISOC UMS9117 family** (`CHIP ID = 0x98180001` from `0x402e00fc`) | Prior hardware session + `source/spreadtrum_flash/t117_fdl/entry.c:179`, `spd_dump.c:1325` |
| SoC Marketing Name | **UNCONFIRMED** (likely T107) | Sources cite Unisoc T107 (LTE Cat.1); cannot distinguish T107 vs T117 vs UMS9117-L/S from `0x98180001` alone | Gadgets360, Scribd, Unisoc T107 page |
| OS / Platform | **CONFIRMED** (platform) / **UNCONFIRMED** (exact build) | ThreadX RTOS (Unisoc Mocor RTOS lineage); exact `MOCOR_20A_...` string unverified | UmiyaMobile, retail specs, Dataintelo, Unisoc T107 page |
| Boot ROM USB ID | **CONFIRMED** (this handset) | `VID_1782&PID_4D00` ("SPRD U2S Diag"), COM4 | Prior hardware session |
| Boot Key (This Handset) | **CONFIRMED** (this handset) | **Up (`↑`)** above Call button (online guides disagree — see Section 4) | User hardware test |
| RAM / Internal Flash Size | **UNCONFIRMED / CONFLICTING** | Retail sites list 20–36 MB (or bogus 256 MB / 512 MB); Unisoc T107 datasheet lists SIP 64 MB LPDDR2 + external NAND | See Section 2 for full reconciliation |
| Storage Type & Flash ID | **UNCONFIRMED** (hardware pending) | UMS9117 supports **SPI NAND** or **parallel 8-bit SLC NAND** (not eMMC); exact chip & JEDEC ID unknown | Unisoc/UMS9117 datasheet refs; pending `brom.bin` / ID probe |
| Official `.pac` / GPL Source | **CONFIRMED ABSENT** (publicly) | Neither Reliance Jio, Unisoc, nor Padget/Dixon publicly hosts `.pac` firmware or GPL source for JioBharat V4 | Web searches across `jio.com`, `unisoc.com`, `github.com` |

---

## 1. JioBharat Hardware Variants & Model Number Disambiguation

Do **not** conflate models across the JioBharat lineup. Multiple sites reuse `JBV191` generically or swap `M1` and `M2`.

### Disambiguated Model Table

| Commercial Model | Model Number(s) | Key Differentiator (vs V4) | Confidence | Sources |
|---|---|---|---|---|
| **JioBharat V4 4G** | **`JBV191M2`** | 1.77" QVGA (240×320), 1000 mAh, 0.3 MP camera; distinct exterior shell/bezel/keypad vs V3 | **LIKELY / CORROBORATED** (some sites group `JBV191M1` & `M2` under V4) | Flipkart, DeviceAtlas, Smartprix, Moglix, PriceHistoryApp, AckoDrive |
| **JioBharat V3 4G** | **`JBV191M1`** | Same Oct 2024 launch & nearly identical internal specs (1.77" QVGA, 1000 mAh, 0.3 MP); different body mould/keypad | **LIKELY / CORROBORATED** (Verify under-battery label! Some sources mention `JBV191M1` on V4 listings) | Flipkart, Maajkart, PriceHistory, Reliance Digital, FoneArena, The Hindu |
| **`JBV191W1`** | `JBV191W1` | **Unverified variant** — cited only in vague/derivative search summaries as a JioBharat V3/V4 regional/color/batch suffix; **no primary retail/BIS record confirmed** | **UNCONFIRMED** | Weak secondary mentions only; treat as **unverified** unless seen on a real box/label |
| **JioBharat V2 4G** | `JBV161W1`, `JBV162W1`, `LF061W` | Earlier 2023 1.77" 1000 mAh model; multiple SKU/ODM codes (`LF061W` appears in Flipkart V2 listings alongside `JBV161W1`/`JBV162W1`) | **CORROBORATED** (note: **do not** assume V2 firmware/FDL2 matches V4!) | Flipkart, Moglix, Gadgets360 (BIS refs for `JBV161W1`/`JBV162W1`), YouTube |
| **JioBharat K1 Karbonn 4G** | `KW101` / `KW102` (Karbonn co-branded; `KW401` is **unrelated** — it is a wooden puzzle product code!) | 1.77" QVGA, 1000 mAh, Karbonn-branded variant | **CORROBORATED** (`KW101`/`KW102`); **REFUTED** (`KW401`) | Flipkart, JioMart, Beebom, Robotime/AllDatasheet (refuting `KW401`) |
| **JioBharat B1 4G** | `JBB021B1` | Larger **2.4"** display, **2000 mAh** battery | **CORROBORATED** | Flipkart, Reliance Digital, Jio, DeviceAtlas |
| **JioBharat B2 4G** | `JBB121B1` | Larger **2.4"** display series | **CORROBORATED** | DeviceAtlas, Moglix |
| **JioBharat J1 4G** | `JBJ161W1` | Larger **2.8"** display, **2500 mAh** battery | **CORROBORATED** | Flipkart, JioMart, Moglix, Reliance Digital, GSMChoice |
| `JBV181` / `JBV182` / `JBB221` | (None confirmed) | No confirmed commercial JioBharat release found in searches | **UNCONFIRMED** | — |

### Caution on `JBV191M2` vs `JBV191M1` / `JBV191W1`
- **Action before using any model-specific artifact:** Physically read the **model code printed on the sticker under the battery** and on the **retail box** (plus the BIS `R-xxxxxxxx` registration number, which uniquely identifies the certified model/factory on the BIS CRS database).
- Even though V3 (`JBV191M1`) and V4 (`JBV191M2`) share the `JBV191` base prefix and Oct 2024 launch specs, **do NOT assume `JBV191M1` and `JBV191M2` share an identical keypad matrix, LCD panel, flash chip, or FDL2 `pinmap`**.

### Manufacturer & Regulatory Notes
- **OEM / Manufacturer:** **Padget Electronics Pvt. Ltd.** (Dixon Technologies subsidiary, Noida, UP, India) is cited on retail compliance data for both `JBV191M2` (V4) and `JBV191M1` (V3). *(No primary BIS CRS PDF or `R-xxxxxxxx` certificate number was retrieved via public web search.)*
- **SAR:** Smartprix cites ~0.97 W/kg Head SAR (Indian DoT limit is 1.6 W/kg averaged over 1 g tissue; **unverified** against the physical box/manual — check via `*#07#` or the printed leaflet).
- **Safety Standard:** Standard Indian IT/telecom compliance `IS 13252 (Part 1)`.
- **Network Lock:** Confirmed locked to Reliance Jio Nano-SIM (4G VoLTE), stated on Jio/JioMart/retail box descriptions.

---

## 2. Chipset, RAM/ROM, and Storage Type Analysis

### 2.1 Chipset: `UMS9117` vs `T107` vs `T117` vs `UMS9117-L/S`

- **CONFIRMED (from local source & prior handset dump):**
  - Register `0x402e00fc` returned **`0x98180001`** via custom `t117_fdl1.bin` (`source/spreadtrum_flash/t117_fdl/entry.c:179`).
  - `source/spreadtrum_flash/spd_dump.c:1324-1325` classifies `(id ^ 0x98180000) >> 16 == 0` as **`UMS9117`** (RAM base `0x80000000`).
  - **CRITICAL WARNING against web-search misinformation:** At least one automated search summary erroneously described `0x98180001` as a "Toshiba JEDEC flash ID" (because `0x98` is Toshiba's NAND manufacturer byte). **That is false.** `0x98180001` is the **UNISOC SoC chip ID register** (`0x402e00fc`), NOT the flash chip ID.
- **CONFIRMED (from `unisoc.com` & `spreadtrum_flash/README.md:117`):**
  - **`UMS9117`** is the internal silicon/platform designation shared by the **Unisoc T107** (LTE Cat.1 multimode, 22 nm, single-core ARM Cortex-A7 @ 1.0 GHz, SiP 64 MB LPDDR2 + external NAND Flash, Bluetooth + FM, QVGA, up to 2 MP camera, Mocor RTOS) and **T117 / T127** commercial variants.
  - Note: Unisoc's public product page (`unisoc.com`) lists **T107** directly; **T117** and **UMS9117** do not have standalone public consumer pages on `unisoc.com`.
- **UNCONFIRMED / CANNOT DETERMINE FROM `0x98180001` ALONE:**
  - Whether the specific die/SKU soldered on this JioBharat V4 PCB is binned/marketed as **T107**, **T117**, **UMS9117-L**, or **UMS9117-S**. External specs (Gadgets360, Scribd) point to **T107**, which matches JioBharat's Cat.1/VoLTE budget positioning, but T107/T117/UMS9117-L/S differences (e.g., Cat.1 vs Cat.4 modem enablement, SiP RAM size, packaging) are **not publicly documented in full** without the exact silicon datasheet or marking under the RF shield.
  - Note also: some JioBharat V2 commentary mentions ASR Microelectronics alternatives in the broader JioBharat ecosystem, which clearly **does NOT apply to this specific handset** because this unit already answered `1782:4D00` ("SPRD U2S Diag") and reported UNISOC chip ID `0x98180001`.

### 2.2 RAM & Internal Flash Size (Exposing Bogus Aggregator Specs)

**WARNING:** Public spec listings for `JBV191M2` are wildly inconsistent and several are provably bogus:

| Reported Value | Source Type | Skeptical Assessment |
|---|---|---|
| **512 MB RAM** | Cashify (V4), 91mobiles (V2) | **LIKELY BOGUS** — contradicts Unisoc's own T107 product page (`SIP 64MB LPDDR2`) and typical RTOS budget BOMs. Aggregators frequently confuse `512 Mb` (megabits = 64 MB) or copy-paste KaiOS JioPhone specs (`512 MB`). |
| **256 MB RAM, 32 MB ROM** | AckoDrive | **LIKELY BOGUS / UNIT CONFUSION** — `256 Mb` (megabits) = **32 MB**. A 256 MB RAM + 32 MB ROM pairing makes little sense on a T107 SiP. |
| **20 MB / 32 MB / 36 MB RAM & 32 MB / 36 MB ROM** | Flipkart, Shopsy, PriceHistoryApp, PriceHunt | **SUSPECT / USER-AVAILABLE OR MISREPORTED** — e-commerce sellers often paste free/user-visible storage or RAM figures (or typo `32`/`36 MB`) rather than physical IC capacity. (Note: `48 MB` = `384 Mb` or `64 MB` = `512 Mb` LPDDR2 SiP RAM and `64 MB` / `128 MB` = `512 Mb` / `1 Gb` NAND Flash are common on UMS9117/T107 phones.) |
| **SiP 64 MB LPDDR2 + external NAND Flash** | `unisoc.com` (official T107 page) | **AUTHORITATIVE PLATFORM SPEC** — the actual RAM on a standard T107 SiP is **64 MB** (or **48 MB / 384 Mb** on certain UMS9117 variants per Scribd device spec excerpts). Actual capacity on **this** unit will only be confirmed by inspecting DDR init / runtime memory map or opening the RF shield. |
| **microSD up to 128 GB** | Flipkart, Smartprix, JioMart, retail box | **CORROBORATED** (external removable card only; unrelated to internal firmware flash). |

### 2.3 Storage Type (SPI NAND vs Parallel SLC NAND vs eMMC)

- **CONFIRMED (platform architecture):**
  - Per `UMS9117` device specification references (Scribd excerpts) and `unisoc.com` T107 product page:
    1. **SPI NAND Flash** — up to 4-bit (quad) SPI NAND, 1 CS, up to 4 Gbit (512 MB).
    2. **Parallel 8-bit SLC NAND Flash** — 1 CS, up to 4 Gbit (512 MB), hardware ECC (up to 40-bit).
    3. **No eMMC as standard target** — the UMS9117/T107 RTOS platform relies on raw SPI NAND or parallel SLC NAND (typically 1 Gbit = 128 MB or 512 Mbit = 64 MB), not managed eMMC.
  - Across known UMS9117 4G feature phones (e.g., documented in `logs/progress.md` and `spreadtrum_flash` community issues), both SPI NAND and parallel SLC NAND appear (e.g., Foresee `F35UQA001G` 1 Gbit 1.8 V SPI SLC NAND, Toshiba/Kioxia `TC58NYG1S8HBAI6` 1 Gbit SLC NAND, FMSH `FM25LG01B`).
    - *Technical accuracy note:* One web-search summary wrongly called `FM25LG01B` a "1M-bit SPI NOR" — do not rely on unverified search summaries for flash part numbers; always verify against the manufacturer datasheet once a real JEDEC ID is read!
- **UNCONFIRMED (this specific JioBharat V4 unit):**
  - **No public component-level PCB teardown or flash-chip part number** for `JBV191M2` was found.
  - Whether this handset uses **SPI NAND** or **parallel 8-bit SLC NAND**, its supply voltage (1.8 V vs 3.0 V), page/spare/block geometry, and JEDEC ID remain **UNKNOWN**.

---

## 3. Firmware Build Strings, OS Version, and Official Source Availability

### 3.1 Firmware Build String Patterns

| Item | Status | Details |
|---|---|---|
| `JIO_JBV191M2_000_02_19_...` | **UNCONFIRMED** (third-party indexer snippet only) | Referenced in a search snippet from `gsmamit.com` / `repairmymobile.co` naming `.pac` packages for `JBV191M2`. Not directly downloaded or verified against a real device "About" screen or official Jio document. |
| `JIO_JBV191M2_000_01` / `_000_02` | **UNCONFIRMED** | Only echoed in search summaries; no verbatim filename with checksum/manifest from an official source was verified. |
| `MOCOR_20A_...` | **UNCONFIRMED on JioBharat V4** | `MOCOR_20A` is the documented Unisoc Mocor RTOS firmware branch used on other UMS9117/T107 devices (e.g., Nokia 4G S30+ feature phones). Whether JioBharat V4 uses `MOCOR_20A_...` or a renamed Reliance/ODM branch is **unconfirmed** until read from the device or a verified `.pac`. |
| **OS:** ThreadX RTOS | **CORROBORATED** | Listed across multiple JioBharat retail specs (`umiyamobile.com`, `reliancedigital.in` for sibling JioBharat J1, industry reports). Note: Mocor RTOS for UMS9117 runs on ThreadX. |

### 3.2 Official `.pac` Firmware & GPL Source Availability

- **Reliance Jio (`jio.com`):** **CONFIRMED ABSENT publicly.** Jio distributes consumer updates exclusively OTA (Over-The-Air) via Jio's provisioning infrastructure. There is no public `jio.com/firmware` portal or downloadable `.pac` archive for JioBharat V4.
- **Unisoc (`unisoc.com`):** **CONFIRMED ABSENT publicly.** Unisoc distributes SDKs, datasheets, `.pac` builders, and FDLs strictly to licensed ODMs/OEMs under NDA.
- **OEM — Padget Electronics / Dixon Technologies:** **CONFIRMED ABSENT publicly.** No public firmware download portal or GPL portal found for `JBV191M2`.
- **GitHub / Open-Source Repositories:** **CONFIRMED ABSENT.** Searching `github.com` for `"JioBharat"`, `"JBV191"`, `"JBV161"`, `"JBB021"` turned up no firmware, FDL, partition layout, or GPL source drops (only an unrelated 3D-printable case gist for JioBharat V4).
- **GPL note:** ThreadX/Mocor RTOS itself is proprietary closed-source. If any GPL-licensed subcomponents (e.g., third-party libraries) are included, vendors generally have compliance obligations upon written request, though that rarely covers proprietary FDL1/FDL2 or the RTOS firmware `.pac`.
- **Third-party GSM sites** (e.g., `repairmymobile.co`, `gsmamit.com`, `gsmfile.in`, `okfile.in`, `needrom.com`, `mobilerdx.com`): **DO NOT DOWNLOAD** untrusted binaries from these sites without extreme vetting/isolation — they frequently require paid downloads, contain password-protected archives, bundle malware/crack loaders, or mislabel builds across `JBV191M1`/`JBV191M2`/older models.

---

## 4. Boot Key Discrepancies Across Models & Sources

| Source | Claimed Boot Key | Applies To | Status |
|---|---|---|---|
| **Direct user test (this exact phone)** | **Up (`↑`)** above Call button | This JioBharat V4 (`1782:4D00` "SPRD U2S Diag", COM4) | **CONFIRMED** — **always use this first** |
| `repairmymobile.co.in` | Menu key (or Call / Center key) | `JBV191M2` guides | **CONFLICTING / UNVERIFIED** |
| `okfile.in` | `*` (asterisk) key | `JBV191` / JioBharat guides | **CONFLICTING / UNVERIFIED** |
| YouTube / Scribd guides | `*` key, Call/Center key | JioBharat V2 (`LF061W`) / variants | Other variants / **UNVERIFIED** for V4 |
| `spreadtrum_flash` issues (Nokia UMS9117) | `*` or `Hang Up + *` with **battery removed** | Nokia 105/110/2660 4G (UMS9117) | **Other OEM** — keypad matrices differ |

**Operational note (from `source/spreadtrum_flash/README.md:35-38, 121`):**
- Bootloader mode (`1782:4D00`) is only entered when power (USB) is applied while the boot key is held down. Disconnect USB, power off completely (or remove battery for 3–10 s and reinsert — test whether USB-only boot without battery works only if needed; stick to the exact method that already succeeded!).

---

## 5. Diagnostic & Engineering Dial Codes (Read-Only Only)

> [!CAUTION]
> **NEVER run factory-reset, master-clear, NV-edit, or unknown `*#` codes on a handset you are trying to back up!** Some Spreadtrum/Nokia/Samsung-style codes wipe user data, reset EFS/NV calibration, or alter RF/lock settings immediately without confirmation.

### 5.1 Strictly Read-Only Info Codes

| Dial Code | Expected Function | Status on JioBharat V4 (`JBV191M2`) | Safety |
|---|---|---|---|
| `*#06#` | Display IMEI (do **not** post IMEI publicly!) | **LIKELY** (universal GSM/3GPP standard; cited for JioBharat) | **SAFE** (read-only) |
| `*#07#` | Display SAR compliance value & regulatory info | **LIKELY** (India DoT requirement; cited for JioBharat) | **SAFE** (read-only) |
| Settings → About Phone / Phone Information | Display official software version / build string / model | **RECOMMENDED** — safest way to capture exact `JIO_JBV191M2_...` / SW build string | **SAFE** (read-only UI) |
| `*#8375#` | Generic Spreadtrum/Mocor SW version info | **UNCONFIRMED** — commonly disabled on carrier-locked JioBharat firmware | Read-only *if* implemented; verify it doesn't prompt reset |
| `*#0000#` | Generic Nokia/Mocor SW/FW version readout | **UNCONFIRMED** — Nokia/HMD convention, often absent on Jio | Read-only *if* implemented |
| `*#1111#` / `*#9999#` | OEM-dependent SW/HW version | **UNCONFIRMED** — frequently blocked or unmapped | Do not rely on these |
| `*#*#83781#*#*` / `*#8378#` | Spreadtrum Engineering / Factory Test menu | **UNLIKELY** — Android-style `*#*#...#*#*` strings generally do **not** exist on ThreadX/Mocor RTOS; carrier builds lock down test menus | **CAUTION**: *If* an engineering menu ever opens, **view info only** — do **NOT** toggle NV, RF, modem, band, calibration, or "Auto/Clear/Reset" items! |

**Flash ID via dial code?** No confirmed dial code on JioBharat V4 or generic UMS9117 Mocor RTOS displays raw NAND/SPI-NAND JEDEC Flash ID.

### 5.2 Destructive / Risky Codes — **DO NOT RUN**

| Dial Code | Reason — **DO NOT RUN** |
|---|---|
| `*2767*3855#` | Hard/master reset / EFS wipe on some firmware families |
| `*#7780#` / `*#*#7780#*#*` | Factory data reset / settings restore |
| `*#987#` | Factory/test trigger on some SPD builds — may invoke factory routines or clear settings |
| `*#0123#` | Unverified factory/engineering trigger on SPD/Mocor builds — avoid |
| Any "Format", "Clear Flash", "Master Clear", "Restore", "NV", "Calibration", "SIM Lock", or "RF" option in any menu | Can permanently wipe data, IMEI/NV calibration, or brick baseband |

---

## 6. Legitimate, Safe Paths to Obtain a Compatible FDL2

Remember why FDL2 is needed: custom `tools\t117_fdl1.bin` only dumps memory-mapped regions (`brom.bin`, IRAM, safe chip info) and does **not** implement `BSL_CMD_READ_PARTITION` (`0x2D`) or NAND flash read (`source/spreadtrum_flash/t117_fdl/README.md:5`, `logs/progress.md:47-50`).

> [!WARNING]
> **Never use SPD UpgradeDownload / ResearchDownload to "backup" a phone** — those are flashing tools meant to write/erase `.pac` images. If you ever extract an official `.pac`, use **`unpac.exe`**, NOT ResearchDownload (even though `README.md:59` mentions ResearchDownload's temp folder, `unpac.exe` extracts offline with zero risk of accidentally flashing!).

### Path A — User Provides an Official JioBharat V4 `.pac` Firmware (Safest & Cleanest)

If the user legally obtains an exact, verified JioBharat V4 (`JBV191M2` matching the sticker under the battery) `.pac` package (e.g., from an authorized source or verified own archive):

1. **Do NOT modify the `.pac`**; save it in a dedicated folder (e.g., `<BACKUP_DIR>\firmware\official_pac\`) and record its SHA-256 first.
2. **Verify the `.pac` header & full payload CRC offline** using `tools\spd_dump64\unpac.exe` (verified against `source/spreadtrum_flash/unpac/unpac.c:129-277`):
   ```powershell
   $unpac = "<BACKUP_DIR>\tools\spd_dump64\unpac.exe"
   $pac   = "<path-to-verified-JBV191M2.pac>"

   # 1. Verify head_crc AND data_crc (CRC-16/IBM, poly 0xa001); takes NO extra args
   & $unpac check $pac

   # 2. List contents: note pac_version, fw_name, fw_version, file types (0x101=FDL, 2=XML), addr (Base), id, name
   & $unpac list $pac
   ```
3. **Extract ONLY into a brand-new empty directory** (important: `unpac.c:245` uses `fopen(str_buf, "wb")`, which **silently overwrites** identically named files in the target dir!):
   ```powershell
   $outDir = "<BACKUP_DIR>\firmware\extracted_pac"
   New-Item -ItemType Directory -Path $outDir -ErrorAction Stop | Out-Null

   # Extract everything, OR filter by wildcard matching file name or id (e.g., *FDL* *.xml)
   & $unpac -d $outDir extract $pac "*FDL*" "*.xml"
   ```
4. **Inspect before touching hardware:**
   - Open the extracted `.xml` (`BMAConfig` / partition scheme, `type = 2`) and record exact `Base` load addresses for `FDL1` (expected `0x6200` on UMS9117) and `FDL2` (expected `0x80100000` or similar RAM address), plus block/partition IDs (`0x80000001`..`0x80000004`, `0x9000xxxx`, etc.).
   - Confirm `fdl1` and `fdl2` are **unencrypted** and check whether they carry `DHTB` headers (`44 48 54 42`) and signatures (matching whether secure boot is enforced on this handset — see Path B).
   - Run strictly read-only dumps via `safe_spd_wrapper.py` (never pass write/erase/repartition!).

---

### Path B — Dump `brom.bin` First, Identify Flash Controller & JEDEC ID, Build/Verify Read-Only Dumper (Zero Third-Party Binaries)

This requires **zero untrusted firmware** and uses only the verified open-source `t117_fdl1.bin`:

1. **First hardware capture (strictly read-only):**
   - Use `safe_spd_wrapper.py` with `tools\t117_fdl1.bin` at `0x6200` to capture the 32 KB boot ROM (`read_mem 0xffff0000 0x8000`) into `bootrom\brom.bin` (coordinate exact flags/command with `logs/fdl_research.md` and `@verifier`).
2. **Offline static analysis of `brom.bin`** (`tools\scripts\analyze_brom.py`):
   - Inspect boot ROM's storage initialization (SPI NAND vs parallel SLC NAND controller registers/clocks/pinmux), USB download path, and `DHTB`/RSA/SHA-256 secure-boot logic (determining whether FDL1/FDL2 signature verification is actually enforced on this unit).
3. **Identify the exact flash chip & JEDEC ID:**
   - Option B1: Non-destructive software probe — build a **read-only** custom UMS9117 FDL1/probe (requires ARM cross-toolchain; see `logs/toolchain_report.md`) that initializes only the minimum read clocks/controller and executes the read-only JEDEC Read ID (`0x9F` for SPI NAND, `0x90` for parallel NAND) without issuing any program/erase commands.
   - Option B2: Physical inspection (only if the user chooses to open the case/shield — voids warranty/risks damage; not required if B1 works).
4. **Match against documented UMS9117 storage specs or develop/verify a read-only dumper:**
   - Match the JEDEC ID to the exact datasheet (page size, OOB/spare size, ECC requirement, plane/block count, voltage).
   - **Important warning about upstream `spreadtrum_flash` PR #46:** As documented in `logs/progress.md:52`, PR #46 is **unmerged**, hardcoded for a single SPI-NAND chip (`F35UQA001G`, Nokia 105 4G 2024), and has **no chip-ID check**. Do **not** blindly run it assuming it matches JioBharat V4's flash chip — verify controller, pinmux, chip ID, ECC, and read-only guarantees first!

---

### Path C — Donor FDL2 from Same Chipset + Same Flash Chip (Last Resort; Explicit Hardware Risk)

Only consider if Paths A and B are exhausted **and** the exact flash chip & controller are already confirmed to match.

**Exact risk statement from `source/spreadtrum_flash/README.md:58` and `117-119`:**
- Line 58 states:
  > *"If you do not have the original firmware for a specific smartphone model, you can take FDL from the firmware of another model, but on the same chipset. Which is safe for feature phones, but not so safe for smartphones, because FDL2 uses `pinmap` init which can vary on different models. Which theoretically can damage the hardware of the smartphone. So there is some risk in this."*
- Lines 117–119 (specifically for **4G feature phones — UMS9117 / T107 / T117 / T127**) state:
  > *"The firmware can be read if you have compatible FDL1/FDL2 binaries. If you don't have the original firmware, you can try FDLs from other phones with the same chip, but FDL2 may hang or give an error if it is not compatible enough."*
- **Critical nuance:** Line 58's phrase *"safe for feature phones"* refers historically to simple SC6530/SC6531E NOR feature phones. On **UMS9117 4G feature phones**, FDL2 performs full board-level **`pinmap`**, clock, regulator/PMIC, display/keypad, and NAND controller initialization — **just like a smartphone FDL2**. A donor FDL2 from a different model (even `JBV191M1` or a Nokia 105/110/2660 4G) therefore carries:
  1. **Hardware risk:** Wrong `pinmap` / GPIO / LDO direction or voltage could theoretically stress/damage peripherals or flash (e.g., 1.8 V vs 3.0 V I/O mismatch).
  2. **Signature/secure-boot rejection:** May fail to load if the handset verifies DHTB signatures against an OEM-specific key hash in eFUSE.
  3. **Hang / flash mismatch / wrong partition table:** Different NAND/SPI-NAND ID table or block layout (`0x8000000x` / `0x9000xxxx`) causes `0x84` / hang / incomplete read.
  4. **Never write with a donor FDL2:** Even if a verified-matching donor FDL2 ever boots and reads, keep the session **strictly read-only** via `safe_spd_wrapper.py`.

---

## 7. Open Questions Requiring Hardware Verification or User Confirmation

1. Exact model string (`JBV191M2` vs `JBV191M1` vs other), BIS `R-xxxxxxxx` number, and manufacturing batch printed **under the battery** / on the retail box.
2. Exact software version string shown in **Settings → About Phone** (and whether `*#07#` shows SAR).
3. Exact contents of `bootrom\brom.bin` (Path B step 1) — boot ROM storage init, DHTB/secure-boot checks.
4. Actual silicon marketing SKU (T107 vs T117 vs UMS9117-L/S), actual SiP RAM size (48 MB vs 64 MB), and actual flash type (SPI NAND vs parallel SLC NAND), size, and JEDEC ID.
5. Whether the user possesses or can legitimately obtain an official `JBV191M2` `.pac` archive (Path A).

---

## 8. Source Log (Verified Local vs Web-Indexed)

### Local Sources (Verified Directly)
- `<BACKUP_DIR>\source\spreadtrum_flash\README.md` (lines 35–38, 57–61, 115–133)
- `<BACKUP_DIR>\source\spreadtrum_flash\t117_fdl\README.md` (lines 1–67)
- `<BACKUP_DIR>\source\spreadtrum_flash\t117_fdl\entry.c` (lines 160–200; `0x402e00fc` chip ID)
- `<BACKUP_DIR>\source\spreadtrum_flash\spd_dump.c` (lines 1310–1340; `0x98180000` -> `UMS9117`)
- `<BACKUP_DIR>\source\spreadtrum_flash\unpac\unpac.c` (lines 1–281; exact `unpac` flags, CRCs, `"wb"` overwrite behavior)
- `<BACKUP_DIR>\logs\progress.md` (lines 1–57)

### Web Sources (Via `search_web` — Grounding Summaries Only; Direct Pages Not Fetched)
- **Official / Brand / Retail:** `jio.com`, `jiomart.com`, `reliancedigital.in`, `flipkart.com`, `moglix.com`, `unisoc.com` (Unisoc T107 product spec page: 22 nm, Cortex-A7 @ 1.0 GHz, LTE Cat.1, SiP 64 MB LPDDR2 + external NAND, Mocor RTOS).
- **Press & Launch Coverage:** `thehindu.com`, `fonearena.com`, `ackodrive.com` (Oct 2024 IMC 2024 launch of JioBharat V3/V4 at ₹1,099; ₹123 plan), `gadgets360.com` (T107 citation; BIS references for V2 `JBV161W1`/`JBV162W1`), `beebom.com` (V2 / K1 Karbonn notes).
- **Device & Compliance Databases:** `deviceatlas.com` (`JBV191M2`, `JBV191M1`, `JBB121B1`), `pricehistory.app` / `pricehistoryapp.com` (Padget Electronics Pvt. Ltd. — Dixon Technologies subsidiary, Noida), `smartprix.com` (Head SAR ~0.97 W/kg — unverified), `cashify.in` / `91mobiles.com` (flagged as containing suspect 512 MB RAM claims), `gsmchoice.com`.
- **Technical / Open-Source / Wiki:** `github.com/ilyakurdyukov/spreadtrum_flash` (issues/PR notes on UMS9117, `0x98180001`, `F35UQA001G`, `0x84` flash ID errors), `miraheze.org` (Legacy Portable Computing Wiki: UMS9117/T107/Mocor OS), `scribd.com` (UMS9117 device spec excerpt: SPI NAND up to 4-bit / 4 Gbit, parallel 8-bit SLC NAND up to 4 Gbit with hardware ECC).
- **GSM / Repair Sites (Cited Strictly for Discrepancy / Pattern Awareness — DO NOT DOWNLOAD):** `repairmymobile.co` / `repairmymobile.co.in`, `gsmamit.com` (`JIO_JBV191M2_000_02_19_...` snippet — unconfirmed), `okfile.in`, `gsmfile.in`, `mobilerdx.com`, `needrom.com`, `hardreset.info`, `itoolab.com`, `journeybytes.com`.
- **Refutation Check:** `robotimeonline.com`, `alldatasheet.com` (`KW401` is unrelated to JioBharat K1 Karbonn).
