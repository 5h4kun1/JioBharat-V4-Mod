# Read-Only SPI-NAND Stage A Build Log

Project root: `<BACKUP_DIR>`
Spec implemented: `logs\nand_dump_spec.md` §3–§4
Modified copy ONLY: `tools\custom_src\spreadtrum_flash\`

All 8 prior artifacts verified untouched (SHA-256):
- `source\spreadtrum_flash\` (`git status --short` empty, HEAD `3d05825`)
- `tools\t117_fdl1.bin` (`062d5e1a298c0e378eeefcc67dddba6fd4d6be10a683511c849ec59c17fb7414`)
- `tools\spd_dump64\spd_dump.exe` (`54cdfc833003728f459db5c611f7d47c610384be45f4fea7ff7042bd67683c34`)
- `tools\custom_build\spd_dump.exe` (`138f8b23b5e442eec809ee2a54af77d8e55053c51126f39ae544b5869fa782cd`)
- `tools\custom_build\t117_fdl1_clean.bin` (`263f66a96810b3cbc9ea8b2440ef98e18c95b29e537a8aa396a08aaec8948165`)
- `tools\custom_build\t117_fdl1_probe.bin` (`7565fbe102cd56fd3491e46091448c7e3245ce488055617af68700409bdbd6a1`)
- `tools\custom_build\spd_dump_probe.exe` (`34886c48fb75c9fa4638da895dbbb93e04108d2b53a79024265ed03106873aa8`)
- `tools\custom_build\t117_fdl1_probe_v2.bin` (`d48092247ac49ff40e095e3fdcf6c80c6d87b52bb96d426a8456a8ed45e9e0ff`)
- `tools\custom_build\spd_dump_probe_v2.exe` (`3eb703ca4ce4193ee1ef020e49abc76c12e1902be6c9f736ca6b9f733175e202`)

---

## 1. Built Artifacts

| Artifact | Size | SHA-256 | Compiler / Key Flags |
|---|---:|---|---|
| `tools\custom_build\t117_fdl1_stagea.bin` | `10,500` B (`0x2904`) | `14627335ae3c3533c9ccbbbb925d5821e74a66a982a2fd662767c8901ef5ead9` | `arm-none-eabi-gcc 14.2.1`, `-Os -mcpu=cortex-a7 -mthumb -mno-unaligned-access -DCHIP=0 -DWITH_EFUSE=1 -DWITH_NAND_STAGEA=1 -flto` |
| `tools\custom_build\spd_dump_stagea.exe` | `102,400` B | `ce07ad62d8b0478a2697e8305e18c520783a6b1470d3936cc0365d307ffb1afe` | `C:\msys64\ucrt64\bin\gcc.exe 16.2.0`, `-s -O2 -Wall -Wextra -std=c99 -pedantic -DUSE_LIBUSB=1 -static-libgcc` + `libusb-1.0.dll.a` |

*(Co-located `tools\custom_build\libusb-1.0.dll` unchanged; ELF at `tools\custom_build\obj_t117_fdl1_stagea\t117_fdl1_stagea.elf`.)*

Zero warnings, zero errors on both builds. Bare-`PATH` (`C:\Windows\System32`) smoke test of `spd_dump_stagea.exe --no-such-opt`: `rc=1`, `stderr='unknown option'`. Strings verified: `read_efuse=True`, `read_nand_id=True`, `read_nand_id_v2=True`, `read_nand_stagea=True`, `dump_nand_stagea=True`.

---

## 2. Memory Map & Safety Audit (`t117_fdl1_stagea.elf`)

- `.bss`: `0x0040..0x5b44` (`23,300` B; `1,212` B headroom `< 0x6000`).
  - `nand_page_buf` (`2,176` B, `ALIGN(64)`) @ `0x0080`.
  - `stagea_working_dma` @ `0x0900`, `stagea_d4_ok` @ `0x0904`, `packet_temp` @ `0x3b40`.
- Image: `0x6200..0x8b04` (`10,500` B; `14,076` B headroom before `0x2000` stack).
  - `.data`: `stagea_cur_page` @ `0x8aa0`, `stagea_d2_cfg1` @ `0x8aa4`, `stagea_need_init` @ `0x8aa8`.
- Stack: `0x8b10..0xab10` (`8,192` B; `13,552` B headroom inside `IMAGE_SIZE = 0x8000` ending `0xe200`).
- DHTB v1 header + dummy sig (`+0x000..+0x493`): byte-identical to official `tools\t117_fdl1.bin`.
- `dl_escapedata` (`0x67f4`): **zero `strh`** (`strb` only).
- `entry_main` (`0x83a0`): handles `0x6566` (`848c`), `0x6e33` (`8496`), and `0xf0000002` (`882c`); v1 `0x6e69` and v2 `0x6e32` excluded.
- `sdram_init` (`0x6f84`): single caller in entire ELF (`8558`, inside `data_start`). Zero calls from `0x6e33` or `0xf0000002`.
- `spi_nandc_init_a` (`0x6a1e`): 32-bit `str.w` zero loop on `0x21a00200..0x21a0027f`, zero `memset`.
- `nand_exec_a` (`0x6b78`): word-wide `str.w` clear of **`0x21a00220..0x21a0027f` (`0x60` B)** before each sub-probe, `nandc_soft_reset_a()` (`AP_AHB_RST` bit-7 fallback), `MEM4(NANDC)|=1u`, bounded timeout (`20 ms` non-DMA, `50 ms` DMA), breaks on `INT bit 24`.
- All `inst_*` tables (`0x8a2c..0x8a8b`) and inline builders (`fill_page_full_inst`, `fill_page_main_inst`, `stagea_load_page`): ZERO `0x001f`, `0x00ff`, `0x0006`, `0x0002`, `0x0032`, `0x0034`, `0x0010`, `0x00d8`, `0x0004`. (`0xff` at `793c` in `stagea_load_page` is `BSL_REP_LOG = 0xFF` packet type.)
- `stagea_read_pages()` (`0xf0000002`): bounds-checks `0..0x2200` (`4 × 2,176` B = `8,704` B), returns `0x84` if `working_dma == 0`, uses 2-pass `quiet` flag so 28-byte `BSL_REP_LOG` (`"ECC page=0xXXXXXXXX st=0xXX\n"`) emitted on `((st[0] & 0x30) == 0x20)` can never clobber `dl_send_buf()`.

---

## 3. Exact `stagea_resp_t` Layout (`sizeof == 800` / `0x320`, opcode `0x6e33` `"n3"`)

All integers LE `uint32_t` unless noted. Reply is `BSL_REP_READ_FLASH` (`0x93`), length **`800`** (`0x320`, even, 4-byte aligned, worst-case escaped `1,614 << 4,100`).

### Header (`0x000..0x01f`, 32 B)
| Offset | Size | Field |
|---:|---:|---|
| `0x000` | 4 | `magic` = `0x494e3131` (`"11NI"`) |
| `0x004` | 4 | `version` = `3` |
| `0x008` | 4 | `strap_2c` (`0x402e002c`) |
| `0x00c` | 4 | `sec_568` (`0x402e0568`) |
| `0x010` | 4 | `hard_resets` |
| `0x014` | 4 | `working_dma` (`0`=none, `1`=D1 `0x01000070`, `2`=D2 `0x00000050`) |
| `0x018` | 8 | `id_bytes_0_7[8]` (`id_d0..id_d7` `st0 & 0xff`) |

### `stagea_nd_t` (16 B = 4×`u32`): `[rc_flags, elapsed_ms, int_raw, st0]`
`rc_flags`: `bit0=seen_int24`, `bit1=seen_not_busy`, `bit2=seen_bit30`, `bit3=timeout`, `bit4=hard_reset_done`.

| Offset | Field | Sequence (`CFG0 = 0x00000002`) |
|---:|---|---|
| `0x020` | `gf_c0_pre` | `0x0F 0xC0` |
| `0x030` | `gf_b0_pre` | `0x0F 0xB0` |
| `0x040` | `gf_a0_pre` | `0x0F 0xA0` |
| `0x050..0x0cf` | `id_d0..id_d7` | `0x9F`, `k×0x0000` (`k=0..7`), `1×0x1000` |
| `0x0d0` | `id_d1_r2` | `0x9F 0x00`, `2×0x1000` |
| `0x0e0` | `id_d1_r3` | `0x9F 0x00`, `3×0x1000` |
| `0x0f0` | `gf_c0_post` | `0x0F 0xC0` (post-DMA) |

### `stagea_dma_t` (84 B):
`+0x00 rc_flags` (`bit0..4` same, `bit5=skipped`, `bit6=cfg4_3a`, `bit7=cfg1_31ff`), `+0x04 elapsed_ms`, `+0x08 cfg0_used`, `+0x0c int_raw`, `+0x10 ctrl`, `+0x14..+0x20 status[4]`, `+0x24 pre_c0`, `+0x28 post_c0`, `+0x2c main_changed`, `+0x30 spare_changed`, `+0x34 head16_main[16]`, `+0x44 head16_spare[16]`.

| Offset | Field | Config |
|---:|---|---|
| `0x100` | `d1` | `0x5000+0x3000` Page 0 (`col=2048`), `CFG0=0x01000070`, `CFG4=0x3a` |
| `0x154` | `d2` | `0x3000`-only Page 0, `CFG0=0x00000050`, `CFG4=0x3a` (retries `CFG1=0x000031ff` if needed) |
| `0x1a8` | `d3` | `0x5000`-only `0x9F 0x00 0x6000 0x5000`, `CFG0=0x01000060`, `CFG4=0x3a` |
| `0x1fc` | `d4` | 2nd 64 B spare Page 0 (`col=2112`), `CFG0=0x01000070`, `CFG4=0x3a` (runs iff D1 OK) |

### Trailing Fields (`0x250..0x31f`, 208 B)
| Offset | Size | Field |
|---:|---:|---|
| `0x250` | 64 | `spare0_full[64]` (D1 OOB `0..63`, or D3 spare if D1 failed) |
| `0x290` | 64 | `spare1_full[64]` (D4 OOB `64..127` if D4 OK) |
| `0x2d0` | 64 | `main_head64[64]` (Page 0 main `0..63`, DHTB header preview) |
| `0x310` | 4 | `post_cfg4` |
| `0x314` | 4 | `pre_cfg4` |
| `0x318` | 4 | `d2_cfg1_used` (`0x0a1f33ff` or `0x000031ff`) |
| `0x31c` | 4 | `rsv` (`0`) -> total **`800` B (`0x320`)** |

---

## 4. Source Changes (`tools\custom_src\spreadtrum_flash\`)

- **New:** `t117_fdl\nand_stagea.c` (`#if WITH_NAND_STAGEA`, opcode `0x6e33` `"n3"` + `read_flash 0xf0000002` `0..0x2200`).
- **Edited:** `t117_fdl\main.c` (`+15/-0`: declares `read_nand_stagea()` & `stagea_read_pages()`, hooks `0xf0000002` in `read_flash()`, adds `case 0x6e33:`).
- **Edited:** `spd_dump.c` (`+28/-0`: adds `dump_nand_stagea()` expecting `BSL_REP_READ_FLASH` length `800` and CLI command `read_nand_stagea <out_file>`).
