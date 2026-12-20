# Read-Only SPI-NAND Probe v2 Build Log

Project root: `<BACKUP_DIR>`
Spec implemented: `logs\probe_debug.md` §3
Modified copy ONLY: `tools\custom_src\spreadtrum_flash\`

All prior artifacts verified untouched (SHA-256):
- `source\spreadtrum_flash\` (`git status --short` empty, HEAD `3d05825`)
- `tools\t117_fdl1.bin` (`062d5e1a298c0e378eeefcc67dddba6fd4d6be10a683511c849ec59c17fb7414`)
- `tools\spd_dump64\spd_dump.exe` (`54cdfc833003728f459db5c611f7d47c610384be45f4fea7ff7042bd67683c34`)
- `tools\custom_build\spd_dump.exe` (`138f8b23b5e442eec809ee2a54af77d8e55053c51126f39ae544b5869fa782cd`)
- `tools\custom_build\t117_fdl1_clean.bin` (`263f66a96810b3cbc9ea8b2440ef98e18c95b29e537a8aa396a08aaec8948165`)
- `tools\custom_build\t117_fdl1_probe.bin` (`7565fbe102cd56fd3491e46091448c7e3245ce488055617af68700409bdbd6a1`)
- `tools\custom_build\spd_dump_probe.exe` (`34886c48fb75c9fa4638da895dbbb93e04108d2b53a79024265ed03106873aa8`)

---

## 1. Built Artifacts

| Artifact | Size | SHA-256 | Compiler / Key Flags |
|---|---:|---|---|
| `tools\custom_build\t117_fdl1_probe_v2.bin` | `9,100` B (`0x238c`) | `d48092247ac49ff40e095e3fdcf6c80c6d87b52bb96d426a8456a8ed45e9e0ff` | `arm-none-eabi-gcc 14.2.1`, `-Os -mcpu=cortex-a7 -mthumb -mno-unaligned-access -DCHIP=0 -DWITH_EFUSE=1 -DWITH_NAND_PROBE_V2=1 -flto` |
| `tools\custom_build\spd_dump_probe_v2.exe` | `101,888` B | `3eb703ca4ce4193ee1ef020e49abc76c12e1902be6c9f736ca6b9f733175e202` | `C:\msys64\ucrt64\bin\gcc.exe 16.2.0`, `-s -O2 -Wall -Wextra -std=c99 -pedantic -DUSE_LIBUSB=1 -static-libgcc` + `libusb-1.0.dll.a` |

*(Co-located `tools\custom_build\libusb-1.0.dll` unchanged; ELF at `tools\custom_build\obj_t117_fdl1_probe_v2\t117_fdl1_probe_v2.elf`.)*

Zero warnings, zero errors on both builds. Bare-`PATH` (`C:\Windows\System32`) smoke test of `spd_dump_probe_v2.exe --no-such-opt`: `rc=1`, `stderr='unknown option'`. Strings verified: `read_efuse=True`, `read_nand_id=True`, `read_nand_id_v2=True`, `dump_nand_id_v2=True`.

---

## 2. Memory Map & Safety Audit (`t117_fdl1_probe_v2.elf`)

- `.bss`: `0x0040..0x5784` (`22,340` B; `2,172` B headroom `< 0x6000`).
  - `probe_v2_resp` (`1,012` B, `ALIGN(4)`) @ `0x0050`.
  - `dma_buf_d1` (`64` B, `ALIGN(64)`) @ `0x0480`.
  - `dma_buf_d0` (`64` B, `ALIGN(64)`) @ `0x04c0`.
  - `dma_buf_d1_2` (`64` B, `ALIGN(64)`) @ `0x0500`.
- Image: `0x6200..0x858c` (`9,100` B; `15,476` B headroom before `0x2000` stack).
  - `nand_v2_need_init = 1` @ `0x8588` (`.data`, not `.bss`).
- Stack: `0x8590..0xa590` (`8,192` B; `14,960` B headroom inside `IMAGE_SIZE = 0x8000` ending `0xe200`).
- DHTB v1 header + dummy signature (`+0x000..+0x493`): byte-identical to official `tools\t117_fdl1.bin`.
- `dl_escapedata` (`0x67f4`): **zero `strh`**.
- `entry_main` (`0x7d00`): handles `0x6566` (`7dec: movw r2, #25958`) and `0x6e32` (`7df6: movw r2, #28210`); v1 `0x6e69` is NOT compiled in.
- `sdram_init` (`0x6fb4`): single caller in entire ELF (`7eaa`, inside `data_start`).
- `spi_nandc_init_v2` (`0x6a78`): 32-bit `str` zero loop on `0x21a00200..0x21a0027f`, zero `memset`.
- `nandc_soft_reset()` inlined at start of `nand_run_insts_v2` (`0x6bd4`): `MEM4(NANDC) |= 2; DELAY(64); &= ~2; DELAY(64);` and if bit 31 still set calls `spi_nandc_init_v2()` (which pulses `0x20e00004` bit 7) and increments `hard_resets`.
- `nand_run_insts_v2` (`0x6bd4`): clears `NANDC + 0x220..0x243` word-wide, sets `MEM4(NANDC) |= 1u`, polls up to `20 ms` (`cmp r2, #19`), breaks on `INT bit 24`, tracks `seen_int24`/`seen_not_busy`/`seen_bit30`/`timeout`/`hard_reset_done`, waits `DELAY(64)`, reads `STATUS0..3`, clears `INT |= 0x7f00`.
- All 9 `inst_*` tables verified in `.bin` (`0x84ce..0x852f`): ZERO `0x001f`, `0x00ff`, `0x0006`, `0x0002`, `0x0032`, `0x0034`, `0x0010`, `0x00d8`, `0x0004`.

---

## 3. Exact `nand_probe_v2_resp_t` Layout (`sizeof == 1012` / `0x3f4`, opcode `0x6e32` `"n2"`)

All integers are little-endian `uint32_t` unless noted. Reply is `BSL_REP_READ_FLASH` (`0x93`), length `1012` (`0x3f4`, even, 4-byte aligned, worst-case escaped `2,038 << 4,100`).

### Header (`0x000..0x013`, 20 B)
| Offset | Field |
|---:|---|
| `0x000` | `magic` = `0x494e3131` (`"11NI"`) |
| `0x004` | `version` = `2` |
| `0x008` | `strap_2c` (`0x402e002c`) |
| `0x00c` | `sec_568` (`0x402e0568`) |
| `0x010` | `hard_resets` (`AP_AHB_RST` bit-7 recovery count) |

### `sys_regs_snap_t` (`pre_regs` @ `0x014`, `post_regs` @ `0x048`, 52 B = 13 × `u32` each)
`+0x00 ahb_eb (0x20e00000)`, `+0x04 ahb_rst (0x20e00004)`, `+0x08 ahb_clk (0x20e00054)`, `+0x0c ckg_20 (0x21500020)`, `+0x10 ckg_24 (0x21500024)`, `+0x14 ckg_60 (0x21500060)`, `+0x18 aon_eb0 (0x402e0000)`, `+0x1c aon_eb2 (0x402e00b0)`, `+0x20 io_en (0x402a0024)`, `+0x24 io_154 (0x402a0154)`, `+0x28 io_554 (0x402a0554)`, `+0x2c io_558 (0x402a0558)`, `+0x30 io_574 (0x402a0574)`.

### `nandc_regs_snap_t` (`post_nandc` @ `0x07c`, 76 B = 19 × `u32`)
`+0x00 ctrl (+0x00)`, `+0x04 cfg0 (+0x04)`, `+0x08 cfg1 (+0x08)`, `+0x0c cfg2 (+0x0c)`, `+0x10 int_reg (+0x10)`, `+0x14 timing0 (+0x14)`, `+0x18 timing1 (+0x18)`, `+0x1c timeout (+0x34)`, `+0x20 cfg3 (+0x38)`, `+0x24 dll (+0xec)`, `+0x28 cfg4 (+0xf8)`, `+0x2c..+0x48 st[0..7] (+0x40..+0x5c)`.

### `nand_res_v2_t` (44 B = 11 × `u32` each)
| Field Off | Field | Meaning |
|---:|---|---|
| `+0x00` | `rc_flags` | `bit0=seen_int24`, `bit1=seen_not_busy`, `bit2=seen_bit30`, `bit3=timeout`, `bit4=hard_reset_done` |
| `+0x04` | `elapsed_ms` | Wait loop elapsed ms |
| `+0x08` | `pre_ctrl` | `NANDC + 0x00` before `CFG0`/`START` |
| `+0x0c` | `pre_int` | `NANDC + 0x10` before `CFG0`/`START` |
| `+0x10` | `pre_st0` | `NANDC + 0x40` before `CFG0`/`START` |
| `+0x14` | `int_raw` | `NANDC + 0x10` after `DELAY(64)` |
| `+0x18` | `ctrl` | `NANDC + 0x00` after `DELAY(64)` |
| `+0x1c..+0x28` | `status[4]` | `NANDC + 0x40..+0x4c` after `DELAY(64)` |

### 14 Sub-Probes (`0x0c8..0x32f`, 616 B) & 3 DMA Buffers (`0x330..0x3ef`, 192 B)
| Offset | Name | `CFG0` | Notes |
|---:|---|---|---|
| `0x0c8` | `gf_c0` | `0x00000002` | `0x0F 0xC0` |
| `0x0f4` | `gf_b0` | `0x00000002` | `0x0F 0xB0` |
| `0x120` | `gf_a0` | `0x00000002` | `0x0F 0xA0` |
| `0x14c` | `id_s_d1_4` | `0x00000002` | `0x9F 0x00`, 4×RX |
| `0x178` | `id_s_d0_4` | `0x00000002` | `0x9F`, 4×RX |
| `0x1a4` | `id_s_d1_1` | `0x00000002` | `0x9F 0x00`, 1×RX |
| `0x1d0` | `id_s_d0_1` | `0x00000002` | `0x9F`, 1×RX |
| `0x1fc` | `gf_c0_alt` | `0x01008176` | `0x0F 0xC0` |
| `0x228` | `gf_a0_alt` | `0x01008176` | `0x0F 0xA0` |
| `0x254` | `id_s_d1_4_alt` | `0x01008176` | `0x9F 0x00`, 4×RX |
| `0x280` | `id_s_d0_4_alt` | `0x01008176` | `0x9F`, 4×RX |
| `0x2ac` | `id_dma_d1` | `0x01000020` | `0x9F 0x00 0x5000` -> `dma_d1` |
| `0x2d8` | `id_dma_d0` | `0x01000020` | `0x9F 0x5000` -> `dma_d0` |
| `0x304` | `id_dma_d1_2` | `0x00000020` | `0x9F 0x00 0x5000` -> `dma_d1_2` |
| `0x330` | `dma_d1[64]` | — | Pre-filled `0xa5` |
| `0x370` | `dma_d0[64]` | — | Pre-filled `0xa5` |
| `0x3b0` | `dma_d1_2[64]` | — | Pre-filled `0xa5` |
| `0x3f0` | `rsv` | — | `uint32_t` pad (`0`) -> total **`1,012` B (`0x3f4`)** |

---

## 4. Source Changes (`tools\custom_src\spreadtrum_flash\`)

- **New:** `t117_fdl\nand_probe_v2.c` (`#if WITH_NAND_PROBE_V2`, opcode `0x6e32` `"n2"`).
- **Edited:** `t117_fdl\main.c` (`+10/-0`: declares `read_nand_id_v2()` and adds `case 0x6e32:`).
- **Edited:** `spd_dump.c` (`+28/-0`: adds `dump_nand_id_v2()` checking timeout, `BSL_REP_READ_FLASH`, and `n2 == 1012`; adds `read_nand_id_v2 <out_file>`).
