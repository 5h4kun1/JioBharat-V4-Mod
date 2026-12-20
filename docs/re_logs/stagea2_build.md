# Read-Only SPI-NAND Stage A2 Build Log

Project root: `<BACKUP_DIR>`
Spec implemented: board `#45` / `#46` (split opcodes, isolated SRAM DMA buffers @ `0x0c000`/`0x0d000`, `BSL_REP_LOG` tracing)
Modified copy ONLY: `tools\custom_src\spreadtrum_flash\`

All 10 prior binaries verified untouched (SHA-256):
- `source\spreadtrum_flash\` (`git status --short` empty, HEAD `3d05825`)
- `tools\t117_fdl1.bin` (`062d5e1a298c0e378eeefcc67dddba6fd4d6be10a683511c849ec59c17fb7414`)
- `tools\spd_dump64\spd_dump.exe` (`54cdfc833003728f459db5c611f7d47c610384be45f4fea7ff7042bd67683c34`)
- `tools\custom_build\spd_dump.exe` (`138f8b23b5e442eec809ee2a54af77d8e55053c51126f39ae544b5869fa782cd`)
- `tools\custom_build\t117_fdl1_clean.bin` (`263f66a96810b3cbc9ea8b2440ef98e18c95b29e537a8aa396a08aaec8948165`)
- `tools\custom_build\t117_fdl1_probe.bin` (`7565fbe102cd56fd3491e46091448c7e3245ce488055617af68700409bdbd6a1`)
- `tools\custom_build\spd_dump_probe.exe` (`34886c48fb75c9fa4638da895dbbb93e04108d2b53a79024265ed03106873aa8`)
- `tools\custom_build\t117_fdl1_probe_v2.bin` (`d48092247ac49ff40e095e3fdcf6c80c6d87b52bb96d426a8456a8ed45e9e0ff`)
- `tools\custom_build\spd_dump_probe_v2.exe` (`3eb703ca4ce4193ee1ef020e49abc76c12e1902be6c9f736ca6b9f733175e202`)
- `tools\custom_build\t117_fdl1_stagea.bin` (`14627335ae3c3533c9ccbbbb925d5821e74a66a982a2fd662767c8901ef5ead9`)
- `tools\custom_build\spd_dump_stagea.exe` (`ce07ad62d8b0478a2697e8305e18c520783a6b1470d3936cc0365d307ffb1afe`)

---

## 1. Built Artifacts

| Artifact | Size | SHA-256 | Compiler / Key Flags |
|---|---:|---|---|
| `tools\custom_build\t117_fdl1_stagea2.bin` | `9,888` B (`0x26a0`) | `4c65fb32483ad9eb6d888e21f429b522eb213b0dc7694f47e86ed1245857a723` | `arm-none-eabi-gcc 14.2.1`, `-Os -mcpu=cortex-a7 -mthumb -mno-unaligned-access -DCHIP=0 -DWITH_EFUSE=1 -DWITH_NAND_STAGEA2=1 -flto` |
| `tools\custom_build\spd_dump_stagea2.exe` | `104,448` B | `9e20122c35040a04911ae9467406167095d5e802a6dafcd730a0b2699392d39e` | `C:\msys64\ucrt64\bin\gcc.exe 16.2.0`, `-s -O2 -Wall -Wextra -std=c99 -pedantic -DUSE_LIBUSB=1 -static-libgcc` + `libusb-1.0.dll.a` |

*(Co-located `tools\custom_build\libusb-1.0.dll` unchanged; ELF at `tools\custom_build\obj_t117_fdl1_stagea2\t117_fdl1_stagea2.elf`.)*

Zero warnings, zero errors on both builds. Bare-`PATH` (`C:\Windows\System32`) smoke test of `spd_dump_stagea2.exe --no-such-opt`: `rc=1`, `stderr='unknown option'`.

---

## 2. Memory Map & Safety Audit (`t117_fdl1_stagea2.elf`)

- `.bss`: `0x0040..0x52c4` (`21,124` B; `3,388` B headroom `< 0x6000` — zero DMA buffers in `.bss`!).
  - `usb_recv_buf` @ `0x00c0`, `packet_temp` @ `0x32c0`.
- Image: `0x6200..0x88a0` (`9,888` B; `14,688` B headroom before `0x2000` stack).
  - `a2_need_init = 1` @ `0x8844` (`.data`).
- Linker stack reservation: `0x88a0..0xa8a0` (`8,192` B; `14,176` B headroom inside `IMAGE_SIZE = 0x8000` ending `0xe200`).
- **Isolated SRAM DMA windows (far clear of `.bss`, image, linker stack, and runtime `sp=0x12000`):**
  - `MAIN_BUF`: `0x0000c000..0x0000cfff` (`4,096` B, `5,984` B above `0xa8a0`).
  - `SPARE_BUF`: `0x0000d000..0x0000d0ff` (`256` B, `16,128` B below `sp=0x12000`).
- DHTB v1 header + dummy sig (`+0x000..+0x493`): byte-identical to official `tools\t117_fdl1.bin`.
- `dl_escapedata` (`0x67f4`): **zero `strh`**.
- `entry_main` (`0x80c0`): handles `0x6e34` (`81a2`), `0x6e35` (`81ac`), and `0x6566` (`81b6`); v1/v2/stagea excluded.
- `sdram_init` (`0x6f58`): single caller in entire ELF (`8268`, inside `data_start`).
- `spi_nandc_init_a2` (`0x6a1e`): word-wide `str.w` zero on `0x21a00200..0x21a0027f`, zero `memset`, leaves `CFG4` bit 29 untouched (`|= 2` only); saves `a2_orig_cfg4` so tests `1,3,5,6` restore it cleanly regardless of order.
- `nand_exec_a2` (`0x6b78`): word-wide `str.w` clear of `0x21a00220..0x21a0027f` (`0x60` B), `nandc_soft_reset_a2()`, `MEM4(NANDC)|=1u`, **`DELAY(64)` inside poll loop** (`6c46`), `DELAY(64)` after loop (`6c76`), bounded timeout (`20 ms` non-DMA / `50 ms` DMA).
- `emit_log_even` (`0x76fa`): guarantees even-length `BSL_REP_LOG` (`0xFF`) trace lines before every sub-probe/step (always called before building the final response packet).
- All 10 `inst_*` tables (`0x86bc..0x8841`): ZERO `0x001f`, `0x00ff`, `0x0006`, `0x0002`, `0x0032`, `0x0034`, `0x0010`, `0x00d8`, `0x0004`.

---

## 3. Exact Response Layouts (`_Static_assert` Verified)

Both use magic `0x494e3131` (`"11NI"`), LE `uint32_t` unless noted, returned via `BSL_REP_READ_FLASH` (`0x93`), even & 4-byte aligned, `<= 512` B.

### 3.1 `stagea2_id_resp_t` (`0x6e34` `"n4"`, 0-B req, **`240` B / `0x0f0`**)
- Header (`0x000..0x01f`, 32 B): `0x000 magic`, `0x004 version=4`, `0x008 strap_2c`, `0x00c sec_568`, `0x010 hard_resets`, `0x014 post_cfg4`, `0x018 id_bytes_0_7[8]`.
- `stagea2_nd_t` (16 B = `[rc_flags, elapsed_ms, int_raw, st0]`, `rc_flags`: `bit0=seen_int24`, `bit1=seen_not_busy`, `bit2=seen_bit30`, `bit3=timeout`, `bit4=hard_reset_done`):
  `0x020 gf_c0`, `0x030 gf_b0`, `0x040 gf_a0`, `0x050..0x0cf id_d0..id_d7`, `0x0d0 id_d1_r2`, `0x0e0 id_d1_r3`.
  *(Zero DMA, zero `CFG4=0x3a`, `CFG0=0x00000002` only.)*

### 3.2 `stagea2_dma_resp_t` (`0x6e35` `"n5"`, 4-B BE `id` req `1..6`, **`284` B / `0x11c`**)
| Offset | Size | Field |
|---:|---:|---|
| `0x000` | 4 | `magic` = `0x494e3131` |
| `0x004` | 4 | `version` = `5` |
| `0x008` | 4 | `test_id` (`1..6`) |
| `0x00c` | 4 | `hard_resets` |
| `0x010` | 4 | `rc_flags` (`bit0..4` same as above) |
| `0x014` | 4 | `elapsed_ms` |
| `0x018` | 4 | `cfg0_used` |
| `0x01c` | 4 | `cfg1_used` |
| `0x020` | 4 | `pre_cfg4` |
| `0x024` | 4 | `post_cfg4` |
| `0x028` | 4 | `int_raw` |
| `0x02c` | 4 | `ctrl` |
| `0x030` | 16 | `status[4]` (`NANDC + 0x40..0x4c`) |
| `0x040` | 4 | `pre_c0` (`0x0F 0xC0` before test) |
| `0x044` | 4 | `post_c0` (`0x0F 0xC0` after test) |
| `0x048` | 4 | `main_changed_4k` (bytes != `0xa5` in `0x0c000..0x0cfff`) |
| `0x04c` | 4 | `last_main_off` (`0..4095`, or `0xffffffff` if none) |
| `0x050` | 4 | `spare_changed_256` (bytes != `0xa5` in `0x0d000..0x0d0ff`) |
| `0x054` | 4 | `last_spare_off` (`0..255`, or `0xffffffff` if none) |
| `0x058` | 64 | `head64_main[64]` (`0x0c000..0x0c03f`) |
| `0x098` | 64 | `head64_spare[64]` (`0x0d000..0x0d03f`) |
| `0x0d8` | 64 | `spare_64_127[64]` (`0x0d040..0x0d07f`) |
| `0x118` | 4 | `rsv` (`0`) -> total **`284` B (`0x11c`)** |

Test IDs: `1`=`CFG4` untouched, `0x01000070`, `0x5000+0x3000` P0 `col=2048`; `2`=same + `CFG4=0x3a`; `3`=`CFG4` untouched, `0x00000050`, `0x3000`-only P0 `CFG1=0x0a1f33ff`; `4`=`CFG4=0x3a`, `0x00000050`, `0x3000`-only P0 `CFG1=0x000031ff`; `5`=`CFG4` untouched, `0x01000060`, `0x5000`-only `0x9F 0x00 0x6000 0x5000`; `6`=`CFG4` untouched, `0x01000070`, `0x5000+0x3000` P0 `col=2112`.

---

## 4. Source Changes (`tools\custom_src\spreadtrum_flash\`)

- **New:** `t117_fdl\nand_stagea2.c` (`#if WITH_NAND_STAGEA2`).
- **Edited:** `t117_fdl\main.c` (`+14/-0`: `0x6e34`, `0x6e35`).
- **Edited:** `spd_dump.c` (`+66/-0`: `fflush(stderr)` after `BSL_REP_LOG`, `recv_msg_timeout(io, 5000)` in `read_nand_id_sweep <out_file>` and `read_nand_dma_step <1..6> <out_file>`).
