# Read-Only SPI-NAND Probe Build Log

Project root: `<BACKUP_DIR>`
Spec implemented: `logs\spi_nand_probe_spec.md`
Modified copy ONLY: `tools\custom_src\spreadtrum_flash\`

Preserved untouched (SHA-256 verified):
- `source\spreadtrum_flash\` (`git status --short` empty, HEAD `3d05825`)
- `tools\t117_fdl1.bin` (`062d5e1a298c0e378eeefcc67dddba6fd4d6be10a683511c849ec59c17fb7414`)
- `tools\spd_dump64\spd_dump.exe` (`54cdfc833003728f459db5c611f7d47c610384be45f4fea7ff7042bd67683c34`)
- `tools\custom_build\spd_dump.exe` (`138f8b23b5e442eec809ee2a54af77d8e55053c51126f39ae544b5869fa782cd`)
- `tools\custom_build\t117_fdl1_clean.bin` (`263f66a96810b3cbc9ea8b2440ef98e18c95b29e537a8aa396a08aaec8948165`)

---

## 1. Built Artifacts

| Artifact | Size | SHA-256 | Compiler / Key Flags |
|---|---:|---|---|
| `tools\custom_build\t117_fdl1_probe.bin` | `8,516` B (`0x2144`) | `7565fbe102cd56fd3491e46091448c7e3245ce488055617af68700409bdbd6a1` | `arm-none-eabi-gcc 14.2.1`, `-Os -mcpu=cortex-a7 -mthumb -mno-unaligned-access -DCHIP=0 -DWITH_EFUSE=1 -DWITH_NAND_PROBE=1 -flto` |
| `tools\custom_build\spd_dump_probe.exe` | `101,376` B | `34886c48fb75c9fa4638da895dbbb93e04108d2b53a79024265ed03106873aa8` | `C:\msys64\ucrt64\bin\gcc.exe 16.2.0`, `-s -O2 -Wall -Wextra -std=c99 -pedantic -DUSE_LIBUSB=1 -static-libgcc` + `libusb-1.0.dll.a` |

*(Co-located runtime DLL: `tools\custom_build\libusb-1.0.dll`, `243,444` B, SHA-256 `5bd409849825009b6fe25861a6147f76d256aab248f07049d78387e3bff12d94`. ELF archived at `tools\custom_build\obj_t117_fdl1_probe\t117_fdl1_probe.elf`.)*

Zero compiler/linker warnings and zero errors on both builds.
Bare-`PATH` (`C:\Windows\System32`) smoke test of `spd_dump_probe.exe --no-such-opt`: `rc=1`, `stderr='unknown option'` (`libusb_init` OK, no USB opened). Strings verified: `read_efuse=True`, `dump_efuse=True`, `read_nand_id=True`, `dump_nand_id=True`.

---

## 2. Memory Map & Safety Audit (`t117_fdl1_probe.elf`)

- `.bss`: `0x0040..0x5584` (`21,828` B; `2,684` B headroom below `0x6000`).
  - `probe_resp` (`400` B, `ALIGN(4)`) at `0x0080`.
  - `probe_spare` (`256` B, `ALIGN(64)`) at `0x0240`.
- Image: `0x6200..0x8344` (`8,516` B; `16,060` B headroom before `0x2000` stack).
  - `nand_need_init = 1` at `0x8340` (confirmed in `.data`, not `.bss`).
- Stack: `0x8350..0xa350` (`8,192` B; `15,536` B headroom inside `IMAGE_SIZE = 0x8000` ending `0xe200`).
- DHTB v1 header + dummy signature (`+0x000..+0x493`): byte-identical to official `tools\t117_fdl1.bin`.
- `dl_escapedata` (`0x67f4`): **zero `strh`**, byte stores only (`680c: strb`, `6812: strb`).
- `entry_main` dispatch contains both `0x6566` (`read_efuse`, `7b72: movw r2, #25958`) and `0x6e69` (`read_nand_id`, `7b7c: movw r2, #28265`), with `0x6e69` calling `nand_run_insts.constprop.0` (`0x6a5c`) 9 times and **zero** calls to `sdram_init` (`0x6d60`).
- `nand_run_insts.constprop.0` (`0x6a5c`) verified bounded 20 ms timeout (`6aca: cmp r4, #19; bhi 6ade`), completion predicate `INT & 0x01000000 && !(CTRL & 0x80000000)` (`6ad2: lsls #7; bpl`, `6ad6: cmp #0; blt`), clears `INT |= 0x7f00` before and after.
- Exact `inst_*` arrays extracted from `t117_fdl1_probe.bin` (`0x8286..0x82e7`):
  - `inst_gf_a0`: `0x000f, 0x00a0, 0x1000, 0xe200, 0xf000`
  - `inst_gf_b0`: `0x000f, 0x00b0, 0x1000, 0xe200, 0xf000`
  - `inst_gf_c0`: `0x000f, 0x00c0, 0x1000, 0xe200, 0xf000`
  - `inst_s_d1_4`: `0x009f, 0x0000, 0x1000, 0x1000, 0x1000, 0x1000, 0xe200, 0xf000`
  - `inst_s_d0_4`: `0x009f, 0x1000, 0x1000, 0x1000, 0x1000, 0xe200, 0xf000`
  - `inst_s_d1_1`: `0x009f, 0x0000, 0x1000, 0xe200, 0xf000`
  - `inst_s_d0_1`: `0x009f, 0x1000, 0xe200, 0xf000`
  - `inst_dma_d1`: `0x009f, 0x0000, 0x5000, 0xe000, 0xf000`
  - `inst_dma_d0`: `0x009f, 0x5000, 0xe000, 0xf000`
  - **Forbidden opcodes absent** across all arrays: `0x001f`, `0x00ff`, `0x0006`, `0x0002`, `0x0032`, `0x0034`, `0x0010`, `0x00d8`, `0x0004`.

---

## 3. Exact 400-Byte Response Layout (Matches `logs\spi_nand_probe_spec.md` Byte-for-Byte)

Each `nand_res_t` (28 B, LE `uint32_t`): `+0x00 rc` (`0`=done, `2`=timeout), `+0x04 int_raw`, `+0x08 ctrl`, `+0x0c..+0x18 status[0..3]`.

| Offset | Size | Field |
|---:|---:|---|
| `0x000` | 4 | `magic` = `0x494e3131` (`"11NI"`) |
| `0x004` | 4 | `version` = `1` |
| `0x008` | 4 | `strap_2c` (`0x402e002c`) |
| `0x00c` | 4 | `sec_568` (`0x402e0568`) |
| `0x010` | 28 | `gf_a0` |
| `0x02c` | 28 | `gf_b0` |
| `0x048` | 28 | `gf_c0` |
| `0x064` | 28 | `id_s_d1_4` |
| `0x080` | 28 | `id_s_d0_4` |
| `0x09c` | 28 | `id_s_d1_1` |
| `0x0b8` | 28 | `id_s_d0_1` |
| `0x0d4` | 28 | `id_dma_d1` |
| `0x0f0` | 28 | `id_dma_d0` |
| `0x10c` | 64 | `dma_d1[64]` (`probe_spare` pre-filled `0xa5`) |
| `0x14c` | 64 | `dma_d0[64]` (`probe_spare` pre-filled `0xa5`) |
| `0x18c` | 4 | `rsv` (`0`) |
| **Total** | **400** (`0x190`) | Even, 4-byte aligned, worst-case escaped `814 << 4,100` |

Compile-time `_Static_assert` checks enforce `sizeof(nand_res_t) == 28` and `sizeof(nand_probe_resp_t) == 400`.

---

## 4. Source Diff Summary (`tools\custom_src\spreadtrum_flash\` vs `source\spreadtrum_flash\`)

- **New:** `t117_fdl\nand_probe.c` (entirely gated by `#if WITH_NAND_PROBE`; implements `spi_nandc_init()`, `nandc_int_clear()`, `nand_run_insts()`, `read_nand_id()` verbatim from `logs\spi_nand_probe_spec.md`).
- **Edited:** `t117_fdl\main.c` (`+10/-0`: declares `read_nand_id(uint8_t *pkt)` and adds `case 0x6e69:` under `#if WITH_NAND_PROBE`).
- **Edited:** `spd_dump.c` (`+28/-0`: adds `dump_nand_id()` checking `ret != 0`, `BSL_REP_READ_FLASH`, and `n2 == 400`; adds `read_nand_id <out_file>` CLI command).
