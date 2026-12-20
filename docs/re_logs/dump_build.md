# Phase 4 FULL READ-ONLY DUMPER Build Log

Project root: `<BACKUP_DIR>`
Spec implemented: board `#52` (isolated SRAM DMA buffers @ `0x0c000`/`0x0d000`, 0x13 + 0x03 sequence for 2048 main + 64 spare)
Modified copy ONLY: `tools\custom_src\spreadtrum_flash\`

All prior binaries and stock `spd_dump.exe` were verified untouched.

---

## 1. Built Artifacts

| Artifact | Size | SHA-256 | Compiler / Key Flags |
|---|---:|---|---|
| `tools\custom_build\t117_fdl1_dump.bin` | `8,188` B | `7f122cbc10b08602a308e9416c7e08e8319bcafd529d065d79acc804f9a34cc3` | `arm-none-eabi-gcc 14.2.1`, `-Os -mcpu=cortex-a7 -mthumb -mno-unaligned-access -DCHIP=0 -DWITH_EFUSE=1 -DWITH_NAND_DUMP=1 -flto` |

*(No new `spd_dump.exe` was required because the custom FDL intercepts the native `BSL_CMD_READ_FLASH` command (`0x06`).)*

---

## 2. Memory Map & Safety Audit (`t117_fdl1_dump.elf`)

- `.bss`: `0x0040..0x52c4` (`21,124` B; `3,388` B headroom `< 0x6000` — zero DMA buffers in `.bss`!).
- Image: `0x6200..0x81fc` (`8,188` B; easily fits within `0xe200` limit before stack).
- Linker stack reservation: `0x81fc..0xa1fc` (`8,192` B; ~16KB headroom below runtime `sp=0x12000`).
- **Isolated SRAM DMA windows (far clear of `.bss`, image, linker stack, and runtime stack):**
  - `MAIN_BUF`: `0x0000c000..0x0000c7ff` (`2,048` B utilized).
  - `SPARE_BUF`: `0x0000d000..0x0000d03f` (`64` B utilized).
- DHTB v1 header + dummy sig (`+0x000..+0x493`): byte-identical to official `tools\t117_fdl1.bin`.
- `dl_escapedata`: **zero `strh`** boundaries violated (verified via objdump).
- `sdram_init`: disabled (bypassed since `WITH_NAND_DUMP` returns custom logic for reads).
- **Zero flash modification opcodes**: 100% read-only logic. Only uses `0x13` (PAGE READ TO CACHE) and `0x03` (READ FROM CACHE). No `0x1F` (SET_FEATURE), no `0xFF` (RESET).

---

## 3. Execution Behavior

When the host wrapper `safe_spd_wrapper.py` (or native `spd_dump.exe`) requests a read at a logical block/page index via `BSL_CMD_READ_FLASH`, the custom FDL:
1. Clears `MAIN_BUF` and `SPARE_BUF` to `0xa5`.
2. Executes a strict sequence of 21 instructions in `NANDC` FIFO.
3. Sets `CFG0 = 0x01000070` and `CFG1 = 0x0a1f33ff` (working configs from Stage A2).
4. Waits for the controller interrupt or 60ms timeout.
5. Returns `2048 + 64 = 2112` bytes of data (main + spare) perfectly concatenated to the host via `dl_send_buf` and `dl_send_packet`.
