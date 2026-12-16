<!--
Copyright 2026 NXP

SPDX-License-Identifier: Apache-2.0
-->

# FWUAL Backend: ROM Dual-Image Boot (RW61x)

The ROM dual-image boot backend updates RW61x devices without a second-stage bootloader. The boot ROM
itself selects one of two image areas in the external flash; FWUAL writes the update into the area that
is not running and arms it. No MCUboot image is needed.

- Sources: `libs/fwual/rom_dualboot/` (platform independent part) and `libs/fwual/rom_dualboot/port/rw61x/`
- Selection: `CONFIG_FWUAL_BACKEND_ROM_DUALBOOT=y` (requires `CONFIG_FLASH`, `CONFIG_NVS`, no MCUboot,
  no TF-M)
- Reference configuration: the `rw61x_dualboot` variants of the OTA Agent Core and Advanced samples
  (`zephyr/samples/el2go_ota_agent_core`, `zephyr/samples/el2go_ota_agent_advanced`)

---

## Table of Contents

1. [How It Works](#how-it-works)
2. [Flash Layout](#flash-layout)
3. [Device Setup](#device-setup)
4. [Package Formats](#package-formats)
5. [Update Target and the update_partition Attribute](#update-target-and-the-update_partition-attribute)
6. [RAM Area for SB3 Containers](#ram-area-for-sb3-containers)
7. [Configuration](#configuration)
8. [Limitations](#limitations)

---

## How It Works

The two image areas have the same size. Each image starts with a 4 KB header (IPED configuration,
flash configuration block and image version word) followed by the image, see the RW61x user manual
(UM11865), section 11.3.1.1, Table 48. At reset the boot ROM boots the area with the higher valid
version word; if that image fails its check, the ROM retries with the other area (UM11865 section
11.3.1.1.2, FlexSPI dual image boot).

The FWUAL lifecycle maps to the ROM as follows:

| FWUAL call | What the backend does |
|------------|-----------------------|
| `fwual_prepare_image()` | Erases the header of the other area and the flash the package can take (not the whole area) |
| `fwual_write()` | MBI: writes the image behind the header. SB3: feeds the container to the ROM SB3 loader |
| `fwual_finalize_image()` | Completes the image (MBI: copies the flash configuration block of the running image into the new header) |
| `fwual_verify_image()` | Checks the SHA-256 of the package and the image format |
| `fwual_activate()` | Writes the version word of the new image last (running version + 1) |
| `fwual_init()` after the reboot | Reports `WAITING_CONFIRM` if the new image runs, `ROLLED_BACK` if the ROM fell back to the old one |
| `fwual_confirm()` | Records the new image as accepted |

The agent reboots the device after `fwual_activate()`; the new image runs from the next reset on.
The data partitions (credentials, FWUAL state, OTA status) are outside both image areas and are not
touched by an update.

---

## Flash Layout

Layout of the sample variants (`boards/<board>_rw612_dualboot.overlay`):

| Partition | Offset | Size | Content |
|-----------|--------|------|---------|
| `slot0_partition` (image-0) | 0x000000 | 4 MB | Image 0: boot header + application (code partition, linked here) |
| `slot1_partition` (image-1) | 0x400000 | 4 MB | Image 1: same image, written by the update |
| `its_partition` | 0x840000 | 128 KB | PSA ITS (mTLS credentials) |
| `storage_partition` | 0x860000 | 8 KB | FWUAL update state (NVS) |
| `ota_status_partition` | 0x862000 | 8 KB | Pending OTA status report |

The Advanced sample adds `agent_state_partition` (0x864000, 8 KB) and `log_partition` (0x866000, 16 KB).

- The application is linked once, for image 0. The ROM runs image 1 at the same address, so the same
  image fits both areas.
- The data partitions keep the addresses of the MCUboot layout: provisioned credentials survive a
  switch between the MCUboot and the ROM dual-boot variant. Erase `storage_partition` once when
  switching, since the two backends store different update states there.
- The Wi-Fi firmware must be linked into the application (`CONFIG_NXP_MONOLITHIC_WIFI=y`, the default
  with `CONFIG_WIFI=y`), so each image area carries its own copy. Do not turn it off: the separate
  Wi-Fi firmware would lie outside the application, inside the other image area.
- `CONFIG_USE_DT_CODE_PARTITION=y` limits the application to the 4 MB of image 0 at build time.

---

## Device Setup

1. **Image offset.** The ROM finds image 1 through the FlexSPI image offset in the `BOOT_CFG2` OTP word
   (`FLEXSPI_IMAGE_OFFSET`, unit 256 KB; 4 MB = 16), see UM11865 section 11.3.1.1.2 (Table 55) and the
   OTP fuse words in section 12.2.4.1. Without an image offset the ROM boots only image 0 and the
   backend reports an initialization error. The offset must match the start of `slot1_partition`.
2. **Secure boot.** For signed images, the device must be set up for secure boot with the OEM keys
   that sign the images (RW61x user manual, secure boot).
3. **SB3 only.** The device key that the SB3 container key is wrapped with must be provisioned (RW61x
   user manual, SB3 file processing). Without it the backend rejects SB3 packages before the ROM
   loader is started; MBI packages do not need it.
4. **First image.** Flash the full signed image (`zephyr/zephyr.bin`, boot header included) to offset 0
   (image 0). Image 1 may be empty.

---

## Package Formats

The backend selects the format from the first bytes of the package.

| Format | Built with | Notes |
|--------|------------|-------|
| Master boot image (MBI), signed or CRC, XIP | Build output `zephyr/zephyr_mbi.bin` (signed MBI without boot header, see the signing section of the sample README) or `nxpimage mbi export` | The same package fits both image areas. Plain images (no signature, no CRC) are rejected |
| SB3 container | `nxpimage sb31 export` (SPSDK) | Fed to the ROM SB3 loader during the update. A container writes to fixed flash addresses: build it for the target image area |
| SB3 container with IPED (encrypted image) | NXP-provided tooling only; contact NXP for details | Built for one target image area |

`fwual_verify_image()` checks the SHA-256 that the OTA server sends with the package. The ROM checks
the signature of an MBI when it boots it; an SB3 container is authenticated by the ROM SB3 loader while
it is fed.

---

## Update Target and the update_partition Attribute

An SB3 container (with or without IPED) can only be installed into the image area it was built for.
`fwual_get_update_target()` returns the area the next update is written to: 1 while image 0 runs, 0
while image 1 runs. The value is fixed until the next reboot. With MCUboot the call returns
`FWUAL_ERR_UNSUPPORTED`.

Both reference agents send it to the EdgeLock 2GO OTA server as a device attribute with every update
check, next to `target_hw` and `fw_version`:

| Attribute | Value |
|-----------|-------|
| `update_partition` | `"0"` or `"1"` (only sent with the ROM dual-image boot backend) |

Configure the update campaign so that a device with `update_partition` = `"1"` receives the package
built for image 1, and a device with `"0"` the package built for image 0. An MBI package fits both and
needs no such condition. The agents also log the value at boot (`update target: image <n>`).

---

## RAM Area for SB3 Containers

The ROM SB3 loader executes the RAM load commands of a container while the application runs. These
commands may only write a RAM area that the application does not use:

- `CONFIG_FWUAL_ROM_DUALBOOT_SB3_RAM_ADDR` / `CONFIG_FWUAL_ROM_DUALBOOT_SB3_RAM_SIZE`, default
  0x2003FE00 / 0x200 (the last 512 bytes of the code SRAM, not used by Zephyr on frdm_rw612 and
  rd_rw612_bga).
- Keep this area free. The build fails if it overlaps the RAM given to Zephyr (`zephyr,sram`); other
  users (e.g. a custom linker section) are not known to the build, check them in `zephyr.map`.
- To move the area, set both options to RAM that the application does not use (multiple of 256 bytes,
  data bus address).
- Plain SB3 containers: place all RAM load commands of the container inside this area.
- Containers are processed by the firmware **running on the device**: build them for the RAM area of
  that firmware, not of the image inside the container. If a new firmware moves the area, the first
  update to it still uses the old area.

---

## Configuration

| Option | Default | Meaning |
|--------|---------|---------|
| `CONFIG_FWUAL_BACKEND_ROM_DUALBOOT` | n | Select this backend |
| `CONFIG_FWUAL_ROM_DUALBOOT_ERASE_STEP` | 0x10000 | Bytes erased per ROM call during prepare. Interrupts are off during a call (about 250 ms per 64 KB on RW61x) |
| `CONFIG_FWUAL_ROM_DUALBOOT_ERASE_YIELD_MS` | 20 | Sleep between two erase calls, gives the network stack time to run |
| `CONFIG_FWUAL_ROM_DUALBOOT_SB3_UNIT_MAX` | 0x2000 | Buffer for one part of an SB3 container fed at once |
| `CONFIG_FWUAL_ROM_DUALBOOT_SB3_RAM_ADDR`, `_SIZE` | 0x2003FE00, 0x200 | RAM area for SB3 RAM load commands (see above) |
| `CONFIG_FWUAL_ROM_DUALBOOT_RW61X_ARENA_SIZE` | 0x6000 | Work RAM for the RW61x ROM API |

Prepare erases only the header and the space the package can take, so its duration grows with the
package size (about 1 to 2 s for a 150 KB package). Flash writes also run with interrupts off for short
periods. If a network connection does not tolerate this, reduce the erase step or increase the yield.

---

## Limitations

- **No revert of a valid image.** Once the new image passes the ROM check it stays: an image that boots
  but does not work is not reverted, and `fwual_rollback()` returns `FWUAL_ERR_UNSUPPORTED` after the
  reboot. The ROM falls back to the old image only if the new one fails its check. Test new firmware
  before it is released.
- **Anti-rollback is up to the agent and the server.** The image version word is a boot counter
  (running + 1 on every update), not the firmware version, and the backend does not compare firmware
  versions. Offer only newer firmware (`fw_version` attribute); use secure boot to reject images that
  are not signed by the OEM. SB3 containers are additionally subject to the version check of the ROM
  SB3 loader.
- **RW61x A2** silicon (the tested revision), FlexSPI NOR flash with uniform sectors, one image (`image_id` 0), full images
  only.
- **No MCUboot and no TF-M** on the device (`frdm_rw612` and `rd_rw612_bga` board targets).
- At most 65535 updates per device (16-bit image version).
