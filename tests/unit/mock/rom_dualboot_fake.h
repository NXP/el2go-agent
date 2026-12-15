/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * RAM-backed fake of the FWUAL ROM dual-image boot port (rom_dualboot_port.h) for native_sim
 * unit tests.
 *
 * Models only documented behaviour of a ROM dual-image boot (default: RW61x boot ROM public API
 * and user manual):
 * - two image areas of equal size, image 1 at the configured image offset, area layout from
 *   rom_dualboot_port_layout() (default RW61x, other layouts via rom_dualboot_fake_set_layout());
 * - erase in 4 KB sectors, programming only into erased bytes, a partially written page stays
 *   open for contiguous writes until flushed, a programmed page cannot be programmed again;
 * - version word (RW61x encoding): low 16 bits version, high 16 bits inverse; boot selection
 *   picks the image with the higher valid version, a programmed version wins over an unprogrammed
 *   one, two
 *   unprogrammed images select image 0; an image marked invalid falls back to the other one;
 * - SB3 loader: a stream starting with the "sbv3" magic is accepted, see rom_dualboot_fake_sb3_*.
 */

#ifndef ROM_DUALBOOT_FAKE_H_
#define ROM_DUALBOOT_FAKE_H_

#include <stdbool.h>
#include <stdint.h>

#include "rom_dualboot_port.h"

/* Image offset used by the fake unless rom_dualboot_fake_reset() is given another one. */
#define ROM_DUALBOOT_FAKE_DEFAULT_IMAGE_OFFSET 0x20000UL
/* Largest supported image offset (the fake flash holds two image areas). */
#define ROM_DUALBOOT_FAKE_MAX_IMAGE_OFFSET 0x40000UL
/* Program page size of the fake flash. */
#define ROM_DUALBOOT_FAKE_PAGE_SIZE 256UL
/* Default erase sector size of the fake flash (see rom_dualboot_fake_set_sector_size()). */
#define ROM_DUALBOOT_FAKE_SECTOR_SIZE 0x1000UL
/* SB3 RAM area reported by the fake (the RW61x default). */
#define ROM_DUALBOOT_FAKE_SB3_RAM_ADDR 0x2003FE00UL
#define ROM_DUALBOOT_FAKE_SB3_RAM_SIZE 0x200UL

/* Fake SB3 container: a real SB3.1 block 0 header (see rom_dualboot_port.h) in a block 0 of
 * ROM_DUALBOOT_FAKE_SB3_BLOCK0_LEN bytes, followed by data blocks of
 * ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE bytes (RW61x sizes). The first setup blocks carry no payload,
 * every further block carries ROM_DUALBOOT_FAKE_SB3_BLOCK_DATA payload bytes at
 * ROM_DUALBOOT_FAKE_SB3_BLOCK_HDR. The payload length and the setup block count are stored in
 * the (fake) certificate block. Nothing is encrypted or signed. When the container is complete,
 * the fake erases the target image area, programs the payload at target + header size and copies
 * the running FCB into the target header (the effect of an update container). It never writes
 * the version word. */
#define ROM_DUALBOOT_FAKE_SB3_BLOCK0_LEN 364UL
#define ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE 292UL
#define ROM_DUALBOOT_FAKE_SB3_BLOCK_HDR 36UL
#define ROM_DUALBOOT_FAKE_SB3_BLOCK_DATA 256UL
/* Container size for payload_len payload bytes after setup_blocks setup blocks. */
#define ROM_DUALBOOT_FAKE_SB3_SIZE(payload_len, setup_blocks)                      \
    (ROM_DUALBOOT_FAKE_SB3_BLOCK0_LEN +                                            \
     ((setup_blocks) + (((payload_len) + ROM_DUALBOOT_FAKE_SB3_BLOCK_DATA - 1UL) / \
                        ROM_DUALBOOT_FAKE_SB3_BLOCK_DATA)) *                       \
         ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE)
/* Number of pump call sizes recorded (rom_dualboot_fake_sb3_pump_size()). */
#define ROM_DUALBOOT_FAKE_SB3_MAX_PUMPS 4096U

/* Errors the fake SB3 loader can be told to report. */
typedef enum {
    ROM_DUALBOOT_FAKE_SB3_OK = 0,
    ROM_DUALBOOT_FAKE_SB3_FAIL_SIGNATURE,
    ROM_DUALBOOT_FAKE_SB3_FAIL_ROLLBACK,
    /* Report success for every consumed part, also before the container is complete; the backend
     * may only rely on finalize for completeness. */
    ROM_DUALBOOT_FAKE_SB3_OK_PER_PART,
    /* As OK_PER_PART, and finalize also succeeds for an incomplete container (observed in our
     * RW61x board tests with an untagged container that lacks its last block). */
    ROM_DUALBOOT_FAKE_SB3_LENIENT,
} rom_dualboot_fake_sb3_mode_t;

/* Erase the whole fake flash, set dual-image boot with image_offset (0 = disabled), running
 * image 0, clear all fault knobs and counters. */
void rom_dualboot_fake_reset(uint32_t image_offset);

/* Use another image area layout until the next rom_dualboot_fake_reset() (which restores the
 * RW61x default). Returns false for an inconsistent layout. */
bool rom_dualboot_fake_set_layout(const rom_dualboot_layout_t *layout);

/* Use another erase sector size (power of two, >= ROM_DUALBOOT_FAKE_SECTOR_SIZE, dividing the image
 * offset) until the next rom_dualboot_fake_reset(). Returns false for an invalid size. */
bool rom_dualboot_fake_set_sector_size(uint32_t sector_size);

/* Select which image the fake reports as running. */
void rom_dualboot_fake_set_running(uint32_t image_index);

/* Direct access to the fake flash (physical offset), for seeding and checking. */
uint8_t *rom_dualboot_fake_flash(uint32_t offset);

/* Seed an image area: erase it, write an FCB pattern at +0x400, an MBI-like body at +0x1000
 * (type in the header at body + 0x24, body length body_len) and the version word (pass
 * ROM_DUALBOOT_VERSION_UNPROGRAMMED to leave it erased). */
void rom_dualboot_fake_seed_image(uint32_t image_index, uint32_t version_word, uint32_t mbi_type,
                                  uint32_t body_len);

/* Encode a 16-bit version as the ROM version word. */
uint32_t rom_dualboot_fake_encode_version(uint16_t version);

/* Read the version word of an image area. */
uint32_t rom_dualboot_fake_version_word(uint32_t image_index);

/* Mark an image body as corrupted (the ROM integrity check of a CRC/signed image fails). */
void rom_dualboot_fake_corrupt_image(uint32_t image_index);

/* Simulate a reset: apply the ROM boot selection and set the running image accordingly.
 * Returns the selected image index. */
uint32_t rom_dualboot_fake_boot(void);

/* Fault knobs (one-shot). */
void rom_dualboot_fake_fail_next_erase(void);
/* Fail the n-th erase call from now (1 = next call). */
void rom_dualboot_fake_fail_nth_erase(uint32_t n);
void rom_dualboot_fake_fail_next_write(void);
void rom_dualboot_fake_fail_next_flush(void);
void rom_dualboot_fake_fail_next_read(void);
void rom_dualboot_fake_fail_init(void);

/* Simulate a power cut after budget more programmed bytes: later programming and erase calls
 * have no effect and return ROM_DUALBOOT_ERR_IO until rom_dualboot_fake_boot() is called. */
void rom_dualboot_fake_power_cut_after(uint32_t budget);

/* SB3 behaviour for the next container. */
void rom_dualboot_fake_sb3_set_mode(rom_dualboot_fake_sb3_mode_t mode);

/* Build an untagged fake SB3 container (no setup blocks, empty description) into buf. Returns
 * the container length, 0 if size is too small. */
uint32_t rom_dualboot_fake_sb3_build(uint8_t *buf, uint32_t size, const uint8_t *payload,
                                     uint32_t payload_len);

/* Build a fake SB3 container with setup_blocks setup blocks and the given 16-byte description
 * (NULL = all zero). Returns the container length, 0 if size is too small. */
uint32_t rom_dualboot_fake_sb3_build_ex(uint8_t *buf, uint32_t size, const uint8_t *payload,
                                        uint32_t payload_len, uint32_t setup_blocks,
                                        const char *description);

/* Counters for assertions. */
uint32_t rom_dualboot_fake_erase_calls(void);
uint32_t rom_dualboot_fake_bytes_programmed(void);
uint32_t rom_dualboot_fake_sb3_pump_calls(void);
/* Length passed to the n-th pump call since the last reset (0 if not recorded). */
uint32_t rom_dualboot_fake_sb3_pump_size(uint32_t n);

/* true if the byte range of the physical flash is fully erased (0xFF). */
bool rom_dualboot_fake_is_erased(uint32_t offset, uint32_t len);

#endif /* ROM_DUALBOOT_FAKE_H_ */
