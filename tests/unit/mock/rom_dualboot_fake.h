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
/* Erase sector size of the fake flash. */
#define ROM_DUALBOOT_FAKE_SECTOR_SIZE 0x1000UL

/* Fake SB3 container layout used by the tests (not the real SB3.1 format):
 * [0..3] "sbv3", [4..7] total container length (LE), [8..11] payload length (LE),
 * [12..15] reserved, [16..] payload. On success the fake loader erases the target image area,
 * loads the payload at target + header size and copies the running FCB, like the
 * commands of a real update container. It never writes the version word. */
#define ROM_DUALBOOT_FAKE_SB3_HEADER_SIZE 16UL

/* Errors the fake SB3 loader can be told to report. */
typedef enum {
    ROM_DUALBOOT_FAKE_SB3_OK = 0,
    ROM_DUALBOOT_FAKE_SB3_FAIL_SIGNATURE,
    ROM_DUALBOOT_FAKE_SB3_FAIL_ROLLBACK,
} rom_dualboot_fake_sb3_mode_t;

/* Erase the whole fake flash, set dual-image boot with image_offset (0 = disabled), running
 * image 0, clear all fault knobs and counters. */
void rom_dualboot_fake_reset(uint32_t image_offset);

/* Use another image area layout until the next rom_dualboot_fake_reset() (which restores the
 * RW61x default). Returns false for an inconsistent layout. */
bool rom_dualboot_fake_set_layout(const rom_dualboot_layout_t *layout);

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

/* Build a fake SB3 container into buf (size must be >= ROM_DUALBOOT_FAKE_SB3_HEADER_SIZE +
 * payload_len). Returns the container length. */
uint32_t rom_dualboot_fake_sb3_build(uint8_t *buf, uint32_t size, const uint8_t *payload,
                                     uint32_t payload_len);

/* Counters for assertions. */
uint32_t rom_dualboot_fake_erase_calls(void);
uint32_t rom_dualboot_fake_bytes_programmed(void);
uint32_t rom_dualboot_fake_sb3_pump_calls(void);

/* true if the byte range of the physical flash is fully erased (0xFF). */
bool rom_dualboot_fake_is_erased(uint32_t offset, uint32_t len);

#endif /* ROM_DUALBOOT_FAKE_H_ */
