/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Port interface of the FWUAL ROM dual-image boot backend (fwual_rom_dualboot.c).
 *
 * The backend reaches the boot ROM (IAP and SB3 loader APIs) and the dual-image boot state only
 * through these functions. Each platform implements them in port/<platform>/; the unit tests use
 * a RAM-backed fake (tests/unit/mock/rom_dualboot_fake.c), the component tests a flash-simulator
 * port.
 *
 * The interface is platform-neutral: the layout of an image area comes from the port
 * (rom_dualboot_port_layout()), RW61x is the first platform. All addresses are physical byte
 * offsets from the start of the boot flash (the ROM flash API does not apply the remap of the
 * running image).
 */

#ifndef ROM_DUALBOOT_PORT_H_
#define ROM_DUALBOOT_PORT_H_

#include <stdbool.h>
#include <stdint.h>

/* Value of an unprogrammed (erased) version word. */
#define ROM_DUALBOOT_VERSION_UNPROGRAMMED 0xFFFFFFFFUL
/* Offset of the image length field inside the master boot image (MBI) header. */
#define ROM_DUALBOOT_MBI_LENGTH_OFFSET 0x20UL
/* Offset of the image type field inside the MBI header. */
#define ROM_DUALBOOT_MBI_TYPE_OFFSET 0x24UL
/* Smallest MBI that holds the length and type fields. */
#define ROM_DUALBOOT_MBI_MIN_SIZE 0x28UL
/* First word of an SB3 container ("sbv3", little-endian). */
#define ROM_DUALBOOT_SB3_MAGIC 0x33766273UL
/* SB3.1 header at the start of block 0 (byte offsets, little-endian fields; RW61x user manual
 * UM11865, SB3.1 block 0): block count, size of one data block, length of block 0 including its
 * signature, and a 16-byte free-text description. The header is plain and covered by the
 * block 0 signature. */
#define ROM_DUALBOOT_SB3_HDR_BLOCK_COUNT 12U
#define ROM_DUALBOOT_SB3_HDR_BLOCK_SIZE 16U
#define ROM_DUALBOOT_SB3_HDR_BLOCK0_LEN 32U
#define ROM_DUALBOOT_SB3_HDR_DESCRIPTION 44U
#define ROM_DUALBOOT_SB3_HDR_DESCRIPTION_LEN 16U
#define ROM_DUALBOOT_SB3_HDR_SIZE 60U

/* Layout of one image area, reported by the platform port. RW61x: header 0x1000 bytes with the
 * flash configuration block at 0x400 (0x200 bytes) and the version word at 0x600. */
typedef struct {
    uint32_t header_size;    /* Byte offset of the boot image (MBI) inside an image area */
    uint32_t fcb_offset;     /* Byte offset of the flash configuration block (FCB) */
    uint32_t fcb_size;       /* Size of the FCB in bytes */
    uint32_t version_offset; /* Byte offset of the image version word */
} rom_dualboot_layout_t;

/* RAM area that SB3 containers may write while the application runs (their RAM load commands,
 * executed by the SB3 loader). The application keeps it free; containers from the EL2GO SB3
 * generator carry its address in the layout tag. */
typedef struct {
    uint32_t addr; /* Start address (data bus), multiple of 256 */
    uint32_t size; /* Size in bytes, multiple of 256 */
} rom_dualboot_ram_area_t;

/* Result of a port call. */
typedef enum {
    ROM_DUALBOOT_OK = 0,          /* Operation completed */
    ROM_DUALBOOT_MORE_DATA,       /* SB3 loader needs more data (not an error) */
    ROM_DUALBOOT_ERR_PARAM,       /* Invalid argument (alignment, range) */
    ROM_DUALBOOT_ERR_NOT_ERASED,  /* Destination is not erased */
    ROM_DUALBOOT_ERR_IO,          /* Flash erase/program failure */
    ROM_DUALBOOT_ERR_SIGNATURE,   /* SB3 container authentication failed */
    ROM_DUALBOOT_ERR_ROLLBACK,    /* SB3 container rejected by the firmware version check */
    ROM_DUALBOOT_ERR_UNSUPPORTED, /* Feature not available (e.g. dual-image boot disabled) */
    ROM_DUALBOOT_ERR_INTERNAL,    /* Any other ROM error */
} rom_dualboot_status_t;

/* Layout of the image areas; constant, valid before rom_dualboot_port_init(). */
const rom_dualboot_layout_t *rom_dualboot_port_layout(void);

/* RAM area reserved for the RAM loads of SB3 containers; constant, valid before
 * rom_dualboot_port_init(). */
const rom_dualboot_ram_area_t *rom_dualboot_port_sb3_ram(void);

/* Initialize the ROM API context and the flash driver (called once). */
rom_dualboot_status_t rom_dualboot_port_init(void);

/* Distance between image 0 and image 1 in bytes; 0 if dual-image boot is not enabled. */
uint32_t rom_dualboot_port_image_offset(void);

/* Index (0 or 1) of the image the device is currently executing. */
uint32_t rom_dualboot_port_running_image(void);

/* Erase sector size of the boot flash in bytes (a power of two); valid after
 * rom_dualboot_port_init(). */
uint32_t rom_dualboot_port_sector_size(void);

/* Erase [offset, offset + len); both must be multiples of rom_dualboot_port_sector_size(). */
rom_dualboot_status_t rom_dualboot_port_erase(uint32_t offset, uint32_t len);

/* Program len bytes at offset into an erased area (any alignment, buffered until flush). */
rom_dualboot_status_t rom_dualboot_port_write(uint32_t offset, const uint8_t *data, uint32_t len);

/* Program data still buffered by rom_dualboot_port_write(). */
rom_dualboot_status_t rom_dualboot_port_flush(void);

/* Read len bytes from offset (physical, never through the remapped XIP window). */
rom_dualboot_status_t rom_dualboot_port_read(uint32_t offset, uint8_t *dst, uint32_t len);

/* Start processing an SB3 container. */
rom_dualboot_status_t rom_dualboot_port_sb3_init(void);

/* Feed the next part of the SB3 container; ROM_DUALBOOT_MORE_DATA asks for more. */
rom_dualboot_status_t rom_dualboot_port_sb3_pump(const uint8_t *data, uint32_t len);

/* Finish SB3 processing after the last part has been fed. */
rom_dualboot_status_t rom_dualboot_port_sb3_finalize(void);

/* Encode an image version as the ROM version word (RW61x: low 16 bits version, high 16 bits its
 * inverse). */
uint32_t rom_dualboot_port_version_encode(uint16_t version);

/* Decode a ROM version word. Returns false for an unprogrammed or invalid word. */
bool rom_dualboot_port_version_decode(uint32_t word, uint16_t *out_version);

#endif /* ROM_DUALBOOT_PORT_H_ */
