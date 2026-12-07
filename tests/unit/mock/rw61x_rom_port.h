/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Port interface of the planned FWUAL RW61x ROM dual-image backend, as used by the tests.
 *
 * The backend will reach the boot ROM (IAP and SB3 loader APIs) and the dual-image boot state
 * only through these functions. The unit tests implement them with a RAM-backed fake
 * (rw61x_rom_fake.c), the component tests with a flash-simulator port. The header moves to the
 * backend folder together with the backend and its Zephyr port. All addresses are physical byte offsets from the start of the FlexSPI
 * NOR flash (the ROM IAP API does not apply the image-1 remap).
 */

#ifndef FWUAL_RW61X_ROM_PORT_H_
#define FWUAL_RW61X_ROM_PORT_H_

#include <stdint.h>

/* Byte offset of the boot image (MBI) inside each image area. */
#define RW61X_ROM_IMAGE_HEADER_SIZE 0x1000UL
/* Byte offset of the flash configuration block (FCB) inside each image area. */
#define RW61X_ROM_FCB_OFFSET 0x400UL
/* Size of the flash configuration block. */
#define RW61X_ROM_FCB_SIZE 0x200UL
/* Byte offset of the image version word inside each image area. */
#define RW61X_ROM_VERSION_OFFSET 0x600UL
/* Value of an unprogrammed version word. */
#define RW61X_ROM_VERSION_UNPROGRAMMED 0xFFFFFFFFUL
/* Offset of the image length field inside the master boot image (MBI) header. */
#define RW61X_ROM_MBI_LENGTH_OFFSET 0x20UL
/* Offset of the image type field inside the MBI header. */
#define RW61X_ROM_MBI_TYPE_OFFSET 0x24UL
/* Smallest MBI that holds the length and type fields. */
#define RW61X_ROM_MBI_MIN_SIZE 0x28UL
/* First word of an SB3 container ("sbv3", little-endian). */
#define RW61X_ROM_SB3_MAGIC 0x33766273UL

/* Result of a port call. */
typedef enum {
    RW61X_ROM_OK = 0,          /* Operation completed */
    RW61X_ROM_MORE_DATA,       /* SB3 loader needs more data (not an error) */
    RW61X_ROM_ERR_PARAM,       /* Invalid argument (alignment, range) */
    RW61X_ROM_ERR_NOT_ERASED,  /* Destination is not erased */
    RW61X_ROM_ERR_IO,          /* Flash erase/program failure */
    RW61X_ROM_ERR_SIGNATURE,   /* SB3 container authentication failed */
    RW61X_ROM_ERR_ROLLBACK,    /* SB3 container rejected by the firmware version check */
    RW61X_ROM_ERR_UNSUPPORTED, /* Feature not available (e.g. dual-image boot disabled) */
    RW61X_ROM_ERR_INTERNAL,    /* Any other ROM error */
} rw61x_rom_status_t;

/* Initialize the ROM API context and the flash driver (called once). */
rw61x_rom_status_t rw61x_rom_port_init(void);

/* Distance between image 0 and image 1 in bytes; 0 if dual-image boot is not enabled. */
uint32_t rw61x_rom_port_image_offset(void);

/* Index (0 or 1) of the image the device is currently executing. */
uint32_t rw61x_rom_port_running_image(void);

/* Erase [offset, offset + len); both must be multiples of the 4 KB sector size. */
rw61x_rom_status_t rw61x_rom_port_erase(uint32_t offset, uint32_t len);

/* Program len bytes at offset into an erased area (any alignment, buffered until flush). */
rw61x_rom_status_t rw61x_rom_port_write(uint32_t offset, const uint8_t *data, uint32_t len);

/* Program data still buffered by rw61x_rom_port_write(). */
rw61x_rom_status_t rw61x_rom_port_flush(void);

/* Read len bytes from offset (physical, never through the remapped XIP window). */
rw61x_rom_status_t rw61x_rom_port_read(uint32_t offset, uint8_t *dst, uint32_t len);

/* Start processing an SB3 container. */
rw61x_rom_status_t rw61x_rom_port_sb3_init(void);

/* Feed the next part of the SB3 container; RW61X_ROM_MORE_DATA asks for more. */
rw61x_rom_status_t rw61x_rom_port_sb3_pump(const uint8_t *data, uint32_t len);

/* Finish SB3 processing after the last part has been fed. */
rw61x_rom_status_t rw61x_rom_port_sb3_finalize(void);

#endif /* FWUAL_RW61X_ROM_PORT_H_ */
