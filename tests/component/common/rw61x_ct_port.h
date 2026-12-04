/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/* Test controls of the flash-simulator RW61x ROM port (native_sim component tests). */

#ifndef RW61X_CT_PORT_H_
#define RW61X_CT_PORT_H_

#include <stdint.h>

/* Distance between the two emulated image areas inside dualboot_partition. */
#define RW61X_CT_IMAGE_OFFSET 0x40000UL

/* Erase both image areas, put an FCB and the given version word into image 0, run image 0. */
void rw61x_ct_reset_device(uint16_t running_version);

/* Read the version word of an image area. */
uint32_t rw61x_ct_version_word(uint32_t image_index);

/* Mark an image as failing the ROM integrity check. */
void rw61x_ct_corrupt_image(uint32_t image_index);

/* Simulated reset: ROM boot selection; returns the image that runs now. */
uint32_t rw61x_ct_boot(void);

/* Provided by the RW61x ROM backend: clear its RAM state as after a reset. */
void fwual_rw61x_rom_test_reset(void);

#endif /* RW61X_CT_PORT_H_ */
