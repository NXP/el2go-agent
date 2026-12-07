/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/* Test controls of the flash-simulator ROM dual-image boot port (native_sim component tests). */

#ifndef ROM_DUALBOOT_CT_PORT_H_
#define ROM_DUALBOOT_CT_PORT_H_

#include <stdint.h>

/* Distance between the two emulated image areas inside dualboot_partition. */
#define ROM_DUALBOOT_CT_IMAGE_OFFSET 0x40000UL

/* Erase both image areas, put an FCB and the given version word into image 0, run image 0. */
void rom_dualboot_ct_reset_device(uint16_t running_version);

/* Read the version word of an image area. */
uint32_t rom_dualboot_ct_version_word(uint32_t image_index);

/* Mark an image as failing the ROM integrity check. */
void rom_dualboot_ct_corrupt_image(uint32_t image_index);

/* Simulated reset: ROM boot selection; returns the image that runs now. */
uint32_t rom_dualboot_ct_boot(void);

#endif /* ROM_DUALBOOT_CT_PORT_H_ */
