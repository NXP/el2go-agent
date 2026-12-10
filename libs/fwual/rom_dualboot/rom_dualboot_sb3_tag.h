/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Layout tag of SB3 containers built with the EL2GO SB3 generator.
 *
 * The generator writes the tag into the description field of the SB3.1 header (16 ASCII
 * characters, signed as part of block 0): ROM_DUALBOOT_SB3_TAG_PREFIX followed by two hex
 * numbers of two digits each, SS and UU, and zero padding:
 * - SS: number of data blocks fed together with block 0 in the first part;
 * - UU: number of data blocks in each following unit (the last unit may be shorter).
 * The backend feeds a tagged container to the ROM SB3 loader in exactly these parts. A container
 * without the tag is fed as it arrives.
 */

#ifndef ROM_DUALBOOT_SB3_TAG_H_
#define ROM_DUALBOOT_SB3_TAG_H_

#define ROM_DUALBOOT_SB3_TAG_PREFIX "EL2GOAL1"
#define ROM_DUALBOOT_SB3_TAG_PREFIX_LEN 8U

#endif /* ROM_DUALBOOT_SB3_TAG_H_ */
