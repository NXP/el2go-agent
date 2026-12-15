/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Layout tag of SB3 containers built with the EL2GO SB3 generator.
 *
 * The generator writes the tag into the description field of the SB3.1 header (16 ASCII
 * characters, signed as part of block 0): ROM_DUALBOOT_SB3_TAG_PREFIX followed by the hex numbers
 * SS, UU (two digits each) and AAAA (four digits):
 * - SS: number of data blocks fed together with block 0 in the first part;
 * - UU: number of data blocks in each following unit (the last unit may be shorter);
 * - AAAA: bits 23..8 of the RAM area the container's RAM load commands write to (generator option
 *   --ram-addr); it must match the area reserved by the port (rom_dualboot_port_sb3_ram()).
 * The backend feeds a tagged container to the ROM SB3 loader in exactly these parts and rejects
 * it before the first part if the tag is invalid or AAAA does not match. A container without the
 * tag is fed as it arrives.
 */

#ifndef ROM_DUALBOOT_SB3_TAG_H_
#define ROM_DUALBOOT_SB3_TAG_H_

#define ROM_DUALBOOT_SB3_TAG_PREFIX "EL2GOAL1"
#define ROM_DUALBOOT_SB3_TAG_PREFIX_LEN 8U
/* Offset of AAAA inside the description field. */
#define ROM_DUALBOOT_SB3_TAG_RAM_OFFSET 12U
/* AAAA = (RAM area address >> ROM_DUALBOOT_SB3_TAG_RAM_SHIFT) & ROM_DUALBOOT_SB3_TAG_RAM_MASK. */
#define ROM_DUALBOOT_SB3_TAG_RAM_SHIFT 8U
#define ROM_DUALBOOT_SB3_TAG_RAM_MASK 0xFFFFUL

#endif /* ROM_DUALBOOT_SB3_TAG_H_ */
