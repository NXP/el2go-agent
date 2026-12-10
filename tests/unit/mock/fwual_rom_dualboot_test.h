/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Test hooks of the FWUAL core and the ROM dual-image boot backend, used by the unit and component
 * tests. Implemented only in the test builds fwual_core_test_build.c and
 * fwual_rom_dualboot_test_build.c (never in the production sources).
 */

#ifndef FWUAL_ROM_DUALBOOT_TEST_H_
#define FWUAL_ROM_DUALBOOT_TEST_H_

/* Clear the RAM state of the backend and the core, as after a device reset (persistent state stays
 * in NVS). */
void fwual_rom_dualboot_test_reset(void);

/* Clear the RAM state of the FWUAL core only (used by fwual_rom_dualboot_test_reset()). */
void fwual_core_test_reset(void);

#endif /* FWUAL_ROM_DUALBOOT_TEST_H_ */
