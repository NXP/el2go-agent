/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Test hook of the planned FWUAL ROM dual-image boot backend, used by the unit and component
 * tests. The test applications provide a weak no-op until the backend implements it.
 */

#ifndef FWUAL_ROM_DUALBOOT_TEST_H_
#define FWUAL_ROM_DUALBOOT_TEST_H_

/* Clear the backend RAM state, as after a device reset (persistent state stays in NVS). */
void fwual_rom_dualboot_test_reset(void);

#endif /* FWUAL_ROM_DUALBOOT_TEST_H_ */
