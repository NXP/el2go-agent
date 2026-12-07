/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Test hook of the planned FWUAL RW61x ROM dual-image backend, used by the unit and component
 * tests. The test applications provide a weak no-op until the backend implements it.
 */

#ifndef FWUAL_RW61X_ROM_TEST_H_
#define FWUAL_RW61X_ROM_TEST_H_

/* Clear the backend RAM state, as after a device reset (persistent state stays in NVS). */
void fwual_rw61x_rom_test_reset(void);

#endif /* FWUAL_RW61X_ROM_TEST_H_ */
