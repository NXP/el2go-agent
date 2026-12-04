/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Test hooks of the FWUAL RW61x ROM dual-image backend. Only for unit and component tests.
 */

#ifndef FWUAL_RW61X_ROM_TEST_H_
#define FWUAL_RW61X_ROM_TEST_H_

/* Clear the backend RAM state, as after a device reset (persistent state stays in NVS). */
void fwual_rw61x_rom_test_reset(void);

#endif /* FWUAL_RW61X_ROM_TEST_H_ */
