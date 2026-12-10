/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Test build of the FWUAL common core: compiles libs/fwual/src/fwual_core.c into this test-only
 * translation unit and adds a reset of its static RAM state, so the tests can simulate a device
 * reset in one process. The production source stays free of test code. Test applications build
 * this file instead of fwual_core.c.
 */

#include "fwual_core.c"

#include "fwual_rom_dualboot_test.h"

void fwual_core_test_reset(void)
{
    release_session_write_hashes(); /* frees the SHA-256 operations of the session */
    memset(&s_fwual_state, 0, sizeof(s_fwual_state));
}
