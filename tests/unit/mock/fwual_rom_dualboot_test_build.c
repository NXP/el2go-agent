/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Test build of the FWUAL ROM dual-image boot backend: compiles
 * libs/fwual/rom_dualboot/fwual_rom_dualboot.c into this test-only translation unit and adds a
 * reset of its static RAM state (see fwual_rom_dualboot_test.h). Test applications build this file
 * instead of fwual_rom_dualboot.c, together with fwual_core_test_build.c.
 */

#include "fwual_rom_dualboot.c"

#include "fwual_rom_dualboot_test.h"

void fwual_rom_dualboot_test_reset(void)
{
    fwual_core_test_reset();
    memset(&s_rb, 0, sizeof(s_rb));
}
