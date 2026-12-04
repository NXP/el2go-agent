/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "rw61x_ct_port.h"
#include "test_framework.h"

uint32_t ct_backend_caps(void)
{
    return CT_CAP_REAL_FLASH | CT_CAP_ROM_DUALBOOT;
}

/* Weak no-op until the RW61x ROM backend provides it. */
__attribute__((weak)) void fwual_rw61x_rom_test_reset(void)
{
}
