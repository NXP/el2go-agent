/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>

#include "fwual_rom_dualboot_test.h"
#include "rom_dualboot_ct_port.h"
#include "test_ztest.h"

#include "test_fwual_public.h"
#include "test_fwual_rom_dualboot_ct.h"

/* Every test starts on a fresh device: empty NVS, valid running image 0 with version 1. */
static void fwual_rom_ct_before(void *fixture)
{
    ARG_UNUSED(fixture);
    rom_dualboot_ct_reset_device(1U);
    fwual_rom_dualboot_test_reset();
}

ZTEST_SUITE(fwual_rom_ct, NULL, NULL, fwual_rom_ct_before, NULL, NULL);

TEST_ZTEST_SUITE(fwual_rom_ct, fwual_rom_dualboot_ct)
TEST_ZTEST_SUITE(fwual_rom_ct, fwual_public)
