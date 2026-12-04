/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>

#include "test_suites.h"
#include "fwual_storage_mocks.h"
#include "ztest_bridge.h"

/* Reset the NVS fakes before every test case; each test resets the ROM fake itself. */
static void fwual_rw61x_rom_unit_before(void *fixture)
{
    ARG_UNUSED(fixture);
    fwual_fake_reset();
}

ZTEST_SUITE(el2go_fwual_rw61x_rom_unit, NULL, NULL, fwual_rw61x_rom_unit_before, NULL, NULL);

ZTEST(el2go_fwual_rw61x_rom_unit, test_fwual_rw61x_rom)
{
    zassert_ok(el2go_run_suite(register_fwual_rw61x_rom_tests),
               "FWUAL RW61x ROM backend unit suite reported failures");
}
