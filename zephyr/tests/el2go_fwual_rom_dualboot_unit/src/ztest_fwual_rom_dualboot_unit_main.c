/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>

#include "fwual_rom_dualboot_test.h"
#include "fwual_storage_mocks.h"
#include "rom_dualboot_fake.h"
#include "test_framework.h"
#include "test_suites.h"
#include "ztest_bridge.h"

/* Reset the NVS fakes before every test case; each internal test resets the ROM fake itself. */
static void fwual_rom_dualboot_unit_before(void *fixture)
{
    ARG_UNUSED(fixture);
    fwual_fake_reset();
}

ZTEST_SUITE(el2go_fwual_rom_dualboot_unit, NULL, NULL, fwual_rom_dualboot_unit_before, NULL, NULL);

#ifdef CONFIG_FWUAL_ROM_DUALBOOT_ACCEPT_PLAIN_IMAGES
#define PUBLIC_MBI_CRC_XIP 0x5UL

/* Before every public contract test: fresh device with dual-image boot, image 0 running a valid
 * image, empty NVS. */
static void public_suite_device(void *params)
{
    ARG_UNUSED(params);
    rom_dualboot_fake_reset(ROM_DUALBOOT_FAKE_DEFAULT_IMAGE_OFFSET);
    rom_dualboot_fake_seed_image(0U, rom_dualboot_fake_encode_version(1U), PUBLIC_MBI_CRC_XIP,
                                 0x800U);
    fwual_fake_reset();
    fwual_rom_dualboot_test_reset();
}

/* The public suite registers its tests; the per-test setup reseeds the device for each. */
static void register_public_tests_on_rom_device(void)
{
    register_fwual_tests();
    test_framework_set_test_setup(public_suite_device, NULL);
}

ZTEST(el2go_fwual_rom_dualboot_unit, test_fwual_public_contract)
{
    zassert_ok(el2go_run_suite(register_public_tests_on_rom_device),
               "FWUAL public contract suite failed against the ROM dual-image boot backend");
}
#else
ZTEST(el2go_fwual_rom_dualboot_unit, test_fwual_rom_dualboot)
{
    zassert_ok(el2go_run_suite(register_fwual_rom_dualboot_tests),
               "FWUAL ROM dual-image boot backend unit suite reported failures");
}
#endif
