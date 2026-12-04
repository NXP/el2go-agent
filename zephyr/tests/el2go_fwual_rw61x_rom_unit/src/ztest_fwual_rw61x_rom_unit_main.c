/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>

#include "test_suites.h"
#include "fwual_storage_mocks.h"
#include "rw61x_rom_fake.h"
#include "ztest_bridge.h"

/* Provided by the RW61x ROM backend (weak no-op until it exists, see the internal suite). */
void fwual_rw61x_rom_test_reset(void);

/* Reset the NVS fakes before every test case; each internal test resets the ROM fake itself. */
static void fwual_rw61x_rom_unit_before(void *fixture)
{
    ARG_UNUSED(fixture);
    fwual_fake_reset();
}

ZTEST_SUITE(el2go_fwual_rw61x_rom_unit, NULL, NULL, fwual_rw61x_rom_unit_before, NULL, NULL);

#ifdef CONFIG_FWUAL_RW61X_ROM_ACCEPT_PLAIN_IMAGES
/* Public contract suite: a device with dual-image boot, image 0 running a valid image. */
static void public_suite_device(void *params)
{
    ARG_UNUSED(params);
    rw61x_rom_fake_reset(RW61X_ROM_FAKE_DEFAULT_IMAGE_OFFSET);
    rw61x_rom_fake_seed_image(0U, rw61x_rom_fake_encode_version(1U), 0x5U, 0x800U);
    fwual_rw61x_rom_test_reset();
}

ZTEST(el2go_fwual_rw61x_rom_unit, test_fwual_public_contract)
{
    public_suite_device(NULL);
    zassert_ok(el2go_run_suite(register_fwual_tests),
               "FWUAL public contract suite failed against the RW61x ROM backend");
}
#else
ZTEST(el2go_fwual_rw61x_rom_unit, test_fwual_rw61x_rom)
{
    zassert_ok(el2go_run_suite(register_fwual_rw61x_rom_tests),
               "FWUAL RW61x ROM backend unit suite reported failures");
}
#endif
