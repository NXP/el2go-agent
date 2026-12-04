/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>

#include "rw61x_ct_port.h"
#include "test_ztest.h"

#include "test_fwual_public.h"
#include "test_fwual_rw61x_rom_ct.h"

/* The public contract suite expects a device with a valid running image 0. */
static void *fwual_rom_ct_setup(void)
{
    rw61x_ct_reset_device(1U);
    fwual_rw61x_rom_test_reset();
    return NULL;
}

ZTEST_SUITE(fwual_rom_ct, NULL, fwual_rom_ct_setup, NULL, NULL, NULL);

TEST_ZTEST_SUITE(fwual_rom_ct, fwual_rw61x_rom_ct)
TEST_ZTEST_SUITE(fwual_rom_ct, fwual_public)
