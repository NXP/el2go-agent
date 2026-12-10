# Copyright 2026 NXP
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(el2go_fwual_rom_dualboot_unit)

add_compile_definitions(ENABLE_TRACE)

set(AGENT ${ZEPHYR_NXP_IOT_AGENT_MODULE_DIR})

target_sources(app PRIVATE
    ${AGENT}/tests/unit/framework/test_framework.c
    ${AGENT}/tests/unit/framework/test_utils.c
    ${AGENT}/tests/unit/internal_fwual_rom_dualboot/test_fwual_rom_dualboot.c
    # Backend-neutral public contract suite (scenario .public).
    ${AGENT}/tests/unit/public_fwual/test_fwual_public.c
    ${AGENT}/tests/unit/mock/rom_dualboot_fake.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/ztest_fwual_rom_dualboot_unit_main.c
    ${AGENT}/zephyr/tests/common/ztest_bridge.c
    # RAM fakes of NVS (FWUAL state store), shared with the MCUboot unit tests.
    ${AGENT}/zephyr/tests/el2go_fwual_unit/mocks/fwual_storage_mocks.c
    # Backend under test on top of the FWUAL core, against the ROM fake and the NVS fakes.
    # Test builds of fwual_rom_dualboot.c and fwual_core.c (add the RAM state resets).
    ${AGENT}/tests/unit/mock/fwual_rom_dualboot_test_build.c
    ${AGENT}/tests/unit/mock/fwual_core_test_build.c
    ${AGENT}/libs/fwual/src/osal/zephyr/fwual_persist_zephyr.c
    ${AGENT}/libs/fwual/fwual.c
    # SHA-256 for the core (hash on write, verify), see net_crypto_sha256_psa_shim.c.
    ${AGENT}/zephyr/tests/el2go_fwual_unit/common/net_crypto_sha256_psa_shim.c
    ${AGENT}/libs/osal/zephyr/alloc.c
    ${AGENT}/libs/osal/zephyr/print.c
    ${AGENT}/libs/osal/zephyr/osal.c
)

zephyr_include_directories(
    ${AGENT}/zephyr/tests/common
    ${AGENT}/zephyr/tests/el2go_fwual_unit/mocks
    ${AGENT}/tests/unit/framework
    ${AGENT}/tests/unit/mock
    ${AGENT}/tests/unit
    ${AGENT}/include
    ${AGENT}/priv
    ${AGENT}/libs/fwual/src
    ${AGENT}/libs/fwual/src/osal
    ${AGENT}/libs/fwual/rom_dualboot
    ${AGENT}/libs/fwual/rom_dualboot/port
    ${AGENT}/libs/net_crypto
    ${AGENT}/libs/platforms
    ${AGENT}/libs/osal/include
)

# psa-crypto public headers: the tests compute expected SHA-256 digests.
zephyr_include_directories(
    ${ZEPHYR_BASE}/../modules/crypto/tf-psa-crypto/include
    ${ZEPHYR_BASE}/../modules/crypto/tf-psa-crypto/drivers/builtin/include
    ${ZEPHYR_BASE}/../modules/crypto/mbedtls/include
)

# The shared storage fakes also fake MCUboot bootutil types.
zephyr_include_directories(
    ${ZEPHYR_MCUBOOT_MODULE_DIR}/boot/bootutil/include
    ${ZEPHYR_MCUBOOT_MODULE_DIR}/boot/zephyr/include
)
