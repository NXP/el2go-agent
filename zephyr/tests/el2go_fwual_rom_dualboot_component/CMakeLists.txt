# Copyright 2026 NXP
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(el2go_fwual_rom_dualboot_component)

add_compile_definitions(ENABLE_TRACE)

set(AGENT ${ZEPHYR_NXP_IOT_AGENT_MODULE_DIR})
set(CT_ROOT ${AGENT}/tests/component)

target_sources(app PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src/ztest_fwual_rom_dualboot_component_main.c
    ${CT_ROOT}/internal_fwual_rom_dualboot_zephyr/test_fwual_rom_dualboot_ct.c
    # Backend-neutral public FWUAL contract suite.
    ${CT_ROOT}/public_fwual_zephyr/test_fwual_public.c
    # Backend under test on top of the FWUAL core, on the flash-simulator port below.
    # Test builds of fwual_rom_dualboot.c and fwual_core.c (add the RAM state resets).
    ${AGENT}/tests/unit/mock/fwual_rom_dualboot_test_build.c
    ${AGENT}/tests/unit/mock/fwual_core_test_build.c
    ${AGENT}/libs/fwual/src/osal/zephyr/fwual_persist_zephyr.c
    ${AGENT}/libs/fwual/fwual.c
    # Real SHA-256 + constant-time compare for the core.
    ${AGENT}/libs/net_crypto/net_crypto.c
    ${AGENT}/libs/net_crypto/mbedtls/net_crypto_mbedtls_crypto.c
    ${AGENT}/libs/net_crypto/mbedtls/compat/crypto/mbedtls_compat_crypto_v4.c
    # No ELS PKC hardware on native_sim; shared with el2go_ota_component.
    ${AGENT}/zephyr/tests/common/platform_stubs.c
    ${AGENT}/libs/osal/zephyr/alloc.c
    ${AGENT}/libs/osal/zephyr/print.c
    ${AGENT}/libs/osal/zephyr/osal.c
    ${CMAKE_CURRENT_SOURCE_DIR}/boards/native_sim/test_backend.c
    ${CMAKE_CURRENT_SOURCE_DIR}/boards/native_sim/rom_dualboot_port_flashsim.c
)

zephyr_include_directories(
    ${CT_ROOT}/framework
    ${CT_ROOT}/common
    ${CT_ROOT}/internal_fwual_rom_dualboot_zephyr
    ${CT_ROOT}/public_fwual_zephyr
    ${AGENT}/include
    ${AGENT}/priv
    ${AGENT}/libs/fwual/src
    ${AGENT}/libs/fwual/src/osal
    ${AGENT}/libs/fwual/rom_dualboot
    ${AGENT}/libs/fwual/rom_dualboot/port
    ${AGENT}/tests/unit/mock
    ${AGENT}/tests/common
    ${AGENT}/libs/net_crypto
    ${AGENT}/libs/net_crypto/mbedtls
    ${AGENT}/libs/net_crypto/mbedtls/compat
    ${AGENT}/libs/platforms
    ${AGENT}/libs/osal/include
)

# psa-crypto public headers: the tests compute expected SHA-256 digests.
zephyr_include_directories(
    ${ZEPHYR_BASE}/../modules/crypto/tf-psa-crypto/include
    ${ZEPHYR_BASE}/../modules/crypto/tf-psa-crypto/drivers/builtin/include
    ${ZEPHYR_BASE}/../modules/crypto/mbedtls/include
)
