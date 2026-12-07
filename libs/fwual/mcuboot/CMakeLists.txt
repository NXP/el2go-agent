# Copyright 2026 NXP
#
# SPDX-License-Identifier: Apache-2.0

# Zephyr device build: MCUboot backend (hooks of ../src/fwual_backend.h).
# Only compiled when it is the selected FWUAL backend (CONFIG_FWUAL_BACKEND_MCUBOOT).
if(CONFIG_FWUAL_BACKEND_MCUBOOT)
    add_private_sources(fwual
        ${CMAKE_CURRENT_SOURCE_DIR}/fwual_mcuboot.c
    )

    add_private_directories(fwual
        ${CMAKE_CURRENT_SOURCE_DIR}/../src
        ${ZEPHYR_MCUBOOT_MODULE_DIR}/boot/bootutil/include
        ${ZEPHYR_MCUBOOT_MODULE_DIR}/boot/zephyr/include
    )

endif()
