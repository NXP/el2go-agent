# Copyright 2026 NXP
#
# SPDX-License-Identifier: Apache-2.0

# Zephyr device build: ROM dual-image boot backend (hooks of ../src/fwual_backend.h) and the port
# of the selected platform. Only compiled when it is the selected FWUAL backend.
if(CONFIG_FWUAL_BACKEND_ROM_DUALBOOT)
    add_private_sources(fwual
        ${CMAKE_CURRENT_SOURCE_DIR}/fwual_rom_dualboot.c
    )
    add_private_directories(fwual
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/port
        ${CMAKE_CURRENT_SOURCE_DIR}/../src
    )

    if(CONFIG_SOC_SERIES_RW6XX)
        # ROM API of the RW61x boot ROM from hal_nxp (not built by Zephyr itself).
        set(RW61X_ROMAPI
            ${ZEPHYR_HAL_NXP_MODULE_DIR}/mcux/mcux-sdk-ng/devices/Wireless/RW/RW612/drivers/romapi)
        add_private_sources(fwual
            ${CMAKE_CURRENT_SOURCE_DIR}/port/rw61x/rom_dualboot_port.c
            ${RW61X_ROMAPI}/iap/fsl_romapi_iap.c
            ${RW61X_ROMAPI}/bootloader/fsl_romapi.c
        )
        add_private_directories(fwual
            ${RW61X_ROMAPI}/iap
            ${RW61X_ROMAPI}/bootloader
            ${RW61X_ROMAPI}/flexspi
            ${RW61X_ROMAPI}/nboot
            ${RW61X_ROMAPI}/otp
        )
    else()
        message(FATAL_ERROR "FWUAL ROM dual-image boot: no port for this SoC")
    endif()
endif()
