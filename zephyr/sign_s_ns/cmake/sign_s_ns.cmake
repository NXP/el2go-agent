# Copyright 2024,2026 NXP
# SPDX-License-Identifier: Apache-2.0

# This file includes extra build system logic that is enabled when
# CONFIG_EL2GO_SIGN_USING_NXPIMAGE=y.
#
# It builds signed binaries using nxpimage as a post-processing step
# after zephyr/zephyr.bin(SPE) and tfm_s.bin(NSPE) are created in the build directory.
# Images with the RW61x boot header (no TF-M) are signed by sign_plain() below.
#
# Important Note: Make sure SPSDK is in the PATH.
#
# Since this file is brought in via include(), we do the work in a
# function to avoid polluting the top-level scope.

function(sign_s_ns)
    message(STATUS "Signing using \'nxpimage\'")

    find_program(SPSDK "spsdk" NO_CMAKE_PATH NO_CMAKE_ENVIRONMENT_PATH)

    if(SPSDK)
        message(STATUS "SPSDK found with: ${SPSDK}")
    else()
        message(FATAL_ERROR
            "SPSDK not found in PATH! Please either add SPSDK to PATH or
                disable \'CONFIG_EL2GO_SIGN_USING_NXPIMAGE\' in prj.conf")
    endif()

    set(PRIVATE_KEY "")
    set(CERT_BLOCK "")

    # Take private key from prj.conf first, else from env. variable
    if(NOT CONFIG_EL2GO_PRIVATE_KEY)
        if(NOT DEFINED ENV{CONFIG_EL2GO_PRIVATE_KEY})
            message(FATAL_ERROR "EL2GO Private Key neither set in CONFIG_EL2GO_PRIVATE_KEY prj.conf file nor in CONFIG_EL2GO_PRIVATE_KEY environment variable")
        else()
            set(PRIVATE_KEY $ENV{CONFIG_EL2GO_PRIVATE_KEY})
        endif()
    else()
        set(PRIVATE_KEY ${CONFIG_EL2GO_PRIVATE_KEY})
    endif()

    if(NOT CONFIG_EL2GO_CERT_BLOCK)
        if(NOT DEFINED ENV{CONFIG_EL2GO_CERT_BLOCK})
            message(FATAL_ERROR "EL2GO Certificate Block
            neither set in CONFIG_EL2GO_CERT_BLOCK prj.conf file
            nor in CONFIG_EL2GO_CERT_BLOCK environment variable")
        else()
            set(CERT_BLOCK $ENV{CONFIG_EL2GO_CERT_BLOCK})
        endif()
    else()
        set(CERT_BLOCK ${CONFIG_EL2GO_CERT_BLOCK})
    endif()

    # Images with the RW61x boot header (no TF-M) are signed on their own
    if(CONFIG_NXP_RW6XX_BOOT_HEADER AND NOT CONFIG_BUILD_WITH_TFM)
        sign_plain(${PRIVATE_KEY} ${CERT_BLOCK})
        return()
    endif()

    # Addresses and values
    set(FCB_SIZE "0xC00")
    set(PADDING_SIZE "0x400")

    # Paths
    set(FCB_BIN "${CMAKE_BINARY_DIR}/tfm/bin/fcb.bin")
    set(HEADERLESS_BIN "${CMAKE_BINARY_DIR}/tfm/bin/tfm_s_headerless.bin")

    set_property(GLOBAL APPEND PROPERTY extra_post_build_commands
        COMMAND ${CMAKE_COMMAND}
        -DFCB_SIZE:INTERNAL=${FCB_SIZE}
        -DPADDING_SIZE:INTERNAL=${PADDING_SIZE}
        -DFCB_BIN:INTERNAL=${FCB_BIN}
        -DHEADERLESS_BIN:INTERNAL=${HEADERLESS_BIN}
        -DCONFIG_TFM_BL2:INTERNAL=${CONFIG_TFM_BL2}
        -P ${CMAKE_CURRENT_LIST_DIR}/extract_boot_header.cmake)

    set_property(GLOBAL APPEND PROPERTY extra_post_build_commands
        COMMAND ${CMAKE_COMMAND}
        -DFCB_SIZE:INTERNAL=${FCB_SIZE}
        -DPADDING_SIZE:INTERNAL=${PADDING_SIZE}
        -DFCB_BIN:INTERNAL=${FCB_BIN}
        -DHEADERLESS_BIN:INTERNAL=${HEADERLESS_BIN}
        -DCONFIG_EL2GO_PRIVATE_KEY:INTERNAL=${PRIVATE_KEY}
        -DCONFIG_EL2GO_CERT_BLOCK:INTERNAL=${CERT_BLOCK}
        -DCONFIG_TFM_BL2:INTERNAL=${CONFIG_TFM_BL2}
        -P ${CMAKE_CURRENT_LIST_DIR}/merge_and_sign.cmake)

    set_property(GLOBAL APPEND PROPERTY extra_post_build_commands
        COMMAND ${CMAKE_OBJCOPY}
        -I binary
        -O ihex
        --change-addresses=0x8000000
        ${CMAKE_BINARY_DIR}/zephyr/zephyr.bin
        ${CMAKE_BINARY_DIR}/zephyr/zephyr.hex)

    set_property(TARGET runners_yaml_props_target PROPERTY hex_file ${CMAKE_BINARY_DIR}/zephyr/zephyr.hex)
endfunction()

# Sign an image that carries the RW61x boot header (frdm_rw612 / rd_rw612_bga
# without TF-M, or the MCUboot image of such a build). zephyr.bin and zephyr.hex
# are replaced by the signed image; zephyr_mbi.bin holds the signed MBI without
# the boot header.
function(sign_plain PRIVATE_KEY CERT_BLOCK)
    set(LOAD_OFFSET "0x0")
    if(DEFINED CONFIG_FLASH_LOAD_OFFSET)
        set(LOAD_OFFSET ${CONFIG_FLASH_LOAD_OFFSET})
    endif()
    math(EXPR LOAD_ADDRESS "${CONFIG_FLASH_BASE_ADDRESS} + ${LOAD_OFFSET}"
        OUTPUT_FORMAT HEXADECIMAL)
    math(EXPR EXEC_ADDRESS "${LOAD_ADDRESS} + ${CONFIG_IMAGE_VECTOR_TABLE_OFFSET}"
        OUTPUT_FORMAT HEXADECIMAL)

    set(IMAGE_BIN "${CMAKE_BINARY_DIR}/zephyr/zephyr.bin")
    set(IMAGE_HEX "${CMAKE_BINARY_DIR}/zephyr/zephyr.hex")

    set_property(GLOBAL APPEND PROPERTY extra_post_build_commands
        COMMAND ${CMAKE_COMMAND}
        -DINPUT_BIN:INTERNAL=${IMAGE_BIN}
        -DMBI_BIN:INTERNAL=${CMAKE_BINARY_DIR}/zephyr/zephyr_mbi.bin
        -DWORK_DIR:INTERNAL=${CMAKE_BINARY_DIR}/zephyr/sign_plain
        -DHEADER_SIZE:INTERNAL=${CONFIG_IMAGE_VECTOR_TABLE_OFFSET}
        -DEXEC_ADDRESS:INTERNAL=${EXEC_ADDRESS}
        -DCONFIG_EL2GO_PRIVATE_KEY:INTERNAL=${PRIVATE_KEY}
        -DCONFIG_EL2GO_CERT_BLOCK:INTERNAL=${CERT_BLOCK}
        -P ${CMAKE_CURRENT_LIST_DIR}/sign_plain.cmake)

    set_property(GLOBAL APPEND PROPERTY extra_post_build_commands
        COMMAND ${CMAKE_OBJCOPY}
        -I binary
        -O ihex
        --change-addresses=${LOAD_ADDRESS}
        ${IMAGE_BIN}
        ${IMAGE_HEX})

    set_property(TARGET runners_yaml_props_target PROPERTY hex_file ${IMAGE_HEX})
endfunction()

sign_s_ns()
