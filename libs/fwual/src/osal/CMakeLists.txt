# Copyright 2026 NXP
# SPDX-License-Identifier: Apache-2.0

# Library-local OSAL of FWUAL: persisted FWUAL state behind fwual_persist.h.

include(add_target_sources)

add_private_directories(fwual
    ${CMAKE_CURRENT_SOURCE_DIR}
)

if(NOT IS_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/${OS})
    message(FATAL_ERROR
        "FWUAL OSAL: unsupported OS '${OS}'.")
endif()

add_subdirectory(${OS})
