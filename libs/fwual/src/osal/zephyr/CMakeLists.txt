# Copyright 2026 NXP
# SPDX-License-Identifier: Apache-2.0

include(add_target_sources)

add_private_sources(fwual
    ${CMAKE_CURRENT_SOURCE_DIR}/fwual_persist_zephyr.c
)
