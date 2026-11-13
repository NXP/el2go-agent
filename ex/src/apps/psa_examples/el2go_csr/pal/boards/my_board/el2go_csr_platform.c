/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
*/

#include "el2go_csr_platform.h"
#include "el2go_csr_console.h"
#include "el2go_csr_bsp.h"

platform_status_t platform_init(void)
{
    // Initialize the board specific components,
    // e.g., SystemInit()..

    LOG(LOG_TRACE, "Platform (my_board) has been initialized successfully. \r\n");
    return kStatus_PLATFORM_INIT_SUCCESS;
}

void platform_post_application_hook(void)
{
    /* Stub implementation */
    /* Can be implemented later if needed */
}
