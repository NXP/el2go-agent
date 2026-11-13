/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
*/

#include "el2go_csr_platform.h"
#include "el2go_csr_console.h"
#include "el2go_csr_bsp.h"
#include "secure_storage.h"
#include "fsl_romapi.h"

#define BOOT_ARG_TAG            (0xEBu)
#define BOOT_ISP_MODE           (0x1u)
#define BOOT_ISP_PERIPHERAL     (0x0u)

platform_status_t platform_init(void)
{
    BOARD_InitHardware();
    psa_status_t psa_status = secure_storage_its_initialize();
    if ( psa_status != PSA_SUCCESS)
    {
        LOG(LOG_ERROR, "secure_storage_its_initialize failed! \r\n");
        return (uint32_t)psa_status;
    }

    LOG(LOG_TRACE, "Platform (FRDMMCXA366) has been initialized successfully. \r\n");
    return kStatus_PLATFORM_INIT_SUCCESS;
}

void platform_post_application_hook(void)
{
      LOG(LOG_TRACE, "Platform (FRDMMCXA366) entering ISP mode! \r\n"); 
      
      user_app_boot_invoke_option_t arg = {.option = {.B = {
                                                        .tag            = BOOT_ARG_TAG,
                                                        .mode           = BOOT_ISP_MODE,
                                                        .boot_interface = BOOT_ISP_PERIPHERAL,
                                                    }}};
      ROMAPI_RunBootloader(&arg);
}
