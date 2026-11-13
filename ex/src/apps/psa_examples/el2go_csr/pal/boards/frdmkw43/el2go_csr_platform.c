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

#define BOOTLOADER_API_TREE_ADDR        (0x14847000u)
#define RUN_BOOTLOADER_API(arg)         ((*(void(**)(void*))BOOTLOADER_API_TREE_ADDR)(arg))
#define ENTER_ISP_MODE_ARGUMENT         (0xEB100000u)

platform_status_t platform_init(void)
{
    BOARD_InitHardware();
    
    /* In case MW30 is not using TF-M framework, the ITS has to 
       be initialized by the user appl. ! */
    psa_status_t psa_status = secure_storage_its_initialize();
    if ( psa_status != PSA_SUCCESS)
    {
        LOG(LOG_ERROR, "secure_storage_its_initialize failed! \r\n");
        return (uint32_t)psa_status;
    }

    LOG(LOG_TRACE, "Platform (FRDMKW43) has been initialized successfully. \r\n");
    return kStatus_PLATFORM_INIT_SUCCESS;
}

void platform_post_application_hook(void)
{
    uint32_t arg = ENTER_ISP_MODE_ARGUMENT; 
    
    LOG(LOG_TRACE, "Platform (FRDMKW43) entering ISP mode! \r\n"); 
    
    RUN_BOOTLOADER_API(&arg);
}
