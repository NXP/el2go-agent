/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */

#ifndef _EL2GO_CSR_PLATFORM__H_
#define _EL2GO_CSR_PLATFORM__H_

#ifdef __cplusplus
extern "C" {
#endif

typedef enum _platform_status
{
    kStatus_PLATFORM_INIT_SUCCESS   = 0xADDEF992U,
    kStatus_PLATFORM_INIT_FAILED    = 0xBB321844U,
} platform_status_t; 

/*! @brief Platform initialization function
 * 
 * This function is called at the start of the application to initialize 
 * the platform hardware and software components required for the application, 
 * depending on the target platform.
 * 
 * @param None
 * @retval kStatus_PLATFORM_INIT_SUCCESS Upon successful initialization.
 */
platform_status_t platform_init(void);

/*! @brief Perform platform-specific actions after application completes
 * 
 * This function is called after the el2go_csr application finishes successfully.
 * Platform-specific implementations may:
 * - Enter ISP/bootloader mode for re-programming (NXP devices)
 * - Trigger a system reset
 * - Enter low-power mode
 * - Or do nothing (stub implementation)
 * 
 * @note This function may or may not return depending on platform implementation
 */
void platform_post_application_hook(void);


#ifdef __cplusplus
}
#endif

#endif /* _EL2GO_CSR_PLATFORM__H_ */