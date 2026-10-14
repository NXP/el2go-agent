/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef EL2GO_CRYPTO_CONFIG_USER_FREERTOS_H
#define EL2GO_CRYPTO_CONFIG_USER_FREERTOS_H

#include "crypto_config_user_common.h"

/*
 * These options apply only to the non-secure build. Cryptographic operations
 * are forwarded to the TF-M secure-side PSA Crypto service.
 */
#ifdef TFM_PSA_CRYPTO_CLIENT_ONLY

#ifndef MBEDTLS_PSA_CRYPTO_CLIENT
#define MBEDTLS_PSA_CRYPTO_CLIENT
#endif

/*
 * Use the FreeRTOS heap implementation for Mbed TLS dynamic allocations.
 */
#include <stddef.h>

void *pvPortCalloc(size_t xNum, size_t xSize);
void vPortFree(void *pv);

#ifndef MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_PLATFORM_MEMORY
#endif

#define MBEDTLS_PLATFORM_CALLOC_MACRO pvPortCalloc
#define MBEDTLS_PLATFORM_FREE_MACRO vPortFree

#endif /* TFM_PSA_CRYPTO_CLIENT_ONLY */

#endif /* EL2GO_CRYPTO_CONFIG_USER_FREERTOS_H */
