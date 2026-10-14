/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0
 *
 *  Licensed under the Apache License, Version 2.0 (the "License"); you may
 *  not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 *  WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
/* Copyright 2026 NXP
 */

/* clang-format off */

#ifndef __MBEDTLS_USER_CONFIG_H__
#define __MBEDTLS_USER_CONFIG_H__

// Reduce RAM usage.
// More info: https://tls.mbed.org/kb/how-to/reduce-mbedtls-memory-and-storage-footprint
#define MBEDTLS_SSL_MAX_CONTENT_LEN (1024 * 16) /* Reduce SSL frame buffer. */

// Config required as on ns side, agent will use crypto as client.
#ifndef MBEDTLS_PSA_CRYPTO_CLIENT
    #define MBEDTLS_PSA_CRYPTO_CLIENT
#endif // MBEDTLS_PSA_CRYPTO_CLIENT

// Need to undef it in case its defined in default mcux_mbedtls_config.h is enabled, only to be used without tfm.
// Here, the crypto services are expected to be provided by secure domain.
#if defined MBEDTLS_PSA_CRYPTO_C
    #undef MBEDTLS_PSA_CRYPTO_C
#endif // MBEDTLS_PSA_CRYPTO_C

#ifndef MBEDTLS_USE_PSA_CRYPTO
    #define MBEDTLS_USE_PSA_CRYPTO
#endif // MBEDTLS_USE_PSA_CRYPTO

#define MBEDTLS_DEBUG_C

#ifndef MBEDTLS_ERROR_C
#define MBEDTLS_ERROR_C
#endif

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
#undef MBEDTLS_SSL_PROTO_TLS1_3
#endif

#endif /* __MBEDTLS_USER_CONFIG_H__ */
