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

#ifndef MBEDTLS_PEM_WRITE_C
    #define MBEDTLS_PEM_WRITE_C
#endif 

/* Disable some unwanted default configs from mcux_mbedtls_config.h*/
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
#undef MBEDTLS_SSL_PROTO_TLS1_3
#endif

#ifdef MBEDTLS_X509_RSASSA_PSS_SUPPORT
#undef MBEDTLS_X509_RSASSA_PSS_SUPPORT
#endif

#include "el2go_csr_mbedtls_user_config_board.h"

#endif /* __MBEDTLS_USER_CONFIG_H__ */
