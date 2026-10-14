/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef EL2GO_CRYPTO_CONFIG_USER_COMMON_H
#define EL2GO_CRYPTO_CONFIG_USER_COMMON_H

/*
 * --------------------------------------------------------------------------
 * PSA Crypto configuration
 * --------------------------------------------------------------------------
 */

/* Symmetric key types */
#ifndef PSA_WANT_KEY_TYPE_AES
#define PSA_WANT_KEY_TYPE_AES 1
#endif

/* RSA key types */
#ifndef PSA_WANT_KEY_TYPE_RSA_PUBLIC_KEY
#define PSA_WANT_KEY_TYPE_RSA_PUBLIC_KEY 1
#endif

#ifndef PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_BASIC
#define PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_BASIC 1
#endif

/*
 * Hash algorithms
 *
 * SHA-1 is required for the ELS_PKC EL2GO use case.
 */
#ifndef PSA_WANT_ALG_SHA_1
#define PSA_WANT_ALG_SHA_1 1
#endif

#ifndef PSA_WANT_ALG_SHA_256
#define PSA_WANT_ALG_SHA_256 1
#endif

#ifndef PSA_WANT_ALG_SHA_384
#define PSA_WANT_ALG_SHA_384 1
#endif

#ifndef PSA_WANT_ALG_SHA_512
#define PSA_WANT_ALG_SHA_512 1
#endif

/*
 * TLS 1.2 record protection
 *
 * AWS IoT and Azure IoT Hub require AES-GCM. The medium profile does not
 * enable these options by default; without them, no common ciphersuite may
 * be available.
 */
#ifndef PSA_WANT_ALG_GCM
#define PSA_WANT_ALG_GCM 1
#endif

/*
 * CBC-SHA256/SHA384 fallback suites
 *
 * These options provide parity with the Mbed TLS 3.x configuration.
 */
#ifndef PSA_WANT_ALG_CBC_NO_PADDING
#define PSA_WANT_ALG_CBC_NO_PADDING 1
#endif

#ifndef PSA_WANT_ALG_CBC_PKCS7
#define PSA_WANT_ALG_CBC_PKCS7 1
#endif

/*
 * Required by enabled cryptographic components to satisfy HKDF
 * build-time dependencies.
 */
#ifndef PSA_WANT_ALG_HKDF_EXTRACT
#define PSA_WANT_ALG_HKDF_EXTRACT 1
#endif

#ifndef PSA_WANT_ALG_HKDF_EXPAND
#define PSA_WANT_ALG_HKDF_EXPAND 1
#endif

#ifndef PSA_WANT_ALG_PBKDF2_HMAC
#define PSA_WANT_ALG_PBKDF2_HMAC 1
#endif

/* Required when MBEDTLS_X509_RSASSA_PSS_SUPPORT is enabled. */
#ifndef PSA_WANT_ALG_RSA_PSS
#define PSA_WANT_ALG_RSA_PSS 1
#endif

/* Required for RSA certificate signature verification. */
#ifndef PSA_WANT_ALG_RSA_PKCS1V15_SIGN
#define PSA_WANT_ALG_RSA_PKCS1V15_SIGN 1
#endif

#ifndef PSA_WANT_ALG_RSA_OAEP
#define PSA_WANT_ALG_RSA_OAEP 1
#endif

/*
 * --------------------------------------------------------------------------
 * Mbed TLS X.509 and public-key configuration
 * --------------------------------------------------------------------------
 */

#include "crypto_config_user_x509_common.h"

#endif /* EL2GO_CRYPTO_CONFIG_USER_COMMON_H */
