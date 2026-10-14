/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */
#ifndef EL2GO_CSR_CRYPTO_CONFIG_USER_BARE_METAL_H
#define EL2GO_CSR_CRYPTO_CONFIG_USER_BARE_METAL_H

/* The el2go_csr test CA (ca-cert.pem) is RSA-3072 / sha384WithRSAEncryption. */
#ifndef PSA_WANT_KEY_TYPE_RSA_PUBLIC_KEY
#define PSA_WANT_KEY_TYPE_RSA_PUBLIC_KEY 1
#endif
#ifndef PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_BASIC
#define PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_BASIC 1
#endif
#ifndef PSA_WANT_ALG_RSA_PKCS1V15_SIGN
#define PSA_WANT_ALG_RSA_PKCS1V15_SIGN 1
#endif
#ifndef PSA_WANT_ALG_SHA_384
#define PSA_WANT_ALG_SHA_384 1
#endif

/*
 * Common ASN.1, PK, PEM parsing and X.509 support.
 */
#include "crypto_config_user_x509_common.h"

/*
 * Required to encode the generated CSR or other output in PEM format.
 */
#ifndef MBEDTLS_PEM_WRITE_C
#define MBEDTLS_PEM_WRITE_C
#endif

#endif /* EL2GO_CSR_CRYPTO_CONFIG_USER_BARE_METAL_H */
