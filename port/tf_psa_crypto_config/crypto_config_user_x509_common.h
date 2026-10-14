/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef EL2GO_CRYPTO_CONFIG_USER_X509_COMMON_H
#define EL2GO_CRYPTO_CONFIG_USER_X509_COMMON_H

/*
 * Common ASN.1, PK, PEM and X.509 support.
 */

/* Message digest abstraction */
#ifndef MBEDTLS_MD_C
#define MBEDTLS_MD_C
#endif

/* Public-key abstraction */
#ifndef MBEDTLS_PK_C
#define MBEDTLS_PK_C
#endif

#ifndef MBEDTLS_PK_PARSE_C
#define MBEDTLS_PK_PARSE_C
#endif

#ifndef MBEDTLS_PK_WRITE_C
#define MBEDTLS_PK_WRITE_C
#endif

/* ASN.1 parsing and creation */
#ifndef MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_PARSE_C
#endif

#ifndef MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_ASN1_WRITE_C
#endif

/* PEM input support */
#ifndef MBEDTLS_BASE64_C
#define MBEDTLS_BASE64_C
#endif

#ifndef MBEDTLS_PEM_PARSE_C
#define MBEDTLS_PEM_PARSE_C
#endif

/* X.509 support */
#ifndef MBEDTLS_X509_USE_C
#define MBEDTLS_X509_USE_C
#endif

#ifndef MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_CRT_PARSE_C
#endif

#ifndef MBEDTLS_X509_CRT_WRITE_C
#define MBEDTLS_X509_CRT_WRITE_C
#endif

#ifndef MBEDTLS_X509_CRL_PARSE_C
#define MBEDTLS_X509_CRL_PARSE_C
#endif

#ifndef MBEDTLS_X509_CSR_PARSE_C
#define MBEDTLS_X509_CSR_PARSE_C
#endif

#ifndef MBEDTLS_X509_CSR_WRITE_C
#define MBEDTLS_X509_CSR_WRITE_C
#endif

#endif /* EL2GO_CRYPTO_CONFIG_USER_X509_COMMON_H */
