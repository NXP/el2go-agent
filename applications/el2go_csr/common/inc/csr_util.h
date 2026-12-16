/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */

#ifndef __CSR_UTIL_H__
#define __CSR_UTIL_H__

#ifdef __cplusplus
extern "C" {
#endif

#include "psa/crypto.h"
#include "net_crypto.h"

#include "el2go_csr_console.h"
#include "el2go_csr_challenge.h"
#include "el2go_csr_pal_util.h"
#include "el2go_csr_psa_key.h"

/* Default subject name components */
#ifndef CSR_SUBJECT_NAME
#define CSR_SUBJECT_CN "EL2GO CSR EXAMPLE"
#define CSR_SUBJECT_O "NXP"
#define CSR_SUBJECT_C "NL"
#define CSR_SUBJECT_NAME "CN=" CSR_SUBJECT_CN ",O=" CSR_SUBJECT_O ",C=" CSR_SUBJECT_C
#endif

#ifndef EL2GO_CSR_STORE_CERT_IN_ITS
#define EL2GO_CSR_STORE_CERT_IN_ITS (0)
#endif

#ifndef EL2GO_CSR_CERT_ID
#define EL2GO_CSR_CERT_ID (0x3021U)
#endif

/*! @brief Generate a Certificate Signing Request (CSR) using a PSA key.
 *
 * @param[in]   key_id PSA key identifier to be used for CSR generation.
 * @param[in]   encoding Output encoding: CSR_GEN_ENCODING_PEM (1) or CSR_GEN_ENCODING_DER (2).
 * @param[out]  csr_output_buf Pointer to buffer where generated CSR will be stored.
 * @param[in]   csr_output_buf_size Size of the output buffer in bytes.
 * @param[out]  csr_output_len Pointer to variable where the length of generated CSR will be stored.
 * @retval PSA_SUCCESS: Certificate generation successful.
*/
psa_status_t generate_csr(psa_key_id_t key_id, uint8_t encoding, uint8_t *csr_output_buf,
                          size_t csr_output_buf_size, size_t *csr_output_len);

/*! @brief Verify provided x.509 certificate with PSA key.
 *
 * @param[in]   key_id PSA key identifier to be used for verification.
 * @param[in]   cert_buf Pointer to buffer containing the x.509 certificate in PEM or DER format (auto-detected).
 * @param[in]   cert_buf_size Size of the certificate buffer in bytes.
 * @retval PSA_SUCCESS: Certificate verification successful.
*/
psa_status_t verify_certificate(psa_key_id_t key_id, const uint8_t *cert_buf, size_t cert_buf_size);

/*! @brief Fill PSA key attributes and (re)-generate key for CSR operation.
 *
 * @param[in,out] attr: Pointer to PSA key attributes structure to be filled.
 * @param[in] key_identifier: PSA key identifier to be used for the CSR operation.
 * @param[in] regenration_flag: Boolean flag indicating whether to regenerate an existing key.
 * @retval PSA_SUCCESS: PSA key attributes filled and key (re)-generated successfully.
*/
psa_status_t generate_key(psa_key_attributes_t *attr, psa_key_id_t *key_id, bool regeneration_flag);

/*! @brief Convert a PEM or DER x.509 certificate to DER via net_crypto.
 *
 * PEM input must be NUL terminated with the NUL byte included in cert_buf_size.
 *
 * @param[in]  cert_buf: Certificate in PEM or DER format.
 * @param[in]  cert_buf_size: Size of cert_buf in bytes.
 * @param[out] der_buf: Output buffer for the DER certificate.
 * @param[in]  der_buf_size: Size of der_buf in bytes.
 * @param[out] der_len: Length of the DER certificate.
 * @retval PSA_SUCCESS: Conversion successful.
*/
psa_status_t pem_to_der_format(const uint8_t *cert_buf, size_t cert_buf_size, uint8_t *der_buf,
                               size_t der_buf_size, size_t *der_len);

/*! @brief Store a DER encoded x.509 certificate as a persistent PSA key object.
 *
 * The certificate is imported as a PSA_KEY_TYPE_RAW_DATA key with export-only usage
 * and persistent lifetime, so it is kept in ITS and can be read back by other
 * applications with psa_export_key() (e.g. the OTA library credential provider).
 * An existing certificate (raw data) with the same ID is replaced, any other object
 * type under that ID is left untouched and PSA_ERROR_ALREADY_EXISTS is returned.
 * If EL2GO_CSR_STORE_CERT_IN_ITS is 0, the function does nothing and returns PSA_SUCCESS.
 * Only DER input is expected, use pem_to_der_format() to convert PEM input first.
 *
 * @param[in] cert_id: PSA key identifier under which the certificate is stored.
 * @param[in] cert_buf: Pointer to the DER encoded certificate.
 * @param[in] cert_buf_size: Size of the certificate in bytes.
 * @retval PSA_SUCCESS: Certificate stored successfully, or storing is disabled.
*/
psa_status_t store_certificate(psa_key_id_t cert_id, const uint8_t *cert_buf, size_t cert_buf_size);

#ifdef __cplusplus
}
#endif

#endif /* __CSR_UTIL_H__ */
