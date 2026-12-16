/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */

#ifndef __NET_CRYPTO_H__
#define __NET_CRYPTO_H__

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "common/el2go_status.h"
#include "plat_crypto_params.h"

/**
 * @brief CSR output encoding identifier.
 */
#define NET_CRYPTO_CSR_ENCODING_PEM (0x01u) /* PEM format (default) */
#define NET_CRYPTO_CSR_ENCODING_DER (0x02u) /* DER format */

/**
 * @brief Hash algorithm identifier (platform-agnostic).
 */
typedef enum {
    NET_CRYPTO_MD_SHA256, /**< SHA-256 */
    NET_CRYPTO_MD_SHA384, /**< SHA-384 */
    NET_CRYPTO_MD_SHA512, /**< SHA-512 */
} net_crypto_md_alg_t;

/**
 * @defgroup net_crypto Network Crypto
 * @brief Network crypto interface for SSL/TLS connections.
 * @{
 */

/** @brief Opaque network crypto connection context. */
typedef struct net_crypto_ctx net_crypto_ctx_t;

/**
 * @brief Network crypto connection configuration.
 */
typedef struct {
    const char *hostname; /**< Server hostname or IP address. */
    uint16_t port;        /**< Server port number. */
} net_crypto_config_t;

/**
 * @brief Initialize the network crypto library.
 *
 * Performs any high-level initialization (like OpenSSL provider setup).
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_init(void);

/**
 * @brief Parse and set CA certificates for server verification.
 *
 * @param[in] ctx          Network crypto context.
 * @param[in] ca_cert_pem  DER-encoded CA certificate(s).
 * @param[in] ca_cert_len  Length of CA certificate data.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_set_server_cert(net_crypto_ctx_t *ctx, const uint8_t *ca_cert_pem,
                                          size_t ca_cert_len);

/**
 * @brief Parse and set client certificate for TLS authentication.
 *
 * @param[in] ctx       Network crypto context.
 * @param[in] cert_pem  DER-encoded client certificate.
 * @param[in] cert_len  Length of client certificate data.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_set_cli_cert(net_crypto_ctx_t *ctx, const uint8_t *cert_pem,
                                       size_t cert_len);

/**
 * @brief Set cipher suites for TLS connection.
 *
 * @param[in] ctx            Network crypto context.
 * @param[in] cipher_suites  Platform cipher suite list.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_set_cipher_suites(net_crypto_ctx_t *ctx,
                                            const el2go_cipher_list_t *cipher_suites);

/**
 * @brief Set curves for TLS connection.
 *
 * If NULL or empty list is provided, mbedTLS default curves are used.
 *
 * @param[in] ctx         Network crypto context.
 * @param[in] curve_list  Platform curve list.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_set_curves(net_crypto_ctx_t *ctx, const el2go_curve_list_t *curve_list);

/**
 * @brief Associate a private key from HSM for TLS handshake.
 *
 * @param[in] ctx        Network crypto context.
 * @param[in] object_id  HSM object ID for the private key.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_associate_key(net_crypto_ctx_t *ctx, uint32_t object_id);

/**
 * @brief Generate a self-signed certificate.
 *
 * This function is independent of any network connection.
 *
 * @param[in]     subject          Certificate subject name (e.g., "CN=Device,O=Company").
 * @param[in]     key_id           Platform-specific key identifier.
 * @param[in]     device_uuid      Device UUID to include in certificate serial number.
 * @param[in]     device_uuid_len  Length of device UUID.
 * @param[out]    cert_out         Output buffer for DER-encoded certificate.
 * @param[in,out] cert_out_len     Buffer size on input, actual certificate size on output.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_self_signed_cert(const char *subject, uint32_t key_id,
                                           const uint8_t *device_uuid, size_t device_uuid_len,
                                           uint8_t *cert_out, size_t *cert_out_len);

/**
 * @brief Create a new network crypto connection context.
 *
 * Just initializes the context, does not establish a connection.
 *
 * @param[out] ctx  Pointer to receive the new context.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_new(net_crypto_ctx_t **ctx);

/**
 * @brief Configure the network crypto connection.
 *
 * @param[in] ctx     Network crypto context.
 * @param[in] config  Configuration parameters.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_configure(net_crypto_ctx_t *ctx, const net_crypto_config_t *config);

/**
 * @brief Establish SSL/TLS connection.
 *
 * @param[in] ctx  Network crypto context.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_connect(net_crypto_ctx_t *ctx);

/**
 * @brief Verify server certificate against CRL.
 *
 * @param[in] ctx      Network crypto context.
 * @param[in] crl_pem  DER-encoded Certificate Revocation List.
 * @param[in] crl_len  Length of CRL data.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_verify_cert(net_crypto_ctx_t *ctx, const uint8_t *crl_pem,
                                      size_t crl_len);

/**
 * @brief Read data from the SSL/TLS connection.
 *
 * @param[in]  ctx     Network crypto context.
 * @param[out] buffer  Buffer to receive data.
 * @param[in]  len     Maximum number of bytes to read.
 *
 * @return Number of bytes read on success, negative error code on failure.
 */
int net_crypto_read(net_crypto_ctx_t *ctx, uint8_t *buffer, size_t len);

/**
 * @brief Write data to the SSL/TLS connection.
 *
 * @param[in] ctx     Network crypto context.
 * @param[in] buffer  Data to write.
 * @param[in] len     Number of bytes to write.
 *
 * @return Number of bytes written on success, negative error code on failure.
 */
int net_crypto_write(net_crypto_ctx_t *ctx, const uint8_t *buffer, size_t len);

/**
 * @brief Free the network crypto context and all resources.
 *
 * @param[in,out] ctx  Pointer to network crypto context pointer (will be set to NULL).
 */
void net_crypto_free(net_crypto_ctx_t **ctx);

/**
 * @brief Cleanup the network crypto library.
 *
 * Performs any high-level cleanup.
 */
void net_crypto_cleanup(void);

/**
 * @brief Disconnect the SSL/TLS connection.
 *
 * @param[in] ctx  Network crypto context.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_disconnect(net_crypto_ctx_t *ctx);

/**
 * @typedef net_crypto_fetch_callback_t
 * @brief Callback function to fetch next data chunk for hashing.
 *
 * The callback is called repeatedly until it signals end of data
 * by setting @p bytes_read to 0.
 *
 * @param context     User-provided context.
 * @param buffer      Input buffer to fill with data.
 * @param buffer_size Size of the buffer in bytes.
 * @param bytes_read  Output: number of bytes actually read (0 = end of data).
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
typedef el2go_status_t (*net_crypto_fetch_callback_t)(void *context, uint8_t *buffer,
                                                      size_t buffer_size, size_t *bytes_read);

/**
 * @brief Calculate SHA-256 hash using streaming callback.
 *
 * The callback will be called repeatedly until it returns @p bytes_read = 0.
 *
 * @param fetch_callback Function to fetch next data chunk.
 * @param context        User context passed to callback.
 * @param hash_out       Output buffer for hash (must be at least 32 bytes).
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_sha256_stream(net_crypto_fetch_callback_t fetch_callback, void *context,
                                        uint8_t *hash_out);

/**
 * @brief Generate a Certificate Signing Request (CSR) in PEM or DER format.
 *
 * For PEM encoding the output buffer receives a null-terminated PEM string.
 * For DER encoding the output buffer receives raw DER bytes.
 *
 * @param[in]     key_id       PSA/HSM key identifier to sign the CSR with.
 * @param[in]     subject_name X.509 subject name string (e.g. "CN=Device,O=NXP,C=NL").
 * @param[in]     md_alg       Hash algorithm to use for the CSR signature.
 * @param[in]     encoding     Output encoding: CSR_GEN_ENCODING_PEM or CSR_GEN_ENCODING_DER.
 * @param[out]    csr_out      Output buffer for the CSR.
 * @param[in]     csr_out_size Size of the output buffer in bytes.
 * @param[out]    csr_out_len  Length of the generated CSR in bytes.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_generate_csr(uint32_t key_id, const char *subject_name,
                                       net_crypto_md_alg_t md_alg, uint8_t encoding,
                                       uint8_t *csr_out, size_t csr_out_size, size_t *csr_out_len);

/**
 * @brief Extract the raw public key from a DER-encoded X.509 certificate.
 *
 * Returns the uncompressed EC public key bytes (0x04 || X || Y).
 *
 * @param[in]     cert_der       PEM or DER encoded certificate buffer.
 * @param[in]     cert_der_len   Length of the certificate buffer in bytes.
 * @param[out]    pubkey_out     Output buffer for raw public key bytes.
 * @param[in]     pubkey_out_size Size of the output buffer in bytes.
 * @param[out]    pubkey_len     Number of public key bytes written.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_cert_get_pubkey(const uint8_t *cert_der, size_t cert_der_len,
                                          uint8_t *pubkey_out, size_t pubkey_out_size,
                                          size_t *pubkey_len);

/**
 * @brief Convert a PEM or DER encoded X.509 certificate to DER.
 *
 * PEM input must be NUL terminated with the NUL byte included in cert_len (MbedTLS rule).
 * DER input is returned unchanged. For a PEM chain only the first certificate is returned.
 *
 * @param[in]  cert         PEM or DER encoded certificate buffer.
 * @param[in]  cert_len     Length of the certificate buffer in bytes.
 * @param[out] der_out      Output buffer for the DER encoded certificate.
 * @param[in]  der_out_size Size of the output buffer in bytes.
 * @param[out] der_len      Number of DER bytes written.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success,
 *         @ref EL2GO_STATUS_BUFFER_TOO_SMALL if der_out is too small.
 */
el2go_status_t net_crypto_cert_pem_to_der(const uint8_t *cert, size_t cert_len, uint8_t *der_out,
                                          size_t der_out_size, size_t *der_len);

/**
 * @brief Extract the subject or issuer Distinguished Name from a DER-encoded X.509 certificate.
 *
 * @param[in]  cert_der      DER or PEM encoded certificate buffer.
 * @param[in]  cert_der_len  Length of the certificate buffer in bytes.
 * @param[in]  is_subject    true to extract the subject DN, false for the issuer DN.
 * @param[out] dn_out        Output buffer for the null-terminated DN string.
 * @param[in]  dn_out_size   Size of the output buffer in bytes.
 *
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_cert_get_dn(const uint8_t *cert_der, size_t cert_der_len, bool is_subject,
                                      char *dn_out, size_t dn_out_size);

/**
 * @brief Calculate SHA-256 hash of in-memory data.
 *
 * @param data      Input data buffer.
 * @param data_len  Length of input data in bytes.
 * @param hash_out  Output buffer for hash (must be at least 32 bytes).
 * @return @ref el2go_status_t value, @ref EL2GO_STATUS_SUCCESS on success.
 */
el2go_status_t net_crypto_sha256(const uint8_t *data, size_t data_len, uint8_t *hash_out);

/** @brief Opaque incremental SHA-256 context (see net_crypto_sha256_start()). */
typedef struct net_crypto_sha256_ctx net_crypto_sha256_ctx_t;

/**
 * @brief Start an incremental SHA-256 calculation.
 *
 * Allocates an context that is fed with net_crypto_sha256_update() and released by
 * net_crypto_sha256_finish() or net_crypto_sha256_abort().
 *
 * @param[out] ctx New context; NULL on failure.
 *
 * @retval EL2GO_STATUS_SUCCESS              Context started.
 * @retval EL2GO_STATUS_INVALID_PARAMETER    @p ctx is NULL.
 * @retval EL2GO_STATUS_ALLOCATION_ERROR     No memory for the context.
 * @retval EL2GO_STATUS_NET_CRYPTO_SHA_ERROR The crypto library failed to start the hash.
 */
el2go_status_t net_crypto_sha256_start(net_crypto_sha256_ctx_t **ctx);

/**
 * @brief Add data to an incremental SHA-256 calculation.
 *
 * @param[in] ctx       Context from net_crypto_sha256_start().
 * @param[in] data     Input data; may be NULL when @p data_len is 0.
 * @param[in] data_len Length of @p data in bytes.
 *
 * @retval EL2GO_STATUS_SUCCESS              Data added.
 * @retval EL2GO_STATUS_INVALID_PARAMETER    @p ctx is NULL, or @p data is NULL with a non-zero
 *                                           @p data_len.
 * @retval EL2GO_STATUS_NET_CRYPTO_SHA_ERROR The crypto library failed; the context can only be
 *                                           aborted.
 */
el2go_status_t net_crypto_sha256_update(net_crypto_sha256_ctx_t *ctx, const uint8_t *data,
                                        size_t data_len);

/**
 * @brief Finish an incremental SHA-256 calculation and release the context.
 *
 * The context is released in every case except an invalid parameter; @p *ctx is set to NULL.
 *
 * @param[in,out] ctx       Context from net_crypto_sha256_start().
 * @param[out]    hash_out Output buffer for the hash (at least 32 bytes).
 *
 * @retval EL2GO_STATUS_SUCCESS              Hash written to @p hash_out.
 * @retval EL2GO_STATUS_INVALID_PARAMETER    @p ctx, @p *ctx or @p hash_out is NULL (nothing released).
 * @retval EL2GO_STATUS_NET_CRYPTO_SHA_ERROR The crypto library failed; no hash was written.
 */
el2go_status_t net_crypto_sha256_finish(net_crypto_sha256_ctx_t **ctx, uint8_t *hash_out);

/**
 * @brief Release an incremental SHA-256 context without a result.
 *
 * Safe to call with @p ctx or @p *ctx NULL; @p *ctx is set to NULL.
 *
 * @param[in,out] ctx Context from net_crypto_sha256_start().
 */
void net_crypto_sha256_abort(net_crypto_sha256_ctx_t **ctx);

/**
 * @brief Constant-time memory comparison (no early exit).
 *
 * Suitable for comparing cryptographic values such as hash digests.
 *
 * @param[in] a    First buffer.
 * @param[in] b    Second buffer.
 * @param[in] len  Number of bytes to compare.
 * @return 0 if equal, non-zero otherwise.
 */
int net_crypto_ct_memcmp(const void *a, const void *b, size_t len);

/**
 * @brief Configure ALPN protocol list for TLS negotiation.
 *
 * Must be called after net_crypto_configure and before net_crypto_connect.
 *
 * @param[in] ctx          Network crypto context.
 * @param[in] alpn_protos  NULL-terminated array of ALPN protocol name strings.
 *
 * @retval EL2GO_STATUS_SUCCESS           ALPN protocols configured successfully.
 * @retval EL2GO_STATUS_INVALID_PARAMETER ctx or alpn_protos is NULL.
 * @retval EL2GO_STATUS_FAILURE           mbedTLS returned a non-zero error code.
 */
el2go_status_t net_crypto_set_alpn(net_crypto_ctx_t *ctx, const char **alpn_protos);

/**
 * @brief Extract the Common Name (CN) from a DER-encoded X.509 certificate.
 *
 * @param cert_der     DER-encoded certificate buffer.
 * @param cert_der_len Length of cert_der in bytes.
 * @param cn_out       Output buffer for the null-terminated CN string.
 * @param cn_out_len   Size of cn_out buffer in bytes.
 * @return EL2GO_STATUS_SUCCESS on success, EL2GO_STATUS_FAILURE otherwise.
 */
el2go_status_t net_crypto_get_cert_cn(const uint8_t *cert_der, size_t cert_der_len, char *cn_out,
                                      size_t cn_out_len);

/** @} */ /* end of net_crypto */

#endif /* __NET_CRYPTO_H__ */
