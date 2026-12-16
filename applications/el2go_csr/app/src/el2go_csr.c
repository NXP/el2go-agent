/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */

#include <stdlib.h>
#include <string.h>

#include "el2go_csr.h"

extern uint8_t *const el2go_csr_conf_data;
extern uint32_t *const el2go_spsdk_status;
extern const uint32_t el2go_csr_conf_data_size;

/*! @brief Verify received x.509 certificate from CLI.
 *
 * This function is  used to verify an x.509 certificate received from SPSDK/CLI with the
 * PSA key id parsed from the configuration block. The x.509 is read from the ctx (=context)
 * provided memory address.
 *
 * @param[in] ctx: Structure with filled x.509 cert storage configuration data.
 * @retval PSA_SUCCESS Upon success.
 */
static psa_status_t verify_recv_x509_cert(cert_storage_context_t *ctx)
{
    psa_status_t psa_status = PSA_ERROR_GENERIC_ERROR;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    uint8_t *cert_input_buf_imm = NULL;
    uint8_t *cert_der_buf = NULL;
    uint32_t cert_size = 0U;
    size_t cert_der_len = 0U;

    if (!ctx) {
        LOG(LOG_ERROR, "Invalid context for x.509 certificate storage verification provided!\r\n");
        psa_status = PSA_ERROR_INVALID_ARGUMENT;
        goto exit;
    }
    key_id = (psa_key_id_t)ctx->key_id;
    cert_size = ctx->cert_source_addr_size;

    if (cert_size > MAX_X509_CERT_SIZE) {
        LOG(LOG_ERROR, "x.509 certificate size exceeds maximum allowed size!\r\n");
        psa_status = PSA_ERROR_INVALID_ARGUMENT;
        goto exit;
    }

    cert_input_buf_imm = (uint8_t *)malloc(cert_size + 1U);
    cert_der_buf = (uint8_t *)malloc(MAX_X509_CERT_SIZE);
    if (!cert_input_buf_imm || !cert_der_buf) {
        LOG(LOG_ERROR, "Memory allocation for x.509 certificate verification failed!\r\n");
        psa_status = PSA_ERROR_INSUFFICIENT_MEMORY;
        goto exit;
    }

    if (mem_read(ctx->cert_source_addr, cert_input_buf_imm, cert_size) != kStatus_CSR_MEM_SUCCESS) {
        LOG(LOG_ERROR, "Reading x.509 certificate from memory failed!\r\n");
        psa_status = PSA_ERROR_STORAGE_FAILURE;
        goto exit;
    }
    cert_input_buf_imm[cert_size] = '\0';

    psa_status = pem_to_der_format(cert_input_buf_imm, cert_size + 1U, cert_der_buf,
                                   MAX_X509_CERT_SIZE, &cert_der_len);
    if (psa_status != PSA_SUCCESS) {
        LOG(LOG_ERROR, "x.509 certificate is neither valid PEM nor DER!\r\n");
        goto exit;
    }
    LOG(LOG_DEBUG,
        "x.509 certificate has been read successfully from memory! Verifying keypair...\r\n");

    psa_status = verify_certificate(key_id, cert_der_buf, cert_der_len);
    if (psa_status != PSA_SUCCESS) {
        LOG(LOG_ERROR, "Certificate verification failed!\r\n");
        psa_status = PSA_ERROR_INVALID_SIGNATURE;
        goto exit;
    }

    psa_status = store_certificate((psa_key_id_t)EL2GO_CSR_CERT_ID, cert_der_buf, cert_der_len);
    if (psa_status != PSA_SUCCESS) {
        LOG(LOG_ERROR, "Storing x.509 certificate in ITS failed!\r\n");
        goto exit;
    }

exit:
    LOG(LOG_TRACE, "Returning to main function from verify_recv_x509_cert subroutine.\r\n");
    if (cert_input_buf_imm) {
        memset(cert_input_buf_imm, 0, cert_size + 1U);
        free(cert_input_buf_imm);
    }
    if (cert_der_buf) {
        memset(cert_der_buf, 0, MAX_X509_CERT_SIZE);
        free(cert_der_buf);
    }
    return psa_status;
}

/*! @brief Generate a certificate signing request (CSR).
 *
 * This function is  used to generate a CSR using a PSA key id parsed from the configuration block,
 * and store the generated CSR to a specified memory location. The key id is extracted from the
 * configuration block and used to generate the CSR which is then written to the designated output address.
 *
 * @param[in] ctx: Structure with filled CSR generation configuration data.
 * @retval PSA_SUCCESS Upon success.
 */
static psa_status_t generate_cert_sign_req(csr_gen_context_t *ctx)
{
    psa_status_t psa_status = PSA_ERROR_GENERIC_ERROR;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    psa_key_attributes_t key_attr = PSA_KEY_ATTRIBUTES_INIT;
    uint8_t csr_output_buf_imm[MAX_CSR_SIZE] = { 0 };
    size_t csr_output_len = 0U;
    bool generate_new_key = false;

    if (!ctx) {
        LOG(LOG_ERROR, "Invalid context for CSR generation provided!\r\n");
        psa_status = PSA_ERROR_INVALID_ARGUMENT;
        goto exit;
    }
    key_id = (psa_key_id_t)ctx->key_id;
    generate_new_key = (ctx->device_operation == CSR_GEN_DEVICEOP_NEWKEY) ? true : false;

    psa_status = generate_key(&key_attr, &key_id, generate_new_key);
    if (psa_status != PSA_SUCCESS && psa_status != PSA_ERROR_ALREADY_EXISTS) {
        LOG(LOG_ERROR, "PSA key generation failed!\r\n");
        goto exit;
    }

    psa_status = generate_csr(key_id, ctx->encoding, csr_output_buf_imm, sizeof(csr_output_buf_imm),
                              &csr_output_len);
    if (psa_status != PSA_SUCCESS) {
        LOG(LOG_ERROR, "CSR generation failed!\r\n");
        goto exit;
    }
    LOG(LOG_DEBUG, "CSR has been generated! Writing to memory now...\r\n");

    if (mem_write(ctx->destination_addr, csr_output_buf_imm, csr_output_len) !=
        kStatus_CSR_MEM_SUCCESS) {
        LOG(LOG_ERROR, "Writing generated CSR to memory failed!\r\n");
        psa_status = PSA_ERROR_STORAGE_FAILURE;
        goto exit;
    }

    /* DER output is binary; skip the text print to avoid garbled UART output. */
    if (ctx->encoding != CSR_GEN_ENCODING_DER) {
        LOG_CHAR_BUFFER(LOG_DEBUG, csr_output_buf_imm, csr_output_len, "Generated CSR:");
    }

exit:
    LOG(LOG_TRACE, "Returning to main function from generate_cert_sign_req subroutine.\r\n");
    return psa_status;
}

int main(void)
{
    platform_status_t plat_init_status = kStatus_PLATFORM_INIT_FAILED;
    os_status_t os_init_status = kStatus_OS_INIT_FAILED;
    csr_gen_context_t csr_gen_ctx = CSR_GEN_CONTEXT_INIT;
    cert_storage_context_t cert_storage_ctx = CERT_STORAGE_CONTEXT_INIT;
    csr_integrity_verifier_t integrity_status = kStatus_CSR_INT_VERIFY_FAILED;
    integrity_algorithms_t integrity_alg = INIT;
    uint32_t spsdk_status = SPSDK_STATUS_CODE_INIT;
    size_t data_verify_size = 0U;
    const uint8_t *expected_crc = NULL;

    plat_init_status = platform_init();
    if (plat_init_status != kStatus_PLATFORM_INIT_SUCCESS) {
        LOG(LOG_ERROR, "Platform initialization failed!\r\n");
        spsdk_status = (uint32_t)plat_init_status;
        goto exit;
    }

    os_init_status = os_init();
    if (os_init_status != kStatus_OS_INIT_SUCCESS) {
        LOG(LOG_ERROR, "OS initialization failed!\r\n");
        spsdk_status = (uint32_t)os_init_status;
        goto exit;
    }

    LOG(LOG_INFO,
        "########### EdgeLock2GO Certificate Signing Request Application ###########\r\n");

    psa_status_t psa_status = psa_crypto_init();
    if (psa_status != PSA_SUCCESS) {
        LOG(LOG_ERROR, "Initialization of crypto HW failed!\r\n");
        spsdk_status = (uint32_t)psa_status;
        goto exit;
    }

    size_t integrity_covered_len = 0U;
    csr_parser_status_t tlv_status =
        parse_buf_and_fill_context(&csr_gen_ctx, &cert_storage_ctx, el2go_csr_conf_data,
                                   (size_t)el2go_csr_conf_data_size, &integrity_covered_len);
    if (tlv_status != kStatus_CSR_SUCCESS) {
        LOG(LOG_ERROR, "Failed to parse configuration block data!\r\n");
        spsdk_status = (uint32_t)tlv_status;
        goto exit;
    }

    data_verify_size = integrity_covered_len;
    expected_crc = csr_gen_ctx.magic ? csr_gen_ctx.integrity_value :
                                       cert_storage_ctx.integrity_value;
    integrity_alg = csr_gen_ctx.magic ? csr_gen_ctx.integrity_algorithm :
                                        cert_storage_ctx.integrity_algorithm;

    integrity_status =
        verify_integrity(el2go_csr_conf_data, data_verify_size, expected_crc, integrity_alg);
    if (integrity_status != kStatus_CSR_INT_VERIFY_SUCCESS) {
        LOG(LOG_ERROR, "Configuration data integrity verification failed!\r\n");
        spsdk_status = (uint32_t)integrity_status;
        goto exit;
    }

    if (csr_gen_ctx.magic) {
        psa_status = generate_cert_sign_req(&csr_gen_ctx);
        if (psa_status != PSA_SUCCESS) {
            spsdk_status = (uint32_t)psa_status;
            goto exit;
        }
        LOG(LOG_INFO, "CSR generation completed successfully!\r\n");
    } else {
        psa_status = verify_recv_x509_cert(&cert_storage_ctx);
        if (psa_status != PSA_SUCCESS) {
            spsdk_status = (uint32_t)psa_status;
            goto exit;
        }
        LOG(LOG_INFO, "Certificate verification and storage completed successfully!\r\n");
    }
    spsdk_status = SPSDK_STATUS_CODE_SUCCESS;
exit:

    /* Before writing the status code to memory, read  the existing value to check if it needs updating */
    /* to not perform unnecessary flash writes. */
    LOG(LOG_DEBUG, "Returning status code of operation\r\n");

    uint32_t existing_status = 0U;
    if (mem_read(((uint32_t)el2go_spsdk_status), (uint8_t *)&existing_status,
                 sizeof(existing_status)) == kStatus_CSR_MEM_SUCCESS) {
        if (existing_status != spsdk_status) {
            if (mem_write(((uint32_t)el2go_spsdk_status), (const uint8_t *)&spsdk_status,
                          sizeof(spsdk_status)) != kStatus_CSR_MEM_SUCCESS) {
                LOG(LOG_TRACE, "Writing status code to memory failed!\r\n");
            }
        } else {
            LOG(LOG_DEBUG, "Status code already written to memory, skipping flash write.\r\n");
        }
    } else {
        LOG(LOG_ERROR, "Reading existing status code from memory failed!\r\n");
    }

    LOG(LOG_INFO, "########### EdgeLock2GO Certificate Signing Request App. EXIT ###########\r\n");
    return (int)(spsdk_status == SPSDK_STATUS_CODE_SUCCESS);
}
