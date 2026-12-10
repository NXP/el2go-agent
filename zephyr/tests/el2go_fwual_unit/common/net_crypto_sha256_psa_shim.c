/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */

#include <stdlib.h>
#include <string.h>
#include <psa/crypto.h>
#include "net_crypto.h"

el2go_status_t net_crypto_sha256_stream(net_crypto_fetch_callback_t fetch_callback, void *context,
                                        uint8_t *hash_out)
{
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    psa_status_t status = PSA_ERROR_GENERIC_ERROR;
    uint8_t buffer[512] = { 0 };
    size_t bytes_read = 0;
    size_t hash_len = 0;

    if (fetch_callback == NULL || hash_out == NULL) {
        return EL2GO_STATUS_INVALID_PARAMETER;
    }

    status = psa_hash_setup(&op, PSA_ALG_SHA_256);
    if (status != PSA_SUCCESS) {
        return EL2GO_STATUS_FAILURE;
    }

    for (;;) {
        el2go_status_t fetch_status = EL2GO_STATUS_FAILURE;

        bytes_read = 0;
        fetch_status = fetch_callback(context, buffer, sizeof(buffer), &bytes_read);
        if (fetch_status != EL2GO_STATUS_SUCCESS) {
            (void)psa_hash_abort(&op);
            return EL2GO_STATUS_FAILURE;
        }
        if (bytes_read == 0U) {
            break;
        }

        status = psa_hash_update(&op, buffer, bytes_read);
        if (status != PSA_SUCCESS) {
            (void)psa_hash_abort(&op);
            return EL2GO_STATUS_FAILURE;
        }
    }

    status = psa_hash_finish(&op, hash_out, 32U, &hash_len);
    if (status != PSA_SUCCESS || hash_len != 32U) {
        return EL2GO_STATUS_FAILURE;
    }

    return EL2GO_STATUS_SUCCESS;
}

/* Incremental SHA-256 on PSA, same contract as the net_crypto implementation. */
struct net_crypto_sha256_ctx {
    psa_hash_operation_t hash;
};

el2go_status_t net_crypto_sha256_start(net_crypto_sha256_ctx_t **ctx)
{
    net_crypto_sha256_ctx_t *new_ctx = NULL;

    if (ctx == NULL) {
        return EL2GO_STATUS_INVALID_PARAMETER;
    }
    *ctx = NULL;
    new_ctx = calloc(1U, sizeof(*new_ctx));
    if (new_ctx == NULL) {
        return EL2GO_STATUS_ALLOCATION_ERROR;
    }
    new_ctx->hash = psa_hash_operation_init();
    if (psa_hash_setup(&new_ctx->hash, PSA_ALG_SHA_256) != PSA_SUCCESS) {
        free(new_ctx);
        return EL2GO_STATUS_NET_CRYPTO_SHA_ERROR;
    }
    *ctx = new_ctx;
    return EL2GO_STATUS_SUCCESS;
}

el2go_status_t net_crypto_sha256_update(net_crypto_sha256_ctx_t *ctx, const uint8_t *data,
                                        size_t data_len)
{
    if (ctx == NULL || (data == NULL && data_len != 0U)) {
        return EL2GO_STATUS_INVALID_PARAMETER;
    }
    if (data_len == 0U) {
        return EL2GO_STATUS_SUCCESS;
    }
    return (psa_hash_update(&ctx->hash, data, data_len) == PSA_SUCCESS) ?
               EL2GO_STATUS_SUCCESS :
               EL2GO_STATUS_NET_CRYPTO_SHA_ERROR;
}

void net_crypto_sha256_abort(net_crypto_sha256_ctx_t **ctx)
{
    if (ctx == NULL || *ctx == NULL) {
        return;
    }
    (void)psa_hash_abort(&(*ctx)->hash);
    free(*ctx);
    *ctx = NULL;
}

el2go_status_t net_crypto_sha256_finish(net_crypto_sha256_ctx_t **ctx, uint8_t *hash_out)
{
    el2go_status_t status = EL2GO_STATUS_SUCCESS;
    size_t hash_len = 0U;

    if (ctx == NULL || *ctx == NULL || hash_out == NULL) {
        return EL2GO_STATUS_INVALID_PARAMETER;
    }
    if (psa_hash_finish(&(*ctx)->hash, hash_out, 32U, &hash_len) != PSA_SUCCESS ||
        hash_len != 32U) {
        status = EL2GO_STATUS_NET_CRYPTO_SHA_ERROR;
    }
    net_crypto_sha256_abort(ctx);
    return status;
}

int net_crypto_ct_memcmp(const void *a, const void *b, size_t len)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t diff = 0U;
    size_t i = 0U;

    if (a == NULL || b == NULL) {
        return -1;
    }

    for (i = 0U; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }

    return (int)diff;
}
