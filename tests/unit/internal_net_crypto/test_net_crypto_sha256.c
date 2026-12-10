/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Unit tests for the incremental SHA-256 API of net_crypto (net_crypto_sha256_start/update/
 * finish/abort). Kept apart from the connection tests so they run without a server.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "net_crypto.h"

#include "test_framework.h"
#include "test_suites.h"

/* Hash msg with the incremental API, fed in pieces of at most step bytes. */
static bool sha256_incremental(const uint8_t *msg, size_t len, size_t step, uint8_t *hash_out)
{
    net_crypto_sha256_ctx_t *ctx = NULL;
    size_t off = 0U;

    if (net_crypto_sha256_start(&ctx) != EL2GO_STATUS_SUCCESS || ctx == NULL) {
        return false;
    }
    while (off < len) {
        size_t n = (len - off < step) ? (len - off) : step;

        if (net_crypto_sha256_update(ctx, &msg[off], n) != EL2GO_STATUS_SUCCESS) {
            net_crypto_sha256_abort(&ctx);
            return false;
        }
        off += n;
    }
    return (net_crypto_sha256_finish(&ctx, hash_out) == EL2GO_STATUS_SUCCESS) && (ctx == NULL);
}

/* Known-answer vectors from FIPS 180-2 (empty, "abc", 448-bit message), fed in one piece and
 * byte by byte. */
static bool test_net_crypto_sha256_incremental_kat(void *params)
{
    static const char msg_448[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    static const uint8_t hash_empty[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4,
        0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b,
        0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    };
    static const uint8_t hash_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
        0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
        0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    static const uint8_t hash_448[32] = {
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26,
        0x93, 0x0c, 0x3e, 0x60, 0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff,
        0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
    };
    uint8_t hash[32] = { 0 };

    (void)params;

    TEST_ASSERT(sha256_incremental((const uint8_t *)"", 0U, 1U, hash));
    TEST_ASSERT_MEMORY_EQUAL(hash_empty, hash, sizeof(hash));

    TEST_ASSERT(sha256_incremental((const uint8_t *)"abc", 3U, 3U, hash));
    TEST_ASSERT_MEMORY_EQUAL(hash_abc, hash, sizeof(hash));
    TEST_ASSERT(sha256_incremental((const uint8_t *)"abc", 3U, 1U, hash));
    TEST_ASSERT_MEMORY_EQUAL(hash_abc, hash, sizeof(hash));

    TEST_ASSERT(sha256_incremental((const uint8_t *)msg_448, sizeof(msg_448) - 1U,
                                   sizeof(msg_448) - 1U, hash));
    TEST_ASSERT_MEMORY_EQUAL(hash_448, hash, sizeof(hash));
    TEST_ASSERT(sha256_incremental((const uint8_t *)msg_448, sizeof(msg_448) - 1U, 1U, hash));
    TEST_ASSERT_MEMORY_EQUAL(hash_448, hash, sizeof(hash));

    return true;
}

/* Any split of the input gives the same digest as the one-shot net_crypto_sha256(), including
 * pieces around the 64-byte SHA-256 block size and empty updates. */
static bool test_net_crypto_sha256_incremental_split(void *params)
{
    static const size_t steps[] = { 1U, 63U, 64U, 65U, 333U, 1000U, 4096U };
    static uint8_t msg[3000];
    uint8_t expected[32] = { 0 };
    uint8_t hash[32] = { 0 };
    net_crypto_sha256_ctx_t *ctx = NULL;

    (void)params;

    for (size_t i = 0U; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)((i * 31U) ^ (i >> 3));
    }
    TEST_ASSERT_EQUAL(EL2GO_STATUS_SUCCESS, net_crypto_sha256(msg, sizeof(msg), expected));

    for (size_t i = 0U; i < (sizeof(steps) / sizeof(steps[0])); i++) {
        (void)memset(hash, 0, sizeof(hash));
        TEST_ASSERT(sha256_incremental(msg, sizeof(msg), steps[i], hash));
        TEST_ASSERT_MEMORY_EQUAL(expected, hash, sizeof(hash));
    }

    /* Empty updates in between change nothing. */
    TEST_ASSERT_EQUAL(EL2GO_STATUS_SUCCESS, net_crypto_sha256_start(&ctx));
    TEST_ASSERT_EQUAL(EL2GO_STATUS_SUCCESS, net_crypto_sha256_update(ctx, NULL, 0U));
    TEST_ASSERT_EQUAL(EL2GO_STATUS_SUCCESS, net_crypto_sha256_update(ctx, msg, 1000U));
    TEST_ASSERT_EQUAL(EL2GO_STATUS_SUCCESS, net_crypto_sha256_update(ctx, msg, 0U));
    TEST_ASSERT_EQUAL(EL2GO_STATUS_SUCCESS,
                      net_crypto_sha256_update(ctx, &msg[1000], sizeof(msg) - 1000U));
    TEST_ASSERT_EQUAL(EL2GO_STATUS_SUCCESS, net_crypto_sha256_finish(&ctx, hash));
    TEST_ASSERT_NULL(ctx);
    TEST_ASSERT_MEMORY_EQUAL(expected, hash, sizeof(hash));

    return true;
}

/* Parameter checks; finish with a NULL output keeps the operation, abort is NULL-safe. */
static bool test_net_crypto_sha256_incremental_params(void *params)
{
    net_crypto_sha256_ctx_t *ctx = NULL;
    uint8_t hash[32] = { 0 };
    uint8_t byte = 0x61U;

    (void)params;

    TEST_ASSERT_EQUAL(EL2GO_STATUS_INVALID_PARAMETER, net_crypto_sha256_start(NULL));
    TEST_ASSERT_EQUAL(EL2GO_STATUS_INVALID_PARAMETER, net_crypto_sha256_update(NULL, &byte, 1U));
    TEST_ASSERT_EQUAL(EL2GO_STATUS_INVALID_PARAMETER, net_crypto_sha256_finish(NULL, hash));
    TEST_ASSERT_EQUAL(EL2GO_STATUS_INVALID_PARAMETER, net_crypto_sha256_finish(&ctx, hash));
    net_crypto_sha256_abort(NULL);
    net_crypto_sha256_abort(&ctx);
    TEST_ASSERT_NULL(ctx);

    TEST_ASSERT_EQUAL(EL2GO_STATUS_SUCCESS, net_crypto_sha256_start(&ctx));
    TEST_ASSERT_NOT_NULL(ctx);
    TEST_ASSERT_EQUAL(EL2GO_STATUS_INVALID_PARAMETER, net_crypto_sha256_update(ctx, NULL, 1U));
    TEST_ASSERT_EQUAL(EL2GO_STATUS_INVALID_PARAMETER, net_crypto_sha256_finish(&ctx, NULL));
    TEST_ASSERT_NOT_NULL(ctx);
    TEST_ASSERT_EQUAL(EL2GO_STATUS_SUCCESS, net_crypto_sha256_update(ctx, &byte, 1U));
    net_crypto_sha256_abort(&ctx);
    TEST_ASSERT_NULL(ctx);

    return true;
}

void register_net_crypto_sha256_tests(void)
{
    TEST_REGISTER(test_net_crypto_sha256_incremental_kat);
    TEST_REGISTER(test_net_crypto_sha256_incremental_split);
    TEST_REGISTER(test_net_crypto_sha256_incremental_params);
}
