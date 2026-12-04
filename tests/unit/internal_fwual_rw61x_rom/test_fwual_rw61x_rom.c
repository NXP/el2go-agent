/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * White-box unit tests for the FWUAL RW61x ROM dual-image backend, run against the RAM-backed
 * ROM fake (tests/unit/mock/rw61x_rom_fake.h) and the NVS fakes of the FWUAL unit wrapper.
 * Test IDs: OTA_UT_FWR_<group>.<n>.
 */

#include <string.h>

#include <psa/crypto.h>

#include "fwual/fwual.h"
#include "rw61x_rom_fake.h"
#include "test_framework.h"
#include "test_suites.h"

#define IMG_OFF RW61X_ROM_FAKE_DEFAULT_IMAGE_OFFSET
#define HDR RW61X_ROM_IMAGE_HEADER_SIZE
#define CAPACITY (IMG_OFF - HDR)
#define BODY_LEN 0x2400UL /* MBI-like test image, not a multiple of the page size + 0x1000 */
#define CHUNK 1000UL
#define MBI_PLAIN 0x0UL
#define MBI_SIGNED_XIP 0x4UL
#define MBI_CRC_XIP 0x5UL

/* Weak default so the suite links before the backend exists; the backend overrides it. */
__attribute__((weak)) void fwual_rw61x_rom_test_reset(void)
{
}

static uint8_t s_image[BODY_LEN];
static uint8_t s_sb3[RW61X_ROM_FAKE_SB3_HEADER_SIZE + BODY_LEN];
static uint8_t s_hash[32U];

/* ---- helpers ---- */

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* Build an MBI-like image: length at +0x20, type at +0x24, deterministic body. */
static void build_image(uint32_t type)
{
    for (uint32_t i = 0U; i < BODY_LEN; i++) {
        s_image[i] = (uint8_t)((i * 13U) ^ 0x5AU);
    }
    put_le32(&s_image[0x20U], BODY_LEN);
    put_le32(&s_image[0x24U], type);
}

static bool sha256(const uint8_t *data, size_t len, uint8_t *out)
{
    size_t olen = 0U;

    (void)psa_crypto_init();
    return (psa_hash_compute(PSA_ALG_SHA_256, data, len, out, 32U, &olen) == PSA_SUCCESS) &&
           (olen == 32U);
}

static fwual_image_desc_t make_desc(uint64_t size, const uint8_t *hash)
{
    fwual_image_desc_t d = { 0 };

    d.image_id = 0U;
    d.size = size;
    d.version = 0x00010000U;
    d.update_type = FWUAL_UPDATE_FULL;
    d.hash_algo = "sha256";
    d.expected_hash = hash;
    d.hash_len = 32U;
    return d;
}

/* Fresh device: dual boot at IMG_OFF, image 0 running with a valid CRC image of version v0. */
static void fresh_device(uint16_t v0)
{
    rw61x_rom_fake_reset(IMG_OFF);
    rw61x_rom_fake_seed_image(0U, rw61x_rom_fake_encode_version(v0), MBI_CRC_XIP, 0x800U);
    fwual_rw61x_rom_test_reset();
}

/* Reset as the device would: ROM boot selection, then FWUAL starts again. */
static fwual_result_t reboot(void)
{
    (void)rw61x_rom_fake_boot();
    fwual_rw61x_rom_test_reset();
    return fwual_init();
}

static fwual_result_t write_all(fwual_session_t *s, const uint8_t *data, uint32_t len,
                                uint32_t chunk)
{
    fwual_result_t r = FWUAL_OK;

    for (uint32_t off = 0U; (off < len) && (r == FWUAL_OK); off += chunk) {
        uint32_t n = ((len - off) < chunk) ? (len - off) : chunk;
        r = fwual_write(s, 0U, off, &data[off], n);
    }
    return r;
}

/* Run a full MBI update session up to (and including) activate. */
static fwual_result_t mbi_update(fwual_session_t **out, uint32_t type)
{
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    fwual_result_t r;

    build_image(type);
    if (!sha256(s_image, BODY_LEN, s_hash)) {
        return FWUAL_ERR_INTERNAL;
    }
    d = make_desc(BODY_LEN, s_hash);
    r = fwual_open_session(&s);
    r = (r == FWUAL_OK) ? fwual_prepare_image(s, &d) : r;
    r = (r == FWUAL_OK) ? write_all(s, s_image, BODY_LEN, CHUNK) : r;
    r = (r == FWUAL_OK) ? fwual_finalize_image(s, 0U) : r;
    r = (r == FWUAL_OK) ? fwual_verify_image(s, 0U) : r;
    r = (r == FWUAL_OK) ? fwual_commit_session(s) : r;
    r = (r == FWUAL_OK) ? fwual_activate() : r;
    if (out != NULL) {
        *out = s;
    }
    return r;
}

/* ---- group 0: self-tests of the ROM fake (must pass without the backend) ---- */

/* Programming needs erased bytes; a closed page cannot be programmed again. */
static bool test_fake_program_rules(void *params)
{
    bool test_status = true;
    uint8_t ff[4] = { 0xFFU, 0xFFU, 0xFFU, 0xFFU };
    uint8_t v[4] = { 1U, 2U, 3U, 4U };

    (void)params;
    rw61x_rom_fake_reset(IMG_OFF);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_OK, rw61x_rom_port_write(0x600U, ff, 4U), exit);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_OK, rw61x_rom_port_flush(), exit);
    /* Page 0x600 has been programmed (with 0xFF): a second programming is refused. */
    TEST_ASSERT_NOT_EQUAL_GOTO(RW61X_ROM_OK, rw61x_rom_port_write(0x600U, v, 4U), exit);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_OK, rw61x_rom_port_erase(0x0U, 0x1000U), exit);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_OK, rw61x_rom_port_write(0x600U, v, 4U), exit);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_ERR_PARAM, rw61x_rom_port_erase(0x100U, 0x1000U), exit);

exit:
    return test_status;
}

/* Contiguous writes into an open page are accepted (1000-byte chunks across pages). */
static bool test_fake_contiguous_writes(void *params)
{
    bool test_status = true;

    (void)params;
    rw61x_rom_fake_reset(IMG_OFF);
    build_image(MBI_CRC_XIP);
    for (uint32_t off = 0U; off < BODY_LEN; off += CHUNK) {
        uint32_t n = ((BODY_LEN - off) < CHUNK) ? (BODY_LEN - off) : CHUNK;
        TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_OK, rw61x_rom_port_write(HDR + off, &s_image[off], n),
                               exit);
    }
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_OK, rw61x_rom_port_flush(), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rw61x_rom_fake_flash(HDR), BODY_LEN, exit);

exit:
    return test_status;
}

/* Boot selection: higher valid version wins, programmed beats unprogrammed, corrupt falls back. */
static bool test_fake_boot_selection(void *params)
{
    bool test_status = true;

    (void)params;
    rw61x_rom_fake_reset(IMG_OFF);
    rw61x_rom_fake_seed_image(0U, RW61X_ROM_VERSION_UNPROGRAMMED, MBI_CRC_XIP, 0x100U);
    rw61x_rom_fake_seed_image(1U, RW61X_ROM_VERSION_UNPROGRAMMED, MBI_CRC_XIP, 0x100U);
    TEST_ASSERT_EQUAL_GOTO(0U, rw61x_rom_fake_boot(), exit);
    rw61x_rom_fake_seed_image(1U, rw61x_rom_fake_encode_version(1U), MBI_CRC_XIP, 0x100U);
    TEST_ASSERT_EQUAL_GOTO(1U, rw61x_rom_fake_boot(), exit);
    rw61x_rom_fake_seed_image(0U, rw61x_rom_fake_encode_version(2U), MBI_CRC_XIP, 0x100U);
    TEST_ASSERT_EQUAL_GOTO(0U, rw61x_rom_fake_boot(), exit);
    rw61x_rom_fake_corrupt_image(0U);
    TEST_ASSERT_EQUAL_GOTO(1U, rw61x_rom_fake_boot(), exit);
    rw61x_rom_fake_reset(0U); /* dual boot off */
    rw61x_rom_fake_seed_image(0U, rw61x_rom_fake_encode_version(1U), MBI_CRC_XIP, 0x100U);
    TEST_ASSERT_EQUAL_GOTO(0U, rw61x_rom_fake_boot(), exit);

exit:
    return test_status;
}

/* Fake SB3 loader: more data until complete, then the payload lands in the other image. */
static bool test_fake_sb3_loader(void *params)
{
    bool test_status = true;
    uint32_t len;
    rw61x_rom_status_t st = RW61X_ROM_ERR_INTERNAL;

    (void)params;
    rw61x_rom_fake_reset(IMG_OFF);
    rw61x_rom_fake_seed_image(0U, rw61x_rom_fake_encode_version(1U), MBI_CRC_XIP, 0x100U);
    build_image(MBI_SIGNED_XIP);
    len = rw61x_rom_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_OK, rw61x_rom_port_sb3_init(), exit);
    for (uint32_t off = 0U; off < len; off += CHUNK) {
        uint32_t n = ((len - off) < CHUNK) ? (len - off) : CHUNK;
        st = rw61x_rom_port_sb3_pump(&s_sb3[off], n);
        if ((off + n) < len) {
            TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_MORE_DATA, st, exit);
        }
    }
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_OK, st, exit);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_OK, rw61x_rom_port_sb3_finalize(), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rw61x_rom_fake_flash(IMG_OFF + HDR), BODY_LEN, exit);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_VERSION_UNPROGRAMMED, rw61x_rom_fake_version_word(1U), exit);

exit:
    return test_status;
}

/* ---- group 1: init and capabilities ---- */

/* Dual-image boot disabled (image offset 0): the backend refuses to work. */
static bool test_rom_init_dual_boot_disabled(void *params)
{
    bool test_status = true;

    (void)params;
    rw61x_rom_fake_reset(0U);
    fwual_rw61x_rom_test_reset();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_PLATFORM, fwual_init(), exit);

exit:
    return test_status;
}

/* ROM API initialization failure is reported as a platform error. */
static bool test_rom_init_port_failure(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    rw61x_rom_fake_fail_init();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_PLATFORM, fwual_init(), exit);

exit:
    return test_status;
}

/* Capabilities: sequential, no overlaps, no delta, byte alignment. */
static bool test_rom_caps(void *params)
{
    bool test_status = true;
    fwual_caps_t caps = { 0 };

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_get_caps(&caps), exit);
    TEST_ASSERT_GOTO(caps.requires_sequential_writes, exit);
    TEST_ASSERT_GOTO(caps.rejects_overlaps, exit);
    TEST_ASSERT_GOTO(!caps.supports_delta, exit);
    TEST_ASSERT_EQUAL_GOTO(1U, caps.write_alignment, exit);

exit:
    return test_status;
}

/* ---- group 2: prepare ---- */

/* An image larger than the image area minus the 4 KB header does not fit. */
static bool test_rom_prepare_no_space(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d = make_desc(CAPACITY + 1U, s_hash);

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_NO_SPACE, fwual_prepare_image(s, &d), exit);
    d.size = CAPACITY;
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Prepare erases the whole other image area (header included) and never the running image. */
static bool test_rom_prepare_erases_other_only(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d = make_desc(BODY_LEN, s_hash);
    static uint8_t running_before[IMG_OFF];

    (void)params;
    fresh_device(1U);
    (void)memset(rw61x_rom_fake_flash(IMG_OFF), 0x00, HDR + BODY_LEN); /* stale data */
    (void)memcpy(running_before, rw61x_rom_fake_flash(0U), IMG_OFF);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_GOTO(rw61x_rom_fake_is_erased(IMG_OFF, HDR + BODY_LEN), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(running_before, rw61x_rom_fake_flash(0U), IMG_OFF, exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* An erase failure during prepare is an I/O error. */
static bool test_rom_prepare_erase_failure(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d = make_desc(BODY_LEN, s_hash);

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    rw61x_rom_fake_fail_next_erase();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_IO, fwual_prepare_image(s, &d), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* ---- group 3: write / finalize (MBI mode) ---- */

/* Data lands at other image + 0x1000; FCB copied at finalize; version word untouched. */
static bool test_rom_write_finalize_layout(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rw61x_rom_fake_flash(IMG_OFF + HDR), BODY_LEN, exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(rw61x_rom_fake_flash(RW61X_ROM_FCB_OFFSET),
                                  rw61x_rom_fake_flash(IMG_OFF + RW61X_ROM_FCB_OFFSET),
                                  RW61X_ROM_FCB_SIZE, exit);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_VERSION_UNPROGRAMMED, rw61x_rom_fake_version_word(1U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Chunk sizes 1, 1000 and 4096 give the same flash content. */
static bool test_rom_write_chunk_sizes(void *params)
{
    bool test_status = true;
    static const uint32_t chunks[] = { 1U, 1000U, 4096U };

    (void)params;
    for (size_t i = 0U; i < (sizeof(chunks) / sizeof(chunks[0])); i++) {
        fwual_session_t *s = NULL;
        fwual_image_desc_t d;

        fresh_device(1U);
        build_image(MBI_CRC_XIP);
        TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
        d = make_desc(BODY_LEN, s_hash);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, chunks[i]), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
        TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rw61x_rom_fake_flash(IMG_OFF + HDR), BODY_LEN, exit);
        (void)fwual_close_session(s);
    }

exit:
    return test_status;
}

/* Out-of-order offsets, writes beyond the declared size and ROM write errors. */
static bool test_rom_write_errors(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_write(s, 0U, 100U, s_image, 10U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_PARAM, fwual_write(s, 0U, 0U, s_image, BODY_LEN + 1U),
                           exit);
    rw61x_rom_fake_fail_next_write();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_IO, fwual_write(s, 0U, 0U, s_image, CHUNK), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* ---- group 4: verify ---- */

/* Hash of the received data must match the expected hash. */
static bool test_rom_verify_hash_mismatch(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint8_t bad[32U];

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, bad), exit);
    bad[0] ^= 0x01U;
    d = make_desc(BODY_LEN, bad);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_CORRUPT, fwual_verify_image(s, 0U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Plain (type 0) images are rejected: the ROM does not check them before booting. */
static bool test_rom_verify_rejects_plain_image(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_PLAIN);
    TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, fwual_verify_image(s, 0U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* ---- group 5: activate and reboot ---- */

/* The version word is written only at activate: running + 1, encoded with its inverse. */
static bool test_rom_activate_writes_version_last(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(7U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(rw61x_rom_fake_encode_version(8U), rw61x_rom_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_REBOOT_REQUIRED, fwual_get_state(), exit);

exit:
    return test_status;
}

/* An unprogrammed running version word counts as version 0: the new image gets version 1. */
static bool test_rom_activate_from_unprogrammed(void *params)
{
    bool test_status = true;

    (void)params;
    rw61x_rom_fake_reset(IMG_OFF);
    rw61x_rom_fake_seed_image(0U, RW61X_ROM_VERSION_UNPROGRAMMED, MBI_CRC_XIP, 0x800U);
    fwual_rw61x_rom_test_reset();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(rw61x_rom_fake_encode_version(1U), rw61x_rom_fake_version_word(1U),
                           exit);

exit:
    return test_status;
}

/* After activate and reset the new image runs; init reports WAITING_CONFIRM; confirm -> ACTIVE. */
static bool test_rom_reboot_new_image_confirm(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rw61x_rom_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_WAITING_CONFIRM, fwual_get_state(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_confirm(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_ACTIVE, fwual_get_state(), exit);

exit:
    return test_status;
}

/* A corrupted new image is rejected by the ROM: the old image runs and init reports ROLLED_BACK. */
static bool test_rom_reboot_fallback_rolled_back(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    rw61x_rom_fake_corrupt_image(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rw61x_rom_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_ROLLED_BACK, fwual_get_state(), exit);

exit:
    return test_status;
}

/* Running from image 1, the update targets image 0 (physical offset 0). */
static bool test_rom_update_from_image1(void *params)
{
    bool test_status = true;

    (void)params;
    rw61x_rom_fake_reset(IMG_OFF);
    rw61x_rom_fake_seed_image(1U, rw61x_rom_fake_encode_version(4U), MBI_CRC_XIP, 0x800U);
    rw61x_rom_fake_set_running(1U);
    fwual_rw61x_rom_test_reset();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rw61x_rom_fake_flash(HDR), BODY_LEN, exit);
    TEST_ASSERT_EQUAL_GOTO(rw61x_rom_fake_encode_version(5U), rw61x_rom_fake_version_word(0U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rw61x_rom_port_running_image(), exit);

exit:
    return test_status;
}

/* ---- group 6: rollback (D-3) ---- */

/* Before activate: rollback cleans up and succeeds; the device keeps the running image. */
static bool test_rom_rollback_before_activate(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_rollback(), exit);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_VERSION_UNPROGRAMMED, rw61x_rom_fake_version_word(1U), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rw61x_rom_fake_boot(), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* New valid image running: rollback is not supported by the ROM dual-image boot. */
static bool test_rom_rollback_unsupported_when_new_runs(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_UNSUPPORTED, fwual_rollback(), exit);

exit:
    return test_status;
}

/* After a ROM fallback (old image running), rollback is bookkeeping only and succeeds. */
static bool test_rom_rollback_after_fallback(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    rw61x_rom_fake_corrupt_image(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_rollback(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_ROLLED_BACK, fwual_get_state(), exit);

exit:
    return test_status;
}

/* ---- group 7: power loss ---- */

/* Power cut in the middle of the write: the old image keeps running, a new session works. */
static bool test_rom_power_cut_mid_write(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    rw61x_rom_fake_power_cut_after(BODY_LEN / 2U);
    (void)write_all(s, s_image, BODY_LEN, CHUNK);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rw61x_rom_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_VERSION_UNPROGRAMMED, rw61x_rom_fake_version_word(1U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);

exit:
    return test_status;
}

/* ---- group 8: SB3 mode ---- */

/* An SB3 container is fed to the ROM loader; the version word is written by FWUAL at activate. */
static bool test_rom_sb3_happy_path(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;

    (void)params;
    fresh_device(2U);
    build_image(MBI_SIGNED_XIP);
    len = rw61x_rom_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
    d = make_desc(len, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_GOTO(rw61x_rom_fake_sb3_pump_calls() > 0U, exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rw61x_rom_fake_flash(IMG_OFF + HDR), BODY_LEN, exit);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_VERSION_UNPROGRAMMED, rw61x_rom_fake_version_word(1U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_commit_session(s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_activate(), exit);
    TEST_ASSERT_EQUAL_GOTO(rw61x_rom_fake_encode_version(3U), rw61x_rom_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rw61x_rom_port_running_image(), exit);

exit:
    return test_status;
}

/* SB3 container authentication failure is a verification error. */
static bool test_rom_sb3_signature_failure(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;
    fwual_result_t r;

    (void)params;
    fresh_device(2U);
    build_image(MBI_SIGNED_XIP);
    len = rw61x_rom_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    d = make_desc(len, s_hash);
    rw61x_rom_fake_sb3_set_mode(RW61X_ROM_FAKE_SB3_FAIL_SIGNATURE);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    r = write_all(s, s_sb3, len, CHUNK);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, r, exit);
    TEST_ASSERT_EQUAL_GOTO(RW61X_ROM_VERSION_UNPROGRAMMED, rw61x_rom_fake_version_word(1U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* ---- group 9: installed images ---- */

/* list_installed reports the version stored at activate for the running image. */
static bool test_rom_list_installed_after_update(void *params)
{
    bool test_status = true;
    fwual_installed_image_t list[2];
    size_t count = 2U;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_confirm(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_list_installed(list, &count), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, count, exit);
    TEST_ASSERT_EQUAL_GOTO(0x00010000U, list[0].version, exit);
    TEST_ASSERT_GOTO(list[0].confirmed, exit);

exit:
    return test_status;
}

void register_fwual_rw61x_rom_tests(void)
{
    TEST_REGISTER_ID("OTA_UT_FWR_0.1", test_fake_program_rules);
    TEST_REGISTER_ID("OTA_UT_FWR_0.2", test_fake_contiguous_writes);
    TEST_REGISTER_ID("OTA_UT_FWR_0.3", test_fake_boot_selection);
    TEST_REGISTER_ID("OTA_UT_FWR_0.4", test_fake_sb3_loader);

    TEST_REGISTER_ID("OTA_UT_FWR_1.1", test_rom_init_dual_boot_disabled);
    TEST_REGISTER_ID("OTA_UT_FWR_1.2", test_rom_init_port_failure);
    TEST_REGISTER_ID("OTA_UT_FWR_1.3", test_rom_caps);

    TEST_REGISTER_ID("OTA_UT_FWR_2.1", test_rom_prepare_no_space);
    TEST_REGISTER_ID("OTA_UT_FWR_2.2", test_rom_prepare_erases_other_only);
    TEST_REGISTER_ID("OTA_UT_FWR_2.3", test_rom_prepare_erase_failure);

    TEST_REGISTER_ID("OTA_UT_FWR_3.1", test_rom_write_finalize_layout);
    TEST_REGISTER_ID("OTA_UT_FWR_3.2", test_rom_write_chunk_sizes);
    TEST_REGISTER_ID("OTA_UT_FWR_3.3", test_rom_write_errors);

    TEST_REGISTER_ID("OTA_UT_FWR_4.1", test_rom_verify_hash_mismatch);
    TEST_REGISTER_ID("OTA_UT_FWR_4.2", test_rom_verify_rejects_plain_image);

    TEST_REGISTER_ID("OTA_UT_FWR_5.1", test_rom_activate_writes_version_last);
    TEST_REGISTER_ID("OTA_UT_FWR_5.2", test_rom_activate_from_unprogrammed);
    TEST_REGISTER_ID("OTA_UT_FWR_5.3", test_rom_reboot_new_image_confirm);
    TEST_REGISTER_ID("OTA_UT_FWR_5.4", test_rom_reboot_fallback_rolled_back);
    TEST_REGISTER_ID("OTA_UT_FWR_5.5", test_rom_update_from_image1);

    TEST_REGISTER_ID("OTA_UT_FWR_6.1", test_rom_rollback_before_activate);
    TEST_REGISTER_ID("OTA_UT_FWR_6.2", test_rom_rollback_unsupported_when_new_runs);
    TEST_REGISTER_ID("OTA_UT_FWR_6.3", test_rom_rollback_after_fallback);

    TEST_REGISTER_ID("OTA_UT_FWR_7.1", test_rom_power_cut_mid_write);

    TEST_REGISTER_ID("OTA_UT_FWR_8.1", test_rom_sb3_happy_path);
    TEST_REGISTER_ID("OTA_UT_FWR_8.2", test_rom_sb3_signature_failure);

    TEST_REGISTER_ID("OTA_UT_FWR_9.1", test_rom_list_installed_after_update);
}
