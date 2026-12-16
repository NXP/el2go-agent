/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * White-box unit tests for the FWUAL ROM dual-image boot backend, run against the RAM-backed
 * ROM fake (tests/unit/mock/rom_dualboot_fake.h) and the NVS fakes of the FWUAL unit wrapper.
 * Test IDs: OTA_UT_FWR_<group>.<n>.
 */

#include <string.h>

#include <psa/crypto.h>

#include "fwual/fwual.h"
#include "fwual_rom_dualboot_test.h"
#include "fwual_storage_mocks.h"
#include "rom_dualboot_fake.h"
#include "rom_dualboot_sb3_tag.h"
#include "test_framework.h"
#include "test_suites.h"

#define IMG_OFF ROM_DUALBOOT_FAKE_DEFAULT_IMAGE_OFFSET
#define LAYOUT (rom_dualboot_port_layout())
#define HDR (LAYOUT->header_size)
#define CAPACITY (IMG_OFF - HDR)
#define BODY_LEN 0x2400UL /* MBI-like test image, not a multiple of the page size + 0x1000 */
#define CHUNK 1000UL
#define MBI_PLAIN 0x0UL
#define MBI_SIGNED_XIP 0x4UL
#define MBI_CRC_XIP 0x5UL

static uint8_t s_image[BODY_LEN];
#define SB3_SETUP_MAX 8U
static uint8_t s_sb3[ROM_DUALBOOT_FAKE_SB3_SIZE(BODY_LEN, SB3_SETUP_MAX)];
static uint8_t s_hash[32U];

/* ---- helpers ---- */

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* Build an MBI-like image: length and type fields set, deterministic body. */
static void build_image(uint32_t type)
{
    for (uint32_t i = 0U; i < BODY_LEN; i++) {
        s_image[i] = (uint8_t)((i * 13U) ^ 0x5AU);
    }
    put_le32(&s_image[ROM_DUALBOOT_MBI_LENGTH_OFFSET], BODY_LEN);
    put_le32(&s_image[ROM_DUALBOOT_MBI_TYPE_OFFSET], type);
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

/* Blank device: erased flash with the given image offset, empty NVS, no armed faults. */
static void blank_device(uint32_t image_offset)
{
    rom_dualboot_fake_reset(image_offset);
    fwual_fake_reset();
}

/* Fresh device: dual boot at IMG_OFF, image 0 running with a valid CRC image of version v0. */
static void fresh_device(uint16_t v0)
{
    blank_device(IMG_OFF);
    rom_dualboot_fake_seed_image(0U, rom_dualboot_fake_encode_version(v0), MBI_CRC_XIP, 0x800U);
    fwual_rom_dualboot_test_reset();
}

/* Reset as the device would: ROM boot selection, then FWUAL starts again. */
static fwual_result_t reboot(void)
{
    (void)rom_dualboot_fake_boot();
    fwual_rom_dualboot_test_reset();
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

/* Run prepare .. commit of a full MBI update (no activate); the session stays open in *out. */
static fwual_result_t mbi_commit(fwual_session_t **out, uint32_t type)
{
    fwual_image_desc_t d;
    fwual_result_t r;

    build_image(type);
    if (!sha256(s_image, BODY_LEN, s_hash)) {
        return FWUAL_ERR_INTERNAL;
    }
    d = make_desc(BODY_LEN, s_hash);
    r = fwual_open_session(out);
    r = (r == FWUAL_OK) ? fwual_prepare_image(*out, &d) : r;
    r = (r == FWUAL_OK) ? write_all(*out, s_image, BODY_LEN, CHUNK) : r;
    r = (r == FWUAL_OK) ? fwual_finalize_image(*out, 0U) : r;
    r = (r == FWUAL_OK) ? fwual_verify_image(*out, 0U) : r;
    r = (r == FWUAL_OK) ? fwual_commit_session(*out) : r;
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
    rom_dualboot_fake_reset(IMG_OFF);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_write(0x600U, ff, 4U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_flush(), exit);
    /* Page 0x600 has been programmed (with 0xFF): a second programming is refused. */
    TEST_ASSERT_NOT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_write(0x600U, v, 4U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_erase(0x0U, 0x1000U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_write(0x600U, v, 4U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_PARAM, rom_dualboot_port_erase(0x100U, 0x1000U), exit);

exit:
    return test_status;
}

/* Contiguous writes into an open page are accepted (1000-byte chunks across pages). */
static bool test_fake_contiguous_writes(void *params)
{
    bool test_status = true;

    (void)params;
    rom_dualboot_fake_reset(IMG_OFF);
    build_image(MBI_CRC_XIP);
    for (uint32_t off = 0U; off < BODY_LEN; off += CHUNK) {
        uint32_t n = ((BODY_LEN - off) < CHUNK) ? (BODY_LEN - off) : CHUNK;
        TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK,
                               rom_dualboot_port_write(HDR + off, &s_image[off], n), exit);
    }
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_flush(), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rom_dualboot_fake_flash(HDR), BODY_LEN, exit);

exit:
    return test_status;
}

/* Boot selection: higher valid version wins, programmed beats unprogrammed, corrupt falls back. */
static bool test_fake_boot_selection(void *params)
{
    bool test_status = true;

    (void)params;
    rom_dualboot_fake_reset(IMG_OFF);
    rom_dualboot_fake_seed_image(0U, ROM_DUALBOOT_VERSION_UNPROGRAMMED, MBI_CRC_XIP, 0x100U);
    rom_dualboot_fake_seed_image(1U, ROM_DUALBOOT_VERSION_UNPROGRAMMED, MBI_CRC_XIP, 0x100U);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_boot(), exit);
    rom_dualboot_fake_seed_image(1U, rom_dualboot_fake_encode_version(1U), MBI_CRC_XIP, 0x100U);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_fake_boot(), exit);
    rom_dualboot_fake_seed_image(0U, rom_dualboot_fake_encode_version(2U), MBI_CRC_XIP, 0x100U);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_boot(), exit);
    rom_dualboot_fake_corrupt_image(0U);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_fake_boot(), exit);
    rom_dualboot_fake_reset(0U); /* dual boot off */
    rom_dualboot_fake_seed_image(0U, rom_dualboot_fake_encode_version(1U), MBI_CRC_XIP, 0x100U);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_boot(), exit);

exit:
    return test_status;
}

/* Fake SB3 loader: more data until complete, then the payload lands in the other image. */
static bool test_fake_sb3_loader(void *params)
{
    bool test_status = true;
    uint32_t len;
    rom_dualboot_status_t st = ROM_DUALBOOT_ERR_INTERNAL;

    (void)params;
    rom_dualboot_fake_reset(IMG_OFF);
    rom_dualboot_fake_seed_image(0U, rom_dualboot_fake_encode_version(1U), MBI_CRC_XIP, 0x100U);
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_sb3_init(), exit);
    for (uint32_t off = 0U; off < len; off += CHUNK) {
        uint32_t n = ((len - off) < CHUNK) ? (len - off) : CHUNK;
        st = rom_dualboot_port_sb3_pump(&s_sb3[off], n);
        if ((off + n) < len) {
            TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_MORE_DATA, st, exit);
        }
    }
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, st, exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_sb3_finalize(), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rom_dualboot_fake_flash(IMG_OFF + HDR), BODY_LEN, exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);

exit:
    return test_status;
}

/* A different image area layout is accepted, an inconsistent one refused; reset restores RW61x. */
static bool test_fake_layout(void *params)
{
    bool test_status = true;
    const rom_dualboot_layout_t other = {
        .header_size = 0x2000U, .fcb_offset = 0x100U, .fcb_size = 0x300U, .version_offset = 0x1800U
    };
    rom_dualboot_layout_t bad = other;

    (void)params;
    rom_dualboot_fake_reset(IMG_OFF);
    TEST_ASSERT_EQUAL_GOTO(0x1000U, LAYOUT->header_size, exit);
    TEST_ASSERT_GOTO(rom_dualboot_fake_set_layout(&other), exit);
    TEST_ASSERT_EQUAL_GOTO(0x1800U, LAYOUT->version_offset, exit);
    rom_dualboot_fake_seed_image(0U, rom_dualboot_fake_encode_version(3U), MBI_CRC_XIP, 0x100U);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(3U), rom_dualboot_fake_version_word(0U),
                           exit);
    bad.version_offset = 0x2000U; /* outside the header */
    TEST_ASSERT_GOTO(!rom_dualboot_fake_set_layout(&bad), exit);
    rom_dualboot_fake_reset(IMG_OFF);
    TEST_ASSERT_EQUAL_GOTO(0x600U, LAYOUT->version_offset, exit);

exit:
    rom_dualboot_fake_reset(IMG_OFF);
    return test_status;
}

/* Every fault knob fails exactly the next (or n-th) call once and then disarms itself; a power
 * cut stops programming after exactly N bytes until the next boot; the SB3 failure modes report
 * their status; reset clears armed knobs. The backend fault tests rely on this behaviour. */
static bool test_fake_fault_knobs(void *params)
{
    bool test_status = true;
    const uint8_t data[8] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U };
    uint8_t rd[8] = { 0U };
    uint32_t len = 0U;

    (void)params;
    rom_dualboot_fake_reset(IMG_OFF);

    /* erase: next call, then n-th call */
    rom_dualboot_fake_fail_next_erase();
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_IO, rom_dualboot_port_erase(IMG_OFF, 0x1000U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_erase(IMG_OFF, 0x1000U), exit);
    rom_dualboot_fake_fail_nth_erase(2U);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_erase(IMG_OFF, 0x1000U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_IO, rom_dualboot_port_erase(IMG_OFF, 0x1000U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_erase(IMG_OFF, 0x1000U), exit);

    /* write: the failing call programs nothing */
    rom_dualboot_fake_fail_next_write();
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_IO,
                           rom_dualboot_port_write(IMG_OFF, data, sizeof(data)), exit);
    TEST_ASSERT_GOTO(rom_dualboot_fake_is_erased(IMG_OFF, sizeof(data)), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_write(IMG_OFF, data, sizeof(data)),
                           exit);

    /* flush and read */
    rom_dualboot_fake_fail_next_flush();
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_IO, rom_dualboot_port_flush(), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_flush(), exit);
    rom_dualboot_fake_fail_next_read();
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_IO, rom_dualboot_port_read(IMG_OFF, rd, sizeof(rd)),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_read(IMG_OFF, rd, sizeof(rd)), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(data, rd, sizeof(data), exit);

    /* init */
    rom_dualboot_fake_fail_init();
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_INTERNAL, rom_dualboot_port_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_init(), exit);

    /* power cut after 3 bytes: exactly 3 bytes land, then nothing works until boot */
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_erase(IMG_OFF, 0x1000U), exit);
    rom_dualboot_fake_power_cut_after(3U);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_IO,
                           rom_dualboot_port_write(IMG_OFF, data, sizeof(data)), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(data, rom_dualboot_fake_flash(IMG_OFF), 3U, exit);
    TEST_ASSERT_GOTO(rom_dualboot_fake_is_erased(IMG_OFF + 3U, sizeof(data) - 3U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_IO, rom_dualboot_port_erase(IMG_OFF, 0x1000U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_IO, rom_dualboot_port_flush(), exit);
    (void)rom_dualboot_fake_boot();
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_erase(IMG_OFF, 0x1000U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_write(IMG_OFF, data, sizeof(data)),
                           exit);

    /* SB3 failure modes; reset restores the passing loader */
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    TEST_ASSERT_GOTO(len > 0U, exit);
    rom_dualboot_fake_sb3_set_mode(ROM_DUALBOOT_FAKE_SB3_FAIL_SIGNATURE);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_sb3_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_SIGNATURE, rom_dualboot_port_sb3_pump(s_sb3, len),
                           exit);
    rom_dualboot_fake_sb3_set_mode(ROM_DUALBOOT_FAKE_SB3_FAIL_ROLLBACK);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_sb3_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_ERR_ROLLBACK, rom_dualboot_port_sb3_pump(s_sb3, len), exit);

    /* reset disarms every knob */
    rom_dualboot_fake_fail_next_erase();
    rom_dualboot_fake_fail_next_write();
    rom_dualboot_fake_fail_nth_erase(1U);
    rom_dualboot_fake_power_cut_after(0U);
    rom_dualboot_fake_reset(IMG_OFF);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_erase(IMG_OFF, 0x1000U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_write(IMG_OFF, data, sizeof(data)),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_sb3_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_OK, rom_dualboot_port_sb3_pump(s_sb3, len), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rom_dualboot_fake_flash(IMG_OFF + HDR), BODY_LEN, exit);

exit:
    rom_dualboot_fake_reset(IMG_OFF);
    return test_status;
}

/* ---- group 1: init and capabilities ---- */

/* Dual-image boot disabled (image offset 0): the backend refuses to work. */
static bool test_rom_init_dual_boot_disabled(void *params)
{
    bool test_status = true;

    (void)params;
    blank_device(0U);
    fwual_rom_dualboot_test_reset();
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
    rom_dualboot_fake_fail_init();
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

/* Prepare erases the header and the image space of the other area, never the running image. */
static bool test_rom_prepare_erases_other_only(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d = make_desc(BODY_LEN, s_hash);
    static uint8_t running_before[IMG_OFF];

    (void)params;
    fresh_device(1U);
    (void)memset(rom_dualboot_fake_flash(IMG_OFF), 0x00, HDR + BODY_LEN); /* stale data */
    (void)memcpy(running_before, rom_dualboot_fake_flash(0U), IMG_OFF);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_GOTO(rom_dualboot_fake_is_erased(IMG_OFF, HDR + BODY_LEN), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(running_before, rom_dualboot_fake_flash(0U), IMG_OFF, exit);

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
    rom_dualboot_fake_fail_next_erase();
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
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rom_dualboot_fake_flash(IMG_OFF + HDR), BODY_LEN, exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(rom_dualboot_fake_flash(LAYOUT->fcb_offset),
                                  rom_dualboot_fake_flash(IMG_OFF + LAYOUT->fcb_offset),
                                  LAYOUT->fcb_size, exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);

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
        TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rom_dualboot_fake_flash(IMG_OFF + HDR), BODY_LEN,
                                      exit);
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
    rom_dualboot_fake_fail_next_write();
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
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(8U), rom_dualboot_fake_version_word(1U),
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
    blank_device(IMG_OFF);
    rom_dualboot_fake_seed_image(0U, ROM_DUALBOOT_VERSION_UNPROGRAMMED, MBI_CRC_XIP, 0x800U);
    fwual_rom_dualboot_test_reset();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(1U), rom_dualboot_fake_version_word(1U),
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
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_port_running_image(), exit);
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
    rom_dualboot_fake_corrupt_image(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_ROLLED_BACK, fwual_get_state(), exit);

exit:
    return test_status;
}

/* Running from image 1, the update targets image 0 (physical offset 0). */
static bool test_rom_update_from_image1(void *params)
{
    bool test_status = true;

    (void)params;
    blank_device(IMG_OFF);
    rom_dualboot_fake_seed_image(1U, rom_dualboot_fake_encode_version(4U), MBI_CRC_XIP, 0x800U);
    rom_dualboot_fake_set_running(1U);
    fwual_rom_dualboot_test_reset();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rom_dualboot_fake_flash(HDR), BODY_LEN, exit);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(5U), rom_dualboot_fake_version_word(0U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_port_running_image(), exit);

exit:
    return test_status;
}

/* ---- group 6: rollback ---- */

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
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_boot(), exit);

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
    rom_dualboot_fake_corrupt_image(1U);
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
    rom_dualboot_fake_power_cut_after(BODY_LEN / 2U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_IO, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);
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
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
    d = make_desc(len, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_GOTO(rom_dualboot_fake_sb3_pump_calls() > 0U, exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rom_dualboot_fake_flash(IMG_OFF + HDR), BODY_LEN, exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_commit_session(s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_activate(), exit);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(3U), rom_dualboot_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_port_running_image(), exit);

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
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    d = make_desc(len, s_hash);
    rom_dualboot_fake_sb3_set_mode(ROM_DUALBOOT_FAKE_SB3_FAIL_SIGNATURE);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    r = write_all(s, s_sb3, len, CHUNK);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, r, exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);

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

/* The update target is the area that is not running, before and after each hop. */
static bool test_rom_update_target_follows_running(void *params)
{
    bool test_status = true;
    uint32_t target = 0xFFU;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_get_update_target(&target), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_PARAM, fwual_get_update_target(NULL), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_get_update_target(&target), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, target, exit);

    /* Image 0 -> 1: the next update goes to image 0. */
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_get_update_target(&target), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, target, exit); /* armed, not rebooted: still image 0 running */
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_confirm(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_get_update_target(&target), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, target, exit);

    /* Image 1 -> 0: the next update goes to image 1 again. */
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_confirm(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_get_update_target(&target), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, target, exit);

exit:
    return test_status;
}

/* ---- group 10: session and state handling ---- */

/* Open session, prepare and stop at the requested step; returns the session. */
static fwual_result_t open_prepared(fwual_session_t **s, fwual_image_desc_t *d)
{
    fwual_result_t r = fwual_init();

    r = (r == FWUAL_OK) ? fwual_open_session(s) : r;
    return (r == FWUAL_OK) ? fwual_prepare_image(*s, d) : r;
}

/* Only image 0 exists: other image IDs are unsupported. */
static bool test_rom_prepare_unknown_image_id(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d = make_desc(BODY_LEN, s_hash);

    (void)params;
    fresh_device(1U);
    d.image_id = 1U;
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_UNSUPPORTED, fwual_prepare_image(s, &d), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Delta updates are not supported by the ROM dual-image boot. */
static bool test_rom_prepare_delta_unsupported(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d = make_desc(BODY_LEN, s_hash);

    (void)params;
    fresh_device(1U);
    d.update_type = FWUAL_UPDATE_DELTA;
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_UNSUPPORTED, fwual_prepare_image(s, &d), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Preparing the same image twice in one session is refused (as in the MCUboot backend). */
static bool test_rom_prepare_twice(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d = make_desc(BODY_LEN, s_hash);

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_PARAM, fwual_prepare_image(s, &d), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* A second session while one is open is busy; after close a new one can be opened. */
static bool test_rom_session_busy_and_reopen(void *params)
{
    bool test_status = true;
    fwual_session_t *s1 = NULL;
    fwual_session_t *s2 = NULL;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s1), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_BUSY, fwual_open_session(&s2), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_close_session(s1), exit);
    s1 = NULL;
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s2), exit);

exit:
    (void)fwual_close_session(s1);
    (void)fwual_close_session(s2);
    return test_status;
}

/* check_storage: fits for a prepared image within capacity; an unprepared image is refused. */
static bool test_rom_check_storage(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d = make_desc(BODY_LEN, s_hash);

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_check_storage(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_check_storage(s, 1U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Finalize before all bytes were written is refused. */
static bool test_rom_finalize_incomplete(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_write(s, 0U, 0U, s_image, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_finalize_image(s, 0U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* A flush failure at finalize (last buffered page not programmed) is an I/O error. */
static bool test_rom_finalize_flush_failure(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    rom_dualboot_fake_fail_next_flush();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_IO, fwual_finalize_image(s, 0U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Verify before finalize, commit before verify and activate before commit are refused. */
static bool test_rom_step_order_enforced(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_verify_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_commit_session(s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_activate(), exit);
    TEST_ASSERT_GOTO(!fwual_is_image_staged(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
    TEST_ASSERT_GOTO(fwual_is_image_staged(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_activate(), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Unsupported hash algorithm and wrong hash length are rejected at verify. */
static bool test_rom_verify_bad_hash_params(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    d = make_desc(BODY_LEN, s_hash);
    d.hash_algo = "sha1";
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_UNSUPPORTED, fwual_verify_image(s, 0U), exit);
    (void)fwual_close_session(s);
    s = NULL;

    fresh_device(1U);
    d = make_desc(BODY_LEN, s_hash);
    d.hash_len = 20U;
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_PARAM, fwual_verify_image(s, 0U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Signed images (type 0x4) are accepted like CRC images. */
static bool test_rom_verify_accepts_signed_image(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_SIGNED_XIP), exit);

exit:
    return test_status;
}

/* Cancelling a written image leaves the other image unbootable and a new prepare works. */
static bool test_rom_cancel_after_write(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_cancel_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_boot(), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Confirm is only valid in WAITING_CONFIRM; init is idempotent. */
static bool test_rom_confirm_wrong_state_and_init_idempotent(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_confirm(), exit);

exit:
    return test_status;
}

/* ---- group 11: activate ordering and power loss around the version word ---- */

/* NVS failure while persisting the expected version: activate fails and the version word is
 * not written, so the device keeps the running image. */
static bool test_rom_activate_persist_failure_no_version(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_commit_session(s), exit);
    fwual_fake_fail_next_nvs_write(true);
    TEST_ASSERT_NOT_EQUAL_GOTO(FWUAL_OK, fwual_activate(), exit);
    TEST_ASSERT_GOTO(!fwual_fake_fault_pending(), exit); /* the NVS write was really attempted */
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_boot(), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Power cut before the version word: old image boots, init reports ROLLED_BACK (expected
 * version persisted but not running). */
static bool test_rom_power_cut_before_version_write(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_commit_session(s), exit);
    rom_dualboot_fake_power_cut_after(0U);
    (void)fwual_activate();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_ROLLED_BACK, fwual_get_state(), exit);

exit:
    return test_status;
}

/* Torn version write (2 of 4 bytes programmed): invalid encoding, the old image keeps running,
 * the update is reported as rolled back and can be retried. */
static bool test_rom_torn_version_write(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_commit_session(s), exit);
    rom_dualboot_fake_power_cut_after(2U);
    (void)fwual_activate();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_ROLLED_BACK, fwual_get_state(), exit);
    /* the next update erases the torn word and succeeds */
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(2U), rom_dualboot_fake_version_word(1U),
                           exit);

exit:
    return test_status;
}

/* Erase failure during prepare: old image keeps running, after a reset a new update succeeds. */
static bool test_rom_erase_failure_then_retry(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    rom_dualboot_fake_fail_next_erase();
    {
        fwual_session_t *s = NULL;
        fwual_image_desc_t d = make_desc(BODY_LEN, s_hash);
        (void)open_prepared(&s, &d);
    }
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);

exit:
    return test_status;
}

/* Version 0xFFFF is the last valid ROM version: a further update is refused at prepare, before
 * anything is erased (the ROM version counter cannot grow). */
static bool test_rom_version_exhausted(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d = make_desc(BODY_LEN, s_hash);

    (void)params;
    fresh_device(0xFFFFU);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_UNSUPPORTED, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_erase_calls(), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Version 0xFFFE -> 0xFFFF is still a valid update. */
static bool test_rom_version_last_valid(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(0xFFFEU);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(0xFFFFU),
                           rom_dualboot_fake_version_word(1U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_port_running_image(), exit);

exit:
    return test_status;
}

/* Two consecutive updates ping-pong between the images with increasing versions. */
static bool test_rom_ping_pong_two_updates(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_confirm(), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(3U), rom_dualboot_fake_version_word(0U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_WAITING_CONFIRM, fwual_get_state(), exit);

exit:
    return test_status;
}

/* Unconfirmed image stays running after a further reset (the ROM has no test boot). */
static bool test_rom_unconfirmed_image_not_reverted(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_WAITING_CONFIRM, fwual_get_state(), exit);

exit:
    return test_status;
}

/* ---- group 12: more SB3 cases ---- */

/* SB3 container fed in 1-byte chunks (magic split across writes) still works. */
static bool test_rom_sb3_one_byte_chunks(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;

    (void)params;
    fresh_device(2U);
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, 0x300U);
    TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
    d = make_desc(len, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, 1U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* SB3 rollback-blocked status maps to a verification error. */
static bool test_rom_sb3_rollback_blocked(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;

    (void)params;
    fresh_device(2U);
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    d = make_desc(len, s_hash);
    rom_dualboot_fake_sb3_set_mode(ROM_DUALBOOT_FAKE_SB3_FAIL_ROLLBACK);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, write_all(s, s_sb3, len, CHUNK), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* SB3 stream hash mismatch at verify is a corruption error, version word stays erased. */
static bool test_rom_sb3_hash_mismatch(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;
    uint8_t bad[32U];

    (void)params;
    fresh_device(2U);
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    TEST_ASSERT_GOTO(sha256(s_sb3, len, bad), exit);
    bad[31] ^= 0x80U;
    d = make_desc(len, bad);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_CORRUPT, fwual_verify_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Bytes prepare erases for a package of size bytes: header + 1280 per started KB (IPED GCM worst
 * case, UM11865 11.3.1.1.3), rounded up to the sector size, at most the image area. */
static uint32_t expected_erase(uint32_t size)
{
    uint32_t len = HDR + (((size + 1023U) / 1024U) * 1280U);

    len = (len + ROM_DUALBOOT_FAKE_SECTOR_SIZE - 1U) & ~(ROM_DUALBOOT_FAKE_SECTOR_SIZE - 1U);
    return (len < IMG_OFF) ? len : IMG_OFF;
}

/* The package format is only known at the first write, so prepare erases for the largest case
 * (SB3 with IPED): header + IPED space of the package. Stale data in that range is gone before
 * the first write, also in SB3 mode; data behind it stays. */
static bool test_rom_sb3_prepare_erases_target(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;
    uint32_t erase;

    (void)params;
    fresh_device(2U);
    (void)memset(rom_dualboot_fake_flash(IMG_OFF), 0x00, IMG_OFF); /* stale data everywhere */
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    erase = expected_erase(len);
    d = make_desc(len, s_hash);
    TEST_ASSERT_GOTO(erase < IMG_OFF, exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_GOTO(rom_dualboot_fake_is_erased(IMG_OFF, erase), exit);
    TEST_ASSERT_EQUAL_GOTO(0x00U, *rom_dualboot_fake_flash(IMG_OFF + erase), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_write(s, 0U, 0U, s_sb3, CHUNK), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* SB3 update while running image 1 loads into image 0 and the next version follows. */
static bool test_rom_sb3_from_image1(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;

    (void)params;
    blank_device(IMG_OFF);
    rom_dualboot_fake_seed_image(1U, rom_dualboot_fake_encode_version(9U), MBI_SIGNED_XIP, 0x800U);
    rom_dualboot_fake_set_running(1U);
    fwual_rom_dualboot_test_reset();
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
    d = make_desc(len, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, 4096U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_commit_session(s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_activate(), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rom_dualboot_fake_flash(HDR), BODY_LEN, exit);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(10U),
                           rom_dualboot_fake_version_word(0U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* ---- group 13: rollback after activate, before reboot ---- */

/* Activated but not rebooted: rollback discards the armed update (other image not bootable). */
static bool test_rom_rollback_after_activate_before_reboot(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_rollback(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_boot(), exit);

exit:
    return test_status;
}

/* ---- group 14: further layout, verification and state checks ---- */

/* A full update never touches the running image (FCB, version word and body stay as they were). */
static bool test_rom_running_image_untouched(void *params)
{
    static uint8_t before[0x2000U]; /* header + seeded body of the running image */
    bool test_status = true;
    const uint32_t len = HDR + 0x800U;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_GOTO(len <= sizeof(before), exit);
    (void)memcpy(before, rom_dualboot_fake_flash(0U), len);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(before, rom_dualboot_fake_flash(0U), len, exit);
    TEST_ASSERT_GOTO(rom_dualboot_fake_is_erased(len, IMG_OFF - len), exit);

exit:
    return test_status;
}

/* MBI length field different from the announced size: verification error, nothing activated. */
static bool test_rom_verify_mbi_length_mismatch(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    put_le32(&s_image[ROM_DUALBOOT_MBI_LENGTH_OFFSET], BODY_LEN - 0x100U);
    TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, fwual_verify_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* An image too short to hold the MBI length and type fields is a verification error. */
static bool test_rom_verify_short_image(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    const uint32_t len = ROM_DUALBOOT_MBI_MIN_SIZE - 4U;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    TEST_ASSERT_GOTO(sha256(s_image, len, s_hash), exit);
    d = make_desc(len, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_write(s, 0U, 0U, s_image, len), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, fwual_verify_image(s, 0U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Flash write failure of the version word at activate: activate fails, old image keeps running. */
static bool test_rom_activate_version_write_failure(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_commit(&s, MBI_CRC_XIP), exit);
    rom_dualboot_fake_fail_next_write();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_IO, fwual_activate(), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_ROLLED_BACK, fwual_get_state(), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Power cut right after the complete version word: the new image boots and waits for confirm. */
static bool test_rom_power_cut_after_version_write(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_commit(&s, MBI_CRC_XIP), exit);
    rom_dualboot_fake_power_cut_after(4U);
    (void)fwual_activate();
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(2U), rom_dualboot_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_WAITING_CONFIRM, fwual_get_state(), exit);

exit:
    return test_status;
}

/* A second activate of the same update is refused. */
static bool test_rom_activate_twice(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_activate(), exit);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(2U), rom_dualboot_fake_version_word(1U),
                           exit);

exit:
    return test_status;
}

/* After a ROM fallback confirm is refused; a new update then succeeds and boots. */
static bool test_rom_fallback_confirm_refused_then_retry(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    rom_dualboot_fake_corrupt_image(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_ROLLED_BACK, fwual_get_state(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_confirm(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(2U), rom_dualboot_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_WAITING_CONFIRM, fwual_get_state(), exit);

exit:
    return test_status;
}

/* SB3 container shorter than announced in its header: finalize reports a verification error. */
static bool test_rom_sb3_incomplete_at_finalize(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;

    (void)params;
    fresh_device(2U);
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    len -= 0x100U; /* announced size of the package is shorter than the container */
    TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
    d = make_desc(len, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* SB3 update: the target header carries the FCB of the running image after finalize. */
static bool test_rom_sb3_fcb_in_target_header(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;

    (void)params;
    fresh_device(2U);
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
    d = make_desc(len, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(rom_dualboot_fake_flash(LAYOUT->fcb_offset),
                                  rom_dualboot_fake_flash(IMG_OFF + LAYOUT->fcb_offset),
                                  LAYOUT->fcb_size, exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Erase failure in the middle of prepare (not the first erase call) is an I/O error. */
static bool test_rom_prepare_erase_failure_midway(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d = make_desc(CAPACITY, s_hash); /* erases the whole area: 2 steps */

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_open_session(&s), exit);
    rom_dualboot_fake_fail_nth_erase(2U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_IO, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* The backend takes the image area layout from the port: a full update with a non-RW61x layout
 * lands at the reported offsets. */
static bool test_rom_other_layout_full_update(void *params)
{
    bool test_status = true;
    const rom_dualboot_layout_t other = {
        .header_size = 0x2000U, .fcb_offset = 0x100U, .fcb_size = 0x300U, .version_offset = 0x1800U
    };

    (void)params;
    blank_device(IMG_OFF);
    TEST_ASSERT_GOTO(rom_dualboot_fake_set_layout(&other), exit);
    rom_dualboot_fake_seed_image(0U, rom_dualboot_fake_encode_version(1U), MBI_CRC_XIP, 0x800U);
    fwual_rom_dualboot_test_reset();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rom_dualboot_fake_flash(IMG_OFF + 0x2000U), BODY_LEN,
                                  exit);
    TEST_ASSERT_MEMORY_EQUAL_GOTO(rom_dualboot_fake_flash(0x100U),
                                  rom_dualboot_fake_flash(IMG_OFF + 0x100U), 0x300U, exit);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(2U), rom_dualboot_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_port_running_image(), exit);

exit:
    return test_status;
}

/* ---- group 15: SB3 layout tag (containers from the EL2GO SB3 generator) ---- */

#define TAG_SETUP 2U /* setup blocks fed with block 0 */
#define TAG_UNIT 5U  /* blocks per unit */

/* Description field with the layout tag for setup and unit block counts and a RAM area. */
static void make_tag_ram(char desc[16], uint32_t setup, uint32_t unit, uint32_t ram_addr)
{
    static const char hex[] = "0123456789ABCDEF";
    uint32_t ram = (ram_addr >> ROM_DUALBOOT_SB3_TAG_RAM_SHIFT) & ROM_DUALBOOT_SB3_TAG_RAM_MASK;

    (void)memset(desc, 0, 16U);
    (void)memcpy(desc, ROM_DUALBOOT_SB3_TAG_PREFIX, ROM_DUALBOOT_SB3_TAG_PREFIX_LEN);
    desc[8] = hex[(setup >> 4) & 0xFU];
    desc[9] = hex[setup & 0xFU];
    desc[10] = hex[(unit >> 4) & 0xFU];
    desc[11] = hex[unit & 0xFU];
    for (uint32_t i = 0U; i < 4U; i++) {
        desc[ROM_DUALBOOT_SB3_TAG_RAM_OFFSET + i] = hex[(ram >> (12U - (4U * i))) & 0xFU];
    }
}

/* Description field with the layout tag for the RAM area reserved by the fake port. */
static void make_tag(char desc[16], uint32_t setup, uint32_t unit)
{
    make_tag_ram(desc, setup, unit, ROM_DUALBOOT_FAKE_SB3_RAM_ADDR);
}

/* Build a tagged container of BODY_LEN payload bytes; returns its length. */
static uint32_t build_tagged(uint32_t setup, uint32_t unit)
{
    char desc[16];

    make_tag(desc, setup, unit);
    build_image(MBI_SIGNED_XIP);
    return rom_dualboot_fake_sb3_build_ex(s_sb3, sizeof(s_sb3), s_image, BODY_LEN, setup, desc);
}

/* Pump sizes of a tagged container: block 0 + setup blocks, then full units, then the rest. */
static bool pump_sizes_follow_tag(uint32_t len, uint32_t setup, uint32_t unit)
{
    uint32_t first = ROM_DUALBOOT_FAKE_SB3_BLOCK0_LEN + (setup * ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE);
    uint32_t unit_len = unit * ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE;
    uint32_t fed = 0U;
    uint32_t n = 0U;

    while (fed < len) {
        uint32_t expect = (n == 0U) ? first : unit_len;

        expect = ((len - fed) < expect) ? (len - fed) : expect;
        if (rom_dualboot_fake_sb3_pump_size(n) != expect) {
            TEST_PRINT_ERROR("pump %u: %u bytes, expected %u", n,
                             rom_dualboot_fake_sb3_pump_size(n), expect);
            return false;
        }
        fed += expect;
        n++;
    }
    return rom_dualboot_fake_sb3_pump_calls() == n;
}

/* A tagged container is fed in the parts given by its tag, whatever the network chunk size. */
static bool test_rom_sb3_tagged_units(void *params)
{
    static const uint32_t chunks[] = { 1U, 1000U, 4096U, 6000U };
    bool test_status = true;

    (void)params;
    for (size_t i = 0U; i < (sizeof(chunks) / sizeof(chunks[0])); i++) {
        fwual_session_t *s = NULL;
        fwual_image_desc_t d;
        uint32_t len;

        fresh_device(2U);
        len = build_tagged(TAG_SETUP, TAG_UNIT);
        TEST_ASSERT_GOTO(len > 0U, exit);
        TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
        d = make_desc(len, s_hash);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, chunks[i]), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
        TEST_ASSERT_GOTO(pump_sizes_follow_tag(len, TAG_SETUP, TAG_UNIT), exit);
        TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rom_dualboot_fake_flash(IMG_OFF + HDR), BODY_LEN,
                                      exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
        (void)fwual_close_session(s);
    }

exit:
    return test_status;
}

/* A tagged container with full update cycle: activate, reboot into the new image. */
static bool test_rom_sb3_tagged_update_boots(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;

    (void)params;
    fresh_device(4U);
    len = build_tagged(TAG_SETUP, TAG_UNIT);
    TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
    d = make_desc(len, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, 4096U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_commit_session(s), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_activate(), exit);
    TEST_ASSERT_EQUAL_GOTO(rom_dualboot_fake_encode_version(5U), rom_dualboot_fake_version_word(1U),
                           exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_WAITING_CONFIRM, fwual_get_state(), exit);

exit:
    return test_status;
}

/* An untagged container is fed as it arrives: no pump is larger than the network chunk, and the
 * header is passed on once complete. */
static bool test_rom_sb3_untagged_streamed(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;

    (void)params;
    fresh_device(2U);
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
    TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
    d = make_desc(len, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_GOTO(rom_dualboot_fake_sb3_pump_calls() > (len / CHUNK), exit);
    for (uint32_t n = 0U; n < rom_dualboot_fake_sb3_pump_calls(); n++) {
        TEST_ASSERT_GOTO(rom_dualboot_fake_sb3_pump_size(n) <= CHUNK, exit);
    }
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* A damaged tag (prefix present, numbers invalid) is rejected before the ROM loader sees data. */
static bool test_rom_sb3_bad_tag_rejected(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    char desc[16];
    uint32_t len;

    (void)params;
    fresh_device(2U);
    make_tag(desc, TAG_SETUP, TAG_UNIT);
    desc[10] = 'Z';
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build_ex(s_sb3, sizeof(s_sb3), s_image, BODY_LEN, TAG_SETUP, desc);
    d = make_desc(len, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, write_all(s, s_sb3, len, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_sb3_pump_calls(), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* A unit of zero blocks, or one larger than the backend buffer, is rejected without feeding. */
static bool test_rom_sb3_tag_unit_limits(void *params)
{
    static const uint32_t units[] = { 0U, 0xFFU };
    bool test_status = true;

    (void)params;
    for (size_t i = 0U; i < (sizeof(units) / sizeof(units[0])); i++) {
        fwual_session_t *s = NULL;
        fwual_image_desc_t d;
        uint32_t len;

        fresh_device(2U);
        len = build_tagged(TAG_SETUP, units[i]);
        d = make_desc(len, s_hash);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, write_all(s, s_sb3, len, CHUNK), exit);
        TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_sb3_pump_calls(), exit);
        (void)fwual_close_session(s);
    }

exit:
    return test_status;
}

/* Feed a container with the given description; it must be rejected before the ROM loader sees
 * data and the target image must stay unprogrammed. */
static bool tag_rejected(const char desc[16])
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;

    fresh_device(2U);
    build_image(MBI_SIGNED_XIP);
    len = rom_dualboot_fake_sb3_build_ex(s_sb3, sizeof(s_sb3), s_image, BODY_LEN, TAG_SETUP, desc);
    d = make_desc(len, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, write_all(s, s_sb3, len, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_sb3_pump_calls(), exit);
    TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_fake_version_word(1U),
                           exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* A tagged container built for another RAM area is rejected before the ROM loader sees data: the
 * old RAM area of the generator, the neighbouring 256-byte blocks and an address 64 KB away. */
static bool test_rom_sb3_tag_ram_mismatch(void *params)
{
    static const uint32_t addrs[] = {
        0x20100000UL,
        ROM_DUALBOOT_FAKE_SB3_RAM_ADDR + 0x100UL,
        ROM_DUALBOOT_FAKE_SB3_RAM_ADDR - 0x100UL,
        ROM_DUALBOOT_FAKE_SB3_RAM_ADDR + 0x10000UL,
    };
    bool test_status = true;

    (void)params;
    for (size_t i = 0U; i < (sizeof(addrs) / sizeof(addrs[0])); i++) {
        char desc[16];

        make_tag_ram(desc, TAG_SETUP, TAG_UNIT, addrs[i]);
        TEST_ASSERT_GOTO(tag_rejected(desc), exit);
    }

exit:
    return test_status;
}

/* A tag without a valid RAM area (zero padding as in earlier generator output, or a non-hex
 * digit) is rejected before the ROM loader sees data. */
static bool test_rom_sb3_tag_ram_missing(void *params)
{
    bool test_status = true;

    (void)params;
    for (uint32_t i = 0U; i < 5U; i++) {
        char desc[16];

        make_tag(desc, TAG_SETUP, TAG_UNIT);
        if (i < 4U) {
            desc[ROM_DUALBOOT_SB3_TAG_RAM_OFFSET + i] = 'G';
        } else {
            (void)memset(&desc[ROM_DUALBOOT_SB3_TAG_RAM_OFFSET], 0, 4U);
        }
        TEST_ASSERT_GOTO(tag_rejected(desc), exit);
    }

exit:
    return test_status;
}

/* A container that ends inside the SB3.1 header, or inside a tagged unit, is incomplete. */
static bool test_rom_sb3_truncated(void *params)
{
    static const uint32_t cut[] = { 40U, 0x100U };
    bool test_status = true;

    (void)params;
    for (size_t i = 0U; i < (sizeof(cut) / sizeof(cut[0])); i++) {
        fwual_session_t *s = NULL;
        fwual_image_desc_t d;
        uint32_t len = build_tagged(TAG_SETUP, TAG_UNIT);

        fresh_device(2U);
        len = (i == 0U) ? cut[i] : (len - cut[i]);
        TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
        d = make_desc(len, s_hash);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, CHUNK), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, fwual_finalize_image(s, 0U), exit);
        TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED,
                               rom_dualboot_fake_version_word(1U), exit);
        (void)fwual_close_session(s);
    }

exit:
    return test_status;
}

/* The loader may report success for every consumed part: untagged and tagged containers still
 * install, and a container cut short is still refused at finalize. */
static bool test_rom_sb3_ok_per_part(void *params)
{
    bool test_status = true;

    (void)params;
    for (uint32_t k = 0U; k < 4U; k++) {
        fwual_session_t *s = NULL;
        fwual_image_desc_t d;
        bool tagged = (k & 1U) != 0U;
        bool truncated = (k & 2U) != 0U;
        uint32_t len;

        fresh_device(2U);
        if (tagged) {
            len = build_tagged(TAG_SETUP, TAG_UNIT);
        } else {
            build_image(MBI_SIGNED_XIP);
            len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
        }
        len = truncated ? (len - 0x100U) : len;
        TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
        d = make_desc(len, s_hash);
        rom_dualboot_fake_sb3_set_mode(ROM_DUALBOOT_FAKE_SB3_OK_PER_PART);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_sb3, len, CHUNK), exit);
        if (truncated) {
            TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, fwual_finalize_image(s, 0U), exit);
        } else {
            TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
            TEST_ASSERT_MEMORY_EQUAL_GOTO(s_image, rom_dualboot_fake_flash(IMG_OFF + HDR), BODY_LEN,
                                          exit);
            TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
        }
        (void)fwual_close_session(s);
    }

exit:
    return test_status;
}

/* The ROM loader may finish a container that lacks its last block (lenient fake): the backend
 * itself refuses a container shorter or longer than its SB3.1 header announces and writes no
 * version word; a complete container still installs. Untagged containers are the case this
 * guards; tagged ones are also covered by the planned parts. Extra bytes are refused at the write,
 * a missing block at finalize. */
static bool test_rom_sb3_length_checked_by_backend(void *params)
{
    bool test_status = true;

    (void)params;
    for (uint32_t k = 0U; k < 6U; k++) {
        fwual_session_t *s = NULL;
        fwual_image_desc_t d;
        bool tagged = (k & 1U) != 0U;
        uint32_t variant = k >> 1U; /* 0: complete, 1: last block missing, 2: extra bytes */
        uint32_t len;
        fwual_result_t r;

        fresh_device(2U);
        if (tagged) {
            len = build_tagged(TAG_SETUP, TAG_UNIT);
        } else {
            build_image(MBI_SIGNED_XIP);
            len = rom_dualboot_fake_sb3_build(s_sb3, sizeof(s_sb3), s_image, BODY_LEN);
        }
        if (variant == 1U) {
            len -= ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE;
        } else if (variant == 2U) {
            TEST_ASSERT_GOTO((len + 0x40U) <= sizeof(s_sb3), exit);
            (void)memset(&s_sb3[len], 0xA5, 0x40U);
            len += 0x40U;
        }
        TEST_ASSERT_GOTO(sha256(s_sb3, len, s_hash), exit);
        d = make_desc(len, s_hash);
        rom_dualboot_fake_sb3_set_mode(ROM_DUALBOOT_FAKE_SB3_LENIENT);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
        r = write_all(s, s_sb3, len, CHUNK);
        if (variant == 0U) {
            TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, r, exit);
            TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
            TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
        } else if (variant == 1U) {
            TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, r, exit);
            TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, fwual_finalize_image(s, 0U), exit);
        } else {
            TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, r, exit);
            TEST_ASSERT_NOT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
        }
        if (variant != 0U) {
            TEST_ASSERT_EQUAL_GOTO(ROM_DUALBOOT_VERSION_UNPROGRAMMED,
                                   rom_dualboot_fake_version_word(1U), exit);
        }
        (void)fwual_close_session(s);
    }

exit:
    return test_status;
}

/* After a failed write the package is dead until a new prepare: a retry of the same data, and
 * finalize, are refused (MBI write error and SB3 loader error). */
static bool test_rom_write_failure_is_sticky(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;
    uint32_t len;

    (void)params;
    fresh_device(1U);
    build_image(MBI_CRC_XIP);
    TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
    d = make_desc(BODY_LEN, s_hash);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_write(s, 0U, 0U, s_image, CHUNK), exit);
    rom_dualboot_fake_fail_next_write();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_IO, fwual_write(s, 0U, CHUNK, &s_image[CHUNK], CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE,
                           fwual_write(s, 0U, CHUNK, &s_image[CHUNK], CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_finalize_image(s, 0U), exit);
    /* a new prepare starts over */
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_cancel_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_prepare_image(s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
    (void)fwual_close_session(s);
    s = NULL;

    fresh_device(2U);
    len = build_tagged(TAG_SETUP, TAG_UNIT);
    d = make_desc(len, s_hash);
    rom_dualboot_fake_sb3_set_mode(ROM_DUALBOOT_FAKE_SB3_FAIL_SIGNATURE);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_VERIFY, fwual_write(s, 0U, 0U, s_sb3, 4096U), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_INVALID_STATE, fwual_write(s, 0U, 0U, s_sb3, 4096U), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_fake_sb3_pump_calls(), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* A failed version flush at activate: rollback before the reboot erases the target header, so
 * the ROM keeps the running image whatever reached the flash. */
static bool test_rom_activate_flush_failure_rollback(void *params)
{
    bool test_status = true;
    fwual_session_t *s = NULL;

    (void)params;
    fresh_device(1U);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_commit(&s, MBI_CRC_XIP), exit);
    rom_dualboot_fake_fail_next_flush();
    TEST_ASSERT_EQUAL_GOTO(FWUAL_ERR_IO, fwual_activate(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_rollback(), exit);
    TEST_ASSERT_GOTO(rom_dualboot_fake_is_erased(IMG_OFF, HDR), exit);
    TEST_ASSERT_EQUAL_GOTO(0U, rom_dualboot_fake_boot(), exit);

exit:
    (void)fwual_close_session(s);
    return test_status;
}

/* Prepare erases exactly header + IPED space of the package (rounded to sectors) and nothing
 * behind it; a package near the capacity erases the whole area. */
static bool test_rom_prepare_erase_length(void *params)
{
    const uint32_t sizes[] = { 1U, 0x400U, 0x401U, BODY_LEN, 0x8000U, CAPACITY };
    bool test_status = true;

    (void)params;
    for (size_t i = 0U; i < (sizeof(sizes) / sizeof(sizes[0])); i++) {
        fwual_session_t *s = NULL;
        fwual_image_desc_t d = make_desc(sizes[i], s_hash);
        uint32_t erase = expected_erase(sizes[i]);

        fresh_device(1U);
        (void)memset(rom_dualboot_fake_flash(IMG_OFF), 0x00, IMG_OFF);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
        TEST_ASSERT_GOTO(rom_dualboot_fake_is_erased(IMG_OFF, erase), exit);
        if (erase < IMG_OFF) {
            TEST_ASSERT_EQUAL_GOTO(0x00U, *rom_dualboot_fake_flash(IMG_OFF + erase), exit);
        }
        (void)fwual_close_session(s);
    }

exit:
    return test_status;
}

/* A full MBI update and reboot works with stale data behind the erased range. */
static bool test_rom_update_with_stale_data_behind(void *params)
{
    bool test_status = true;

    (void)params;
    fresh_device(1U);
    (void)memset(rom_dualboot_fake_flash(IMG_OFF), 0x00, IMG_OFF);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_init(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, mbi_update(NULL, MBI_CRC_XIP), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
    TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_port_running_image(), exit);
    TEST_ASSERT_EQUAL_GOTO(FWUAL_STATE_WAITING_CONFIRM, fwual_get_state(), exit);

exit:
    return test_status;
}

/* The erase unit comes from the port: with 64 KB and 128 KB sectors prepare erases whole sectors
 * (an erase step smaller than a sector is rounded up), data behind stays, and the update boots. */
static bool test_rom_other_sector_size(void *params)
{
    static const uint32_t sectors[] = { 0x10000U, 0x20000U };
    bool test_status = true;

    (void)params;
    for (size_t i = 0U; i < (sizeof(sectors) / sizeof(sectors[0])); i++) {
        uint32_t erase = HDR + (((BODY_LEN + 1023U) / 1024U) * 1280U);
        uint32_t erases_before = 0U;
        fwual_session_t *s = NULL;
        fwual_image_desc_t d;

        erase = ((erase + sectors[i] - 1U) / sectors[i]) * sectors[i];
        erase = (erase < IMG_OFF) ? erase : IMG_OFF;
        blank_device(IMG_OFF);
        TEST_ASSERT_GOTO(rom_dualboot_fake_set_sector_size(sectors[i]), exit);
        rom_dualboot_fake_seed_image(0U, rom_dualboot_fake_encode_version(1U), MBI_CRC_XIP, 0x800U);
        fwual_rom_dualboot_test_reset();
        (void)memset(rom_dualboot_fake_flash(IMG_OFF), 0x00, IMG_OFF);
        build_image(MBI_CRC_XIP);
        TEST_ASSERT_GOTO(sha256(s_image, BODY_LEN, s_hash), exit);
        d = make_desc(BODY_LEN, s_hash);
        erases_before = rom_dualboot_fake_erase_calls();
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, open_prepared(&s, &d), exit);
        TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_fake_erase_calls() - erases_before, exit);
        TEST_ASSERT_GOTO(rom_dualboot_fake_is_erased(IMG_OFF, erase), exit);
        if (erase < IMG_OFF) {
            TEST_ASSERT_EQUAL_GOTO(0x00U, *rom_dualboot_fake_flash(IMG_OFF + erase), exit);
        }
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, write_all(s, s_image, BODY_LEN, CHUNK), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_finalize_image(s, 0U), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_verify_image(s, 0U), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_commit_session(s), exit);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, fwual_activate(), exit);
        (void)fwual_close_session(s);
        TEST_ASSERT_EQUAL_GOTO(FWUAL_OK, reboot(), exit);
        TEST_ASSERT_EQUAL_GOTO(1U, rom_dualboot_port_running_image(), exit);
    }

exit:
    return test_status;
}

void register_fwual_rom_dualboot_tests(void)
{
    TEST_REGISTER_ID("OTA_UT_FWR_0.1", test_fake_program_rules);
    TEST_REGISTER_ID("OTA_UT_FWR_0.2", test_fake_contiguous_writes);
    TEST_REGISTER_ID("OTA_UT_FWR_0.3", test_fake_boot_selection);
    TEST_REGISTER_ID("OTA_UT_FWR_0.4", test_fake_sb3_loader);
    TEST_REGISTER_ID("OTA_UT_FWR_0.5", test_fake_layout);
    TEST_REGISTER_ID("OTA_UT_FWR_0.6", test_fake_fault_knobs);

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
    TEST_REGISTER_ID("OTA_UT_FWR_9.2", test_rom_update_target_follows_running);

    TEST_REGISTER_ID("OTA_UT_FWR_10.1", test_rom_prepare_unknown_image_id);
    TEST_REGISTER_ID("OTA_UT_FWR_10.2", test_rom_prepare_delta_unsupported);
    TEST_REGISTER_ID("OTA_UT_FWR_10.3", test_rom_prepare_twice);
    TEST_REGISTER_ID("OTA_UT_FWR_10.4", test_rom_session_busy_and_reopen);
    TEST_REGISTER_ID("OTA_UT_FWR_10.5", test_rom_check_storage);
    TEST_REGISTER_ID("OTA_UT_FWR_10.6", test_rom_finalize_incomplete);
    TEST_REGISTER_ID("OTA_UT_FWR_10.7", test_rom_finalize_flush_failure);
    TEST_REGISTER_ID("OTA_UT_FWR_10.8", test_rom_step_order_enforced);
    TEST_REGISTER_ID("OTA_UT_FWR_10.9", test_rom_verify_bad_hash_params);
    TEST_REGISTER_ID("OTA_UT_FWR_10.10", test_rom_verify_accepts_signed_image);
    TEST_REGISTER_ID("OTA_UT_FWR_10.11", test_rom_cancel_after_write);
    TEST_REGISTER_ID("OTA_UT_FWR_10.12", test_rom_confirm_wrong_state_and_init_idempotent);

    TEST_REGISTER_ID("OTA_UT_FWR_11.1", test_rom_activate_persist_failure_no_version);
    TEST_REGISTER_ID("OTA_UT_FWR_11.2", test_rom_power_cut_before_version_write);
    TEST_REGISTER_ID("OTA_UT_FWR_11.3", test_rom_torn_version_write);
    TEST_REGISTER_ID("OTA_UT_FWR_11.4", test_rom_erase_failure_then_retry);
    TEST_REGISTER_ID("OTA_UT_FWR_11.5", test_rom_version_exhausted);
    TEST_REGISTER_ID("OTA_UT_FWR_11.6", test_rom_ping_pong_two_updates);
    TEST_REGISTER_ID("OTA_UT_FWR_11.7", test_rom_unconfirmed_image_not_reverted);

    TEST_REGISTER_ID("OTA_UT_FWR_12.1", test_rom_sb3_one_byte_chunks);
    TEST_REGISTER_ID("OTA_UT_FWR_12.2", test_rom_sb3_rollback_blocked);
    TEST_REGISTER_ID("OTA_UT_FWR_12.3", test_rom_sb3_hash_mismatch);
    TEST_REGISTER_ID("OTA_UT_FWR_12.4", test_rom_sb3_prepare_erases_target);
    TEST_REGISTER_ID("OTA_UT_FWR_12.5", test_rom_sb3_from_image1);

    TEST_REGISTER_ID("OTA_UT_FWR_13.1", test_rom_rollback_after_activate_before_reboot);

    TEST_REGISTER_ID("OTA_UT_FWR_14.1", test_rom_running_image_untouched);
    TEST_REGISTER_ID("OTA_UT_FWR_14.2", test_rom_verify_mbi_length_mismatch);
    TEST_REGISTER_ID("OTA_UT_FWR_14.3", test_rom_verify_short_image);
    TEST_REGISTER_ID("OTA_UT_FWR_14.4", test_rom_activate_version_write_failure);
    TEST_REGISTER_ID("OTA_UT_FWR_14.5", test_rom_power_cut_after_version_write);
    TEST_REGISTER_ID("OTA_UT_FWR_14.6", test_rom_activate_twice);
    TEST_REGISTER_ID("OTA_UT_FWR_14.7", test_rom_fallback_confirm_refused_then_retry);
    TEST_REGISTER_ID("OTA_UT_FWR_14.8", test_rom_sb3_incomplete_at_finalize);
    TEST_REGISTER_ID("OTA_UT_FWR_14.9", test_rom_sb3_fcb_in_target_header);
    TEST_REGISTER_ID("OTA_UT_FWR_14.10", test_rom_prepare_erase_failure_midway);
    TEST_REGISTER_ID("OTA_UT_FWR_14.11", test_rom_version_last_valid);
    TEST_REGISTER_ID("OTA_UT_FWR_14.12", test_rom_other_layout_full_update);

    TEST_REGISTER_ID("OTA_UT_FWR_15.1", test_rom_sb3_tagged_units);
    TEST_REGISTER_ID("OTA_UT_FWR_15.2", test_rom_sb3_tagged_update_boots);
    TEST_REGISTER_ID("OTA_UT_FWR_15.3", test_rom_sb3_untagged_streamed);
    TEST_REGISTER_ID("OTA_UT_FWR_15.4", test_rom_sb3_bad_tag_rejected);
    TEST_REGISTER_ID("OTA_UT_FWR_15.5", test_rom_sb3_tag_unit_limits);
    TEST_REGISTER_ID("OTA_UT_FWR_15.6", test_rom_sb3_truncated);
    TEST_REGISTER_ID("OTA_UT_FWR_15.7", test_rom_sb3_ok_per_part);
    TEST_REGISTER_ID("OTA_UT_FWR_15.8", test_rom_write_failure_is_sticky);
    TEST_REGISTER_ID("OTA_UT_FWR_15.9", test_rom_activate_flush_failure_rollback);
    TEST_REGISTER_ID("OTA_UT_FWR_15.10", test_rom_prepare_erase_length);
    TEST_REGISTER_ID("OTA_UT_FWR_15.11", test_rom_update_with_stale_data_behind);
    TEST_REGISTER_ID("OTA_UT_FWR_15.12", test_rom_other_sector_size);
    TEST_REGISTER_ID("OTA_UT_FWR_15.13", test_rom_sb3_length_checked_by_backend);
    TEST_REGISTER_ID("OTA_UT_FWR_15.14", test_rom_sb3_tag_ram_mismatch);
    TEST_REGISTER_ID("OTA_UT_FWR_15.15", test_rom_sb3_tag_ram_missing);
}
