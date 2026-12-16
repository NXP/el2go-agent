/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Component tests of the FWUAL ROM dual-image boot backend (OTA_CT_FWR) over real (or emulated)
 * flash and NVS. The device-side ROM behaviour (boot selection after a reset) is driven through
 * the port test controls in rom_dualboot_ct_port.h, implemented per board.
 */

#include <string.h>

#include <psa/crypto.h>

#include "fwual/fwual.h"
#include "fwual_rom_dualboot_test.h"
#include "rom_dualboot_ct_port.h"
#include "rom_dualboot_port.h"
#include "test_fwual_rom_dualboot_ct.h"
#include "test_suite.h"

#define CT_IMG_LEN 0x3100UL /* crosses several sectors and ends inside a page */
#define CT_CHUNK 1000UL
#define CT_MBI_CRC 0x5UL
#define CT_MBI_PLAIN 0x0UL
#define CT_FCB_MAX 0x400UL /* buffer for the FCB of any supported layout */

static uint8_t s_img[CT_IMG_LEN];
static uint8_t s_hash[32U];
static uint8_t s_rd[CT_IMG_LEN];

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static bool build_img(uint32_t type, uint8_t seed)
{
    size_t olen = 0U;

    for (uint32_t i = 0U; i < CT_IMG_LEN; i++) {
        s_img[i] = (uint8_t)((i * 29U) ^ seed);
    }
    put_le32(&s_img[ROM_DUALBOOT_MBI_LENGTH_OFFSET], CT_IMG_LEN);
    put_le32(&s_img[ROM_DUALBOOT_MBI_TYPE_OFFSET], type);
    (void)psa_crypto_init();
    return (psa_hash_compute(PSA_ALG_SHA_256, s_img, CT_IMG_LEN, s_hash, sizeof(s_hash), &olen) ==
            PSA_SUCCESS);
}

static fwual_image_desc_t ct_desc(void)
{
    fwual_image_desc_t d = { 0 };

    d.image_id = 0U;
    d.size = CT_IMG_LEN;
    d.version = 0x00020000U;
    d.update_type = FWUAL_UPDATE_FULL;
    d.hash_algo = "sha256";
    d.expected_hash = s_hash;
    d.hash_len = sizeof(s_hash);
    return d;
}

static void ct_device(uint16_t running_version)
{
    rom_dualboot_ct_reset_device(running_version);
    fwual_rom_dualboot_test_reset();
}

static fwual_result_t ct_reboot(void)
{
    (void)rom_dualboot_ct_boot();
    fwual_rom_dualboot_test_reset();
    return fwual_init();
}

static fwual_result_t ct_write_all(fwual_session_t *s)
{
    fwual_result_t r = FWUAL_OK;

    for (uint32_t off = 0U; (off < CT_IMG_LEN) && (r == FWUAL_OK); off += CT_CHUNK) {
        uint32_t n = ((CT_IMG_LEN - off) < CT_CHUNK) ? (CT_IMG_LEN - off) : CT_CHUNK;
        r = fwual_write(s, 0U, off, &s_img[off], n);
    }
    return r;
}

/* Run prepare .. commit; the session stays open in *s (activate must run before close). */
static fwual_result_t ct_commit(fwual_session_t **s)
{
    fwual_image_desc_t d = ct_desc();
    fwual_result_t r = fwual_open_session(s);

    r = (r == FWUAL_OK) ? fwual_prepare_image(*s, &d) : r;
    r = (r == FWUAL_OK) ? ct_write_all(*s) : r;
    r = (r == FWUAL_OK) ? fwual_finalize_image(*s, 0U) : r;
    r = (r == FWUAL_OK) ? fwual_verify_image(*s, 0U) : r;
    return (r == FWUAL_OK) ? fwual_commit_session(*s) : r;
}

/* Full session up to (optionally) activate; closes the session. */
static fwual_result_t ct_update(bool activate)
{
    fwual_session_t *s = NULL;
    fwual_result_t r = ct_commit(&s);

    if (activate) {
        r = (r == FWUAL_OK) ? fwual_activate() : r;
    }
    (void)fwual_close_session(s);
    return r;
}

#define CT_FWR_ENTER(version)                                      \
    do {                                                           \
        TEST_REQUIRE_CAP(CT_CAP_ROM_DUALBOOT | CT_CAP_REAL_FLASH); \
        ct_device(version);                                        \
        TEST_ASSERT_EQ(FWUAL_OK, fwual_init());                    \
    } while (0)

/* Self-test of the board port and its ROM emulation (no backend needed). */
static test_result_t test_fwr_port_selftest(void)
{
    uint8_t v1[4] = { 0x01U, 0x00U, 0xFEU, 0xFFU }; /* version 1, little-endian */

    TEST_REQUIRE_CAP(CT_CAP_ROM_DUALBOOT | CT_CAP_REAL_FLASH);
    rom_dualboot_ct_reset_device(1U);
    TEST_ASSERT_EQ(ROM_DUALBOOT_OK, rom_dualboot_port_init());
    TEST_ASSERT_EQ(ROM_DUALBOOT_CT_IMAGE_OFFSET, rom_dualboot_port_image_offset());
    TEST_ASSERT_EQ(0U, rom_dualboot_ct_boot());
    TEST_ASSERT_EQ(ROM_DUALBOOT_OK,
                   rom_dualboot_port_write(ROM_DUALBOOT_CT_IMAGE_OFFSET +
                                               rom_dualboot_port_layout()->version_offset,
                                           v1, sizeof(v1)));
    TEST_ASSERT_EQ(0U, rom_dualboot_ct_boot()); /* equal versions: image 0 stays */
    TEST_ASSERT_EQ(ROM_DUALBOOT_OK, rom_dualboot_port_erase(ROM_DUALBOOT_CT_IMAGE_OFFSET, 0x1000U));
    v1[0] = 0x02U;
    v1[2] = 0xFDU;
    TEST_ASSERT_EQ(ROM_DUALBOOT_OK,
                   rom_dualboot_port_write(ROM_DUALBOOT_CT_IMAGE_OFFSET +
                                               rom_dualboot_port_layout()->version_offset,
                                           v1, sizeof(v1)));
    TEST_ASSERT_EQ(1U, rom_dualboot_ct_boot()); /* higher version wins */
    rom_dualboot_ct_corrupt_image(1U);
    TEST_ASSERT_EQ(0U, rom_dualboot_ct_boot()); /* corrupted image falls back */
    TEST_ASSERT_EQ(ROM_DUALBOOT_ERR_PARAM, rom_dualboot_port_erase(0x100U, 0x1000U));
    return TEST_PASS;
}

/* Full MBI update: image at other + 0x1000, FCB copied, version word written at activate. */
static test_result_t test_fwr_full_update_layout(void)
{
    fwual_session_t *s = NULL;

    CT_FWR_ENTER(1U);
    TEST_ASSERT(build_img(CT_MBI_CRC, 0x11U));
    TEST_ASSERT_EQ(FWUAL_OK, ct_commit(&s));
    TEST_ASSERT_EQ(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_ct_version_word(1U));
    TEST_ASSERT_EQ(ROM_DUALBOOT_OK,
                   rom_dualboot_port_read(ROM_DUALBOOT_CT_IMAGE_OFFSET +
                                              rom_dualboot_port_layout()->header_size,
                                          s_rd, CT_IMG_LEN));
    TEST_ASSERT_MEM_EQ(s_img, s_rd, CT_IMG_LEN);
    {
        static uint8_t fcb0[CT_FCB_MAX];
        static uint8_t fcb1[CT_FCB_MAX];
        const rom_dualboot_layout_t *lay = rom_dualboot_port_layout();

        TEST_ASSERT(lay->fcb_size <= CT_FCB_MAX);

        TEST_ASSERT_EQ(ROM_DUALBOOT_OK,
                       rom_dualboot_port_read(lay->fcb_offset, fcb0, lay->fcb_size));
        TEST_ASSERT_EQ(ROM_DUALBOOT_OK,
                       rom_dualboot_port_read(ROM_DUALBOOT_CT_IMAGE_OFFSET + lay->fcb_offset, fcb1,
                                              lay->fcb_size));
        TEST_ASSERT_MEM_EQ(fcb0, fcb1, lay->fcb_size);
    }
    TEST_ASSERT_EQ(FWUAL_OK, fwual_activate());
    TEST_ASSERT_EQ(0xFFFD0002UL, rom_dualboot_ct_version_word(1U));
    (void)fwual_close_session(s);
    return TEST_PASS;
}

/* State survives a reset through NVS: WAITING_CONFIRM, confirm -> ACTIVE, still ACTIVE after
 * a further reset. */
static test_result_t test_fwr_state_persists_across_reset(void)
{
    CT_FWR_ENTER(1U);
    TEST_ASSERT(build_img(CT_MBI_CRC, 0x22U));
    TEST_ASSERT_EQ(FWUAL_OK, ct_update(true));
    TEST_ASSERT_EQ(FWUAL_OK, ct_reboot());
    TEST_ASSERT_EQ(1U, rom_dualboot_port_running_image());
    TEST_ASSERT_EQ(FWUAL_STATE_WAITING_CONFIRM, fwual_get_state());
    TEST_ASSERT_EQ(FWUAL_OK, fwual_confirm());
    TEST_ASSERT_EQ(FWUAL_OK, ct_reboot());
    TEST_ASSERT_EQ(FWUAL_STATE_ACTIVE, fwual_get_state());
    return TEST_PASS;
}

/* Corrupted new image: the emulated ROM falls back, FWUAL reports ROLLED_BACK. */
static test_result_t test_fwr_fallback_reported(void)
{
    CT_FWR_ENTER(1U);
    TEST_ASSERT(build_img(CT_MBI_CRC, 0x33U));
    TEST_ASSERT_EQ(FWUAL_OK, ct_update(true));
    rom_dualboot_ct_corrupt_image(1U);
    TEST_ASSERT_EQ(FWUAL_OK, ct_reboot());
    TEST_ASSERT_EQ(0U, rom_dualboot_port_running_image());
    TEST_ASSERT_EQ(FWUAL_STATE_ROLLED_BACK, fwual_get_state());
    return TEST_PASS;
}

/* Reset after writing but before activate: old image runs, no confirm pending, retry works. */
static test_result_t test_fwr_reset_before_activate(void)
{
    CT_FWR_ENTER(1U);
    TEST_ASSERT(build_img(CT_MBI_CRC, 0x44U));
    TEST_ASSERT_EQ(FWUAL_OK, ct_update(false));
    TEST_ASSERT_EQ(FWUAL_OK, ct_reboot());
    TEST_ASSERT_EQ(0U, rom_dualboot_port_running_image());
    TEST_ASSERT_NE(FWUAL_STATE_WAITING_CONFIRM, fwual_get_state());
    TEST_ASSERT_EQ(FWUAL_OK, ct_update(true));
    return TEST_PASS;
}

/* Prepare erases stale data of an earlier image in the other area, header included. */
static test_result_t test_fwr_prepare_erases_stale_other(void)
{
    uint8_t stale[16];
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    CT_FWR_ENTER(1U);
    (void)memset(stale, 0x00, sizeof(stale));
    TEST_ASSERT_EQ(ROM_DUALBOOT_OK,
                   rom_dualboot_port_write(ROM_DUALBOOT_CT_IMAGE_OFFSET +
                                               rom_dualboot_port_layout()->version_offset,
                                           stale, sizeof(stale)));
    TEST_ASSERT(build_img(CT_MBI_CRC, 0x55U));
    d = ct_desc();
    TEST_ASSERT_EQ(FWUAL_OK, fwual_open_session(&s));
    TEST_ASSERT_EQ(FWUAL_OK, fwual_prepare_image(s, &d));
    (void)fwual_close_session(s);
    TEST_ASSERT_EQ(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_ct_version_word(1U));
    return TEST_PASS;
}

/* Two updates in a row ping-pong 0 -> 1 -> 0 with versions 2 and 3. */
static test_result_t test_fwr_ping_pong(void)
{
    CT_FWR_ENTER(1U);
    TEST_ASSERT(build_img(CT_MBI_CRC, 0x66U));
    TEST_ASSERT_EQ(FWUAL_OK, ct_update(true));
    TEST_ASSERT_EQ(FWUAL_OK, ct_reboot());
    TEST_ASSERT_EQ(FWUAL_OK, fwual_confirm());
    TEST_ASSERT(build_img(CT_MBI_CRC, 0x77U));
    TEST_ASSERT_EQ(FWUAL_OK, ct_update(true));
    TEST_ASSERT_EQ(0xFFFC0003UL, rom_dualboot_ct_version_word(0U));
    TEST_ASSERT_EQ(FWUAL_OK, ct_reboot());
    TEST_ASSERT_EQ(0U, rom_dualboot_port_running_image());
    return TEST_PASS;
}

/* The update target follows the running image: image 1 first, image 0 after one hop. */
static test_result_t test_fwr_update_target(void)
{
    uint32_t target = 0xFFU;

    CT_FWR_ENTER(1U);
    TEST_ASSERT_EQ(FWUAL_OK, fwual_get_update_target(&target));
    TEST_ASSERT_EQ(1U, target);
    TEST_ASSERT(build_img(CT_MBI_CRC, 0x88U));
    TEST_ASSERT_EQ(FWUAL_OK, ct_update(true));
    TEST_ASSERT_EQ(FWUAL_OK, ct_reboot());
    TEST_ASSERT_EQ(1U, rom_dualboot_port_running_image());
    TEST_ASSERT_EQ(FWUAL_OK, fwual_get_update_target(&target));
    TEST_ASSERT_EQ(0U, target);
    return TEST_PASS;
}

/* An SB3 container on a port without SB3 support is refused cleanly. */
static test_result_t test_fwr_sb3_unsupported_port(void)
{
    uint8_t sb3[64];
    fwual_session_t *s = NULL;
    fwual_image_desc_t d;

    CT_FWR_ENTER(1U);
    (void)memset(sb3, 0, sizeof(sb3));
    put_le32(sb3, ROM_DUALBOOT_SB3_MAGIC);
    d = ct_desc();
    d.size = sizeof(sb3);
    TEST_ASSERT_EQ(FWUAL_OK, fwual_open_session(&s));
    TEST_ASSERT_EQ(FWUAL_OK, fwual_prepare_image(s, &d));
    TEST_ASSERT_NE(FWUAL_OK, fwual_write(s, 0U, 0U, sb3, sizeof(sb3)));
    (void)fwual_close_session(s);
    TEST_ASSERT_EQ(ROM_DUALBOOT_VERSION_UNPROGRAMMED, rom_dualboot_ct_version_word(1U));
    return TEST_PASS;
}

TEST_SUITE_BEGIN(fwual_rom_dualboot_ct)
TEST_REGISTER("OTA_CT_FWR_0.1", test_fwr_port_selftest)
TEST_REGISTER("OTA_CT_FWR_1.1", test_fwr_full_update_layout)
TEST_REGISTER("OTA_CT_FWR_1.2", test_fwr_state_persists_across_reset)
TEST_REGISTER("OTA_CT_FWR_1.3", test_fwr_fallback_reported)
TEST_REGISTER("OTA_CT_FWR_1.4", test_fwr_reset_before_activate)
TEST_REGISTER("OTA_CT_FWR_1.5", test_fwr_prepare_erases_stale_other)
TEST_REGISTER("OTA_CT_FWR_1.6", test_fwr_ping_pong)
TEST_REGISTER("OTA_CT_FWR_1.7", test_fwr_sb3_unsupported_port)
TEST_REGISTER("OTA_CT_FWR_1.8", test_fwr_update_target)
TEST_SUITE_END(fwual_rom_dualboot_ct)
