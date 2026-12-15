/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include "rom_dualboot_fake.h"

#define FAKE_FLASH_SIZE (2UL * ROM_DUALBOOT_FAKE_MAX_IMAGE_OFFSET)
#define FAKE_PAGES (FAKE_FLASH_SIZE / ROM_DUALBOOT_FAKE_PAGE_SIZE)

/* Page programming state (fake assumption: a programmed page is not programmed again, a partially
 * written page accepts contiguous writes until flushed). */
typedef enum { PAGE_ERASED = 0, PAGE_OPEN, PAGE_CLOSED } page_state_t;

static uint8_t s_flash[FAKE_FLASH_SIZE];
static uint8_t s_page[FAKE_PAGES];
static uint32_t s_open_page_next; /* next allowed offset inside the open page */
static uint32_t s_image_offset;
static uint32_t s_sector_size = ROM_DUALBOOT_FAKE_SECTOR_SIZE;
/* Default layout of the fake: the RW61x image header (user manual). */
static const rom_dualboot_layout_t s_default_layout = {
    .header_size = 0x1000U,
    .fcb_offset = 0x400U,
    .fcb_size = 0x200U,
    .version_offset = 0x600U,
};
static rom_dualboot_layout_t s_layout = {
    .header_size = 0x1000U,
    .fcb_offset = 0x400U,
    .fcb_size = 0x200U,
    .version_offset = 0x600U,
};
static uint32_t s_running;
static bool s_corrupt[2];

static bool s_fail_erase;
static uint32_t s_fail_erase_nth;
static bool s_fail_write;
static bool s_fail_flush;
static bool s_fail_read;
static bool s_fail_init;
static bool s_power_cut_armed;
static uint32_t s_power_budget;
static bool s_powered_off;

static uint32_t s_erase_calls;
static uint32_t s_bytes_programmed;

static rom_dualboot_fake_sb3_mode_t s_sb3_mode;
static bool s_sb3_active;
static uint32_t s_sb3_received;
static uint32_t s_sb3_total;
static uint32_t s_sb3_payload_len;
static uint32_t s_sb3_pump_calls;
static uint32_t s_sb3_setup_blocks;
static uint32_t s_sb3_pump_sizes[ROM_DUALBOOT_FAKE_SB3_MAX_PUMPS];
static uint8_t s_sb3_buf[ROM_DUALBOOT_FAKE_MAX_IMAGE_OFFSET];

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* Valid range: the two image areas of the configured layout (whole fake flash if disabled). */
static bool range_ok(uint32_t offset, uint32_t len)
{
    uint32_t limit = (s_image_offset == 0U) ? FAKE_FLASH_SIZE : (2U * s_image_offset);

    return (offset <= limit) && (len <= (limit - offset));
}

static uint32_t image_base(uint32_t index)
{
    return (index == 0U) ? 0U : s_image_offset;
}

/* Program bytes honouring the page rules; consumes the power-cut budget. */
static rom_dualboot_status_t program(uint32_t offset, const uint8_t *data, uint32_t len)
{
    for (uint32_t i = 0U; i < len; i++) {
        uint32_t off = offset + i;
        uint32_t page = off / ROM_DUALBOOT_FAKE_PAGE_SIZE;

        if (s_power_cut_armed) {
            if (s_power_budget == 0U) {
                s_powered_off = true;
                s_power_cut_armed = false;
            } else {
                s_power_budget--;
            }
        }
        if (s_powered_off) {
            return ROM_DUALBOOT_ERR_IO;
        }
        if (s_page[page] == PAGE_CLOSED) {
            return ROM_DUALBOOT_ERR_NOT_ERASED;
        }
        if ((s_page[page] == PAGE_OPEN) && (off != s_open_page_next)) {
            return ROM_DUALBOOT_ERR_NOT_ERASED;
        }
        if (s_flash[off] != 0xFFU) {
            return ROM_DUALBOOT_ERR_NOT_ERASED;
        }
        /* Only one page can be open at a time: opening a new page closes the previous one. */
        if (s_page[page] == PAGE_ERASED) {
            for (uint32_t p = 0U; p < FAKE_PAGES; p++) {
                if (s_page[p] == PAGE_OPEN) {
                    s_page[p] = PAGE_CLOSED;
                }
            }
            s_page[page] = PAGE_OPEN;
        }
        s_flash[off] = data[i];
        s_bytes_programmed++;
        s_open_page_next = off + 1U;
        if ((s_open_page_next % ROM_DUALBOOT_FAKE_PAGE_SIZE) == 0U) {
            s_page[page] = PAGE_CLOSED;
        }
    }
    return ROM_DUALBOOT_OK;
}

static void close_open_page(void)
{
    for (uint32_t p = 0U; p < FAKE_PAGES; p++) {
        if (s_page[p] == PAGE_OPEN) {
            s_page[p] = PAGE_CLOSED;
        }
    }
}

static rom_dualboot_status_t erase(uint32_t offset, uint32_t len)
{
    if (((offset % s_sector_size) != 0U) || ((len % s_sector_size) != 0U) ||
        !range_ok(offset, len)) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    if (s_powered_off) {
        return ROM_DUALBOOT_ERR_IO;
    }
    (void)memset(&s_flash[offset], 0xFF, len);
    (void)memset(&s_page[offset / ROM_DUALBOOT_FAKE_PAGE_SIZE], PAGE_ERASED,
                 len / ROM_DUALBOOT_FAKE_PAGE_SIZE);
    for (uint32_t i = 0U; i < 2U; i++) {
        uint32_t base = image_base(i);
        if ((offset < (base + s_image_offset)) && ((offset + len) > base)) {
            s_corrupt[i] = false;
        }
    }
    return ROM_DUALBOOT_OK;
}

/* ---- port API ---- */

rom_dualboot_status_t rom_dualboot_port_init(void)
{
    if (s_fail_init) {
        s_fail_init = false;
        return ROM_DUALBOOT_ERR_INTERNAL;
    }
    return ROM_DUALBOOT_OK;
}

uint32_t rom_dualboot_port_image_offset(void)
{
    return s_image_offset;
}

uint32_t rom_dualboot_port_running_image(void)
{
    return s_running;
}

uint32_t rom_dualboot_port_sector_size(void)
{
    return s_sector_size;
}

bool rom_dualboot_fake_set_sector_size(uint32_t sector_size)
{
    if ((sector_size < ROM_DUALBOOT_FAKE_SECTOR_SIZE) ||
        ((sector_size & (sector_size - 1U)) != 0U) || ((s_image_offset % sector_size) != 0U)) {
        return false;
    }
    s_sector_size = sector_size;
    return true;
}

rom_dualboot_status_t rom_dualboot_port_erase(uint32_t offset, uint32_t len)
{
    s_erase_calls++;
    if (s_fail_erase) {
        s_fail_erase = false;
        return ROM_DUALBOOT_ERR_IO;
    }
    if (s_fail_erase_nth != 0U) {
        s_fail_erase_nth--;
        if (s_fail_erase_nth == 0U) {
            return ROM_DUALBOOT_ERR_IO;
        }
    }
    return erase(offset, len);
}

rom_dualboot_status_t rom_dualboot_port_write(uint32_t offset, const uint8_t *data, uint32_t len)
{
    if ((data == NULL) || !range_ok(offset, len)) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    if (s_fail_write) {
        s_fail_write = false;
        return ROM_DUALBOOT_ERR_IO;
    }
    return program(offset, data, len);
}

rom_dualboot_status_t rom_dualboot_port_flush(void)
{
    if (s_fail_flush) {
        s_fail_flush = false;
        return ROM_DUALBOOT_ERR_IO;
    }
    if (s_powered_off) {
        return ROM_DUALBOOT_ERR_IO;
    }
    close_open_page();
    return ROM_DUALBOOT_OK;
}

rom_dualboot_status_t rom_dualboot_port_read(uint32_t offset, uint8_t *dst, uint32_t len)
{
    if ((dst == NULL) || !range_ok(offset, len)) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    if (s_fail_read) {
        s_fail_read = false;
        return ROM_DUALBOOT_ERR_IO;
    }
    (void)memcpy(dst, &s_flash[offset], len);
    return ROM_DUALBOOT_OK;
}

rom_dualboot_status_t rom_dualboot_port_sb3_init(void)
{
    s_sb3_active = true;
    s_sb3_received = 0U;
    s_sb3_total = 0U;
    s_sb3_payload_len = 0U;
    s_sb3_setup_blocks = 0U;
    return ROM_DUALBOOT_OK;
}

/* Offsets of the fake fields in the certificate block area of block 0. */
#define FAKE_SB3_PAYLOAD_LEN_OFF (ROM_DUALBOOT_SB3_HDR_SIZE + 32U)
#define FAKE_SB3_SETUP_OFF (FAKE_SB3_PAYLOAD_LEN_OFF + 4U)

static rom_dualboot_status_t sb3_execute(void)
{
    uint32_t target = (s_running == 0U) ? s_image_offset : 0U;
    uint32_t area = s_layout.header_size + s_sb3_payload_len;
    uint32_t blk =
        ROM_DUALBOOT_FAKE_SB3_BLOCK0_LEN + (s_sb3_setup_blocks * ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE);
    rom_dualboot_status_t st;

    area = ((area + s_sector_size - 1U) / s_sector_size) * s_sector_size;
    st = erase(target, area);
    for (uint32_t off = 0U; (st == ROM_DUALBOOT_OK) && (off < s_sb3_payload_len);
         off += ROM_DUALBOOT_FAKE_SB3_BLOCK_DATA) {
        uint32_t n = s_sb3_payload_len - off;

        n = (n < ROM_DUALBOOT_FAKE_SB3_BLOCK_DATA) ? n : ROM_DUALBOOT_FAKE_SB3_BLOCK_DATA;
        st = program(target + s_layout.header_size + off,
                     &s_sb3_buf[blk + ROM_DUALBOOT_FAKE_SB3_BLOCK_HDR], n);
        blk += ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE;
    }
    if (st == ROM_DUALBOOT_OK) {
        close_open_page();
        st = program(target + s_layout.fcb_offset,
                     &s_flash[image_base(s_running) + s_layout.fcb_offset], s_layout.fcb_size);
        close_open_page();
    }
    return st;
}

/* Parse block 0 once it is complete; returns MORE_DATA while it is not. */
static rom_dualboot_status_t sb3_parse_block0(void)
{
    uint32_t block0 = 0U;

    if (s_sb3_received < ROM_DUALBOOT_FAKE_SB3_BLOCK0_LEN) {
        return ROM_DUALBOOT_MORE_DATA;
    }
    block0 = get_le32(&s_sb3_buf[ROM_DUALBOOT_SB3_HDR_BLOCK0_LEN]);
    if ((get_le32(s_sb3_buf) != ROM_DUALBOOT_SB3_MAGIC) ||
        (block0 != ROM_DUALBOOT_FAKE_SB3_BLOCK0_LEN) ||
        (get_le32(&s_sb3_buf[ROM_DUALBOOT_SB3_HDR_BLOCK_SIZE]) !=
         ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE)) {
        return ROM_DUALBOOT_ERR_SIGNATURE; /* malformed container */
    }
    s_sb3_total = block0 + (get_le32(&s_sb3_buf[ROM_DUALBOOT_SB3_HDR_BLOCK_COUNT]) *
                            ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE);
    s_sb3_payload_len = get_le32(&s_sb3_buf[FAKE_SB3_PAYLOAD_LEN_OFF]);
    s_sb3_setup_blocks = get_le32(&s_sb3_buf[FAKE_SB3_SETUP_OFF]);
    if ((s_sb3_total > sizeof(s_sb3_buf)) ||
        (ROM_DUALBOOT_FAKE_SB3_SIZE(s_sb3_payload_len, s_sb3_setup_blocks) != s_sb3_total)) {
        return ROM_DUALBOOT_ERR_SIGNATURE;
    }
    if (s_sb3_mode == ROM_DUALBOOT_FAKE_SB3_FAIL_SIGNATURE) {
        return ROM_DUALBOOT_ERR_SIGNATURE;
    }
    if (s_sb3_mode == ROM_DUALBOOT_FAKE_SB3_FAIL_ROLLBACK) {
        return ROM_DUALBOOT_ERR_ROLLBACK;
    }
    return ROM_DUALBOOT_OK;
}

static bool ok_per_part(void)
{
    return (s_sb3_mode == ROM_DUALBOOT_FAKE_SB3_OK_PER_PART) ||
           (s_sb3_mode == ROM_DUALBOOT_FAKE_SB3_LENIENT);
}

rom_dualboot_status_t rom_dualboot_port_sb3_pump(const uint8_t *data, uint32_t len)
{
    rom_dualboot_status_t st;

    if (s_sb3_pump_calls < ROM_DUALBOOT_FAKE_SB3_MAX_PUMPS) {
        s_sb3_pump_sizes[s_sb3_pump_calls] = len;
    }
    s_sb3_pump_calls++;
    if (!s_sb3_active || (data == NULL)) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    if ((s_sb3_total != 0U) && (s_sb3_received >= s_sb3_total)) {
        return ROM_DUALBOOT_ERR_PARAM; /* container already complete */
    }
    if ((s_sb3_received + len) > sizeof(s_sb3_buf)) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    (void)memcpy(&s_sb3_buf[s_sb3_received], data, len);
    s_sb3_received += len;
    if (s_sb3_total == 0U) {
        st = sb3_parse_block0();
        if (st != ROM_DUALBOOT_OK) {
            s_sb3_active = (st == ROM_DUALBOOT_MORE_DATA);
            if (st == ROM_DUALBOOT_MORE_DATA && ok_per_part()) {
                return ROM_DUALBOOT_OK;
            }
            return st;
        }
    }
    if (s_sb3_received < s_sb3_total) {
        return ok_per_part() ? ROM_DUALBOOT_OK : ROM_DUALBOOT_MORE_DATA;
    }
    return sb3_execute();
}

rom_dualboot_status_t rom_dualboot_port_sb3_finalize(void)
{
    bool complete = s_sb3_active && (s_sb3_total != 0U) && (s_sb3_received >= s_sb3_total);

    s_sb3_active = false;
    if (s_sb3_mode == ROM_DUALBOOT_FAKE_SB3_LENIENT) {
        return ROM_DUALBOOT_OK;
    }
    return complete ? ROM_DUALBOOT_OK : ROM_DUALBOOT_ERR_INTERNAL;
}

/* ---- test controls ---- */

void rom_dualboot_fake_reset(uint32_t image_offset)
{
    (void)memset(s_flash, 0xFF, sizeof(s_flash));
    (void)memset(s_page, PAGE_ERASED, sizeof(s_page));
    s_open_page_next = 0U;
    s_image_offset = (image_offset <= ROM_DUALBOOT_FAKE_MAX_IMAGE_OFFSET) ? image_offset : 0U;
    s_layout = s_default_layout;
    s_sector_size = ROM_DUALBOOT_FAKE_SECTOR_SIZE;
    s_running = 0U;
    s_corrupt[0] = false;
    s_corrupt[1] = false;
    s_fail_erase = false;
    s_fail_erase_nth = 0U;
    s_fail_write = false;
    s_fail_flush = false;
    s_fail_read = false;
    s_fail_init = false;
    s_power_cut_armed = false;
    s_power_budget = 0U;
    s_powered_off = false;
    s_erase_calls = 0U;
    s_bytes_programmed = 0U;
    s_sb3_mode = ROM_DUALBOOT_FAKE_SB3_OK;
    s_sb3_active = false;
    s_sb3_pump_calls = 0U;
    (void)memset(s_sb3_pump_sizes, 0, sizeof(s_sb3_pump_sizes));
}

void rom_dualboot_fake_set_running(uint32_t image_index)
{
    s_running = (image_index == 0U) ? 0U : 1U;
}

uint8_t *rom_dualboot_fake_flash(uint32_t offset)
{
    return (offset < FAKE_FLASH_SIZE) ? &s_flash[offset] : NULL;
}

uint32_t rom_dualboot_fake_encode_version(uint16_t version)
{
    return (uint32_t)version | ((uint32_t)(uint16_t)~version << 16);
}

/* Port: RW61x version word encoding (same as rom_dualboot_fake_encode_version()). */
uint32_t rom_dualboot_port_version_encode(uint16_t version)
{
    return (uint32_t)version | ((uint32_t)(uint16_t)~version << 16);
}

bool rom_dualboot_port_version_decode(uint32_t word, uint16_t *out_version)
{
    if (word == ROM_DUALBOOT_VERSION_UNPROGRAMMED || ((word >> 16) ^ (word & 0xFFFFU)) != 0xFFFFU) {
        return false;
    }
    *out_version = (uint16_t)(word & 0xFFFFU);
    return true;
}

void rom_dualboot_fake_seed_image(uint32_t image_index, uint32_t version_word, uint32_t mbi_type,
                                  uint32_t body_len)
{
    uint32_t base = image_base(image_index);
    uint8_t *img = &s_flash[base];

    (void)erase(base, s_image_offset);
    for (uint32_t i = 0U; i < s_layout.fcb_size; i++) {
        img[s_layout.fcb_offset + i] = (uint8_t)(0xC0U + (i & 0x0FU));
    }
    for (uint32_t i = 0U; i < body_len; i++) {
        img[s_layout.header_size + i] = (uint8_t)(i * 7U + image_index);
    }
    if (body_len >= ROM_DUALBOOT_MBI_MIN_SIZE) {
        put_le32(&img[s_layout.header_size + ROM_DUALBOOT_MBI_LENGTH_OFFSET], body_len);
        put_le32(&img[s_layout.header_size + ROM_DUALBOOT_MBI_TYPE_OFFSET], mbi_type);
    }
    put_le32(&img[s_layout.version_offset], version_word);
    /* Close only pages holding programmed bytes (an erased version page stays writable). */
    for (uint32_t off = 0U; off < (s_layout.header_size + body_len);
         off += ROM_DUALBOOT_FAKE_PAGE_SIZE) {
        for (uint32_t i = 0U; i < ROM_DUALBOOT_FAKE_PAGE_SIZE; i++) {
            if (img[off + i] != 0xFFU) {
                s_page[(base + off) / ROM_DUALBOOT_FAKE_PAGE_SIZE] = PAGE_CLOSED;
                break;
            }
        }
    }
    s_corrupt[image_index & 1U] = false;
}

uint32_t rom_dualboot_fake_version_word(uint32_t image_index)
{
    return get_le32(&s_flash[image_base(image_index) + s_layout.version_offset]);
}

void rom_dualboot_fake_corrupt_image(uint32_t image_index)
{
    s_corrupt[image_index & 1U] = true;
}

static bool version_valid(uint32_t w)
{
    return (w != ROM_DUALBOOT_VERSION_UNPROGRAMMED) && (((w >> 16) ^ (w & 0xFFFFU)) == 0xFFFFU);
}

uint32_t rom_dualboot_fake_boot(void)
{
    uint32_t w0 = rom_dualboot_fake_version_word(0U);
    uint32_t w1 = rom_dualboot_fake_version_word(1U);
    bool v0 = version_valid(w0) && !s_corrupt[0];
    bool v1 = version_valid(w1) && !s_corrupt[1];
    uint32_t sel = 0U;

    s_powered_off = false;
    s_power_cut_armed = false;
    s_sb3_active = false;
    close_open_page();
    if (s_image_offset == 0U) {
        sel = 0U;
    } else if (v0 && v1) {
        sel = ((w1 & 0xFFFFU) > (w0 & 0xFFFFU)) ? 1U : 0U;
    } else if (v1) {
        sel = 1U;
    } else {
        sel = 0U;
    }
    s_running = sel;
    return sel;
}

void rom_dualboot_fake_fail_next_erase(void)
{
    s_fail_erase = true;
}

void rom_dualboot_fake_fail_nth_erase(uint32_t n)
{
    s_fail_erase_nth = n;
}

void rom_dualboot_fake_fail_next_write(void)
{
    s_fail_write = true;
}

void rom_dualboot_fake_fail_next_flush(void)
{
    s_fail_flush = true;
}

void rom_dualboot_fake_fail_next_read(void)
{
    s_fail_read = true;
}

void rom_dualboot_fake_fail_init(void)
{
    s_fail_init = true;
}

void rom_dualboot_fake_power_cut_after(uint32_t budget)
{
    s_power_cut_armed = true;
    s_power_budget = budget;
}

void rom_dualboot_fake_sb3_set_mode(rom_dualboot_fake_sb3_mode_t mode)
{
    s_sb3_mode = mode;
}

uint32_t rom_dualboot_fake_sb3_build_ex(uint8_t *buf, uint32_t size, const uint8_t *payload,
                                        uint32_t payload_len, uint32_t setup_blocks,
                                        const char *description)
{
    uint32_t total = ROM_DUALBOOT_FAKE_SB3_SIZE(payload_len, setup_blocks);
    uint32_t blocks = (total - ROM_DUALBOOT_FAKE_SB3_BLOCK0_LEN) / ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE;
    uint32_t blk =
        ROM_DUALBOOT_FAKE_SB3_BLOCK0_LEN + (setup_blocks * ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE);

    if ((buf == NULL) || (size < total)) {
        return 0U;
    }
    (void)memset(buf, 0, total);
    put_le32(buf, ROM_DUALBOOT_SB3_MAGIC);
    put_le32(&buf[4], 0x00030001UL); /* format version 3.1 */
    put_le32(&buf[ROM_DUALBOOT_SB3_HDR_BLOCK_COUNT], blocks);
    put_le32(&buf[ROM_DUALBOOT_SB3_HDR_BLOCK_SIZE], ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE);
    put_le32(&buf[ROM_DUALBOOT_SB3_HDR_BLOCK0_LEN], ROM_DUALBOOT_FAKE_SB3_BLOCK0_LEN);
    put_le32(&buf[36], 6UL); /* image type: regular SB3.1 */
    if (description != NULL) {
        (void)memcpy(&buf[ROM_DUALBOOT_SB3_HDR_DESCRIPTION], description,
                     ROM_DUALBOOT_SB3_HDR_DESCRIPTION_LEN);
    }
    put_le32(&buf[FAKE_SB3_PAYLOAD_LEN_OFF], payload_len);
    put_le32(&buf[FAKE_SB3_SETUP_OFF], setup_blocks);
    for (uint32_t off = 0U; off < payload_len; off += ROM_DUALBOOT_FAKE_SB3_BLOCK_DATA) {
        uint32_t n = payload_len - off;

        n = (n < ROM_DUALBOOT_FAKE_SB3_BLOCK_DATA) ? n : ROM_DUALBOOT_FAKE_SB3_BLOCK_DATA;
        (void)memcpy(&buf[blk + ROM_DUALBOOT_FAKE_SB3_BLOCK_HDR], &payload[off], n);
        blk += ROM_DUALBOOT_FAKE_SB3_BLOCK_SIZE;
    }
    return total;
}

uint32_t rom_dualboot_fake_sb3_build(uint8_t *buf, uint32_t size, const uint8_t *payload,
                                     uint32_t payload_len)
{
    return rom_dualboot_fake_sb3_build_ex(buf, size, payload, payload_len, 0U, NULL);
}

uint32_t rom_dualboot_fake_erase_calls(void)
{
    return s_erase_calls;
}

uint32_t rom_dualboot_fake_bytes_programmed(void)
{
    return s_bytes_programmed;
}

uint32_t rom_dualboot_fake_sb3_pump_calls(void)
{
    return s_sb3_pump_calls;
}

uint32_t rom_dualboot_fake_sb3_pump_size(uint32_t n)
{
    return (n < ROM_DUALBOOT_FAKE_SB3_MAX_PUMPS) ? s_sb3_pump_sizes[n] : 0U;
}

bool rom_dualboot_fake_is_erased(uint32_t offset, uint32_t len)
{
    if (!range_ok(offset, len)) {
        return false;
    }
    for (uint32_t i = 0U; i < len; i++) {
        if (s_flash[offset + i] != 0xFFU) {
            return false;
        }
    }
    return true;
}

const rom_dualboot_layout_t *rom_dualboot_port_layout(void)
{
    return &s_layout;
}

const rom_dualboot_ram_area_t *rom_dualboot_port_sb3_ram(void)
{
    static const rom_dualboot_ram_area_t area = {
        .addr = ROM_DUALBOOT_FAKE_SB3_RAM_ADDR,
        .size = ROM_DUALBOOT_FAKE_SB3_RAM_SIZE,
    };

    return &area;
}

bool rom_dualboot_fake_set_layout(const rom_dualboot_layout_t *layout)
{
    if ((layout == NULL) || (layout->header_size == 0U) ||
        ((layout->header_size % ROM_DUALBOOT_FAKE_SECTOR_SIZE) != 0U) ||
        ((layout->fcb_offset + layout->fcb_size) > layout->header_size) ||
        ((layout->version_offset + sizeof(uint32_t)) > layout->header_size)) {
        return false;
    }
    s_layout = *layout;
    return true;
}
