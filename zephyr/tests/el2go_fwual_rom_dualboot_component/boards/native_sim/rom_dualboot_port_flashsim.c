/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Flash-simulator implementation of the FWUAL ROM dual-image boot port for native_sim component
 * tests.
 *
 * The two dual-image boot areas live in `dualboot_partition` (image 1 at
 * ROM_DUALBOOT_CT_IMAGE_OFFSET).
 * Port offsets are relative to the start of that partition, like physical flash offsets on the
 * device. Writes go through the Zephyr flash API (the simulator refuses double programming). The
 * SB3 loader is not emulated (ROM_DUALBOOT_ERR_UNSUPPORTED); SB3 is covered by the unit tests.
 * Boot selection after a simulated reset is done by rom_dualboot_ct_boot().
 */

#include <string.h>
#include <zephyr/storage/flash_map.h>

#include "rom_dualboot_ct_port.h"
#include "rom_dualboot_port.h"

#define CT_SECTOR_SIZE 0x1000UL
#define CT_AREA_SIZE (2UL * ROM_DUALBOOT_CT_IMAGE_OFFSET)

/* The emulated device uses the RW61x image header layout. */
static const rom_dualboot_layout_t s_layout = {
    .header_size = 0x1000U,
    .fcb_offset = 0x400U,
    .fcb_size = 0x200U,
    .version_offset = 0x600U,
};
/* SB3 RAM area of the emulated device (the RW61x default). */
static const rom_dualboot_ram_area_t s_sb3_ram = {
    .addr = 0x2003FE00U,
    .size = 0x200U,
};

static const struct flash_area *s_fa;
static uint32_t s_running;
static bool s_corrupt[2];

static bool range_ok(uint32_t offset, uint32_t len)
{
    return (offset <= CT_AREA_SIZE) && (len <= (CT_AREA_SIZE - offset));
}

static rom_dualboot_status_t open_area(void)
{
    if (s_fa != NULL) {
        return ROM_DUALBOOT_OK;
    }
    return (flash_area_open(PARTITION_ID(dualboot_partition), &s_fa) == 0) ? ROM_DUALBOOT_OK :
                                                                             ROM_DUALBOOT_ERR_IO;
}

const rom_dualboot_layout_t *rom_dualboot_port_layout(void)
{
    return &s_layout;
}

const rom_dualboot_ram_area_t *rom_dualboot_port_sb3_ram(void)
{
    return &s_sb3_ram;
}

rom_dualboot_status_t rom_dualboot_port_init(void)
{
    return open_area();
}

uint32_t rom_dualboot_port_image_offset(void)
{
    return ROM_DUALBOOT_CT_IMAGE_OFFSET;
}

uint32_t rom_dualboot_port_running_image(void)
{
    return s_running;
}

uint32_t rom_dualboot_port_sector_size(void)
{
    return CT_SECTOR_SIZE;
}

rom_dualboot_status_t rom_dualboot_port_erase(uint32_t offset, uint32_t len)
{
    if (((offset % CT_SECTOR_SIZE) != 0U) || ((len % CT_SECTOR_SIZE) != 0U) ||
        !range_ok(offset, len)) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    if (open_area() != ROM_DUALBOOT_OK) {
        return ROM_DUALBOOT_ERR_IO;
    }
    /* Erasing (part of) an image area removes an emulated corruption of that image. */
    if ((len != 0U) && (offset < ROM_DUALBOOT_CT_IMAGE_OFFSET)) {
        s_corrupt[0] = false;
    }
    if ((len != 0U) && ((offset + len) > ROM_DUALBOOT_CT_IMAGE_OFFSET)) {
        s_corrupt[1] = false;
    }
    return (flash_area_erase(s_fa, offset, len) == 0) ? ROM_DUALBOOT_OK : ROM_DUALBOOT_ERR_IO;
}

rom_dualboot_status_t rom_dualboot_port_write(uint32_t offset, const uint8_t *data, uint32_t len)
{
    if ((data == NULL) || !range_ok(offset, len)) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    if (open_area() != ROM_DUALBOOT_OK) {
        return ROM_DUALBOOT_ERR_IO;
    }
    return (flash_area_write(s_fa, offset, data, len) == 0) ? ROM_DUALBOOT_OK : ROM_DUALBOOT_ERR_IO;
}

rom_dualboot_status_t rom_dualboot_port_flush(void)
{
    return ROM_DUALBOOT_OK; /* the simulator programs immediately */
}

rom_dualboot_status_t rom_dualboot_port_read(uint32_t offset, uint8_t *dst, uint32_t len)
{
    if ((dst == NULL) || !range_ok(offset, len)) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    if (open_area() != ROM_DUALBOOT_OK) {
        return ROM_DUALBOOT_ERR_IO;
    }
    return (flash_area_read(s_fa, offset, dst, len) == 0) ? ROM_DUALBOOT_OK : ROM_DUALBOOT_ERR_IO;
}

rom_dualboot_status_t rom_dualboot_port_sb3_init(void)
{
    return ROM_DUALBOOT_ERR_UNSUPPORTED;
}

rom_dualboot_status_t rom_dualboot_port_sb3_pump(const uint8_t *data, uint32_t len)
{
    (void)data;
    (void)len;
    return ROM_DUALBOOT_ERR_UNSUPPORTED;
}

rom_dualboot_status_t rom_dualboot_port_sb3_finalize(void)
{
    return ROM_DUALBOOT_ERR_UNSUPPORTED;
}

/* ---- test controls (rom_dualboot_ct_port.h) ---- */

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

uint32_t rom_dualboot_ct_version_word(uint32_t image_index)
{
    uint32_t w = ROM_DUALBOOT_VERSION_UNPROGRAMMED;
    uint32_t base = (image_index == 0U) ? 0U : ROM_DUALBOOT_CT_IMAGE_OFFSET;

    (void)rom_dualboot_port_read(base + s_layout.version_offset, (uint8_t *)&w, sizeof(w));
    return w;
}

void rom_dualboot_ct_reset_device(uint16_t running_version)
{
    uint8_t fcb[0x200U]; /* s_layout.fcb_size */
    uint32_t w = (uint32_t)running_version | ((uint32_t)(uint16_t)~running_version << 16);
    const struct flash_area *nvs = NULL;

    /* Fresh device: empty FWUAL state storage (NVS) ... */
    if (flash_area_open(PARTITION_ID(storage_partition), &nvs) == 0) {
        (void)flash_area_erase(nvs, 0, nvs->fa_size);
        flash_area_close(nvs);
    }
    /* ... and only image 0 programmed. */
    if (open_area() != ROM_DUALBOOT_OK) {
        return;
    }
    (void)flash_area_erase(s_fa, 0, CT_AREA_SIZE);
    for (uint32_t i = 0U; i < sizeof(fcb); i++) {
        fcb[i] = (uint8_t)(0xC0U + (i & 0x0FU));
    }
    (void)flash_area_write(s_fa, s_layout.fcb_offset, fcb, sizeof(fcb));
    (void)flash_area_write(s_fa, s_layout.version_offset, &w, sizeof(w));
    s_running = 0U;
    s_corrupt[0] = false;
    s_corrupt[1] = false;
}

void rom_dualboot_ct_corrupt_image(uint32_t image_index)
{
    s_corrupt[image_index & 1U] = true;
}

static bool valid(uint32_t w)
{
    return (w != ROM_DUALBOOT_VERSION_UNPROGRAMMED) && (((w >> 16) ^ (w & 0xFFFFU)) == 0xFFFFU);
}

uint32_t rom_dualboot_ct_boot(void)
{
    uint32_t w0 = rom_dualboot_ct_version_word(0U);
    uint32_t w1 = rom_dualboot_ct_version_word(1U);
    bool v0 = valid(w0) && !s_corrupt[0];
    bool v1 = valid(w1) && !s_corrupt[1];

    if (v0 && v1) {
        s_running = ((w1 & 0xFFFFU) > (w0 & 0xFFFFU)) ? 1U : 0U;
    } else {
        s_running = v1 ? 1U : 0U;
    }
    return s_running;
}
