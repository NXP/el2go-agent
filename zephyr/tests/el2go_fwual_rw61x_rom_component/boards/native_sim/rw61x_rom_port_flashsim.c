/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Flash-simulator implementation of the FWUAL RW61x ROM port for native_sim component tests.
 *
 * The two dual-image boot areas live in `dualboot_partition` (image 1 at RW61X_CT_IMAGE_OFFSET).
 * Port offsets are relative to the start of that partition, like physical flash offsets on the
 * device. Writes go through the Zephyr flash API (the simulator refuses double programming). The
 * SB3 loader is not emulated (RW61X_ROM_ERR_UNSUPPORTED); SB3 is covered by the unit tests.
 * Boot selection after a simulated reset is done by rw61x_ct_boot().
 */

#include <string.h>
#include <zephyr/storage/flash_map.h>

#include "rw61x_ct_port.h"
#include "rw61x_rom_port.h"

#define CT_SECTOR_SIZE 0x1000UL
#define CT_AREA_SIZE (2UL * RW61X_CT_IMAGE_OFFSET)

static const struct flash_area *s_fa;
static uint32_t s_running;
static bool s_corrupt[2];

static bool range_ok(uint32_t offset, uint32_t len)
{
    return (offset <= CT_AREA_SIZE) && (len <= (CT_AREA_SIZE - offset));
}

static rw61x_rom_status_t open_area(void)
{
    if (s_fa != NULL) {
        return RW61X_ROM_OK;
    }
    return (flash_area_open(PARTITION_ID(dualboot_partition), &s_fa) == 0) ? RW61X_ROM_OK :
                                                                             RW61X_ROM_ERR_IO;
}

rw61x_rom_status_t rw61x_rom_port_init(void)
{
    return open_area();
}

uint32_t rw61x_rom_port_image_offset(void)
{
    return RW61X_CT_IMAGE_OFFSET;
}

uint32_t rw61x_rom_port_running_image(void)
{
    return s_running;
}

rw61x_rom_status_t rw61x_rom_port_erase(uint32_t offset, uint32_t len)
{
    if (((offset % CT_SECTOR_SIZE) != 0U) || ((len % CT_SECTOR_SIZE) != 0U) ||
        !range_ok(offset, len)) {
        return RW61X_ROM_ERR_PARAM;
    }
    if (open_area() != RW61X_ROM_OK) {
        return RW61X_ROM_ERR_IO;
    }
    /* Erasing (part of) an image area removes an emulated corruption of that image. */
    if ((len != 0U) && (offset < RW61X_CT_IMAGE_OFFSET)) {
        s_corrupt[0] = false;
    }
    if ((len != 0U) && ((offset + len) > RW61X_CT_IMAGE_OFFSET)) {
        s_corrupt[1] = false;
    }
    return (flash_area_erase(s_fa, offset, len) == 0) ? RW61X_ROM_OK : RW61X_ROM_ERR_IO;
}

rw61x_rom_status_t rw61x_rom_port_write(uint32_t offset, const uint8_t *data, uint32_t len)
{
    if ((data == NULL) || !range_ok(offset, len)) {
        return RW61X_ROM_ERR_PARAM;
    }
    if (open_area() != RW61X_ROM_OK) {
        return RW61X_ROM_ERR_IO;
    }
    return (flash_area_write(s_fa, offset, data, len) == 0) ? RW61X_ROM_OK : RW61X_ROM_ERR_IO;
}

rw61x_rom_status_t rw61x_rom_port_flush(void)
{
    return RW61X_ROM_OK; /* the simulator programs immediately */
}

rw61x_rom_status_t rw61x_rom_port_read(uint32_t offset, uint8_t *dst, uint32_t len)
{
    if ((dst == NULL) || !range_ok(offset, len)) {
        return RW61X_ROM_ERR_PARAM;
    }
    if (open_area() != RW61X_ROM_OK) {
        return RW61X_ROM_ERR_IO;
    }
    return (flash_area_read(s_fa, offset, dst, len) == 0) ? RW61X_ROM_OK : RW61X_ROM_ERR_IO;
}

rw61x_rom_status_t rw61x_rom_port_sb3_init(void)
{
    return RW61X_ROM_ERR_UNSUPPORTED;
}

rw61x_rom_status_t rw61x_rom_port_sb3_pump(const uint8_t *data, uint32_t len)
{
    (void)data;
    (void)len;
    return RW61X_ROM_ERR_UNSUPPORTED;
}

rw61x_rom_status_t rw61x_rom_port_sb3_finalize(void)
{
    return RW61X_ROM_ERR_UNSUPPORTED;
}

/* ---- test controls (rw61x_ct_port.h) ---- */

uint32_t rw61x_ct_version_word(uint32_t image_index)
{
    uint32_t w = RW61X_ROM_VERSION_UNPROGRAMMED;
    uint32_t base = (image_index == 0U) ? 0U : RW61X_CT_IMAGE_OFFSET;

    (void)rw61x_rom_port_read(base + RW61X_ROM_VERSION_OFFSET, (uint8_t *)&w, sizeof(w));
    return w;
}

void rw61x_ct_reset_device(uint16_t running_version)
{
    uint8_t fcb[RW61X_ROM_FCB_SIZE];
    uint32_t w = (uint32_t)running_version | ((uint32_t)(uint16_t)~running_version << 16);
    const struct flash_area *nvs = NULL;

    /* Fresh device: empty FWUAL state storage (NVS) ... */
    if (flash_area_open(PARTITION_ID(storage_partition), &nvs) == 0) {
        (void)flash_area_erase(nvs, 0, nvs->fa_size);
        flash_area_close(nvs);
    }
    /* ... and only image 0 programmed. */
    if (open_area() != RW61X_ROM_OK) {
        return;
    }
    (void)flash_area_erase(s_fa, 0, CT_AREA_SIZE);
    for (uint32_t i = 0U; i < sizeof(fcb); i++) {
        fcb[i] = (uint8_t)(0xC0U + (i & 0x0FU));
    }
    (void)flash_area_write(s_fa, RW61X_ROM_FCB_OFFSET, fcb, sizeof(fcb));
    (void)flash_area_write(s_fa, RW61X_ROM_VERSION_OFFSET, &w, sizeof(w));
    s_running = 0U;
    s_corrupt[0] = false;
    s_corrupt[1] = false;
}

void rw61x_ct_corrupt_image(uint32_t image_index)
{
    s_corrupt[image_index & 1U] = true;
}

static bool valid(uint32_t w)
{
    return (w != RW61X_ROM_VERSION_UNPROGRAMMED) && (((w >> 16) ^ (w & 0xFFFFU)) == 0xFFFFU);
}

uint32_t rw61x_ct_boot(void)
{
    uint32_t w0 = rw61x_ct_version_word(0U);
    uint32_t w1 = rw61x_ct_version_word(1U);
    bool v0 = valid(w0) && !s_corrupt[0];
    bool v1 = valid(w1) && !s_corrupt[1];

    if (v0 && v1) {
        s_running = ((w1 & 0xFFFFU) > (w0 & 0xFFFFU)) ? 1U : 0U;
    } else {
        s_running = v1 ? 1U : 0U;
    }
    return s_running;
}
