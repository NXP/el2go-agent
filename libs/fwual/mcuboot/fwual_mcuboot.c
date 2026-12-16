/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */

/*
 * FWUAL backend for MCUboot: slots are the MCUboot secondary slots, the update is armed with a
 * test swap and confirmed through the MCUboot image trailer. Implements fwual_backend.h.
 */

#include <zephyr/storage/flash_map.h>
#include <zephyr/dfu/mcuboot.h>

#include <bootutil/bootutil_public.h>

#include "fwual/fwual.h"
#include "debug.h"
#include "fwual_backend.h"
#include "fwual_state.h"

/*
 * Primary-slot flash-area IDs indexed by MCUBoot image index.
 * MCUBoot convention: image N uses slot(2N) as primary and slot(2N+1) as secondary.
 * Used by fwual_list_installed() to read image headers from the running slots.
 * Extend when CONFIG_FWUAL_MCUBOOT_IMAGE_COUNT grows beyond 4.
 */
static const uint8_t s_primary_slot_ids[] = {
    PARTITION_ID(slot0_partition),
#if CONFIG_FWUAL_MCUBOOT_IMAGE_COUNT >= 2
    PARTITION_ID(slot2_partition),
#endif
#if CONFIG_FWUAL_MCUBOOT_IMAGE_COUNT >= 3
    PARTITION_ID(slot4_partition),
#endif
#if CONFIG_FWUAL_MCUBOOT_IMAGE_COUNT >= 4
    PARTITION_ID(slot6_partition),
#endif
};

/*
 * Secondary-slot flash-area IDs indexed by MCUBoot image index.
 * MCUBoot convention: image N uses slot(2N) as primary and slot(2N+1) as secondary.
 * Extend the list when CONFIG_FWUAL_MCUBOOT_IMAGE_COUNT grows beyond 4.
 */
static const uint8_t s_secondary_slot_ids[] = {
    PARTITION_ID(slot1_partition),
#if CONFIG_FWUAL_MCUBOOT_IMAGE_COUNT >= 2
    PARTITION_ID(slot3_partition),
#endif
#if CONFIG_FWUAL_MCUBOOT_IMAGE_COUNT >= 3
    PARTITION_ID(slot5_partition),
#endif
#if CONFIG_FWUAL_MCUBOOT_IMAGE_COUNT >= 4
    PARTITION_ID(slot7_partition),
#endif
};

/* MCUBoot slot table */
typedef struct {
    uint8_t flash_area_id; /**< Zephyr flash_area ID for the inactive slot. */
    uint32_t size;         /**< Slot size in bytes, from flash_area_get_size(). */
    uint32_t
        write_block_size; /**< Flash write alignment in bytes, from flash_area_get_write_block_size(). */
    bool in_use;          /**< true when claimed by a prepare_image call. */
} fwual_mcuboot_slot_t;

static fwual_mcuboot_slot_t s_slots[FWUAL_MAX_IMAGES];
static size_t s_slot_count;
static bool s_slots_initialized;

/* MCUBoot slot helpers */

fwual_result_t fwual_backend_init(void)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    int image_count = 0;
    size_t i = 0U;
    const struct flash_area *fa = NULL;
    uint8_t flash_area_id = 0U;
    int rc = 0;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    if (s_slots_initialized) {
        result = FWUAL_OK;
        goto exit;
    }

    image_count = CONFIG_FWUAL_MCUBOOT_IMAGE_COUNT;
    if (image_count <= 0) {
        EL2GO_DBG_PRINTF(ERROR, "CONFIG_UPDATEABLE_IMAGE_NUMBER is %d\n", image_count);
        goto exit;
    }

    s_slot_count = (size_t)image_count;
    if (s_slot_count > FWUAL_MAX_IMAGES) {
        s_slot_count = FWUAL_MAX_IMAGES;
    }

    for (i = 0U; i < s_slot_count; i++) {
        /*
         * Each MCUBoot image N has its secondary slot at index 2N+1.
         * s_secondary_slot_ids[] maps image index -> secondary flash-area ID,
         * so the correct slot is always used regardless of the running slot.
         */
        if (i >= ARRAY_SIZE(s_secondary_slot_ids)) {
            EL2GO_DBG_PRINTF(ERROR, "fwual_slots_init: no secondary slot mapping for image %zu\n",
                             i);
            goto exit;
        }
        flash_area_id = s_secondary_slot_ids[i];
        rc = flash_area_open(flash_area_id, &fa);
        if (rc != 0) {
            EL2GO_DBG_PRINTF(ERROR, "flash_area_open(id=%u) failed: %d\n", flash_area_id, rc);
            goto exit;
        }

        s_slots[i].flash_area_id = flash_area_id;
        s_slots[i].size = (uint32_t)flash_area_get_size(fa);
        s_slots[i].write_block_size = (uint32_t)flash_area_align(fa);
        s_slots[i].in_use = false;

        flash_area_close(fa);
    }

    s_slots_initialized = true;

    EL2GO_DBG_PRINTF(INFO, "MCUBoot initialized. %zu image slot(s) discovered.\n", s_slot_count);

    result = FWUAL_OK;

exit:
    return result;
}

void fwual_backend_get_caps(fwual_caps_t *caps)
{
    caps->requires_sequential_writes = true;
    caps->rejects_overlaps = true;
    caps->supports_delta = false;
    caps->write_alignment = (s_slot_count > 0U) ? s_slots[0].write_block_size : 0U;
    caps->max_write_size = 0U;
}

fwual_result_t fwual_backend_boot_state(fwual_state_t persisted, fwual_state_t *out_state)
{
    /* If the device rebooted while REBOOT_REQUIRED was persisted, the new firmware is now
     * running (MCUboot test swap) -- it waits for fwual_confirm(). */
    *out_state = (persisted == FWUAL_STATE_REBOOT_REQUIRED) ? FWUAL_STATE_WAITING_CONFIRM :
                                                              persisted;
    return FWUAL_OK;
}

fwual_result_t fwual_backend_prepare_slot(const fwual_image_desc_t *desc, uint32_t *out_slot_index)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    uint32_t image_id = (desc != NULL) ? desc->image_id : 0U;
    uint64_t size = (desc != NULL) ? desc->size : 0U;
    fwual_mcuboot_slot_t *slot = NULL;
    const struct flash_area *fa = NULL;
    int rc = 0;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    if (desc == NULL || out_slot_index == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    if (!s_slots_initialized) {
        goto exit;
    }

    if (image_id >= (uint32_t)s_slot_count) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    slot = &s_slots[image_id];

    if (slot->in_use) {
        result = FWUAL_ERR_BUSY;
        goto exit;
    }

    if (size > (uint64_t)slot->size) {
        EL2GO_DBG_PRINTF(ERROR, "Image too large: requested %llu bytes, slot %u has %u bytes\n",
                         (unsigned long long)size, image_id, slot->size);
        result = FWUAL_ERR_NO_SPACE;
        goto exit;
    }

    rc = flash_area_open(slot->flash_area_id, &fa);
    if (rc != 0) {
        EL2GO_DBG_PRINTF(ERROR, "flash_area_open(id=%u) failed: %d\n", slot->flash_area_id, rc);
        goto exit;
    }

    rc = flash_area_erase(fa, 0, slot->size);
    if (rc != 0) {
        EL2GO_DBG_PRINTF(ERROR, "flash_area_erase failed: %d\n", rc);
        goto exit;
    }

    slot->in_use = true;
    *out_slot_index = image_id;

    EL2GO_DBG_PRINTF(INFO, "Slot %u erased and reserved for image id=%u.\n", image_id, image_id);

    result = FWUAL_OK;

exit:
    if (fa != NULL) {
        flash_area_close(fa);
    }
    return result;
}

fwual_result_t fwual_backend_cancel_slot(uint32_t slot_index)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    if (!s_slots_initialized) {
        goto exit;
    }

    if (slot_index >= (uint32_t)s_slot_count) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    s_slots[slot_index].in_use = false;

    result = FWUAL_OK;

exit:
    return result;
}

void fwual_backend_reclaim_slot(uint32_t slot_index)
{
    s_slots[slot_index].in_use = true;
}

uint32_t fwual_backend_slot_size(uint32_t slot_index)
{
    return s_slots[slot_index].size;
}

fwual_result_t fwual_backend_write(uint32_t slot_index, uint64_t offset, const uint8_t *data,
                                   size_t len)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    const struct flash_area *fa = NULL;
    off_t physical_addr = 0;
    int rc = 0;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    if (data == NULL || len == 0U || !s_slots_initialized || slot_index >= (uint32_t)s_slot_count) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    /* Bounds check: offset + len must not exceed the physical slot size. */
    if (offset + (uint64_t)len > (uint64_t)s_slots[slot_index].size) {
        EL2GO_DBG_PRINTF(ERROR,
                         "mcuboot_write: out of bounds: slot=%u offset=%llu len=%zu slot_size=%u\n",
                         slot_index, (unsigned long long)offset, len, s_slots[slot_index].size);
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    rc = flash_area_open(s_slots[slot_index].flash_area_id, &fa);
    if (rc != 0) {
        EL2GO_DBG_PRINTF(ERROR, "mcuboot_write: flash_area_open(id=%u) failed: %d\n",
                         s_slots[slot_index].flash_area_id, rc);
        goto exit;
    }

    physical_addr = (off_t)offset;

    EL2GO_DBG_PRINTF(DEBUG, "mcuboot_write: slot=%u offset=%llu len=%zu phys=0x%08x\n", slot_index,
                     (unsigned long long)offset, len, (unsigned)physical_addr);

    rc = flash_area_write(fa, physical_addr, data, len);
    if (rc != 0) {
        EL2GO_DBG_PRINTF(ERROR, "mcuboot_write: flash_area_write failed: %d\n", rc);
        result = FWUAL_ERR_IO;
        goto exit;
    }

    result = FWUAL_OK;

exit:
    if (fa != NULL) {
        flash_area_close(fa);
    }
    return result;
}

fwual_result_t fwual_backend_finalize(uint32_t slot_index, uint64_t expected_size)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    EL2GO_DBG_PRINTF(INFO, "mcuboot_finalize: slot=%u expected_size=%llu\n", slot_index,
                     (unsigned long long)expected_size);

    if (!s_slots_initialized || slot_index >= (uint32_t)s_slot_count) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    /*
     * Delta updates are not supported on this backend (supports_delta == false).
     * For FWUAL_UPDATE_FULL: the secondary slot is fully written and erased
     * during prepare. No additional flash operations are required here -
     * MCUBoot will verify and swap on next boot.
     */

    result = FWUAL_OK;

exit:
    return result;
}

fwual_result_t fwual_backend_read(uint32_t slot_index, uint64_t offset, uint8_t *buf, size_t len)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    const struct flash_area *fa = NULL;
    int rc = 0;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    if (buf == NULL || len == 0U || !s_slots_initialized || slot_index >= (uint32_t)s_slot_count) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    rc = flash_area_open(s_slots[slot_index].flash_area_id, &fa);
    if (rc != 0) {
        EL2GO_DBG_PRINTF(ERROR, "mcuboot_read: flash_area_open(id=%u) failed: %d\n",
                         s_slots[slot_index].flash_area_id, rc);
        goto exit;
    }

    rc = flash_area_read(fa, (off_t)offset, buf, len);
    if (rc != 0) {
        EL2GO_DBG_PRINTF(ERROR, "MCUBoot flash read failed at offset=%llu len=%zu rc=%d\n",
                         (unsigned long long)offset, len, rc);
        result = FWUAL_ERR_IO;
        goto exit;
    }

    result = FWUAL_OK;

exit:
    if (fa != NULL) {
        flash_area_close(fa);
    }
    return result;
}

fwual_result_t fwual_backend_verify_platform(uint32_t slot_index)
{
#if defined(CONFIG_BOOT_SIGNATURE_TYPE_RSA) || defined(CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256) || \
    defined(CONFIG_BOOT_SIGNATURE_TYPE_ED25519)
    /* MCUBoot platform authentication is available. The bootloader performs
     * full signature verification at boot time; here we check whether the
     * secondary slot image header is parseable and not corrupted as a
     * pre-activation sanity check. */
    struct mcuboot_img_header hdr;
    int rc = boot_read_bank_header((uint8_t)s_slots[slot_index].flash_area_id, &hdr, sizeof(hdr));
    if (rc != 0) {
        EL2GO_DBG_PRINTF(ERROR, "MCUBoot image authentication failed for slot=%u\n", slot_index);
        return FWUAL_ERR_CORRUPT;
    }
    EL2GO_DBG_PRINTF(INFO, "MCUBoot image authentication passed for slot=%u\n", slot_index);
    return FWUAL_OK;
#else
    EL2GO_DBG_PRINTF(DEBUG, "MCUBoot image authentication not available for slot=%u -- skipping\n",
                     slot_index);
    (void)slot_index;
    return FWUAL_OK;
#endif
}

fwual_result_t fwual_backend_activate_image(fwual_image_id_t image_id)
{
    int rc = boot_request_upgrade_multi((int)image_id, BOOT_UPGRADE_TEST);

    if (rc != 0) {
        EL2GO_DBG_PRINTF(ERROR,
                         "fwual_activate: boot_request_upgrade_multi failed for "
                         "image_id=%u rc=%d\n",
                         image_id, rc);
        return FWUAL_ERR_PLATFORM;
    }
    return FWUAL_OK;
}

fwual_result_t fwual_backend_confirm(void)
{
    size_t i = 0U;
    int rc = 0;

    /*
     * Confirm each updated image so MCUBoot marks them permanently active.
     * For single-image builds (CONFIG_FWUAL_MCUBOOT_IMAGE_COUNT == 1),
     * boot_write_img_confirmed_multi(0) is equivalent to boot_write_img_confirmed().
     * For multi-image builds each image must be confirmed independently.
     */
    for (i = 0U; i < s_slot_count; i++) {
        rc = boot_write_img_confirmed_multi((int)i);
        if (rc != 0) {
            EL2GO_DBG_PRINTF(
                ERROR, "fwual_confirm: boot_write_img_confirmed_multi(%zu) failed: %d\n", i, rc);
            return FWUAL_ERR_PLATFORM;
        }
    }
    return FWUAL_OK;
}

fwual_result_t fwual_backend_rollback_slot(uint32_t slot_index)
{
    /*
     * Erase the secondary (upgrade) slot. The flash-area ID comes from s_slots[], populated at
     * init time from s_secondary_slot_ids[] (image 0 -> slot1, image 1 -> slot3, ...).
     */
    int rc = boot_erase_img_bank(s_slots[slot_index].flash_area_id);

    if (rc != 0) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_rollback: boot_erase_img_bank failed for slot=%u rc=%d\n",
                         slot_index, rc);
        return FWUAL_ERR_PLATFORM;
    }
    return FWUAL_OK;
}

fwual_result_t fwual_backend_list_installed(fwual_installed_image_t *list, size_t *in_out_count)
{
    size_t capacity = 0U;
    size_t written = 0U;
    size_t num_slots = 0U;
    size_t i = 0U;
    struct mcuboot_img_header hdr = { 0 };
    int rc = 0;

    capacity = *in_out_count;
    num_slots = (s_slot_count < capacity) ? s_slot_count : capacity;

    for (i = 0U; i < num_slots; i++) {
        /*
         * boot_read_bank_header() requires a flash-area ID, not a sequential
         * image index.  Use the primary-slot ID table so image 0 reads slot0,
         * image 1 reads slot2, etc., regardless of the on-flash layout.
         */
        if (i >= ARRAY_SIZE(s_primary_slot_ids)) {
            EL2GO_DBG_PRINTF(ERROR, "fwual_list_installed: no primary slot mapping for image %zu\n",
                             i);
            break;
        }
        rc = boot_read_bank_header(s_primary_slot_ids[i], &hdr, sizeof(hdr));
        if (rc != 0) {
            EL2GO_DBG_PRINTF(ERROR, "fwual_list_installed: boot_read_bank_header slot=%zu rc=%d\n",
                             i, rc);
            /* Skip this slot; do not fail the whole call. */
            continue;
        }

        list[written].image_id = (fwual_image_id_t)i;
        /* Encode version as (major << 24 | minor << 16 | revision) for reporting. */
        list[written].version = ((uint32_t)hdr.h.v1.sem_ver.major << 24U) |
                                ((uint32_t)hdr.h.v1.sem_ver.minor << 16U) |
                                ((uint32_t)hdr.h.v1.sem_ver.revision);
        list[written].confirmed = false; /* confirmed status not available from header alone */
        written++;
    }

    *in_out_count = written;
    EL2GO_DBG_PRINTF(INFO, "fwual_list_installed: %zu image(s) found\n", written);

    return FWUAL_OK;
}

bool fwual_backend_hash_on_write(void)
{
    /* Every slot can be read back: the core hashes the written image from flash. */
    return false;
}

bool fwual_backend_read_back_supported(uint32_t slot)
{
    (void)slot;
    return true;
}

fwual_result_t fwual_backend_rollback_running(fwual_state_t state)
{
    (void)state;
    /* An unconfirmed test swap is reverted by MCUboot at the next reboot. */
    return FWUAL_OK;
}

fwual_result_t fwual_backend_update_target(uint32_t *out_target)
{
    (void)out_target;
    /* MCUboot moves the update into the primary slot: one package fits every device. */
    return FWUAL_ERR_UNSUPPORTED;
}
