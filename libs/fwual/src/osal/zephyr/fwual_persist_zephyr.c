/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */

/*
 * FWUAL persistent state -- Zephyr NVS implementation.
 *
 * The state is kept in the flash partition labelled storage_partition in the board DTS / overlay.
 */

#include <zephyr/kvss/nvs.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/drivers/flash.h>

#include "debug.h"
#include "fwual_persist.h"

static struct nvs_fs s_nvs_fs;

fwual_result_t fwual_persist_init(void)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    struct flash_pages_info info = { 0 };
    int rc = 0;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    s_nvs_fs.flash_device = PARTITION_DEVICE(storage_partition);
    s_nvs_fs.offset = (off_t)PARTITION_OFFSET(storage_partition);

    rc = flash_get_page_info_by_offs(s_nvs_fs.flash_device, s_nvs_fs.offset, &info);
    if (rc != 0) {
        EL2GO_DBG_PRINTF(ERROR, "flash_get_page_info_by_offs failed: %d\n", rc);
        goto exit;
    }

    s_nvs_fs.sector_size = (uint32_t)info.size;
    if (s_nvs_fs.sector_size == 0U) {
        EL2GO_DBG_PRINTF(ERROR, "flash page size is zero -- cannot mount NVS\n");
        goto exit;
    }
    s_nvs_fs.sector_count = (uint16_t)(PARTITION_SIZE(storage_partition) / s_nvs_fs.sector_size);

    rc = nvs_mount(&s_nvs_fs);
    if (rc != 0) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_mount failed: %d\n", rc);
        goto exit;
    }

    result = FWUAL_OK;

exit:
    return result;
}

fwual_result_t fwual_persist_read_state(fwual_update_state_t *out_state)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    ssize_t rc = 0;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    rc = nvs_read(&s_nvs_fs, FWUAL_NVS_KEY_STATE, out_state, sizeof(*out_state));
    if (rc == -ENOENT) {
        /* First boot — no persisted state. */
        *out_state = FWUAL_UPDATE_STATE_IDLE;
        result = FWUAL_OK;
        goto exit;
    }
    if (rc < 0) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_read failed: %d\n", (int)rc);
        goto exit;
    }

    result = FWUAL_OK;

exit:
    return result;
}

fwual_result_t fwual_persist_write_state(fwual_update_state_t state)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    ssize_t rc = 0;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    rc = nvs_write(&s_nvs_fs, FWUAL_NVS_KEY_STATE, &state, sizeof(state));
    if (rc < 0) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_write failed: %d\n", (int)rc);
        goto exit;
    }
    /* rc == 0 means the value was already stored unchanged -- treat as success. */
    if (rc > 0 && rc != (ssize_t)sizeof(state)) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_write partial write: %d of %zu\n", (int)rc, sizeof(state));
        goto exit;
    }

    result = FWUAL_OK;

exit:
    return result;
}

fwual_result_t fwual_persist_read_lifecycle(fwual_state_t *out_state)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    ssize_t rc = 0;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    rc = nvs_read(&s_nvs_fs, FWUAL_NVS_KEY_LIFECYCLE, out_state, sizeof(*out_state));
    if (rc == -ENOENT) {
        *out_state = FWUAL_STATE_IDLE;
        result = FWUAL_OK;
        goto exit;
    }
    if (rc < 0) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_read lifecycle failed: %d\n", (int)rc);
        goto exit;
    }

    result = FWUAL_OK;

exit:
    return result;
}

fwual_result_t fwual_persist_write_progress(const fwual_write_progress_t *progress)
{
    ssize_t rc = nvs_write(&s_nvs_fs, FWUAL_NVS_KEY_WRITE_PROGRESS, progress, sizeof(*progress));

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    if (rc < 0) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_write progress failed: %d\n", (int)rc);
        return FWUAL_ERR_INTERNAL;
    }
    /* rc == 0 means the value was already stored unchanged -- treat as success. */
    if (rc > 0 && rc != (ssize_t)sizeof(*progress)) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_write progress partial write: %d of %zu\n", (int)rc,
                         sizeof(*progress));
        return FWUAL_ERR_INTERNAL;
    }
    return FWUAL_OK;
}

fwual_result_t fwual_persist_write_lifecycle(fwual_state_t state)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    ssize_t rc = 0;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    rc = nvs_write(&s_nvs_fs, FWUAL_NVS_KEY_LIFECYCLE, &state, sizeof(state));
    if (rc < 0) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_write lifecycle failed: %d\n", (int)rc);
        goto exit;
    }
    /* rc == 0 means the value was already stored unchanged -- treat as success. */
    if (rc > 0 && rc != (ssize_t)sizeof(state)) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_write lifecycle partial write: %d of %zu\n", (int)rc,
                         sizeof(state));
        goto exit;
    }

    result = FWUAL_OK;

exit:
    return result;
}

fwual_result_t fwual_persist_backend_read(uint32_t index, void *buf, size_t len, bool *out_found)
{
    ssize_t rc = 0;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    if (index >= FWUAL_NVS_KEY_BACKEND_COUNT || buf == NULL || len == 0U || out_found == NULL) {
        return FWUAL_ERR_INVALID_PARAM;
    }
    *out_found = false;

    rc = nvs_read(&s_nvs_fs, (uint16_t)(FWUAL_NVS_KEY_BACKEND_BASE + index), buf, len);
    if (rc == -ENOENT) {
        return FWUAL_OK;
    }
    if (rc < 0) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_read backend record %u failed: %d\n", index, (int)rc);
        return FWUAL_ERR_INTERNAL;
    }
    /* nvs_read() returns the stored length; a record of another size is not ours. */
    if (rc != (ssize_t)len) {
        EL2GO_DBG_PRINTF(ERROR, "backend record %u has %d bytes, expected %zu\n", index, (int)rc,
                         len);
        return FWUAL_ERR_INTERNAL;
    }

    *out_found = true;
    return FWUAL_OK;
}

fwual_result_t fwual_persist_backend_write(uint32_t index, const void *data, size_t len)
{
    ssize_t rc = 0;

    EL2GO_DBG_TRACE_FUNCTION_CALL;

    if (index >= FWUAL_NVS_KEY_BACKEND_COUNT || data == NULL || len == 0U) {
        return FWUAL_ERR_INVALID_PARAM;
    }

    rc = nvs_write(&s_nvs_fs, (uint16_t)(FWUAL_NVS_KEY_BACKEND_BASE + index), data, len);
    if (rc < 0) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_write backend record %u failed: %d\n", index, (int)rc);
        return FWUAL_ERR_INTERNAL;
    }
    /* rc == 0 means the value was already stored unchanged -- treat as success. */
    if (rc > 0 && rc != (ssize_t)len) {
        EL2GO_DBG_PRINTF(ERROR, "nvs_write backend record %u partial write: %d of %zu\n", index,
                         (int)rc, len);
        return FWUAL_ERR_INTERNAL;
    }
    return FWUAL_OK;
}
