/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */

/*
 * FWUAL common core: public API, session and lifecycle state machine, write-order checks, hash
 * verification and state persistence. Everything that depends on the update mechanism goes
 * through the backend hooks in fwual_backend.h; the core has no OS or bootloader dependency.
 */

#include <string.h>

#include "net_crypto.h"

#include "fwual/fwual.h"
#include "compiler.h"
#include "debug.h"
#include "fwual_backend.h"
#include "fwual_persist.h"
#include "fwual_state.h"

/*
 * Context passed to fwual_sha_fetch() by net_crypto_sha256_stream().
 *
 * Tracks the current read position and remaining byte count within a backend
 * slot so the fetch callback can serve successive chunks until the image is
 * fully consumed.
 */
typedef struct {
    uint32_t slot_index; /* Backend slot of the image being hashed. */
    uint64_t offset;     /* Byte offset of the next read within the slot. */
    size_t remaining;    /* Number of bytes still to be read. */
} fwual_sha_fetch_ctx_t;

/*  Internal state - single static instance */

static fwual_internal_state_t s_fwual_state;

/* Release the write hash of slot (if any); the digest becomes invalid. */
static void release_write_hash(fwual_image_slot_t *slot)
{
    net_crypto_sha256_abort(&slot->write_hash);
    slot->write_digest_valid = false;
}

/* Release the write hashes of all images of the session. */
static void release_session_write_hashes(void)
{
    for (size_t i = 0U; i < s_fwual_state.session.image_count; i++) {
        release_write_hash(&s_fwual_state.session.images[i]);
    }
}

__export fwual_result_t fwual_init(void)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    fwual_state_t boot_state = FWUAL_STATE_IDLE;

    EL2GO_DBG_TRACE_API_CALL;

    if (s_fwual_state.initialized) {
        result = FWUAL_OK;
        goto exit;
    }

    memset(&s_fwual_state, 0, sizeof(s_fwual_state));

    result = fwual_persist_init();
    if (result != FWUAL_OK) {
        goto exit;
    }

    result = fwual_backend_init();
    if (result != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_backend_init failed: %d\n", (int)result);
        goto exit;
    }

    result = fwual_persist_read_state(&s_fwual_state.update_state);
    if (result != FWUAL_OK) {
        goto exit;
    }

    result = fwual_persist_read_lifecycle(&s_fwual_state.lifecycle_state);
    if (result != FWUAL_OK) {
        goto exit;
    }

    /* Post-reboot state detection: the backend decides what the persisted lifecycle state means
     * after this boot (e.g. REBOOT_REQUIRED -> WAITING_CONFIRM, so the OTA Agent can call
     * fwual_confirm() to permanently accept the new firmware). */
    result = fwual_backend_boot_state(s_fwual_state.lifecycle_state, &boot_state);
    if (result != FWUAL_OK) {
        goto exit;
    }
    if (boot_state != s_fwual_state.lifecycle_state) {
        s_fwual_state.lifecycle_state = boot_state;
        result = fwual_persist_write_lifecycle(s_fwual_state.lifecycle_state);
        if (result != FWUAL_OK) {
            EL2GO_DBG_PRINTF(ERROR, "fwual_init: failed to persist post-reboot state %d: %d\n",
                             (int)boot_state, (int)result);
            goto exit;
        }
        EL2GO_DBG_PRINTF(INFO, "Post-reboot: state transitioned to %d.\n", (int)boot_state);
    }

    /* Cache capabilities once - time-invariant for this boot. */
    fwual_backend_get_caps(&s_fwual_state.caps);

    s_fwual_state.initialized = true;

    EL2GO_DBG_PRINTF(INFO, "FWUAL initialized. Restored state: %d\n",
                     (int)s_fwual_state.update_state);

    result = FWUAL_OK;

exit:
    return result;
}

__export fwual_result_t fwual_get_caps(fwual_caps_t *out_caps)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;

    EL2GO_DBG_TRACE_API_CALL;

    if (out_caps == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    if (!s_fwual_state.initialized) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* Serve from cache - populated once at fwual_init(). */
    *out_caps = s_fwual_state.caps;

    result = FWUAL_OK;

exit:
    return result;
}

__export fwual_result_t fwual_open_session(fwual_session_t **out_session)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;

    EL2GO_DBG_TRACE_API_CALL;

    if (out_session == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    if (!s_fwual_state.initialized) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    if (s_fwual_state.session.active) {
        result = FWUAL_ERR_BUSY;
        goto exit;
    }

    result = fwual_persist_write_state(FWUAL_UPDATE_STATE_SESSION_OPEN);
    if (result != FWUAL_OK) {
        result = FWUAL_ERR_INTERNAL;
        goto exit;
    }

    memset(&s_fwual_state.session, 0, sizeof(s_fwual_state.session));

    s_fwual_state.session.active = true;
    s_fwual_state.update_state = FWUAL_UPDATE_STATE_SESSION_OPEN;

    *out_session = &s_fwual_state.session;

    EL2GO_DBG_PRINTF(INFO, "Session opened.\n");

    result = FWUAL_OK;

exit:
    return result;
}

__export fwual_result_t fwual_close_session(fwual_session_t *session)
{
    size_t i = 0U;
    size_t image_count = 0U;
    fwual_result_t result = FWUAL_ERR_INTERNAL;

    EL2GO_DBG_TRACE_API_CALL;

    if (session == NULL) {
        result = FWUAL_OK;
        goto exit;
    }

    if (session != &s_fwual_state.session) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    if (!s_fwual_state.session.active) {
        result = FWUAL_OK;
        goto exit;
    }

    /* Persist IDLE before releasing slots - NVS write must precede in-memory update. */
    result = fwual_persist_write_state(FWUAL_UPDATE_STATE_IDLE);
    if (result != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_persist_write_state(IDLE) failed during close: %d\n",
                         (int)result);
        goto exit;
    }

    /* Cancel all prepared, non-cancelled image slots. */
    image_count = s_fwual_state.session.image_count;
    for (i = 0U; i < image_count; i++) {
        fwual_image_slot_t *slot = &s_fwual_state.session.images[i];

        if (slot->prepared && !slot->cancelled) {
            result = fwual_backend_cancel_slot(slot->slot_index);
            if (result != FWUAL_OK) {
                EL2GO_DBG_PRINTF(ERROR, "fwual_backend_cancel_slot(%u) failed during close: %d\n",
                                 slot->slot_index, (int)result);
                /* Continue - close must not leave session half-open. */
            } else {
                EL2GO_DBG_PRINTF(INFO, "Slot %u released during close.\n", slot->slot_index);
            }
        }
    }

    release_session_write_hashes();
    memset(&s_fwual_state.session, 0, sizeof(s_fwual_state.session));
    s_fwual_state.update_state = FWUAL_UPDATE_STATE_IDLE;

    EL2GO_DBG_PRINTF(INFO, "Session closed.\n");

    result = FWUAL_OK;

exit:
    return result;
}

__export fwual_result_t fwual_prepare_image(fwual_session_t *session,
                                            const fwual_image_desc_t *desc)
{
    size_t i = 0U;
    size_t image_count = 0U;
    uint32_t slot_index = 0U;
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    fwual_image_slot_t *new_slot = NULL;
    net_crypto_sha256_ctx_t *write_hash = NULL;
    bool has_free = false;

    EL2GO_DBG_TRACE_API_CALL;

    if (session == NULL || desc == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    /* A zero-size image is never valid: refuse it before a slot is reserved or erased. */
    if (desc->size == 0U) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    if (!s_fwual_state.session.active) {
        result = FWUAL_ERR_INVALID_PARAM; /* closed session = invalid param */
        goto exit;
    }

    if (session != &s_fwual_state.session) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    /* Check for duplicate image_id - skip cancelled entries. */
    image_count = s_fwual_state.session.image_count;
    for (i = 0U; i < image_count; i++) {
        if (!s_fwual_state.session.images[i].cancelled &&
            s_fwual_state.session.images[i].image_id == desc->image_id) {
            result = FWUAL_ERR_INVALID_PARAM;
            goto exit;
        }
    }

    if (s_fwual_state.session.image_count >= FWUAL_MAX_IMAGES) {
        for (i = 0U; i < image_count; i++) {
            if (s_fwual_state.session.images[i].cancelled) {
                has_free = true;
                break;
            }
        }
        if (!has_free) {
            result = FWUAL_ERR_NO_SPACE;
            goto exit;
        }
    }

    /* Start the write hash before the backend erases anything, so a failure costs nothing. */
    if (fwual_backend_hash_on_write()) {
        if (net_crypto_sha256_start(&write_hash) != EL2GO_STATUS_SUCCESS) {
            EL2GO_DBG_PRINTF(ERROR, "fwual_prepare_image: write hash start failed\n");
            result = FWUAL_ERR_INTERNAL;
            goto exit;
        }
    }

    result = fwual_backend_prepare_slot(desc, &slot_index);
    if (result != FWUAL_OK) {
        goto exit;
    }

    result = fwual_persist_write_state(FWUAL_UPDATE_STATE_IMAGE_PREPARED);
    if (result != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_persist_write_state(IMAGE_PREPARED) failed: %d\n",
                         (int)result);
        if (fwual_backend_cancel_slot(slot_index) != FWUAL_OK) {
            EL2GO_DBG_PRINTF(ERROR, "fwual_prepare_image: cancel_slot(%u) failed (non-fatal)\n",
                             slot_index);
        }
        goto exit;
    }

    for (i = 0U; i < image_count; i++) {
        if (s_fwual_state.session.images[i].cancelled) {
            new_slot = &s_fwual_state.session.images[i];
            break;
        }
    }

    if (new_slot == NULL) {
        if (s_fwual_state.session.image_count >= FWUAL_MAX_IMAGES) {
            result = FWUAL_ERR_NO_SPACE;
            goto exit;
        }
        new_slot = &s_fwual_state.session.images[s_fwual_state.session.image_count];
        s_fwual_state.session.image_count++;
    }

    new_slot->image_id = desc->image_id;
    new_slot->desc = *desc;
    new_slot->prepared = true;
    new_slot->cancelled = false;
    new_slot->finalized = false;
    new_slot->verified = false;
    new_slot->bytes_written = 0U;
    new_slot->next_expected_offset = 0U;
    new_slot->slot_index = slot_index;
    new_slot->write_hash = write_hash;
    new_slot->write_digest_valid = false;
    write_hash = NULL; /* owned by the slot now */

    /* image_count was already incremented above in the new-slot path.
     * For the reuse-cancelled-slot path image_count stays the same. */
    s_fwual_state.update_state = FWUAL_UPDATE_STATE_IMAGE_PREPARED;

    EL2GO_DBG_PRINTF(INFO, "Image prepared: id=%u slot=%u size=%llu\n", desc->image_id, slot_index,
                     (unsigned long long)desc->size);

    result = FWUAL_OK;

exit:
    net_crypto_sha256_abort(&write_hash); /* no-op once the slot owns it */
    return result;
}

__export fwual_result_t fwual_cancel_image(fwual_session_t *session, fwual_image_id_t image_id)
{
    size_t i = 0U;
    size_t image_count = 0U;
    fwual_image_slot_t *slot = NULL;
    fwual_image_slot_t *candidate = NULL;
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    bool any_prepared = false;

    EL2GO_DBG_TRACE_API_CALL;

    if (session == NULL || session != &s_fwual_state.session) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    if (!s_fwual_state.session.active) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* Find the slot with matching image_id that is prepared and not cancelled. */
    image_count = s_fwual_state.session.image_count;
    for (i = 0U; i < image_count; i++) {
        candidate = &s_fwual_state.session.images[i];

        if (candidate->image_id == image_id && candidate->prepared && !candidate->cancelled) {
            slot = candidate;
            break;
        }
    }

    if (slot == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    result = fwual_backend_cancel_slot(slot->slot_index);
    if (result != FWUAL_OK) {
        goto exit;
    }

    /* Recompute update_state. */
    for (i = 0U; i < image_count; i++) {
        if (s_fwual_state.session.images[i].prepared &&
            !s_fwual_state.session.images[i].cancelled &&
            s_fwual_state.session.images[i].image_id != image_id) {
            any_prepared = true;
            break;
        }
    }

    result = fwual_persist_write_state(any_prepared ? FWUAL_UPDATE_STATE_IMAGE_PREPARED :
                                                      FWUAL_UPDATE_STATE_SESSION_OPEN);
    if (result != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_persist_write_state failed after cancel: %d\n", (int)result);
        fwual_backend_reclaim_slot(slot->slot_index);
        goto exit;
    }

    slot->cancelled = true;
    release_write_hash(slot);
    s_fwual_state.update_state = any_prepared ? FWUAL_UPDATE_STATE_IMAGE_PREPARED :
                                                FWUAL_UPDATE_STATE_SESSION_OPEN;

    EL2GO_DBG_PRINTF(INFO, "Slot %u released.\n", slot->slot_index);
    EL2GO_DBG_PRINTF(INFO, "Image cancelled: id=%u slot=%u\n", image_id, slot->slot_index);

    result = FWUAL_OK;

exit:
    return result;
}

__export fwual_result_t fwual_write(fwual_session_t *session, fwual_image_id_t image_id,
                                    uint64_t offset, const uint8_t *data, size_t len)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    fwual_image_slot_t *slot = NULL;
    size_t i = 0U;
    size_t image_count = 0U;

    EL2GO_DBG_TRACE_API_CALL;

    /* 1. NULL / zero guards */
    if (session == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }
    if (data == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }
    if (len == 0U) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    /* 2. Resolve session context */
    if (session != &s_fwual_state.session || !s_fwual_state.session.active) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* 3. Find image slot */
    image_count = s_fwual_state.session.image_count;
    for (i = 0U; i < image_count; i++) {
        if (s_fwual_state.session.images[i].image_id == image_id) {
            slot = &s_fwual_state.session.images[i];
            break;
        }
    }
    if (slot == NULL || !slot->prepared || slot->cancelled || slot->finalized) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* 4. Sequential write enforcement - use cached caps, no function call overhead. */
    if (s_fwual_state.caps.requires_sequential_writes) {
        if (offset != slot->next_expected_offset) {
            EL2GO_DBG_PRINTF(ERROR, "Write out of order: image_id=%u expected=%llu got=%llu\n",
                             image_id, (unsigned long long)slot->next_expected_offset,
                             (unsigned long long)offset);
            result = FWUAL_ERR_INVALID_STATE;
            goto exit;
        }
    }

    /* 5. Bounds check */
    if (offset + (uint64_t)len > slot->desc.size) {
        EL2GO_DBG_PRINTF(ERROR, "Write overflow: image_id=%u offset=%llu len=%zu size=%llu\n",
                         image_id, (unsigned long long)offset, len,
                         (unsigned long long)slot->desc.size);
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    /* 6. Alignment check - use cached caps. */
    if (s_fwual_state.caps.write_alignment > 1U &&
        (len % (size_t)s_fwual_state.caps.write_alignment) != 0U) {
        EL2GO_DBG_PRINTF(ERROR, "Write alignment violation: image_id=%u len=%zu alignment=%u\n",
                         image_id, len, s_fwual_state.caps.write_alignment);
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    /* 7. Backend write */
    result = fwual_backend_write(slot->slot_index, offset, data, len);
    if (result != FWUAL_OK) {
        goto exit;
    }

    /* 7a. Hash the written data. A hash failure does not undo the write: the hash is dropped and
     * fwual_verify_image() reports FWUAL_ERR_INTERNAL for this image. */
    if (slot->write_hash != NULL &&
        net_crypto_sha256_update(slot->write_hash, data, len) != EL2GO_STATUS_SUCCESS) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_write: write hash update failed, image_id=%u\n", image_id);
        release_write_hash(slot);
    }

    /* 8. Update progress */
    slot->bytes_written += (uint64_t)len;
    slot->next_expected_offset = offset + (uint64_t)len;

    /* 9. Persist minimal progress to NVS (non-fatal on failure) */
    fwual_write_progress_t progress = {
        .image_id = slot->image_id,
        .bytes_written = slot->bytes_written,
        .next_expected_offset = slot->next_expected_offset,
        .finalized = slot->finalized,
    };

    if (fwual_persist_write_progress(&progress) != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_write: NVS persist failed (non-fatal)\n");
    }

    /* 10. Log and return */
    EL2GO_DBG_PRINTF(INFO, "Write: image_id=%u offset=%llu len=%zu\n", image_id,
                     (unsigned long long)offset, len);
    result = FWUAL_OK;

exit:
    return result;
}

__export fwual_result_t fwual_finalize_image(fwual_session_t *session, fwual_image_id_t image_id)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    fwual_image_slot_t *slot = NULL;
    size_t i = 0U;
    size_t image_count = 0U;

    EL2GO_DBG_TRACE_API_CALL;

    /* 1. NULL guard */
    if (session == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    /* 2. Resolve session context */
    if (session != &s_fwual_state.session || !s_fwual_state.session.active) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* 3. Find image slot */
    image_count = s_fwual_state.session.image_count;
    for (i = 0U; i < image_count; i++) {
        if (s_fwual_state.session.images[i].image_id == image_id) {
            slot = &s_fwual_state.session.images[i];
            break;
        }
    }
    if (slot == NULL || !slot->prepared || slot->cancelled || slot->finalized) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* 4. Completeness check - use < to tolerate alignment padding on last chunk. */
    if (slot->bytes_written < slot->desc.size) {
        EL2GO_DBG_PRINTF(ERROR, "Finalize incomplete: image_id=%u written=%llu expected=%llu\n",
                         image_id, (unsigned long long)slot->bytes_written,
                         (unsigned long long)slot->desc.size);
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* 5. Backend finalize */
    result = fwual_backend_finalize(slot->slot_index, slot->desc.size);
    if (result != FWUAL_OK) {
        goto exit;
    }

    /* 5a. Close the write hash; finish releases it in every case. */
    if (slot->write_hash != NULL) {
        slot->write_digest_valid =
            (net_crypto_sha256_finish(&slot->write_hash, slot->write_digest) ==
             EL2GO_STATUS_SUCCESS);
        if (!slot->write_digest_valid) {
            EL2GO_DBG_PRINTF(ERROR, "fwual_finalize_image: write hash finish failed\n");
        }
    }

    /* 6. Mark finalized */
    slot->finalized = true;

    /* 7. Persist minimal progress to NVS (non-fatal on failure) */
    fwual_write_progress_t progress = {
        .image_id = slot->image_id,
        .bytes_written = slot->bytes_written,
        .next_expected_offset = slot->next_expected_offset,
        .finalized = slot->finalized,
    };

    if (fwual_persist_write_progress(&progress) != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_finalize_image: NVS persist failed (non-fatal)\n");
    }

    /* 8. Log and return */
    EL2GO_DBG_PRINTF(INFO, "Image finalized: image_id=%u size=%llu\n", image_id,
                     (unsigned long long)slot->desc.size);
    result = FWUAL_OK;

exit:
    return result;
}

/* Fetch callback: reads one chunk from flash into buffer and advances state.
 * Returns bytes_read=0 to signal end-of-data to net_crypto_sha256_stream. */
static el2go_status_t fwual_sha_fetch(void *context, uint8_t *buffer, size_t buffer_size,
                                      size_t *bytes_read)
{
    fwual_sha_fetch_ctx_t *cb = (fwual_sha_fetch_ctx_t *)context;
    size_t to_read = (cb->remaining < buffer_size) ? cb->remaining : buffer_size;

    if (to_read == 0U) {
        *bytes_read = 0U;
        return EL2GO_STATUS_SUCCESS;
    }

    if (fwual_backend_read(cb->slot_index, cb->offset, buffer, to_read) != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_sha_fetch: flash read failed at offset=%llu\n",
                         (unsigned long long)cb->offset);
        return EL2GO_STATUS_FAILURE;
    }

    cb->offset += (uint64_t)to_read;
    cb->remaining -= to_read;
    *bytes_read = to_read;
    return EL2GO_STATUS_SUCCESS;
}

__export fwual_result_t fwual_verify_image(fwual_session_t *session, fwual_image_id_t image_id)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    fwual_image_slot_t *slot = NULL;
    size_t i = 0U;
    size_t image_count = 0U;
    uint8_t computed_hash[32] = { 0 };
    fwual_result_t auth_result = FWUAL_OK;
    fwual_write_progress_t progress = { 0 };

    EL2GO_DBG_TRACE_API_CALL;

    /* 1. Validate session */
    if (session == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    /* 2. Resolve and validate session context */
    if (session != &s_fwual_state.session || !s_fwual_state.session.active) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* 3. Find image slot */
    image_count = s_fwual_state.session.image_count;
    for (i = 0U; i < image_count; i++) {
        if (s_fwual_state.session.images[i].image_id == image_id) {
            slot = &s_fwual_state.session.images[i];
            break;
        }
    }
    if (slot == NULL) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* 4. Enforce finalize-before-verify */
    if (!slot->finalized) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_verify_image: image_id=%u not finalized\n", image_id);
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* 5. Validate hash descriptor fields */
    if (slot->desc.expected_hash == NULL || slot->desc.hash_len == 0U) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    /* 6. Check hash algorithm -- only "sha256" is supported */
    if (slot->desc.hash_algo == NULL || strcmp(slot->desc.hash_algo, "sha256") != 0) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_verify_image: unsupported hash algo '%s' for image_id=%u\n",
                         slot->desc.hash_algo ? slot->desc.hash_algo : "(null)", image_id);
        result = FWUAL_ERR_UNSUPPORTED;
        goto exit;
    }

    /* 7. Check expected hash length -- SHA-256 produces exactly 32 bytes */
    if (slot->desc.hash_len != 32U) {
        EL2GO_DBG_PRINTF(ERROR,
                         "fwual_verify_image: invalid hash_len=%zu for sha256 "
                         "(expected 32) image_id=%u\n",
                         slot->desc.hash_len, image_id);
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    /* 8. Compute SHA-256 by streaming from flash, or take the hash computed on write if the
     * backend cannot read this image back (e.g. a container consumed by a boot ROM). */
    if (fwual_backend_read_back_supported(slot->slot_index)) {
        fwual_sha_fetch_ctx_t cb_ctx = {
            .slot_index = slot->slot_index,
            .offset = 0U,
            .remaining = (size_t)slot->desc.size,
        };
        el2go_status_t sha_status =
            net_crypto_sha256_stream(fwual_sha_fetch, &cb_ctx, computed_hash);
        if (sha_status != EL2GO_STATUS_SUCCESS) {
            EL2GO_DBG_PRINTF(ERROR, "fwual_verify_image: sha256_stream failed: %d image_id=%u\n",
                             sha_status, image_id);
            result = FWUAL_ERR_INTERNAL;
            goto exit;
        }
    } else if (slot->write_digest_valid) {
        memcpy(computed_hash, slot->write_digest, sizeof(computed_hash));
    } else {
        EL2GO_DBG_PRINTF(ERROR, "fwual_verify_image: no write hash for image_id=%u\n", image_id);
        result = FWUAL_ERR_INTERNAL;
        goto exit;
    }

    /* 9. Constant-time hash comparison */
    if (net_crypto_ct_memcmp(computed_hash, slot->desc.expected_hash, 32U) != 0) {
        EL2GO_DBG_PRINTF(ERROR, "Image verification FAILED: hash mismatch for image_id=%u\n",
                         image_id);
        /* Do NOT set slot->verified -- image remains uncommitted. */
        result = FWUAL_ERR_CORRUPT;
        goto exit;
    }

    /* 10. Invoke the backend platform authentication */
    auth_result = fwual_backend_verify_platform(slot->slot_index);
    if (auth_result != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR,
                         "Image verification FAILED: platform authentication "
                         "failed for image_id=%u\n",
                         image_id);
        result = auth_result;
        goto exit;
    }

    /* 11. Mark verified and persist */
    slot->verified = true;

    progress.image_id = slot->image_id;
    progress.bytes_written = slot->bytes_written;
    progress.next_expected_offset = slot->next_expected_offset;
    progress.finalized = slot->finalized;
    progress.verified = slot->verified;
    if (fwual_persist_write_progress(&progress) != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR,
                         "fwual_verify_image: NVS persist failed for image_id=%u (non-fatal)\n",
                         image_id);
        /* Non-fatal: continue -- the in-RAM flag is set. */
    }

    EL2GO_DBG_PRINTF(INFO, "Image verified OK: image_id=%u\n", image_id);
    result = FWUAL_OK;

exit:
    return result;
}

__export fwual_result_t fwual_commit_session(fwual_session_t *session)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    size_t i = 0U;
    size_t image_count = 0U;

    EL2GO_DBG_TRACE_API_CALL;

    if (session == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    if (session != &s_fwual_state.session || !s_fwual_state.session.active) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* Every finalized slot must also be verified. */
    image_count = s_fwual_state.session.image_count;
    for (i = 0U; i < image_count; i++) {
        fwual_image_slot_t *slot = &s_fwual_state.session.images[i];

        if (!slot->prepared || slot->cancelled) {
            continue;
        }

        if (slot->finalized && !slot->verified) {
            EL2GO_DBG_PRINTF(ERROR,
                             "fwual_commit_session: image_id=%u is finalized but "
                             "not verified -- aborting commit\n",
                             slot->image_id);
            result = FWUAL_ERR_INVALID_STATE;
            goto exit;
        }
    }

    /* Mark each committed slot and advance lifecycle state.
     * Arming the boot of the new images is deferred to fwual_activate(). */
    for (i = 0U; i < image_count; i++) {
        fwual_image_slot_t *slot = &s_fwual_state.session.images[i];

        if (!slot->prepared || slot->cancelled || !slot->verified) {
            continue;
        }
        slot->committed = true;
        EL2GO_DBG_PRINTF(INFO, "fwual_commit_session: image_id=%u marked committed\n",
                         slot->image_id);
    }

    s_fwual_state.lifecycle_state = FWUAL_STATE_COMMITTED;
    result = fwual_persist_write_lifecycle(s_fwual_state.lifecycle_state);
    if (result != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_commit_session: NVS persist failed: %d\n", (int)result);
        goto exit;
    }

    EL2GO_DBG_PRINTF(INFO, "Session committed. Call fwual_activate() to arm the update.\n");
    result = FWUAL_OK;

exit:
    return result;
}

__export bool fwual_is_image_staged(fwual_session_t *session, fwual_image_id_t image_id)
{
    size_t i = 0U;
    size_t image_count = 0U;

    EL2GO_DBG_TRACE_API_CALL;

    if (session == NULL || session != &s_fwual_state.session) {
        return false;
    }

    if (!s_fwual_state.session.active) {
        return false;
    }

    image_count = s_fwual_state.session.image_count;
    for (i = 0U; i < image_count; i++) {
        fwual_image_slot_t *slot = &s_fwual_state.session.images[i];

        if (slot->image_id == image_id && slot->prepared && !slot->cancelled) {
            return slot->finalized && slot->verified;
        }
    }

    return false;
}

/* Lifecycle management APIs */

__export fwual_result_t fwual_activate(void)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    size_t i = 0U;
    size_t image_count = 0U;

    EL2GO_DBG_TRACE_API_CALL;

    if (!s_fwual_state.initialized) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    if (s_fwual_state.lifecycle_state != FWUAL_STATE_COMMITTED) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_activate: wrong lifecycle state %d\n",
                         (int)s_fwual_state.lifecycle_state);
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* Safety gate: re-verify all active image slots are finalized and verified. */
    image_count = s_fwual_state.session.image_count;
    for (i = 0U; i < image_count; i++) {
        fwual_image_slot_t *slot = &s_fwual_state.session.images[i];

        if (!slot->prepared || slot->cancelled) {
            continue;
        }

        if (!slot->verified || !slot->finalized) {
            EL2GO_DBG_PRINTF(ERROR,
                             "fwual_activate: blocked -- image_id=%u not verified/finalized\n",
                             slot->image_id);
            result = FWUAL_ERR_INVALID_STATE;
            goto exit;
        }
    }

    /* Arm the boot of every verified image for the next reset. */
    for (i = 0U; i < image_count; i++) {
        fwual_image_slot_t *slot = &s_fwual_state.session.images[i];

        if (!slot->prepared || slot->cancelled || !slot->verified) {
            continue;
        }

        result = fwual_backend_activate_image(slot->image_id);
        if (result != FWUAL_OK) {
            goto exit;
        }
    }

    s_fwual_state.lifecycle_state = FWUAL_STATE_REBOOT_REQUIRED;
    result = fwual_persist_write_lifecycle(s_fwual_state.lifecycle_state);
    if (result != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_activate: NVS persist failed: %d\n", (int)result);
        goto exit;
    }

    EL2GO_DBG_PRINTF(INFO, "Activation complete. Reboot required.\n");
    result = FWUAL_OK;

exit:
    return result;
}

__export fwual_result_t fwual_check_storage(fwual_session_t *session, fwual_image_id_t image_id)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    size_t i = 0U;
    size_t image_count = 0U;

    EL2GO_DBG_TRACE_API_CALL;

    if (session == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    if (session != &s_fwual_state.session || !s_fwual_state.session.active) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* Find the prepared slot for this image. */
    image_count = s_fwual_state.session.image_count;
    for (i = 0U; i < image_count; i++) {
        fwual_image_slot_t *slot = &s_fwual_state.session.images[i];

        if (slot->image_id != image_id || !slot->prepared || slot->cancelled) {
            continue;
        }

        /* fwual_prepare_image() already enforced size <= slot capacity.
         * A non-zero slot size means storage was allocated successfully. */
        if (fwual_backend_slot_size(slot->slot_index) == 0U) {
            EL2GO_DBG_PRINTF(ERROR, "fwual_check_storage: image_id=%u slot size is 0\n", image_id);
            result = FWUAL_ERR_NO_SPACE;
        } else {
            EL2GO_DBG_PRINTF(INFO,
                             "fwual_check_storage: image_id=%u slot=%u size=%u bytes available\n",
                             image_id, slot->slot_index, fwual_backend_slot_size(slot->slot_index));
            result = FWUAL_OK;
        }
        goto exit;
    }

    /* image_id was not found among prepared slots. */
    EL2GO_DBG_PRINTF(ERROR, "fwual_check_storage: image_id=%u not prepared\n", image_id);
    result = FWUAL_ERR_INVALID_STATE;

exit:
    return result;
}

__export fwual_result_t fwual_confirm(void)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;

    EL2GO_DBG_TRACE_API_CALL;

    if (!s_fwual_state.initialized) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    if (s_fwual_state.lifecycle_state != FWUAL_STATE_WAITING_CONFIRM) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_confirm: wrong lifecycle state %d\n",
                         (int)s_fwual_state.lifecycle_state);
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /* Let the backend mark the running images as permanently active. */
    result = fwual_backend_confirm();
    if (result != FWUAL_OK) {
        goto exit;
    }

    s_fwual_state.lifecycle_state = FWUAL_STATE_ACTIVE;
    result = fwual_persist_write_lifecycle(s_fwual_state.lifecycle_state);
    if (result != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_confirm: NVS persist failed: %d\n", (int)result);
        goto exit;
    }

    EL2GO_DBG_PRINTF(INFO, "Firmware confirmed as good. State: ACTIVE.\n");
    result = FWUAL_OK;

exit:
    return result;
}

__export fwual_result_t fwual_rollback(void)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;
    size_t i = 0U;
    size_t image_count = 0U;

    EL2GO_DBG_TRACE_API_CALL;

    if (!s_fwual_state.initialized) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    /*
     * Discard the prepared image of every slot that was part of the current
     * session.
     *
     * Post-reboot path: if there is no active session (image_count == 0),
     * the device is in WAITING_CONFIRM and the caller just wants to abandon
     * the new firmware; the backend decides (fwual_backend_rollback_running()).
     */
    image_count = s_fwual_state.session.image_count;
    if (image_count == 0U) {
        /* Post-reboot: the backend decides whether the running images can be abandoned (e.g.
         * MCUboot reverts an unconfirmed test swap at the next reboot). */
        result = fwual_backend_rollback_running(s_fwual_state.lifecycle_state);
        if (result != FWUAL_OK) {
            EL2GO_DBG_PRINTF(ERROR, "fwual_rollback: refused by the backend: %d\n", (int)result);
            goto exit;
        }
    }

    for (i = 0U; i < image_count; i++) {
        fwual_image_slot_t *slot = &s_fwual_state.session.images[i];

        if (!slot->prepared || slot->cancelled) {
            continue;
        }

        result = fwual_backend_rollback_slot(slot->slot_index);
        if (result != FWUAL_OK) {
            EL2GO_DBG_PRINTF(ERROR, "fwual_rollback: discarding image_id=%u failed: %d\n",
                             slot->image_id, (int)result);
            goto exit;
        }
        EL2GO_DBG_PRINTF(INFO, "fwual_rollback: discarded image_id=%u\n", slot->image_id);
    }

    s_fwual_state.lifecycle_state = FWUAL_STATE_ROLLED_BACK;
    result = fwual_persist_write_lifecycle(s_fwual_state.lifecycle_state);
    if (result != FWUAL_OK) {
        EL2GO_DBG_PRINTF(ERROR, "fwual_rollback: NVS persist failed: %d\n", (int)result);
        goto exit;
    }

    EL2GO_DBG_PRINTF(INFO,
                     "Rollback initiated. Previous firmware will be restored on next boot.\n");
    result = FWUAL_OK;

exit:
    return result;
}

__export fwual_state_t fwual_get_state(void)
{
    EL2GO_DBG_TRACE_API_CALL;

    if (!s_fwual_state.initialized) {
        return FWUAL_STATE_FAILED;
    }

    return s_fwual_state.lifecycle_state;
}

__export fwual_result_t fwual_list_installed(fwual_installed_image_t *list, size_t *in_out_count)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;

    EL2GO_DBG_TRACE_API_CALL;

    if (list == NULL || in_out_count == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    if (!s_fwual_state.initialized) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    result = fwual_backend_list_installed(list, in_out_count);

exit:
    return result;
}

__export fwual_result_t fwual_get_update_target(uint32_t *out_target)
{
    fwual_result_t result = FWUAL_ERR_INTERNAL;

    EL2GO_DBG_TRACE_API_CALL;

    if (out_target == NULL) {
        result = FWUAL_ERR_INVALID_PARAM;
        goto exit;
    }

    if (!s_fwual_state.initialized) {
        result = FWUAL_ERR_INVALID_STATE;
        goto exit;
    }

    result = fwual_backend_update_target(out_target);

exit:
    return result;
}
