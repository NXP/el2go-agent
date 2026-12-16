/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */

/*
 * FWUAL backend interface -- internal.
 *
 * The common FWUAL core (fwual_core.c) implements the public API and calls these hooks for
 * everything that depends on the update mechanism. Exactly one backend is compiled in (selected
 * with the FWUAL_BACKEND Kconfig choice) and implements all of them. "slot" is the backend's
 * index of the storage area that holds a prepared image.
 */

#ifndef FWUAL_BACKEND_H_
#define FWUAL_BACKEND_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "fwual/fwual.h"

/* Discover the update storage; called by fwual_init() until it succeeds. */
fwual_result_t fwual_backend_init(void);

/* Fill the capabilities reported by fwual_get_caps(); called once per successful init. */
void fwual_backend_get_caps(fwual_caps_t *caps);

/* Post-reboot lifecycle decision: map the persisted lifecycle state to the state after this boot
 * (e.g. REBOOT_REQUIRED -> WAITING_CONFIRM). The core persists a changed state. */
fwual_result_t fwual_backend_boot_state(fwual_state_t persisted, fwual_state_t *out_state);

/* Check desc against the backend (image id, size, ...), then reserve and erase the storage for
 * the image. Returns the backend slot in *out_slot. */
fwual_result_t fwual_backend_prepare_slot(const fwual_image_desc_t *desc, uint32_t *out_slot);

/* Release a slot reserved by fwual_backend_prepare_slot(). */
fwual_result_t fwual_backend_cancel_slot(uint32_t slot);

/* Reserve a released slot again (undo of fwual_backend_cancel_slot() after a persist failure). */
void fwual_backend_reclaim_slot(uint32_t slot);

/* Size of the storage behind a slot in bytes. */
uint32_t fwual_backend_slot_size(uint32_t slot);

/* Write len bytes at offset of the image in slot. */
fwual_result_t fwual_backend_write(uint32_t slot, uint64_t offset, const uint8_t *data, size_t len);

/* All bytes of the image in slot have been written. */
fwual_result_t fwual_backend_finalize(uint32_t slot, uint64_t expected_size);

/* Read len bytes at offset of the image in slot (used for hash verification). */
fwual_result_t fwual_backend_read(uint32_t slot, uint64_t offset, uint8_t *buf, size_t len);

/* True if the core shall hash the data passed to fwual_write() for every image, because an image
 * may not be readable back after it is written (see fwual_backend_read_back_supported()). */
bool fwual_backend_hash_on_write(void);

/* True if the image in slot can be read back with fwual_backend_read() for hash verification.
 * Otherwise the core compares the hash computed on write (requires fwual_backend_hash_on_write()).
 * Called after finalize. */
bool fwual_backend_read_back_supported(uint32_t slot);

/* Backend-specific check of a written image after the hash matched. */
fwual_result_t fwual_backend_verify_platform(uint32_t slot);

/* Arm the boot of a verified image at the next reset. */
fwual_result_t fwual_backend_activate_image(fwual_image_id_t image_id);

/* Mark the running images as permanently accepted. */
fwual_result_t fwual_backend_confirm(void);

/* Discard the image prepared in slot. */
fwual_result_t fwual_backend_rollback_slot(uint32_t slot);

/* fwual_rollback() without session images (after a reboot): may the running images be abandoned
 * in lifecycle state? FWUAL_OK to proceed (the core then persists ROLLED_BACK); an error is
 * returned to the caller unchanged (e.g. FWUAL_ERR_UNSUPPORTED). */
fwual_result_t fwual_backend_rollback_running(fwual_state_t state);

/* Report the installed images (see fwual_list_installed()); arguments are checked by the core. */
fwual_result_t fwual_backend_list_installed(fwual_installed_image_t *list, size_t *in_out_count);

/* Report the target image area (see fwual_get_update_target()); out_target is checked by the
 * core. FWUAL_ERR_UNSUPPORTED if every package fits every target. */
fwual_result_t fwual_backend_update_target(uint32_t *out_target);

#endif /* FWUAL_BACKEND_H_ */
