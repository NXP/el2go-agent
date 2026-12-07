/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */

/*
 * FWUAL persistent state -- internal OSAL abstraction.
 *
 * The FWUAL core keeps its session and lifecycle state across resets through these functions.
 * Each OS provides an implementation in src/osal/<os>/ (Zephyr: NVS on storage_partition). Keys
 * and record layouts are on-flash ABI, see fwual_nvs_key_t in fwual_state.h.
 */

#ifndef FWUAL_PERSIST_H_
#define FWUAL_PERSIST_H_

#include "fwual/fwual.h"
#include "fwual_state.h"

/* Mount the persistent storage. FWUAL_ERR_INTERNAL if it cannot be mounted. */
fwual_result_t fwual_persist_init(void);

/* Read the session state; FWUAL_UPDATE_STATE_IDLE (and FWUAL_OK) if none was stored yet.
 * FWUAL_ERR_INTERNAL on a read failure. */
fwual_result_t fwual_persist_read_state(fwual_update_state_t *out_state);

/* Store the session state. FWUAL_OK also when the stored value was already equal;
 * FWUAL_ERR_INTERNAL on a write failure or a partial write. */
fwual_result_t fwual_persist_write_state(fwual_update_state_t state);

/* Read the lifecycle state; FWUAL_STATE_IDLE (and FWUAL_OK) if none was stored yet.
 * FWUAL_ERR_INTERNAL on a read failure. */
fwual_result_t fwual_persist_read_lifecycle(fwual_state_t *out_state);

/* Store the lifecycle state. Same results as fwual_persist_write_state(). */
fwual_result_t fwual_persist_write_lifecycle(fwual_state_t state);

/* Store the write progress (single record, last write wins). Same results as
 * fwual_persist_write_state(). */
fwual_result_t fwual_persist_write_progress(const fwual_write_progress_t *progress);

#endif /* FWUAL_PERSIST_H_ */
