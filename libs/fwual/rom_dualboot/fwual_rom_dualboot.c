/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * FWUAL backend for a boot ROM with dual-image boot (first platform: RW61x).
 *
 * Two image areas of equal size live in the boot flash; the ROM boots the area with the higher
 * valid version word and falls back to the other area if the selected image fails its check. An
 * update always goes to the area that is not running:
 * - prepare erases the target header and the space the package can take in flash;
 * - the first bytes select the package format: an SB3 container ("sbv3") is fed to the ROM SB3
 *   loader, anything else is a master boot image (MBI) written behind the image header;
 * - finalize completes the image (MBI: flush, FCB of the running image into the target header);
 * - activate persists the expected version, then writes the version word (running + 1) last.
 * After a reset the running image and its version tell whether the new image boots.
 *
 * All ROM and flash access goes through port/rom_dualboot_port.h.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "fwual/fwual.h"
#include "debug.h"
#include "fwual_backend.h"
#include "fwual_persist.h"
#include "rom_dualboot_port.h"
#include "rom_dualboot_sb3_tag.h"

/* Size of one erase call while preparing the target area (multiple of 4 KB). Interrupts and
 * other threads run between two calls. */
#ifdef CONFIG_FWUAL_ROM_DUALBOOT_ERASE_STEP
#define ERASE_STEP CONFIG_FWUAL_ROM_DUALBOOT_ERASE_STEP
#else
#define ERASE_STEP 0x10000UL
#endif

_Static_assert(ERASE_STEP > 0U, "FWUAL_ROM_DUALBOOT_ERASE_STEP must not be 0");

/* The only image of a ROM dual-image boot device. */
#define IMAGE_ID 0U
/* Highest version the ROM version word can hold. */
#define VERSION_MAX 0xFFFFU

/* MBI image types the ROM checks before booting (low byte of the type word). */
#define MBI_TYPE_MASK 0xFFUL
#define MBI_TYPE_SIGNED_XIP 0x04UL
#define MBI_TYPE_CRC_XIP 0x05UL

/* Persisted update record (backend record 0). */
#define RECORD_INDEX 0U
#define RECORD_MAGIC 0x52444231UL /* "RDB1" */
#define RECORD_FLAG_ARMED 0x01U
#define RECORD_FLAG_CONFIRMED 0x02U

/* Largest part fed to the ROM SB3 loader at once for a tagged container (bytes). */
#ifdef CONFIG_FWUAL_ROM_DUALBOOT_SB3_UNIT_MAX
#define SB3_UNIT_MAX CONFIG_FWUAL_ROM_DUALBOOT_SB3_UNIT_MAX
#else
#define SB3_UNIT_MAX 0x2000UL
#endif

#define MAGIC_LEN 4U
#define COPY_CHUNK 256U

/* IPED in GCM mode stores 8 tag bytes after every 32 ciphertext bytes and programs 1 KB of plain
 * data as 1280 bytes of flash (RW61x user manual UM11865, 11.3.1.1.3 and 34.2.11.3). */
#define IPED_UNIT_PLAIN 1024U
#define IPED_UNIT_FLASH 1280U

_Static_assert(SB3_UNIT_MAX >= ROM_DUALBOOT_SB3_HDR_SIZE,
               "FWUAL_ROM_DUALBOOT_SB3_UNIT_MAX must hold the SB3.1 header");

/* Package format, decided from the first bytes of the image data. */
typedef enum {
    FORMAT_UNKNOWN = 0, /* fewer than MAGIC_LEN bytes received */
    FORMAT_MBI,         /* master boot image, written behind the image header */
    FORMAT_SB3,         /* SB3 container, fed to the ROM SB3 loader */
} package_format_t;

/* Update record persisted in NVS (backend record RECORD_INDEX). */
typedef struct {
    uint32_t magic;           /* RECORD_MAGIC: record written by this backend */
    uint32_t fw_version;      /* fwual_image_desc_t.version of the activated image */
    uint32_t prev_fw_version; /* version reported for the image that ran at activate */
    uint16_t expected;        /* ROM version written at activate */
    uint8_t target;           /* image area index that was activated */
    uint8_t flags;            /* RECORD_FLAG_* */
} update_record_t;

/* Backend RAM state: device facts read at init, then the package of the current update. */
static struct {
    bool initialized;                    /* fwual_backend_init() completed */
    const rom_dualboot_layout_t *layout; /* image area layout of the port */
    const rom_dualboot_ram_area_t *sb3_ram; /* RAM area for the RAM loads of SB3 containers */
    uint32_t image_offset;               /* distance between image 0 and image 1 in bytes */
    uint32_t sector_size;                /* erase sector size of the boot flash (from the port) */
    uint32_t running;                    /* running image area index */
    uint16_t running_version;            /* 0 if the running version word is unprogrammed */
    bool record_found;                   /* record holds a valid persisted update record */
    update_record_t record;              /* RAM copy of the persisted update record */

    bool reserved;                    /* target area prepared for an update */
    uint32_t target;                  /* image area index the update goes to */
    uint64_t size;                    /* announced package size in bytes */
    uint32_t fw_version;              /* fwual_image_desc_t.version of the package */
    package_format_t format;          /* package format (known after the first bytes) */
    uint32_t buf_len;                 /* bytes collected in s_buf */
    uint64_t stream_pos;              /* MBI: bytes programmed behind the header */
    rom_dualboot_status_t sb3_status; /* result of the last SB3 pump call */
    bool sb3_header_done;             /* SB3.1 header parsed */
    bool sb3_tagged;                  /* fed in the parts given by the layout tag */
    uint32_t sb3_need;                /* size of the part being collected (tagged) */
    uint32_t sb3_unit;                /* size of a unit after the first part (tagged) */
    uint64_t sb3_left;                /* container bytes not yet fed (tagged) */
    uint64_t sb3_total;               /* container length from the SB3.1 header */
    uint64_t sb3_fed;                 /* container bytes fed to the ROM SB3 loader */
    bool finalized;                   /* fwual_backend_finalize() completed */
    bool activated; /* version word write started: rollback must erase the header */
    bool failed;    /* a write or ROM call of this package failed: only a new prepare helps */
} s_rb;

/* Collects the first bytes of a package and, for a tagged SB3 container, one part. */
static uint8_t s_buf[SB3_UNIT_MAX];

static uint32_t area_base(uint32_t index)
{
    return index * s_rb.image_offset;
}

static uint32_t capacity(void)
{
    return s_rb.image_offset - s_rb.layout->header_size;
}

static fwual_result_t map_io(rom_dualboot_status_t st)
{
    return (st == ROM_DUALBOOT_OK) ? FWUAL_OK : FWUAL_ERR_IO;
}

/* SB3 loader status of a pump call: authentication and version check failures are verification
 * errors, flash errors I/O errors. */
static fwual_result_t map_sb3(rom_dualboot_status_t st)
{
    switch (st) {
    case ROM_DUALBOOT_OK:
    case ROM_DUALBOOT_MORE_DATA:
        return FWUAL_OK;
    case ROM_DUALBOOT_ERR_SIGNATURE:
    case ROM_DUALBOOT_ERR_ROLLBACK:
        return FWUAL_ERR_VERIFY;
    case ROM_DUALBOOT_ERR_IO:
    case ROM_DUALBOOT_ERR_NOT_ERASED:
        return FWUAL_ERR_IO;
    default:
        return FWUAL_ERR_PLATFORM;
    }
}

static uint32_t read_le32(const uint8_t *p)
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

static fwual_result_t write_record(void)
{
    s_rb.record.magic = RECORD_MAGIC;
    s_rb.record_found = true;
    return fwual_persist_backend_write(RECORD_INDEX, &s_rb.record, sizeof(s_rb.record));
}

/* True if the running image is the one armed by the last activate. */
static bool new_image_running(void)
{
    return s_rb.record_found && (s_rb.record.flags & RECORD_FLAG_ARMED) != 0U &&
           s_rb.running == s_rb.record.target && s_rb.running_version == s_rb.record.expected;
}

/* Area an update goes to: always the one that is not running. */
static uint32_t target_area(void)
{
    return s_rb.running ^ 1U;
}

/* Version reported for the running image. */
static uint32_t running_fw_version(void)
{
    if (!s_rb.record_found) {
        return 0U;
    }
    return new_image_running() ? s_rb.record.fw_version : s_rb.record.prev_fw_version;
}

/* value rounded up to a multiple of unit (a power of two). */
static uint64_t round_up(uint64_t value, uint32_t unit)
{
    return (value + unit - 1U) & ~(uint64_t)(unit - 1U);
}

/* Bytes of the target area to erase for a package of size bytes: the header and the space the
 * image can take in flash. The format is not known yet, so assume the largest case, an SB3
 * container with IPED: the image is smaller than its container and takes at most
 * IPED_UNIT_FLASH bytes per started IPED_UNIT_PLAIN bytes. */
static uint32_t erase_length(uint64_t size)
{
    uint64_t len = (uint64_t)s_rb.layout->header_size +
                   (((size + IPED_UNIT_PLAIN - 1U) / IPED_UNIT_PLAIN) * IPED_UNIT_FLASH);

    len = round_up(len, s_rb.sector_size);
    return (len < s_rb.image_offset) ? (uint32_t)len : s_rb.image_offset;
}

static void reset_package(void)
{
    s_rb.format = FORMAT_UNKNOWN;
    s_rb.buf_len = 0U;
    s_rb.sb3_header_done = false;
    s_rb.sb3_tagged = false;
    s_rb.sb3_total = 0U;
    s_rb.sb3_fed = 0U;
    s_rb.stream_pos = 0U;
    s_rb.sb3_status = ROM_DUALBOOT_MORE_DATA;
    s_rb.finalized = false;
    s_rb.activated = false;
    s_rb.failed = false;
}

/* ---- package data ---- */

static fwual_result_t mbi_write(const uint8_t *data, uint32_t len)
{
    uint32_t dst = area_base(s_rb.target) + s_rb.layout->header_size + (uint32_t)s_rb.stream_pos;
    fwual_result_t r = map_io(rom_dualboot_port_write(dst, data, len));

    if (r == FWUAL_OK) {
        s_rb.stream_pos += len;
    }
    return r;
}

static fwual_result_t sb3_pump(const uint8_t *data, uint32_t len)
{
    /* Never feed more than the container the header announces: the loader may already be done. */
    if (s_rb.sb3_header_done && ((s_rb.sb3_fed + len) > s_rb.sb3_total)) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: data beyond the end of the SB3 container\n");
        return FWUAL_ERR_VERIFY;
    }
    s_rb.sb3_fed += len;
    s_rb.sb3_status = rom_dualboot_port_sb3_pump(data, len);
    return map_sb3(s_rb.sb3_status);
}

static int hex_digit(uint8_t c)
{
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') {
        return (int)c - (int)'0';
    }
    if (c >= (uint8_t)'A' && c <= (uint8_t)'F') {
        return (int)c - (int)'A' + 10;
    }
    if (c >= (uint8_t)'a' && c <= (uint8_t)'f') {
        return (int)c - (int)'a' + 10;
    }
    return -1;
}

/* Two hex digits at p; -1 if invalid. */
static int hex_byte(const uint8_t *p)
{
    int hi = hex_digit(p[0]);
    int lo = hex_digit(p[1]);

    return (hi < 0 || lo < 0) ? -1 : ((hi << 4) | lo);
}

/* True if the RAM area in the layout tag (AAAA) is the area reserved by the port. */
static bool tag_ram_ok(const uint8_t *desc)
{
    int hi = hex_byte(&desc[ROM_DUALBOOT_SB3_TAG_RAM_OFFSET]);
    int lo = hex_byte(&desc[ROM_DUALBOOT_SB3_TAG_RAM_OFFSET + 2U]);
    uint32_t want = s_rb.sb3_ram->addr >> ROM_DUALBOOT_SB3_TAG_RAM_SHIFT;

    want &= ROM_DUALBOOT_SB3_TAG_RAM_MASK;
    if (hi < 0 || lo < 0) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: SB3 layout tag without RAM area, rebuild the "
                                "container with the EL2GO SB3 generator\n");
        return false;
    }
    if ((((uint32_t)hi << 8) | (uint32_t)lo) != want) {
        EL2GO_DBG_PRINTF(ERROR,
                         "ROM dual boot: SB3 container built for RAM area tag %02X%02X, device "
                         "reserves 0x%08x (tag %04X), rebuild with --ram-addr\n",
                         hi, lo, s_rb.sb3_ram->addr, want);
        return false;
    }
    return true;
}

/* Parse the SB3.1 header collected in s_buf and plan the parts of a tagged container. */
static fwual_result_t sb3_plan(void)
{
    const uint8_t *desc = &s_buf[ROM_DUALBOOT_SB3_HDR_DESCRIPTION];
    uint32_t block_size = read_le32(&s_buf[ROM_DUALBOOT_SB3_HDR_BLOCK_SIZE]);
    uint32_t block_count = read_le32(&s_buf[ROM_DUALBOOT_SB3_HDR_BLOCK_COUNT]);
    uint32_t block0 = read_le32(&s_buf[ROM_DUALBOOT_SB3_HDR_BLOCK0_LEN]);
    int setup = 0;
    int unit = 0;
    uint64_t first = 0U;

    s_rb.sb3_header_done = true;
    /* Expected container length, for tagged and untagged containers: the ROM loader may finish
     * a container that lacks its last blocks, so completeness is checked here (finalize). */
    s_rb.sb3_total = (uint64_t)block0 + ((uint64_t)block_count * block_size);
    if (memcmp(desc, ROM_DUALBOOT_SB3_TAG_PREFIX, ROM_DUALBOOT_SB3_TAG_PREFIX_LEN) != 0) {
        return FWUAL_OK; /* untagged: fed as it arrives */
    }

    setup = hex_byte(&desc[ROM_DUALBOOT_SB3_TAG_PREFIX_LEN]);
    unit = hex_byte(&desc[ROM_DUALBOOT_SB3_TAG_PREFIX_LEN + 2U]);
    first = (uint64_t)block0 + ((uint64_t)(uint32_t)setup * block_size);
    if (setup < 0 || unit <= 0 || block_size == 0U || block0 < ROM_DUALBOOT_SB3_HDR_SIZE ||
        first > SB3_UNIT_MAX || ((uint64_t)(uint32_t)unit * block_size) > SB3_UNIT_MAX) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: invalid SB3 layout tag\n");
        return FWUAL_ERR_VERIFY;
    }
    /* The RAM load commands of the container must target the reserved area. */
    if (!tag_ram_ok(desc)) {
        return FWUAL_ERR_VERIFY;
    }

    s_rb.sb3_tagged = true;
    s_rb.sb3_unit = (uint32_t)unit * block_size;
    s_rb.sb3_left = s_rb.sb3_total;
    s_rb.sb3_need = (uint32_t)((first < s_rb.sb3_left) ? first : s_rb.sb3_left);
    return FWUAL_OK;
}

/* Tagged container: collect data into s_buf and feed each complete part. */
static fwual_result_t sb3_feed_tagged(const uint8_t *data, uint32_t len)
{
    fwual_result_t r = FWUAL_OK;

    while (len > 0U && r == FWUAL_OK) {
        uint32_t n = s_rb.sb3_need - s_rb.buf_len;

        if (s_rb.sb3_need == 0U) {
            return FWUAL_ERR_VERIFY; /* more data than the container holds */
        }
        n = (n < len) ? n : len;
        (void)memcpy(&s_buf[s_rb.buf_len], data, n);
        s_rb.buf_len += n;
        data += n;
        len -= n;
        if (s_rb.buf_len == s_rb.sb3_need) {
            r = sb3_pump(s_buf, s_rb.buf_len);
            s_rb.sb3_left -= s_rb.buf_len;
            s_rb.buf_len = 0U;
            s_rb.sb3_need =
                (uint32_t)((s_rb.sb3_left < s_rb.sb3_unit) ? s_rb.sb3_left : s_rb.sb3_unit);
        }
    }
    return r;
}

/* SB3 data: the header is collected first, then the container is fed (tagged or not). */
static fwual_result_t sb3_write(const uint8_t *data, uint32_t len)
{
    fwual_result_t r = FWUAL_OK;

    if (!s_rb.sb3_header_done) {
        uint32_t n = ROM_DUALBOOT_SB3_HDR_SIZE - s_rb.buf_len;

        n = (n < len) ? n : len;
        (void)memcpy(&s_buf[s_rb.buf_len], data, n);
        s_rb.buf_len += n;
        data += n;
        len -= n;
        if (s_rb.buf_len < ROM_DUALBOOT_SB3_HDR_SIZE) {
            return FWUAL_OK;
        }
        r = sb3_plan();
        if (r != FWUAL_OK) {
            return r;
        }
        if (!s_rb.sb3_tagged) {
            r = sb3_pump(s_buf, s_rb.buf_len);
            s_rb.buf_len = 0U;
            if (r != FWUAL_OK) {
                return r;
            }
        }
    }
    if (len == 0U) {
        return FWUAL_OK;
    }
    return s_rb.sb3_tagged ? sb3_feed_tagged(data, len) : sb3_pump(data, len);
}

static fwual_result_t package_write(const uint8_t *data, uint32_t len)
{
    return (s_rb.format == FORMAT_SB3) ? sb3_write(data, len) : mbi_write(data, len);
}

/* Decide the package format from the first bytes collected in s_buf and pass them on. */
static fwual_result_t select_format(void)
{
    uint32_t n = s_rb.buf_len;

    s_rb.buf_len = 0U;
    if (n == MAGIC_LEN && read_le32(s_buf) == ROM_DUALBOOT_SB3_MAGIC) {
        uint8_t magic[MAGIC_LEN];

        s_rb.format = FORMAT_SB3;
        if (rom_dualboot_port_sb3_init() != ROM_DUALBOOT_OK) {
            return FWUAL_ERR_PLATFORM;
        }
        (void)memcpy(magic, s_buf, MAGIC_LEN);
        return sb3_write(magic, MAGIC_LEN);
    }
    s_rb.format = FORMAT_MBI;
    return mbi_write(s_buf, n);
}

/* Copy the FCB of the running image into the target header (MBI mode). */
static fwual_result_t copy_fcb(void)
{
    uint8_t buf[COPY_CHUNK];
    uint32_t src = area_base(s_rb.running) + s_rb.layout->fcb_offset;
    uint32_t dst = area_base(s_rb.target) + s_rb.layout->fcb_offset;

    for (uint32_t off = 0U; off < s_rb.layout->fcb_size; off += COPY_CHUNK) {
        uint32_t n = s_rb.layout->fcb_size - off;

        n = (n < COPY_CHUNK) ? n : COPY_CHUNK;
        if (rom_dualboot_port_read(src + off, buf, n) != ROM_DUALBOOT_OK ||
            rom_dualboot_port_write(dst + off, buf, n) != ROM_DUALBOOT_OK) {
            return FWUAL_ERR_IO;
        }
    }
    return map_io(rom_dualboot_port_flush());
}

/* ---- backend hooks ---- */

fwual_result_t fwual_backend_init(void)
{
    uint8_t word[4];
    fwual_result_t r = FWUAL_OK;

    if (s_rb.initialized) {
        return FWUAL_OK;
    }

    s_rb.layout = rom_dualboot_port_layout();
    s_rb.sb3_ram = rom_dualboot_port_sb3_ram();
    if (rom_dualboot_port_init() != ROM_DUALBOOT_OK) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: port init failed\n");
        return FWUAL_ERR_PLATFORM;
    }
    /* The flash erase unit comes from the port (power of two); the image areas must start on it. */
    s_rb.sector_size = rom_dualboot_port_sector_size();
    if (s_rb.sector_size == 0U || (s_rb.sector_size & (s_rb.sector_size - 1U)) != 0U) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: invalid flash sector size %u\n", s_rb.sector_size);
        return FWUAL_ERR_PLATFORM;
    }
    s_rb.image_offset = rom_dualboot_port_image_offset();
    if (s_rb.image_offset <= s_rb.layout->header_size ||
        (s_rb.image_offset % s_rb.sector_size) != 0U) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: dual-image boot not enabled\n");
        return FWUAL_ERR_PLATFORM;
    }
    s_rb.running = rom_dualboot_port_running_image() & 1U;

    if (rom_dualboot_port_read(area_base(s_rb.running) + s_rb.layout->version_offset, word,
                               sizeof(word)) != ROM_DUALBOOT_OK) {
        return FWUAL_ERR_PLATFORM;
    }
    if (!rom_dualboot_port_version_decode(read_le32(word), &s_rb.running_version)) {
        s_rb.running_version = 0U; /* unprogrammed: the first update gets version 1 */
    }

    r = fwual_persist_backend_read(RECORD_INDEX, &s_rb.record, sizeof(s_rb.record),
                                   &s_rb.record_found);
    if (r != FWUAL_OK) {
        return r;
    }
    if (s_rb.record_found && s_rb.record.magic != RECORD_MAGIC) {
        s_rb.record_found = false;
    }

    s_rb.initialized = true;
    EL2GO_DBG_PRINTF(INFO, "ROM dual boot: running image %u, version %u\n", s_rb.running,
                     s_rb.running_version);
    EL2GO_DBG_PRINTF(INFO, "ROM dual boot: SB3 RAM area 0x%08x-0x%08x (keep free)\n",
                     s_rb.sb3_ram->addr, s_rb.sb3_ram->addr + s_rb.sb3_ram->size - 1U);
    return FWUAL_OK;
}

void fwual_backend_get_caps(fwual_caps_t *caps)
{
    caps->requires_sequential_writes = true;
    caps->rejects_overlaps = true;
    caps->supports_delta = false;
    caps->write_alignment = 1U;
    caps->max_write_size = 0U;
}

fwual_result_t fwual_backend_boot_state(fwual_state_t persisted, fwual_state_t *out_state)
{
    bool pending = (persisted == FWUAL_STATE_COMMITTED) ||
                   (persisted == FWUAL_STATE_REBOOT_REQUIRED) ||
                   (persisted == FWUAL_STATE_WAITING_CONFIRM);

    *out_state = persisted;
    if (pending && s_rb.record_found && (s_rb.record.flags & RECORD_FLAG_ARMED) != 0U) {
        /* The ROM boots the new image if it is valid, otherwise it falls back to the old one. */
        *out_state = new_image_running() ? FWUAL_STATE_WAITING_CONFIRM : FWUAL_STATE_ROLLED_BACK;
    }
    return FWUAL_OK;
}

fwual_result_t fwual_backend_prepare_slot(const fwual_image_desc_t *desc, uint32_t *out_slot)
{
    uint32_t target = target_area();

    if (desc->image_id != IMAGE_ID || desc->update_type != FWUAL_UPDATE_FULL) {
        return FWUAL_ERR_UNSUPPORTED;
    }
    if (desc->size > capacity()) {
        return FWUAL_ERR_NO_SPACE;
    }
    if (s_rb.running_version >= VERSION_MAX) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: version counter exhausted\n");
        return FWUAL_ERR_UNSUPPORTED;
    }

    /* Erase the header (FCB, version word, IPED configuration) and the space of the image. Data
     * behind it is not part of any image the ROM checks or decrypts. */
    const uint32_t erase_len = erase_length(desc->size);
    /* At least one sector per call: ERASE_STEP rounded up to whole sectors. */
    const uint32_t step = (uint32_t)round_up(ERASE_STEP, s_rb.sector_size);

    for (uint32_t off = 0U; off < erase_len; off += step) {
        uint32_t n = erase_len - off;

        n = (n < step) ? n : step;
        if (rom_dualboot_port_erase(area_base(target) + off, n) != ROM_DUALBOOT_OK) {
            EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: erase failed at 0x%x\n", off);
            return FWUAL_ERR_IO;
        }
    }

    reset_package();
    s_rb.reserved = true;
    s_rb.target = target;
    s_rb.size = desc->size;
    s_rb.fw_version = desc->version;
    *out_slot = target;
    return FWUAL_OK;
}

fwual_result_t fwual_backend_cancel_slot(uint32_t slot)
{
    (void)slot;
    /* The target is not bootable before activate writes its version word. */
    s_rb.reserved = false;
    return FWUAL_OK;
}

void fwual_backend_reclaim_slot(uint32_t slot)
{
    (void)slot;
    s_rb.reserved = true;
}

uint32_t fwual_backend_slot_size(uint32_t slot)
{
    (void)slot;
    return capacity();
}

/* Package data of one fwual_write() call (see fwual_backend_write()). */
static fwual_result_t write_package(const uint8_t *data, size_t len)
{
    fwual_result_t r = FWUAL_OK;

    if (s_rb.format == FORMAT_UNKNOWN) {
        while (len > 0U && s_rb.buf_len < MAGIC_LEN) {
            s_buf[s_rb.buf_len++] = *data++;
            len--;
        }
        if (s_rb.buf_len < MAGIC_LEN) {
            return FWUAL_OK;
        }
        r = select_format();
        if (r != FWUAL_OK) {
            return r;
        }
    }

    return (len > 0U) ? package_write(data, (uint32_t)len) : FWUAL_OK;
}

fwual_result_t fwual_backend_write(uint32_t slot, uint64_t offset, const uint8_t *data, size_t len)
{
    fwual_result_t r = FWUAL_OK;

    (void)slot;
    (void)offset; /* the core enforces sequential writes */

    if (!s_rb.reserved) {
        return FWUAL_ERR_INVALID_STATE;
    }
    /* After a failure the stream position of the ROM loader or the flash is unknown: a retry of
     * the same data could be fed twice. */
    if (s_rb.failed) {
        return FWUAL_ERR_INVALID_STATE;
    }
    r = write_package(data, len);
    if (r != FWUAL_OK) {
        s_rb.failed = true;
    }
    return r;
}

fwual_result_t fwual_backend_finalize(uint32_t slot, uint64_t expected_size)
{
    fwual_result_t r = FWUAL_OK;

    (void)slot;
    (void)expected_size;

    if (s_rb.failed) {
        return FWUAL_ERR_INVALID_STATE;
    }
    if (s_rb.format == FORMAT_UNKNOWN) {
        r = select_format(); /* image shorter than the format magic: MBI */
        if (r != FWUAL_OK) {
            return r;
        }
    }

    if (s_rb.format == FORMAT_SB3) {
        /* A pump result of OK only means the data were consumed, and the loader may also finish
         * a truncated container: the container is complete when the header was read, exactly the
         * length it announces was fed and, if tagged, every planned part. */
        bool fed = s_rb.sb3_header_done && (s_rb.sb3_fed == s_rb.sb3_total) &&
                   (!s_rb.sb3_tagged || (s_rb.sb3_left == 0U && s_rb.buf_len == 0U));

        if (!fed || rom_dualboot_port_sb3_finalize() != ROM_DUALBOOT_OK) {
            EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: SB3 container incomplete or rejected\n");
            return FWUAL_ERR_VERIFY;
        }
    } else {
        r = map_io(rom_dualboot_port_flush());
        if (r == FWUAL_OK) {
            r = copy_fcb();
        }
        if (r != FWUAL_OK) {
            return r;
        }
    }

    s_rb.finalized = true;
    return FWUAL_OK;
}

fwual_result_t fwual_backend_read(uint32_t slot, uint64_t offset, uint8_t *buf, size_t len)
{
    if (offset > capacity() || len > (capacity() - offset)) {
        return FWUAL_ERR_INVALID_PARAM;
    }
    return map_io(rom_dualboot_port_read(
        area_base(slot & 1U) + s_rb.layout->header_size + (uint32_t)offset, buf, (uint32_t)len));
}

bool fwual_backend_hash_on_write(void)
{
    /* An SB3 container is consumed by the ROM and cannot be read back. */
    return true;
}

bool fwual_backend_read_back_supported(uint32_t slot)
{
    (void)slot;
    return s_rb.format != FORMAT_SB3;
}

#ifndef CONFIG_FWUAL_ROM_DUALBOOT_ACCEPT_PLAIN_IMAGES
/* MBI header check: a type the ROM checks before booting, and the announced length. */
static fwual_result_t check_mbi_header(void)
{
    uint8_t hdr[ROM_DUALBOOT_MBI_MIN_SIZE];
    uint32_t type = 0U;

    if (s_rb.size < ROM_DUALBOOT_MBI_MIN_SIZE) {
        return FWUAL_ERR_VERIFY;
    }
    if (rom_dualboot_port_read(area_base(s_rb.target) + s_rb.layout->header_size, hdr,
                               sizeof(hdr)) != ROM_DUALBOOT_OK) {
        return FWUAL_ERR_IO;
    }
    type = read_le32(&hdr[ROM_DUALBOOT_MBI_TYPE_OFFSET]) & MBI_TYPE_MASK;
    if (type != MBI_TYPE_SIGNED_XIP && type != MBI_TYPE_CRC_XIP) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: MBI type 0x%x is not checked by the ROM\n", type);
        return FWUAL_ERR_VERIFY;
    }
    if ((uint64_t)read_le32(&hdr[ROM_DUALBOOT_MBI_LENGTH_OFFSET]) != s_rb.size) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: MBI length does not match the image size\n");
        return FWUAL_ERR_VERIFY;
    }
    return FWUAL_OK;
}
#endif

fwual_result_t fwual_backend_verify_platform(uint32_t slot)
{
    (void)slot;
    if (s_rb.format == FORMAT_SB3) {
        return FWUAL_OK; /* the ROM loader authenticated the container */
    }
#ifdef CONFIG_FWUAL_ROM_DUALBOOT_ACCEPT_PLAIN_IMAGES
    /* Test applications only (the symbol is defined only in test application Kconfig files): the
     * contract suites write payloads without an MBI header. */
    return FWUAL_OK;
#else
    return check_mbi_header();
#endif
}

fwual_result_t fwual_backend_activate_image(fwual_image_id_t image_id)
{
    uint16_t version = (uint16_t)(s_rb.running_version + 1U);
    uint8_t word[4];
    uint32_t prev = running_fw_version();
    fwual_result_t r = FWUAL_OK;

    if (image_id != IMAGE_ID || !s_rb.reserved || !s_rb.finalized) {
        return FWUAL_ERR_INVALID_STATE;
    }

    /* Persist the expected version first: after a reset in the middle of the version write the
     * record tells which image should run. */
    s_rb.record.fw_version = s_rb.fw_version;
    s_rb.record.prev_fw_version = prev;
    s_rb.record.expected = version;
    s_rb.record.target = (uint8_t)s_rb.target;
    s_rb.record.flags = RECORD_FLAG_ARMED;
    r = write_record();
    if (r != FWUAL_OK) {
        return r;
    }

    /* From here on the target may be bootable (also after a failed or partial write), so a
     * rollback must erase its header. */
    s_rb.activated = true;
    put_le32(word, rom_dualboot_port_version_encode(version));
    r = map_io(rom_dualboot_port_write(area_base(s_rb.target) + s_rb.layout->version_offset, word,
                                       sizeof(word)));
    if (r == FWUAL_OK) {
        r = map_io(rom_dualboot_port_flush());
    }
    return r;
}

fwual_result_t fwual_backend_confirm(void)
{
    if (!new_image_running()) {
        return FWUAL_OK;
    }
    s_rb.record.flags |= RECORD_FLAG_CONFIRMED;
    return write_record();
}

fwual_result_t fwual_backend_rollback_slot(uint32_t slot)
{
    fwual_result_t r = FWUAL_OK;

    (void)slot;
    if (s_rb.activated) {
        /* Armed but not rebooted: erase the target header so the ROM cannot boot it. */
        uint32_t hdr = (uint32_t)round_up(s_rb.layout->header_size, s_rb.sector_size);

        r = map_io(rom_dualboot_port_erase(area_base(s_rb.target), hdr));
        if (r != FWUAL_OK) {
            return r;
        }
        s_rb.record.flags &= (uint8_t)~RECORD_FLAG_ARMED;
        r = write_record();
        if (r != FWUAL_OK) {
            return r;
        }
        s_rb.activated = false;
    }
    s_rb.reserved = false;
    return FWUAL_OK;
}

fwual_result_t fwual_backend_rollback_running(fwual_state_t state)
{
    /* The ROM has no revert of a valid image: once the new image runs it stays (no test boot). After
     * a ROM fallback the old image already runs, so rollback is bookkeeping only. */
    if (state == FWUAL_STATE_WAITING_CONFIRM || state == FWUAL_STATE_ACTIVE) {
        return FWUAL_ERR_UNSUPPORTED;
    }
    return FWUAL_OK;
}

fwual_result_t fwual_backend_list_installed(fwual_installed_image_t *list, size_t *in_out_count)
{
    if (*in_out_count == 0U) {
        return FWUAL_OK;
    }
    list[0].image_id = IMAGE_ID;
    list[0].version = running_fw_version();
    list[0].confirmed = !new_image_running() || (s_rb.record.flags & RECORD_FLAG_CONFIRMED) != 0U;
    *in_out_count = 1U;
    return FWUAL_OK;
}

fwual_result_t fwual_backend_update_target(uint32_t *out_target)
{
    *out_target = target_area();
    return FWUAL_OK;
}
