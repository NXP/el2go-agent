/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * RW61x port of the FWUAL ROM dual-image boot backend (Zephyr, no TF-M).
 *
 * Boot ROM access through the hal_nxp ROM API (fsl_romapi_iap.h): IAP erase/write/flush for MBI
 * packages and the SB3 loader for SB3 containers. Reads use the Zephyr flash driver. Addresses
 * passed to the port are physical offsets in the FlexSPI flash; the ROM API takes them in the
 * AHB window, without the remap of the running image (RW61x user manual UM11865: FlexSPI remap,
 * IAP).
 *
 * Every ROM call runs with interrupts locked and the FlexSPI cache off. The FlexSPI LUT used by
 * the Zephyr flash driver is saved and restored around each call, and FLSHA1CR2 and the FlexSPI
 * clock divider after the memory configuration. OTP and the crypto clocks are set up again before
 * every SB3 loader call, with interrupts locked: other drivers may power OTP down at run time
 * (hal_nxp OCOTP_OtpDeinit(), e.g. the Wi-Fi driver when it reads the package type on connect),
 * and the SB3 loader was observed to reset the device without OTP. Erase is split into calls of FWUAL_ROM_DUALBOOT_ERASE_STEP bytes with a sleep
 * in between, so other threads keep running.
 *
 * SB3 pump: the call and its checks run from RAM. If IPEDCTRL still shows an enabled IPED IP write
 * (IPWR_EN / IPGCMWR) after the call, the device is reset from RAM; the target image has no
 * version word yet, so the old image boots again. SB3 containers with IPED must be built with the
 * EL2GO SB3 generator.
 *
 * SB3 RAM area: the SB3 loader executes the RAM load commands of a container while the
 * application runs. They must target FWUAL_ROM_DUALBOOT_SB3_RAM_ADDR/_SIZE, by default the top of
 * the SRAM that the board devicetree gives to code (sram_code), outside the RAM Zephyr uses (build
 * time check below).
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/flash.h>
#include <zephyr/irq.h>
#include <zephyr/kernel.h>
#include <zephyr/linker/section_tags.h>

#include <fsl_clock.h>
#include <fsl_ocotp.h>
#include <fsl_device_registers.h>
#include "fsl_romapi.h"
#include "fsl_romapi_flexspi.h"
#include "fsl_romapi_iap.h"

#include "debug.h"
#include "rom_dualboot_port.h"

#define AHB_BASE 0x08000000UL
/* Smallest plausible erase sector size reported by the FCB. */
#define SECTOR_SIZE_MIN 0x1000UL
#define LUT_WORDS 64U
#define LUT_KEY 0x5AF05AF0UL
#define LUT_LOCK 0x01U
#define LUT_UNLOCK 0x02U

/* OTP shadow words (UM11865 OTP fuse map): BOOT_CFG2 with FLEXSPI_IMAGE_OFFSET in bits 20:11
 * (unit 256 KB), and the twelve words of the device key used by the SB3 loader. */
#define OTP_BOOT_CFG2 17U
#define OTP_IMAGE_OFFSET_SHIFT 11U
#define OTP_IMAGE_OFFSET_MASK 0x3FFUL
#define OTP_IMAGE_OFFSET_UNIT 0x40000UL
#define OTP_DEVICE_KEY_FIRST 92U
#define OTP_DEVICE_KEY_WORDS 12U
/* Wait after releasing the OTP power-down before the SB3 loader uses OTP (value used in the board
 * tests; no documented minimum). */
#define OTP_POWER_UP_US 10U

#define IPED_IP_WRITE_OPEN (FLEXSPI_IPEDCTRL_IPWR_EN_MASK | FLEXSPI_IPEDCTRL_IPGCMWR_MASK)

/* Index of the IAP API table in the ROM API tree (as IAP_API_TREE in hal_nxp fsl_romapi_iap.c). */
#define ROM_API_TREE_IAP_INDEX 7U
/* Key that must accompany a write to SCB->AIRCR (Arm v8-M). */
#define AIRCR_VECTKEY 0x5FAUL
/* Size of the boot flash. */
#define FLASH_SIZE DT_REG_SIZE(DT_CHOSEN(zephyr_flash))

#ifndef CONFIG_FWUAL_ROM_DUALBOOT_ERASE_YIELD_MS
#define CONFIG_FWUAL_ROM_DUALBOOT_ERASE_YIELD_MS 20
#endif
#ifndef CONFIG_FWUAL_ROM_DUALBOOT_RW61X_ARENA_SIZE
#define CONFIG_FWUAL_ROM_DUALBOOT_RW61X_ARENA_SIZE 0x6000
#endif
#ifndef CONFIG_FWUAL_ROM_DUALBOOT_SB3_RAM_ADDR
#define CONFIG_FWUAL_ROM_DUALBOOT_SB3_RAM_ADDR 0x2003FE00
#endif
#ifndef CONFIG_FWUAL_ROM_DUALBOOT_SB3_RAM_SIZE
#define CONFIG_FWUAL_ROM_DUALBOOT_SB3_RAM_SIZE 0x200
#endif

/* RW61x SRAM (devicetree soc/sram ranges): 0x130000 bytes, data bus 0x2000_0000; the other
 * aliases (code bus 0x0, secure +0x1000_0000) differ only above bit 27. */
#define SRAM_DATA_BASE 0x20000000UL
#define SRAM_SIZE 0x130000UL
#define SRAM_ALIAS_MASK 0x0FFFFFFFUL
#define SB3_RAM_ADDR ((uint32_t)CONFIG_FWUAL_ROM_DUALBOOT_SB3_RAM_ADDR)
#define SB3_RAM_SIZE ((uint32_t)CONFIG_FWUAL_ROM_DUALBOOT_SB3_RAM_SIZE)
#define SB3_RAM_ALIGN 0x100UL
#define ZEPHYR_SRAM_START (DT_REG_ADDR(DT_CHOSEN(zephyr_sram)) & SRAM_ALIAS_MASK)
#define ZEPHYR_SRAM_END (ZEPHYR_SRAM_START + DT_REG_SIZE(DT_CHOSEN(zephyr_sram)))

/* The SB3 RAM area must be SRAM on the data bus and must not be RAM that Zephyr uses (static
 * data, stacks, heap all lie in the chosen zephyr,sram; so does the ROM API arena). */
BUILD_ASSERT((SB3_RAM_ADDR % SB3_RAM_ALIGN) == 0U && (SB3_RAM_SIZE % SB3_RAM_ALIGN) == 0U,
             "FWUAL_ROM_DUALBOOT_SB3_RAM_ADDR/_SIZE must be multiples of 256");
BUILD_ASSERT(SB3_RAM_ADDR >= SRAM_DATA_BASE && SB3_RAM_SIZE <= SRAM_SIZE &&
                 (SB3_RAM_ADDR - SRAM_DATA_BASE) <= (SRAM_SIZE - SB3_RAM_SIZE),
             "FWUAL_ROM_DUALBOOT_SB3_RAM_ADDR: area must lie in SRAM at 0x2000_0000");
BUILD_ASSERT((SB3_RAM_ADDR & SRAM_ALIAS_MASK) + SB3_RAM_SIZE <= ZEPHYR_SRAM_START ||
                 (SB3_RAM_ADDR & SRAM_ALIAS_MASK) >= ZEPHYR_SRAM_END,
             "FWUAL_ROM_DUALBOOT_SB3_RAM_ADDR: area overlaps the RAM used by Zephyr "
             "(chosen zephyr,sram); reserve it in the devicetree or move it");

typedef status_t (*sb3_pump_fn_t)(api_core_context_t *ctx, const uint8_t *data, uint32_t length);

/* ROM API call made through rom_call(). */
typedef enum {
    OP_CONFIG,       /* iap_mem_config() with the FCB of the running image */
    OP_ERASE,        /* iap_mem_erase() */
    OP_WRITE,        /* iap_mem_write() */
    OP_FLUSH,        /* iap_mem_flush() */
    OP_SB3_INIT,     /* iap_sbloader_init() */
    OP_SB3_FINALIZE, /* iap_sbloader_finalize() */
} rom_op_t;

/* The RW61x header layout: FCB at 0x400, version word at 0x600, boot image at 0x1000. */
static const rom_dualboot_layout_t s_layout = {
    .header_size = 0x1000U,
    .fcb_offset = 0x400U,
    .fcb_size = 0x200U,
    .version_offset = 0x600U,
};

static const rom_dualboot_ram_area_t s_sb3_ram = {
    .addr = SB3_RAM_ADDR,
    .size = SB3_RAM_SIZE,
};

static const struct device *const s_flash = DEVICE_DT_GET(DT_CHOSEN(zephyr_flash_controller));
static api_core_context_t s_ctx;
static uint32_t s_lut[LUT_WORDS];
static bool s_ready;
static uint32_t s_sector_size; /* from the FCB of the running image */
__aligned(4) static uint8_t s_arena[CONFIG_FWUAL_ROM_DUALBOOT_RW61X_ARENA_SIZE];

static void cache_off(void)
{
    CACHE64_CTRL0->CCR |= CACHE64_CTRL_CCR_PUSHW0_MASK | CACHE64_CTRL_CCR_PUSHW1_MASK |
                          CACHE64_CTRL_CCR_INVW0_MASK | CACHE64_CTRL_CCR_INVW1_MASK |
                          CACHE64_CTRL_CCR_GO_MASK;
    while ((CACHE64_CTRL0->CCR & CACHE64_CTRL_CCR_GO_MASK) != 0U) {
    }
    CACHE64_CTRL0->CCR &= ~CACHE64_CTRL_CCR_ENCACHE_MASK;
}

static void cache_on(void)
{
    CACHE64_CTRL0->CCR |= CACHE64_CTRL_CCR_ENCACHE_MASK;
}

static void lut_save(void)
{
    for (uint32_t i = 0U; i < LUT_WORDS; i++) {
        s_lut[i] = FLEXSPI->LUT[i];
    }
}

static void lut_restore(void)
{
    FLEXSPI->LUTKEY = LUT_KEY;
    FLEXSPI->LUTCR = LUT_UNLOCK;
    for (uint32_t i = 0U; i < LUT_WORDS; i++) {
        FLEXSPI->LUT[i] = s_lut[i];
    }
    FLEXSPI->LUTKEY = LUT_KEY;
    FLEXSPI->LUTCR = LUT_LOCK;
}

/* One ROM call with the port rules (see the file comment). */
/* OTP and crypto engines for the SB3 loader. Called before every SB3 loader call, because other
 * drivers may have powered OTP down since the last call (see the file comment). OTP is set up
 * again only when it is down, so a running OTP is not reset under another user. */
static void sb3_hw_up(void)
{
    bool otp_up = ((CLKCTL0->PSCCTL1 & CLKCTL0_PSCCTL1_OTP_MASK) != 0U) &&
                  ((SOC_OTP_CTRL->OTP_POR_B & SOC_OTP_CTRL_OTP_POR_B_OTP_POR_B_MASK) != 0U) &&
                  ((SOC_OTP_CTRL->OTP_RST_B & SOC_OTP_CTRL_OTP_RST_B_OTP_RST_B_MASK) != 0U);

    if (!otp_up) {
        (void)OCOTP_OtpInit();
        OCOTP->OTP_PDN = 0U;
        k_busy_wait(OTP_POWER_UP_US);
    }
    CLOCK_EnableClock(kCLOCK_Romcp);
    CLOCK_EnableClock(kCLOCK_Pkc);
    CLOCK_EnableClock(kCLOCK_Els);
    CLOCK_EnableClock(kCLOCK_ElsApb);
}

static status_t rom_call(rom_op_t op, uint32_t offset, uint32_t len, const uint8_t *data)
{
    status_t st = kStatus_Fail;
    unsigned int key = irq_lock();
    uint32_t flshcr2 = FLEXSPI->FLSHCR2[0];
    uint32_t fclkdiv = CLKCTL0->FLEXSPIFCLKDIV;

    if (op == OP_SB3_INIT || op == OP_SB3_FINALIZE) {
        sb3_hw_up();
    }
    cache_off();
    lut_save();
    switch (op) {
    case OP_CONFIG:
        /* FCB of the running image (the AHB window is remapped to it). */
        st = iap_mem_config(&s_ctx, (uint32_t *)(AHB_BASE + s_layout.fcb_offset),
                            kMemoryID_FlexspiNor);
        break;
    case OP_ERASE:
        st = iap_mem_erase(&s_ctx, AHB_BASE + offset, len, kMemoryID_FlexspiNor);
        break;
    case OP_WRITE:
        st = iap_mem_write(&s_ctx, AHB_BASE + offset, len, data, kMemoryID_FlexspiNor);
        break;
    case OP_FLUSH:
        st = iap_mem_flush(&s_ctx);
        break;
    case OP_SB3_INIT:
        st = iap_sbloader_init(&s_ctx);
        break;
    case OP_SB3_FINALIZE:
        st = iap_sbloader_finalize(&s_ctx);
        break;
    default:
        st = kStatus_InvalidArgument;
        break;
    }
    lut_restore();
    if (op == OP_CONFIG || op == OP_SB3_FINALIZE) {
        FLEXSPI->FLSHCR2[0] = flshcr2;
        CLKCTL0->FLEXSPIFCLKDIV = fclkdiv;
    }
    cache_on();
    irq_unlock(key);
    return st;
}

/* SB3 pump with the port rules, entirely in RAM (no flash fetch until the IPED write check).
 * Called with interrupts locked. */
static __ramfunc __noinline status_t sb3_pump_ram(sb3_pump_fn_t fn, const uint8_t *data,
                                                  uint32_t len)
{
    status_t st;

    CACHE64_CTRL0->CCR |= CACHE64_CTRL_CCR_PUSHW0_MASK | CACHE64_CTRL_CCR_PUSHW1_MASK |
                          CACHE64_CTRL_CCR_INVW0_MASK | CACHE64_CTRL_CCR_INVW1_MASK |
                          CACHE64_CTRL_CCR_GO_MASK;
    while ((CACHE64_CTRL0->CCR & CACHE64_CTRL_CCR_GO_MASK) != 0U) {
    }
    CACHE64_CTRL0->CCR &= ~CACHE64_CTRL_CCR_ENCACHE_MASK;
    for (uint32_t i = 0U; i < LUT_WORDS; i++) {
        s_lut[i] = FLEXSPI->LUT[i];
    }

    st = fn(&s_ctx, data, len);

    if ((FLEXSPI->IPEDCTRL & IPED_IP_WRITE_OPEN) != 0U) {
        /* IPED write still open: running from flash now would break it. Reset from RAM. */
        SCB->AIRCR = (AIRCR_VECTKEY << SCB_AIRCR_VECTKEY_Pos) | SCB_AIRCR_SYSRESETREQ_Msk;
        __DSB();
        for (;;) {
        }
    }

    FLEXSPI->LUTKEY = LUT_KEY;
    FLEXSPI->LUTCR = LUT_UNLOCK;
    for (uint32_t i = 0U; i < LUT_WORDS; i++) {
        FLEXSPI->LUT[i] = s_lut[i];
    }
    FLEXSPI->LUTKEY = LUT_KEY;
    FLEXSPI->LUTCR = LUT_LOCK;
    CACHE64_CTRL0->CCR |= CACHE64_CTRL_CCR_ENCACHE_MASK;
    return st;
}

static rom_dualboot_status_t map_status(status_t st)
{
    if (st == kStatus_Success) {
        return ROM_DUALBOOT_OK;
    }
    if (st == kStatusRomLdrDataUnderrun) {
        return ROM_DUALBOOT_MORE_DATA;
    }
    if (st == kStatusRomLdrSignature || st == kStatusRomLdrBadSBKEK ||
        st == kStatusRomLdrKeyNotFound || st == kStatusRomLdrCrc32Error ||
        st == kStatusRomLdrChecksum) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: SB3 container rejected, ROM status %d\n", (int)st);
        return ROM_DUALBOOT_ERR_SIGNATURE;
    }
    if (st == kStatusRomLdrRollbackBlocked) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: SB3 version check failed\n");
        return ROM_DUALBOOT_ERR_ROLLBACK;
    }
    EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: ROM API status %d\n", (int)st);
    if (st == kStatus_InvalidArgument) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    return ROM_DUALBOOT_ERR_IO;
}

static bool device_key_present(void)
{
    uint32_t any = 0U;

    for (uint32_t i = 0U; i < OTP_DEVICE_KEY_WORDS; i++) {
        any |= OCOTP->OTP_SHADOW[OTP_DEVICE_KEY_FIRST + i];
    }
    return any != 0U;
}

/* ---- port interface ---- */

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
    kp_api_init_param_t params = {
        .allocStart = (uint32_t)s_arena,
        .allocSize = sizeof(s_arena),
    };

    if (s_ready) {
        return ROM_DUALBOOT_OK;
    }
    if (!device_is_ready(s_flash)) {
        return ROM_DUALBOOT_ERR_IO;
    }

    /* Sector size of the boot flash as described by the FCB of the running image (the AHB window
     * shows the running image). */
    s_sector_size = ((const flexspi_nor_config_t *)(AHB_BASE + s_layout.fcb_offset))->sectorSize;
    if (s_sector_size < SECTOR_SIZE_MIN || (s_sector_size & (s_sector_size - 1U)) != 0U) {
        EL2GO_DBG_PRINTF(ERROR, "ROM dual boot: FCB sector size %u not supported\n", s_sector_size);
        return ROM_DUALBOOT_ERR_INTERNAL;
    }

    /* The SB3 loader uses OTP and the crypto engines; Zephyr leaves them off after boot. Set up
     * here too, so the OTP shadow words read below and by device_key_present() are valid. */
    sb3_hw_up();

    if (iap_api_init(&s_ctx, &params) != kStatus_Success ||
        rom_call(OP_CONFIG, 0U, 0U, NULL) != kStatus_Success) {
        return ROM_DUALBOOT_ERR_INTERNAL;
    }
    s_ready = true;
    return ROM_DUALBOOT_OK;
}

uint32_t rom_dualboot_port_sector_size(void)
{
    return s_sector_size;
}

uint32_t rom_dualboot_port_image_offset(void)
{
    uint32_t units = (OCOTP->OTP_SHADOW[OTP_BOOT_CFG2] >> OTP_IMAGE_OFFSET_SHIFT) &
                     OTP_IMAGE_OFFSET_MASK;

    uint32_t offset = units * OTP_IMAGE_OFFSET_UNIT;

    /* Both image areas must fit in the boot flash; report "disabled" otherwise. */
    return ((uint64_t)offset * 2U <= (uint64_t)FLASH_SIZE) ? offset : 0U;
}

uint32_t rom_dualboot_port_running_image(void)
{
    /* The ROM enables the AHB remap only when it boots image 1. */
    return ((FLEXSPI->HADDRSTART & FLEXSPI_HADDRSTART_REMAPEN_MASK) != 0U) ? 1U : 0U;
}

rom_dualboot_status_t rom_dualboot_port_erase(uint32_t offset, uint32_t len)
{
    status_t st;

    if (s_sector_size == 0U || (offset % s_sector_size) != 0U || (len % s_sector_size) != 0U) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    st = rom_call(OP_ERASE, offset, len, NULL);
    k_msleep(CONFIG_FWUAL_ROM_DUALBOOT_ERASE_YIELD_MS);
    return map_status(st);
}

rom_dualboot_status_t rom_dualboot_port_write(uint32_t offset, const uint8_t *data, uint32_t len)
{
    if (data == NULL) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    return map_status(rom_call(OP_WRITE, offset, len, data));
}

rom_dualboot_status_t rom_dualboot_port_flush(void)
{
    return map_status(rom_call(OP_FLUSH, 0U, 0U, NULL));
}

rom_dualboot_status_t rom_dualboot_port_read(uint32_t offset, uint8_t *dst, uint32_t len)
{
    if (dst == NULL) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    return (flash_read(s_flash, (off_t)offset, dst, len) == 0) ? ROM_DUALBOOT_OK :
                                                                 ROM_DUALBOOT_ERR_IO;
}

rom_dualboot_status_t rom_dualboot_port_sb3_init(void)
{
    sb3_hw_up(); /* device_key_present() reads the OTP shadow words */
    /* The container key is wrapped with the device key: without it, do not start the loader. */
    if (!device_key_present()) {
        return ROM_DUALBOOT_ERR_UNSUPPORTED;
    }
    return map_status(rom_call(OP_SB3_INIT, 0U, 0U, NULL));
}

rom_dualboot_status_t rom_dualboot_port_sb3_pump(const uint8_t *data, uint32_t len)
{
    sb3_pump_fn_t fn =
        ((iap_api_interface_t *)(((uint32_t *)ROM_API_TREE_ADDR)[ROM_API_TREE_IAP_INDEX]))
            ->sbloader_pump;
    unsigned int key;
    status_t st;

    if (data == NULL) {
        return ROM_DUALBOOT_ERR_PARAM;
    }
    key = irq_lock();
    sb3_hw_up();
    st = sb3_pump_ram(fn, data, len);
    irq_unlock(key);
    return map_status(st);
}

rom_dualboot_status_t rom_dualboot_port_sb3_finalize(void)
{
    return map_status(rom_call(OP_SB3_FINALIZE, 0U, 0U, NULL));
}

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
