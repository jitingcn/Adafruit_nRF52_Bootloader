/*
 * The MIT License (MIT)
 *
 * Copyright (c) 2026 Dawnoriginal
 */

#ifndef _DAWN_TRACKER_MINI_H
#define _DAWN_TRACKER_MINI_H

/* Power and GPIO settings follow the dawn_tracker_mini_uf2 firmware board. */
#define ENABLE_DCDC_0 0
#define ENABLE_DCDC_1 1

/* Use 3.0 V for VDD and GPIO when powered through VDDH. */
#define UICR_REGOUT0_VALUE UICR_REGOUT0_VOUT_3V0

/* P0.15, active high (normal PWM polarity in the firmware DTS). */
#define LEDS_NUMBER     1
#define LED_PRIMARY_PIN PINNUM(0, 15)
#define LED_STATE_ON    1

/* P0.18 is reset; P0.04 is active low with an internal pull-up. */
#define BUTTON_DFU     PINNUM(0, 18)
#define BUTTON_DFU_OTA PINNUM(0, 4) // firmware sw0
#define BUTTON_PULL    NRF_GPIO_PIN_PULLUP

#define BLEDIS_MANUFACTURER "Dawnoriginal"
#define BLEDIS_MODEL        "Dawn Tracker Mini"

/* Shared with the SlimeVR Mini bootloader family for UF2 updates. */
#define USB_DESC_VID          0x1209
#define USB_DESC_UF2_PID      0x7693
#define USB_DESC_CDC_ONLY_PID 0x7693

#define UF2_PRODUCT_NAME "Dawn Tracker Mini"
#define UF2_VOLUME_LABEL "DAWN-MINI"
#define UF2_BOARD_ID     "dawn-tracker-mini"
#define UF2_INDEX_URL    "https://github.com/SlimeVR"

#endif /* _DAWN_TRACKER_MINI_H */
