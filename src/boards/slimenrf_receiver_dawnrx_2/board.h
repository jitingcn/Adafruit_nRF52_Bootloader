/*
 * The MIT License (MIT)
 *
 * Copyright (c) 2026 Dawnoriginal
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#ifndef SLIMENRF_RECEIVER_DAWNRX_2_BOARD_H
#define SLIMENRF_RECEIVER_DAWNRX_2_BOARD_H

/* Match dawnrx_2_uf2: REG0 DCDC off and REG1 in LDO mode. */
#define ENABLE_DCDC_0 0
#define ENABLE_DCDC_1 0

/* Use 3.3 V for VDD and GPIO when the board is powered through VDDH. */
#define UICR_REGOUT0_VALUE UICR_REGOUT0_VOUT_3V3

/*------------------------------------------------------------------*/
/* LED
 *------------------------------------------------------------------*/
#define LEDS_NUMBER     1
#define LED_PRIMARY_PIN PINNUM(1, 9)
#define LED_STATE_ON    0

/*------------------------------------------------------------------*/
/* BUTTON
 *------------------------------------------------------------------*/
#define BUTTON_DFU     PINNUM(0, 18) // RESET
#define BUTTON_DFU_OTA PINNUM(0, 11) // firmware sw0
#define BUTTON_PULL    NRF_GPIO_PIN_PULLUP

//--------------------------------------------------------------------+
// BLE OTA
//--------------------------------------------------------------------+
#define BLEDIS_MANUFACTURER "Dawnoriginal"
#define BLEDIS_MODEL        "Dawn Tracker nRF Receiver 2"

//--------------------------------------------------------------------+
// USB
//--------------------------------------------------------------------+
#define USB_DESC_VID          0x1209
#define USB_DESC_UF2_PID      0x7690
#define USB_DESC_CDC_ONLY_PID 0x7690

#define UF2_PRODUCT_NAME "Dawn Tracker nRF Receiver 2"
#define UF2_VOLUME_LABEL "DAWN-RX2"
#define UF2_BOARD_ID     "slimevr-dawn-tracker-receiver-2"
#define UF2_INDEX_URL    "https://github.com/SlimeVR"

#endif // SLIMENRF_RECEIVER_DAWNRX_2_BOARD_H
