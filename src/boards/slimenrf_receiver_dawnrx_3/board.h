/*
 * The MIT License (MIT)
 *
 * Copyright (c) 2020 Nick Winans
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

#ifndef SLIMENRF_RECEIVER_DAWNRX_3_BOARD_H
#define SLIMENRF_RECEIVER_DAWNRX_3_BOARD_H

#define UICR_REGOUT0_VALUE UICR_REGOUT0_VOUT_3V3

/*------------------------------------------------------------------*/
/* LED
 *------------------------------------------------------------------*/
#define LEDS_NUMBER       2
#define LED_PRIMARY_PIN   PINNUM(0, 13) // Green LED
#define LED_SECONDARY_PIN PINNUM(0, 15) // Red LED
#define LED_STATE_ON      1

/*------------------------------------------------------------------*/
/* BUTTON
 *------------------------------------------------------------------*/
#define BUTTON_DFU        PINNUM(0, 18)
#define BUTTON_DFU_OTA    PINNUM(1, 0) // sw0
#define BUTTON_PULL       NRF_GPIO_PIN_PULLUP

//--------------------------------------------------------------------+
// BLE OTA
//--------------------------------------------------------------------+
#define BLEDIS_MANUFACTURER  "Dawnoriginal"
#define BLEDIS_MODEL         "Dawn Tracker nRF Receiver 3"

//--------------------------------------------------------------------+
// USB
//--------------------------------------------------------------------+
// Shared VID/PID with Dawn Tracker nRF Receiver 2.
#define USB_DESC_VID           0x1209
#define USB_DESC_UF2_PID       0x7690
#define USB_DESC_CDC_ONLY_PID  0x7690

#define UF2_PRODUCT_NAME  "Dawn Tracker nRF Receiver 3"
#define UF2_VOLUME_LABEL  "DAWN-RX3"
#define UF2_BOARD_ID      "slimevr-dawn-tracker-receiver-3"
#define UF2_INDEX_URL     "https://github.com/SlimeVR"

#endif // SLIMENRF_RECEIVER_DAWNRX_3_BOARD_H
