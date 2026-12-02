/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

#pragma once

#include <stdint.h>

// device state machine

enum CeMode : uint8_t {
  CE_MODE_READ = 1,  // waiting/loading Kind-A profile
  CE_MODE_WRITE = 2, // emulating loaded profile
};

/**
 * @brief initializes the device in CE_MODE_READ and loads the
 * profile from SPIFFS if present
 */
void ceModeInit();
// gets the current device mode
CeMode ceModeGet();
/**
 * @brief sets the current device mode
 * if m = WRITE - tries to load the profile from SPIFFS and checks if the
 * PN532 is ready, on PN532 failure returns to READ
 */
void ceModeSet(CeMode m);
/**
 * @brief Read and handle pending USB-Serial commands (up to 16 lines)
 * Must be called regularly from the main loop, if we stop reading, CDC
 * upload/mode commands sit unread and the host times out
 */
void ceModePollSerial();
/**
 * @brief Top-level work function for Arduino loop()
 * Always polls Serial first, then runs behaviour for the current mode:
 *   READ  - accept profile LOAD... upload from the host
 *   WRITE - wait for a reader (AsTarget), run one EMV session, then repeat
 */
void ceModeLoop();
