/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

#pragma once

#include <Adafruit_PN532.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Soft ISO-DEP over TgGetInitiatorCommand / TgResponseToInitiator.
 * Host card mode. The chip's own card mode sends one TgSetData, a normal
 * host frame holds 253 bytes and a longer answer uses the extended frame.
 * TgSetMetaData (0x94) is not a way to continue a card answer
 */

/* Override INF (e.g. 64) to force TX chaining in tests, 0 = FSD-derived */
#ifndef CE_ISODEP_FORCE_INF
#define CE_ISODEP_FORCE_INF 0
#endif

void ceIsodepAttach(Adafruit_PN532 *dev);
void ceIsodepReset();

/* True after a fatal PN532 RF status (CRC/release/timeout) - end the session */
bool ceIsodepRfDead();

/* After TgInitAsTarget: RATS->ATS + prefetch first C-APDU (required) */
bool ceIsodepOnActivated(uint16_t timeoutMs);

/* Assemble next complete C-APDU (handles RX I-block chaining) */
bool ceIsodepRecvApdu(uint8_t *cmd, uint16_t *cmdLen, uint16_t timeoutMs);

/* Send R-APDU with TX I-block chaining */
bool ceIsodepSendApdu(const uint8_t *apdu, size_t apduLen);

/* S(WTX) to stretch FWT (call before slow crypto) */
bool ceIsodepWtx(uint8_t power = 1);

/* Force INF size for chaining tests (0 = auto from FSD) */
void ceIsodepSetInfMax(uint16_t infMax);
uint16_t ceIsodepInfMax();
