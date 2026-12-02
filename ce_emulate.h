/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

#pragma once
#include "ce_profile.h"

/**
 * @brief Run one ISO-DEP payment session as the loaded card
 *
 * After AsTarget: read C-APDUs, answer SELECT/GPO/READ/GEN AC/... from profile
 * (live AC/CDA/DDA when keys exist). Returns false if RF/TgSetData broke, else
 * true. Caller should end the AsTarget session
 */
bool ceEmulateSession(CeProfile *p);

#ifdef CE_HOST_TEST
/**
 * @brief Host unit-test entry: handle one C-APDU and return the R-APDU
 *
 * Same dispatch as the device session (SELECT/GPO/READ/GET DATA/GEN AC/...),
 * but the response is copied into out[] instead of nfcSetData().
 *
 * @param p      loaded card profile (sel/curApp/atc are updated in place)
 * @param cmd    C-APDU
 * @param cmdLen length of cmd
 * @param out    R-APDU buffer (including SW1SW2)
 * @param outCap capacity of out
 * @param outLen out: R-APDU length (0 if no reply was produced)
 * @return true if a reply was produced (even an error SW)
 */
bool ceEmulateHandleApdu(CeProfile *p, const uint8_t *cmd, uint8_t cmdLen,
                         uint8_t *out, uint8_t outCap, uint8_t *outLen);

/** @brief Host only: clear per-session statics (events, PDOL, flags) */
void ceEmulateHostResetState();
#endif
