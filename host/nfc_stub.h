/*
 * Host stand-in for nfc.h: same symbols ce_emulate.cpp uses on the device,
 * backed by in-memory queues, plus test controls (hostNfc*).
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#include <vector>

/* ---- engine-facing API (same signatures as nfc.h) ---- */
void led(bool on);
bool nfcGetData(uint8_t* cmd, uint8_t* cmdLen);
bool nfcSetData(const uint8_t* apdu, size_t apduLen);
bool nfcWtx(uint8_t power = 1);
bool nfcRfDead();
void nfcLogAsTargetDeferred();

/* ---- test controls ---- */
void hostNfcReset();
void hostNfcPushCmd(const uint8_t* cmd, size_t len);
void hostNfcPushCmd(const std::vector<uint8_t>& cmd);
/* Last R-APDU passed to nfcSetData (empty if none). */
const std::vector<uint8_t>& hostNfcLastRapdu();
const std::vector<std::vector<uint8_t>>& hostNfcAllRapdus();
/* nfcSetData returns false from now on. */
void hostNfcFailSet(bool fail);
/* nfcRfDead() reports true: always, or only once the command queue is empty. */
void hostNfcSetRfDead(bool always, bool whenEmpty);
/* nfcGetData on an empty queue marks RF dead (released mid-poll). */
void hostNfcSetRfDeadOnEmptyGet(bool v);
int hostNfcWtxCount();
bool hostNfcLedState();
int hostNfcDeferredLogCount();

/* ce_mode.h stand-in state (ceModeGet used by the session loop). */
void hostSetMode(uint8_t mode);
/* Make ceModeGet() flip to IDLE after n calls (0 = never). */
void hostModeIdleAfter(int n);
