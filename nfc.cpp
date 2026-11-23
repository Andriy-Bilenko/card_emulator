/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

#include "nfc.h"

#include <SPI.h>
#include <string.h>

#include "ce_isodep.h"
#include "ce_profile.h"
#include "log.h"

/*
 * CE_SOFT_ISODEP=1: host RATS/I-block (needed for R-APDU >253 B / Visa fDDA).
 * CE_SOFT_ISODEP=0: PN532 HW ISO14443-4 PICC — FEIG Gen2 sees ATS/FE00 payment.
 *
 * SetParameters bits (NXP UM 7.2.9): bit2=ATR_RES, bit4=AutoRATS(PCD),
 * bit5=fISO14443-4_PICC. HW path needs bit5 (0x20), not bit4.
 */
#ifndef CE_SOFT_ISODEP
#define CE_SOFT_ISODEP 0
#endif

Adafruit_PN532 nfc(PN532_SS, &SPI);
static bool gNfcOk = false;

static uint8_t gPrefetch[CE_MAX_APDU_REC];
static uint8_t gPrefetchLen = 0;
static bool gHavePrefetch = false;
static bool gAsTargetPendingLog = false;
static uint8_t gAsTargetPrefetch = 0;
static uint8_t gAsTargetIns = 0;

void led(bool on) { digitalWrite(LED_PIN, on ? LOW : HIGH); }

bool nfcOk() { return gNfcOk; }

static bool nfcApplyParams() {
#if CE_SOFT_ISODEP
	/* Bit2 only — leave bit5 clear so host owns ISO-DEP. */
	if (!nfc.setParameters(0x04)) {
		log("WARN SetParameters(0x04) failed — soft ISO-DEP may not work");
		return false;
	}
	log("PN532 soft ISO-DEP (fISO14443-4_PICC off)");
	ceIsodepAttach(&nfc);
#if CE_ISODEP_FORCE_INF > 0
	ceIsodepSetInfMax(CE_ISODEP_FORCE_INF);
	log("ISODEP FORCE infMax=%u", (unsigned)CE_ISODEP_FORCE_INF);
#endif
#else
	/* 0x24 = bit5 PICC ISO-DEP + bit2 ATR_RES (NOT 0x14 — that is AutoRATS PCD). */
	if (!nfc.setParameters(0x24)) {
		log("WARN SetParameters(0x24) failed — HW ISO-DEP may be default");
	} else {
		log("PN532 HW ISO-DEP (fISO14443-4_PICC on bit5)");
	}
#endif
	return true;
}

bool nfcBegin() {
	pinMode(LED_PIN, OUTPUT);
	led(false);
	ceIsodepReset();
	gHavePrefetch = false;
	gPrefetchLen = 0;

	pinMode(PN532_SS, OUTPUT);
	digitalWrite(PN532_SS, HIGH);
	SPI.begin(PN532_SCK, PN532_MISO, PN532_MOSI, PN532_SS);
	nfc.begin();
	delay(250);

	for (uint8_t attempt = 1; attempt <= 10; attempt++) {
		uint32_t v = nfc.getFirmwareVersion();
		log("pn532 probe try=%u/%u ver=0x%08lX", attempt, 10, (unsigned long)v);
		if (v) {
			log("pn532 ok chip=%02X fw=%u.%u", (unsigned)((v >> 24) & 0xFF),
				(unsigned)((v >> 16) & 0xFF), (unsigned)((v >> 8) & 0xFF));
			nfcApplyParams();
			gNfcOk = true;
			return true;
		}
		delay(300);
	}
	log("ERR no_pn532");
	gNfcOk = false;
	return false;
}

bool nfcRecover(const char* why) {
	log("pn532 recover (reason: %s)", why ? why : "?");
	return nfcBegin();
}

bool nfcTargetPrepare() {
	ceIsodepReset();
	gHavePrefetch = false;
	gPrefetchLen = 0;

	if (gNfcOk) {
		uint32_t v = nfc.getFirmwareVersion();
		if (v) {
			nfcApplyParams();
			log("PN532 antenna ready");
			return true;
		}
		log("PN532 antenna NOT ready, starting recovery");
		gNfcOk = false;
	}

	delay(100);
	if (!nfcRecover("target prepare")) {
		log("ERR target prepare: no_pn532");
		return false;
	}
	log("PN532 antenna ready (recovered)");
	return true;
}

bool nfcAsTarget(uint16_t timeoutMs) {
	if (!gNfcOk) return false;
	ceIsodepReset();
	gHavePrefetch = false;
	gPrefetchLen = 0;
	nfcApplyParams();

	uint16_t tmo = timeoutMs ? timeoutMs : 30000;
	bool ok = nfc.AsTarget(tmo);
	if (!ok) {
		log("AsTarget miss — recover+retry");
		if (!nfcRecover("AsTarget retry")) return false;
		nfcApplyParams();
		ok = nfc.AsTarget(tmo);
		if (!ok) return false;
	}

#if CE_SOFT_ISODEP
	if (!ceIsodepOnActivated(2000)) {
		log("AsTarget activated but ISODEP ATS/prefetch failed");
		return false;
	}
	gAsTargetPrefetch = 1;
	gAsTargetIns = 0;
	gAsTargetPendingLog = true;
	log("AsTarget OK, activated soft-ISODEP infMax=%u",
		(unsigned)ceIsodepInfMax());
#else
	uint8_t len = 0;
	memset(gPrefetch, 0, sizeof(gPrefetch));
	if (nfc.getDataTarget(gPrefetch, &len, 2000) && len > 0) {
		if (!(len >= 1 && gPrefetch[0] == 0xE0)) {
			gPrefetchLen = len;
			gHavePrefetch = true;
		}
	}
	gAsTargetPrefetch = gHavePrefetch ? 1 : 0;
	gAsTargetIns =
		(gHavePrefetch && gPrefetchLen >= 2) ? gPrefetch[1] : (uint8_t)0;
	gAsTargetPendingLog = true;
	log("AsTarget OK, activated HW-ISODEP prefetch=%u INS=%02X", gAsTargetPrefetch,
		gAsTargetIns);
#endif
	return true;
}

void nfcLogAsTargetDeferred() {
	if (!gAsTargetPendingLog) return;
	gAsTargetPendingLog = false;
#if CE_SOFT_ISODEP
	log("AsTarget OK, activated soft-ISODEP infMax=%u",
		(unsigned)ceIsodepInfMax());
#else
	log("AsTarget OK, activated HW-ISODEP prefetch=%u INS=%02X", gAsTargetPrefetch,
		gAsTargetIns);
#endif
}

bool nfcGetData(uint8_t* cmd, uint8_t* cmdLen) {
	if (!cmd || !cmdLen) return false;
#if CE_SOFT_ISODEP
	uint16_t n = CE_MAX_APDU_REC;
	bool ok = ceIsodepRecvApdu(cmd, &n, 400);
	if (!ok || n == 0) {
		*cmdLen = 0;
		return false;
	}
	if (n > 255) n = 255;
	*cmdLen = (uint8_t)n;
	return true;
#else
	if (gHavePrefetch) {
		memcpy(cmd, gPrefetch, gPrefetchLen);
		*cmdLen = gPrefetchLen;
		gHavePrefetch = false;
		gPrefetchLen = 0;
		return true;
	}
	/* Match proven card_emulator: long TgGetData wait (avoid empty-streak spam). */
	return nfc.getDataTarget(cmd, cmdLen, 5000);
#endif
}

bool nfcSetData(const uint8_t* apdu, size_t apduLen) {
	if (!apdu || apduLen == 0) return false;
#if CE_SOFT_ISODEP
	bool ok = ceIsodepSendApdu(apdu, apduLen);
	if (!ok) {
		log("TgSetData FAIL len=%u (soft ISO-DEP)", (unsigned)apduLen);
		return false;
	}
	if (apduLen > 253)
		log("TgSetData ok len=%u (ISODEP chained)", (unsigned)apduLen);
	else if (apduLen > 2)
		log("TgSetData ok len=%u", (unsigned)apduLen);
	return true;
#else
	if (apduLen > CE_MAX_APDU_REC) {
		log("TgSetData too long len=%u max=%u", (unsigned)apduLen,
			(unsigned)CE_MAX_APDU_REC);
		return false;
	}
	const size_t kSingleMax = 253;
	const size_t kChunk = 128;
	uint8_t frame[1 + 253];

	if (apduLen <= kSingleMax) {
		frame[0] = 0x8E;
		memcpy(frame + 1, apdu, apduLen);
		uint8_t flen = (uint8_t)(apduLen + 1);
		bool ok = false;
		for (uint8_t t = 0; t < 5; t++) {
			if (nfc.setDataTarget(frame, flen)) {
				ok = true;
				break;
			}
		}
		if (!ok) {
			log("TgSetData FAIL len=%u cmd=8E", (unsigned)apduLen);
			return false;
		}
		if (apduLen > 2) log("TgSetData ok len=%u", (unsigned)apduLen);
		return true;
	}

	size_t off = 0;
	while (off < apduLen) {
		size_t n = apduLen - off;
		if (n > kChunk) n = kChunk;
		bool last = (off + n >= apduLen);
		frame[0] = last ? 0x8E : 0x94;
		memcpy(frame + 1, apdu + off, n);
		uint8_t flen = (uint8_t)(n + 1);
		bool ok = false;
		for (uint8_t t = 0; t < 5; t++) {
			if (nfc.setDataTarget(frame, flen)) {
				ok = true;
				break;
			}
		}
		if (!ok) {
			log("TgSetData FAIL len=%u off=%u cmd=%02X", (unsigned)apduLen,
				(unsigned)off, frame[0]);
			return false;
		}
		off += n;
	}
	log("TgSetData ok len=%u (chained)", (unsigned)apduLen);
	return true;
#endif
}

bool nfcWtx(uint8_t power) {
#if CE_SOFT_ISODEP
	return ceIsodepWtx(power);
#else
	(void)power;
	return true;
#endif
}

bool nfcRfDead() {
#if CE_SOFT_ISODEP
	return ceIsodepRfDead();
#else
	return false;
#endif
}

void nfcEndTarget() {
	ceIsodepReset();
	gHavePrefetch = false;
	gPrefetchLen = 0;
	nfcLogAsTargetDeferred();
}
