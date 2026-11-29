/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

#pragma once

#include <Arduino.h>
#include <stdint.h>

#define CE_PROF_MAGIC 0x35503654u
#define CE_PROF_VERSION 10 /* packs v10; unpack accepts v6..v10 */
#define CE_PROF_VERSION_MIN 6
#define CE_MAX_AID 16		 // up to 16 bytes
#define CE_MAX_FCI 200		 // bytes
#define CE_MAX_GPO 100		 // stored static GPO (MC); Visa builds live
/* Image values copied into a live response. One list, any tag. */
#define CE_OBJ_GPO 0x01
#define CE_OBJ_GENAC 0x02
#define CE_MAX_OBJS 8
#define CE_MAX_OBJ_POOL 192
#define CE_MAX_APPS 5		 // count of apps
#define CE_MAX_SHARED_REC 8	 // up to 8 PSE “shared” EF records
#define CE_MAX_APP_REC 72	 // AFL + blind SFI scan (Oshchad-class dumps)
#define CE_MAX_APDU_REC \
	256 /* max R-APDU; >253 is one TgSetData on an extended host frame */
#define CE_MAX_PAN 10			 // 10 bytes, less than 20 digits
#define CE_MAX_CDOL 128			 // CDOL template max size in bytes
#define CE_MAX_ICC 256			 // max byte buffer for ICC RSA key material
#define CE_MAX_IAD 48			 // Issuer Application Data, up to X bytes
#define CE_MAX_TRACK2 20
#define CE_MAX_PDOL 64
#define CE_MAX_NAME 26
#define CE_MAX_CARD_AUTH 16
#define CE_MAX_BLOB 8192		 // max CeProfile size in bytes
#define CE_MAX_RECORDS_TOTAL 86	 // total max count of EF records

#define CE_FLAG_HAS_IMK 0x01
#define CE_FLAG_HAS_LIVE_AC 0x02
#define CE_FLAG_HAS_PSE 0x04 /* profile-level PSE present */
#define CE_FLAG_QVSDC 0x04	 /* app-level: Visa qVSDC live GPO */
#define CE_FLAG_HAS_ICC 0x08
#define CE_FLAG_HAS_IAD 0x10
#define CE_FLAG_PPSE_DERIVED 0x20 /* profile-level */
#define CE_FLAG_CRM_OSHCHAD \
	0x20 /* app-level, P1+amount CID/IAD + GET DATA walls */
#define CE_FLAG_HAS_IDN 0x40
#define CE_FLAG_FORCE_AAC \
	0x80 /* app-level: always return AAC (demo declines) */
#define CE_FLAG_VALID 0x80 /* profile-level only — do not OR onto apps */

#define CE_SEL_NONE 0
#define CE_SEL_PPSE 1
#define CE_SEL_PSE 2
#define CE_SEL_APP 3

// one EMV file record
struct CeRecord {
	uint8_t sfi;
	uint8_t rec;
	uint16_t len;
	uint8_t data[CE_MAX_APDU_REC];
};

// one payment application
struct CeApp {
	uint8_t flags;
	uint8_t aidLen;
	uint8_t aid[CE_MAX_AID];
	uint8_t fciLen;
	uint8_t fci[CE_MAX_FCI];
	uint8_t gpoLen;
	uint8_t gpo[CE_MAX_GPO];
	uint8_t numRecords;
	CeRecord records[CE_MAX_APP_REC];
	uint8_t panLen;
	uint8_t pan[CE_MAX_PAN];
	uint8_t psn;
	uint8_t imkAc[16];
	uint8_t mkIdn[16];
	uint8_t cdol1Len;
	uint8_t cdol1[CE_MAX_CDOL];
	uint8_t cdol2Len;
	uint8_t cdol2[CE_MAX_CDOL];
	uint8_t iadLen;
	uint8_t iad[CE_MAX_IAD];
	uint16_t atc;
	uint8_t pinTry;
	uint8_t iccNLen;
	uint8_t iccN[CE_MAX_ICC];
	uint8_t iccDLen;
	uint8_t iccD[CE_MAX_ICC];
	uint8_t iccELen;
	uint8_t iccE[3];
	/* v7 Visa qVSDC (unused / zero for MC) */
	uint8_t track2Len;
	uint8_t track2[CE_MAX_TRACK2];
	uint8_t pdolLen;
	uint8_t pdol[CE_MAX_PDOL];
	uint8_t nameLen;
	uint8_t name[CE_MAX_NAME];
	uint8_t ctq[2];
	uint8_t ffi[4];
	uint8_t cvn;
	uint8_t dki;
	uint8_t aipOda[2];
	uint8_t aipOdaLen;
	uint8_t aflOdaLen;
	uint8_t aflOda[16];
	uint8_t cardAuthLen;
	uint8_t cardAuth[CE_MAX_CARD_AUTH];
	/* Values the image adds to a live GPO and/or GENERATE AC. */
	uint8_t objN;
	uint16_t objTag[CE_MAX_OBJS];
	uint8_t objWhere[CE_MAX_OBJS];
	uint8_t objLen[CE_MAX_OBJS];
	uint16_t objOff[CE_MAX_OBJS];
	uint8_t objPool[CE_MAX_OBJ_POOL];
	uint8_t rrp; /* 1 = card answers EXCHANGE RELAY RESISTANCE DATA */
};

/* Append one image value. Fails if the list or the pool is full. */
bool ceAppAddObj(CeApp* a, uint16_t tag, uint8_t where, const uint8_t* val,
				 uint8_t len);

// one bank card
struct CeProfile {
	uint8_t version;
	uint8_t flags;
	uint8_t ppseLen;
	uint8_t ppse[CE_MAX_FCI];
	uint8_t pseLen;
	uint8_t pse[CE_MAX_FCI];
	uint8_t numShared;
	CeRecord shared[CE_MAX_SHARED_REC];
	uint8_t numApps;
	CeApp apps[CE_MAX_APPS];
	uint8_t sel;
	uint8_t curApp;
};

// zeroes all fields of the profile
void ceProfileClear(CeProfile* p);
// unpacks a profile from a binary blob
bool ceProfileUnpack(const uint8_t* blob, size_t len, CeProfile* p);
// checks if a profile is valid
bool ceProfileIsValid(const CeProfile* p);
// saves a profile to the SPIFFS filesystem
bool ceProfileSave(const CeProfile* p);
// loads a profile from the SPIFFS filesystem
bool ceProfileLoad(CeProfile* p);
// persists the ATC (application transaction counter) to the SPIFFS filesystem
bool ceProfilePersistAtc(const CeProfile* p);
// logs a summary of the profile
void ceProfileLogSummary(const CeProfile* p);
// returns the current application (selected application) or nullptr
CeApp* ceProfileCurApp(CeProfile* p);

extern CeProfile gProfile;
