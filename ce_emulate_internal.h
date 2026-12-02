/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

#pragma once
/**
 * @file ce_emulate_internal.h
 * @brief Declarations shared by the ce_emulate*.cpp translation units
 *
 * Not part of the public API (that is ce_emulate.h). The session state below
 * is defined once, in ce_emulate.cpp.
 */
#include <stddef.h>
#include <stdint.h>

#include "ce_profile.h"

/* ---- session state (defined in ce_emulate.cpp) ---- */

/** PDOL related data from the last GPO / GEN AC request */
extern uint8_t gPdol[64];
extern uint8_t gPdolLen;
/** Set by buildGenAc() when the reply carries no 9F10 (logged after the session) */
extern bool gOmitIad;

/* ---- ce_emulate_tlv.cpp ---- */

bool findRecord(const CeRecord *recs, uint8_t n, uint8_t sfi, uint8_t rec,
				const uint8_t **data, uint16_t *len);
size_t putTlv(uint8_t *dst, size_t cap, size_t o, uint16_t tag,
			  const uint8_t *val, uint8_t vlen);
size_t putTlvL(uint8_t *dst, size_t cap, size_t o, uint16_t tag,
			   const uint8_t *val, size_t vlen);
const uint8_t *objFind(const CeApp *a, uint16_t tag, uint8_t where,
					   uint8_t *lenOut);
bool emitObjs(const CeApp *a, uint8_t where, uint8_t *buf, size_t cap,
			  size_t *nIO);

/* ---- ce_emulate_genac.cpp ---- */

bool buildGenAc(CeApp *a, const uint8_t *cmd, uint8_t cmdLen, uint8_t *out,
				uint8_t *outLen, bool *liveOut, bool *cdaOut,
				uint16_t *atcOut);

/* ---- ce_emulate_gpo.cpp ---- */

bool isDpasApp(const CeApp *a);
bool buildDpasGpo(CeApp *a, uint8_t *out, uint8_t *outLen);
bool buildQvsdcGpo(CeApp *a, uint8_t *out, uint8_t *outLen);
