/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

// GENERATE AC response builder (live AC, optional CDA 9F4B).

#include "ce_emulate_internal.h"

#include "ce_crypto.h"
#include "ce_icc.h"
#include "log.h"
#ifdef CE_HOST_TEST
#include "nfc_stub.h"
#else
#include "nfc.h"
#endif

/**
 * @brief Build GENERATE AC R-APDU (live AC, optional CDA 9F4B)
 *
 * @param a       selected application (needs IMK / PAN; ICC for CDA)
 * @param cmd     GENERATE AC C-APDU
 * @param cmdLen  length of cmd
 * @param out     R-APDU buffer
 * @param outLen  out: R-APDU length
 * @param liveOut out: true if AC was computed live
 * @param cdaOut  out: true if 9F4B was included
 * @param atcOut  out: ATC used for this cryptogram
 * @return false on missing keys / sign failure / overflow
 */
bool buildGenAc(CeApp *a, const uint8_t *cmd, uint8_t cmdLen, uint8_t *out,
                uint8_t *outLen, bool *liveOut, bool *cdaOut,
                uint16_t *atcOut) {
  uint8_t p1 = cmdLen >= 3 ? cmd[2] : 0;
  uint8_t req = p1 & 0xC0;
  bool wantCda = (p1 & 0x10) != 0;
  uint8_t cid = req;
  if (cid != 0x80 && cid != 0x40 && cid != 0x00) {
    log("ERR GENAC refuse: bad AC type bits P1=%02X", p1);
    return false;
  }

  uint8_t lc = cmdLen >= 5 ? cmd[4] : 0;
  const uint8_t *cdolData = (cmdLen >= 5 + lc) ? cmd + 5 : nullptr;
  size_t need = cdol1_data_len(a);
  /* Amex Expresspay CDOL1 is often only 9F37 (4 B) - do not require MC-sized
   * CDOL. */
  if (!cdolData || lc == 0) {
    log("ERR GENAC refuse: empty CDOL data");
    return false;
  }
  if (need > 0 && lc < need) {
    log("ERR GENAC refuse: CDOL Lc=%u < need=%u", (unsigned)lc, (unsigned)need);
    return false;
  }
  size_t macLen = (need > 0) ? need : lc;

  if (!(a->flags & CE_FLAG_HAS_IMK) || !(a->flags & CE_FLAG_HAS_LIVE_AC) ||
      !a->panLen) {
    log("ERR GENAC refuse: missing IMK/LIVE_AC/PAN");
    return false;
  }

  uint8_t ac[8];

  uint16_t atc = a->atc;
  if (!compute_ac(a, atc, cdolData, macLen, ac)) {
    log("ERR GENAC refuse: compute_ac failed");
    return false;
  }

  const uint8_t *iadPtr = nullptr;
  uint8_t iadLen = 0;
  if ((a->flags & CE_FLAG_HAS_IAD) && a->iadLen > 0) {
    iadPtr = a->iad;
    iadLen = a->iadLen;
  }

  uint8_t un4[4];
  cdol1_un(a, cdolData, (uint8_t)macLen, un4);

  uint8_t clear[96];
  size_t co = 0;
  uint8_t atcB[2] = {(uint8_t)(atc >> 8), (uint8_t)(atc & 0xFF)};
  bool putAc = !wantCda || !(a->flags & CE_FLAG_HAS_ICC);

  bool jcb = a->aidLen >= 5 && a->aid[0] == 0xA0 && a->aid[1] == 0x00 &&
             a->aid[2] == 0x00 && a->aid[3] == 0x00 && a->aid[4] == 0x65;
  uint8_t cvs = 0x00;
  if (jcb) {
    uint8_t cvsLen = 0;
    const uint8_t *fromImg = objFind(a, 0x9F50, CE_OBJ_GENAC, &cvsLen);
    if (fromImg && cvsLen == 1)
      cvs = fromImg[0];
    else if (fromImg)
      return false;
  }
  co = putTlv(clear, sizeof(clear), co, 0x9F27, &cid, 1);
  co = putTlv(clear, sizeof(clear), co, 0x9F36, atcB, 2);
  if (putAc)
    co = putTlv(clear, sizeof(clear), co, 0x9F26, ac, 8);
  if (iadPtr && iadLen)
    co = putTlv(clear, sizeof(clear), co, 0x9F10, iadPtr, iadLen);
  else
    gOmitIad = true;
  if (jcb)
    co = putTlv(clear, sizeof(clear), co, 0x9F50, &cvs, 1);
  if (!emitObjs(a, CE_OBJ_GENAC, clear, sizeof(clear), &co))
    return false;
  if (co > sizeof(clear))
    return false;

  uint8_t cdaSig[CE_MAX_ICC];
  size_t cdaLen = sizeof(cdaSig);
  bool haveCda = false;
  if (wantCda && (a->flags & CE_FLAG_HAS_ICC)) {
    nfcWtx(2);
    haveCda = cda_sign(a, cid, atc, ac, un4, gPdol, gPdolLen, cdolData, macLen,
                       clear, co, cdaSig, &cdaLen);
    if (!haveCda) {
      log("ERR GENAC refuse: CDA sign failed");
      return false;
    }
  } else if (wantCda) {
    log("ERR GENAC refuse: CDA requested but no ICC private key");
    return false;
  }

  uint8_t body[240];
  size_t n = 0;
  n = putTlv(body, sizeof(body), n, 0x9F27, &cid, 1);
  n = putTlv(body, sizeof(body), n, 0x9F36, atcB, 2);
  if (putAc)
    n = putTlv(body, sizeof(body), n, 0x9F26, ac, 8);
  if (haveCda) {
    if (n + 4 + cdaLen > sizeof(body))
      return false;
    body[n++] = 0x9F;
    body[n++] = 0x4B;
    if (cdaLen < 128) {
      body[n++] = (uint8_t)cdaLen;
    } else {
      body[n++] = 0x81;
      body[n++] = (uint8_t)cdaLen;
    }
    memcpy(body + n, cdaSig, cdaLen);
    n += cdaLen;
  }
  if (iadPtr && iadLen) {
    n = putTlv(body, sizeof(body), n, 0x9F10, iadPtr, iadLen);
    if (n > sizeof(body))
      return false;
  }
  /* 9F50 mandatory in EMV Mode GEN AC */
  if (jcb) {
    n = putTlv(body, sizeof(body), n, 0x9F50, &cvs, 1);
    if (n > sizeof(body))
      return false;
  }
  if (!emitObjs(a, CE_OBJ_GENAC, body, sizeof(body), &n))
    return false;

  size_t o = 0;
  out[o++] = 0x77;
  if (n < 128) {
    out[o++] = (uint8_t)n;
  } else {
    out[o++] = 0x81;
    out[o++] = (uint8_t)n;
  }
  if (o + n + 2 > CE_MAX_APDU_REC) {
    log("ERR GENAC refuse: answer %u bytes does not fit buffer %u",
        (unsigned)(o + n + 2), (unsigned)CE_MAX_APDU_REC);
    return false;
  }
  memcpy(out + o, body, n);
  o += n;
  out[o++] = 0x90;
  out[o++] = 0x00;
  *outLen = (uint8_t)o;
  *liveOut = true;
  *cdaOut = haveCda;
  *atcOut = atc;
  return true;
}
