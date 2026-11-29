/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

// BY ME TODO: comments to static functions, read/understand/cleanup everything

#include "ce_emulate.h"

#include <string.h>

#include "ce_crypto.h"
#include "ce_icc.h"
#include "ce_mode.h"
#include "log.h"
#ifdef CE_HOST_TEST
#include "nfc_stub.h" /* host/: same nfc API symbols, no PN532 */
#else
#include "nfc.h"
#endif

static const uint8_t SW_6A82[] = {0x6A, 0x82};
static const uint8_t SW_6A83[] = {0x6A, 0x83};
static const uint8_t SW_6A88[] = {0x6A, 0x88};
static const uint8_t SW_6985[] = {0x69, 0x85};
static const uint8_t SW_6700[] = {0x67, 0x00};
static const uint8_t SW_6D00[] = {0x6D, 0x00};
static const uint8_t SW_6E00[] = {0x6E, 0x00};

static const uint8_t PPSE_NAME[] = {'2', 'P', 'A', 'Y', '.', 'S', 'Y',
                                    'S', '.', 'D', 'D', 'F', '0', '1'};
static const uint8_t PSE_NAME[] = {'1', 'P', 'A', 'Y', '.', 'S', 'Y',
                                   'S', '.', 'D', 'D', 'F', '0', '1'};

static uint8_t gPdol[64];
static uint8_t gPdolLen = 0;

/* Deferred session log - never Serial.print on the FWT hot path */
enum { EVT_RX = 1, EVT_TX, EVT_NOTE, EVT_ERR };
struct CeEvt {
  uint8_t kind;
  uint8_t ins;
  uint8_t p1;
  uint8_t sw1;
  uint8_t sw2;
  uint16_t len;
  uint8_t ok;
  uint8_t note; /* 1=PPSE 2=AID 3=PSE 4=GPO 5=READ 6=GENAC 7=DDA 8=omitIAD */
  uint8_t sfi;  /* READ only */
  uint8_t rec;  /* READ only */
};
static CeEvt gEvt[24];
static uint8_t gEvtN = 0;

/**
 * @brief Queue one deferred RX/TX/NOTE event (flushed after the RF session)
 *
 * @param kind EVT_RX / EVT_TX / EVT_NOTE / …
 * @param ins  APDU INS
 * @param p1   APDU P1
 * @param len  APDU length
 * @param sw1  status byte 1 (TX)
 * @param sw2  status byte 2 (TX)
 * @param ok   1 if TgSetData / handling succeeded
 * @param note human tag: 1=PPSE 2=AID 3=PSE 4=GPO 5=READ 6=GENAC 7=DDA
 * 8=omitIAD
 * @param sfi  READ SFI (optional)
 * @param rec  READ record number (optional)
 */
static void evtPush(uint8_t kind, uint8_t ins, uint8_t p1, uint16_t len,
                    uint8_t sw1, uint8_t sw2, uint8_t ok, uint8_t note,
                    uint8_t sfi = 0, uint8_t rec = 0) {
  if (gEvtN >= sizeof(gEvt) / sizeof(gEvt[0]))
    return;
  CeEvt *e = &gEvt[gEvtN++];
  e->kind = kind;
  e->ins = ins;
  e->p1 = p1;
  e->len = len;
  e->sw1 = sw1;
  e->sw2 = sw2;
  e->ok = ok;
  e->note = note;
  e->sfi = sfi;
  e->rec = rec;
}

/**
 * @brief Parse SELECT-style C-APDU: return Lc and pointer to DATA
 *
 * @param cmd    full C-APDU
 * @param cmdLen length of cmd
 * @param data   out: points at cmd+5
 * @param lc     out: cmd[4]
 * @return false if the frame is shorter than 5+Lc
 */
static bool selectData(const uint8_t *cmd, uint8_t cmdLen, const uint8_t **data,
                       uint8_t *lc) {
  if (cmdLen < 5)
    return false;
  *lc = cmd[4];
  if (cmdLen < (uint8_t)(5 + *lc))
    return false;
  *data = cmd + 5;
  return true;
}

/**
 * @brief Send one R-APDU on the RF path (TgSetData)
 *
 * @param apdu response including SW1SW2
 * @param len  length in bytes
 * @return true if nfcSetData succeeded
 */
#ifdef CE_HOST_TEST
/* Host tests: ceEmulateHandleApdu() captures the R-APDU here instead of
 * sending it through nfcSetData(). NULL = normal (session) path. */
static uint8_t *gHostOut = nullptr;
static uint8_t gHostOutCap = 0;
static uint8_t *gHostOutLen = nullptr;
#endif

static bool reply(const uint8_t *apdu, size_t len) {
#ifdef CE_HOST_TEST
  if (gHostOut) {
    if (len > gHostOutCap)
      return false;
    memcpy(gHostOut, apdu, len);
    *gHostOutLen = (uint8_t)len;
    return true;
  }
#endif
  return nfcSetData(apdu, len);
}

static uint8_t gInsLog[12];
static uint8_t gOkLog[12];
static uint8_t gLogN = 0;
static bool gHadGen = false;
static bool gGenLive = false;
static bool gHadCda = false;
static bool gHadDda = false;
static uint16_t gGenAtc = 0;
static bool gAtcDirty = false;
static bool gOmitIad = false;
uint8_t gTdhDbg[20];
uint16_t gTdhInLen = 0;
uint8_t gTdhPdolLen = 0;

/**
 * @brief Append INS/ok to the compact per-session APDU success log
 *
 * @param ins APDU INS byte
 * @param ok  whether the reply path succeeded
 */
static void noteApdu(uint8_t ins, bool ok) {
  if (gLogN < sizeof(gInsLog)) {
    gInsLog[gLogN] = ins;
    gOkLog[gLogN] = ok ? 1 : 0;
    gLogN++;
  }
}

/**
 * @brief Look up one EF record by SFI and record number
 *
 * @param recs record table (app or shared)
 * @param n    number of entries in recs
 * @param sfi  short file identifier
 * @param rec  record number
 * @param data out: pointer to record bytes
 * @param len  out: record length
 * @return true if found
 */
static bool findRecord(const CeRecord *recs, uint8_t n, uint8_t sfi,
                       uint8_t rec, const uint8_t **data, uint16_t *len) {
  for (uint8_t i = 0; i < n; i++) {
    if (recs[i].sfi == sfi && recs[i].rec == rec) {
      *data = recs[i].data;
      *len = recs[i].len;
      return true;
    }
  }
  return false;
}

/**
 * @brief Append one BER-TLV (1- or 2-byte tag, 1-byte length) at offset o
 *
 * @param dst  output buffer
 * @param cap  capacity of dst
 * @param o    current write offset
 * @param tag  tag value (e.g. 0x9F27)
 * @param val  value bytes
 * @param vlen value length
 * @return new offset, or cap+1 on overflow
 */
static size_t putTlv(uint8_t *dst, size_t cap, size_t o, uint16_t tag,
                     const uint8_t *val, uint8_t vlen) {
  if (tag > 0xFF) {
    if (o + 2 + 1 + vlen > cap)
      return cap + 1;
    dst[o++] = (uint8_t)(tag >> 8);
    dst[o++] = (uint8_t)(tag & 0xFF);
  } else {
    if (o + 1 + 1 + vlen > cap)
      return cap + 1; /* GCOVR_EXCL_LINE: putTlv 1-byte-tag overflow */
    dst[o++] = (uint8_t)tag;
  }
  dst[o++] = vlen;
  memcpy(dst + o, val, vlen);
  return o + vlen;
}

/** BER-TLV with long-form length (needed for 9F4B / outer 77 > 127). */
static size_t putTlvL(uint8_t *dst, size_t cap, size_t o, uint16_t tag,
                      const uint8_t *val, size_t vlen) {
  size_t th = (tag > 0xFF) ? 2 : 1;
  size_t lh = (vlen < 0x80) ? 1 : 2;
  if (o + th + lh + vlen > cap)
    return cap + 1; /* GCOVR_EXCL_LINE: putTlvL overflow */
  if (tag > 0xFF) {
    dst[o++] = (uint8_t)(tag >> 8);
    dst[o++] = (uint8_t)(tag & 0xFF);
  } else {
    dst[o++] = (uint8_t)tag;
  }
  if (vlen < 0x80) {
    dst[o++] = (uint8_t)vlen;
  } else {
    dst[o++] = 0x81;
    dst[o++] = (uint8_t)vlen;
  }
  memcpy(dst + o, val, vlen);
  return o + vlen;
}

// DOCS-PURE: Oshchad plastic CRM disabled (not in EMVCo Books C-2 / Book 3).
// Was: hardcoded 18-byte CVN16 IAD patterns + crmOshchad() that forced
// TC→ARQC when amount≠0 and swapped plastic IAD blobs from a live Oshchad
// dump. Useful for matching that one plastic on Pin Gen2; not card-spec CRM.
//
///* Oshchad Mastercard CVN16 IAD patterns (18 bytes), from cVend captures. */
//static const uint8_t kIadAac[18] = {0x01, 0x10, 0x80, 0x00, 0x03, 0x24,
//                                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
//                                    0x00, 0x00, 0x00, 0x00, 0x00, 0xFF};
//static const uint8_t kIadTc0[18] = {0x01, 0x10, 0x90, 0x40, 0x03, 0x24,
//                                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
//                                    0x00, 0x00, 0x00, 0x00, 0x00, 0xFF};
//static const uint8_t kIadTcNz[18] = {0x01, 0x10, 0xA0, 0x40, 0x03, 0x24,
//                                     0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
//                                     0x00, 0x00, 0x00, 0x00, 0x00, 0xFF};
//static const uint8_t kIadArqc[18] = {0x01, 0x10, 0xA0, 0x40, 0x03, 0x24,
//                                     0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
//                                     0x00, 0x00, 0x00, 0x00, 0x00, 0xFF};
//static const uint8_t kIadArqcNoCda[18] = {0x01, 0x10, 0xA0, 0x00, 0x03, 0x24,
//                                          0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
//                                          0x00, 0x00, 0x00, 0x00, 0x00, 0xFF};
//
///**
// * @brief Amount Authorized (9F02) from CDOL1-related data; 0 if absent
// */
//static bool cdol1_amount_nonzero(const CeApp *a, const uint8_t *cdolData,
//                                 uint8_t lc) {
//  size_t off = 0;
//  size_t i = 0;
//  while (i < a->cdol1Len) {
//    uint16_t tag = a->cdol1[i++];
//    if ((tag & 0x1F) == 0x1F) {
//      if (i >= a->cdol1Len)
//        break;
//      tag = (uint16_t)((tag << 8) | a->cdol1[i++]);
//    }
//    if (i >= a->cdol1Len)
//      break;
//    uint8_t L = a->cdol1[i++];
//    if (tag == 0x9F02) {
//      if (off + L > lc || L == 0)
//        return false;
//      for (uint8_t k = 0; k < L; k++)
//        if (cdolData[off + k] != 0)
//          return true;
//      return false;
//    }
//    off += L;
//  }
//  /* Fallback: 9F02 is first in Oshchad/Collis CDOL1 */
//  if (lc >= 6) {
//    for (uint8_t k = 0; k < 6; k++)
//      if (cdolData[k] != 0)
//        return true;
//  }
//  return false;
//}
//
///**
// * @brief Oshchad CRM: decide CID + IAD from P1 AC type and amount
// *
// * AAC → CID 00. TC + amount 0 → CID 40. TC + amount > 0 → CID 80 (forced
// * online; 9F14/9F23 are 0). ARQC → CID 80. Never OR CDA bit into CID.
// */
//static void crmOshchad(uint8_t req, bool wantCda, bool amtNz, uint8_t *cid,
//                       const uint8_t **iad, uint8_t *iadLen) {
//  if (req == 0x00) {
//    *cid = 0x00;
//    *iad = kIadAac;
//  } else if (req == 0x40) {
//    if (!amtNz) {
//      *cid = 0x40;
//      *iad = kIadTc0;
//    } else {
//      *cid = 0x80;
//      *iad = kIadTcNz;
//    }
//  } else {
//    *cid = 0x80;
//    *iad = wantCda ? kIadArqc : kIadArqcNoCda;
//  }
//  *iadLen = 18;
//}
//

/* First image value with this tag on this answer, or null. */
static const uint8_t *objFind(const CeApp *a, uint16_t tag, uint8_t where,
                              uint8_t *lenOut) {
  for (uint8_t i = 0; i < a->objN; i++) {
    if (a->objTag[i] != tag || (a->objWhere[i] & where) == 0)
      continue;
    *lenOut = a->objLen[i];
    return a->objPool + a->objOff[i];
  }
  return nullptr;
}

/* True when `buf` (a list of TLV values, not wrapped) already contains `tag`. */
static bool tagAlready(const uint8_t *buf, size_t n, uint16_t tag) {
  size_t i = 0;
  while (i < n) {
    size_t tl = 1;
    uint16_t t = buf[i];
    if ((buf[i] & 0x1F) == 0x1F) {
      if (i + 1 >= n)
        return false; /* GCOVR_EXCL_LINE: builder writes whole tags */
      t = (uint16_t)((buf[i] << 8) | buf[i + 1]);
      tl = 2;
    }
    if (i + tl >= n)
      return false; /* GCOVR_EXCL_LINE: builder writes a length byte */
    uint8_t lb = buf[i + tl];
    size_t vl, ll;
    if (lb < 0x80) {
      vl = lb;
      ll = 1;
    } else if (lb == 0x81 && i + tl + 1 < n) {
      vl = buf[i + tl + 1];
      ll = 2;
    } else {
      return false; /* GCOVR_EXCL_LINE: length form the builder does not write */
    }
    if (t == tag)
      return true;
    if (i + tl + ll + vl > n)
      return false; /* GCOVR_EXCL_LINE: value stays inside the buffer */
    i += tl + ll + vl;
  }
  return false;
}

/* Copy image objects into a live response. Tag and value come from the profile.
 * A tag the builder already wrote stays where the builder put it. */
static bool emitObjs(const CeApp *a, uint8_t where, uint8_t *buf, size_t cap,
                     size_t *nIO) {
  size_t n = *nIO;
  for (uint8_t i = 0; i < a->objN; i++) {
    if ((a->objWhere[i] & where) == 0)
      continue;
    if (tagAlready(buf, n, a->objTag[i]))
      continue;
    if ((size_t)a->objOff[i] + a->objLen[i] > CE_MAX_OBJ_POOL)
      return false;
    n = putTlv(buf, cap, n, a->objTag[i], a->objPool + a->objOff[i],
               a->objLen[i]);
    if (n > cap) return false;
  }
  *nIO = n;
  return true;
}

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
static bool buildGenAc(CeApp *a, const uint8_t *cmd, uint8_t cmdLen,
                       uint8_t *out, uint8_t *outLen, bool *liveOut,
                       bool *cdaOut, uint16_t *atcOut) {
  uint8_t p1 = cmdLen >= 3 ? cmd[2] : 0;
  uint8_t req = p1 & 0xC0;
  bool wantCda = (p1 & 0x10) != 0;
  uint8_t cid = req;
  if (cid != 0x80 && cid != 0x40 && cid != 0x00)
    return false; /* Book 3: AC type bits must be AAC/TC/ARQC — no invent */
  // DOCS-PURE: was `cid = 0x80` for RFU AC-type bits (forced ARQC). Useful to
  // keep GEN AC alive on odd P1; not documented.
  // DOCS-PURE: CE_FLAG_FORCE_AAC disabled (emulator kit flag, not EMVCo CRM).
  // Was: force CID=AAC and clear CDA for demo declines / blocked images.
  // Useful for kit FORCE_AAC CardImages to show Declined without host.
  // if (a->flags & CE_FLAG_FORCE_AAC) {
  //   cid = 0x00;
  //   wantCda = false;
  //   log("GENAC FORCE_AAC (demo decline)");
  // }

  uint8_t lc = cmdLen >= 5 ? cmd[4] : 0;
  const uint8_t *cdolData = (cmdLen >= 5 + lc) ? cmd + 5 : nullptr;
  size_t need = cdol1_data_len(a);
  /* Amex Expresspay CDOL1 is often only 9F37 (4 B) — do not require MC-sized
   * CDOL. */
  if (!cdolData || lc == 0)
    return false;
  if (need > 0 && lc < need)
    return false;
  size_t macLen = (need > 0) ? need : lc;

  if (!(a->flags & CE_FLAG_HAS_IMK) || !(a->flags & CE_FLAG_HAS_LIVE_AC) ||
      !a->panLen)
    return false;

  uint8_t ac[8];
  // DOCS-PURE: use image ATC as-is (Book 3 ATC is card state, not invent 1).
  // Was: `a->atc ? a->atc : 1` so ATC=0 still produced a usable cryptogram.
  // Useful for unset-ATC kit blobs; not documented card personalization.
  uint16_t atc = a->atc;
  if (!compute_ac(a, atc, cdolData, macLen, ac))
    return false;

  /* CID is AC type only (00/40/80). Do NOT OR P1 CDA bit 0x10 into CID -
   * that sets TVR/reason bits and breaks Kernel 2 CAM on FEIG. CDA is
   * indicated by presence of 9F4B, not by CID bit 5. */

  const uint8_t *iadPtr = nullptr;
  uint8_t iadLen = 0;
  // DOCS-PURE: Oshchad CRM branch disabled — IAD/CID from image / P1 only.
  // Was: if CE_FLAG_CRM_OSHCHAD → crmOshchad(amount, P1) overrides CID+IAD.
  // if (a->flags & CE_FLAG_CRM_OSHCHAD) {
  //   bool amtNz = cdol1_amount_nonzero(a, cdolData, (uint8_t)macLen);
  //   crmOshchad(req, wantCda, amtNz, &cid, &iadPtr, &iadLen);
  // } else
  if ((a->flags & CE_FLAG_HAS_IAD) && a->iadLen > 0) {
    iadPtr = a->iad;
    iadLen = a->iadLen;
  }

  uint8_t un4[4];
  cdol1_un(a, cdolData, (uint8_t)macLen, un4);

  /*
   * Clear GEN-AC TLVs for TDH: 9F27‖9F36[‖9F26]‖9F10 (no 9F4B).
   * Wire order when CDA: 9F27‖9F36‖9F4B‖9F10 (Oshchad captures).
   * Book C-5 Table 4-3/4-4: JCB EMV Mode also requires 9F50 (CV Status).
   */
  uint8_t clear[96];
  size_t co = 0;
  uint8_t atcB[2] = {(uint8_t)(atc >> 8), (uint8_t)(atc & 0xFF)};
  bool putAc = !wantCda || !(a->flags & CE_FLAG_HAS_ICC);
  /* Book C-5 §3.8.3: 00=No CVM, 10=Signature, 20=Online PIN, 3x=CDCVM.
   * The file supplies the byte. Omitted means No CVM, which is what the
   * current JCB images say by leaving the element out. */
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
  if (!emitObjs(a, CE_OBJ_GENAC, clear, sizeof(clear), &co)) return false;
  if (co > sizeof(clear))
    return false; /* GCOVR_EXCL_LINE: clear[] overflow; CE_MAX_IAD keeps under 96 */

  uint8_t cdaSig[CE_MAX_ICC];
  size_t cdaLen = sizeof(cdaSig);
  bool haveCda = false;
  if (wantCda && (a->flags & CE_FLAG_HAS_ICC)) {
    /* Stretch FWT before RSA (ISO 14443-4 S(WTX); same as Visa fDDA). */
    nfcWtx(2);
    haveCda = cda_sign(a, cid, atc, ac, un4, gPdol, gPdolLen, cdolData, macLen,
                       clear, co, cdaSig, &cdaLen);
    if (!haveCda)
      return false;
  } else if (wantCda) {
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
      return false; /* GCOVR_EXCL_LINE: body[240] vs CDA; prior checks refuse */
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
  /* Book C-5 Table 4-3/4-4 + Req 3.8.1.8: 9F50 mandatory in EMV Mode GEN AC. */
  if (jcb) {
    n = putTlv(body, sizeof(body), n, 0x9F50, &cvs, 1);
    if (n > sizeof(body))
      return false; /* GCOVR_EXCL_LINE: body overflow after 9F50 */
  }
  /* Image values (any tag). Same bytes are in `clear`, so CDA covers them. */
  if (!emitObjs(a, CE_OBJ_GENAC, body, sizeof(body), &n)) return false;

  size_t o = 0;
  out[o++] = 0x77;
  if (n < 128) {
    out[o++] = (uint8_t)n;
  } else {
    out[o++] = 0x81;
    out[o++] = (uint8_t)n;
  }
  if (o + n + 2 > CE_MAX_APDU_REC)
    return false; /* GCOVR_EXCL_LINE: GEN AC outer vs CE_MAX_APDU_REC */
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

/**
 * @brief Locate one PDOL-related field by tag (Book C-3 / C-7 PDOL walk).
 */
static bool pdolFindTag(const CeApp *a, uint16_t want, const uint8_t **valOut,
                        uint8_t expectLen) {
  if (!a || !valOut || !expectLen)
    return false; /* GCOVR_EXCL_LINE: defensive null/zero */
  if (!a->pdolLen) {
    /* No template: only TTQ-at-offset-0 convention for host unit tests. */
    if (want == 0x9F66 && gPdolLen >= expectLen) {
      *valOut = gPdol;
      return true;
    }
    return false;
  }
  uint16_t off = 0;
  uint16_t i = 0;
  while (i < a->pdolLen) {
    uint16_t tag = a->pdol[i++];
    if ((tag & 0x1F) == 0x1F && i < a->pdolLen)
      tag = (uint16_t)((tag << 8) | a->pdol[i++]);
    if (i >= a->pdolLen)
      break;
    uint8_t ln = a->pdol[i++];
    if (tag == want) {
      if (ln != expectLen || (uint16_t)(off + expectLen) > gPdolLen)
        return false;
      *valOut = gPdol + off;
      return true;
    }
    off = (uint16_t)(off + ln);
  }
  return false;
}

/**
 * @brief Locate 4-byte TTQ (9F66) inside PDOL-related data using PDOL template.
 * Book C-3: TTQ is terminal data supplied per PDOL; offset is not always 0.
 */
static bool pdolFindTtq(const CeApp *a, const uint8_t **ttqOut) {
  return pdolFindTag(a, 0x9F66, ttqOut, 4);
}

/**
 * @brief Build fDDA Terminal Dynamic Data: 9F37‖9F02‖5F2A‖9F69 (C-3 Table C-1 /
 * C-7 Table 4-9). Extracted via PDOL offsets — never hash raw gPdol.
 */
static bool buildFddaTermDyn(const CeApp *a, uint8_t *term, size_t termCap,
                             size_t *termLen) {
  if (!a || !term || !termLen)
    return false; /* GCOVR_EXCL_LINE: defensive null */
  const uint8_t *un = nullptr;
  const uint8_t *amt = nullptr;
  const uint8_t *ccy = nullptr;
  if (!pdolFindTag(a, 0x9F37, &un, 4) || !pdolFindTag(a, 0x9F02, &amt, 6) ||
      !pdolFindTag(a, 0x5F2A, &ccy, 2))
    return false;
  size_t n = 0;
  if (n + 4 + 6 + 2 > termCap)
    return false; /* GCOVR_EXCL_LINE: termCap < 12; callers pass CE_MAX_PDOL */
  memcpy(term + n, un, 4);
  n += 4;
  memcpy(term + n, amt, 6);
  n += 6;
  memcpy(term + n, ccy, 2);
  n += 2;
  if (a->cardAuthLen) {
    if (n + a->cardAuthLen > termCap)
      return false; /* GCOVR_EXCL_LINE: cardAuth vs CE_MAX_CARD_AUTH bound */
    memcpy(term + n, a->cardAuth, a->cardAuthLen);
    n += a->cardAuthLen;
  }
  *termLen = n;
  return true;
}

/** RID helpers — Kernel 6/7 live GPO dispatch (docs: C-6 / C-7). */
static bool aidRidEq(const CeApp *a, uint8_t b0, uint8_t b1, uint8_t b2,
                     uint8_t b3, uint8_t b4) {
  return a && a->aidLen >= 5 && a->aid[0] == b0 && a->aid[1] == b1 &&
         a->aid[2] == b2 && a->aid[3] == b3 && a->aid[4] == b4;
}
static bool isUnionPayApp(const CeApp *a) {
  return aidRidEq(a, 0xA0, 0x00, 0x00, 0x03, 0x33);
}
static bool isDpasApp(const CeApp *a) {
  return aidRidEq(a, 0xA0, 0x00, 0x00, 0x01, 0x52) ||
         aidRidEq(a, 0xA0, 0x00, 0x00, 0x03, 0x24);
}

/**
 * @brief Discover/D-PAS Kernel 6 GPO (C-6 Fig 3-9 mandatory tags for ALL
 * paths).
 *
 * Book C-6 Fig 3-9: every GPO (MagStripe and EMV) must carry
 * 82, 9F36, 9F10, 9F27, 9F71 — else Outcome Try Another Interface.
 * Fig 3-10 / Table 4-4: ARQC no-CDA needs 9F26; tag 94 → EMV READ (omit
 * 57/5F34); no AFL → MagStripe needs 57, 5F34, 5F25, 9F08. Kind-A static
 * GPO is often only 82|94 — that fails Fig 3-9 on live Kernel 6.
 */
static bool buildDpasGpo(CeApp *a, uint8_t *out, uint8_t *outLen) {
  if (!a || !out || !outLen)
    return false; /* GCOVR_EXCL_LINE: defensive; callers always pass valid */
  if (!(a->flags & CE_FLAG_HAS_IMK) || !(a->flags & CE_FLAG_HAS_LIVE_AC) ||
      !a->panLen || !a->track2Len)
    return false;

  uint8_t aipV[2] = {0x00, 0x00};
  const uint8_t *afl = nullptr;
  uint8_t aflLen = 0;
  if (a->gpoLen >= 4) {
    for (uint8_t i = 0; i + 3 < a->gpoLen; i++) {
      if (a->gpo[i] == 0x82 && a->gpo[i + 1] == 0x02) {
        aipV[0] = a->gpo[i + 2];
        aipV[1] = a->gpo[i + 3];
      }
      if (a->gpo[i] == 0x94) {
        uint8_t ln = a->gpo[i + 1];
        if (ln < 0x80 && (uint16_t)(i + 2 + ln) <= a->gpoLen && (ln % 4) == 0) {
          afl = a->gpo + i + 2;
          aflLen = ln;
        }
      }
    }
  }

  // DOCS-PURE: image ATC as-is (was invent 1 when ATC==0).
  uint16_t atc = a->atc;
  uint8_t ac[8];
  if (!compute_ac(a, atc, gPdol, gPdolLen, ac))
    return false; /* GCOVR_EXCL_LINE: mirrors early IMK/PAN; mac overflow rare */

  /*
   * CID: Book C-6 Table 4-4 Online Processing (ARQC, no CDA) when GPO has no
   * 9F4B. Fig 3-10 step 1 sends TC into CDA checks — without SDAD in GPO,
   * Online ARQC/no-CDA is the conforming column (not a Pin invent).
   */
  uint8_t cid = 0x80;
  // DOCS-PURE: CE_FLAG_FORCE_AAC disabled (kit demo flag, not EMVCo).
  // Was: cid=0x00 for FORCE_AAC images (demo decline).
  // if (a->flags & CE_FLAG_FORCE_AAC)
  //   cid = 0x00;

  uint8_t iad[CE_MAX_IAD];
  uint8_t iadLen = 0;
  /* Fig 3-9: 9F10 mandatory — from card image only (Book C-6). */
  if (!(a->flags & CE_FLAG_HAS_IAD) || !a->iadLen)
    return false;
  iadLen = a->iadLen > CE_MAX_IAD ? CE_MAX_IAD : a->iadLen;
  memcpy(iad, a->iad, iadLen);
  /* Overlay AC on trailing discretionary only for long IAD (e.g. M/Chip 18B).
   * Short DPAS/Visa/UP IAD ends in CVR — do not corrupt (Book C-6/C-3/C-7). */
  if (iadLen >= 18)
    memcpy(iad + iadLen - 4, ac, 4); /* long IAD discretionary MAC slot */
  // DOCS-PURE: removed invent-minimal-IAD when Collis <IssuerApplicationData/> empty.
  // Was: synthesize 8-byte IAD (0F|CVN|DKI|CID|AC[0..3]) so Fig 3-9 passed on
  // kit DPAS images that ship empty IAD. Useful for live K6 without personalizing
  // 9F10 into the CardImage; not documented card CRM.
  // } else {
  //   iad[0] = 0x0F;
  //   iad[1] = a->cvn ? a->cvn : 0x01;
  //   iad[2] = a->dki;
  //   iad[3] = cid;
  //   memcpy(iad + 4, ac, 4);
  //   iadLen = 8;
  // }

  /* Fig 3-9: 9F71 is mandatory. The two bytes come from the image list. */
  uint8_t cprLen = 0;
  const uint8_t *cpr = objFind(a, 0x9F71, CE_OBJ_GPO, &cprLen);
  if (!cpr || cprLen != 2 || (cpr[0] == 0 && cpr[1] == 0))
    return false;

  const bool emvAfl = (afl && aflLen);

  uint8_t inner[CE_MAX_APDU_REC];
  size_t n = 0;
  n = putTlv(inner, sizeof(inner), n, 0x82, aipV, 2);
  {
    uint8_t atcB[2] = {(uint8_t)(atc >> 8), (uint8_t)(atc & 0xFF)};
    n = putTlv(inner, sizeof(inner), n, 0x9F36, atcB, 2);
  }
  n = putTlv(inner, sizeof(inner), n, 0x9F10, iad, iadLen);
  n = putTlv(inner, sizeof(inner), n, 0x9F26, ac, 8);
  n = putTlv(inner, sizeof(inner), n, 0x9F27, &cid, 1);
  n = putTlv(inner, sizeof(inner), n, 0x9F71, cpr, 2);
  if (emvAfl) {
    /* Table 4-4 Online ARQC/no-CDA: AFL present → 57/5F34 not present. */
    n = putTlv(inner, sizeof(inner), n, 0x94, afl, aflLen);
  } else {
    /* Fig 3-10 MagStripe (no AFL): 57 + 5F34 + 5F25 + 9F08. */
    n = putTlv(inner, sizeof(inner), n, 0x57, a->track2, a->track2Len);
    {
      uint8_t psn = a->psn;
      n = putTlv(inner, sizeof(inner), n, 0x5F34, &psn, 1);
    }
    /* Fig 3-10: 5F25 + 9F08 from card image (static MagStripe GPO), no defaults. */
    uint8_t eff[3];
    uint8_t aver[2];
    bool haveEff = false, haveAver = false;
    for (uint8_t i = 0; i + 4 < a->gpoLen; i++) {
      if (a->gpo[i] == 0x5F && a->gpo[i + 1] == 0x25 && a->gpo[i + 2] == 0x03 &&
          (uint16_t)(i + 6) <= a->gpoLen) {
        memcpy(eff, a->gpo + i + 3, 3);
        haveEff = true;
      }
      if (a->gpo[i] == 0x9F && a->gpo[i + 1] == 0x08 && a->gpo[i + 2] == 0x02 &&
          (uint16_t)(i + 5) <= a->gpoLen) {
        memcpy(aver, a->gpo + i + 3, 2);
        haveAver = true;
      }
    }
    if (!haveEff || !haveAver)
      return false; /* Fig 3-10: refuse MagStripe GPO without image 5F25/9F08 */
    // DOCS-PURE: removed hardcoded defaults 5F25=120101 / 9F08=0001 when missing.
    // Was: uint8_t eff[3]={0x12,0x01,0x01}; aver[2]={0x00,0x01}; then overlay from
    // static GPO if present. Useful so MagStripe GPO still built when Collis omitted
    // those tags from the static template; Fig 3-10 requires card values.
    n = putTlv(inner, sizeof(inner), n, 0x5F25, eff, 3);
    n = putTlv(inner, sizeof(inner), n, 0x9F08, aver, 2);
  }
  /* Image values for this response. The tag comes from the object, not from here. */
  if (!emitObjs(a, CE_OBJ_GPO, inner, sizeof(inner), &n)) return false;
  if (n == 0 || n > sizeof(inner))
    return false; /* GCOVR_EXCL_LINE: DPAS inner overflow */
  size_t o = putTlvL(out, CE_MAX_APDU_REC, 0, 0x77, inner, n);
  if (o + 2 > CE_MAX_APDU_REC || o > 255)
    return false; /* GCOVR_EXCL_LINE: DPAS outer overflow / uint8 cap */
  out[o++] = 0x90;
  out[o++] = 0x00;
  *outLen = (uint8_t)o;
  a->atc = (uint16_t)(atc + 1);
  return true;
}

/**
 * @brief True if any AFL-referenced record already contains BER-TLV `want`.
 * Empty AFL → false (caller may put the tag in GPO).
 */
static bool aflProvidesTag(const CeApp *a, const uint8_t *afl, uint8_t aflLen,
                           uint16_t want) {
  if (!a || !afl || !aflLen || (aflLen % 4) != 0)
    return false;
  for (uint8_t j = 0; j + 3 < aflLen; j += 4) {
    uint8_t sfi = (uint8_t)(afl[j] >> 3);
    uint8_t first = afl[j + 1];
    uint8_t last = afl[j + 2];
    if (!first || last < first)
      continue;
    for (uint8_t rec = first; rec <= last; rec++) {
      const uint8_t *d = nullptr;
      uint16_t dl = 0;
      if (!findRecord(a->records, a->numRecords, sfi, rec, &d, &dl) || !d)
        continue;
      uint16_t k = 0;
      if (dl >= 2 && (d[0] == 0x70 || d[0] == 0x77)) {
        uint8_t ll = d[1];
        if (ll < 0x80 && (uint16_t)(2 + ll) <= dl) {
          k = 2;
          dl = (uint16_t)(2 + ll);
        } else if (ll == 0x81 && dl >= 3) {
          uint16_t inner = d[2];
          if ((uint16_t)(3 + inner) <= dl) {
            k = 3;
            dl = (uint16_t)(3 + inner);
          }
        }
      }
      while (k + 1 < dl) {
        uint16_t tag = d[k++];
        if ((tag & 0x1F) == 0x1F && k < dl)
          tag = (uint16_t)((tag << 8) | d[k++]);
        if (k >= dl)
          break;
        uint8_t ln = d[k++];
        if (ln & 0x80) {
          uint8_t nb = (uint8_t)(ln & 0x7F);
          if (nb == 0 || k + nb > dl)
            break;
          uint16_t real = 0;
          while (nb--)
            real = (uint16_t)((real << 8) | d[k++]);
          if (real > 255)
            break; /* GCOVR_EXCL_LINE: AFL walk 82-len >255 */
          ln = (uint8_t)real;
        }
        if (tag == want)
          return true;
        if (k + ln > dl)
          break;
        k = (uint16_t)(k + ln);
      }
    }
  }
  return false;
}

/**
 * @brief Visa qVSDC / UnionPay QuickPass GPO: TTQ select online vs fDDA; live
 * AC.
 *
 * Book C-3 / C-7: empty/00… TTQ → refuse; TTQ with ODA bits → fDDA path when
 * profile has ODA AIP/AFL; else online NonODA from image static GPO.
 * C-7 Table 4-3 (ARQC without ODA): no AFL in GPO — omit tag 94 for UP.
 * CTQ 9F6C: pass through image; Online PIN bit (CTQ[0].b8) only when
 * TTQ[1].b7 CVM-required (0x40) — Book C-3 TTQ layout.
 */
static bool buildQvsdcGpo(CeApp *a, uint8_t *out, uint8_t *outLen) {
  if (!a || !out || !outLen)
    return false; /* GCOVR_EXCL_LINE: defensive; callers always pass valid */
  const uint8_t *ttq = nullptr;
  if (!pdolFindTtq(a, &ttq) || !ttq)
    return false;
  bool ttqZero = true;
  for (uint8_t i = 0; i < 4; i++) {
    if (ttq[i]) {
      ttqZero = false;
      break;
    }
  }
  if (ttqZero)
    return false;

  /* C-3 §5.6.1.2 / plastic: fDDA when ODA-for-online (B1b1) is set, or when
   * Offline Data Auth supported (B1b6) on an offline-capable path (online
   * cryptogram required clear). B1b6 alone must not force fDDA for Pin Gen2
   * online flows — NonODA online still wins when ttq[1].b8 is set and B1b1 is
   * clear. Sign only when the image supplies ODA AIP/AFL. */
  const bool odaSupported = (ttq[0] & 0x20) != 0;
  const bool odaForOnline = (ttq[0] & 0x01) != 0;
  const bool onlineCryptoReq = (ttq[1] & 0x80) != 0;
  bool wantFdda = odaForOnline || (odaSupported && !onlineCryptoReq);
  bool odaPath = wantFdda && a->aipOdaLen >= 2 && a->aflOdaLen;

  uint8_t aipV[2];
  uint8_t aflBuf[16];
  uint8_t aflLen = 0;
  bool haveAip = false;
  if (odaPath) {
    memcpy(aipV, a->aipOda, 2);
    haveAip = true;
    aflLen = a->aflOdaLen > 16 ? 16 : a->aflOdaLen;
    memcpy(aflBuf, a->aflOda, aflLen);
  } else {
    /* Online NonODA — AIP/AFL from image static GPO only (no plastic invent).
     */
    aipV[0] = 0x00;
    aipV[1] = 0x00;
    aflLen = 0;
    /* Walk static GPO for 82/94 even when short (AIP-only UP blob is 8 B). */
    for (uint8_t i = 0; i + 3 < a->gpoLen; i++) {
      if (a->gpo[i] == 0x82 && a->gpo[i + 1] == 0x02) {
        aipV[0] = a->gpo[i + 2];
        aipV[1] = a->gpo[i + 3];
        haveAip = true;
        break;
      }
    }
    /* 77 L … 94 Ln … — keep NonODA entries only (oda count == 0) */
    for (uint8_t i = 0; i + 3 < a->gpoLen; i++) {
      if (a->gpo[i] == 0x94) {
        uint8_t ln = a->gpo[i + 1];
        if (ln && ln <= 16 && (ln % 4) == 0 && i + 2 + ln <= a->gpoLen) {
          uint8_t filt[16];
          uint8_t fl = 0;
          for (uint8_t j = 0; j + 3 < ln; j += 4) {
            const uint8_t *e = a->gpo + i + 2 + j;
            if (e[3] != 0)
              continue; /* skip ODA span */
            if (fl + 4 <= sizeof(filt)) {
              memcpy(filt + fl, e, 4);
              fl = (uint8_t)(fl + 4);
            }
          }
          if (fl) {
            memcpy(aflBuf, filt, fl);
            aflLen = fl;
          }
        }
        break;
      }
    }
    // DOCS-PURE: Visa AFL "prefer AUC/country rows" filter disabled (not Book C-3).
    // Was: when Track2 already in GPO, drop AFL entries that only restate tag 57
    // and keep/prefer short 5F28/9F07 records (CDET_02-shaped) so Pin Kernel 3
    // finished online instead of UNKNOWN_TECH. Useful on live Pin Gen2 with
    // Collis fat AFLs; rewrites personalized AFL beyond NonODA ODA-span strip.
    //
//    /* When Track2 is already in GPO, drop AFL rows that only restate 57
//     * (Collis SFI1/rec1) — prefer short AUC/country rows like CDET_02
//     * 08050500 so Kernel 3 finishes online instead of UNKNOWN_TECH.
//     * PAN/expiry-only (5A/5F24) AFL still UNKNOWN_TECH on Gen2.
//     * Skip for UnionPay: C-7 ARQC-without-ODA GPO has no AFL (Table 4-3). */
//    if (!isUnionPayApp(a) && a->track2Len && aflLen >= 4 && a->numRecords) {
//      uint8_t prefer[16];
//      uint8_t pl = 0;
//      for (uint8_t j = 0; j + 3 < aflLen; j += 4) {
//        uint8_t sfi = aflBuf[j] >> 3;
//        uint8_t rec = aflBuf[j + 1];
//        bool has57 = false;
//        bool hasAuc = false;
//        uint16_t rlen = 0;
//        for (uint8_t r = 0; r < a->numRecords; r++) {
//          if (a->records[r].sfi != sfi || a->records[r].rec != rec)
//            continue;
//          const uint8_t *d = a->records[r].data;
//          uint16_t dl = a->records[r].len;
//          rlen = dl;
//          uint16_t k = 0;
//          if (dl >= 2 && (d[0] == 0x70 || d[0] == 0x77)) {
//            uint8_t ll = d[1];
//            if (ll < 0x80 && (uint16_t)(2 + ll) <= dl) {
//              k = 2;
//              dl = (uint16_t)(2 + ll);
//            } else if (ll == 0x81 && dl >= 3) {
//              k = 3;
//              dl = (uint16_t)(3 + d[2]);
//              if (dl > a->records[r].len)
//                dl = a->records[r].len;
//            }
//          }
//          while (k + 1 < dl) {
//            uint16_t tag = d[k++];
//            if ((tag & 0x1F) == 0x1F && k < dl)
//              tag = (uint16_t)((tag << 8) | d[k++]);
//            if (k >= dl)
//              break;
//            uint8_t ln = d[k++];
//            if (ln & 0x80) {
//              uint8_t nb = (uint8_t)(ln & 0x7F);
//              if (k + nb > dl)
//                break;
//              ln = 0;
//              while (nb--)
//                ln = (uint8_t)((ln << 8) | d[k++]);
//            }
//            if (tag == 0x57)
//              has57 = true;
//            if (tag == 0x5F28 || tag == 0x9F07)
//              hasAuc = true;
//            if (k + ln > dl)
//              break;
//            k = (uint16_t)(k + ln);
//          }
//          break;
//        }
//        if (has57 || rlen > 80 || !hasAuc)
//          continue;
//        if (pl + 4 <= sizeof(prefer)) {
//          memcpy(prefer + pl, aflBuf + j, 4);
//          pl = (uint8_t)(pl + 4);
//        }
//      }
//      if (pl) {
//        memcpy(aflBuf, prefer, pl);
//        aflLen = pl;
//      }
//      /* else keep NonODA-filtered image AFL — do not invent SFI rows. */
//    }
    /* Visa NonODA needs AFL; UP ARQC-without-ODA only needs AIP (+ Track2). */
    if (!haveAip)
      return false;
    if (!isUnionPayApp(a) && !aflLen)
      return false;
  }

  // DOCS-PURE: image ATC as-is (was invent 1 when ATC==0).
  uint16_t atc = a->atc;
  uint8_t ac[8];
  if (!compute_ac(a, atc, gPdol, gPdolLen, ac))
    return false;

  /*
   * Cryptogram Information Data (9F27):
   * - FORCE_AAC → AAC (0x00)
   * - TTQ byte2 bit8 "Online cryptogram required" → ARQC (Book C-3)
   * - UnionPay without fDDA → ARQC (C-7 Table 4-3 ARQC-without-ODA)
   * - else → TC (0x40) when TTQ allows offline
   */
  uint8_t cid = 0x40;
  // DOCS-PURE: CE_FLAG_FORCE_AAC disabled (kit demo flag).
  // Was: cid=0x00 when FORCE_AAC set.
  // if (a->flags & CE_FLAG_FORCE_AAC)
  //   cid = 0x00;
  // else
  if ((ttq[1] & 0x80) || (isUnionPayApp(a) && !odaPath))
    cid = 0x80;
  uint8_t iad[CE_MAX_IAD];
  uint8_t iadLen = 0;
  if ((a->flags & CE_FLAG_HAS_IAD) && a->iadLen) {
    iadLen = a->iadLen > CE_MAX_IAD ? CE_MAX_IAD : a->iadLen;
    memcpy(iad, a->iad, iadLen);
    /* Trailing AC overlay only for long IAD (CVR lives in short Visa/UP IAD). */
    if (iadLen >= 18)
      memcpy(iad + iadLen - 4, ac, 4);
  } else if (isUnionPayApp(a)) {
    /* C-7 Table 4-3: 9F10 mandatory — refuse if image has none. */
    return false;
  } else {
    /* C-3 Table A-1: 9F10 mandatory in qVSDC GPO — refuse empty (no invent). */
    return false;
  }

  uint8_t sig[CE_MAX_ICC];
  size_t sigLen = 0;
  if (odaPath) {
    /* Stretch FWT before 144-byte ICC RSA (try2 MUTE was send-path; still) */
    nfcWtx(2);
    if (!(a->flags & CE_FLAG_HAS_ICC))
      return false;
    const size_t nic = a->iccNLen;
    if (nic < 64)
      return false;
    uint8_t idn[8];
    mk_idn(a, atc, idn);
    const uint8_t ldn = 8;
    /* C-7 Table 4-10 / C-3 Annex C: IDN ‖ ATC ‖ CID ‖ AC */
    const uint8_t ldd = (uint8_t)(1 + ldn + 2 + 1 + 8);
    if (nic < (size_t)(ldd + 25))
      return false; /* GCOVR_EXCL_LINE: dead after nic<64 (ldd+25==45) */
    const size_t pad = nic - ldd - 25;
    uint8_t body[CE_MAX_ICC];
    size_t o = 0;
    /* C-3 §5.6.2.1: Signed Data Format 05=TC, 95=ARQC */
    body[o++] = (cid == 0x80) ? 0x95 : 0x05;
    body[o++] = 0x01;
    body[o++] = ldd;
    body[o++] = ldn;
    memcpy(body + o, idn, 8);
    o += 8;
    body[o++] = (uint8_t)(atc >> 8);
    body[o++] = (uint8_t)(atc & 0xFF);
    body[o++] = cid;
    memcpy(body + o, ac, 8);
    o += 8;
    memset(body + o, 0xBB, pad);
    o += pad;
    if (o != nic - 22)
      return false; /* GCOVR_EXCL_LINE: pad math invariant */
    uint8_t term[CE_MAX_PDOL + CE_MAX_CARD_AUTH];
    size_t tn = 0;
    if (!buildFddaTermDyn(a, term, sizeof(term), &tn))
      return false;
    sigLen = sizeof(sig);
    if (!emv_9796_sign(a, body, o, term, tn, sig, &sigLen))
      return false;
  }

  /* C-7 ARQC/AAC without ODA: AFL must not appear (Table 4-3). */
  if (isUnionPayApp(a) && !odaPath)
    aflLen = 0;

  uint8_t inner[CE_MAX_APDU_REC];
  size_t n = 0;
  n = putTlv(inner, sizeof(inner), n, 0x82, aipV, 2);
  if (aflLen)
    n = putTlv(inner, sizeof(inner), n, 0x94, aflBuf, aflLen);
  /* Book C-3 §5.4.2.2 / C-7 §4.2.4.4: no duplicate primitives vs READ.
   * Emit Track2/name/PSN in GPO when AFL is empty OR AFL does not already
   * return that tag (CDET NonODA AFL 08050500 has only 5F28/9F07 — Track2
   * must stay in GPO or Kernel 3 Ends Application). */
  if (a->track2Len && !aflProvidesTag(a, aflBuf, aflLen, 0x57))
    n = putTlv(inner, sizeof(inner), n, 0x57, a->track2, a->track2Len);
  if (a->nameLen && !aflProvidesTag(a, aflBuf, aflLen, 0x5F20))
    n = putTlv(inner, sizeof(inner), n, 0x5F20, a->name, a->nameLen);
  if (!aflProvidesTag(a, aflBuf, aflLen, 0x5F34)) {
    uint8_t psn = a->psn;
    n = putTlv(inner, sizeof(inner), n, 0x5F34, &psn, 1);
  }
  if (iadLen)
    n = putTlv(inner, sizeof(inner), n, 0x9F10, iad, iadLen);
  n = putTlv(inner, sizeof(inner), n, 0x9F26, ac, 8);
  n = putTlv(inner, sizeof(inner), n, 0x9F27, &cid, 1);
  {
    uint8_t atcB[2] = {(uint8_t)(atc >> 8), (uint8_t)(atc & 0xFF)};
    n = putTlv(inner, sizeof(inner), n, 0x9F36, atcB, 2);
  }
  if (odaPath && sigLen)
    n = putTlvL(inner, sizeof(inner), n, 0x9F4B, sig, sigLen);
  {
    /* CTQ pass-through from image. Online PIN (CTQ[0].b8) only when
     * TTQ[1].b7 CVM-required (0x40) — Book C-3 TTQ bit layout. */
    uint8_t ctqOut[2] = {a->ctq[0], a->ctq[1]};
    ctqOut[0] = (uint8_t)(ctqOut[0] & ~0x80);
    if (ttq[1] & 0x40)
      ctqOut[0] = (uint8_t)(ctqOut[0] | 0x80);
    n = putTlv(inner, sizeof(inner), n, 0x9F6C, ctqOut, 2);
  }
  if (a->ffi[0] || a->ffi[1] || a->ffi[2] || a->ffi[3])
    n = putTlv(inner, sizeof(inner), n, 0x9F6E, a->ffi, 4);
  if (!emitObjs(a, CE_OBJ_GPO, inner, sizeof(inner), &n)) return false;
  if (n > sizeof(inner) || n == 0)
    return false; /* GCOVR_EXCL_LINE: qVSDC inner overflow / empty */

  size_t o = putTlvL(out, CE_MAX_APDU_REC, 0, 0x77, inner, n);
  if (o + 2 > CE_MAX_APDU_REC)
    return false; /* GCOVR_EXCL_LINE: qVSDC outer vs CE_MAX_APDU_REC */
  out[o++] = 0x90;
  out[o++] = 0x00;
  /* Soft ISO-DEP carries up to CE_MAX_APDU_REC; uint8 outLen caps at 255. */
  if (o > 255)
    return false; /* GCOVR_EXCL_LINE: uint8 outLen cap */
  *outLen = (uint8_t)o;
  a->atc = (uint16_t)(atc + 1);
  return true;
}

/**
 * @brief Handle INTERNAL AUTHENTICATE (DDA): sign challenge → 9F4B + 9000
 *
 * @param a      selected application with ICC key
 * @param cmd    INTERNAL AUTHENTICATE C-APDU
 * @param cmdLen length of cmd
 * @return true if a reply was sent (even error SW)
 */
static bool handleInternalAuth(CeApp *a, const uint8_t *cmd, uint8_t cmdLen) {
  uint8_t lc = cmdLen >= 5 ? cmd[4] : 0;
  if (!lc || cmdLen < 5 + lc)
    return reply(SW_6985, sizeof(SW_6985));
  if (!(a->flags & CE_FLAG_HAS_ICC))
    return reply(SW_6A88, sizeof(SW_6A88));

  // DOCS-PURE: image ATC as-is (was invent 1 when ATC==0).
  uint16_t atc = a->atc;
  uint8_t sig[CE_MAX_ICC];
  size_t sigLen = sizeof(sig);
  nfcWtx(2);
  if (!dda_sign(a, atc, cmd + 5, lc, sig, &sigLen))
    return reply(SW_6985, sizeof(SW_6985));

  uint8_t resp[CE_MAX_APDU_REC];
  size_t o = 0;
  resp[o++] = 0x77;
  size_t inner = 0;
  uint8_t tmp[CE_MAX_ICC + 8];
  tmp[inner++] = 0x9F;
  tmp[inner++] = 0x4B;
  if (sigLen < 128) {
    tmp[inner++] = (uint8_t)sigLen;
  } else {
    tmp[inner++] = 0x81;
    tmp[inner++] = (uint8_t)sigLen;
  }
  memcpy(tmp + inner, sig, sigLen);
  inner += sigLen;

  if (inner < 128) {
    resp[o++] = (uint8_t)inner;
  } else {
    resp[o++] = 0x81;
    resp[o++] = (uint8_t)inner;
  }
  if (o + inner + 2 > sizeof(resp))
    return reply(SW_6985, sizeof(SW_6985));
  memcpy(resp + o, tmp, inner);
  o += inner;
  resp[o++] = 0x90;
  resp[o++] = 0x00;
  gHadDda = true;
  return reply(resp, o);
}

/**
 * @brief Dispatch one C-APDU (SELECT / GPO / READ / GET DATA / GEN AC / …)
 *
 * @param p      loaded card profile
 * @param cmd    C-APDU bytes
 * @param cmdLen length of cmd
 * @return false only if RF reply failed (caller ends the session)
 */
static bool handleApdu(CeProfile *p, const uint8_t *cmd, uint8_t cmdLen) {
  if (cmdLen < 4)
    return reply(SW_6700, sizeof(SW_6700));
  /* Book 3 Table 4: Class not supported → 6E00 (firmware + host). */
  if (cmd[0] != 0x00 && cmd[0] != 0x80)
    return reply(SW_6E00, sizeof(SW_6E00));

  const uint8_t ins = cmd[1];
  const uint8_t p1 = cmd[2];
  const uint8_t p2 = cmd[3];
  evtPush(EVT_RX, ins, p1, cmdLen, 0, 0, 1, 0);

  bool ok = false;
  bool genLive = false;
  bool genCda = false;
  uint16_t genAtc = 0;
  uint8_t note = 0;
  uint8_t readSfi = 0;
  uint8_t readRec = 0;
  const uint8_t *tx = nullptr;
  size_t txLen = 0;
  uint8_t localBuf[CE_MAX_APDU_REC];
  uint8_t localLen = 0;

  if (ins == 0xA4 && p1 == 0x04) {
    const uint8_t *data = nullptr;
    uint8_t lc = 0;
    if (!selectData(cmd, cmdLen, &data, &lc)) {
      tx = SW_6A82;
      txLen = sizeof(SW_6A82);
      ok = reply(tx, txLen);
    } else if (lc == sizeof(PPSE_NAME) && memcmp(data, PPSE_NAME, lc) == 0) {
      p->sel = CE_SEL_PPSE;
      note = 1;
      if (p->ppseLen) {
        tx = p->ppse;
        txLen = p->ppseLen;
        ok = reply(tx, txLen);
      } else {
        tx = SW_6A82;
        txLen = sizeof(SW_6A82);
        ok = reply(tx, txLen);
      }
    } else if (lc == sizeof(PSE_NAME) && memcmp(data, PSE_NAME, lc) == 0) {
      p->sel = CE_SEL_PSE;
      note = 3;
      if ((p->flags & CE_FLAG_HAS_PSE) && p->pseLen) {
        tx = p->pse;
        txLen = p->pseLen;
        ok = reply(tx, txLen);
      } else {
        tx = SW_6A82;
        txLen = sizeof(SW_6A82);
        ok = reply(tx, txLen);
      }
    } else {
      bool matched = false;
      ok = false;
      /* Exact AID match first. */
      for (uint8_t i = 0; i < p->numApps; i++) {
        CeApp *a = &p->apps[i];
        if (a->aidLen && lc >= a->aidLen &&
            memcmp(data, a->aid, a->aidLen) == 0) {
          matched = true;
          p->sel = CE_SEL_APP;
          p->curApp = i;
          note = 2;
          tx = a->fci;
          txLen = a->fciLen;
          ok = reply(tx, txLen);
          break;
        }
      }
      /* Partial select (ASI): terminal AID is a prefix of card AID —
       * common for Amex A00000002501 → …010403 on stock Pin lists. */
      if (!matched && lc >= 5) {
        for (uint8_t i = 0; i < p->numApps; i++) {
          CeApp *a = &p->apps[i];
          if (a->aidLen >= lc && memcmp(data, a->aid, lc) == 0) {
            matched = true;
            p->sel = CE_SEL_APP;
            p->curApp = i;
            note = 2;
            tx = a->fci;
            txLen = a->fciLen;
            ok = reply(tx, txLen);
            break;
          }
        }
      }
      if (!matched) {
        tx = SW_6A82;
        txLen = sizeof(SW_6A82);
        ok = reply(tx, txLen);
      }
    }
  } else if (ins == 0xA8) {
    CeApp *a = ceProfileCurApp(p);
    uint8_t lc = cmdLen >= 5 ? cmd[4] : 0;
    /* CDA TDH / Visa GPO: PDOL *related data* = value of tag 83 only.
     * Empty/missing PDOL → length 0 (do NOT hash the 83 00 wrapper). */
    gPdolLen = 0;
    if (lc && cmdLen >= 5 + lc) {
      const uint8_t *d = cmd + 5;
      if (lc >= 2 && d[0] == 0x83) {
        uint8_t vl = d[1];
        if (vl < 0x80 && (uint16_t)(2 + vl) <= lc && vl <= sizeof(gPdol)) {
          memcpy(gPdol, d + 2, vl);
          gPdolLen = vl;
        }
      } else if (lc <= sizeof(gPdol)) {
        /* Non-TLV PDOL data (unusual) - keep raw bytes */
        memcpy(gPdol, d, lc);
        gPdolLen = lc;
      }
    }
    note = 4;
    if (!a) {
      tx = SW_6A82;
      txLen = sizeof(SW_6A82);
      ok = reply(tx, txLen);
    } else if (isDpasApp(a) && a->gpoLen >= 4 && a->gpo[0] == 0x77) {
      /* C-6 Fig 3-9: always live GPO (static 82|94 alone → Try Another). */
      ok = buildDpasGpo(a, localBuf, &localLen);
      tx = localBuf;
      txLen = localLen;
      if (!ok) {
        tx = SW_6985;
        txLen = sizeof(SW_6985);
        ok = reply(tx, txLen);
      } else {
        ok = reply(tx, txLen);
        if (ok)
          gAtcDirty = true;
      }
    } else if (a->flags & CE_FLAG_QVSDC) {
      ok = buildQvsdcGpo(a, localBuf, &localLen);
      tx = localBuf;
      txLen = localLen;
      if (!ok) {
        tx = SW_6985;
        txLen = sizeof(SW_6985);
        ok = reply(tx, txLen);
      } else {
        ok = reply(tx, txLen);
        if (ok)
          gAtcDirty = true;
      }
    } else {
      tx = a->gpo;
      txLen = a->gpoLen;
      ok = reply(tx, txLen);
    }
  } else if (ins == 0xB2) {
    uint8_t sfi = p2 >> 3;
    const uint8_t *rd = nullptr;
    uint16_t rl = 0;
    bool found = false;
    CeApp *a = nullptr;
    if (p->sel == CE_SEL_PSE)
      found = findRecord(p->shared, p->numShared, sfi, p1, &rd, &rl);
    else {
      a = ceProfileCurApp(p);
      if (a)
        found = findRecord(a->records, a->numRecords, sfi, p1, &rd, &rl);
    }
    note = 5;
    readSfi = sfi;
    readRec = p1;
    if (found) {
      /* Book 3: record response is record data ‖ SW1SW2. Image must include 9000. */
      if (rl >= 2 && rd[rl - 2] == 0x90 && rd[rl - 1] == 0x00) {
        tx = rd;
        txLen = rl;
      } else {
        // DOCS-PURE: removed append-9000 for trimmed Collis/injected bodies.
        // Was: memcpy body + 90 00 into localBuf so Pin did not treat trailing
        // TLV (e.g. AUC C280) as status words. Useful for incomplete dumps;
        // conforming CardImage records already end with 9000.
        tx = rd;
        txLen = rl;
      }
      ok = reply(tx, txLen);
    // DOCS-PURE: Oshchad READ walls disabled below (plastic, not Book 3).
    } else if (0 && a && (a->flags & CE_FLAG_CRM_OSHCHAD) && sfi == 5 && p1 == 4) {
      /* Plastic SFI5/rec4 → 6985 */
      tx = SW_6985;
      txLen = sizeof(SW_6985);
      ok = reply(tx, txLen);
    } else if (0 && a && (a->flags & CE_FLAG_CRM_OSHCHAD)) {
      /* DOCS-PURE disabled: Oshchad Existing SFI → 6A83; absent SFI → 6A82 */
      bool sfiExists = false;
      for (uint8_t i = 0; i < a->numRecords; i++) {
        if (a->records[i].sfi == sfi) {
          sfiExists = true;
          break;
        }
      }
      if (sfiExists) {
        tx = SW_6A83;
        txLen = sizeof(SW_6A83);
      } else {
        tx = SW_6A82;
        txLen = sizeof(SW_6A82);
      }
      ok = reply(tx, txLen);
    } else {
      tx = SW_6A83;
      txLen = sizeof(SW_6A83);
      ok = reply(tx, txLen);
    }
  } else if (ins == 0xCA) {
    CeApp *a = ceProfileCurApp(p);
    if (!a) {
      tx = SW_6A88;
      txLen = sizeof(SW_6A88);
      ok = reply(tx, txLen);
    } else if (0 && (a->flags & CE_FLAG_CRM_OSHCHAD) && p1 == 0x9F &&
               (p2 == 0x36 || p2 == 0x4D || p2 == 0x13)) {
      /* DOCS-PURE disabled: Oshchad GET DATA 9F36/9F4D/9F13 → 6A88 */
      /* Plastic: GET DATA 9F36/9F4D/9F13 → 6A88 (ATC only via GEN AC) */
      tx = SW_6A88;
      txLen = sizeof(SW_6A88);
      ok = reply(tx, txLen);
    } else if (p1 == 0x9F && p2 == 0x36) {
      localBuf[0] = 0x9F;
      localBuf[1] = 0x36;
      localBuf[2] = 0x02;
      localBuf[3] = (uint8_t)(a->atc >> 8);
      localBuf[4] = (uint8_t)(a->atc & 0xFF);
      localBuf[5] = 0x90;
      localBuf[6] = 0x00;
      localLen = 7;
      tx = localBuf;
      txLen = localLen;
      ok = reply(tx, txLen);
    } else if (p1 == 0x9F && p2 == 0x17) {
      localBuf[0] = 0x9F;
      localBuf[1] = 0x17;
      localBuf[2] = 0x01;
      // DOCS-PURE: no default PIN Try=3 invent; use image value (0 allowed).
      // Was: a->pinTry ? a->pinTry : 0x03 when unset.
      localBuf[3] = a->pinTry;
      localBuf[4] = 0x90;
      localBuf[5] = 0x00;
      localLen = 6;
      tx = localBuf;
      txLen = localLen;
      ok = reply(tx, txLen);
    } else if (0 && (a->flags & CE_FLAG_CRM_OSHCHAD) && p1 == 0x9F && p2 == 0x14) {
      /* DOCS-PURE disabled: Oshchad invent 9F14 */
      localBuf[0] = 0x9F;
      localBuf[1] = 0x14;
      localBuf[2] = 0x01;
      localBuf[3] = 0x00;
      localBuf[4] = 0x90;
      localBuf[5] = 0x00;
      localLen = 6;
      tx = localBuf;
      txLen = localLen;
      ok = reply(tx, txLen);
    } else if (0 && (a->flags & CE_FLAG_CRM_OSHCHAD) && p1 == 0x9F && p2 == 0x23) {
      /* DOCS-PURE disabled: Oshchad invent 9F23 */
      localBuf[0] = 0x9F;
      localBuf[1] = 0x23;
      localBuf[2] = 0x01;
      localBuf[3] = 0x00;
      localBuf[4] = 0x90;
      localBuf[5] = 0x00;
      localLen = 6;
      tx = localBuf;
      txLen = localLen;
      ok = reply(tx, txLen);
    } else if (0 && (a->flags & CE_FLAG_CRM_OSHCHAD) && p1 == 0x9F && p2 == 0x4F) {
      /* DOCS-PURE disabled: Oshchad invent 9F4F log format */
      static const uint8_t kLogFmt[] = {
          0x9F, 0x27, 0x01, 0x9F, 0x02, 0x06, 0x5F, 0x2A, 0x02,
          0x9A, 0x03, 0x9F, 0x36, 0x02, 0x9F, 0x52, 0x06, 0xDF,
          0x3E, 0x01, 0x9F, 0x21, 0x03, 0x9F, 0x7C, 0x14};
      localBuf[0] = 0x9F;
      localBuf[1] = 0x4F;
      localBuf[2] = (uint8_t)sizeof(kLogFmt);
      memcpy(localBuf + 3, kLogFmt, sizeof(kLogFmt));
      localLen = (uint8_t)(3 + sizeof(kLogFmt));
      localBuf[localLen++] = 0x90;
      localBuf[localLen++] = 0x00;
      tx = localBuf;
      txLen = localLen;
      ok = reply(tx, txLen);
    } else if (0 && (a->flags & CE_FLAG_CRM_OSHCHAD) && p1 == 0x9F && p2 >= 0x70 &&
               p2 <= 0x79) {
      /* DOCS-PURE disabled: Oshchad invent 9F70..9F79 zeros */
      /* Plastic dump: 9F70..9F79 → 32 zero bytes */
      localBuf[0] = 0x9F;
      localBuf[1] = p2;
      localBuf[2] = 0x20;
      memset(localBuf + 3, 0, 32);
      localLen = 35;
      localBuf[localLen++] = 0x90;
      localBuf[localLen++] = 0x00;
      tx = localBuf;
      txLen = localLen;
      ok = reply(tx, txLen);
    } else if (0 && (a->flags & CE_FLAG_CRM_OSHCHAD) && p1 == 0x9F && p2 == 0x7E) {
      /* DOCS-PURE disabled: Oshchad invent 9F7E 48B dump */
      /* Plastic GET DATA 9F7E (48 B) from oshchad_full_dump_v1 */
      static const uint8_t k9f7e[48] = {
          0x04, 0x10, 0x27, 0x21, 0x00, 0x01, 0x10, 0x00, 0x11, 0x11,
          0x23, 0x01, 0x4F, 0x57, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4D, 0x43,
          0x41, 0x44, 0x44, 0x53, 0x20, 0x32, 0x2E, 0x31, 0x20, 0x54,
          0x4D, 0x4D, 0x20, 0x37, 0x2E, 0x31, 0x00, 0x00};
      localBuf[0] = 0x9F;
      localBuf[1] = 0x7E;
      localBuf[2] = 0x30;
      memcpy(localBuf + 3, k9f7e, sizeof(k9f7e));
      localLen = (uint8_t)(3 + sizeof(k9f7e));
      localBuf[localLen++] = 0x90;
      localBuf[localLen++] = 0x00;
      tx = localBuf;
      txLen = localLen;
      ok = reply(tx, txLen);
    } else {
      /* Book 3 GET DATA: only values present on the card (records / ATC /
       * PIN Try above). No invented Visa lab dump map. Missing → 6A88.
       * P1=00 P2=tag → 1-byte tag in P2 (ISO 7816-4); else P1=tag P2=00. */
      uint16_t want;
      if (p1 == 0x00)
        want = p2;
      else if (p1 < 0x9F && (p1 & 0x1F) != 0x1F)
        want = p1;
      else
        want = (uint16_t)((p1 << 8) | p2);
      const uint8_t *found = nullptr;
      uint8_t foundLen = 0;
      for (uint8_t r = 0; r < a->numRecords && !found; r++) {
        const uint8_t *d = a->records[r].data;
        uint16_t dl = a->records[r].len;
        uint16_t k = 0;
        if (dl >= 2 && (d[0] == 0x70 || d[0] == 0x77)) {
          uint8_t ll = d[1];
          if (ll < 0x80 && (uint16_t)(2 + ll) <= dl) {
            k = 2;
            dl = (uint16_t)(2 + ll);
          } else if (ll == 0x81 && dl >= 3) {
            uint16_t inner = d[2];
            if ((uint16_t)(3 + inner) <= dl) {
              k = 3;
              dl = (uint16_t)(3 + inner);
            }
          }
        }
        while (k + 1 < dl) {
          uint16_t tag = d[k++];
          if ((tag & 0x1F) == 0x1F && k < dl)
            tag = (uint16_t)((tag << 8) | d[k++]);
          if (k >= dl)
            break;
          uint8_t ln = d[k++];
          if (ln & 0x80) {
            uint8_t nb = (uint8_t)(ln & 0x7F);
            if (nb == 0 || k + nb > dl)
              break;
            uint16_t real = 0;
            while (nb--)
              real = (uint16_t)((real << 8) | d[k++]);
            if (real > 255)
              break;
            ln = (uint8_t)real;
          }
          if (tag == want && k + ln <= dl) {
            found = d + k;
            foundLen = ln;
            break;
          }
          if (k + ln > dl)
            break;
          k = (uint16_t)(k + ln);
        }
      }
      if (found && foundLen &&
          (size_t)(3 + (want > 0xFF ? 1 : 0) + foundLen + 2) <=
              sizeof(localBuf)) {
        uint8_t o = 0;
        if (want > 0xFF) {
          localBuf[o++] = (uint8_t)(want >> 8);
          localBuf[o++] = (uint8_t)(want & 0xFF);
        } else {
          localBuf[o++] = (uint8_t)want;
        }
        localBuf[o++] = foundLen;
        memcpy(localBuf + o, found, foundLen);
        o = (uint8_t)(o + foundLen);
        localBuf[o++] = 0x90;
        localBuf[o++] = 0x00;
        localLen = o;
        tx = localBuf;
        txLen = localLen;
        ok = reply(tx, txLen);
      } else {
        tx = SW_6A88;
        txLen = sizeof(SW_6A88);
        ok = reply(tx, txLen);
      }
    }
  } else if (ins == 0x2A) {
    /* Book C-2: COMPUTE CRYPTOGRAPHIC CHECKSUM (mag-stripe / CVC3).
     * Card must have CVC3 key material. Profile has no MasterKeyCVC3 field
     * yet (ledger TODO) → conditions of use not satisfied → 6985 (not 6D00).
     * Do not invent a lab CVC3 key. */
    CeApp *a = ceProfileCurApp(p);
    if (!a) {
      tx = SW_6A82;
      txLen = sizeof(SW_6A82);
    } else {
      tx = SW_6985;
      txLen = sizeof(SW_6985);
    }
    ok = reply(tx, txLen);
  } else if (ins == 0xEA) {
    /* Book C-2 EXCHANGE RELAY RESISTANCE DATA. Kernels that have RRP turned
     * on send this to every Mastercard. 6D00 means "this card has no RRP"
     * and the kernel continues. A card that declares RRP answers with
     * 4 bytes of device entropy, min time, max time, estimated time
     * (each time is 2 bytes, units of 10 microseconds). */
    CeApp *a = ceProfileCurApp(p);
    if (!a || !a->rrp) {
      tx = SW_6D00;
      txLen = sizeof(SW_6D00);
      ok = reply(tx, txLen);
    } else if (cmdLen < 9 || cmd[4] != 4) {
      tx = SW_6700;
      txLen = sizeof(SW_6700);
      ok = reply(tx, txLen);
    } else {
      const uint8_t *ent = cmd + 5;
      localBuf[0] = (uint8_t)(ent[0] ^ 0xFF);
      localBuf[1] = (uint8_t)(ent[1] ^ 0xFF);
      localBuf[2] = (uint8_t)(ent[2] ^ 0xFF);
      localBuf[3] = (uint8_t)(ent[3] ^ 0xFF);
      localBuf[4] = 0x00; /* min: 0, so a slow reader is never "too fast" */
      localBuf[5] = 0x00;
      localBuf[6] = 0xFF; /* max: 655.35 ms */
      localBuf[7] = 0xFF;
      localBuf[8] = 0x80; /* estimate: about 328 ms */
      localBuf[9] = 0x00;
      localBuf[10] = 0x90;
      localBuf[11] = 0x00;
      tx = localBuf;
      txLen = 12;
      ok = reply(tx, txLen);
    }
  } else if (ins == 0xAE) {
    CeApp *a = ceProfileCurApp(p);
    note = 6;
    if (!a) {
      tx = SW_6A82;
      txLen = sizeof(SW_6A82);
      ok = reply(tx, txLen);
    } else if (a->flags & CE_FLAG_QVSDC) {
      /* Plastic qVSDC: no CDOL1 / no GEN AC */
      tx = SW_6985;
      txLen = sizeof(SW_6985);
      ok = reply(tx, txLen);
    } else if (!buildGenAc(a, cmd, cmdLen, localBuf, &localLen, &genLive,
                           &genCda, &genAtc)) {
      tx = SW_6985;
      txLen = sizeof(SW_6985);
      ok = reply(tx, txLen);
    } else {
      tx = localBuf;
      txLen = localLen;
      ok = reply(tx, txLen);
      if (ok) {
        a->atc = (uint16_t)(genAtc + 1);
        gAtcDirty = true;
      }
    }
  } else if (ins == 0x88) {
    CeApp *a = ceProfileCurApp(p);
    note = 7;
    if (!a) {
      tx = SW_6A88;
      txLen = sizeof(SW_6A88);
      ok = reply(tx, txLen);
    } else {
      ok = handleInternalAuth(a, cmd, cmdLen);
      txLen = 0;
    }
  } else if (ins == 0x82 || ins == 0x84) {
    /* Book 3: EXTERNAL AUTHENTICATE / GET CHALLENGE — contact/script path;
     * CTLS Kind-A kit does not implement (OUT_PRODUCT) → 6D00. */
    tx = SW_6D00;
    txLen = sizeof(SW_6D00);
    ok = reply(tx, txLen);
  } else {
    /* Book 3: INS not supported by this application → 6D00. */
    tx = SW_6D00;
    txLen = sizeof(SW_6D00);
    ok = reply(tx, txLen);
  }

  uint8_t sw1 = 0, sw2 = 0;
  if (tx && txLen >= 2) {
    sw1 = tx[txLen - 2];
    sw2 = tx[txLen - 1];
  }
  evtPush(EVT_TX, ins, p1, (uint16_t)txLen, sw1, sw2, ok ? 1 : 0, note, readSfi,
          readRec);
  if (gOmitIad) {
    evtPush(EVT_NOTE, ins, 0, 0, 0, 0, 1, 8);
    gOmitIad = false;
  }

  noteApdu(ins, ok);
  if (ins == 0xAE && ok) {
    gHadGen = true;
    gGenLive = genLive;
    gHadCda = genCda;
    gGenAtc = genAtc;
  }
  return ok;
}

/**
 * @brief Print deferred session events after RF is idle (safe for CDC)
 *
 * @param apdus       number of handled APDUs
 * @param emptyStreak consecutive empty TgGetData polls at session end
 */
static void dumpSession(uint16_t apdus, uint8_t emptyStreak) {
  nfcLogAsTargetDeferred();
  for (uint8_t i = 0; i < gEvtN; i++) {
    const CeEvt *e = &gEvt[i];
    if (e->kind == EVT_RX)
      log("RX INS=%02X P1=%02X len=%u", e->ins, e->p1, e->len);
    else if (e->kind == EVT_TX) {
      const char *n = "";
      if (e->note == 1)
        n = " SEL=PPSE";
      else if (e->note == 2)
        n = " SEL=AID";
      else if (e->note == 3)
        n = " SEL=PSE";
      else if (e->note == 4)
        n = " GPO";
      else if (e->note == 5)
        n = " READ";
      else if (e->note == 6)
        n = " GENAC";
      else if (e->note == 7)
        n = " DDA";
      log("TX INS=%02X SW=%02X%02X len=%u ok=%u%s", e->ins, e->sw1, e->sw2,
          e->len, e->ok, n);
      if (e->note == 5)
        log("READ SFI=%u rec=%u", e->sfi, e->rec);
    } else if (e->kind == EVT_NOTE && e->note == 8)
      log("WARN GENAC omit_IAD");
  }
  for (uint8_t i = 0; i < gLogN; i++)
    log("APDU INS=%02X ok=%u", gInsLog[i], gOkLog[i]);
  if (gHadGen)
    log("GENAC live=%u CDA=%u ATC=%u", gGenLive ? 1 : 0, gHadCda ? 1 : 0,
        gGenAtc);
  if (gHadCda && gTdhInLen) {
    log("CDA TDH pdolLen=%u tdhInLen=%u "
        "tdh=%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X"
        "%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X",
        gTdhPdolLen, gTdhInLen, gTdhDbg[0], gTdhDbg[1], gTdhDbg[2], gTdhDbg[3],
        gTdhDbg[4], gTdhDbg[5], gTdhDbg[6], gTdhDbg[7], gTdhDbg[8], gTdhDbg[9],
        gTdhDbg[10], gTdhDbg[11], gTdhDbg[12], gTdhDbg[13], gTdhDbg[14],
        gTdhDbg[15], gTdhDbg[16], gTdhDbg[17], gTdhDbg[18], gTdhDbg[19]);
  }
  if (gHadDda)
    log("DDA INTERNAL AUTH ok (ISO9796-2)");
  if (emptyStreak)
    log("ERR rf_empty streak=%u apdus=%u", emptyStreak, apdus);
  log("WRITE session end apdus=%u", apdus);
}

bool ceEmulateSession(CeProfile *p) {
  led(true);
  uint8_t emptyStreak = 0;
  uint16_t apdus = 0;
  gLogN = 0;
  gEvtN = 0;
  gHadGen = false;
  gHadCda = false;
  gHadDda = false;
  gAtcDirty = false;
  gOmitIad = false;
  gPdolLen = 0;
  p->sel = CE_SEL_NONE;

  for (uint16_t i = 0; i < 600; i++) {
    if (ceModeGet() != CE_MODE_WRITE)
      break;

    uint8_t cmd[CE_MAX_APDU_REC];
    uint8_t cmdLen = 0;
    memset(cmd, 0, sizeof(cmd));
    if (nfcRfDead()) {
      log("ISODEP RF released — end session (re-AsTarget next)");
      break;
    }
    bool got = nfcGetData(cmd, &cmdLen);
    if (!got || cmdLen == 0) {
      if (nfcRfDead()) {
        log("ISODEP RF released — end session (re-AsTarget next)");
        break;
      }
      emptyStreak++;
      /* HW TgGetData waits ~5s; few empties then end (no USB storm). */
      uint8_t limit = apdus > 0 ? 3 : 2;
      if (emptyStreak >= limit)
        break;
      continue;
    }
    emptyStreak = 0;

    if (cmdLen >= 2 && cmd[0] == 0xFF && cmd[1] == 0xFF)
      continue;
    if (cmdLen >= 1 && cmd[0] == 0xE0)
      continue;
    /* Book 3: short / bad-CLA answered by handleApdu (6700 / 6E00) — never mute. */
    if (!handleApdu(p, cmd, cmdLen))
      break;
    apdus++;
  }
  led(false);

  if (gAtcDirty)
    ceProfilePersistAtc(p);

  dumpSession(apdus, emptyStreak);
  return true;
}

#ifdef CE_HOST_TEST
bool ceEmulateHandleApdu(CeProfile *p, const uint8_t *cmd, uint8_t cmdLen,
                         uint8_t *out, uint8_t outCap, uint8_t *outLen) {
  if (!p || !cmd || !out || !outLen)
    return false;
  *outLen = 0;
  gHostOut = out;
  gHostOutCap = outCap;
  gHostOutLen = outLen;
  bool ok = handleApdu(p, cmd, cmdLen);
  gHostOut = nullptr;
  gHostOutLen = nullptr;
  return ok;
}

void ceEmulateHostResetState() {
  gLogN = 0;
  gEvtN = 0;
  gHadGen = false;
  gGenLive = false;
  gHadCda = false;
  gHadDda = false;
  gGenAtc = 0;
  gAtcDirty = false;
  gOmitIad = false;
  gPdolLen = 0;
  gTdhInLen = 0;
}
#endif
