/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

// Live GPO builders (Visa qVSDC / UnionPay, Discover / D-PAS) and RID helpers.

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
 * @brief Locate one PDOL-related field by tag (Book C-3 / C-7 PDOL walk).
 */
static bool pdolFindTag(const CeApp *a, uint16_t want, const uint8_t **valOut,
                        uint8_t expectLen) {
  if (!a || !valOut || !expectLen)
    return false;
  if (!a->pdolLen) {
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
 * Book C-3: TTQ is terminal data supplied per PDOL, offset is not always 0.
 */
static bool pdolFindTtq(const CeApp *a, const uint8_t **ttqOut) {
  return pdolFindTag(a, 0x9F66, ttqOut, 4);
}

/**
 * @brief Build fDDA Terminal Dynamic Data: 9F37||9F02||5F2A||9F69 (C-3 Table
 * C-1 / C-7 Table 4-9). Extracted via PDOL offsets
 */
static bool buildFddaTermDyn(const CeApp *a, uint8_t *term, size_t termCap,
                             size_t *termLen) {
  if (!a || !term || !termLen)
    return false;
  const uint8_t *un = nullptr;
  const uint8_t *amt = nullptr;
  const uint8_t *ccy = nullptr;
  if (!pdolFindTag(a, 0x9F37, &un, 4) || !pdolFindTag(a, 0x9F02, &amt, 6) ||
      !pdolFindTag(a, 0x5F2A, &ccy, 2))
    return false;
  size_t n = 0;
  if (n + 4 + 6 + 2 > termCap)
    return false;
  memcpy(term + n, un, 4);
  n += 4;
  memcpy(term + n, amt, 6);
  n += 6;
  memcpy(term + n, ccy, 2);
  n += 2;
  if (a->cardAuthLen) {
    if (n + a->cardAuthLen > termCap)
      return false;
    memcpy(term + n, a->cardAuth, a->cardAuthLen);
    n += a->cardAuthLen;
  }
  *termLen = n;
  return true;
}

/** RID helpers - Kernel 6/7 live GPO dispatch (docs: C-6 / C-7). */
static bool aidRidEq(const CeApp *a, uint8_t b0, uint8_t b1, uint8_t b2,
                     uint8_t b3, uint8_t b4) {
  return a && a->aidLen >= 5 && a->aid[0] == b0 && a->aid[1] == b1 &&
         a->aid[2] == b2 && a->aid[3] == b3 && a->aid[4] == b4;
}
static bool isUnionPayApp(const CeApp *a) {
  return aidRidEq(a, 0xA0, 0x00, 0x00, 0x03, 0x33);
}
bool isDpasApp(const CeApp *a) {
  return aidRidEq(a, 0xA0, 0x00, 0x00, 0x01, 0x52) ||
         aidRidEq(a, 0xA0, 0x00, 0x00, 0x03, 0x24);
}

/**
 * @brief Discover/D-PAS Kernel 6 GPO (C-6 Fig 3-9 mandatory tags for ALL
 * paths).
 *
 * Book C-6 Fig 3-9: every GPO (MagStripe and EMV) must carry
 * 82, 9F36, 9F10, 9F27, 9F71 - else Outcome Try Another Interface.
 * Fig 3-10 / Table 4-4: ARQC no-CDA needs 9F26; tag 94 -> EMV READ (omit
 * 57/5F34); no AFL -> MagStripe needs 57, 5F34, 5F25, 9F08. Kind-A static
 * GPO is often only 82|94 - that fails Fig 3-9 on live Kernel 6.
 */
bool buildDpasGpo(CeApp *a, uint8_t *out, uint8_t *outLen) {
  if (!a || !out || !outLen)
    return false;
  if (!(a->flags & CE_FLAG_HAS_IMK) || !(a->flags & CE_FLAG_HAS_LIVE_AC) ||
      !a->panLen || !a->track2Len) {
    log("ERR DPAS GPO refuse: missing IMK/LIVE_AC/PAN/Track2");
    return false;
  }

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

  uint16_t atc = a->atc;
  uint8_t ac[8];
  if (!compute_ac(a, atc, gPdol, gPdolLen, ac))
    return false;

  /*
   * CID: Book C-6 Table 4-4 Online Processing (ARQC, no CDA) when GPO has no
   * 9F4B. Fig 3-10 step 1 sends TC into CDA checks - without SDAD in GPO,
   * Online ARQC/no-CDA is the conforming column (not a Pin invent).
   */
  uint8_t cid = 0x80;

  uint8_t iad[CE_MAX_IAD];
  uint8_t iadLen = 0;
  /* Fig 3-9: 9F10 mandatory */
  if (!(a->flags & CE_FLAG_HAS_IAD) || !a->iadLen) {
    log("ERR DPAS GPO refuse: missing IAD (9F10)");
    return false;
  }
  iadLen = a->iadLen > CE_MAX_IAD ? CE_MAX_IAD : a->iadLen;
  memcpy(iad, a->iad, iadLen);

  if (iadLen >= 18)
    memcpy(iad + iadLen - 4, ac, 4);

  /* Fig 3-9: 9F71 is mandatory */
  uint8_t cprLen = 0;
  const uint8_t *cpr = objFind(a, 0x9F71, CE_OBJ_GPO, &cprLen);
  if (!cpr || cprLen != 2 || (cpr[0] == 0 && cpr[1] == 0)) {
    log("ERR DPAS GPO refuse: missing/zero CPR (9F71)");
    return false;
  }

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
    /* Table 4-4 Online ARQC/no-CDA: AFL present -> 57/5F34 not present. */
    n = putTlv(inner, sizeof(inner), n, 0x94, afl, aflLen);
  } else {
    /* Fig 3-10 MagStripe (no AFL): 57 + 5F34 + 5F25 + 9F08. */
    n = putTlv(inner, sizeof(inner), n, 0x57, a->track2, a->track2Len);
    {
      uint8_t psn = a->psn;
      n = putTlv(inner, sizeof(inner), n, 0x5F34, &psn, 1);
    }
    /* Fig 3-10: 5F25 + 9F08 from card image (static MagStripe GPO) */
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
    if (!haveEff || !haveAver) {
      log("ERR DPAS GPO refuse: MagStripe needs image 5F25/9F08");
      return false; /* Fig 3-10: refuse MagStripe GPO without image 5F25/9F08 */
    }

    n = putTlv(inner, sizeof(inner), n, 0x5F25, eff, 3);
    n = putTlv(inner, sizeof(inner), n, 0x9F08, aver, 2);
  }

  if (!emitObjs(a, CE_OBJ_GPO, inner, sizeof(inner), &n))
    return false;
  if (n == 0 || n > sizeof(inner))
    return false;
  size_t o = putTlvL(out, CE_MAX_APDU_REC, 0, 0x77, inner, n);
  /* the answer length travels in one byte: 77 TLV + SW must stay <= 255 */
  if (o + 2 > CE_MAX_APDU_REC || o + 2 > UINT8_MAX)
    return false;
  out[o++] = 0x90;
  out[o++] = 0x00;
  *outLen = (uint8_t)o;
  a->atc = (uint16_t)(atc + 1);
  return true;
}

/**
 * @brief True if any AFL-referenced record already contains BER-TLV `want`.
 * Empty AFL -> false (caller may put the tag in GPO).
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
            break;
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
 * @brief Visa qVSDC / UnionPay QuickPass GPO: TTQ select online vs fDDA, live
 * AC.
 *
 * Book C-3 / C-7: empty/00... TTQ -> refuse; TTQ with ODA bits -> fDDA path
 * when profile has ODA AIP/AFL; else online NonODA from image static GPO. C-7
 * Table 4-3 (ARQC without ODA): no AFL in GPO - omit tag 94 for UP. CTQ 9F6C:
 * pass through image; Online PIN bit (CTQ[0].b8) only when TTQ[1].b7
 * CVM-required (0x40) - Book C-3 TTQ layout.
 */
bool buildQvsdcGpo(CeApp *a, uint8_t *out, uint8_t *outLen) {
  if (!a || !out || !outLen)
    return false;
  const uint8_t *ttq = nullptr;
  if (!pdolFindTtq(a, &ttq) || !ttq) {
    log("ERR qVSDC GPO refuse: TTQ (9F66) missing from PDOL data");
    return false;
  }
  bool ttqZero = true;
  for (uint8_t i = 0; i < 4; i++) {
    if (ttq[i]) {
      ttqZero = false;
      break;
    }
  }
  if (ttqZero) {
    log("ERR qVSDC GPO refuse: TTQ is 00...00");
    return false;
  }

  /* C-3 #5.6.1.2 / plastic: fDDA when ODA-for-online (B1b1) is set, or when
   * Offline Data Auth supported (B1b6) on an offline-capable path (online
   * cryptogram required clear). B1b6 alone must not force fDDA for Pin Gen2
   * online flows - NonODA online still wins when ttq[1].b8 is set and B1b1 is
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
    aipV[0] = 0x00;
    aipV[1] = 0x00;
    aflLen = 0;

    for (uint8_t i = 0; i + 3 < a->gpoLen; i++) {
      if (a->gpo[i] == 0x82 && a->gpo[i + 1] == 0x02) {
        aipV[0] = a->gpo[i + 2];
        aipV[1] = a->gpo[i + 3];
        haveAip = true;
        break;
      }
    }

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

    if (!haveAip) {
      log("ERR qVSDC GPO refuse: no AIP in static GPO (NonODA)");
      return false;
    }
    if (!isUnionPayApp(a) && !aflLen) {
      log("ERR qVSDC GPO refuse: no NonODA AFL rows");
      return false;
    }
  }

  uint16_t atc = a->atc;
  uint8_t ac[8];
  if (!compute_ac(a, atc, gPdol, gPdolLen, ac)) {
    log("ERR qVSDC GPO refuse: compute_ac failed");
    return false;
  }

  /*
   * Cryptogram Information Data (9F27):
   * - TTQ byte2 bit8 "Online cryptogram required" -> ARQC (Book C-3)
   * - UnionPay without fDDA -> ARQC (C-7 Table 4-3 ARQC-without-ODA)
   * - else -> TC (0x40) when TTQ allows offline
   */
  uint8_t cid = 0x40;
  if ((ttq[1] & 0x80) || (isUnionPayApp(a) && !odaPath))
    cid = 0x80;
  uint8_t iad[CE_MAX_IAD];
  uint8_t iadLen = 0;
  if ((a->flags & CE_FLAG_HAS_IAD) && a->iadLen) {
    iadLen = a->iadLen > CE_MAX_IAD ? CE_MAX_IAD : a->iadLen;
    memcpy(iad, a->iad, iadLen);
    if (iadLen >= 18)
      memcpy(iad + iadLen - 4, ac, 4);
  } else if (isUnionPayApp(a)) {
    /* 9F10 mandatory */
    log("ERR qVSDC/UP GPO refuse: missing IAD (9F10)");
    return false;
  } else {
    /* 9F10 mandatory in qVSDC GPO */
    log("ERR qVSDC GPO refuse: missing IAD (9F10)");
    return false;
  }

  uint8_t sig[CE_MAX_ICC];
  size_t sigLen = 0;
  if (odaPath) {
    nfcWtx(2);
    if (!(a->flags & CE_FLAG_HAS_ICC)) {
      log("ERR qVSDC GPO refuse: fDDA path needs ICC private key");
      return false;
    }
    const size_t nic = a->iccNLen;
    if (nic < 64) {
      log("ERR qVSDC GPO refuse: ICC modulus too short");
      return false;
    }
    uint8_t idn[8];
    mk_idn(a, atc, idn);
    const uint8_t ldn = 8;
    /* C-7 Table 4-10 / C-3 Annex C: IDN || ATC || CID || AC */
    const uint8_t ldd = (uint8_t)(1 + ldn + 2 + 1 + 8);
    if (nic < (size_t)(ldd + 25))
      return false;
    const size_t pad = nic - ldd - 25;
    uint8_t body[CE_MAX_ICC];
    size_t o = 0;
    /* C-3 #5.6.2.1: Signed Data Format 05=TC, 95=ARQC */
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
      return false;
    uint8_t term[CE_MAX_PDOL + CE_MAX_CARD_AUTH];
    size_t tn = 0;
    if (!buildFddaTermDyn(a, term, sizeof(term), &tn)) {
      log("ERR qVSDC GPO refuse: fDDA terminal dynamic data");
      return false;
    }
    sigLen = sizeof(sig);
    if (!emv_9796_sign(a, body, o, term, tn, sig, &sigLen)) {
      log("ERR qVSDC GPO refuse: fDDA sign failed");
      return false;
    }
  }

  /* C-7 ARQC/AAC without ODA: AFL must not appear (Table 4-3). */
  if (isUnionPayApp(a) && !odaPath)
    aflLen = 0;

  uint8_t inner[CE_MAX_APDU_REC];
  size_t n = 0;
  n = putTlv(inner, sizeof(inner), n, 0x82, aipV, 2);
  if (aflLen)
    n = putTlv(inner, sizeof(inner), n, 0x94, aflBuf, aflLen);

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

    uint8_t ctqOut[2] = {a->ctq[0], a->ctq[1]};
    ctqOut[0] = (uint8_t)(ctqOut[0] & ~0x80);
    if (ttq[1] & 0x40)
      ctqOut[0] = (uint8_t)(ctqOut[0] | 0x80);
    n = putTlv(inner, sizeof(inner), n, 0x9F6C, ctqOut, 2);
  }
  if (a->ffi[0] || a->ffi[1] || a->ffi[2] || a->ffi[3])
    n = putTlv(inner, sizeof(inner), n, 0x9F6E, a->ffi, 4);
  if (!emitObjs(a, CE_OBJ_GPO, inner, sizeof(inner), &n))
    return false;
  if (n > sizeof(inner) || n == 0)
    return false;

  size_t o = putTlvL(out, CE_MAX_APDU_REC, 0, 0x77, inner, n);
  if (o + 2 > CE_MAX_APDU_REC)
    return false;
  out[o++] = 0x90;
  out[o++] = 0x00;
  if (o > 255)
    return false;
  *outLen = (uint8_t)o;
  a->atc = (uint16_t)(atc + 1);
  return true;
}
