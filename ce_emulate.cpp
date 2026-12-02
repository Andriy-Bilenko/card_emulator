/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

#include "ce_emulate.h"

#include <string.h>

#include "ce_emulate_internal.h"
#include "ce_icc.h"
#include "ce_mode.h"
#include "log.h"
#ifdef CE_HOST_TEST
#include "nfc_stub.h"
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

uint8_t gPdol[64];
uint8_t gPdolLen = 0;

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
 * @param kind EVT_RX / EVT_TX / EVT_NOTE / ...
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
 * sending it through nfcSetData(). NULL = normal (session) path */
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
bool gOmitIad = false;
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
 * @brief Handle INTERNAL AUTHENTICATE (DDA): sign challenge -> 9F4B + 9000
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

  uint16_t atc = a->atc; // image ATC as-is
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
 * @brief Dispatch one C-APDU (SELECT / GPO / READ / GET DATA / GEN AC / ...)
 *
 * @param p      loaded card profile
 * @param cmd    C-APDU bytes
 * @param cmdLen length of cmd
 * @return false only if RF reply failed (caller ends the session)
 */
static bool handleApdu(CeProfile *p, const uint8_t *cmd, uint8_t cmdLen) {
  if (cmdLen < 4)
    return reply(SW_6700, sizeof(SW_6700));
  /* Book 3 Table 4: Class not supported -> 6E00 (firmware + host). */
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
      /* Partial select (ASI): terminal AID is a prefix of card AID -
       * common for Amex A00000002501 -> ...010403 on stock Pin lists. */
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
     * Empty/missing PDOL -> length 0 (do NOT hash the 83 00 wrapper). */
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
      log("ERR GPO no app selected -> 6A82");
      tx = SW_6A82;
      txLen = sizeof(SW_6A82);
      ok = reply(tx, txLen);
    } else if (isDpasApp(a) && a->gpoLen >= 4 && a->gpo[0] == 0x77) {
      /* always live GPO (static 82|94 alone -> Try Another card) */
      ok = buildDpasGpo(a, localBuf, &localLen);
      tx = localBuf;
      txLen = localLen;
      if (!ok) {
        log("ERR DPAS GPO build failed (missing keys/IAD/tags) -> 6985");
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
        log("ERR qVSDC/UP GPO build failed (TTQ/IAD/keys/ODA) -> 6985");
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
      /* Image must include 9000 */
      if (rl >= 2 && rd[rl - 2] == 0x90 && rd[rl - 1] == 0x00) {
        tx = rd;
        txLen = rl;
      } else {
        tx = rd;
        txLen = rl;
      }
      ok = reply(tx, txLen);
    } else {
      log("ERR READ RECORD missing SFI=%u rec=%u -> 6A83", (unsigned)sfi,
          (unsigned)p1);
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
      localBuf[3] = a->pinTry;
      localBuf[4] = 0x90;
      localBuf[5] = 0x00;
      localLen = 6;
      tx = localBuf;
      txLen = localLen;
      ok = reply(tx, txLen);
    } else {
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
        log("ERR GET DATA tag not on card -> 6A88");
        tx = SW_6A88;
        txLen = sizeof(SW_6A88);
        ok = reply(tx, txLen);
      }
    }
  } else if (ins == 0x2A) {
    CeApp *a = ceProfileCurApp(p);
    if (!a) {
      log("ERR CCC no app selected -> 6A82");
      tx = SW_6A82;
      txLen = sizeof(SW_6A82);
    } else {
      log("ERR CCC/CVC3 Kind-A OOS (no MasterKeyCVC3) -> 6985");
      tx = SW_6985;
      txLen = sizeof(SW_6985);
    }
    ok = reply(tx, txLen);
  } else if (ins == 0xEA) {
    CeApp *a = ceProfileCurApp(p);
    if (!a || !a->rrp) {
      log("ERR RRP not supported on this app -> 6D00");
      tx = SW_6D00;
      txLen = sizeof(SW_6D00);
      ok = reply(tx, txLen);
    } else if (cmdLen < 9 || cmd[4] != 4) {
      log("ERR RRP bad Lc (need 4 entropy bytes) -> 6700");
      tx = SW_6700;
      txLen = sizeof(SW_6700);
      ok = reply(tx, txLen);
    } else {
      const uint8_t *ent = cmd + 5;
      localBuf[0] = (uint8_t)(ent[0] ^ 0xFF);
      localBuf[1] = (uint8_t)(ent[1] ^ 0xFF);
      localBuf[2] = (uint8_t)(ent[2] ^ 0xFF);
      localBuf[3] = (uint8_t)(ent[3] ^ 0xFF);
      localBuf[4] = 0x00; // placeholder min - not measured RF
      localBuf[5] = 0x00;
      localBuf[6] = 0xFF; // placeholder max
      localBuf[7] = 0xFF;
      localBuf[8] = 0x80; // placeholder estimate
      localBuf[9] = 0x00;
      localBuf[10] = 0x90;
      localBuf[11] = 0x00;
      log("WARN RRP reply uses placeholder timing (not measured RF)");
      tx = localBuf;
      txLen = 12;
      ok = reply(tx, txLen);
    }
  } else if (ins == 0xAE) {
    CeApp *a = ceProfileCurApp(p);
    note = 6;
    if (!a) {
      log("ERR GEN AC no app selected -> 6A82");
      tx = SW_6A82;
      txLen = sizeof(SW_6A82);
      ok = reply(tx, txLen);
    } else if (a->flags & CE_FLAG_QVSDC) {
      /* Plastic qVSDC: no CDOL1 / no GEN AC */
      log("ERR GEN AC refused on qVSDC/UP app -> 6985");
      tx = SW_6985;
      txLen = sizeof(SW_6985);
      ok = reply(tx, txLen);
    } else if (!buildGenAc(a, cmd, cmdLen, localBuf, &localLen, &genLive,
                           &genCda, &genAtc)) {
      log("ERR GEN AC build failed (CDOL/keys/CDA/overflow) -> 6985");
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
    /* Book 3: EXTERNAL AUTHENTICATE / GET CHALLENGE - contact/script path
     * CTLS Kind-A kit does not implement -> 6D00 */
    tx = SW_6D00;
    txLen = sizeof(SW_6D00);
    ok = reply(tx, txLen);
  } else {
    /* INS not supported by this application */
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
      log("ISODEP RF released - end session (re-AsTarget next)");
      break;
    }
    bool got = nfcGetData(cmd, &cmdLen);
    if (!got || cmdLen == 0) {
      if (nfcRfDead()) {
        log("ISODEP RF released - end session (re-AsTarget next)");
        break;
      }
      emptyStreak++;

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
