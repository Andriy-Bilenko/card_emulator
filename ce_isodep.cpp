/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

#include "ce_isodep.h"

#include <string.h>

#include "ce_profile.h"
#include "log.h"

#ifndef CE_ISODEP_APDU_MAX
#define CE_ISODEP_APDU_MAX 512
#endif

static Adafruit_PN532 *gDev = nullptr;

static uint8_t gOurBlock = 1;
static uint16_t gFsd = 256;
static bool gCidFollow = false;
static uint8_t gCid = 0;
static uint16_t gInfMaxForce = 0;
static bool gAtsDone = false;
static bool gRfDead = false;
static uint8_t gLastTgErr = 0;
static uint8_t gLastTgSt = 0;
static bool gQuietRx = false; // no CDC during RF receive windows
/* Last PCD I-block number seen in this APDU assemble (ISO 14443-4 dup detect)
 */
static uint8_t gLastPcdIBlk = 0xFF;
static bool gHavePcdIBlk = false;

static uint8_t gRxApdu[CE_ISODEP_APDU_MAX];
static uint16_t gRxApduLen = 0;
static bool gHaveRxApdu = false;

static uint16_t fsxiToSize(uint8_t fsxi) {
  static const uint16_t tab[] = {16, 24, 32, 40, 48, 64, 96, 128, 256};
  if (fsxi > 8)
    fsxi = 8;
  return tab[fsxi];
}

static uint16_t effectiveInfMax() {
  if (gInfMaxForce)
    return gInfMaxForce;
  uint16_t overhead = gCidFollow ? 2 : 1;
  uint16_t n = (gFsd > overhead) ? (uint16_t)(gFsd - overhead) : 16;
  if (n > 250)
    n = 250;
  if (n < 16)
    n = 16;
  return n;
}

void ceIsodepAttach(Adafruit_PN532 *dev) { gDev = dev; }
void ceIsodepSetInfMax(uint16_t infMax) { gInfMaxForce = infMax; }
uint16_t ceIsodepInfMax() { return effectiveInfMax(); }
bool ceIsodepRfDead() { return gRfDead; }

void ceIsodepReset() {
  gOurBlock = 1;
  gFsd = 256;
  gCidFollow = false;
  gCid = 0;
  gAtsDone = false;
  gRfDead = false;
  gLastTgErr = 0;
  gLastTgSt = 0;
  gQuietRx = false;
  gRxApduLen = 0;
  gHaveRxApdu = false;
  gLastPcdIBlk = 0xFF;
  gHavePcdIBlk = false;
}

static bool tgHardDead(uint8_t st) {
  uint8_t e = st & 0x3F;
  /* 0x29 initiator released, 0x1D RF protocol/CRC, 0x28/0x2A field/loss */
  return e == 0x1D || e == 0x28 || e == 0x29 || e == 0x2A;
}

static bool rawRecv(uint8_t *buf, uint16_t *len, uint16_t timeoutMs) {
  if (!gDev)
    return false;
  uint16_t cap = *len;
  bool ok = gDev->tgGetInitiatorCommand(buf, len, timeoutMs);
  gLastTgErr = gDev->tgLastErr();
  gLastTgSt = gDev->tgLastStatus();
  if (!ok) {
    if (gLastTgErr == 4 && tgHardDead(gLastTgSt))
      gRfDead = true;
    *len = cap;
    return false;
  }
  return true;
}

static bool rawSend(const uint8_t *buf, uint16_t len) {
  if (!gDev)
    return false;
  bool ok = gDev->tgResponseToInitiator(buf, len);
  gLastTgErr = gDev->tgLastErr();
  gLastTgSt = gDev->tgLastStatus();
  if (!ok) {
    if (!gQuietRx) {
      log("ISODEP TX FAIL len=%u err=%u st=0x%02X", len, gLastTgErr, gLastTgSt);
    }
    if (gLastTgErr == 4 && tgHardDead(gLastTgSt))
      gRfDead = true;
  }
  return ok;
}

static bool sendAts() {
  /*
   * TL=5, T0=FSCI8+TA/TB/TC, TA=106 only,
   * TB: FWI=8, SFGI=0 - POS may send PPSE immediately; we must already be
   * in TgGet (no CDC between ATS and first poll).
   */
  uint8_t frame[] = {0x05, 0x78, 0x80, 0x80, 0x00};
  bool ok = rawSend(frame, sizeof(frame));
  if (ok)
    gAtsDone = true;
  return ok;
}

static bool handleRats(const uint8_t *frame, uint16_t len) {
  if (len < 2 || frame[0] != 0xE0)
    return false;
  uint8_t b = frame[1];
  uint8_t fsdi = (uint8_t)((b >> 4) & 0x0F);
  gCid = (uint8_t)(b & 0x0F);
  gCidFollow = (gCid != 0);
  gFsd = fsxiToSize(fsdi);
  gOurBlock = 1;
  /*
   * Always (re)send ATS. If gAtsDone, POS retransmitted RATS -> first ATS
   * was lost on air; ignoring it leaves the POS without a channel.
   */
  return sendAts();
}

static bool isIBlock(uint8_t pcb) { return (pcb & 0xC0) == 0x00; }
static bool isRBlock(uint8_t pcb) { return (pcb & 0xC0) == 0x80; }
static bool isSBlock(uint8_t pcb) { return (pcb & 0xC0) == 0xC0; }
static bool iBlockMi(uint8_t pcb) { return (pcb & 0x18) != 0; }
static uint8_t blockNum(uint8_t pcb) { return (uint8_t)(pcb & 0x01); }
static bool rIsAck(uint8_t pcb) { return (pcb & 0x10) == 0; }

static uint8_t makeIPcb(bool mi, uint8_t blk) {
  uint8_t pcb = (uint8_t)(0x02 | (blk & 1));
  if (mi)
    pcb = (uint8_t)(pcb | 0x10);
  if (gCidFollow)
    pcb = (uint8_t)(pcb | 0x20);
  return pcb;
}

static uint8_t makeRAck(uint8_t blk) {
  uint8_t pcb = (uint8_t)(0xA2 | (blk & 1));
  if (gCidFollow)
    pcb = (uint8_t)(pcb | 0x20);
  return pcb;
}

static uint8_t makeWtxPcb() {
  uint8_t pcb = 0xF2;
  if (gCidFollow)
    pcb = (uint8_t)(pcb | 0x20);
  return pcb;
}

static bool sendRack(uint8_t blk) {
  uint8_t frame[2];
  uint16_t n = 0;
  frame[n++] = makeRAck(blk);
  if (gCidFollow)
    frame[n++] = gCid;
  return rawSend(frame, n);
}

bool ceIsodepWtx(uint8_t power) {
  if (!gDev)
    return false;
  if (power == 0)
    power = 1;
  if (power > 59)
    power = 59;
  uint8_t frame[3];
  uint16_t n = 0;
  frame[n++] = makeWtxPcb();
  if (gCidFollow)
    frame[n++] = gCid;
  frame[n++] = power;
  if (!rawSend(frame, n))
    return false;
  bool prev = gQuietRx;
  gQuietRx = true;
  uint8_t rsp[8];
  uint16_t rl = sizeof(rsp);
  uint32_t t0 = millis();
  while ((uint16_t)(millis() - t0) < 800) {
    if (gRfDead) {
      gQuietRx = prev;
      return false;
    }
    rl = sizeof(rsp);
    if (!rawRecv(rsp, &rl, 400))
      continue;
    if (rl >= 1 && isSBlock(rsp[0]))
      break;
  }
  gQuietRx = prev;
  return true;
}

static bool parsePcdFrame(const uint8_t *frame, uint16_t len, uint8_t *pcb,
                          const uint8_t **inf, uint16_t *infLen, uint8_t *blk) {
  if (len < 1)
    return false;
  uint16_t off = 0;
  *pcb = frame[off++];
  if (gCidFollow) {
    if (off >= len)
      return false;
    off++;
  }
  *blk = blockNum(*pcb);
  *inf = frame + off;
  *infLen = (uint16_t)(len - off);
  return true;
}

static bool appendInf(const uint8_t *inf, uint16_t infLen) {
  if (gRxApduLen + infLen > CE_ISODEP_APDU_MAX)
    return false;
  memcpy(gRxApdu + gRxApduLen, inf, infLen);
  gRxApduLen = (uint16_t)(gRxApduLen + infLen);
  return true;
}

static bool recvApduInner(uint8_t *cmd, uint16_t *cmdLen, uint16_t timeoutMs,
                          const uint8_t *seed, uint16_t seedLen) {
  gRxApduLen = 0;
  gHavePcdIBlk = false;
  gLastPcdIBlk = 0xFF;
  uint32_t start = millis();
  bool haveSeed = seed && seedLen > 0;

  while (haveSeed || (uint16_t)(millis() - start) < timeoutMs) {
    if (gRfDead)
      return false;

    uint8_t frame[262];
    uint16_t flen = 0;
    const uint8_t *fr = frame;

    if (haveSeed) {
      fr = seed;
      flen = seedLen;
      haveSeed = false;
    } else {
      flen = sizeof(frame);
      /* Long single poll, avoid CDC between short failed polls */
      if (!rawRecv(frame, &flen, 1000))
        continue;
    }

    if (flen >= 1 && fr[0] == 0xE0) {
      if (!handleRats(fr, flen))
        return false;
      continue;
    }

    uint8_t pcb, blk;
    const uint8_t *inf;
    uint16_t infLen;
    if (!parsePcdFrame(fr, flen, &pcb, &inf, &infLen, &blk))
      continue;

    if (isSBlock(pcb)) {
      /* ISO 14443-4: S(DESELECT) -> reply S(DESELECT), then release */
      if ((pcb & 0xF7) == 0xC2) {
        uint8_t rsp[2];
        uint16_t rn = 0;
        rsp[rn++] = (uint8_t)(0xC2 | (pcb & 0x08));
        if (pcb & 0x08)
          rsp[rn++] = (infLen ? inf[0] : gCid);
        rawSend(rsp, rn);
        gRfDead = true;
        return false;
      }
      continue;
    }
    if (isRBlock(pcb))
      continue;
    if (!isIBlock(pcb))
      continue;

    /* Duplicate I-block (same block number): do not re-append / re-toggle */
    if (gHavePcdIBlk && blk == gLastPcdIBlk) {
      if (iBlockMi(pcb)) {
        if (!sendRack(blk))
          return false;
      }
      continue;
    }
    gLastPcdIBlk = blk;
    gHavePcdIBlk = true;

    if (!appendInf(inf, infLen))
      return false;
    gOurBlock ^= 1; /* Rule D */

    if (iBlockMi(pcb)) {
      if (!sendRack(blk))
        return false;
      continue;
    }

    uint16_t n = gRxApduLen;
    if (n > *cmdLen)
      n = *cmdLen;
    memcpy(cmd, gRxApdu, n);
    *cmdLen = n;
    gRxApduLen = 0;
    gHavePcdIBlk = false;
    return true;
  }
  return false;
}

bool ceIsodepOnActivated(uint16_t timeoutMs) {
  if (!gDev)
    return false;
  gHaveRxApdu = false;
  gRxApduLen = 0;
  gRfDead = false;
  uint16_t wait = timeoutMs ? timeoutMs : 2500;

  uint8_t pending[250];
  uint16_t plen = sizeof(pending);
  bool havePending = gDev->tgPopPending(pending, &plen) && plen > 0;

  /* Quiet RX: no CDC on RATS->ATS->prefetch path */
  gQuietRx = true;

  bool got = false;
  uint16_t clen = CE_ISODEP_APDU_MAX;

  if (havePending && pending[0] == 0xE0) {
    if (!handleRats(pending, plen)) {
      gQuietRx = false;
      return false; /* silent - re-arm; CDC here causes CRC on next try */
    }
    got = recvApduInner(gRxApdu, &clen, wait, nullptr, 0);
  } else if (havePending) {
    got = recvApduInner(gRxApdu, &clen, wait, pending, plen);
  } else {
    got = recvApduInner(gRxApdu, &clen, wait, nullptr, 0);
  }

  if (got) {
    gRxApduLen = clen;
    gHaveRxApdu = true;
    gQuietRx = false;
    log("ISODEP ATS+prefetch ok INS=%02X len=%u infMax=%u",
        gRxApduLen >= 2 ? gRxApdu[1] : 0, gRxApduLen, effectiveInfMax());
    return true;
  }

  gQuietRx = false;
  return false;
}

bool ceIsodepRecvApdu(uint8_t *cmd, uint16_t *cmdLen, uint16_t timeoutMs) {
  if (!cmd || !cmdLen || *cmdLen == 0)
    return false;
  uint16_t cap = *cmdLen;
  if (gHaveRxApdu) {
    uint16_t n = gRxApduLen;
    if (n > cap)
      n = cap;
    memcpy(cmd, gRxApdu, n);
    *cmdLen = n;
    gHaveRxApdu = false;
    gRxApduLen = 0;
    return n > 0;
  }
  if (gRfDead) {
    *cmdLen = 0;
    return false;
  }
  *cmdLen = cap;
  uint16_t wait = timeoutMs ? timeoutMs : 5000;
  gQuietRx = true;
  bool ok = recvApduInner(cmd, cmdLen, wait, nullptr, 0);
  gQuietRx = false;
  if (!ok) {
    *cmdLen = 0;
    return false;
  }
  return true;
}

bool ceIsodepSendApdu(const uint8_t *apdu, size_t apduLen) {
  if (!gDev || !apdu || apduLen == 0 || apduLen > CE_ISODEP_APDU_MAX)
    return false;

  uint16_t infMax = effectiveInfMax();
  size_t off = 0;
  uint8_t chunks = 0;
  uint8_t blk = gOurBlock;

  /* Quiet while chaining - CDC during R(ACK) wait caused CRC (st=0x02) */
  bool prevQ = gQuietRx;
  gQuietRx = true;

  while (off < apduLen) {
    size_t remain = apduLen - off;
    bool last = remain <= infMax;
    size_t n = last ? remain : infMax;

    uint8_t frame[262];
    uint16_t fl = 0;
    frame[fl++] = makeIPcb(!last, blk);
    if (gCidFollow)
      frame[fl++] = gCid;
    memcpy(frame + fl, apdu + off, n);
    fl = (uint16_t)(fl + n);

    bool ok = false;
    for (uint8_t t = 0; t < 3; t++) {
      if (rawSend(frame, fl)) {
        ok = true;
        break;
      }
      if (gRfDead) {
        gQuietRx = prevQ;
        return false;
      }
    }
    if (!ok) {
      gQuietRx = prevQ;
      log("ISODEP TX FAIL off=%u/%u err=%u st=0x%02X", (unsigned)off,
          (unsigned)apduLen, gLastTgErr, gLastTgSt);
      return false;
    }
    chunks++;

    if (!last) {
      bool gotAck = false;
      uint32_t ackStart = millis();
      while ((uint16_t)(millis() - ackStart) < 5000) {
        if (gRfDead) {
          gQuietRx = prevQ;
          return false;
        }
        uint8_t rsp[32];
        uint16_t rl = sizeof(rsp);
        if (!rawRecv(rsp, &rl, 800))
          continue;

        uint8_t pcb, rblk;
        const uint8_t *inf;
        uint16_t infLen;
        if (!parsePcdFrame(rsp, rl, &pcb, &inf, &infLen, &rblk))
          continue;
        if (isSBlock(pcb) || !isRBlock(pcb))
          continue;
        if (rblk == blk) {
          rawSend(frame, fl); /* Rule 11 */
          continue;
        }
        if (rIsAck(pcb)) {
          blk ^= 1; /* Rule E */
          gotAck = true;
          break;
        }
      }
      if (!gotAck) {
        gQuietRx = prevQ;
        log("ISODEP TX ACK timeout off=%u err=%u st=0x%02X", (unsigned)off,
            gLastTgErr, gLastTgSt);
        return false;
      }
    }
    off += n;
  }
  gOurBlock = blk;
  gQuietRx = prevQ;

  if (chunks > 1) {
    log("ISODEP TX chained len=%u chunks=%u infMax=%u", (unsigned)apduLen,
        chunks, infMax);
  }
  return true;
}
