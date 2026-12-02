/*
 * Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
 * All rights reserved.
 */

// TLV / record helpers shared by the GPO and GENERATE AC builders.

#include "ce_emulate_internal.h"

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
bool findRecord(const CeRecord *recs, uint8_t n, uint8_t sfi, uint8_t rec,
                const uint8_t **data, uint16_t *len) {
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
size_t putTlv(uint8_t *dst, size_t cap, size_t o, uint16_t tag,
              const uint8_t *val, uint8_t vlen) {
  if (tag > 0xFF) {
    if (o + 2 + 1 + vlen > cap)
      return cap + 1;
    dst[o++] = (uint8_t)(tag >> 8);
    dst[o++] = (uint8_t)(tag & 0xFF);
  } else {
    if (o + 1 + 1 + vlen > cap)
      return cap + 1;
    dst[o++] = (uint8_t)tag;
  }
  dst[o++] = vlen;
  memcpy(dst + o, val, vlen);
  return o + vlen;
}

/** BER-TLV with long-form length (needed for 9F4B / outer 77 > 127) */
size_t putTlvL(uint8_t *dst, size_t cap, size_t o, uint16_t tag,
               const uint8_t *val, size_t vlen) {
  size_t th = (tag > 0xFF) ? 2 : 1;
  size_t lh = (vlen < 0x80) ? 1 : 2;
  if (o + th + lh + vlen > cap)
    return cap + 1;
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

/* First image value with this tag on this answer, or null */
const uint8_t *objFind(const CeApp *a, uint16_t tag, uint8_t where,
                       uint8_t *lenOut) {
  for (uint8_t i = 0; i < a->objN; i++) {
    if (a->objTag[i] != tag || (a->objWhere[i] & where) == 0)
      continue;
    *lenOut = a->objLen[i];
    return a->objPool + a->objOff[i];
  }
  return nullptr;
}

/* True when `buf` (a list of TLV values, not wrapped) already contains `tag` */
static bool tagAlready(const uint8_t *buf, size_t n, uint16_t tag) {
  size_t i = 0;
  while (i < n) {
    size_t tl = 1;
    uint16_t t = buf[i];
    if ((buf[i] & 0x1F) == 0x1F) {
      if (i + 1 >= n)
        return false;
      t = (uint16_t)((buf[i] << 8) | buf[i + 1]);
      tl = 2;
    }
    if (i + tl >= n)
      return false;
    uint8_t lb = buf[i + tl];
    size_t vl, ll;
    if (lb < 0x80) {
      vl = lb;
      ll = 1;
    } else if (lb == 0x81 && i + tl + 1 < n) {
      vl = buf[i + tl + 1];
      ll = 2;
    } else {
      return false;
    }
    if (t == tag)
      return true;
    if (i + tl + ll + vl > n)
      return false;
    i += tl + ll + vl;
  }
  return false;
}

/* Copy image objects into a live response. Tag and value come from the profile.
 * A tag the builder already wrote stays where the builder put it */
bool emitObjs(const CeApp *a, uint8_t where, uint8_t *buf, size_t cap,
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
    if (n > cap)
      return false;
  }
  *nIO = n;
  return true;
}
