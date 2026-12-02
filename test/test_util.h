#pragma once

#include <stdint.h>
#include <string.h>

#include <algorithm>
#include <string>
#include <vector>

#include "ce_emulate.h"
#include "ce_profile.h"
#include "host_hooks.h"
#include "nfc_stub.h"

namespace cetest {

using Bytes = std::vector<uint8_t>;

inline Bytes H(const std::string &hex) {
  Bytes out;
  int hi = -1;
  for (char c : hex) {
    int v;
    if (c >= '0' && c <= '9')
      v = c - '0';
    else if (c >= 'a' && c <= 'f')
      v = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F')
      v = c - 'A' + 10;
    else
      continue;
    if (hi < 0)
      hi = v;
    else {
      out.push_back((uint8_t)((hi << 4) | v));
      hi = -1;
    }
  }
  return out;
}

inline std::string hexOf(const Bytes &b) {
  static const char *d = "0123456789ABCDEF";
  std::string s;
  for (uint8_t x : b) {
    s += d[x >> 4];
    s += d[x & 15];
  }
  return s;
}

inline Bytes cat(std::initializer_list<Bytes> parts) {
  Bytes o;
  for (const Bytes &p : parts)
    o.insert(o.end(), p.begin(), p.end());
  return o;
}

struct Rapdu {
  bool ok = false;
  Bytes v;
  std::string hex() const { return hexOf(v); }
  uint16_t sw() const {
    return v.size() >= 2 ? (uint16_t)((v[v.size() - 2] << 8) | v.back()) : 0;
  }
  bool has(const Bytes &needle) const {
    return std::search(v.begin(), v.end(), needle.begin(), needle.end()) !=
           v.end();
  }
};

/* Look up one tag in the body of a 77/70/6F-wrapped R-APDU (SW stripped). */
inline bool tlvGet(const Bytes &rapdu, uint16_t tag, Bytes *val = nullptr) {
  if (rapdu.size() < 4)
    return false;
  size_t i = 0, end = rapdu.size() - 2;
  // skip the outer template header (77 / 70 / 6F, short or 81 length)
  if (rapdu[0] == 0x77 || rapdu[0] == 0x70 || rapdu[0] == 0x6F) {
    i = (rapdu[1] == 0x81) ? 3 : 2;
  }
  while (i < end) {
    uint16_t t = rapdu[i++];
    if ((t & 0x1F) == 0x1F) {
      if (i >= end)
        return false;
      t = (uint16_t)((t << 8) | rapdu[i++]);
    }
    if (i >= end)
      return false;
    size_t l = rapdu[i++];
    if (l == 0x81) {
      if (i >= end)
        return false;
      l = rapdu[i++];
    }
    if (i + l > end)
      return false;
    if (t == tag) {
      if (val)
        val->assign(rapdu.begin() + i, rapdu.begin() + i + l);
      return true;
    }
    i += l;
  }
  return false;
}

inline void resetAll() {
  ceEmulateHostResetState();
  hostNfcReset();
  ceHostFsReset();
  hostSetMillis(0);
}

inline CeProfile *newProfile() {
  static CeProfile p;
  ceProfileClear(&p);
  return &p;
}

inline Rapdu apdu(CeProfile *p, const Bytes &cmd, size_t cap = 255) {
  Rapdu r;
  uint8_t out[300];
  uint8_t n = 0;
  if (cap > 255)
    cap = 255;
  r.ok = ceEmulateHandleApdu(p, cmd.data(), (uint8_t)cmd.size(), out,
                             (uint8_t)cap, &n);
  r.v.assign(out, out + n);
  return r;
}

inline Bytes selectPpse() {
  return cat({H("00A404000E"),
              Bytes{'2', 'P', 'A', 'Y', '.', 'S', 'Y', 'S', '.', 'D', 'D', 'F',
                    '0', '1'},
              H("00")});
}
inline Bytes selectPse() {
  return cat({H("00A404000E"),
              Bytes{'1', 'P', 'A', 'Y', '.', 'S', 'Y', 'S', '.', 'D', 'D', 'F',
                    '0', '1'},
              H("00")});
}
inline Bytes selectAidBytes(const Bytes &aid) {
  Bytes c = H("00A40400");
  c.push_back((uint8_t)aid.size());
  c.insert(c.end(), aid.begin(), aid.end());
  c.push_back(0);
  return c;
}
inline Bytes selectAid(const CeApp &a) {
  return selectAidBytes(Bytes(a.aid, a.aid + a.aidLen));
}

inline void setBlob(uint8_t *dst, uint8_t *len, const Bytes &b) {
  memcpy(dst, b.data(), b.size());
  *len = (uint8_t)b.size();
}

inline CeRecord *addRecord(CeApp *a, uint8_t sfi, uint8_t rec, const Bytes &d) {
  CeRecord *r = &a->records[a->numRecords++];
  r->sfi = sfi;
  r->rec = rec;
  r->len = (uint16_t)d.size();
  memcpy(r->data, d.data(), d.size());
  return r;
}
inline CeRecord *addShared(CeProfile *p, uint8_t sfi, uint8_t rec,
                           const Bytes &d) {
  CeRecord *r = &p->shared[p->numShared++];
  r->sfi = sfi;
  r->rec = rec;
  r->len = (uint16_t)d.size();
  memcpy(r->data, d.data(), d.size());
  return r;
}

inline CeApp *addApp(CeProfile *p, const Bytes &aid = H("A0000000041010")) {
  CeApp *a = &p->apps[p->numApps++];
  memset(a, 0, sizeof(*a));
  setBlob(a->aid, &a->aidLen, aid);
  setBlob(a->fci, &a->fciLen,
          H("6F0A8407A0000000041010"
            "9000"));
  setBlob(a->gpo, &a->gpoLen,
          H("77061C0008010100"
            "9000"));
  a->atc = 1;
  a->pinTry = 3;
  return a;
}

inline CeProfile *minimalProfile() {
  CeProfile *p = newProfile();
  p->version = CE_PROF_VERSION;
  p->flags = CE_FLAG_VALID;
  setBlob(p->ppse, &p->ppseLen,
          H("6F0C840E325041592E5359532E4444463031"
            "9000"));
  addApp(p);
  return p;
}

/* Deterministic RSA key (nbits) -> N, D, E (E = 010001) in the app. */
void setRsaKey(CeApp *a, size_t nbytes);

/* Public-key recovery of an ICC signature: plain = sig^E mod N. */
bool recoverSig(const CeApp *a, const Bytes &sig, Bytes *plain);

/* SHA-1 helper for SDAD checks. */
Bytes sha1(const Bytes &in);

/* Length of the 77 body in a GPO answer (SW included in `r`). */
inline size_t gpoBodyLen(const Rapdu &r) {
  return r.v.size() - 2 - (r.v[1] == 0x81 ? 3 : 2);
}

/* Fill the free object slots with live-GPO objects (2-byte tags) so the 77
 * body grows by exactly `extra` bytes. */
inline bool padGpoObjects(CeApp *a, size_t extra) {
  const size_t k = CE_MAX_OBJS - a->objN;
  if (!k || extra < 3 * k)
    return false;
  const size_t values = extra - 3 * k;
  for (size_t i = 0; i < k; i++) {
    Bytes v(values / k + (i + 1 == k ? values % k : 0), 0x5A);
    if (!ceAppAddObj(a, (uint16_t)(0xDF01 + i), CE_OBJ_GPO, v.data(),
                     (uint8_t)v.size()))
      return false;
  }
  return true;
}

/* Load a kit blob; returns false (and the test should skip) if missing. */
bool loadKitBlob(const char *name, CeProfile *p);

} // namespace cetest
