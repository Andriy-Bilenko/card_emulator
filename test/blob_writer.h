#pragma once

#include <vector>

#include "test_util.h"

namespace cetest {

struct RecSpec {
  uint8_t sfi = 1, rec = 1;
  Bytes data;
  int lenOverride = -1;
};

struct AppSpec {
  uint8_t flags = 0;
  Bytes aid = H("A0000000041010");
  Bytes fci = H("6F00"
                "9000");
  Bytes gpo = H("7700"
                "9000");
  std::vector<RecSpec> recs;
  Bytes pan = H("5413330089600010");
  uint8_t psn = 1;
  Bytes imk = Bytes(16, 0x11);
  Bytes idn = Bytes(16, 0x22);
  Bytes cdol1 = H("9F02069F37049F4E14");
  Bytes cdol2 = H("8A02");
  Bytes iad = H("0110A04003240000");
  uint16_t atc = 7;
  uint8_t pinTry = 3;
  Bytes iccN, iccD, iccE;
  Bytes track2, pdol, name;
  Bytes ctq = H("3800"), ffi = H("20700000");
  uint8_t cvn = 0x10, dki = 1;
  Bytes aipOda, aflOda, cardAuth;
  Bytes df3f;
  Bytes pcii, mobileCvm;
  struct Obj {
    uint16_t tag = 0;
    uint8_t where = 0;
    Bytes val;
  };
  std::vector<Obj> objs;
  uint8_t rrp = 0;
};

struct BlobSpec {
  uint8_t version = 10;
  uint8_t flags = 0;
  uint32_t magic = CE_PROF_MAGIC;
  Bytes ppse = H("6F00"
                 "9000");
  Bytes pse;
  std::vector<RecSpec> shared;
  std::vector<AppSpec> apps{AppSpec()};
  int numAppsOverride = -1;
  int numSharedOverride = -1;
};

inline void putBlob(Bytes &o, const Bytes &b) {
  o.push_back((uint8_t)b.size());
  o.insert(o.end(), b.begin(), b.end());
}
inline void putRecs(Bytes &o, const std::vector<RecSpec> &rs, int cntOverride) {
  o.push_back((uint8_t)(cntOverride >= 0 ? cntOverride : (int)rs.size()));
  for (const RecSpec &r : rs) {
    o.push_back(r.sfi);
    o.push_back(r.rec);
    uint16_t L = (uint16_t)(r.lenOverride >= 0 ? r.lenOverride : r.data.size());
    o.push_back((uint8_t)(L >> 8));
    o.push_back((uint8_t)(L & 0xFF));
    o.insert(o.end(), r.data.begin(), r.data.end());
  }
}

inline Bytes buildBlob(const BlobSpec &s) {
  Bytes o;
  for (int i = 0; i < 4; i++)
    o.push_back((uint8_t)(s.magic >> (8 * i)));
  o.push_back(s.version);
  o.push_back(s.flags);
  putBlob(o, s.ppse);
  putBlob(o, s.pse);
  putRecs(o, s.shared, s.numSharedOverride);
  o.push_back((uint8_t)(s.numAppsOverride >= 0 ? s.numAppsOverride
                                               : (int)s.apps.size()));
  for (const AppSpec &a : s.apps) {
    o.push_back(a.flags);
    putBlob(o, a.aid);
    putBlob(o, a.fci);
    putBlob(o, a.gpo);
    putRecs(o, a.recs, -1);
    putBlob(o, a.pan);
    o.push_back(a.psn);
    o.insert(o.end(), a.imk.begin(), a.imk.end());
    o.insert(o.end(), a.idn.begin(), a.idn.end());
    putBlob(o, a.cdol1);
    putBlob(o, a.cdol2);
    putBlob(o, a.iad);
    o.push_back((uint8_t)(a.atc >> 8));
    o.push_back((uint8_t)(a.atc & 0xFF));
    o.push_back(a.pinTry);
    putBlob(o, a.iccN);
    putBlob(o, a.iccD);
    putBlob(o, a.iccE);
    if (s.version >= 7) {
      putBlob(o, a.track2);
      putBlob(o, a.pdol);
      putBlob(o, a.name);
      o.insert(o.end(), a.ctq.begin(), a.ctq.end());
      o.insert(o.end(), a.ffi.begin(), a.ffi.end());
      o.push_back(a.cvn);
      o.push_back(a.dki);
      putBlob(o, a.aipOda);
      putBlob(o, a.aflOda);
      putBlob(o, a.cardAuth);
      if (s.version >= 10) {
        o.push_back((uint8_t)a.objs.size());
        for (const AppSpec::Obj &ob : a.objs) {
          o.push_back((uint8_t)(ob.tag >> 8));
          o.push_back((uint8_t)(ob.tag & 0xFF));
          o.push_back(ob.where);
          o.push_back((uint8_t)ob.val.size());
          o.insert(o.end(), ob.val.begin(), ob.val.end());
        }
        o.push_back(a.rrp);
      } else if (s.version >= 8) {
        putBlob(o, a.df3f);
        if (s.version >= 9) {
          putBlob(o, a.pcii);
          putBlob(o, a.mobileCvm);
          o.push_back(a.rrp);
        }
      }
    }
  }
  return o;
}

} // namespace cetest
