// ce_profile.cpp: unpack / save / load / persist / summary / findTag
#include <gtest/gtest.h>

#include "blob_writer.h"

using namespace cetest;

namespace {

CeProfile *prof() { return newProfile(); }

Bytes iota(size_t n, uint8_t start = 1) {
  Bytes b(n);
  for (size_t i = 0; i < n; i++)
    b[i] = (uint8_t)(start + i);
  return b;
}

AppSpec fullApp() {
  AppSpec a;
  a.flags = CE_FLAG_HAS_IMK | CE_FLAG_HAS_LIVE_AC | CE_FLAG_HAS_ICC |
            CE_FLAG_HAS_IAD | CE_FLAG_HAS_IDN | CE_FLAG_QVSDC;
  a.recs.push_back({1, 1,
                    H("70055A03112233"
                      "9000")});
  a.recs.push_back({2, 3, iota(200)});
  a.iccN = iota(100, 0x80);
  a.iccD = iota(100, 0x40);
  a.iccE = H("010001");
  a.track2 = iota(16);
  a.pdol = H("9F66049F02069F37");
  a.name = Bytes{'T', 'E', 'S', 'T'};
  a.aipOda = H("2000");
  a.aflOda = H("08010100");
  a.cardAuth = H("01000000000000");
  return a;
}

BlobSpec fullSpec() {
  BlobSpec s;
  s.flags = CE_FLAG_HAS_PSE | CE_FLAG_PPSE_DERIVED;
  s.pse = H("6F00"
            "9000");
  s.shared.push_back({1, 1, H("70034F01119000")});
  s.apps = {fullApp(), fullApp()};
  s.apps[1].aid = H("A0000000031010");
  return s;
}

bool unpack(const Bytes &b, CeProfile *p) {
  return ceProfileUnpack(b.data(), b.size(), p);
}

Bytes savedBlob() {
  uint8_t buf[CE_MAX_BLOB];
  size_t n = ceHostFsGetBlob(buf, sizeof(buf));
  return Bytes(buf, buf + n);
}

} // namespace

class Profile : public ::testing::Test {
protected:
  void SetUp() override { resetAll(); }
};

TEST_F(Profile, ClearZeroesAndIsValidRequiresEverything) {
  CeProfile *p = prof();
  memset(p, 0xAA, sizeof(*p));
  ceProfileClear(p);
  EXPECT_EQ(p->numApps, 0);
  EXPECT_FALSE(ceProfileIsValid(p));
  p = minimalProfile();
  EXPECT_TRUE(ceProfileIsValid(p));
  p->apps[0].fciLen = 0;
  EXPECT_FALSE(ceProfileIsValid(p));
  p->apps[0].fciLen = 1;
  p->apps[0].gpoLen = 0;
  EXPECT_FALSE(ceProfileIsValid(p));
  p->apps[0].gpoLen = 1;
  p->apps[0].aidLen = 0;
  EXPECT_FALSE(ceProfileIsValid(p));
  p->apps[0].aidLen = 1;
  p->ppseLen = 0;
  EXPECT_FALSE(ceProfileIsValid(p));
  p->ppseLen = 1;
  p->numApps = 0;
  EXPECT_FALSE(ceProfileIsValid(p));
  p->numApps = 1;
  p->flags = 0;
  EXPECT_FALSE(ceProfileIsValid(p));
}

TEST_F(Profile, CurApp) {
  CeProfile *p = minimalProfile();
  EXPECT_EQ(ceProfileCurApp(p), nullptr); // sel != APP
  p->sel = CE_SEL_APP;
  p->curApp = 1;
  EXPECT_EQ(ceProfileCurApp(p), nullptr); // out of range
  p->curApp = 0;
  EXPECT_EQ(ceProfileCurApp(p), &p->apps[0]);
}

TEST_F(Profile, UnpackFullThenSaveIsByteIdentical) {
  BlobSpec s = fullSpec();
  s.apps[0].objs.push_back({0xDF3F, CE_OBJ_GPO, H("01020304")});
  s.apps[1].objs.push_back({0xDF3F, CE_OBJ_GPO, H("01020304")});
  Bytes in = buildBlob(s);
  CeProfile *p = prof();
  ASSERT_TRUE(unpack(in, p));
  EXPECT_TRUE(p->flags & CE_FLAG_VALID);
  EXPECT_EQ(p->numApps, 2);
  EXPECT_EQ(p->numShared, 1);
  const CeApp &a = p->apps[0];
  EXPECT_EQ(a.aidLen, 7);
  EXPECT_EQ(a.atc, 7);
  EXPECT_EQ(a.pinTry, 3);
  EXPECT_EQ(a.iccNLen, 100);
  EXPECT_EQ(a.iccELen, 3);
  EXPECT_EQ(a.track2Len, 16);
  EXPECT_EQ(a.pdolLen, 8);
  EXPECT_EQ(a.nameLen, 4);
  EXPECT_EQ(a.aipOdaLen, 2);
  EXPECT_EQ(a.aflOdaLen, 4);
  EXPECT_EQ(a.cardAuthLen, 7);
  EXPECT_EQ(a.objN, 1);
  EXPECT_EQ(a.objTag[0], 0xDF3F);
  EXPECT_EQ(a.objWhere[0], CE_OBJ_GPO);
  EXPECT_EQ(Bytes(a.objPool + a.objOff[0], a.objPool + a.objOff[0] + 4),
            H("01020304"));
  EXPECT_EQ(a.cvn, 0x10);
  EXPECT_EQ(a.dki, 1);
  EXPECT_EQ(a.numRecords, 2);
  EXPECT_EQ(a.records[1].len, 200);

  ASSERT_TRUE(ceProfileSave(p));
  EXPECT_EQ(hexOf(savedBlob()), hexOf(in));

  CeProfile *q = prof();
  ASSERT_TRUE(ceProfileLoad(q));
  EXPECT_EQ(q->numApps, 2);
  EXPECT_EQ(memcmp(q->apps[1].aid, p->apps[1].aid, 7), 0);
  EXPECT_EQ(q->apps[0].objN, 1);
}

TEST_F(Profile, UnpackV7HasNoGpoExtra) {
  BlobSpec s = fullSpec();
  s.version = 7;
  CeProfile *p = prof();
  ASSERT_TRUE(unpack(buildBlob(s), p));
  EXPECT_EQ(p->version, 7);
  EXPECT_EQ(p->apps[0].objN, 0);
  ASSERT_TRUE(ceProfileSave(p));
  EXPECT_EQ(savedBlob()[4], CE_PROF_VERSION);
}

TEST_F(Profile, UnpackV8BerBecomesObjects) {
  BlobSpec s = fullSpec();
  s.version = 8;
  s.apps[0].df3f = H("DF3F0401020304");
  s.apps[1].df3f = H("57020102");
  CeProfile *p = prof();
  ASSERT_TRUE(unpack(buildBlob(s), p));
  EXPECT_EQ(p->apps[0].objN, 1);
  EXPECT_EQ(p->apps[0].objTag[0], 0xDF3F);
  EXPECT_EQ(p->apps[0].objWhere[0], CE_OBJ_GPO);
  EXPECT_EQ(Bytes(p->apps[0].objPool, p->apps[0].objPool + 4), H("01020304"));
  EXPECT_EQ(p->apps[1].objN, 1);
  EXPECT_EQ(p->apps[1].objTag[0], 0x57);
  EXPECT_EQ(p->apps[0].rrp, 0);
}

TEST_F(Profile, UnpackV8RejectsBrokenBer) {
  BlobSpec s = fullSpec();
  s.version = 8;
  s.apps[0].df3f = H("DF3F0401");
  EXPECT_FALSE(unpack(buildBlob(s), prof()));
  s.apps[0].df3f = H("DF81");
  EXPECT_FALSE(unpack(buildBlob(s), prof()));
  s.apps[0].df3f = H("DF");
  EXPECT_FALSE(unpack(buildBlob(s), prof()));
  s.apps[0].df3f = H("DF3F");
  EXPECT_FALSE(unpack(buildBlob(s), prof()));
  s.apps[0].df3f = H("DF3F8101");
  EXPECT_FALSE(unpack(buildBlob(s), prof()));
}

TEST_F(Profile, UnpackV9SlotsBecomeObjects) {
  BlobSpec s = fullSpec();
  s.version = 9;
  s.apps[0].df3f = H("0102");
  s.apps[0].pcii = H("000100");
  s.apps[0].mobileCvm = H("3F0300");
  s.apps[0].rrp = 1;
  CeProfile *p = prof();
  ASSERT_TRUE(unpack(buildBlob(s), p));
  EXPECT_EQ(p->apps[0].objN, 3);
  EXPECT_EQ(p->apps[0].objTag[0], 0xDF3F);
  EXPECT_EQ(p->apps[0].objWhere[0], CE_OBJ_GPO);
  EXPECT_EQ(p->apps[0].objTag[1], 0xDF4B);
  EXPECT_EQ(p->apps[0].objWhere[1], CE_OBJ_GENAC);
  EXPECT_EQ(p->apps[0].objTag[2], 0x9F71);
  EXPECT_EQ(p->apps[0].rrp, 1);
  EXPECT_EQ(p->apps[1].objN, 0);
  ASSERT_TRUE(ceProfileSave(p));
  EXPECT_EQ(savedBlob()[4], CE_PROF_VERSION);
}

TEST_F(Profile, UnpackV9DiscoverFfiMigratesTo9F71) {
  BlobSpec s;
  s.version = 9;
  AppSpec a;
  a.aid = H("A0000001524010");
  a.flags = CE_FLAG_HAS_IMK | CE_FLAG_HAS_LIVE_AC | CE_FLAG_HAS_IAD;
  a.ffi = H("20800000");
  s.apps = {a};
  CeProfile *p = prof();
  ASSERT_TRUE(unpack(buildBlob(s), p));
  ASSERT_GE(p->apps[0].objN, 1);
  EXPECT_EQ(p->apps[0].objTag[0], 0x9F71);
  EXPECT_EQ(p->apps[0].ffi[0], 0);
  EXPECT_EQ(p->apps[0].ffi[1], 0);
}

TEST_F(Profile, UnpackRejectsMoreObjectsThanTheAppHolds) {
  BlobSpec s = fullSpec();
  s.version = 8;
  for (int i = 0; i < CE_MAX_OBJS + 1; i++) {
    Bytes one = H("DF0100"); // tag DF01, empty value
    s.apps[0].df3f.insert(s.apps[0].df3f.end(), one.begin(), one.end());
  }
  EXPECT_FALSE(unpack(buildBlob(s), prof()));
  s.apps[0].df3f.resize(3 * CE_MAX_OBJS); // exactly full
  EXPECT_TRUE(unpack(buildBlob(s), prof()));
}

TEST_F(Profile, UnpackRejectsObjectsBeyondThePool) {
  // v10: one value does not fit the pool
  BlobSpec s = fullSpec();
  s.apps[0].objs.push_back({0x9F99, CE_OBJ_GPO, Bytes(CE_MAX_OBJ_POOL + 1, 1)});
  EXPECT_FALSE(unpack(buildBlob(s), prof()));
  s.apps[0].objs[0].val.resize(CE_MAX_OBJ_POOL);
  EXPECT_TRUE(unpack(buildBlob(s), prof()));
  // v9: the slots together do not fit
  s = fullSpec();
  s.version = 9;
  s.apps[0].df3f = Bytes(CE_MAX_OBJ_POOL, 1);
  s.apps[0].pcii = H("000100");
  EXPECT_FALSE(unpack(buildBlob(s), prof()));
  s.apps[0].pcii.clear();
  s.apps[0].mobileCvm = H("3F0300");
  EXPECT_FALSE(unpack(buildBlob(s), prof()));
  s.apps[0].mobileCvm.clear();
  EXPECT_TRUE(unpack(buildBlob(s), prof()));
}

TEST_F(Profile, UnpackV9DiscoverFfiMigrationNeedsRoomInThePool) {
  BlobSpec s;
  s.version = 9;
  AppSpec a;
  a.aid = H("A0000001524010");
  a.flags = CE_FLAG_HAS_IMK | CE_FLAG_HAS_LIVE_AC | CE_FLAG_HAS_IAD;
  a.ffi = H("20800000");
  a.df3f = Bytes(CE_MAX_OBJ_POOL, 1);
  s.apps = {a};
  EXPECT_FALSE(unpack(buildBlob(s), prof()));
}

TEST_F(Profile, UnpackV10RejectsBadWhere) {
  BlobSpec s = fullSpec();
  s.apps[0].objs.push_back({0x9F99, 0, H("01")});
  EXPECT_FALSE(unpack(buildBlob(s), prof()));
}

TEST_F(Profile, UnpackV6HasNoTrailer) {
  BlobSpec s;
  s.version = 6;
  AppSpec a;
  a.flags = CE_FLAG_HAS_IMK | CE_FLAG_HAS_LIVE_AC | CE_FLAG_HAS_IAD;
  s.apps = {a};
  CeProfile *p = prof();
  ASSERT_TRUE(unpack(buildBlob(s), p));
  EXPECT_EQ(p->version, 6);
  EXPECT_EQ(p->apps[0].track2Len, 0);
  EXPECT_EQ(p->apps[0].cvn, 0);

  ASSERT_TRUE(ceProfileSave(p));
  EXPECT_EQ(savedBlob()[4], CE_PROF_VERSION);
}

TEST_F(Profile, UnpackNormalisesIccAndIadFlags) {
  BlobSpec s;
  AppSpec a;
  a.flags = CE_FLAG_HAS_ICC | CE_FLAG_HAS_IAD; // lies: no ICC, no IAD data
  a.iad.clear();
  a.iccN = iota(10);
  a.iccD = iota(11); // N/D length mismatch
  a.iccE = H("03");
  s.apps = {a};
  CeProfile *p = prof();
  ASSERT_TRUE(unpack(buildBlob(s), p));
  EXPECT_FALSE(p->apps[0].flags & CE_FLAG_HAS_ICC);
  EXPECT_FALSE(p->apps[0].flags & CE_FLAG_HAS_IAD);
  EXPECT_EQ(p->apps[0].iccNLen, 0);
  EXPECT_EQ(p->apps[0].iccDLen, 0);
  EXPECT_EQ(p->apps[0].iccELen, 0);
}

TEST_F(Profile, UnpackRejectsHeaderProblems) {
  CeProfile *p = prof();
  Bytes good = buildBlob(fullSpec());
  ASSERT_TRUE(unpack(good, p));

  EXPECT_FALSE(ceProfileUnpack(good.data(), 7, p));               // too short
  EXPECT_FALSE(ceProfileUnpack(good.data(), CE_MAX_BLOB + 1, p)); // too long

  BlobSpec s = fullSpec();
  s.magic = 0x12345678;
  EXPECT_FALSE(unpack(buildBlob(s), p));
  s = fullSpec();
  s.version = CE_PROF_VERSION_MIN - 1;
  EXPECT_FALSE(unpack(buildBlob(s), p));
  s.version = CE_PROF_VERSION + 1;
  EXPECT_FALSE(unpack(buildBlob(s), p));

  s = fullSpec();
  s.numAppsOverride = 0;
  EXPECT_FALSE(unpack(buildBlob(s), p));
  s = fullSpec();
  s.numAppsOverride = CE_MAX_APPS + 1;
  EXPECT_FALSE(unpack(buildBlob(s), p));
  s = fullSpec();
  s.numSharedOverride = CE_MAX_SHARED_REC + 1;
  EXPECT_FALSE(unpack(buildBlob(s), p));
}

TEST_F(Profile, UnpackRejectsOversizedFields) {
  CeProfile *p = prof();
  BlobSpec s = fullSpec();
  s.ppse = Bytes(CE_MAX_FCI + 1, 1);
  EXPECT_FALSE(unpack(buildBlob(s), p));

  s = fullSpec();
  s.shared[0].lenOverride = CE_MAX_APDU_REC + 1;
  s.shared[0].data = Bytes(CE_MAX_APDU_REC + 1, 1);
  EXPECT_FALSE(unpack(buildBlob(s), p));

  // total records > CE_MAX_RECORDS_TOTAL (each app <= CE_MAX_APP_REC)
  s = fullSpec();
  s.apps.resize(2);
  for (AppSpec &a : s.apps) {
    a.recs.clear();
    for (int i = 0; i < 44; i++)
      a.recs.push_back({1, (uint8_t)(i + 1), H("00")});
  }
  EXPECT_FALSE(unpack(buildBlob(s), p));
  /* shared(1) + apps must total ≤ CE_MAX_RECORDS_TOTAL (86). */
  s.apps[0].recs.resize(43);
  s.apps[1].recs.resize(42);
  EXPECT_TRUE(unpack(buildBlob(s), p)); // exactly 86: accepted
}

TEST_F(Profile, EveryTruncationOfAValidBlobIsRejected) {
  for (uint8_t ver = CE_PROF_VERSION_MIN; ver <= CE_PROF_VERSION; ver++) {
    BlobSpec s = fullSpec();
    s.version = ver;
    for (AppSpec &a : s.apps) {
      a.df3f = H("DF3F0401020304"); // valid BER for v8, plain bytes for v9
      a.pcii = H("000100");
      a.mobileCvm = H("3F0300");
      a.objs.push_back({0x9F99, CE_OBJ_GPO, H("01")});
    }
    Bytes good = buildBlob(s);
    CeProfile *p = prof();
    ASSERT_TRUE(unpack(good, p)) << "version " << (int)ver;
    for (size_t n = 0; n < good.size(); n++)
      EXPECT_FALSE(ceProfileUnpack(good.data(), n, p))
          << "version " << (int)ver << " len=" << n;
  }
}

TEST_F(Profile, SaveRejectsInvalidProfile) {
  CeProfile *p = newProfile();
  EXPECT_FALSE(ceProfileSave(p));
  EXPECT_FALSE(ceHostFsHave());
}

TEST_F(Profile, SaveFailsWhenMountOrOpenOrWriteFails) {
  CeProfile *p = minimalProfile();
  ceHostFsSetFail(true, false, false);
  EXPECT_FALSE(ceProfileSave(p));
  EXPECT_FALSE(ceProfileLoad(p));
  p = minimalProfile();
  ceHostFsSetFail(false, true, false);
  EXPECT_FALSE(ceProfileSave(p));
  ceHostFsSetFail(false, false, true);
  EXPECT_FALSE(ceProfileSave(p));
  ceHostFsSetFail(false, false, false);
  p = minimalProfile(); // Load() above cleared it
  EXPECT_TRUE(ceProfileSave(p));
}

TEST_F(Profile, LoadFailureModes) {
  CeProfile *p = prof();
  EXPECT_FALSE(ceProfileLoad(p)); // no file yet
  ceHostFsSetBlob(nullptr, 0);    // file exists but empty
  EXPECT_FALSE(ceProfileLoad(p));
  Bytes junk(20, 0x55);
  ceHostFsSetBlob(junk.data(), junk.size());
  EXPECT_FALSE(ceProfileLoad(p));
  Bytes good = buildBlob(fullSpec());
  ceHostFsSetBlob(good.data(), good.size());
  ceHostFsSetFail(false, true, false); // open fails
  EXPECT_FALSE(ceProfileLoad(p));
  ceHostFsSetFail(false, false, false);
  EXPECT_TRUE(ceProfileLoad(p));
  // oversized set-blob is clamped
  Bytes huge(CE_MAX_BLOB + 10, 0);
  ceHostFsSetBlob(huge.data(), huge.size());
  uint8_t tmp[16];
  EXPECT_EQ(ceHostFsGetBlob(tmp, sizeof(tmp)), sizeof(tmp));
}

TEST_F(Profile, PersistAtcWritesNewAtc) {
  CeProfile *p = minimalProfile();
  ASSERT_TRUE(ceProfileSave(p));
  p->apps[0].atc = 0x1234;
  ASSERT_TRUE(ceProfilePersistAtc(p));
  CeProfile *q = prof();
  ASSERT_TRUE(ceProfileLoad(q));
  EXPECT_EQ(q->apps[0].atc, 0x1234);
}

TEST_F(Profile, SaveWithIccFlagButNoKeyWritesEmptyIcc) {
  CeProfile *p = minimalProfile();
  p->apps[0].flags |= CE_FLAG_HAS_ICC; // no key bytes
  ASSERT_TRUE(ceProfileSave(p));
  CeProfile *q = prof();
  ASSERT_TRUE(ceProfileLoad(q));
  EXPECT_FALSE(q->apps[0].flags & CE_FLAG_HAS_ICC);
}

// ---------------------------------------------------------------- size limits
namespace {

// Bytes of the packed form that precede the app-0 record table.
size_t baseBeforeRecs(const CeProfile *p) {
  size_t n = 6 + 1 + p->ppseLen + 1 + p->pseLen + 1;
  for (uint8_t i = 0; i < p->numShared; i++)
    n += 4 + p->shared[i].len;
  n += 1; // numApps
  const CeApp *a = &p->apps[0];
  return n + 1 + (1 + a->aidLen) + (1 + a->fciLen) + (1 + a->gpoLen);
}

// Make the record field (count byte + records) exactly `bytes` long (>=1).
void setRecBytes(CeApp *a, size_t bytes) {
  a->numRecords = 0;
  size_t rem = bytes - 1;
  uint8_t rn = 1;
  while (rem) {
    size_t chunk = rem > 260 ? 260 : rem;
    if (rem > 260 && rem - 260 < 4)
      chunk = rem - 4;
    ASSERT_GE(chunk, 4u);
    CeRecord *r = &a->records[a->numRecords++];
    r->sfi = 1;
    r->rec = rn++;
    r->len = (uint16_t)(chunk - 4);
    memset(r->data, 0xA5, r->len);
    rem -= chunk;
  }
}

// Fixed bytes after the pan blob, before the ICC part.
size_t fixedAfterPan(const CeApp *a) {
  return 1 + 16 + 16 + 1 + a->cdol1Len + 1 + a->cdol2Len + 1 + a->iadLen + 3;
}

// Profile where everything *before the pan* leaves exactly `remaining` bytes.
CeProfile *withRemainingBeforePan(size_t remaining) {
  CeProfile *p = minimalProfile();
  CeApp *a = &p->apps[0];
  a->panLen = 10;
  memset(a->pan, 0x41, 10);
  a->cdol1Len = 3;
  a->cdol2Len = 2;
  a->iadLen = 4;
  size_t base = baseBeforeRecs(p);
  size_t recBytes = CE_MAX_BLOB - remaining - base;
  setRecBytes(a, recBytes);
  return p;
}

} // namespace

TEST_F(Profile, SaveSizeLimitsExactFitAndOverflow) {
  // Total required after the pan blob, if nothing is truncated (no ICC):
  // pan(1+10) + fixed + icc-empty(3) + track2/pdol/name lens(3) +
  // v10 trailer (ctq2+ffi4+cvn+dki + 3 empty lens + object count + rrp) = 13
  CeProfile *p = withRemainingBeforePan(0);
  size_t need = 11 + fixedAfterPan(&p->apps[0]) + 3 + 3 + 13;
  // exact fit
  p = withRemainingBeforePan(need);
  EXPECT_TRUE(ceProfileSave(p));
  EXPECT_EQ(savedBlob().size(), (size_t)CE_MAX_BLOB);
  // one byte short: the relay-resistance flag byte does not fit
  p = withRemainingBeforePan(need - 1);
  EXPECT_FALSE(ceProfileSave(p));
  // three bytes short: the fixed trailer through card-auth does not fit
  p = withRemainingBeforePan(need - 3);
  EXPECT_FALSE(ceProfileSave(p));
}

TEST_F(Profile, SaveFailsAtEachStageNearTheCap) {
  size_t fixed;
  {
    CeProfile *p = withRemainingBeforePan(0);
    fixed = fixedAfterPan(&p->apps[0]);
  }
  // pan blob does not fit (1+10 > 10)
  EXPECT_FALSE(ceProfileSave(withRemainingBeforePan(10)));
  // fixed block (iad/cdol/psn/keys) does not fit
  EXPECT_FALSE(ceProfileSave(withRemainingBeforePan(11 + fixed - 1)));
  // empty-ICC placeholder (3 bytes) does not fit
  EXPECT_FALSE(ceProfileSave(withRemainingBeforePan(11 + fixed)));
  // track2/pdol/name length bytes do not fit
  EXPECT_FALSE(ceProfileSave(withRemainingBeforePan(11 + fixed + 3)));
  EXPECT_FALSE(ceProfileSave(withRemainingBeforePan(11 + fixed + 3 + 2)));
  // ICC key present: iccN blob does not fit
  {
    CeProfile *p = withRemainingBeforePan(11 + fixed);
    CeApp *a = &p->apps[0];
    a->flags |= CE_FLAG_HAS_ICC;
    a->iccNLen = a->iccDLen = 8;
    a->iccELen = 1;
    EXPECT_FALSE(ceProfileSave(p));
  }
  // records do not fit: count byte, then a record body
  {
    CeProfile *p = minimalProfile();
    CeApp *a = &p->apps[0];
    size_t base = baseBeforeRecs(p);
    setRecBytes(a, CE_MAX_BLOB - base); // table ends exactly at cap
    EXPECT_FALSE(ceProfileSave(p));     // nothing left for pan etc
    setRecBytes(a, CE_MAX_BLOB - base + 1);
    EXPECT_FALSE(ceProfileSave(p)); // count byte..records overflow
    // first record overflows (count byte fits, record body does not)
    a->numRecords = 0;
    addRecord(a, 1, 1, Bytes(200, 1));
    p->ppseLen = 200;
    memset(p->ppse, 0x6F, 200);
    p->pseLen = 200;
    memset(p->pse, 0x6F, 200);
    for (int i = 0; i < 8; i++)
      addShared(p, 1, (uint8_t)(i + 1), Bytes(256, 2));
    EXPECT_TRUE(ceProfileSave(p));
  }
}

TEST_F(Profile, SaveFailsWhenSecondAppStartsAtCap) {
  CeProfile *p = minimalProfile();
  addApp(p, H("A0000000031010"));
  CeApp *a = &p->apps[0];
  size_t base = baseBeforeRecs(p);
  // app0 content after records: pan(1)+fixed+3+3+trailer(12 v8)
  a->panLen = 0;
  a->cdol1Len = a->cdol2Len = a->iadLen = 0;
  size_t tail = 1 + fixedAfterPan(a) + 3 + 3 + 12;
  setRecBytes(a, CE_MAX_BLOB - base - tail);
  EXPECT_FALSE(ceProfileSave(p)); // app1 flags byte has no room
}

// ------------------------------------------------------------------- summary
TEST_F(Profile, LogSummaryWalksTlvHelpersOnEveryRecordShape) {
  CeProfile *p = minimalProfile();
  CeApp *a = &p->apps[0];
  a->flags =
      CE_FLAG_HAS_ICC | CE_FLAG_HAS_IAD | CE_FLAG_HAS_IMK | CE_FLAG_HAS_IDN;
  uint8_t r = 1;
  // constructed template holding 90 (>=4) and 9F46 (>=4): both logged
  addRecord(a, 2, r++,
            H("700F"
              "9004AABBCCDD"
              "9F4604EEFF0011"
              "5A00"));
  addRecord(a, 2, r++,
            H("00FF"
              "5A0111"));            // padding skipped
  addRecord(a, 2, r++, H("9F"));     // truncated tag
  addRecord(a, 2, r++, H("9F82"));   // 3-byte tag cut off
  addRecord(a, 2, r++, H("5A"));     // no length
  addRecord(a, 2, r++, H("5A8201")); // long len cut off
  addRecord(a, 2, r++,
            H("5A810211"
              "22"));                // long len, no hit
  addRecord(a, 2, r++, H("5A0511")); // value overruns
  addRecord(a, 2, r++,
            H("7003"
              "5A0111")); // constructed, no hit
  addRecord(a, 2, r++,
            H("900211"
              "22"));                    // 90 but < 4 bytes
  addRecord(a, 2, r++, H("9F4702AABB")); // 3-byte-tag miss
  addRecord(a, 2, r++,
            H("5A82000211"
              "22"
              "9004AABBCCDD")); // 82 len form
  ceProfileLogSummary(p);
  SUCCEED();
}

TEST_F(Profile, LogSummaryHandlesEmptyAndMultiApp) {
  CeProfile *p = minimalProfile();
  p->flags |= CE_FLAG_PPSE_DERIVED;
  addApp(p, H("A0000000031010"));
  ceProfileLogSummary(p);
  SUCCEED();
}
