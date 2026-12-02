// Kernels 4-7: Amex Format-1 GPO, JCB/UP Format-2+GENAC, Discover MSD GPO.
#include <gtest/gtest.h>

#include "test_util.h"

using namespace cetest;

namespace {

Bytes gpoEmpty() { return H("80A8000002830000"); }

Bytes genacArqc(const Bytes &cdol) {
  Bytes c = H("80AE8000");
  c.push_back((uint8_t)cdol.size());
  c.insert(c.end(), cdol.begin(), cdol.end());
  c.push_back(0x00);
  return c;
}

/* P1 = ARQC | CDA (0x90) - Pin Gen2 path when AIP advertises CDA. */
Bytes genacArqcCda(const Bytes &cdol) {
  Bytes c = H("80AE9000");
  c.push_back((uint8_t)cdol.size());
  c.insert(c.end(), cdol.begin(), cdol.end());
  c.push_back(0x00);
  return c;
}

/* Sum of lengths in a CDOL tag list (mirrors ce_emulate cdol1_data_len). */
size_t cdolDataLen(const uint8_t *cdol, uint8_t cdolLen) {
  size_t i = 0, n = 0;
  while (i < cdolLen) {
    uint8_t t = cdol[i++];
    if ((t & 0x1F) == 0x1F) {
      if (i >= cdolLen)
        break;
      i++;
    }
    if (i >= cdolLen)
      break;
    n += cdol[i++];
  }
  return n;
}

Bytes zeroCdolFor(const CeApp &a) {
  size_t n = cdolDataLen(a.cdol1, a.cdol1Len);
  if (n == 0)
    n = 4;
  return Bytes(n, 0);
}

} // namespace

TEST(Kernel4Amex, Format1GpoFromKit) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Amex_XP_EP008", p));
  CeApp *a = &p->apps[0];
  ASSERT_EQ(a->aid[0], 0xA0);
  ASSERT_EQ(a->aid[4], 0x25);
  ASSERT_EQ(a->gpo[0], 0x80) << "Expresspay Format-1";
  /* MagStripe-only AIP 1900 - expected Try Another Interface on C-4 readers */
  EXPECT_EQ(a->gpo[2], 0x19);
  EXPECT_EQ(a->gpo[3], 0x00);

  ASSERT_EQ(apdu(p, selectPpse()).sw(), 0x9000);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  Rapdu g = apdu(p, gpoEmpty());
  ASSERT_EQ(g.sw(), 0x9000);
  EXPECT_EQ(g.v[0], 0x80);
  EXPECT_EQ(g.hex().substr(0, 8), hexOf(Bytes(a->gpo, a->gpo + 4)));
}

TEST(Kernel4Amex, EmvModeAipFromKit) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("GENERATED_Amex_XP_EP001_EMV", p));
  CeApp *a = &p->apps[0];
  ASSERT_EQ(a->gpo[0], 0x80);
  /* Docs AIP: CDA + EMV mode (19 80) */
  EXPECT_EQ(a->gpo[2], 0x19);
  EXPECT_EQ(a->gpo[3], 0x80) << "EMV-mode AIP byte2 b8";
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  Rapdu g = apdu(p, gpoEmpty());
  ASSERT_EQ(g.sw(), 0x9000);
  EXPECT_EQ(g.v[3], 0x80);
}

TEST(Kernel4Amex, ForceAacGenAc) {
  /* Kit stem name may include FORCE_AAC; flag no longer exists - GEN AC follows
   * P1. */
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("COLLIS_Amex_XP_EP008", p));
  CeApp *a = &p->apps[0];
  EXPECT_EQ(a->flags & 0x80, 0); /* app must not carry profile VALID bit */
  ASSERT_TRUE(a->flags & CE_FLAG_HAS_IMK);
  ASSERT_EQ(a->cdol1Len, 3); // 9F37 04 - Amex short CDOL1
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  ASSERT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
  Rapdu r = apdu(p, genacArqc(zeroCdolFor(*a)));
  ASSERT_EQ(r.sw(), 0x9000);
  Bytes cid;
  ASSERT_TRUE(tlvGet(r.v, 0x9F27, &cid));
  EXPECT_EQ(cid, H("80"));
}

TEST(Kernel5Jcb, SelectGpoGenAcFromKit) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("JCB_TCI_TestCard_A", p));
  CeApp *a = &p->apps[0];
  ASSERT_EQ(a->aid[4], 0x65);
  ASSERT_EQ(a->gpo[0], 0x77);
  EXPECT_TRUE(tlvGet(Bytes(a->gpo, a->gpo + a->gpoLen), 0x94));
  EXPECT_FALSE(tlvGet(Bytes(a->gpo, a->gpo + a->gpoLen), 0x57));
  ASSERT_TRUE(a->flags & CE_FLAG_HAS_IMK);
  ASSERT_GT(a->cdol1Len, 0);

  ASSERT_EQ(apdu(p, selectPpse()).sw(), 0x9000);
  EXPECT_TRUE(apdu(p, selectPpse()).has(H("9F2A0105")));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  ASSERT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
  Rapdu r = apdu(p, genacArqc(zeroCdolFor(*a)));
  ASSERT_EQ(r.sw(), 0x9000);
  Bytes cid;
  ASSERT_TRUE(tlvGet(r.v, 0x9F27, &cid));
  EXPECT_EQ(cid, H("80"));

  Bytes cvs;
  ASSERT_TRUE(tlvGet(r.v, 0x9F50, &cvs));
  EXPECT_EQ(cvs, H("00"));
}

TEST(Kernel5Jcb, GenAcUsesImageCardholderVerificationStatus) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("JCB_TCI_TestCard_A", p));
  CeApp *a = &p->apps[0];
  uint8_t sig = 0x10; /* Signature */
  ASSERT_TRUE(ceAppAddObj(a, 0x9F50, CE_OBJ_GENAC, &sig, 1));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  ASSERT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
  Rapdu r = apdu(p, genacArqc(zeroCdolFor(*a)));
  ASSERT_EQ(r.sw(), 0x9000);
  Bytes cvs;
  ASSERT_TRUE(tlvGet(r.v, 0x9F50, &cvs));
  EXPECT_EQ(cvs, H("10"));
  int seen = 0;
  for (size_t i = 0; i + 2 < r.v.size(); i++) {
    if (r.v[i] == 0x9F && r.v[i + 1] == 0x50 && r.v[i + 2] == 0x01)
      seen++;
  }
  EXPECT_EQ(seen, 1);
}

TEST(Kernel5Jcb, GenAcRefusesOversizedVerificationStatus) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("JCB_TCI_TestCard_A", p));
  CeApp *a = &p->apps[0];
  ASSERT_TRUE(ceAppAddObj(a, 0x9F50, CE_OBJ_GENAC, H("1010").data(), 2));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  ASSERT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
  EXPECT_EQ(apdu(p, genacArqc(zeroCdolFor(*a))).sw(), 0x6985);
}

TEST(Kernel6Discover, MsdGpoHasTrack2) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Discover_Card03", p));
  CeApp *a = &p->apps[0];
  ASSERT_EQ(a->aid[4], 0x52);
  ASSERT_EQ(a->gpo[0], 0x77);
  Bytes gpo(a->gpo, a->gpo + a->gpoLen);
  Bytes t2;
  ASSERT_TRUE(tlvGet(gpo, 0x57, &t2));

  EXPECT_FALSE(tlvGet(gpo, 0x9F6B));
  EXPECT_TRUE(tlvGet(gpo, 0x5F25));
  EXPECT_TRUE(tlvGet(gpo, 0x9F08));
  EXPECT_TRUE(tlvGet(gpo, 0x5F34));

  ASSERT_EQ(apdu(p, selectPpse()).sw(), 0x9000);
  EXPECT_TRUE(apdu(p, selectPpse()).has(H("9F2A0106")));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);

  Rapdu g = apdu(p, gpoEmpty());
  ASSERT_EQ(g.sw(), 0x9000);
  EXPECT_EQ(g.v[0], 0x77);
  EXPECT_TRUE(tlvGet(g.v, 0x57));
  EXPECT_FALSE(tlvGet(g.v, 0x9F6B));
  EXPECT_TRUE(tlvGet(g.v, 0x5F25));
  EXPECT_TRUE(tlvGet(g.v, 0x9F08));
  EXPECT_TRUE(tlvGet(g.v, 0x5F34));
  EXPECT_TRUE(tlvGet(g.v, 0x9F36));
  EXPECT_TRUE(tlvGet(g.v, 0x9F10));
  EXPECT_TRUE(tlvGet(g.v, 0x9F27));
  EXPECT_TRUE(tlvGet(g.v, 0x9F71));
  Bytes cid;
  ASSERT_TRUE(tlvGet(g.v, 0x9F27, &cid));
  EXPECT_EQ(cid, H("80"));
}

TEST(Kernel6Discover, EmvGpoHasAflAndMandatoryC6Tags) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Discover_Card25", p));
  CeApp *a = &p->apps[0];
  Bytes staticGpo(a->gpo, a->gpo + a->gpoLen);
  EXPECT_TRUE(tlvGet(staticGpo, 0x94));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  Rapdu g = apdu(p, gpoEmpty());
  ASSERT_EQ(g.sw(), 0x9000);
  EXPECT_TRUE(tlvGet(g.v, 0x82));
  EXPECT_TRUE(tlvGet(g.v, 0x94));
  EXPECT_TRUE(tlvGet(g.v, 0x9F36));
  EXPECT_TRUE(tlvGet(g.v, 0x9F10));
  EXPECT_TRUE(tlvGet(g.v, 0x9F27));
  EXPECT_TRUE(tlvGet(g.v, 0x9F71));
  EXPECT_TRUE(tlvGet(g.v, 0x9F26));
  EXPECT_FALSE(tlvGet(g.v, 0x57));
  EXPECT_FALSE(tlvGet(g.v, 0x5F34));
  EXPECT_FALSE(tlvGet(g.v, 0x9F6B));
  Bytes cid;
  ASSERT_TRUE(tlvGet(g.v, 0x9F27, &cid));
  EXPECT_EQ(cid, H("80"));
}

TEST(Kernel6Discover, UsDebitRid324Kernel6) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Discover_Card06_USDebit", p));
  CeApp *a = &p->apps[0];
  ASSERT_EQ(a->aid[3], 0x03);
  ASSERT_EQ(a->aid[4], 0x24);
  ASSERT_EQ(apdu(p, selectPpse()).sw(), 0x9000);
  EXPECT_TRUE(apdu(p, selectPpse()).has(H("9F2A0106")));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  ASSERT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
}

TEST(Kernel6Discover, LiveGpoRefusesWithoutCpr) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Discover_Card03", p));
  CeApp *a = &p->apps[0];
  bool zeroed = false;
  for (uint8_t i = 0; i < a->objN; i++) {
    if (a->objTag[i] == 0x9F71 && (a->objWhere[i] & CE_OBJ_GPO) &&
        a->objLen[i] == 2) {
      a->objPool[a->objOff[i]] = 0;
      a->objPool[a->objOff[i] + 1] = 0;
      zeroed = true;
    }
  }
  ASSERT_TRUE(zeroed);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  EXPECT_EQ(apdu(p, gpoEmpty()).sw(), 0x6985);
}

TEST(Kernel6Discover, LiveGpoForceAacWithImageCpr) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Discover_Card03", p));
  CeApp *a = &p->apps[0];
  a->flags = (uint8_t)(a->flags & ~CE_FLAG_HAS_IAD);
  a->iadLen = 0;
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  EXPECT_EQ(apdu(p, gpoEmpty()).sw(), 0x6985);
}

TEST(Kernel6Discover, LiveGpoUsesImageIad) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Discover_Card03", p));
  CeApp *a = &p->apps[0];
  a->flags |= CE_FLAG_HAS_IAD;
  a->iadLen = 8;
  memset(a->iad, 0x11, 8);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  Rapdu g = apdu(p, gpoEmpty());
  ASSERT_EQ(g.sw(), 0x9000);
  Bytes iad;
  ASSERT_TRUE(tlvGet(g.v, 0x9F10, &iad));
  EXPECT_EQ(iad.size(), 8u);
  EXPECT_EQ(iad, Bytes(8, 0x11));
  a->iadLen = 18;
  memset(a->iad, 0x22, 18);
  g = apdu(p, gpoEmpty());
  ASSERT_EQ(g.sw(), 0x9000);
  ASSERT_TRUE(tlvGet(g.v, 0x9F10, &iad));
  ASSERT_EQ(iad.size(), 18u);
  EXPECT_EQ(Bytes(iad.begin(), iad.begin() + 14), Bytes(14, 0x22));
  EXPECT_NE(Bytes(iad.end() - 4, iad.end()), Bytes(4, 0x22));
}

TEST(Kernel6Discover, LiveGpoEmitsStorageDataElement) {
  /* Image holds the DF3F value. Live GPO adds the tag. */
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Discover_Card03", p));
  CeApp *a = &p->apps[0];
  Bytes value = H("0102030405060708090A0B0C0D0E0F10"
                  "1112131415161718191A1B1C1D1E1F20"
                  "2122232425262728292A2B2C2D2E2F30"
                  "3132333435363738393A3B3C3D3E3F40"
                  "4142434445464748494A4B4C4D4E4F50"
                  "5152535455565758595A5B5C5D5E5F60"
                  "6162636465666768696A6B6C6D6E6F70"
                  "7172");
  ASSERT_EQ(value.size(), 0x72u);
  ASSERT_LE(value.size(), (size_t)CE_MAX_OBJ_POOL);
  ASSERT_TRUE(
      ceAppAddObj(a, 0xDF3F, CE_OBJ_GPO, value.data(), (uint8_t)value.size()));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  Rapdu g = apdu(p, gpoEmpty());
  ASSERT_EQ(g.sw(), 0x9000);
  Bytes df3f;
  ASSERT_TRUE(tlvGet(g.v, 0xDF3F, &df3f));
  ASSERT_EQ(df3f.size(), 0x72u);
  EXPECT_EQ(df3f.front(), 0x01);
  EXPECT_EQ(df3f.back(), 0x72);
  EXPECT_TRUE(tlvGet(g.v, 0x9F71));
  EXPECT_TRUE(tlvGet(g.v, 0x57));
}

TEST(Kernel6Discover, Test2DciDf3fKindaLiveGpo) {
  /* TEST2 Kind-A from DCI_DF3F_v4: EMV AFL + Storage Data Element value. */
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("DCI_DF3F_v4", p));
  CeApp *a = &p->apps[0];
  EXPECT_EQ(a->objN, 2);
  EXPECT_EQ(a->objTag[0], 0xDF3F);
  EXPECT_EQ(a->objWhere[0], CE_OBJ_GPO);
  EXPECT_EQ(a->objLen[0], 0x72);
  EXPECT_EQ(a->objTag[1], 0x9F71);
  EXPECT_EQ(a->objWhere[1], CE_OBJ_GPO);
  EXPECT_EQ(a->objLen[1], 2);
  EXPECT_EQ(a->objPool[a->objOff[0]], 0x01);
  EXPECT_EQ(a->objPool[a->objOff[0] + 0x71], 0x72);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  Rapdu g = apdu(p, gpoEmpty());
  ASSERT_EQ(g.sw(), 0x9000);
  Bytes df3f;
  ASSERT_TRUE(tlvGet(g.v, 0xDF3F, &df3f));
  ASSERT_EQ(df3f.size(), 0x72u);
  EXPECT_EQ(df3f.front(), 0x01);
  EXPECT_EQ(df3f.back(), 0x72);
  EXPECT_TRUE(tlvGet(g.v, 0x94)); /* EMV AFL path */
  EXPECT_TRUE(tlvGet(g.v, 0x9F26));
  EXPECT_FALSE(tlvGet(g.v, 0x57));
}

TEST(Kernel6Discover, Test2DciNoDf3fKindaLiveGpo) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("DCI_NO_DF3F_v4", p));
  CeApp *a = &p->apps[0];
  EXPECT_EQ(a->objN, 1);
  EXPECT_EQ(a->objTag[0], 0x9F71);
  EXPECT_EQ(a->objWhere[0], CE_OBJ_GPO);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  Rapdu g = apdu(p, gpoEmpty());
  ASSERT_EQ(g.sw(), 0x9000);
  EXPECT_FALSE(tlvGet(g.v, 0xDF3F));
  EXPECT_TRUE(tlvGet(g.v, 0x9F71));
}

TEST(Kernel6Discover, LiveGpoExtrasOverflowRefuses) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Discover_Card03", p));
  CeApp *a = &p->apps[0];
  ASSERT_GT(a->objN, 0);
  ASSERT_LT(a->objN, CE_MAX_OBJS);
  uint8_t i = a->objN;
  a->objWhere[i] = CE_OBJ_GPO;
  a->objTag[i] = 0xDF01;
  a->objOff[i] = 0;
  a->objLen[i] = 255;
  a->objN = (uint8_t)(i + 1);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  EXPECT_EQ(apdu(p, gpoEmpty()).sw(), 0x6985);
}

TEST(Kernel6Discover, LiveGpoAnswerLengthMustFitOneByte) {
  // 77 body + 3 header bytes + SW must stay within 255 bytes
  for (size_t target : {250u, 251u, 256u}) {
    resetAll();
    CeProfile *p = newProfile();
    ASSERT_TRUE(loadKitBlob("Discover_Card03", p));
    CeApp *a = &p->apps[0];
    ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
    Rapdu plain = apdu(p, gpoEmpty());
    ASSERT_EQ(plain.sw(), 0x9000);
    ASSERT_TRUE(padGpoObjects(a, target - gpoBodyLen(plain)));
    Rapdu r = apdu(p, gpoEmpty());
    if (target == 250) {
      ASSERT_EQ(r.sw(), 0x9000);
      EXPECT_EQ(r.v.size(), 255u);
    } else {
      EXPECT_EQ(r.hex(), "6985") << target;
    }
  }
}

TEST(Kernel6Discover, LiveGpoFailsWithoutTrack2) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Discover_Card03", p));
  CeApp *a = &p->apps[0];
  a->track2Len = 0;
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  EXPECT_EQ(apdu(p, gpoEmpty()).sw(), 0x6985);
}

TEST(Kernel6Discover, LiveGpoRefusesWithoutEffOrAppVer) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Discover_Card03", p));
  CeApp *a = &p->apps[0];
  ASSERT_GT(a->track2Len, 0);
  Bytes body = H("82020000");
  body.push_back(0x57);
  body.push_back(a->track2Len);
  body.insert(body.end(), a->track2, a->track2 + a->track2Len);
  body.insert(body.end(), {0x5F, 0x34, 0x01, a->psn});
  Bytes gpo = {0x77, (uint8_t)body.size()};
  gpo.insert(gpo.end(), body.begin(), body.end());
  gpo.insert(gpo.end(), {0x90, 0x00});
  setBlob(a->gpo, &a->gpoLen, gpo);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  EXPECT_EQ(apdu(p, gpoEmpty()).sw(), 0x6985);
}

TEST(Kernel6Discover, LiveGpoRefusesWithoutImk) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("Discover_Card03", p));
  CeApp *a = &p->apps[0];
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  a->flags = (uint8_t)(a->flags & ~CE_FLAG_HAS_IMK);
  EXPECT_EQ(apdu(p, gpoEmpty()).sw(), 0x6985);
}

TEST(Kernel7UnionPay, RefusesGpoWithoutIad) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("UP_QPC01", p));
  CeApp *a = &p->apps[0];
  a->flags = (uint8_t)(a->flags & ~CE_FLAG_HAS_IAD);
  a->iadLen = 0;
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  Rapdu g = apdu(p, H("80A80000238321"
                      "36204000"
                      "000000000100"
                      "000000000000"
                      "0756"
                      "0000000000"
                      "0756"
                      "261122"
                      "00"
                      "AABBCCDD"
                      "00"));
  EXPECT_EQ(g.sw(), 0x6985);
}

TEST(Kernel7UnionPay, SelectGpoCryptoInGpo) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("UP_QPC01", p));
  CeApp *a = &p->apps[0];
  ASSERT_EQ(a->aid[4], 0x33);
  ASSERT_TRUE(a->flags & CE_FLAG_QVSDC);
  ASSERT_TRUE(a->flags & CE_FLAG_HAS_IMK);
  ASSERT_GT(a->track2Len, 0);

  ASSERT_EQ(apdu(p, selectPpse()).sw(), 0x9000);
  EXPECT_TRUE(apdu(p, selectPpse()).has(H("9F2A0107")));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  /* PDOL related (33 B): TTQ|9F02|9F03|9F1A|95|5F2A|9A|9C|9F37 */
  Rapdu g = apdu(p, H("80A80000238321"
                      "36204000"     // 9F66 TTQ
                      "000000000100" // 9F02
                      "000000000000" // 9F03
                      "0756"         // 9F1A
                      "0000000000"   // 95
                      "0756"         // 5F2A
                      "261122"       // 9A
                      "00"           // 9C
                      "AABBCCDD"     // 9F37
                      "00"));
  ASSERT_EQ(g.sw(), 0x9000) << g.hex();
  EXPECT_EQ(g.v[0], 0x77);
  EXPECT_TRUE(tlvGet(g.v, 0x82));
  EXPECT_TRUE(tlvGet(g.v, 0x9F26));
  EXPECT_TRUE(tlvGet(g.v, 0x9F27));
  EXPECT_TRUE(tlvGet(g.v, 0x9F36));
  EXPECT_TRUE(tlvGet(g.v, 0x57));
  EXPECT_FALSE(tlvGet(g.v, 0x94)) << "C-7 Table 4-3 ARQC w/o ODA: no AFL";
  Bytes cid;
  ASSERT_TRUE(tlvGet(g.v, 0x9F27, &cid));

  EXPECT_EQ(cid, H("80"));

  Rapdu r = apdu(p, genacArqc(zeroCdolFor(*a)));
  EXPECT_NE(r.sw(), 0x9000);
}

class KitKernels457 : public ::testing::TestWithParam<const char *> {};

Bytes gpoFromPdol(const CeApp &a) {
  Bytes related;
  size_t i = 0;
  while (i < a.pdolLen) {
    uint16_t tag = a.pdol[i++];
    if ((tag & 0x1F) == 0x1F && i < a.pdolLen)
      tag = (uint16_t)((tag << 8) | a.pdol[i++]);
    if (i >= a.pdolLen)
      break;
    uint8_t ln = a.pdol[i++];
    Bytes v(ln, 0);
    if (tag == 0x9F66 && ln == 4) {
      v[0] = 0x36;
      v[1] = 0x20;
      v[2] = 0x40;
      v[3] = 0x00;
    }
    related.insert(related.end(), v.begin(), v.end());
  }
  if (related.empty())
    return gpoEmpty();
  Bytes c = H("80A80000");
  c.push_back((uint8_t)(related.size() + 2));
  c.push_back(0x83);
  c.push_back((uint8_t)related.size());
  c.insert(c.end(), related.begin(), related.end());
  c.push_back(0x00);
  return c;
}

TEST(Kernel3Visa, CollisCdet04And12GpoRefuseEmptyIad) {
  for (const char *stem : {"COLLIS_Visa_CDET_TestCard_04_multiapp",
                           "COLLIS_Visa_CDET_TestCard_12_TTQ"}) {
    resetAll();
    CeProfile *p = newProfile();
    ASSERT_TRUE(loadKitBlob(stem, p)) << stem;
    for (uint8_t i = 0; i < p->numApps; i++) {
      CeApp *a = &p->apps[i];
      EXPECT_TRUE(a->flags & CE_FLAG_QVSDC) << stem;
      EXPECT_FALSE(a->flags & CE_FLAG_HAS_IAD) << stem;
      ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000) << stem;
      EXPECT_EQ(apdu(p, gpoFromPdol(*a)).sw(), 0x6985) << stem;
    }
  }
}

TEST(Kernel6Discover, CollisCard01MultiGpoRefuseEmptyIad) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("COLLIS_Discover_Card_01_multi", p));
  ASSERT_GE(p->numApps, 1);
  CeApp *a = &p->apps[0];
  EXPECT_FALSE(a->flags & CE_FLAG_HAS_IAD);
  bool haveCpr = false;
  for (uint8_t i = 0; i < a->objN; i++) {
    if (a->objTag[i] == 0x9F71 && (a->objWhere[i] & CE_OBJ_GPO))
      haveCpr = true;
  }
  EXPECT_TRUE(haveCpr);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  EXPECT_EQ(apdu(p, gpoEmpty()).sw(), 0x6985);
}

TEST_P(KitKernels457, PpseAidGpoAndReads) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob(GetParam(), p)) << GetParam();
  CeApp *a = &p->apps[0];
  hostNfcPushCmd(selectPpse());
  hostNfcPushCmd(selectAid(*a));
  hostNfcPushCmd(gpoFromPdol(*a));
  for (uint8_t i = 0; i < a->numRecords; i++) {
    Bytes c = H("00B2");
    c.push_back(a->records[i].rec);
    c.push_back((uint8_t)((a->records[i].sfi << 3) | 4));
    c.push_back(0);
    hostNfcPushCmd(c);
  }
  ASSERT_TRUE(ceEmulateSession(p));
  const auto &s = hostNfcAllRapdus();
  ASSERT_GE(s.size(), 3u);
  EXPECT_EQ(s[0][0], 0x6F);
  EXPECT_EQ(s[2].back(), 0x00) << GetParam();
}

TEST(Kernel2Mastercard, CollisComboCdaGenacRefusesWithoutUsableIcc) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("COLLIS_MC_Combo_01", p));
  ASSERT_GE(p->numApps, 1);
  CeApp *a = &p->apps[0];
  EXPECT_TRUE(a->flags & CE_FLAG_HAS_IMK);
  EXPECT_TRUE(a->flags & CE_FLAG_HAS_IAD);
  EXPECT_FALSE(a->flags & CE_FLAG_HAS_ICC);
  Bytes aip;
  ASSERT_TRUE(tlvGet(Bytes(a->gpo, a->gpo + a->gpoLen), 0x82, &aip));
  EXPECT_EQ(aip, H("1980"));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  ASSERT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
  Bytes cdol = zeroCdolFor(*a);
  EXPECT_EQ(apdu(p, genacArqcCda(cdol)).sw(), 0x6985);
  EXPECT_EQ(apdu(p, genacArqc(cdol)).sw(), 0x9000);
}

TEST(Kernel2Mastercard, GeneratedComboNoCdaGenacOk) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("GENERATED_MC_Combo_multi_noCDA", p));
  ASSERT_GE(p->numApps, 2);
  CeApp *a = &p->apps[0];
  EXPECT_FALSE(a->flags & CE_FLAG_HAS_ICC);
  Bytes aip;
  ASSERT_TRUE(tlvGet(Bytes(a->gpo, a->gpo + a->gpoLen), 0x82, &aip));
  EXPECT_EQ(aip, H("1880"));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  ASSERT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
  EXPECT_EQ(apdu(p, genacArqc(zeroCdolFor(*a))).sw(), 0x9000);
}

TEST(Kernel3Visa, GeneratedCdetWithIadGpoOk) {
  for (const char *stem : {"GENERATED_Visa_CDET_04_multiapp_with_IAD",
                           "GENERATED_Visa_CDET_12_TTQ_with_IAD",
                           "GENERATED_Visa_CDET_07_Electron_with_IAD"}) {
    resetAll();
    CeProfile *p = newProfile();
    ASSERT_TRUE(loadKitBlob(stem, p)) << stem;
    for (uint8_t i = 0; i < p->numApps; i++) {
      CeApp *a = &p->apps[i];
      EXPECT_TRUE(a->flags & CE_FLAG_HAS_IAD) << stem;
      ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000) << stem;
      EXPECT_EQ(apdu(p, gpoFromPdol(*a)).sw(), 0x9000)
          << stem << " app" << int(i);
    }
  }
}

TEST(Kernel6Discover, GeneratedCard01MultiWithIadGpoOk) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("GENERATED_Discover_Card_01_multi_with_IAD", p));
  ASSERT_GE(p->numApps, 1);
  CeApp *a = &p->apps[0];
  EXPECT_TRUE(a->flags & CE_FLAG_HAS_IAD);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  EXPECT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
}

TEST(Kernel4Amex, NegEp001CdaWithoutIccRefuses) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("TEST_Amex_XP_EP001_CDA_no_ICC", p));
  CeApp *a = &p->apps[0];
  EXPECT_FALSE(a->flags & CE_FLAG_HAS_ICC);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  ASSERT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
  Bytes cdol = zeroCdolFor(*a);
  EXPECT_EQ(apdu(p, genacArqcCda(cdol)).sw(), 0x6985);
  EXPECT_EQ(apdu(p, genacArqc(cdol)).sw(), 0x9000);
}

TEST(Kernel5Jcb, NegTciACdaWithoutIccRefuses) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("TEST_JCB_TCI_A_CDA_no_ICC", p));
  CeApp *a = &p->apps[0];
  EXPECT_FALSE(a->flags & CE_FLAG_HAS_ICC);
  Bytes aip;
  ASSERT_TRUE(tlvGet(Bytes(a->gpo, a->gpo + a->gpoLen), 0x82, &aip));
  EXPECT_EQ(aip, H("1980"));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  ASSERT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
  Bytes cdol = zeroCdolFor(*a);
  EXPECT_EQ(apdu(p, genacArqcCda(cdol)).sw(), 0x6985);
  EXPECT_EQ(apdu(p, genacArqc(cdol)).sw(), 0x9000);
}

TEST(Kernel6Discover, NegCard25MissingTrack2OrZeroCprRefuse) {
  for (const char *stem :
       {"TEST_Discover_Card25_no_Track2", "TEST_Discover_Card25_zero_CPR"}) {
    resetAll();
    CeProfile *p = newProfile();
    ASSERT_TRUE(loadKitBlob(stem, p)) << stem;
    CeApp *a = &p->apps[0];
    ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000) << stem;
    EXPECT_EQ(apdu(p, gpoEmpty()).sw(), 0x6985) << stem;
  }
}

TEST(Kernel7UnionPay, NegQpc01EmptyIadGpoRefuse) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("NEG_UP_QPC01_empty_IAD", p));
  CeApp *a = &p->apps[0];
  EXPECT_TRUE(a->flags & CE_FLAG_QVSDC);
  EXPECT_FALSE(a->flags & CE_FLAG_HAS_IAD);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  EXPECT_EQ(apdu(p, gpoFromPdol(*a)).sw(), 0x6985);
}

TEST(Kernel2Mastercard, OnDeviceCvmImageReturnsDf4b) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("GENERATED_MC_MChip_on_device_CVM", p));
  CeApp *a = &p->apps[0];
  Bytes aip;
  ASSERT_TRUE(tlvGet(Bytes(a->gpo, a->gpo + a->gpoLen), 0x82, &aip));
  EXPECT_EQ(aip, H("1A80"));
  EXPECT_EQ(a->objTag[0], 0xDF4B);
  EXPECT_EQ(Bytes(a->objPool + a->objOff[0],
                  a->objPool + a->objOff[0] + a->objLen[0]),
            H("000100"));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  ASSERT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
  Rapdu r = apdu(p, genacArqc(zeroCdolFor(*a)));
  ASSERT_EQ(r.sw(), 0x9000);
  Bytes pcii;
  ASSERT_TRUE(tlvGet(r.v, 0xDF4B, &pcii));
  EXPECT_EQ(pcii, H("000100"));
}

TEST(Kernel2Mastercard, RelayResistanceImageAnswersEa) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("GENERATED_MC_MChip_relay_resistance", p));
  CeApp *a = &p->apps[0];
  EXPECT_EQ(a->rrp, 1);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  EXPECT_EQ(apdu(p, H("80EA000004A1B2C3D400")).hex(),
            "5E4D3C2B0000FFFF80009000");
}

TEST(Kernel2Mastercard, PlainF1DoesNotAnswerRelayResistance) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("GENERATED_MC_CDA_ARQC_online_F1", p));
  CeApp *a = &p->apps[0];
  EXPECT_EQ(a->rrp, 0);
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  EXPECT_EQ(apdu(p, H("80EA000004A1B2C3D400")).hex(), "6D00");
}

TEST(Kernel4Amex, MobileCvmImageReturns9F71) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob("GENERATED_Amex_XP_EP001_mobile_CVM", p));
  CeApp *a = &p->apps[0];
  EXPECT_EQ(Bytes(a->objPool + a->objOff[0],
                  a->objPool + a->objOff[0] + a->objLen[0]),
            H("3F0300"));
  ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
  ASSERT_EQ(apdu(p, gpoEmpty()).sw(), 0x9000);
  Rapdu r = apdu(p, genacArqc(zeroCdolFor(*a)));
  ASSERT_EQ(r.sw(), 0x9000);
  Bytes cvm;
  ASSERT_TRUE(tlvGet(r.v, 0x9F71, &cvm));
  EXPECT_EQ(cvm, H("3F0300"));
}

INSTANTIATE_TEST_SUITE_P(
    K457, KitKernels457,
    ::testing::Values("COLLIS_Amex_XP_EP008", "GENERATED_Amex_XP_EP001_EMV",
                      "GENERATED_Amex_XP_EP001_ARQC_only",
                      "COLLIS_JCB_TCI_TestCard_A", "COLLIS_JCB_TCI_TestCard_C",
                      "GENERATED_JCB_TCI_ARQC_online_OK", "Discover_Card25",
                      "Discover_Card06_USDebit",
                      "GENERATED_Discover_Card26_EMV", "COLLIS_UP_QPC01",
                      "GENERATED_UP_QPC10_multi", "COLLIS_UP_QPC02"));
