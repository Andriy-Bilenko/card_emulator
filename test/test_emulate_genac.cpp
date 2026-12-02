#include <gtest/gtest.h>

#include "test_util.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "ce_crypto.h"
#pragma GCC diagnostic pop

using namespace cetest;

namespace {
const Bytes kCdolData = H("000000001234"
                          "A1B2C3D4"); // 9F02(6) + 9F37(4)
}

class GenAc : public ::testing::Test {
protected:
  CeProfile *p;
  CeApp *a;
  void SetUp() override {
    resetAll();
    p = minimalProfile();
    a = &p->apps[0];
    a->flags |= CE_FLAG_HAS_IMK | CE_FLAG_HAS_LIVE_AC;
    a->panLen = 8;
    memcpy(a->pan, H("5413330089600010").data(), 8);
    a->psn = 1;
    for (int i = 0; i < 16; i++)
      a->imkAc[i] = (uint8_t)(0x10 + 3 * i);
    setBlob(a->cdol1, &a->cdol1Len, H("9F02069F3704"));
    a->atc = 5;
    select();
  }
  void select() { ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000); }
  Rapdu genac(uint8_t p1, const Bytes &data) {
    Bytes c = H("80AE");
    c.push_back(p1);
    c.push_back(0x00);
    c.push_back((uint8_t)data.size());
    c.insert(c.end(), data.begin(), data.end());
    c.push_back(0x00);
    return apdu(p, c);
  }
  Bytes tag(const Rapdu &r, uint16_t t) {
    Bytes v;
    EXPECT_TRUE(tlvGet(r.v, t, &v)) << std::hex << t;
    return v;
  }
  Bytes refAc(uint16_t atc, const Bytes &data) {
    Bytes ac(8);
    EXPECT_TRUE(compute_ac(a, atc, data.data(), data.size(), ac.data()));
    return ac;
  }
};

TEST_F(GenAc, NoApplicationSelected) {
  p->sel = CE_SEL_NONE;
  EXPECT_EQ(genac(0x80, kCdolData).hex(), "6A82");
}

TEST_F(GenAc, ArqcWithoutIadOmitsNineF10AndBumpsAtc) {
  Rapdu r = genac(0x80, kCdolData);
  ASSERT_EQ(r.sw(), 0x9000);
  EXPECT_EQ(tag(r, 0x9F27), H("80"));
  EXPECT_EQ(tag(r, 0x9F36), H("0005"));
  EXPECT_EQ(tag(r, 0x9F26), refAc(5, kCdolData));
  EXPECT_FALSE(tlvGet(r.v, 0x9F10));
  EXPECT_EQ(a->atc, 6);
  // second GEN AC uses the next ATC
  r = genac(0x80, kCdolData);
  EXPECT_EQ(tag(r, 0x9F36), H("0006"));
  EXPECT_EQ(tag(r, 0x9F26), refAc(6, kCdolData));
}

TEST_F(GenAc, AtcZeroIsTreatedAsOne) {
  a->atc = 0;
  Rapdu r = genac(0x80, kCdolData);
  ASSERT_EQ(r.sw(), 0x9000);
  EXPECT_EQ(tag(r, 0x9F36), H("0000"));
  EXPECT_EQ(a->atc, 1); // bumped after successful GEN AC
}

TEST_F(GenAc, CidFollowsP1AcType) {
  EXPECT_EQ(tag(genac(0x00, kCdolData), 0x9F27), H("00"));
  EXPECT_EQ(tag(genac(0x40, kCdolData), 0x9F27), H("40"));
  EXPECT_EQ(tag(genac(0x80, kCdolData), 0x9F27), H("80"));
  EXPECT_EQ(genac(0xC0, kCdolData).hex(), "6985");
}

TEST_F(GenAc, ProfileIadIsEmitted) {
  a->flags |= CE_FLAG_HAS_IAD;
  setBlob(a->iad, &a->iadLen, H("0110A04003240000"));
  Rapdu r = genac(0x80, kCdolData);
  EXPECT_EQ(tag(r, 0x9F10), H("0110A04003240000"));
}

TEST_F(GenAc, ArqcWithCdaHonoursP1) {
  setRsaKey(a, 128);
  Rapdu r = genac(0x90, kCdolData); // ARQC + CDA requested
  ASSERT_EQ(r.sw(), 0x9000);
  EXPECT_EQ(tag(r, 0x9F27), H("80"));
  EXPECT_TRUE(tlvGet(r.v, 0x9F4B));
  EXPECT_FALSE(tlvGet(r.v, 0x9F26)); // AC inside SDAD when CDA
}

TEST_F(GenAc, CdaSignatureThatDoesNotFitTheAnswerRefuses) {
  setRsaKey(a, 240);
  EXPECT_EQ(genac(0x90, kCdolData).hex(), "6985");
}

TEST_F(GenAc, ObjectsThatDoNotFitTheClearTextRefuse) {
  Bytes big(90, 0x5A);
  ASSERT_TRUE(ceAppAddObj(a, 0xDF01, CE_OBJ_GENAC, big.data(), 90));
  EXPECT_EQ(genac(0x80, kCdolData).hex(), "6985");
}

TEST_F(GenAc, RejectsBadRequests) {
  EXPECT_EQ(apdu(p, H("80AE8000")).hex(), "6985");     // no Lc/data
  EXPECT_EQ(apdu(p, H("80AE800000")).hex(), "6985");   // Lc = 0
  EXPECT_EQ(genac(0x80, H("00000000")).hex(), "6985"); // shorter than CDOL1
  Bytes cmd = H("80AE80000A0102"); // Lc says 10, frame has 2
  EXPECT_EQ(apdu(p, cmd).hex(), "6985");
  a->flags &= ~CE_FLAG_HAS_IMK;
  EXPECT_EQ(genac(0x80, kCdolData).hex(), "6985");
  a->flags |= CE_FLAG_HAS_IMK;
  a->flags &= ~CE_FLAG_HAS_LIVE_AC;
  EXPECT_EQ(genac(0x80, kCdolData).hex(), "6985");
  a->flags |= CE_FLAG_HAS_LIVE_AC;
  a->panLen = 0;
  EXPECT_EQ(genac(0x80, kCdolData).hex(), "6985");
}

TEST_F(GenAc, QvsdcAppHasNoGenAc) {
  a->flags |= CE_FLAG_QVSDC;
  EXPECT_EQ(genac(0x80, kCdolData).hex(), "6985");
}

TEST_F(GenAc, EmptyCdolUsesWholeCommandDataUntilMacBufferLimit) {
  a->cdol1Len = 0;
  Bytes data(100, 0x33);
  Rapdu r = genac(0x80, data);
  ASSERT_EQ(r.sw(), 0x9000);
  EXPECT_EQ(tag(r, 0x9F26), refAc(5, data));
  // > 248 bytes cannot be MACed
  Bytes c = H("80AE8000FA");
  c.insert(c.end(), 250, 0x33); // 255-byte frame, Lc = 250
  EXPECT_EQ(apdu(p, c).hex(), "6985");
}

// ----------------------------------------------------------------------- CDA
TEST_F(GenAc, CdaProducesVerifiableSdad) {
  setRsaKey(a, 128);
  a->flags |= CE_FLAG_HAS_IAD;
  setBlob(a->iad, &a->iadLen, H("0110A04003240000"));
  // PDOL related data from GPO (tag 83) is part of the TDH
  ASSERT_EQ(apdu(p, H("80A80000068304AABBCCDD00")).sw(), 0x9000);
  Rapdu r = genac(0x90, kCdolData);
  ASSERT_EQ(r.sw(), 0x9000);
  EXPECT_EQ(r.v[0], 0x77);
  EXPECT_EQ(r.v[1], 0x81); // outer length > 127
  EXPECT_EQ(tag(r, 0x9F27), H("80"));
  EXPECT_FALSE(tlvGet(r.v, 0x9F26)); // AC travels inside the SDAD
  EXPECT_EQ(tag(r, 0x9F10), H("0110A04003240000"));
  Bytes sig = tag(r, 0x9F4B);
  ASSERT_EQ(sig.size(), 128u);
  Bytes plain;
  ASSERT_TRUE(recoverSig(a, sig, &plain));
  EXPECT_EQ(plain[0], 0x6A);
  EXPECT_EQ(plain[1], 0x05);
  EXPECT_EQ(plain[3], 38);    // LDD
  EXPECT_EQ(plain[13], 0x80); // CID
  EXPECT_EQ(Bytes(plain.begin() + 14, plain.begin() + 22), refAc(5, kCdolData));
  Bytes clear = cat({H("9F270180"), H("9F36020005"),
                     H("9F100801"
                       "10A04003240000")});
  Bytes tdh = sha1(cat({H("AABBCCDD"), kCdolData, clear}));
  EXPECT_EQ(Bytes(plain.begin() + 22, plain.begin() + 42), tdh);
  size_t nic = 128;
  Bytes body(plain.begin() + 1, plain.begin() + nic - 21);
  EXPECT_EQ(Bytes(plain.begin() + nic - 21, plain.begin() + nic - 1),
            sha1(cat({body, H("A1B2C3D4")}))); // UN is the terminal part
  EXPECT_EQ(plain[nic - 1], 0xBC);
}

TEST_F(GenAc, CdaWithShortKeyUsesShortFormLength) {
  setRsaKey(a, 96);
  Rapdu r = genac(0x90, kCdolData);
  ASSERT_EQ(r.sw(), 0x9000);
  Bytes sig = tag(r, 0x9F4B);
  EXPECT_EQ(sig.size(), 96u);
  // 9F4B 60 <96 bytes> : single-byte length
  EXPECT_TRUE(r.has(cat({H("9F4B60"), sig})));
}

TEST_F(GenAc, CdaWithoutIccKeyOrWithBrokenKeyFails) {
  EXPECT_EQ(genac(0x90, kCdolData).hex(), "6985"); // no ICC at all
  setRsaKey(a, 128);
  a->iccNLen = a->iccDLen = 40; // flagged but unusable
  EXPECT_EQ(genac(0x90, kCdolData).hex(), "6985");
}

TEST_F(GenAc, CdaResponseDoesNotFitInternalBuffer) {
  setRsaKey(a, 256); // SDAD alone overflows the 240 byte body
  EXPECT_EQ(genac(0x90, kCdolData).hex(), "6985");
}

TEST_F(GenAc, CdaPlusLongIadOverflowsBody) {
  setRsaKey(a, 192);
  a->flags |= CE_FLAG_HAS_IAD;
  a->iadLen = 48;
  memset(a->iad, 0x77, 48);
  EXPECT_EQ(genac(0x90, kCdolData).hex(), "6985");
  a->iadLen = 18; // same key, shorter IAD fits
  EXPECT_EQ(genac(0x90, kCdolData).sw(), 0x9000);
}

TEST_F(GenAc, CdaBitWithoutIccKeyFlagFails) {
  a->flags &= ~CE_FLAG_HAS_ICC;
  EXPECT_EQ(genac(0x90, kCdolData).hex(), "6985");
}

// -------------------------------------------------------------- CID / IAD from
class CidIadPolicy : public GenAc {
protected:
  void SetUp() override { GenAc::SetUp(); }
  std::string iad(const Rapdu &r) { return hexOf(tag(r, 0x9F10)); }
};

TEST_F(CidIadPolicy, AacTcArqcPolicies) {
  Bytes zero = H("000000000000"
                 "A1B2C3D4");
  Bytes nz = H("000000001234"
               "A1B2C3D4");
  Rapdu r = genac(0x00, nz);
  EXPECT_EQ(tag(r, 0x9F27), H("00")); // P1 AAC
  EXPECT_FALSE(tlvGet(r.v, 0x9F10));
  r = genac(0x40, zero);
  EXPECT_EQ(tag(r, 0x9F27), H("40")); // P1 TC
  EXPECT_FALSE(tlvGet(r.v, 0x9F10));
  r = genac(0x40, nz);
  EXPECT_EQ(tag(r, 0x9F27), H("40")); // amount no longer overrides CID
  r = genac(0x80, nz);
  EXPECT_EQ(tag(r, 0x9F27), H("80"));
  EXPECT_FALSE(tlvGet(r.v, 0x9F10));
}

TEST_F(CidIadPolicy, ArqcWithCdaUsesCdaIad) {
  setRsaKey(a, 128);
  ASSERT_TRUE(ceAppAddObj(a, 0xDF4B, CE_OBJ_GENAC, H("000100").data(), 3));
  Rapdu r = genac(0x90, kCdolData);
  ASSERT_EQ(r.sw(), 0x9000);
  EXPECT_FALSE(tlvGet(r.v, 0x9F10));
  EXPECT_TRUE(tlvGet(r.v, 0x9F4B));
  EXPECT_EQ(tag(r, 0xDF4B), H("000100"));
}

TEST_F(CidIadPolicy, AmountDetectionAcrossCdolShapes) {
  Bytes nz = H("000000001234"
               "A1B2C3D4");
  setBlob(a->cdol1, &a->cdol1Len, H("9F37049F0206"));
  Bytes unFirstNz = H("A1B2C3D4"
                      "000000001234");
  Bytes unFirstZero = H("A1B2C3D4"
                        "000000000000");
  EXPECT_EQ(tag(genac(0x40, unFirstNz), 0x9F27), H("40"));
  EXPECT_EQ(tag(genac(0x40, unFirstZero), 0x9F27), H("40"));
  setBlob(a->cdol1, &a->cdol1Len, H("9F02009F3704"));
  EXPECT_EQ(tag(genac(0x40, H("A1B2C3D4")), 0x9F27), H("40"));
  setBlob(a->cdol1, &a->cdol1Len, H("9F1A025F2A029F3704"));
  EXPECT_EQ(tag(genac(0x40, H("000000001234"
                              "AABB")),
                0x9F27),
            H("40"));
  EXPECT_EQ(tag(genac(0x40, H("000000000000"
                              "AABB")),
                0x9F27),
            H("40"));
  setBlob(a->cdol1, &a->cdol1Len, H("9F3704"));
  EXPECT_EQ(tag(genac(0x40, H("A1B2C3D4")), 0x9F27), H("40"));
  setBlob(a->cdol1, &a->cdol1Len, H("9F"));
  EXPECT_EQ(tag(genac(0x40, nz), 0x9F27), H("40"));
  setBlob(a->cdol1, &a->cdol1Len, H("9F02"));
  EXPECT_EQ(tag(genac(0x40, nz), 0x9F27), H("40"));
  EXPECT_EQ(tag(genac(0x40, H("000000000000")), 0x9F27), H("40"));
}

TEST_F(GenAc, ImageObjectsComeFromTheProfile) {
  ASSERT_TRUE(ceAppAddObj(a, 0xDF4B, CE_OBJ_GENAC, H("000100").data(), 3));
  ASSERT_TRUE(ceAppAddObj(a, 0x9F71, CE_OBJ_GENAC, H("3F0300").data(), 3));
  ASSERT_TRUE(ceAppAddObj(a, 0xDF3F, CE_OBJ_GPO, H("01").data(), 1));
  Rapdu r = genac(0x80, kCdolData);
  ASSERT_EQ(r.sw(), 0x9000);
  EXPECT_EQ(tag(r, 0xDF4B), H("000100"));
  EXPECT_EQ(tag(r, 0x9F71), H("3F0300"));
  EXPECT_FALSE(tlvGet(r.v, 0xDF3F));
}
