#include <gtest/gtest.h>

#include "ce_emulate_internal.h"
#include "test_util.h"

using namespace cetest;

namespace {

class Tlv : public ::testing::Test {
protected:
  CeApp app;
  void SetUp() override { memset(&app, 0, sizeof(app)); }
  void addObj(uint16_t tag, uint8_t where, const Bytes &v) {
    ASSERT_TRUE(ceAppAddObj(&app, tag, where, v.data(), (uint8_t)v.size()));
  }
};

} // namespace

TEST_F(Tlv, PutTlvWritesOneAndTwoByteTags) {
  uint8_t buf[16];
  Bytes v = H("AABB");
  size_t n = putTlv(buf, sizeof(buf), 0, 0x5A, v.data(), 2);
  n = putTlv(buf, sizeof(buf), n, 0x9F36, v.data(), 2);
  EXPECT_EQ(Bytes(buf, buf + n), H("5A02AABB9F3602AABB"));
}

TEST_F(Tlv, PutTlvAnswersCapPlusOneAndKeepsDoingSo) {
  uint8_t buf[6];
  Bytes v(8, 1);
  EXPECT_EQ(putTlv(buf, sizeof(buf), 0, 0x9F36, v.data(), 3), 6u); // exact fit
  EXPECT_EQ(putTlv(buf, sizeof(buf), 0, 0x9F36, v.data(), 4), 7u); // cap + 1
  EXPECT_EQ(putTlv(buf, sizeof(buf), 0, 0x5A, v.data(), 4), 6u);   // exact fit
  EXPECT_EQ(putTlv(buf, sizeof(buf), 0, 0x5A, v.data(), 5), 7u);
  EXPECT_EQ(putTlv(buf, sizeof(buf), 7, 0x5A, v.data(), 1), 7u); // stays over
}

TEST_F(Tlv, PutTlvLUsesShortAndLongLengthForms) {
  uint8_t buf[300];
  Bytes shortV(127, 1), longV(128, 2);
  size_t n = putTlvL(buf, sizeof(buf), 0, 0x77, shortV.data(), shortV.size());
  EXPECT_EQ(n, 2u + 127);
  EXPECT_EQ(Bytes(buf, buf + 2), H("777F"));
  n = putTlvL(buf, sizeof(buf), 0, 0x9F4B, longV.data(), longV.size());
  EXPECT_EQ(n, 4u + 128);
  EXPECT_EQ(Bytes(buf, buf + 4), H("9F4B8180"));
}

TEST_F(Tlv, PutTlvLAnswersCapPlusOneWhenHeaderOrValueDoNotFit) {
  uint8_t buf[10];
  Bytes v(8, 1);
  EXPECT_EQ(putTlvL(buf, sizeof(buf), 0, 0x77, v.data(), 8), 10u); // exact
  EXPECT_EQ(putTlvL(buf, sizeof(buf), 0, 0x9F4B, v.data(), 8), 11u);
}

TEST_F(Tlv, ObjFindMatchesTagAndAnswer) {
  addObj(0x9F71, CE_OBJ_GPO, H("0102"));
  addObj(0x9F71, CE_OBJ_GENAC, H("0304"));
  uint8_t len = 0;
  const uint8_t *v = objFind(&app, 0x9F71, CE_OBJ_GENAC, &len);
  ASSERT_NE(v, nullptr);
  EXPECT_EQ(Bytes(v, v + len), H("0304"));
  EXPECT_EQ(objFind(&app, 0x9F72, CE_OBJ_GPO, &len), nullptr);
}

TEST_F(Tlv, EmitObjsAppendsOnlyObjectsOfThisAnswer) {
  addObj(0xDF01, CE_OBJ_GPO, H("11"));
  addObj(0xDF02, CE_OBJ_GENAC, H("22"));
  addObj(0x9F99, CE_OBJ_GPO | CE_OBJ_GENAC, H("33"));
  uint8_t buf[32];
  size_t n = 0;
  ASSERT_TRUE(emitObjs(&app, CE_OBJ_GENAC, buf, sizeof(buf), &n));
  EXPECT_EQ(Bytes(buf, buf + n), H("DF020122"
                                   "9F990133"));
}

TEST_F(Tlv, EmitObjsKeepsATagTheBuilderAlreadyWrote) {
  addObj(0x9F36, CE_OBJ_GPO, H("FFFF"));
  addObj(0x5A, CE_OBJ_GPO, H("01"));
  Bytes have = H("5A0111"
                 "9F36020005");
  uint8_t buf[32];
  memcpy(buf, have.data(), have.size());
  size_t n = have.size();
  ASSERT_TRUE(emitObjs(&app, CE_OBJ_GPO, buf, sizeof(buf), &n));
  EXPECT_EQ(Bytes(buf, buf + n), have);
}

TEST_F(Tlv, EmitObjsAppendsWhenTheBufferHoldsNothingItCanWalk) {
  addObj(0x5A, CE_OBJ_GPO, H("01"));
  const char *junk[] = {
      "9F",       // two-byte tag cut off
      "5A",       // length cut off
      "5A81",     // long length cut off
      "5A820001", // length form that is never produced
  };
  for (const char *j : junk) {
    Bytes have = H(j);
    uint8_t buf[32];
    memcpy(buf, have.data(), have.size());
    size_t n = have.size();
    ASSERT_TRUE(emitObjs(&app, CE_OBJ_GPO, buf, sizeof(buf), &n)) << j;
    EXPECT_EQ(Bytes(buf + have.size(), buf + n), H("5A0101")) << j;
  }
}

TEST_F(Tlv, EmitObjsWalksPastLongFormLengths) {
  addObj(0x5A, CE_OBJ_GPO, H("01"));
  Bytes have = H("9F4B8180");
  have.resize(4 + 128, 0);
  Bytes tail = H("5A0101"); // already there, after a 0x81 length
  have.insert(have.end(), tail.begin(), tail.end());
  uint8_t buf[200];
  memcpy(buf, have.data(), have.size());
  size_t n = have.size();
  ASSERT_TRUE(emitObjs(&app, CE_OBJ_GPO, buf, sizeof(buf), &n));
  EXPECT_EQ(n, have.size());
}

TEST_F(Tlv, EmitObjsFailsWhenObjectDoesNotFit) {
  addObj(0xDF01, CE_OBJ_GPO, Bytes(10, 1));
  uint8_t buf[16];
  size_t n = 8; // 8 + 2 + 1 + 10 > 16
  EXPECT_FALSE(emitObjs(&app, CE_OBJ_GPO, buf, sizeof(buf), &n));
  n = 3; // 3 + 13 = 16: exact
  EXPECT_TRUE(emitObjs(&app, CE_OBJ_GPO, buf, sizeof(buf), &n));
  EXPECT_EQ(n, 16u);
}

TEST_F(Tlv, EmitObjsFailsOnObjectOutsideThePool) {
  addObj(0xDF01, CE_OBJ_GPO, H("01"));
  app.objOff[0] = CE_MAX_OBJ_POOL; // corrupted offset
  uint8_t buf[16];
  size_t n = 0;
  EXPECT_FALSE(emitObjs(&app, CE_OBJ_GPO, buf, sizeof(buf), &n));
}
