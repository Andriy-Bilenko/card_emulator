#include <gtest/gtest.h>

#include "test_util.h"

using namespace cetest;

class Session : public ::testing::Test {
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
    setRsaKey(a, 128);
    a->atc = 5;
    addRecord(a, 1, 1,
              H("7006"
                "5A045413"
                "3300"));
  }
  void push(const char *hex) { hostNfcPushCmd(H(hex)); }
  size_t sent() { return hostNfcAllRapdus().size(); }
};

TEST_F(Session, FullTransactionAnswersEveryApdu) {
  hostNfcPushCmd(selectPpse());
  hostNfcPushCmd(selectPse());
  hostNfcPushCmd(selectAid(*a));
  push("FFFF"); // RATS-ish noise: ignored
  push("E0");   // ISO-DEP RATS first byte: ignored
  push("80A8000002830000");
  push("00B2010C00");
  push("00880000041122334400");
  // CDA ARQC without IAD in the profile -> "omit IAD" note
  push("80AE9000"
       "0A"
       "000000001234A1B2C3D4"
       "00");
  push("0000");     // short frame
  push("A0A40000"); // bad CLA
  ASSERT_TRUE(ceEmulateSession(p));
  // 10 frames sent: noise E0/FFFF produce no answer
  ASSERT_EQ(sent(), 9u);
  const auto &s = hostNfcAllRapdus();
  EXPECT_EQ(s[0][0], 0x6F);
  EXPECT_EQ(s[3][0], 0x77); // GPO
  EXPECT_EQ(s[4][0], 0x70); // READ RECORD
  EXPECT_EQ(s[5][0], 0x77); // INTERNAL AUTHENTICATE
  EXPECT_EQ(s[6][0], 0x77); // GENERATE AC
  EXPECT_EQ(hexOf(s[8]), "6E00");
  EXPECT_TRUE(hostNfcDeferredLogCount() > 0);
  EXPECT_FALSE(hostNfcLedState()); // led(false) at the end
  // ATC was consumed by GENERATE AC and persisted
  EXPECT_EQ(a->atc, 6);
  EXPECT_TRUE(ceHostFsHave());
}

TEST_F(Session, AtcIsNotPersistedWhenNothingConsumedIt) {
  hostNfcPushCmd(selectAid(*a));
  ASSERT_TRUE(ceEmulateSession(p));
  EXPECT_FALSE(ceHostFsHave());
}

TEST_F(Session, StopsAfterEmptyPolls) {
  // no frames at all: gives up after 2 empty polls (nothing answered yet)
  ASSERT_TRUE(ceEmulateSession(p));
  EXPECT_EQ(sent(), 0u);
  // after traffic the limit is 3 empties
  hostNfcPushCmd(selectAid(*a));
  ASSERT_TRUE(ceEmulateSession(p));
  EXPECT_EQ(sent(), 1u);
}

TEST_F(Session, EmptyFrameCountsAsEmptyPoll) {
  hostNfcPushCmd(Bytes()); // stub returns false/0 for an empty frame
  hostNfcPushCmd(Bytes());
  hostNfcPushCmd(selectAid(*a)); // never reached
  ASSERT_TRUE(ceEmulateSession(p));
  EXPECT_EQ(sent(), 0u);
}

TEST_F(Session, EndsWhenRfIsReleased) {
  hostNfcSetRfDead(true, false); // dead before the first poll
  hostNfcPushCmd(selectAid(*a));
  ASSERT_TRUE(ceEmulateSession(p));
  EXPECT_EQ(sent(), 0u);

  hostNfcReset();
  hostNfcSetRfDead(false, true); // dead once the queue is drained
  hostNfcPushCmd(selectAid(*a));
  ASSERT_TRUE(ceEmulateSession(p));
  EXPECT_EQ(sent(), 1u);

  hostNfcReset();
  hostNfcSetRfDeadOnEmptyGet(true); // released during the poll itself
  hostNfcPushCmd(selectAid(*a));
  ASSERT_TRUE(ceEmulateSession(p));
  EXPECT_EQ(sent(), 1u);
}

TEST_F(Session, EndsWhenModeLeavesWrite) {
  hostNfcPushCmd(selectAid(*a));
  hostNfcPushCmd(selectPpse());
  hostModeIdleAfter(1); // 1st poll runs, 2nd sees READ (leave WRITE)
  ASSERT_TRUE(ceEmulateSession(p));
  EXPECT_EQ(sent(), 1u);
}

TEST_F(Session, EndsWhenTransmitFails) {
  hostNfcFailSet(true);
  hostNfcPushCmd(selectAid(*a));
  hostNfcPushCmd(selectAid(*a));
  ASSERT_TRUE(ceEmulateSession(p));
  EXPECT_EQ(sent(), 0u);
}

TEST_F(Session, StopsAfterMaxFrames) {
  for (int i = 0; i < 700; i++)
    hostNfcPushCmd(H("FFFF")); // ignored frames
  ASSERT_TRUE(ceEmulateSession(p));
  EXPECT_EQ(sent(), 0u);
}

TEST_F(Session, LongSessionOverflowsTheApduLog) {
  for (int i = 0; i < 20; i++)
    hostNfcPushCmd(selectAid(*a));
  ASSERT_TRUE(ceEmulateSession(p));
  EXPECT_EQ(sent(), 20u);
}

// ------------------------------------------------------ kit image blobs
class KitImages : public ::testing::TestWithParam<const char *> {};

TEST_P(KitImages, PpseAidGpoAndReadRecords) {
  resetAll();
  CeProfile *p = newProfile();
  ASSERT_TRUE(loadKitBlob(GetParam(), p)) << GetParam();
  ASSERT_GE(p->numApps, 1);
  CeApp *a = &p->apps[0];

  hostNfcPushCmd(selectPpse());
  hostNfcPushCmd(selectAid(*a));
  hostNfcPushCmd(H("80A8000002830000"));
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
  EXPECT_EQ(s[0][0], 0x6F) << "PPSE FCI";
  EXPECT_EQ(s[1].back(), 0x00) << "SELECT AID";
  for (size_t i = 0; i < s.size(); i++)
    ASSERT_GE(s[i].size(), 2u) << GetParam() << " rapdu " << i;
}

INSTANTIATE_TEST_SUITE_P(
    Kit, KitImages,
    ::testing::Values("GENERATED_MC_CDA_ARQC_online_F1", "COLLIS_MC_Combo_01",
                      "GENERATED_MC_MChip_relay_resistance",
                      "GENERATED_MC_MChip_on_device_CVM", "COLLIS_MC_MP_11",
                      "COLLIS_MC_PPC_MCD_11",
                      "GENERATED_MC_plastic_Oshchad_debit_CDA",
                      "MC_repaired_OfflineCAM_04",
                      "GENERATED_Visa_plastic_Raif_debit_NonODA"));
