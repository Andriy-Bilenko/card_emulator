// Basic APDU smoke tests: ceEmulateHandleApdu on empty / minimal profiles.
#include <gtest/gtest.h>

#include "ce_emulate.h"
#include "ce_profile.h"
#include "test_util.h"

using namespace cetest;

class ApduSmoke : public ::testing::Test {
   protected:
	void SetUp() override { resetAll(); }
};

TEST_F(ApduSmoke, SelectPpseOnEmptyProfileIs6A82) {
	CeProfile* p = newProfile();
	Rapdu r = apdu(p, selectPpse());
	EXPECT_TRUE(r.ok);
	EXPECT_EQ(r.hex(), "6A82");
}

TEST_F(ApduSmoke, SelectPpseReturnsStoredFci) {
	CeProfile* p = minimalProfile();
	Rapdu r = apdu(p, selectPpse());
	EXPECT_TRUE(r.ok);
	EXPECT_EQ(r.hex(), "6F0C840E325041592E5359532E444446303190" "00");
	EXPECT_EQ(r.sw(), 0x9000);
	EXPECT_EQ(p->sel, CE_SEL_PPSE);
}

TEST_F(ApduSmoke, GetDataAtcWithoutSelectedAppIs6A88) {
	CeProfile* p = minimalProfile();
	Rapdu r = apdu(p, {0x80, 0xCA, 0x9F, 0x36, 0x00});
	EXPECT_EQ(r.hex(), "6A88");
}

TEST_F(ApduSmoke, GetDataAtcAfterSelectAid) {
	CeProfile* p = minimalProfile();
	p->apps[0].atc = 0x0042;
	ASSERT_EQ(apdu(p, selectAid(p->apps[0])).sw(), 0x9000);
	Rapdu r = apdu(p, {0x80, 0xCA, 0x9F, 0x36, 0x00});
	EXPECT_EQ(r.hex(), "9F360200429000");
}

TEST_F(ApduSmoke, BadClaAnswers6E00) {
	CeProfile* p = minimalProfile();
	EXPECT_EQ(apdu(p, {0x90, 0xA4, 0x04, 0x00, 0x00}).hex(), "6E00");
}

TEST_F(ApduSmoke, ShortApduAnswers6700) {
	/* Book 3 Table 4: Wrong length → 6700 (not silent mute / 6D00). */
	CeProfile* p = minimalProfile();
	EXPECT_EQ(apdu(p, {0x00, 0xA4, 0x04}).hex(), "6700");
}

TEST_F(ApduSmoke, UnknownInsAnswers6D00) {
	CeProfile* p = minimalProfile();
	EXPECT_EQ(apdu(p, {0x00, 0x20, 0x00, 0x80, 0x00}).hex(), "6D00");
	EXPECT_EQ(apdu(p, {0x00, 0x82, 0x00, 0x00, 0x00}).hex(), "6D00");
}
