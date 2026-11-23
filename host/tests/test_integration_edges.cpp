// Synthetic edge APDU sequences (integration, no device).
#include <gtest/gtest.h>

#include "test_util.h"

using namespace cetest;

TEST(IntegrationEdges, VisaForceAacAndCccDispatch) {
	resetAll();
	CeProfile* p = minimalProfile();
	CeApp* a = &p->apps[0];
	setBlob(a->aid, &a->aidLen, H("A0000000031010"));
	a->flags |= CE_FLAG_QVSDC | CE_FLAG_HAS_IMK | CE_FLAG_HAS_LIVE_AC |
				CE_FLAG_FORCE_AAC | CE_FLAG_HAS_IAD;
	a->panLen = 8;
	memcpy(a->pan, H("4761739001010135").data(), 8);
	for (int i = 0; i < 16; i++) a->imkAc[i] = (uint8_t)(0x20 + i);
	setBlob(a->gpo, &a->gpoLen,
			H("770E82027C00940808010100100101019000"));
	setBlob(a->iad, &a->iadLen, H("0601120300000000AABBCCDD"));
	a->ctq[0] = 0x38;
	ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
	Bytes gpoCmd = H("80A80000");
	Bytes pdol = H("20000000AABB");
	gpoCmd.push_back((uint8_t)(2 + pdol.size()));
	gpoCmd.push_back(0x83);
	gpoCmd.push_back((uint8_t)pdol.size());
	gpoCmd.insert(gpoCmd.end(), pdol.begin(), pdol.end());
	gpoCmd.push_back(0x00);
	Rapdu r = apdu(p, gpoCmd);
	ASSERT_EQ(r.sw(), 0x9000);
	Bytes cid;
	ASSERT_TRUE(tlvGet(r.v, 0x9F27, &cid));
	/* DOCS-PURE: FORCE_AAC ignored; TTQ 20… → TC (0x40). */
	EXPECT_EQ(cid, H("40"));
	EXPECT_EQ(apdu(p, H("802A8E8000")).hex(), "6985");
}

TEST(IntegrationEdges, McSelectGpoGenAcPath) {
	resetAll();
	CeProfile* p = minimalProfile();
	CeApp* a = &p->apps[0];
	a->flags |= CE_FLAG_HAS_IMK | CE_FLAG_HAS_LIVE_AC;
	a->panLen = 8;
	memcpy(a->pan, H("5413330089600010").data(), 8);
	for (int i = 0; i < 16; i++) a->imkAc[i] = (uint8_t)(0x11 + i);
	setBlob(a->cdol1, &a->cdol1Len, H("9F02069F3704"));
	setBlob(a->gpo, &a->gpoLen, H("770A820218009404080101009000"));
	a->cvn = 18;
	a->dki = 1;
	ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
	EXPECT_EQ(apdu(p, H("80A8000002830000")).sw(), 0x9000);
	EXPECT_EQ(apdu(p, H("80AE80000A000000000100AABBCCDD00")).sw(), 0x9000);
}
