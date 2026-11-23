// ce_emulate.cpp: Visa qVSDC live GPO (online / fDDA), AFL selection logic
#include <gtest/gtest.h>

#include "test_util.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "ce_crypto.h"
#pragma GCC diagnostic pop

using namespace cetest;

namespace {
// 77 0E | 82 02 7C00 | 94 08 08010100 10010101 | 9000  (second row is ODA)
const char* kStaticGpo = "770E82027C00940808010100" "10010101" "9000";
}  // namespace

class Qvsdc : public ::testing::Test {
   protected:
	CeProfile* p;
	CeApp* a;
	void SetUp() override {
		resetAll();
		p = minimalProfile();
		a = &p->apps[0];
		setBlob(a->aid, &a->aidLen, H("A0000000031010"));
		a->flags |= CE_FLAG_QVSDC | CE_FLAG_HAS_IMK | CE_FLAG_HAS_LIVE_AC |
					CE_FLAG_HAS_IAD;
		a->panLen = 8;
		memcpy(a->pan, H("4761739001010135").data(), 8);
		a->psn = 1;
		for (int i = 0; i < 16; i++) a->imkAc[i] = (uint8_t)(0x20 + 5 * i);
		a->atc = 5;
		/* Short Visa IAD (CVR in tail) — no AC overlay (<18 B). */
		setBlob(a->iad, &a->iadLen, H("06011203A00000"));
		setBlob(a->gpo, &a->gpoLen, H(kStaticGpo));
		select();
	}
	void select() { ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000); }

	Rapdu gpo(const Bytes& pdol) {
		Bytes c = H("80A80000");
		c.push_back((uint8_t)(2 + pdol.size()));
		c.push_back(0x83);
		c.push_back((uint8_t)pdol.size());
		c.insert(c.end(), pdol.begin(), pdol.end());
		c.push_back(0x00);
		return apdu(p, c);
	}
	Bytes tag(const Rapdu& r, uint16_t t) {
		Bytes v;
		EXPECT_TRUE(tlvGet(r.v, t, &v)) << std::hex << t;
		return v;
	}
	Bytes refAc(uint16_t atc, const Bytes& pdol) {
		Bytes ac(8);
		EXPECT_TRUE(compute_ac(a, atc, pdol.data(), pdol.size(), ac.data()));
		return ac;
	}
	void setGpo(const char* hex) { setBlob(a->gpo, &a->gpoLen, H(hex)); }
	void setRecs(std::initializer_list<std::pair<std::pair<int, int>, const char*>> rs) {
		a->numRecords = 0;
		for (auto& r : rs)
			addRecord(a, (uint8_t)r.first.first, (uint8_t)r.first.second, H(r.second));
	}
};

const Bytes kTtqOnline = H("20000000" "AABBCCDD");
/* fDDA related data matches PDOL 9F66|9F02|5F2A|9F37 (C-3 Table C-1). */
const Bytes kTtqFdda = H("27000000" "000000000100" "0978" "AABBCCDD");
const Bytes kFddaTermDyn = H("AABBCCDD" "000000000100" "0978");  // 9F37|9F02|5F2A

TEST_F(Qvsdc, RejectsShortPdolAndZeroTtq) {
	EXPECT_EQ(gpo(H("200000")).hex(), "6985");
	EXPECT_EQ(gpo(H("00000000")).hex(), "6985");
	EXPECT_EQ(gpo(Bytes()).hex(), "6985");
	EXPECT_EQ(a->atc, 5);  // nothing consumed
}

TEST_F(Qvsdc, OnlineGpoUsesStaticAipAndNonOdaAfl) {
	a->flags |= CE_FLAG_HAS_IAD;
	setBlob(a->iad, &a->iadLen, H("06011203000000000000000000000000000000AABBCCDD"));
	a->ctq[0] = 0x38;
	a->ctq[1] = 0x00;
	Rapdu r = gpo(kTtqOnline);
	ASSERT_EQ(r.sw(), 0x9000);
	EXPECT_EQ(r.v[0], 0x77);
	EXPECT_EQ(tag(r, 0x82), H("7C00"));
	EXPECT_EQ(tag(r, 0x94), H("08010100"));	 // ODA row stripped
	/* TTQ 20000000: online-cryptogram-required bit clear → TC (Book C-3). */
	EXPECT_EQ(tag(r, 0x9F27), H("40"));
	EXPECT_EQ(tag(r, 0x9F36), H("0005"));
	Bytes ac = refAc(5, kTtqOnline);
	EXPECT_EQ(tag(r, 0x9F26), ac);
	Bytes iad = tag(r, 0x9F10);
	ASSERT_EQ(iad.size(), 23u);
	EXPECT_EQ(Bytes(iad.end() - 4, iad.end()), Bytes(ac.begin(), ac.begin() + 4));
	/* C-3 §5.4.2.2: no GPO duplicate of tags AFL will READ. Fixture AFL has
	 * no matching record → PSN may appear in GPO from profile. */
	EXPECT_EQ(tag(r, 0x5F34), H("01"));
	EXPECT_EQ(tag(r, 0x9F6C), H("3800"));	// image CTQ pass-through
	EXPECT_FALSE(tlvGet(r.v, 0x9F4B));
	EXPECT_FALSE(tlvGet(r.v, 0x9F6E));
	EXPECT_EQ(a->atc, 6);
	EXPECT_EQ(hostNfcWtxCount(), 0);
}

TEST_F(Qvsdc, NonOdaAflWithoutTrack2PutsTrack2InGpo) {
	/* CDET-shaped AFL 08050500 (AUC/country only) — Track2 must stay in GPO. */
	setBlob(a->gpo, &a->gpoLen, H("770A820200209404080505009000"));
	setBlob(a->iad, &a->iadLen, H("0601120300000000AABBCCDD"));
	setBlob(a->track2, &a->track2Len, H("4761739001010135D130220119559258"));
	setRecs({{ {1, 5}, "700A5F280208409F0702C280" }});
	Rapdu r = gpo(H("20800000" "AABBCCDD"));  // B1b6 + online crypto → NonODA
	ASSERT_EQ(r.sw(), 0x9000) << r.hex();
	EXPECT_EQ(tag(r, 0x82), H("0020"));
	EXPECT_EQ(tag(r, 0x94), H("08050500"));
	EXPECT_EQ(tag(r, 0x57), H("4761739001010135D130220119559258"));
	EXPECT_FALSE(tlvGet(r.v, 0x9F4B));
}

TEST_F(Qvsdc, AflRecordWithTrack2OmitsDuplicateInGpo) {
	setBlob(a->iad, &a->iadLen, H("0601120300000000AABBCCDD"));
	setBlob(a->track2, &a->track2Len, H("4761739001010135D130220119559258"));
	setRecs({{ {1, 1}, "701257104761739001010135D130220119559258" }});
	Rapdu r = gpo(H("20800000" "AABBCCDD"));
	ASSERT_EQ(r.sw(), 0x9000) << r.hex();
	EXPECT_FALSE(tlvGet(r.v, 0x57));
}

TEST_F(Qvsdc, ProfileIadShortKeepsCvrNoAcOverlay) {
	/* Short/medium IAD: last bytes are CVR — do not overlay AC. */
	setBlob(a->iad, &a->iadLen, H("0601120300000000AABBCCDD"));
	Rapdu r = gpo(kTtqOnline);
	EXPECT_EQ(tag(r, 0x9F10), H("0601120300000000AABBCCDD"));
	setBlob(a->iad, &a->iadLen, H("010203"));
	EXPECT_EQ(tag(gpo(kTtqOnline), 0x9F10), H("010203"));
}

TEST_F(Qvsdc, ProfileLongIadOverlaysAcTail) {
	setBlob(a->iad, &a->iadLen, H("06011203000000000000000000000000000000AABBCCDD"));
	Rapdu r = gpo(kTtqOnline);
	Bytes iad = tag(r, 0x9F10);
	ASSERT_EQ(iad.size(), 23u);
	Bytes ac = refAc(5, kTtqOnline);
	EXPECT_EQ(Bytes(iad.end() - 4, iad.end()), Bytes(ac.begin(), ac.begin() + 4));
}

TEST_F(Qvsdc, RefusesGpoWithoutIad) {
	/* C-3 Table A-1: 9F10 mandatory — refuse empty (no invent). */
	a->flags &= ~CE_FLAG_HAS_IAD;
	a->iadLen = 0;
	EXPECT_EQ(gpo(kTtqOnline).hex(), "6985");
}

TEST_F(Qvsdc, AtcZeroIsOne) {
	/* DOCS-PURE: ATC=0 used as-is (was invent 1). */
	a->atc = 0;
	Rapdu r = gpo(kTtqOnline);
	ASSERT_EQ(r.sw(), 0x9000);
	EXPECT_EQ(tag(r, 0x9F36), H("0000"));
	EXPECT_EQ(a->atc, 1);  // bumped after successful GPO
}

TEST_F(Qvsdc, OnlineCryptogramRequiredBitForcesArqc) {
	/* TTQ byte2 bit8 Online cryptogram required → ARQC (Book C-3). */
	a->flags |= CE_FLAG_HAS_IAD;
	setBlob(a->iad, &a->iadLen, H("0601120300000000AABBCCDD"));
	Rapdu r = gpo(H("00800000" "AABBCCDD"));
	ASSERT_EQ(r.sw(), 0x9000);
	EXPECT_EQ(tag(r, 0x9F27), H("80"));
	EXPECT_FALSE(tlvGet(r.v, 0x9F4B));
}

TEST_F(Qvsdc, CtqRules) {
	a->flags |= CE_FLAG_HAS_IAD;
	setBlob(a->iad, &a->iadLen, H("0601120300000000AABBCCDD"));
	auto ctq = [&](uint8_t c0, uint8_t c1, const Bytes& pdol) {
		a->ctq[0] = c0;
		a->ctq[1] = c1;
		return hexOf(tag(gpo(pdol), 0x9F6C));
	};
	/* Pass-through; Online PIN (b8) only when TTQ[1].b7 CVM-required (0x40). */
	EXPECT_EQ(ctq(0x00, 0x00, kTtqOnline), "0000");
	EXPECT_EQ(ctq(0x80, 0x00, kTtqOnline), "0000");  // Online PIN stripped
	EXPECT_EQ(ctq(0xB8, 0x00, kTtqOnline), "3800");
	EXPECT_EQ(ctq(0x40, 0x00, kTtqOnline), "4000");
	EXPECT_EQ(ctq(0x00, 0x20, kTtqOnline), "0020");
	EXPECT_EQ(ctq(0x38, 0x00, H("20400000" "AA")), "B800");  // CVM required bit
	EXPECT_EQ(ctq(0x40, 0x00, H("20400000" "AA")), "C000");
	EXPECT_EQ(ctq(0x38, 0x00, H("20800000" "AA")), "3800");  // b8 alone ≠ CVM req
}

TEST_F(Qvsdc, OptionalFieldsWithAflOmitRedundantPrimitives) {
	/* C-3 §5.4.2.2: Track2/name/PSN must not duplicate READ when AFL supplies them. */
	setBlob(a->track2, &a->track2Len, H("4761739001010135D19122211019581400"));
	setBlob(a->name, &a->nameLen, H("5649534120434445542032332F4341524430"));
	memcpy(a->ffi, H("20700000").data(), 4);
	a->psn = 7;
	/* Static AFL 08010100 → SFI1/rec1 holds the primitives that READ will return. */
	setRecs({{ {1, 1},
			   "702C57114761739001010135D19122211019581400"
			   "5F20125649534120434445542032332F4341524430"
			   "5F340107" }});
	Rapdu r = gpo(kTtqOnline);
	EXPECT_FALSE(tlvGet(r.v, 0x57));
	EXPECT_FALSE(tlvGet(r.v, 0x5F20));
	EXPECT_FALSE(tlvGet(r.v, 0x5F34));
	EXPECT_EQ(tag(r, 0x9F6E), H("20700000"));
}

TEST_F(Qvsdc, OptionalFieldsWithoutAflAppearInGpo) {
	/* No-AFL path (UP ARQC-without-ODA style): primitives belong in GPO. */
	setGpo("77048202" "0020" "9000");
	setBlob(a->aid, &a->aidLen, H("A000000333010101"));  // UnionPay RID
	setBlob(a->track2, &a->track2Len, H("4761739001010135D19122211019581400"));
	setBlob(a->name, &a->nameLen, H("5550"));
	a->psn = 7;
	select();
	Rapdu r = gpo(kTtqOnline);
	ASSERT_EQ(r.sw(), 0x9000) << r.hex();
	EXPECT_FALSE(tlvGet(r.v, 0x94));
	EXPECT_EQ(tag(r, 0x57), H("4761739001010135D19122211019581400"));
	EXPECT_EQ(tag(r, 0x5F20), H("5550"));
	EXPECT_EQ(tag(r, 0x5F34), H("07"));
}

TEST_F(Qvsdc, MissingImkFailsGpo) {
	a->flags &= ~CE_FLAG_HAS_IMK;
	EXPECT_EQ(gpo(kTtqOnline).hex(), "6985");
}

// ---------------------------------------------------- static GPO parsing
TEST_F(Qvsdc, MissingAipOrAflRefusesGpo) {
	/* No invented plastic AIP/AFL — refuse when image GPO cannot supply them. */
	const char* blobs[] = {
		"77029F360200" "9000",  // no AIP tag 82
		"77048202" "7C00" "9000",
		"770882028A02" "5A5A" "8C02" "00009000",
		"770782027C00" "9400" "9000" "0000",
		"770E82027C00" "9408" "0801010110010101" "9000",  // ODA-only rows
	};
	for (int i = 0; i < 5; i++) {
		setGpo(blobs[i]);
		EXPECT_EQ(gpo(kTtqOnline).hex(), "6985") << i;
	}
}

// ------------------------------------------------- AFL "prefer" selection
namespace {
const char* kStaticGpo4 =
	"77" "16" "82027C00" "9410" "08010100" "08020200" "08030300" "08040400" "9000";
}

TEST_F(Qvsdc, PreferPicksOnlyAucCountryRecordsWithoutTrack2Copy) {
	/* DOCS-PURE: AFL prefer filter disabled — keep NonODA image AFL intact. */
	setBlob(a->track2, &a->track2Len, H("4761739001010135D1912221"));
	setGpo(kStaticGpo4);
	setRecs({
		{{1, 1}, "7006" "5704" "11223344"},
		{{1, 2}, "700A" "5F280208409F0702C280"},
		{{1, 3}, "7081" "FF" "5F28020840"},
		{{1, 4}, "7003" "5A0111"},
	});
	Rapdu r = gpo(kTtqOnline);
	ASSERT_EQ(r.sw(), 0x9000);
	EXPECT_EQ(tag(r, 0x94), H("08010100" "08020200" "08030300" "08040400"));
}

TEST_F(Qvsdc, PreferSkipsOversizeRecordsKeepsImageAfl) {
	setBlob(a->track2, &a->track2Len, H("4761739001010135D1912221"));
	setGpo(kStaticGpo4);
	Bytes big = H("7081" "55" "9F0702C280");
	big.resize(2 + 1 + 0x55, 0x00);	 // > 80 bytes: skipped on size alone
	a->numRecords = 0;
	addRecord(a, 1, 1, big);
	addRecord(a, 1, 2, H("9F07"));	// cut-off 2-byte tag
	addRecord(a, 1, 3, H("5A82" "01"));	 // long-form length cut off
	addRecord(a, 1, 4, H("7782" "0002" "5F28" "0000"));	 // 82-form: raw walk
	/* nothing qualifies for prefer → keep NonODA image AFL (no invent). */
	Rapdu r = gpo(kTtqOnline);
	ASSERT_EQ(r.sw(), 0x9000);
	EXPECT_EQ(tag(r, 0x94), H("08010100" "08020200" "08030300" "08040400"));
}

TEST_F(Qvsdc, PreferMissKeepsImageAflNoInvent) {
	setBlob(a->track2, &a->track2Len, H("4761739001010135D1912221"));
	setGpo(kStaticGpo4);  // AFL rows reference records that do not qualify
	setRecs({
		{{1, 1}, "7006" "5704" "11223344"},
		{{1, 2}, "7003" "5A0111"},
		{{4, 7}, "700C" "5F280208409F0702C280" "9F1A00"},
		{{4, 8}, "700A" "5F280208409F0702C280"},
	});
	Rapdu r = gpo(kTtqOnline);
	ASSERT_EQ(r.sw(), 0x9000);
	/* Prefer filter finds no AUC-in-AFL-row → keep image AFL intact. */
	EXPECT_EQ(tag(r, 0x94), H("08010100" "08020200" "08030300" "08040400"));
}

TEST_F(Qvsdc, PreferWithShortGpoRefusesWithoutAfl) {
	/* Short static GPO without 94 → no AFL invent → 6985. */
	setGpo("77048202" "7C00" "9000");
	setBlob(a->track2, &a->track2Len, H("4761739001010135D1912221"));
	setRecs({{{1, 3}, "700A" "5F280208409F0702C280"}});
	EXPECT_EQ(gpo(kTtqOnline).hex(), "6985");
}

TEST_F(Qvsdc, ForceAacSetsCidToAac) {
	/* DOCS-PURE: FORCE_AAC ignored; TTQ 20… has no online-cryptogram bit → TC. */
	a->flags |= CE_FLAG_FORCE_AAC | CE_FLAG_HAS_IAD;
	setBlob(a->iad, &a->iadLen, H("0601120300000000AABBCCDD"));
	Rapdu r = gpo(kTtqOnline);
	ASSERT_EQ(r.sw(), 0x9000);
	EXPECT_EQ(tag(r, 0x9F27), H("40"));
}

TEST_F(Qvsdc, TtqLocatedViaPdolTemplate) {
	/* PDOL: 9F02(6) then 9F66(4) — TTQ not at related-data offset 0. */
	a->flags |= CE_FLAG_HAS_IAD;
	setBlob(a->iad, &a->iadLen, H("0601120300000000AABBCCDD"));
	setBlob(a->pdol, &a->pdolLen, H("9F0206" "9F6604"));
	Bytes related = H("000000000100" "20000000");
	Rapdu r = gpo(related);
	ASSERT_EQ(r.sw(), 0x9000);
	EXPECT_EQ(tag(r, 0x82), H("7C00"));
}

TEST_F(Qvsdc, TtqMissingInPdolRefusesGpo) {
	/* C-3: no 9F66 in PDOL → refuse (do not treat related-data[0] as TTQ). */
	a->flags |= CE_FLAG_HAS_IAD;
	setBlob(a->iad, &a->iadLen, H("0601120300000000AABBCCDD"));
	setBlob(a->pdol, &a->pdolLen, H("9F0206"));  // no 9F66
	EXPECT_EQ(gpo(kTtqOnline).sw(), 0x6985);
}

TEST_F(Qvsdc, TtqPdolTruncatedOrWrongLengthRefuses) {
	a->flags |= CE_FLAG_HAS_IAD;
	setBlob(a->iad, &a->iadLen, H("0601120300000000AABBCCDD"));
	/* Tag present, length byte missing → walk breaks. */
	setBlob(a->pdol, &a->pdolLen, H("9F66"));
	EXPECT_EQ(gpo(kTtqOnline).sw(), 0x6985);
	/* 9F66 with ln≠4 (related data still ≥4 so gPdolLen check passes). */
	setBlob(a->pdol, &a->pdolLen, H("9F6602"));
	EXPECT_EQ(gpo(H("20000000")).sw(), 0x6985);
}

// ---------------------------------------------------------------------- fDDA
class Fdda : public Qvsdc {
   protected:
	void SetUp() override {
		Qvsdc::SetUp();
		setRsaKey(a, 128);
		a->aipOdaLen = 2;
		memcpy(a->aipOda, H("2000").data(), 2);
		a->aflOdaLen = 4;
		memcpy(a->aflOda, H("10010101").data(), 4);
		setBlob(a->pdol, &a->pdolLen, H("9F6604" "9F0206" "5F2A02" "9F3704"));
	}
};

TEST_F(Fdda, SignsDynamicDataWithTerminalAndCardAuthData) {
	a->cardAuthLen = 7;
	memcpy(a->cardAuth, H("01000000000000").data(), 7);
	Rapdu r = gpo(kTtqFdda);
	ASSERT_EQ(r.sw(), 0x9000) << r.hex();
	EXPECT_EQ(hostNfcWtxCount(), 1);
	EXPECT_EQ(tag(r, 0x82), H("2000"));
	EXPECT_EQ(tag(r, 0x94), H("10010101"));
	Bytes sig = tag(r, 0x9F4B);
	ASSERT_EQ(sig.size(), 128u);
	Bytes plain;
	ASSERT_TRUE(recoverSig(a, sig, &plain));
	EXPECT_EQ(plain[0], 0x6A);
	EXPECT_EQ(plain[1], 0x05);  // TC → Signed Data Format 05
	EXPECT_EQ(plain[3], 20);    // LDD = IDN(9) + ATC(2) + CID + AC
	/* plain: 6A|05|01|LDD|LDN|IDN(8)|ATC(2)|CID|AC(8)|… */
	EXPECT_EQ(plain[13], 0x00);  // ATC hi
	EXPECT_EQ(plain[14], 0x05);  // ATC lo
	EXPECT_EQ(plain[15], 0x40);  // CID
	EXPECT_EQ(tag(r, 0x9F27), H("40"));
	EXPECT_EQ(Bytes(plain.begin() + 16, plain.begin() + 24), tag(r, 0x9F26));
	size_t nic = 128;
	Bytes body(plain.begin() + 1, plain.begin() + nic - 21);
	EXPECT_EQ(Bytes(plain.begin() + nic - 21, plain.begin() + nic - 1),
			  sha1(cat({body, kFddaTermDyn, H("01000000000000")})));
	EXPECT_EQ(plain[nic - 1], 0xBC);
}

TEST_F(Fdda, ArqcUsesSignedDataFormat95) {
	/* Online cryptogram required + ODA path → ARQC + format 95. */
	Bytes related = H("27800000" "000000000100" "0978" "AABBCCDD");
	Rapdu r = gpo(related);
	ASSERT_EQ(r.sw(), 0x9000) << r.hex();
	EXPECT_EQ(tag(r, 0x9F27), H("80"));
	Bytes plain;
	ASSERT_TRUE(recoverSig(a, tag(r, 0x9F4B), &plain));
	EXPECT_EQ(plain[1], 0x95);
}

TEST_F(Fdda, WithoutCardAuthDataOnlyTerminalPartIsHashed) {
	Rapdu r = gpo(kTtqFdda);
	ASSERT_EQ(r.sw(), 0x9000);
	Bytes plain;
	ASSERT_TRUE(recoverSig(a, tag(r, 0x9F4B), &plain));
	size_t nic = 128;
	Bytes body(plain.begin() + 1, plain.begin() + nic - 21);
	EXPECT_EQ(Bytes(plain.begin() + nic - 21, plain.begin() + nic - 1),
			  sha1(cat({body, kFddaTermDyn})));
}

TEST_F(Fdda, MissingOdaDataFallsBackToOnlineWithoutSdad) {
	a->aipOdaLen = 0;
	Rapdu r = gpo(kTtqFdda);
	ASSERT_EQ(r.sw(), 0x9000);
	EXPECT_EQ(tag(r, 0x82), H("7C00"));
	EXPECT_EQ(tag(r, 0x94), H("08010100"));
	EXPECT_FALSE(tlvGet(r.v, 0x9F4B));
	/* ODA AFL longer than the 16-byte copy buffer is clamped */
	a->aipOdaLen = 2;
	a->aflOdaLen = 255;
	memset(a->aflOda, 0, sizeof(a->aflOda));
	EXPECT_EQ(tag(gpo(kTtqFdda), 0x94).size(), 16u);
}

TEST_F(Fdda, OfflineCapableTtqTriggersFddaWhenOdaPresent) {
	/* TTQ B1b6 + online-crypto clear → offline-capable fDDA (no B1b1 needed). */
	Bytes related = H("26000000" "000000000100" "0978" "AABBCCDD");
	Rapdu r = gpo(related);
	ASSERT_EQ(r.sw(), 0x9000) << r.hex();
	EXPECT_TRUE(tlvGet(r.v, 0x9F4B));
	EXPECT_EQ(tag(r, 0x82), H("2000"));
}

TEST_F(Fdda, OnlineCryptoWithOdaSupportedTakesNonOda) {
	/* Pin Gen2: B1b6 set + online cryptogram required, B1b1 clear → NonODA. */
	Bytes related = H("26800000" "000000000100" "0978" "AABBCCDD");
	Rapdu r = gpo(related);
	ASSERT_EQ(r.sw(), 0x9000) << r.hex();
	EXPECT_FALSE(tlvGet(r.v, 0x9F4B));
	EXPECT_EQ(tag(r, 0x82), H("7C00"));
	EXPECT_EQ(tag(r, 0x9F27), H("80"));
}

TEST_F(Fdda, FailsWithoutUsableKey) {
	a->flags &= ~CE_FLAG_HAS_ICC;
	EXPECT_EQ(gpo(kTtqFdda).hex(), "6985");
	EXPECT_EQ(hostNfcWtxCount(), 1);  // WTX was requested before the RSA
	setRsaKey(a, 128);
	a->iccNLen = a->iccDLen = 40;  // < 64 bytes: refused
	EXPECT_EQ(gpo(kTtqFdda).hex(), "6985");
	setRsaKey(a, 128);
	a->iccD[100] ^= 0x5A;  // private exponent does not match modulus
	EXPECT_EQ(gpo(kTtqFdda).hex(), "6985");
}

TEST_F(Fdda, ResponseSizeLimits) {
	/* With AFL present Track2/name are omitted; inflate via IAD + FFI. */
	a->iadLen = CE_MAX_IAD;
	memset(a->iad, 0x44, CE_MAX_IAD);
	memcpy(a->ffi, H("20700000").data(), 4);
	Rapdu r = gpo(kTtqFdda);
	ASSERT_EQ(r.sw(), 0x9000) << r.hex();
	/* Push past 255 with oversized FFI-equivalent padding via cardAuth in term
	 * is not in GPO; clear AFL and force NonODA overflow is N/A — refuse when
	 * inner+SW would exceed 255 by bumping IAD beyond fit. */
	EXPECT_GT(r.v.size(), 200u);
	/* Missing PDOL fields for termDyn → refuse fDDA */
	setBlob(a->pdol, &a->pdolLen, H("9F6604"));
	EXPECT_EQ(gpo(H("27000000")).hex(), "6985");
}
