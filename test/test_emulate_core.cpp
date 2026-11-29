// ce_emulate.cpp: SELECT / GPO(static) / READ RECORD / GET DATA / INTERNAL
// AUTHENTICATE / dispatch.
#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "test_util.h"

using namespace cetest;

class Core : public ::testing::Test {
   protected:
	void SetUp() override { resetAll(); }

	CeProfile* twoApps() {
		CeProfile* p = minimalProfile();
		CeApp* b = addApp(p, H("A0000000031010"));
		setBlob(b->fci, &b->fciLen, H("6F0A8407A0000000031010" "9000"));
		return p;
	}
};

// -------------------------------------------------------------------- SELECT
TEST_F(Core, SelectWithMissingOrShortDataIs6A82) {
	CeProfile* p = minimalProfile();
	EXPECT_EQ(apdu(p, H("00A40400")).hex(), "6A82");
	EXPECT_EQ(apdu(p, H("00A4040010AA")).hex(), "6A82");
}

TEST_F(Core, SelectPseUsesProfileFlagAndLength) {
	CeProfile* p = minimalProfile();
	EXPECT_EQ(apdu(p, selectPse()).hex(), "6A82");	// no PSE
	EXPECT_EQ(p->sel, CE_SEL_PSE);
	setBlob(p->pse, &p->pseLen, H("6F0484021234" "9000"));
	EXPECT_EQ(apdu(p, selectPse()).hex(), "6A82");	// has data but no flag
	p->flags |= CE_FLAG_HAS_PSE;
	EXPECT_EQ(apdu(p, selectPse()).hex(), "6F04840212349000");
}

TEST_F(Core, SelectAidExactPrefixAndPartial) {
	CeProfile* p = twoApps();
	EXPECT_EQ(apdu(p, selectAid(p->apps[1])).sw(), 0x9000);
	EXPECT_EQ(p->sel, CE_SEL_APP);
	EXPECT_EQ(p->curApp, 1);
	// terminal AID longer than the card AID: still an exact-prefix match
	EXPECT_EQ(apdu(p, selectAidBytes(H("A0000000041010FF"))).sw(), 0x9000);
	EXPECT_EQ(p->curApp, 0);
	// partial select (ASI): terminal AID is a prefix of the card AID
	EXPECT_EQ(apdu(p, selectAidBytes(H("A000000003"))).sw(), 0x9000);
	EXPECT_EQ(p->curApp, 1);
	// too short for partial matching, or simply wrong
	EXPECT_EQ(apdu(p, selectAidBytes(H("A0000000"))).hex(), "6A82");
	EXPECT_EQ(apdu(p, selectAidBytes(H("A000000009"))).hex(), "6A82");
	EXPECT_EQ(apdu(p, selectAidBytes(H("B0000000041010"))).hex(), "6A82");
}

TEST_F(Core, SelectWithP1NotByNameFallsThrough) {
	CeProfile* p = minimalProfile();
	EXPECT_EQ(apdu(p, H("00A40000020000")).hex(), "6D00");
}

// ------------------------------------------------------------------ dispatch
TEST_F(Core, ApduWithNullArgumentsIsRejected) {
	CeProfile* p = minimalProfile();
	uint8_t out[8], n = 0;
	Bytes c = H("00A4040000");
	EXPECT_FALSE(ceEmulateHandleApdu(nullptr, c.data(), 5, out, 8, &n));
	EXPECT_FALSE(ceEmulateHandleApdu(p, nullptr, 5, out, 8, &n));
	EXPECT_FALSE(ceEmulateHandleApdu(p, c.data(), 5, nullptr, 8, &n));
	EXPECT_FALSE(ceEmulateHandleApdu(p, c.data(), 5, out, 8, nullptr));
}

TEST_F(Core, SmallOutputBufferMakesReplyFail) {
	CeProfile* p = minimalProfile();
	Rapdu r = apdu(p, selectPpse(), 4);
	EXPECT_FALSE(r.ok);
	EXPECT_TRUE(r.v.empty());
}

TEST_F(Core, EventLogOverflowIsHarmless) {
	CeProfile* p = minimalProfile();
	for (int i = 0; i < 20; i++) EXPECT_EQ(apdu(p, selectPpse()).sw(), 0x9000);
}

TEST_F(Core, UnknownInstructionsAnswer6D00) {
	CeProfile* p = minimalProfile();
	EXPECT_EQ(apdu(p, H("0084000008")).hex(), "6D00");
	EXPECT_EQ(apdu(p, H("00820000")).hex(), "6D00");
	EXPECT_EQ(apdu(p, H("00FF0000")).hex(), "6D00");
	/* Book C-2 RRP INS EA — 6D00 until the image says the card supports it. */
	EXPECT_EQ(apdu(p, H("80EA000000")).hex(), "6D00");
}

TEST_F(Core, RelayResistanceAnswersOnlyWhenTheImageSaysSo) {
	CeProfile* p = minimalProfile();
	CeApp* a = &p->apps[0];
	ASSERT_EQ(apdu(p, selectAid(*a)).sw(), 0x9000);
	EXPECT_EQ(apdu(p, H("80EA000004A1B2C3D400")).hex(), "6D00");
	a->rrp = 1;
	EXPECT_EQ(apdu(p, H("80EA000000")).hex(), "6700");
	/* Device entropy is the terminal entropy with each byte flipped. */
	EXPECT_EQ(apdu(p, H("80EA000004A1B2C3D400")).hex(), "5E4D3C2B0000FFFF80009000");
}

// ----------------------------------------------------------------- static GPO
TEST_F(Core, StaticGpoReturnsStoredResponse) {
	CeProfile* p = minimalProfile();
	EXPECT_EQ(apdu(p, H("80A8000002830000")).hex(), "6A82");  // no app yet
	apdu(p, selectAid(p->apps[0]));
	EXPECT_EQ(apdu(p, H("80A8000002830000")).hex(), "77061C00080101009000");
}

TEST_F(Core, GpoPdolParsingVariants) {
	CeProfile* p = minimalProfile();
	apdu(p, selectAid(p->apps[0]));
	std::string longPdol = "80A800004183" "3F" + std::string(126, '1') + "00";
	std::vector<std::string> cmds = {
		"80A8000002830000",				  // empty PDOL value
		"80A8000006830400000000" "00",	  // 83 04 + 4 bytes
		"80A80000038100" "11",			  // not TLV: raw copy
		"80A800000183" "00",			  // single byte 83: raw copy
		"80A80000028309" "00",			  // 83 with inconsistent length: ignored
		longPdol,						  // >64 raw: ignored
		"80A80000",						  // no Lc at all
		"80A80000" "05" "8303",			  // Lc larger than the frame
	};
	for (const std::string& c : cmds) {
		EXPECT_EQ(apdu(p, H(c)).sw(), 0x9000) << c;
	}
}

// ------------------------------------------------------------------- READ
class Read : public Core {
   protected:
	CeProfile* p;
	CeApp* a;
	void SetUp() override {
		Core::SetUp();
		p = minimalProfile();
		a = &p->apps[0];
		addRecord(a, 1, 1, H("70045A021234" "9000"));  // has trailing 9000
		addRecord(a, 2, 1, H("70045A021234"));		   // bare
		apdu(p, selectAid(*a));
	}
	Rapdu read(uint8_t sfi, uint8_t rec) {
		return apdu(p, Bytes{0x00, 0xB2, rec, (uint8_t)((sfi << 3) | 4), 0x00});
	}
};

TEST_F(Read, FoundRecordKeepsOrAppends9000) {
	/* DOCS-PURE: image must include SW; no engine append-9000. */
	EXPECT_EQ(read(1, 1).hex(), "70045A0212349000");
	EXPECT_EQ(read(2, 1).hex(), "70045A021234");  // bare body, no invent SW
}

TEST_F(Read, RecordTooLongForAppendedStatusIsSentRaw) {
	Bytes big(255, 0x42);
	big[0] = 0x70;
	addRecord(a, 3, 1, big);
	Rapdu r = read(3, 1);
	EXPECT_TRUE(r.ok);
	EXPECT_EQ(r.v, big);
	// 256 bytes cannot be returned through the 8-bit host API
	Bytes huge(256, 0x42);
	addRecord(a, 3, 2, huge);
	EXPECT_FALSE(read(3, 2).ok);
}

TEST_F(Read, MissingRecordGenericIs6A83) {
	EXPECT_EQ(read(1, 9).hex(), "6A83");
	p->sel = CE_SEL_NONE;  // no application selected
	EXPECT_EQ(read(1, 1).hex(), "6A83");
}

TEST_F(Read, MissingRecordOshchadRules) {
	/* DOCS-PURE: Oshchad READ walls commented out — Book 3 missing → 6A83. */
	a->flags |= CE_FLAG_CRM_OSHCHAD;
	EXPECT_EQ(read(5, 4).hex(), "6A83");  // was plastic 6985
	EXPECT_EQ(read(1, 9).hex(), "6A83");  // SFI exists, record absent
	EXPECT_EQ(read(9, 1).hex(), "6A83");  // was Oshchad 6A82 for absent SFI
}

TEST_F(Read, PseReadsSharedRecords) {
	addShared(p, 1, 1, H("70034F01119000"));
	apdu(p, selectPse());
	EXPECT_EQ(read(1, 1).hex(), "70034F01119000");
	EXPECT_EQ(read(1, 2).hex(), "6A83");
}

// ---------------------------------------------------------------- GET DATA
class GetData : public Core {
   protected:
	CeProfile* p;
	CeApp* a;
	void SetUp() override {
		Core::SetUp();
		p = minimalProfile();
		a = &p->apps[0];
		a->atc = 0x0102;
		apdu(p, selectAid(*a));
	}
	std::string gd(uint8_t p1, uint8_t p2) {
		return apdu(p, Bytes{0x80, 0xCA, p1, p2, 0x00}).hex();
	}
};

TEST_F(GetData, NoAppSelected) {
	p->sel = CE_SEL_NONE;
	EXPECT_EQ(gd(0x9F, 0x36), "6A88");
}

TEST_F(GetData, AtcPinTryAndUnknown) {
	EXPECT_EQ(gd(0x9F, 0x36), "9F360201029000");
	EXPECT_EQ(gd(0x9F, 0x17), "9F170103" "9000");
	a->pinTry = 2;
	EXPECT_EQ(gd(0x9F, 0x17), "9F170102" "9000");
	EXPECT_EQ(gd(0x9F, 0x99), "6A88");
	EXPECT_EQ(gd(0x00, 0x36), "6A88");
}

TEST_F(GetData, FromAppRecords) {
	/* Book C-2 / Book 3: GET DATA returns primitives present in EF records. */
	addRecord(a, 1, 1, H("7005" "5F2802" "0840" "9000"));
	addRecord(a, 1, 2, H("7004" "5702" "1234" "9000"));
	EXPECT_EQ(gd(0x5F, 0x28), "5F280208409000");
	/* 1-byte tag 57 via GET DATA P1=57 P2=00 */
	EXPECT_EQ(apdu(p, Bytes{0x80, 0xCA, 0x57, 0x00, 0x00}).hex(),
			  "570212349000");
	/* ISO 7816-4: 1-byte tag in P2 when P1=00 */
	EXPECT_EQ(apdu(p, Bytes{0x80, 0xCA, 0x00, 0x57, 0x00}).hex(),
			  "570212349000");
	EXPECT_EQ(gd(0x9F, 0x07), "6A88");
}

TEST_F(GetData, LongFormRecordTemplate) {
	/* Outer 70 with 81-length must still yield primitives (was always 6A88). */
	a->numRecords = 0;
	addRecord(a, 1, 1, H("7081" "05" "5A03" "112233"));
	EXPECT_EQ(apdu(p, Bytes{0x80, 0xCA, 0x5A, 0x00, 0x00}).hex(),
			  "5A031122339000");
	/* Tag with 81-length value (no outer 70). */
	a->numRecords = 0;
	addRecord(a, 1, 1, H("5A81" "03" "112233"));
	EXPECT_EQ(apdu(p, Bytes{0x80, 0xCA, 0x5A, 0x00, 0x00}).hex(),
			  "5A031122339000");
	/* 82-length form with value length >255 → skip (6A88). */
	a->numRecords = 0;
	addRecord(a, 1, 1, H("5A82" "0100" "00"));
	EXPECT_EQ(apdu(p, Bytes{0x80, 0xCA, 0x5A, 0x00, 0x00}).hex(), "6A88");
	/* nb==0 long-form → break. */
	a->numRecords = 0;
	addRecord(a, 1, 1, H("5A80"));
	EXPECT_EQ(apdu(p, Bytes{0x80, 0xCA, 0x5A, 0x00, 0x00}).hex(), "6A88");
}

TEST_F(GetData, WalkStopsOnMalformedRecordTlvs) {
	/* Cover GET DATA walk edges: truncated 2-byte tag, long-form len, overrun. */
	a->numRecords = 0;
	addRecord(a, 1, 1, H("9F"));  // 2-byte tag cut off mid-tag → break
	EXPECT_EQ(gd(0x9F, 0x51), "6A88");
	a->numRecords = 0;
	addRecord(a, 1, 1, H("5A81"));  // long-form length → break
	EXPECT_EQ(apdu(p, Bytes{0x80, 0xCA, 0x5A, 0x00, 0x00}).hex(), "6A88");
	a->numRecords = 0;
	addRecord(a, 1, 1, H("5A05" "112233"));  // value overruns → break
	EXPECT_EQ(apdu(p, Bytes{0x80, 0xCA, 0x5A, 0x00, 0x00}).hex(), "6A88");
	/* 2-byte tag complete then EOF before length. */
	a->numRecords = 0;
	addRecord(a, 1, 1, H("9F51"));
	EXPECT_EQ(gd(0x9F, 0x51), "6A88");
}

TEST_F(Core, CccWithoutKeysIs6985) {
	CeProfile* p = minimalProfile();
	apdu(p, selectAid(p->apps[0]));
	EXPECT_EQ(apdu(p, H("80" "2A" "8E" "80" "00")).hex(), "6985");
	p->sel = CE_SEL_NONE;
	EXPECT_EQ(apdu(p, H("80" "2A" "8E" "80" "00")).hex(), "6A82");
}

TEST_F(GetData, OshchadWalls) {
	/* DOCS-PURE: Oshchad invent GET DATA map disabled — Book 3 missing → 6A88.
	 * ATC (9F36) still served from app state (documented GET DATA). */
	a->flags |= CE_FLAG_CRM_OSHCHAD;
	EXPECT_EQ(gd(0x9F, 0x36), "9F360201029000");
	EXPECT_EQ(gd(0x9F, 0x4D), "6A88");
	EXPECT_EQ(gd(0x9F, 0x13), "6A88");
	EXPECT_EQ(gd(0x9F, 0x14), "6A88");  // was invent 00
	EXPECT_EQ(gd(0x9F, 0x23), "6A88");
	EXPECT_EQ(gd(0x9F, 0x4F), "6A88");
	for (uint8_t b = 0x70; b <= 0x79; b++) {
		EXPECT_EQ(apdu(p, Bytes{0x80, 0xCA, 0x9F, b, 0x00}).hex(), "6A88");
	}
	EXPECT_EQ(gd(0x9F, 0x7E), "6A88");
	EXPECT_EQ(gd(0x9F, 0x80), "6A88");
}

TEST_F(GetData, QvsdcNoInventedMap) {
	/* Book 3: qVSDC GET DATA only from card records — no Raif invent map. */
	a->flags |= CE_FLAG_QVSDC;
	EXPECT_EQ(gd(0x9F, 0x51), "6A88");
	EXPECT_EQ(gd(0x9F, 0x4F), "6A88");
	a->numRecords = 1;
	a->records[0].sfi = 1;
	a->records[0].rec = 1;
	Bytes rec = H("70");
	Bytes body = H("9F51020941");
	rec.push_back((uint8_t)body.size());
	rec.insert(rec.end(), body.begin(), body.end());
	rec.push_back(0x90);
	rec.push_back(0x00);
	ASSERT_LE(rec.size(), sizeof(a->records[0].data));
	memcpy(a->records[0].data, rec.data(), rec.size());
	a->records[0].len = (uint16_t)rec.size();
	EXPECT_EQ(apdu(p, H("80CA9F5100")).hex(), "9F510209419000");
	EXPECT_EQ(gd(0x00, 0x13), "6A88");
}

// ------------------------------------------------- INTERNAL AUTHENTICATE
class InternalAuth : public Core {
   protected:
	CeProfile* p;
	CeApp* a;
	void SetUp() override {
		Core::SetUp();
		p = minimalProfile();
		a = &p->apps[0];
		a->atc = 9;
	}
	Rapdu ia(const Bytes& ddol) {
		Bytes c = H("00880000");
		c.push_back((uint8_t)ddol.size());
		c.insert(c.end(), ddol.begin(), ddol.end());
		c.push_back(0);
		return apdu(p, c);
	}
};

TEST_F(InternalAuth, NoAppSelected) {
	EXPECT_EQ(ia(H("11223344")).hex(), "6A88");
}

TEST_F(InternalAuth, ErrorStatuses) {
	apdu(p, selectAid(*a));
	EXPECT_EQ(apdu(p, H("0088000000")).hex(), "6985");	// Lc = 0
	EXPECT_EQ(apdu(p, H("00880000041122")).hex(), "6985");	// short frame
	EXPECT_EQ(ia(H("11223344")).hex(), "6A88");			// no ICC key
	setRsaKey(a, 128);
	a->iccNLen = a->iccDLen = 40;  // unusable key length
	EXPECT_EQ(ia(H("11223344")).hex(), "6985");
}

static void checkDda(CeApp* a, const Rapdu& r, const Bytes& ddol, uint16_t atc) {
	ASSERT_EQ(r.sw(), 0x9000);
	ASSERT_EQ(r.v[0], 0x77);
	Bytes sig;
	ASSERT_TRUE(tlvGet(r.v, 0x9F4B, &sig));
	ASSERT_EQ(sig.size(), a->iccNLen);
	Bytes plain;
	ASSERT_TRUE(recoverSig(a, sig, &plain));
	size_t nic = a->iccNLen;
	EXPECT_EQ(plain[0], 0x6A);
	EXPECT_EQ(plain[1], 0x05);
	EXPECT_EQ(plain[nic - 1], 0xBC);
	EXPECT_EQ(plain[2], 0x01);
	EXPECT_EQ(plain[3], 0x09);	// LDD
	EXPECT_EQ(plain[4], 0x08);	// LDN
	EXPECT_EQ(plain[5], atc >> 8);	// IDN = ATC || 0..
	EXPECT_EQ(plain[6], atc & 0xFF);
	Bytes body(plain.begin() + 1, plain.begin() + nic - 21);
	Bytes hash(plain.begin() + nic - 21, plain.begin() + nic - 1);
	EXPECT_EQ(hash, sha1(cat({body, ddol})));
}

TEST_F(InternalAuth, ShortAndLongSignatureEncodings) {
	apdu(p, selectAid(*a));
	Bytes ddol = H("11223344");
	setRsaKey(a, 96);  // < 128 bytes: 1-byte length
	Rapdu r = ia(ddol);
	checkDda(a, r, ddol, 9);
	EXPECT_EQ(r.v[1], 3 + 96);  // 77 | 9F4B 60 <96>
	setRsaKey(a, 128);  // 128 bytes: 81 80 form
	r = ia(ddol);
	checkDda(a, r, ddol, 9);
	EXPECT_EQ(r.v[1], 0x81);
	EXPECT_EQ(r.v[2], 4 + 128);
}

TEST_F(InternalAuth, DynamicNumberUsesMkIdnWhenPresent) {
	apdu(p, selectAid(*a));
	setRsaKey(a, 128);
	Rapdu plainIdn = ia(H("11223344"));
	a->flags |= CE_FLAG_HAS_IDN;
	for (int i = 0; i < 16; i++) a->mkIdn[i] = (uint8_t)(0x30 + i);
	Rapdu encIdn = ia(H("11223344"));
	EXPECT_EQ(encIdn.sw(), 0x9000);
	EXPECT_NE(plainIdn.hex(), encIdn.hex());
}

TEST_F(InternalAuth, ResponseTooLargeForBufferIs6985) {
	apdu(p, selectAid(*a));
	setRsaKey(a, 256);  // may fail in dda_sign; still expect 6985
	EXPECT_EQ(ia(H("11223344")).hex(), "6985");
	/* 248 B SDAD: sign OK, outer 77+SW exceeds CE_MAX_APDU_REC → 6985. */
	setRsaKey(a, 248);
	EXPECT_EQ(ia(H("11223344")).hex(), "6985");
}
