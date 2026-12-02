#include <gtest/gtest.h>

#include "ce_isodep.h"
#include "test_util.h"

using namespace cetest;

namespace {

Bytes blk(uint8_t pcb, const Bytes &rest = Bytes()) {
  Bytes b{pcb};
  b.insert(b.end(), rest.begin(), rest.end());
  return b;
}
const Bytes kRatsNoCid = H("E080"); // FSDI=8 (256), CID 0
const Bytes kAts = H("0578808000");
const Bytes kSelect = H("00A4040000");

} // namespace

class Isodep : public ::testing::Test {
protected:
  Adafruit_PN532 dev;
  void SetUp() override {
    resetAll();
    ceIsodepReset();
    ceIsodepSetInfMax(0);
    ceIsodepAttach(&dev);
  }
  void TearDown() override { ceIsodepAttach(nullptr); }

  // Run the RATS handshake and consume the first C-APDU
  void activate(const Bytes &rats = kRatsNoCid) {
    dev.pushRx(rats);
    dev.pushRx(blk(0x02, kSelect));
    uint8_t cmd[64];
    uint16_t n = sizeof(cmd);
    ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 1000));
    dev.tx.clear();
  }
};

TEST_F(Isodep, RatsAnswersAtsAndDeliversApdu) {
  dev.pushRx(kRatsNoCid);
  dev.pushRx(blk(0x02, kSelect));
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_EQ(Bytes(cmd, cmd + n), kSelect);
  ASSERT_EQ(dev.tx.size(), 1u);
  EXPECT_EQ(dev.tx[0], kAts);
  EXPECT_EQ(ceIsodepInfMax(), 250); // 256-1 clamped to 250
  EXPECT_FALSE(ceIsodepRfDead());
}

TEST_F(Isodep, InfMaxFollowsFsdAndCidAndForce) {
  activate(H("E000")); // FSDI 0 -> 16 bytes, n = 15 -> clamp to 16
  EXPECT_EQ(ceIsodepInfMax(), 16);
  activate(H("E050")); // FSDI 5 -> 64, n = 63
  EXPECT_EQ(ceIsodepInfMax(), 63);
  activate(H("E052")); // CID 2 follows: overhead 2 -> 62
  EXPECT_EQ(ceIsodepInfMax(), 62);
  activate(H("E0F0")); // FSDI 15 clamps to table end (256)
  EXPECT_EQ(ceIsodepInfMax(), 250);
  ceIsodepSetInfMax(64);
  EXPECT_EQ(ceIsodepInfMax(), 64);
}

TEST_F(Isodep, RatsRetransmissionReAnswersAts) {
  activate();
  dev.pushRx(kRatsNoCid); // POS lost our ATS
  dev.pushRx(blk(0x03, kSelect));
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 1000));
  ASSERT_EQ(dev.tx.size(), 1u);
  EXPECT_EQ(dev.tx[0], kAts);
}

TEST_F(Isodep, ShortRatsFrameFails) {
  dev.pushRx(H("E0"));
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_EQ(n, 0);
}

TEST_F(Isodep, AtsTxFailureFailsReceive) {
  dev.txResults = {false};
  dev.txSt = 0x01; // benign status: not a dead RF
  dev.pushRx(kRatsNoCid);
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_FALSE(ceIsodepRfDead());
}

TEST_F(Isodep, IgnoresEmptyRblockSblockAndUnknownBlocks) {
  activate();
  dev.pushRx(Bytes());            // empty frame
  dev.pushRx(blk(0xA2));          // R(ACK)
  dev.pushRx(blk(0xF2, H("01"))); // S(WTX) response
  dev.pushRx(blk(0x40));          // reserved block type
  dev.pushRx(blk(0x02, kSelect));
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_EQ(Bytes(cmd, cmd + n), kSelect);
}

TEST_F(Isodep, DeselectEndsSession) {
  activate();
  dev.pushRx(blk(0xC2));
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_TRUE(ceIsodepRfDead());
  ASSERT_FALSE(dev.tx.empty());
  EXPECT_EQ(dev.tx.back()[0] & 0xF7, 0xC2); // S(DESELECT) reply
  n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_EQ(n, 0);
}

TEST_F(Isodep, DeselectWithCidRepliesWithCid) {
  activate(H("E081")); // CID 1
  dev.pushRx(blk(0xCA, H("01")));
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_TRUE(ceIsodepRfDead());
  ASSERT_FALSE(dev.tx.empty());
  EXPECT_EQ(dev.tx.back(), H("CA01"));
}

TEST_F(Isodep, DuplicateChainedIBlockIsAckedAgain) {
  activate();
  dev.pushRx(blk(0x12, Bytes(10, 0xAA)));
  dev.pushRx(blk(0x12, Bytes(10, 0xAA))); // reader missed our R(ACK)
  dev.pushRx(blk(0x03, Bytes(5, 0xBB)));
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_EQ(n, 15); // the duplicate was not appended
  ASSERT_EQ(dev.tx.size(), 2u);
  EXPECT_EQ(dev.tx[0], H("A2"));
  EXPECT_EQ(dev.tx[1], H("A2"));
}

TEST_F(Isodep, DuplicateChainedIBlockAckFailureAborts) {
  activate();
  dev.pushRx(blk(0x12, Bytes(10, 0xAA)));
  dev.pushRx(blk(0x12, Bytes(10, 0xAA)));
  dev.txResults = {true, false};
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 1000));
}

TEST_F(Isodep, DuplicateIBlockIsNotReassembled) {
  activate();
  dev.pushRx(blk(0x02, H("00A4")));
  dev.pushRx(blk(0x02, H("0400"))); // same block number -> ignored as dup
  dev.pushRx(blk(0x03, H("0400"
                         "07A0000000041010"))); // new block completes
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  /* First I-block alone is a complete (non-MI) frame -> returns early. */
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_EQ(Bytes(cmd, cmd + n), H("00A4"));
}

TEST_F(Isodep, HardRfErrorMarksDeadButBenignErrorDoesNot) {
  activate();
  dev.pushRxFail(4, 0x02); // err 4 but not a "dead" status
  dev.pushRxFail(1, 0x29); // dead status but wrong err
  dev.pushRx(blk(0x02, kSelect));
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_FALSE(ceIsodepRfDead());
  for (uint8_t st : {0x1D, 0x28, 0x29, 0x2A}) {
    ceIsodepReset();
    dev.rx.clear();
    dev.pushRxFail(4, st);
    n = sizeof(cmd);
    EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 1000));
    EXPECT_TRUE(ceIsodepRfDead()) << "st=" << (int)st;
  }
}

TEST_F(Isodep, ReceiveChainingSendsRack) {
  activate();
  Bytes a(100, 0xAA), b(50, 0xBB);
  dev.pushRx(blk(0x12, a)); // MI, block 0
  dev.pushRx(blk(0x03, b)); // last
  uint8_t cmd[256];
  uint16_t n = sizeof(cmd);
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_EQ(n, 150);
  EXPECT_EQ(cmd[0], 0xAA);
  EXPECT_EQ(cmd[149], 0xBB);
  ASSERT_EQ(dev.tx.size(), 1u);
  EXPECT_EQ(dev.tx[0], H("A2"));
}

TEST_F(Isodep, ReceiveChainingWithCidAndRackFailure) {
  activate(H("E081")); // CID 1
  dev.pushRx(blk(0x12, H("01"
                         "AABB")));
  dev.pushRx(blk(0x03, H("01"
                         "CC")));
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_EQ(Bytes(cmd, cmd + n), H("AABBCC"));
  EXPECT_EQ(dev.tx[0], H("A201")); // R(ACK) carries the CID
  // R(ACK) transmit failure aborts reception
  dev.tx.clear();
  dev.txResults = {false};
  dev.txSt = 0x01;
  dev.pushRx(blk(0x12, H("01"
                         "AABB")));
  n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 1000));
}

TEST_F(Isodep, FrameWithCidButNoCidByteIsIgnored) {
  activate(H("E081"));
  dev.pushRx(blk(0x02)); // I-block, CID mode but nothing after PCB
  dev.pushRx(blk(0x02, cat({H("01"), kSelect})));
  uint8_t cmd[64];
  uint16_t n = sizeof(cmd);
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_EQ(Bytes(cmd, cmd + n), kSelect);
}

TEST_F(Isodep, ReceiveOverflowAndTruncation) {
  activate();
  dev.pushRx(blk(0x12, Bytes(250, 1))); // block 0
  dev.pushRx(blk(0x13, Bytes(250, 1))); // block 1
  dev.pushRx(blk(0x12, Bytes(250, 1))); // block 0 again, new data
  uint8_t cmd[600];
  uint16_t n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 1000)); // 750 > 512
  // result larger than the caller's buffer is truncated
  dev.rx.clear();
  dev.pushRx(blk(0x02, Bytes(20, 7)));
  n = 10;
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 1000));
  EXPECT_EQ(n, 10);
}

TEST_F(Isodep, ReceiveTimesOutAndRejectsBadArgs) {
  uint8_t cmd[8];
  uint16_t n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 0)); // default 5 s, nothing comes
  EXPECT_EQ(n, 0);
  n = 0;
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 10));
  n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(nullptr, &n, 10));
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, nullptr, 10));
}

// ---------------------------------------------------------------- activation
TEST_F(Isodep, OnActivatedWithoutDeviceFails) {
  ceIsodepAttach(nullptr);
  EXPECT_FALSE(ceIsodepOnActivated(100));
  EXPECT_FALSE(ceIsodepWtx(1));
  EXPECT_FALSE(ceIsodepSendApdu(kSelect.data(), kSelect.size()));
  uint8_t cmd[8];
  uint16_t n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 10));
}

TEST_F(Isodep, OnActivatedPendingRatsThenApdu) {
  dev.pendingValid = true;
  dev.pending = kRatsNoCid;
  dev.pushRx(blk(0x02, kSelect));
  ASSERT_TRUE(ceIsodepOnActivated(0));
  EXPECT_EQ(dev.tx.at(0), kAts);
  // prefetched APDU is handed out first, truncated to the caller's buffer
  uint8_t cmd[3];
  uint16_t n = sizeof(cmd);
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 10));
  EXPECT_EQ(n, 3);
  // and only once
  n = sizeof(cmd);
  EXPECT_FALSE(ceIsodepRecvApdu(cmd, &n, 10));
}

TEST_F(Isodep, OnActivatedPendingRatsAtsFailureIsSilent) {
  dev.pendingValid = true;
  dev.pending = kRatsNoCid;
  dev.txResults = {false};
  dev.txSt = 0x01;
  EXPECT_FALSE(ceIsodepOnActivated(500));
}

TEST_F(Isodep, OnActivatedPendingIblockIsSeed) {
  dev.pendingValid = true;
  dev.pending = blk(0x02, kSelect);
  ASSERT_TRUE(ceIsodepOnActivated(500));
  uint8_t cmd[16];
  uint16_t n = sizeof(cmd);
  ASSERT_TRUE(ceIsodepRecvApdu(cmd, &n, 10));
  EXPECT_EQ(Bytes(cmd, cmd + n), kSelect);
}

TEST_F(Isodep, OnActivatedWithoutPendingReadsFromAir) {
  dev.pushRx(kRatsNoCid);
  dev.pushRx(blk(0x02, H("00"))); // 1-byte APDU: INS logged as 0
  ASSERT_TRUE(ceIsodepOnActivated(500));
}

TEST_F(Isodep, OnActivatedTimesOut) {
  EXPECT_FALSE(ceIsodepOnActivated(0)); // default wait 2.5 s
  EXPECT_FALSE(ceIsodepOnActivated(300));
}

// ----------------------------------------------------------------------- WTX
TEST_F(Isodep, WtxFramesAndAnswers) {
  activate();
  dev.pushRx(blk(0xF2, H("01")));
  EXPECT_TRUE(ceIsodepWtx(0)); // power 0 -> 1
  EXPECT_EQ(dev.tx.back(), H("F201"));
  dev.pushRx(blk(0xF2, H("3B")));
  EXPECT_TRUE(ceIsodepWtx(200)); // clamped to 59
  EXPECT_EQ(dev.tx.back(), H("F23B"));
}

TEST_F(Isodep, WtxWithCidAndNoAnswerStillSucceeds) {
  activate(H("E081"));
  EXPECT_TRUE(ceIsodepWtx(2)); // reader silent: 800 ms of polling, ok
  EXPECT_EQ(dev.tx.back(), H("F20102"));
}

TEST_F(Isodep, WtxIgnoresNonSblockUntilTimeout) {
  activate();
  dev.pushRx(Bytes());
  dev.pushRx(blk(0x02, kSelect));
  EXPECT_TRUE(ceIsodepWtx(1));
}

TEST_F(Isodep, WtxFailsWhenSendFailsOrRfDies) {
  activate();
  dev.txResults = {false};
  dev.txSt = 0x01;
  EXPECT_FALSE(ceIsodepWtx(1)); // not quiet here -> logs
  dev.pushRxFail(4, 0x29);
  EXPECT_FALSE(ceIsodepWtx(1));
  EXPECT_TRUE(ceIsodepRfDead());
}

// ----------------------------------------------------------------------- send
TEST_F(Isodep, SendRejectsBadArgs) {
  activate();
  EXPECT_FALSE(ceIsodepSendApdu(nullptr, 4));
  EXPECT_FALSE(ceIsodepSendApdu(kSelect.data(), 0));
  Bytes big(513, 1);
  EXPECT_FALSE(ceIsodepSendApdu(big.data(), big.size()));
}

TEST_F(Isodep, SendSingleFrame) {
  activate();
  Bytes r = H("9F360200019000");
  ASSERT_TRUE(ceIsodepSendApdu(r.data(), r.size()));
  ASSERT_EQ(dev.tx.size(), 1u);
  EXPECT_EQ(dev.tx[0], blk(0x02, r)); // I-block; block 0 after first rx
}

TEST_F(Isodep, SendSingleFrameWithCid) {
  activate(H("E081"));
  Bytes r = H("9000");
  ASSERT_TRUE(ceIsodepSendApdu(r.data(), r.size()));
  EXPECT_EQ(dev.tx[0], H("22"
                         "01"
                         "9000"));
}

TEST_F(Isodep, SendChainsWithAck) {
  activate();
  Bytes r(300, 0x5A);
  dev.pushRx(blk(0xA3)); // R(ACK) block 1 (our block is 0)
  ASSERT_TRUE(ceIsodepSendApdu(r.data(), r.size()));
  ASSERT_EQ(dev.tx.size(), 2u);
  EXPECT_EQ(dev.tx[0].size(), 251u); // PCB + 250
  EXPECT_EQ(dev.tx[0][0], 0x12);     // MI + block 0
  EXPECT_EQ(dev.tx[1].size(), 51u);
  EXPECT_EQ(dev.tx[1][0], 0x03); // toggled to block 1, last
}

TEST_F(Isodep, SendChainingAckLoopIgnoresNoiseAndResendsOnRule11) {
  activate();
  ceIsodepSetInfMax(100);
  Bytes r(150, 0x11);
  dev.pushRxFail(0, 0);           // receive failure -> retry
  dev.pushRx(Bytes());            // unparsable
  dev.pushRx(blk(0xF2, H("01"))); // S-block ignored
  dev.pushRx(blk(0x02));          // I-block ignored
  dev.pushRx(blk(0xA2));          // R(ACK) with *our* block number -> resend
  dev.pushRx(blk(0xB3));          // R(NAK) other block: not an ACK
  dev.pushRx(blk(0xA3));          // R(ACK) other block: ack
  ASSERT_TRUE(ceIsodepSendApdu(r.data(), r.size()));
  ASSERT_EQ(dev.tx.size(), 3u); // frame1, resent frame1, frame2
  EXPECT_EQ(dev.tx[0], dev.tx[1]);
}

TEST_F(Isodep, SendChainingAckWithCid) {
  activate(H("E081"));
  ceIsodepSetInfMax(100);
  Bytes r(150, 0x11);
  dev.pushRx(blk(0xA3, H("01")));
  ASSERT_TRUE(ceIsodepSendApdu(r.data(), r.size()));
  EXPECT_EQ(dev.tx[0][0], 0x32); // MI | CID | block 0
  EXPECT_EQ(dev.tx[0][1], 0x01);
}

TEST_F(Isodep, SendChainingAckTimeout) {
  activate();
  Bytes r(300, 1);
  EXPECT_FALSE(ceIsodepSendApdu(r.data(), r.size())); // reader never ACKs
  dev.pushRx(blk(0xB3));                              // only NAKs
  dev.tx.clear();
  EXPECT_FALSE(ceIsodepSendApdu(r.data(), r.size()));
}

TEST_F(Isodep, SendChainingAckLoopStopsWhenRfDies) {
  activate();
  Bytes r(300, 1);
  dev.pushRxFail(4, 0x29);
  EXPECT_FALSE(ceIsodepSendApdu(r.data(), r.size()));
  EXPECT_TRUE(ceIsodepRfDead());
}

TEST_F(Isodep, SendRetriesThenSucceeds) {
  activate();
  dev.txResults = {false, false, true};
  dev.txSt = 0x01; // transient
  Bytes r = H("9000");
  EXPECT_TRUE(ceIsodepSendApdu(r.data(), r.size()));
  EXPECT_EQ(dev.tx.size(), 3u);
}

TEST_F(Isodep, SendGivesUpAfterThreeFailures) {
  activate();
  dev.txResults = {false, false, false};
  dev.txSt = 0x01;
  Bytes r = H("9000");
  EXPECT_FALSE(ceIsodepSendApdu(r.data(), r.size()));
  EXPECT_EQ(dev.tx.size(), 3u);
  EXPECT_FALSE(ceIsodepRfDead());
}

TEST_F(Isodep, SendAbortsWhenRfDiesDuringRetry) {
  activate();
  dev.txResults = {false}; // default status 0x29 = initiator released
  Bytes r = H("9000");
  EXPECT_FALSE(ceIsodepSendApdu(r.data(), r.size()));
  EXPECT_TRUE(ceIsodepRfDead());
  EXPECT_EQ(dev.tx.size(), 1u);
}
