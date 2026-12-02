#include "nfc_stub.h"

#include <string.h>

#include <deque>

#include "ce_mode.h"

static std::deque<std::vector<uint8_t>> gCmdQ;
static std::vector<std::vector<uint8_t>> gSent;
static std::vector<uint8_t> gLast;
static bool gFailSet = false;
static bool gRfDeadAlways = false;
static bool gRfDeadWhenEmpty = false;
static bool gRfDeadOnEmptyGet = false;
static int gWtx = 0;
static bool gLed = false;
static int gDeferred = 0;
static CeMode gMode = CE_MODE_WRITE;
static int gIdleAfter = 0;
static int gModeCalls = 0;

void led(bool on) { gLed = on; }

bool nfcGetData(uint8_t *cmd, uint8_t *cmdLen) {
  *cmdLen = 0;
  if (gCmdQ.empty()) {
    if (gRfDeadOnEmptyGet)
      gRfDeadAlways = true;
    return false;
  }
  std::vector<uint8_t> c = gCmdQ.front();
  gCmdQ.pop_front();
  if (c.empty() || c.size() > 255)
    return false;
  memcpy(cmd, c.data(), c.size());
  *cmdLen = (uint8_t)c.size();
  return true;
}

bool nfcSetData(const uint8_t *apdu, size_t apduLen) {
  if (gFailSet)
    return false;
  gLast.assign(apdu, apdu + apduLen);
  gSent.push_back(gLast);
  return true;
}

bool nfcWtx(uint8_t) {
  gWtx++;
  return true;
}

bool nfcRfDead() {
  return gRfDeadAlways || (gRfDeadWhenEmpty && gCmdQ.empty());
}

void nfcLogAsTargetDeferred() { gDeferred++; }

void hostNfcReset() {
  gCmdQ.clear();
  gSent.clear();
  gLast.clear();
  gFailSet = false;
  gRfDeadAlways = false;
  gRfDeadWhenEmpty = false;
  gRfDeadOnEmptyGet = false;
  gWtx = 0;
  gLed = false;
  gDeferred = 0;
  gMode = CE_MODE_WRITE;
  gIdleAfter = 0;
  gModeCalls = 0;
}
void hostNfcPushCmd(const uint8_t *cmd, size_t len) {
  gCmdQ.emplace_back(cmd, cmd + len);
}
void hostNfcPushCmd(const std::vector<uint8_t> &cmd) { gCmdQ.push_back(cmd); }
const std::vector<uint8_t> &hostNfcLastRapdu() { return gLast; }
const std::vector<std::vector<uint8_t>> &hostNfcAllRapdus() { return gSent; }
void hostNfcFailSet(bool fail) { gFailSet = fail; }
void hostNfcSetRfDead(bool always, bool whenEmpty) {
  gRfDeadAlways = always;
  gRfDeadWhenEmpty = whenEmpty;
}
void hostNfcSetRfDeadOnEmptyGet(bool v) { gRfDeadOnEmptyGet = v; }
int hostNfcWtxCount() { return gWtx; }
bool hostNfcLedState() { return gLed; }
int hostNfcDeferredLogCount() { return gDeferred; }

/* ---- ce_mode.h subset used by ce_emulate.cpp (device impl needs Serial) ----
 */
CeMode ceModeGet() {
  if (gIdleAfter && ++gModeCalls > gIdleAfter)
    return CE_MODE_READ;
  return gMode;
}
void ceModeSet(CeMode m) { gMode = m; }
void hostSetMode(uint8_t mode) { gMode = (CeMode)mode; }
void hostModeIdleAfter(int n) {
  gIdleAfter = n;
  gModeCalls = 0;
}
