#include "Adafruit_PN532.h"

#include <string.h>

static uint32_t gMillis = 0;

uint32_t millis() { return gMillis++; }
void hostSetMillis(uint32_t ms) { gMillis = ms; }
void hostAdvanceMillis(uint32_t ms) { gMillis += ms; }

bool Adafruit_PN532::tgGetInitiatorCommand(uint8_t *buf, uint16_t *len,
                                           uint16_t timeoutMs) {
  if (rx.empty()) {
    /* idle reader: time passes, nothing received (err 0 = timeout) */
    hostAdvanceMillis(timeoutMs);
    lastErr = 0;
    lastSt = 0;
    return false;
  }
  Rx r = rx.front();
  rx.pop_front();
  lastErr = r.err;
  lastSt = r.st;
  if (!r.ok)
    return false;
  uint16_t n = (uint16_t)r.data.size();
  if (n > *len)
    n = *len;
  if (n)
    memcpy(buf, r.data.data(), n);
  *len = n;
  return true;
}

bool Adafruit_PN532::tgResponseToInitiator(const uint8_t *buf, uint16_t len) {
  tx.emplace_back(buf, buf + len);
  bool ok = true;
  if (!txResults.empty()) {
    ok = txResults.front();
    txResults.pop_front();
  }
  if (ok) {
    lastErr = 0;
    lastSt = 0;
  } else {
    lastErr = txErr;
    lastSt = txSt;
  }
  if (onTx)
    onTx(*this);
  return ok;
}

bool Adafruit_PN532::tgPopPending(uint8_t *buf, uint16_t *len) {
  if (!pendingValid)
    return false;
  uint16_t n = (uint16_t)pending.size();
  if (n > *len)
    n = *len;
  if (n)
    memcpy(buf, pending.data(), n);
  *len = n;
  pendingValid = false;
  return true;
}
