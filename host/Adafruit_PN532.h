/*
 * Scriptable fake of the Adafruit_PN532 target-mode API used by
 * ce_isodep.cpp (tgGetInitiatorCommand / tgResponseToInitiator / ...).
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#include <deque>
#include <functional>
#include <vector>

#include "arduino_compat.hpp"

class Adafruit_PN532 {
   public:
	struct Rx {
		std::vector<uint8_t> data;
		bool ok = true;
		uint8_t err = 0;
		uint8_t st = 0;
	};

	/* ---- API used by ce_isodep.cpp ---- */
	bool tgGetInitiatorCommand(uint8_t* buf, uint16_t* len, uint16_t timeoutMs);
	bool tgResponseToInitiator(const uint8_t* buf, uint16_t len);
	bool tgPopPending(uint8_t* buf, uint16_t* len);
	uint8_t tgLastErr() const { return lastErr; }
	uint8_t tgLastStatus() const { return lastSt; }

	/* ---- test controls ---- */
	std::deque<Rx> rx;						  /* frames the "reader" sends */
	std::vector<std::vector<uint8_t>> tx;	  /* frames the card sent */
	std::deque<bool> txResults;				  /* per-send result; default true */
	uint8_t txErr = 4, txSt = 0x29;			  /* err/status reported on tx fail */
	std::function<void(Adafruit_PN532&)> onTx;	/* hook after each tx */
	bool pendingValid = false;
	std::vector<uint8_t> pending;
	uint8_t lastErr = 0, lastSt = 0;

	void pushRx(const std::vector<uint8_t>& d) {
		Rx r;
		r.data = d;
		rx.push_back(r);
	}
	void pushRxFail(uint8_t err, uint8_t st) {
		Rx r;
		r.ok = false;
		r.err = err;
		r.st = st;
		rx.push_back(r);
	}
};
