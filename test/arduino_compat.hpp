/*
 * Host-test replacement for the bits of Arduino.h used by the pivot engine.
 * Only built with -DCE_HOST_TEST; the device build uses the real Arduino core.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef PROGMEM
#define PROGMEM
#endif
#ifndef F
#define F(x) (x)
#endif

/* Fake monotonic clock (ms): +1 per millis() call, plus whatever tests / the
 * fake PN532 add (see host/pn532_stub.cpp) -- time-based loops always end. */
uint32_t millis();
void hostSetMillis(uint32_t ms);
void hostAdvanceMillis(uint32_t ms);
