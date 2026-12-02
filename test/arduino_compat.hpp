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

uint32_t millis();
void hostSetMillis(uint32_t ms);
void hostAdvanceMillis(uint32_t ms);
