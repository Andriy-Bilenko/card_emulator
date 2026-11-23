/*
 * Test-only hooks that live inside engine translation units compiled with
 * -DCE_HOST_TEST (they need access to file-static state).
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

/* ce_profile.cpp: in-memory "SPIFFS" blob for /t6.bin */
void ceHostFsReset();
void ceHostFsSetFail(bool mountFail, bool openFail, bool shortWrite);
void ceHostFsSetBlob(const uint8_t* b, size_t n);
size_t ceHostFsGetBlob(uint8_t* b, size_t cap);
bool ceHostFsHave();
