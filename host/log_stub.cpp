/*
 * Host replacement for log.cpp: LOG lines go to stderr when CE_HOST_LOG=1,
 * otherwise they are dropped (quiet test output).
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "log.h"

static bool logEnabled() {
	static int on = -1;
	if (on < 0) {
		const char* e = getenv("CE_HOST_LOG");
		on = (e && *e && *e != '0') ? 1 : 0;
	}
	return on == 1;
}

void log(const char* fmt, ...) {
	char buf[220];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (logEnabled()) fprintf(stderr, "LOG %s\n", buf);
}

void logHex(const char* label, const uint8_t* data, size_t len) {
	if (!logEnabled()) return;
	fprintf(stderr, "LOG %s len=%u hex=", label, (unsigned)len);
	for (size_t i = 0; i < len; i++) fprintf(stderr, "%02X", data[i]);
	fputc('\n', stderr);
}
