#include "test_util.h"

#include <dirent.h>
#include <stdio.h>
#include <string.h>

#include <string>
#include <vector>

#include "mbedtls/bignum.h"
#include "mbedtls/md.h"
#include "mbedtls/rsa.h"

namespace cetest {

/* xorshift: deterministic "entropy" so the test key is reproducible */
static int detRng(void* st, unsigned char* out, size_t n) {
	uint64_t* s = (uint64_t*)st;
	for (size_t i = 0; i < n; i++) {
		*s ^= *s << 13;
		*s ^= *s >> 7;
		*s ^= *s << 17;
		out[i] = (unsigned char)(*s >> 24);
	}
	return 0;
}

void setRsaKey(CeApp* a, size_t nbytes) {
	struct Key {
		std::vector<uint8_t> n, d;
	};
	static std::vector<std::pair<size_t, Key>> cache;
	for (auto& kv : cache) {
		if (kv.first == nbytes) {
			memcpy(a->iccN, kv.second.n.data(), nbytes);
			memcpy(a->iccD, kv.second.d.data(), nbytes);
			a->iccNLen = a->iccDLen = (uint8_t)nbytes;
			a->iccE[0] = 0x01;
			a->iccE[1] = 0x00;
			a->iccE[2] = 0x01;
			a->iccELen = 3;
			a->flags |= CE_FLAG_HAS_ICC;
			return;
		}
	}
	// mbedTLS 3.6 gen_key refuses < 1024 bits, so build (N, D) from two primes.
	uint64_t st = 0x9E3779B97F4A7C15ull ^ nbytes;
	const size_t nbits = nbytes * 8;
	mbedtls_mpi P, Q, N, D, E, P1, Q1, G, L, T;
	mbedtls_mpi_init(&P);
	mbedtls_mpi_init(&Q);
	mbedtls_mpi_init(&N);
	mbedtls_mpi_init(&D);
	mbedtls_mpi_init(&E);
	mbedtls_mpi_init(&P1);
	mbedtls_mpi_init(&Q1);
	mbedtls_mpi_init(&G);
	mbedtls_mpi_init(&L);
	mbedtls_mpi_init(&T);
	mbedtls_mpi_lset(&E, 65537);
	Key k;
	k.n.resize(nbytes);
	k.d.resize(nbytes);
	bool done = false;
	for (int attempt = 0; attempt < 200 && !done; attempt++) {
		if (mbedtls_mpi_gen_prime(&P, nbits / 2, 0, detRng, &st) != 0 ||
			mbedtls_mpi_gen_prime(&Q, nbits / 2, 0, detRng, &st) != 0)
			abort();
		if (mbedtls_mpi_cmp_mpi(&P, &Q) == 0) continue;
		mbedtls_mpi_mul_mpi(&N, &P, &Q);
		if (mbedtls_mpi_bitlen(&N) != nbits) continue;
		mbedtls_mpi_sub_int(&P1, &P, 1);
		mbedtls_mpi_sub_int(&Q1, &Q, 1);
		mbedtls_mpi_gcd(&G, &P1, &Q1);
		mbedtls_mpi_mul_mpi(&T, &P1, &Q1);
		mbedtls_mpi_div_mpi(&L, nullptr, &T, &G);
		mbedtls_mpi_gcd(&G, &E, &L);
		if (mbedtls_mpi_cmp_int(&G, 1) != 0) continue;
		if (mbedtls_mpi_inv_mod(&D, &E, &L) != 0) continue;
		done = mbedtls_mpi_write_binary(&N, k.n.data(), nbytes) == 0 &&
			   mbedtls_mpi_write_binary(&D, k.d.data(), nbytes) == 0;
	}
	mbedtls_mpi_free(&P);
	mbedtls_mpi_free(&Q);
	mbedtls_mpi_free(&N);
	mbedtls_mpi_free(&D);
	mbedtls_mpi_free(&E);
	mbedtls_mpi_free(&P1);
	mbedtls_mpi_free(&Q1);
	mbedtls_mpi_free(&G);
	mbedtls_mpi_free(&L);
	mbedtls_mpi_free(&T);
	if (!done) {
		fprintf(stderr, "RSA key construction failed (%zu bytes)\n", nbytes);
		abort();
	}
	cache.emplace_back(nbytes, k);
	setRsaKey(a, nbytes);
}

bool recoverSig(const CeApp* a, const Bytes& sig, Bytes* plain) {
	mbedtls_mpi S, N, E, R;
	mbedtls_mpi_init(&S);
	mbedtls_mpi_init(&N);
	mbedtls_mpi_init(&E);
	mbedtls_mpi_init(&R);
	size_t k = a->iccNLen;
	bool ok = sig.size() == k &&
			  mbedtls_mpi_read_binary(&S, sig.data(), k) == 0 &&
			  mbedtls_mpi_read_binary(&N, a->iccN, k) == 0 &&
			  mbedtls_mpi_read_binary(&E, a->iccE, a->iccELen) == 0 &&
			  mbedtls_mpi_exp_mod(&R, &S, &E, &N, nullptr) == 0;
	if (ok) {
		plain->assign(k, 0);
		ok = mbedtls_mpi_write_binary(&R, plain->data(), k) == 0;
	}
	mbedtls_mpi_free(&S);
	mbedtls_mpi_free(&N);
	mbedtls_mpi_free(&E);
	mbedtls_mpi_free(&R);
	return ok;
}

Bytes sha1(const Bytes& in) {
	Bytes out(20);
	mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), in.data(), in.size(),
			   out.data());
	return out;
}

static bool unpackBlobFile(const std::string& path, CeProfile* p) {
	FILE* f = fopen(path.c_str(), "rb");
	if (!f) return false;
	static uint8_t buf[CE_MAX_BLOB];
	size_t n = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	return ceProfileUnpack(buf, n, p);
}

bool loadKitBlob(const char* name, CeProfile* p) {
	/* Exact stem, then COLLIS_/GENERATED_ prefix, then unique substring match. */
	std::string exact = std::string(CE_TEST_BLOB_DIR) + "/" + name + ".bin";
	if (unpackBlobFile(exact, p)) return true;

	DIR* d = opendir(CE_TEST_BLOB_DIR);
	if (!d) return false;
	std::string suffix = std::string("_") + name + ".bin";
	std::string needle = name;
	std::string hit;
	int hits = 0;
	while (dirent* e = readdir(d)) {
		const char* fn = e->d_name;
		size_t len = strlen(fn);
		if (len < 5 || strcmp(fn + len - 4, ".bin") != 0) continue;
		std::string stem(fn, len - 4);
		bool match = false;
		if (stem.size() >= needle.size() + 1) {
			std::string sfx = std::string("_") + needle;
			if (stem.size() >= sfx.size() &&
				stem.compare(stem.size() - sfx.size(), sfx.size(), sfx) == 0)
				match = true;
		}
		if (!match && stem.find(needle) != std::string::npos) match = true;
		if (!match) continue;
		hits++;
		hit = std::string(CE_TEST_BLOB_DIR) + "/" + fn;
		if (stem.size() >= suffix.size() - 4 &&
			stem.compare(stem.size() - needle.size(), needle.size(), needle) ==
				0) {
			/* Prefer exact suffix *_name over loose substring. */
			closedir(d);
			return unpackBlobFile(hit, p);
		}
	}
	closedir(d);
	if (hits == 1) return unpackBlobFile(hit, p);
	return false;
}

}  // namespace cetest
