// Verify-only differential harness: the in-house ML-DSA verifier against
// mldsa-native on raw (pk, ctx, msg, sig). No keygen or signing per run.
// Seeds from mkseeds are valid tuples, so mutation starts from accepted input.
//
// Input: [0] flags, [1] ctxlen, [2..3] msglen (capped), pk, ctx, msg, sig = rest.
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#ifndef SET
#define SET 44
#endif
#define CAT_(a,b,c) a##b##c
#define CAT(a,b,c) CAT_(a,b,c)
#define REF(f) CAT(PQCP_MLDSA_NATIVE_MLDSA, SET, _##f)
#define OWN(f) CAT(MLDSA, SET, f)
#if SET == 44
#include "crypto/mldsa44.h"
enum { PK = 1312, SIG = 2420 };
#else
#include "crypto/mldsa87.h"
enum { PK = 2592, SIG = 4627 };
#endif
extern "C" {
int REF(verify)(const uint8_t* sig, const uint8_t* m, size_t mlen, const uint8_t* ctx, size_t ctxlen, const uint8_t* pk);
int randombytes(uint8_t* out, size_t outlen) { memset(out, 0, outlen); return 0; }
}
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4 + (size_t)PK) return 0;
    const uint8_t flags = data[0];
    size_t ctxlen = data[1];
    size_t mlen = (((size_t)data[2] << 8) | data[3]) % 513;
    size_t p = 4;
    const uint8_t* pk = data + p; p += PK;
    if (p + ctxlen + mlen > size) return 0;
    const uint8_t* ctx = data + p; p += ctxlen;
    const uint8_t* msg = data + p; p += mlen;
    const uint8_t* sig = data + p;
    size_t siglen = size - p;
    // A short public key is a rejection by definition; the reference takes a fixed size.
    size_t pklen = (flags & 1) ? PK - 1 : PK;
    // Copies sized exactly, so ASan sees any read past the stated lengths.
    uint8_t* pkc = (uint8_t*)malloc(pklen ? pklen : 1); memcpy(pkc, pk, pklen);
    uint8_t* sigc = (uint8_t*)malloc(siglen ? siglen : 1); memcpy(sigc, sig, siglen);
    int d = OWN(Verify)(pkc, pklen, msg, mlen, ctx, ctxlen, sigc, siglen) ? 1 : 0;
    int r = 0;
    if (pklen == PK && siglen == SIG) r = REF(verify)(sigc, msg, mlen, ctx, ctxlen, pkc) == 0;
    free(pkc); free(sigc);
    if (d != r) {
        fprintf(stderr, "DISAGREE: in-house=%d reference=%d pklen=%zu siglen=%zu ctxlen=%zu mlen=%zu\n", d, r, pklen, siglen, ctxlen, mlen);
        abort();
    }
    return 0;
}
