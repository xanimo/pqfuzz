// Verify-only differential harness: in-house SLH-DSA-SHA2-128s verifier
// against PQ Code Package slhdsa-c.
// Input: [0] flags, [1] ctxlen, [2..3] msglen (capped), pk, ctx, msg, sig = rest.
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "crypto/slhdsa_sha2_128s.h"
extern "C" {
#include "slh_dsa.h"
}
enum { PK = 32, SIG = 7856 };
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
    size_t siglen = size - p;
    size_t pklen = (flags & 1) ? PK - 1 : PK;
    uint8_t* pkc = (uint8_t*)malloc(pklen); memcpy(pkc, pk, pklen);
    uint8_t* sigc = (uint8_t*)malloc(siglen ? siglen : 1); memcpy(sigc, data + p, siglen);
    int d = SLHDSASHA2128sVerify(pkc, pklen, msg, mlen, ctx, ctxlen, sigc, siglen) ? 1 : 0;
    int r = 0;
    // The reference takes the signature length; the key is a fixed size.
    if (pklen == PK) r = slh_verify(msg, mlen, sigc, siglen, ctx, ctxlen, pkc, &slh_dsa_sha2_128s) == 1;
    free(pkc); free(sigc);
    if (d != r) {
        fprintf(stderr, "DISAGREE: in-house=%d reference=%d pklen=%zu siglen=%zu ctxlen=%zu mlen=%zu\n", d, r, pklen, siglen, ctxlen, mlen);
        abort();
    }
    return 0;
}
