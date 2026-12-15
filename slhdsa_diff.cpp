// Key generation and signing: in-house SLH-DSA-SHA2-128s against slhdsa-c.
// Input: 48 seed bytes, [48] flags, [49] ctxlen, 16 addrnd, ctx, msg = rest (capped).
// Requires the same public key, secret key and signature bytes, and each verifier to accept.
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "crypto/slhdsa_sha2_128s.h"
extern "C" {
#include "slh_dsa.h"
}
enum { PK = 32, SK = 64, SIG = 7856 };
static void die(const char* what) { fprintf(stderr, "DISAGREE: %s\n", what); abort(); }
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 66) return 0;
    const uint8_t* seed = data;
    const uint8_t flags = data[48];
    size_t ctxlen = data[49];
    const uint8_t* addrnd = (flags & 1) ? data + 50 : NULL;
    size_t p = 66;
    if (p + ctxlen > size) return 0;
    const uint8_t* ctx = data + p; p += ctxlen;
    size_t mlen = size - p; if (mlen > 512) mlen = 512;
    const uint8_t* msg = data + p;

    uint8_t pk1[PK], sk1[SK], pk2[PK], sk2[SK];
    SLHDSASHA2128sKeyGen(seed, pk1, sk1);
    if (slh_keygen_internal(sk2, pk2, seed, seed + 16, seed + 32, &slh_dsa_sha2_128s) != 0) die("reference keygen failed");
    if (memcmp(pk1, pk2, PK)) die("public key");
    if (memcmp(sk1, sk2, SK)) die("secret key");

    uint8_t* s1 = (uint8_t*)malloc(SIG); uint8_t* s2 = (uint8_t*)malloc(SIG);
    if (!SLHDSASHA2128sSign(sk1, msg, mlen, ctx, ctxlen, addrnd, s1)) die("in-house sign failed");
    if (slh_sign(s2, msg, mlen, ctx, ctxlen, sk2, addrnd, &slh_dsa_sha2_128s) != SIG) die("reference sign length");
    if (memcmp(s1, s2, SIG)) die("signature");
    if (!SLHDSASHA2128sVerify(pk1, PK, msg, mlen, ctx, ctxlen, s1, SIG)) die("in-house rejects");
    if (slh_verify(msg, mlen, s1, SIG, ctx, ctxlen, pk1, &slh_dsa_sha2_128s) != 1) die("reference rejects");
    free(s1); free(s2);
    return 0;
}
