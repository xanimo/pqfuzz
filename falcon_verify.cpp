// Verify-only differential harness: in-house Falcon-512 verifier against
// PQClean falcon-512 (clean), which takes the compressed and the padded form.
// Input: [0] flags, [1..2] msglen (capped), pk, msg, sig = rest.
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "crypto/falcon512.h"
extern "C" {
int PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(const uint8_t* sig, size_t siglen, const uint8_t* m, size_t mlen, const uint8_t* pk);
int PQCLEAN_randombytes(uint8_t* out, size_t outlen) { memset(out, 0, outlen); return 0; }
}
enum { PK = 897 };
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 3 + (size_t)PK) return 0;
    const uint8_t flags = data[0];
    size_t mlen = (((size_t)data[1] << 8) | data[2]) % 513;
    size_t p = 3;
    const uint8_t* pk = data + p; p += PK;
    if (p + mlen > size) return 0;
    const uint8_t* msg = data + p; p += mlen;
    size_t siglen = size - p;
    size_t pklen = (flags & 1) ? PK - 1 : PK;
    uint8_t* pkc = (uint8_t*)malloc(pklen); memcpy(pkc, pk, pklen);
    uint8_t* sigc = (uint8_t*)malloc(siglen ? siglen : 1); memcpy(sigc, data + p, siglen);
    int d = Falcon512Verify(pkc, pklen, msg, mlen, sigc, siglen) ? 1 : 0;
    int r = 0;
    if (pklen == PK) r = PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(sigc, siglen, msg, mlen, pkc) == 0;
    free(pkc); free(sigc);
    if (d != r) {
        fprintf(stderr, "DISAGREE: in-house=%d reference=%d pklen=%zu siglen=%zu mlen=%zu\n", d, r, pklen, siglen, mlen);
        abort();
    }
    return 0;
}
