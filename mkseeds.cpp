// Writes valid (pk, ctx, msg, sig) tuples in mldsa_verify's input layout.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>
#ifndef SET
#define SET 44
#endif
#define CAT_(a,b,c) a##b##c
#define CAT(a,b,c) CAT_(a,b,c)
#define OWN(f) CAT(MLDSA, SET, f)
#if SET == 44
#include "crypto/mldsa44.h"
enum { PK = 1312, SK = 2560, SIG = 2420 };
#else
#include "crypto/mldsa87.h"
enum { PK = 2592, SK = 4896, SIG = 4627 };
#endif
int main(int argc, char** argv)
{
    if (argc < 3) return 1;
    int n = atoi(argv[2]);
    for (int i = 0; i < n; i++) {
        uint8_t seed[32] = {0}, rnd[32] = {0}, pk[PK], sk[SK], sig[SIG];
        seed[0] = (uint8_t)i; seed[1] = (uint8_t)(i >> 8); seed[31] = SET;
        rnd[0] = (uint8_t)(i * 7);
        size_t ctxlen = (i * 37) % 256, mlen = (i * 53) % 513;
        if (i % 5 == 0) ctxlen = 0;
        if (i % 7 == 0) mlen = 0;
        std::vector<uint8_t> ctx(ctxlen), msg(mlen);
        for (size_t j = 0; j < ctxlen; j++) ctx[j] = (uint8_t)(i + j);
        for (size_t j = 0; j < mlen; j++) msg[j] = (uint8_t)(i * 3 + j);
        OWN(KeyGen)(seed, pk, sk);
        if (!OWN(Sign)(sk, msg.data(), mlen, ctx.data(), ctxlen, rnd, sig)) return 2;
        if (!OWN(Verify)(pk, PK, msg.data(), mlen, ctx.data(), ctxlen, sig, SIG)) return 3;
        std::string path = std::string(argv[1]) + "/seed_" + std::to_string(i);
        FILE* f = fopen(path.c_str(), "wb"); if (!f) return 4;
        uint8_t h[4] = {0, (uint8_t)ctxlen, (uint8_t)(mlen >> 8), (uint8_t)mlen};
        fwrite(h, 1, 4, f); fwrite(pk, 1, PK, f); fwrite(ctx.data(), 1, ctxlen, f);
        fwrite(msg.data(), 1, mlen, f); fwrite(sig, 1, SIG, f); fclose(f);
    }
    return 0;
}
