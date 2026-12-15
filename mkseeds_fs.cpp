// Writes valid seeds for falcon_verify (-DFALCON) or slhdsa_verify.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>
#ifdef FALCON
#include "crypto/falcon512.h"
#else
#include "crypto/slhdsa_sha2_128s.h"
#endif
static void put(const std::string& path, const std::vector<std::vector<uint8_t> >& parts)
{
    FILE* f = fopen(path.c_str(), "wb"); if (!f) exit(4);
    for (size_t i = 0; i < parts.size(); i++) fwrite(parts[i].data(), 1, parts[i].size(), f);
    fclose(f);
}
int main(int argc, char** argv)
{
    if (argc < 3) return 1;
    int n = atoi(argv[2]);
    for (int i = 0; i < n; i++) {
        size_t mlen = (i * 53) % 513; if (i % 7 == 0) mlen = 0;
        std::vector<uint8_t> msg(mlen);
        for (size_t j = 0; j < mlen; j++) msg[j] = (uint8_t)(i * 3 + j);
        std::string base = std::string(argv[1]) + "/seed_" + std::to_string(i);
#ifdef FALCON
        uint8_t kseed[48] = {0}, nonce[40] = {0}, sseed[48] = {0};
        kseed[0] = (uint8_t)(i / 4); kseed[47] = 0xF5; nonce[0] = (uint8_t)i; sseed[0] = (uint8_t)i; sseed[1] = 1;
        std::vector<uint8_t> pk(897), sk(1281), sig(752); size_t siglen = 0;
        Falcon512KeyGen(kseed, pk.data(), sk.data());
        while (!Falcon512Sign(sk.data(), msg.data(), mlen, nonce, sseed, sig.data(), &siglen)) { nonce[1]++; sseed[2]++; }
        sig.resize(siglen);
        if (!Falcon512Verify(pk.data(), 897, msg.data(), mlen, sig.data(), siglen)) return 3;
        std::vector<uint8_t> h(3); h[0] = 0; h[1] = (uint8_t)(mlen >> 8); h[2] = (uint8_t)mlen;
        put(base, {h, pk, msg, sig});
        if (siglen <= 666) { std::vector<uint8_t> pad(sig); pad.resize(666, 0);
            if (!Falcon512Verify(pk.data(), 897, msg.data(), mlen, pad.data(), 666)) return 5;
            put(base + "_padded", {h, pk, msg, pad}); }
#else
        size_t ctxlen = (i * 37) % 256; if (i % 5 == 0) ctxlen = 0;
        std::vector<uint8_t> ctx(ctxlen);
        for (size_t j = 0; j < ctxlen; j++) ctx[j] = (uint8_t)(i + j);
        uint8_t seed[48] = {0}; seed[0] = (uint8_t)i; seed[47] = 0x5D;
        std::vector<uint8_t> pk(32), sk(64), sig(7856);
        SLHDSASHA2128sKeyGen(seed, pk.data(), sk.data());
        if (!SLHDSASHA2128sSign(sk.data(), msg.data(), mlen, ctx.data(), ctxlen, NULL, sig.data())) return 2;
        if (!SLHDSASHA2128sVerify(pk.data(), 32, msg.data(), mlen, ctx.data(), ctxlen, sig.data(), 7856)) return 3;
        std::vector<uint8_t> h(4); h[0] = 0; h[1] = (uint8_t)ctxlen; h[2] = (uint8_t)(mlen >> 8); h[3] = (uint8_t)mlen;
        put(base, {h, pk, ctx, msg, sig});
#endif
    }
    return 0;
}
