// Times one verification of each algorithm on the consensus message (a 32-byte
// digest under the 22-byte context) against ECDSA in libsecp256k1.
// usage: bench [shrincs_verify inputs]. Prints the best of five passes in microseconds.
// Each input named is an accepted file of corpus/shrincs, timed through ShrincsVerify.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <vector>
#include <secp256k1.h>
#include "crypto/falcon512.h"
#include "crypto/mldsa44.h"
#include "crypto/mldsa87.h"
#include "crypto/slhdsa_sha2_128s.h"
#include "crypto/shrincs.h"
static double now() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
template <typename F> static double best(int n, F f)
{
    double b = 1e30;
    for (int pass = 0; pass < 5; pass++) {
        double t0 = now();
        for (int i = 0; i < n; i++) if (!f()) { printf("verify failed\n"); return -1; }
        double t = (now() - t0) / n; if (t < b) b = t;
    }
    return b;
}
int main(int argc, char** argv)
{
    const unsigned char* ctx = (const unsigned char*)"dogecoin-checksigpq-v1";
    unsigned char dg[32], seed[48]; for (int i = 0; i < 32; i++) dg[i] = (unsigned char)(i * 7 + 1); for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 3);

    secp256k1_context* sc = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    secp256k1_pubkey epk; secp256k1_ecdsa_signature esig;
    secp256k1_ec_pubkey_create(sc, &epk, seed); secp256k1_ecdsa_sign(sc, &esig, dg, seed, NULL, NULL);
    unsigned char pkser[33], der[72]; size_t pl = 33, dl = 72;
    secp256k1_ec_pubkey_serialize(sc, pkser, &pl, &epk, SECP256K1_EC_COMPRESSED);
    secp256k1_ecdsa_signature_serialize_der(sc, der, &dl, &esig);
    // parse the key and the signature each time, as a script check does
    double e = best(20000, [&] { secp256k1_pubkey p; secp256k1_ecdsa_signature s;
        return secp256k1_ec_pubkey_parse(sc, &p, pkser, pl) && secp256k1_ecdsa_signature_parse_der(sc, &s, der, dl) && secp256k1_ecdsa_verify(sc, &s, dg, &p); });

    std::vector<unsigned char> fpk(897), fsk(1281), fsig(752); size_t fl = 0;
    Falcon512KeyGen(seed, fpk.data(), fsk.data());
    unsigned char fmsg[56]; fmsg[0] = 0; fmsg[1] = 22; memcpy(fmsg + 2, ctx, 22); memcpy(fmsg + 24, dg, 32);
    unsigned char nonce[40] = {1}, ss[48] = {2};
    do { ss[1]++; } while (!Falcon512Sign(fsk.data(), fmsg, 56, nonce, ss, fsig.data(), &fl) || fl > 666);
    fsig.resize(666, 0); for (size_t i = fl; i < 666; i++) fsig[i] = 0;
    double f = best(20000, [&] { return Falcon512Verify(fpk.data(), 897, fmsg, 56, fsig.data(), 666); });

    std::vector<unsigned char> p44(1312), s44(2560), g44(2420), p87(2592), s87(4896), g87(4627); unsigned char rnd[32] = {0};
    MLDSA44KeyGen(seed, p44.data(), s44.data()); MLDSA44Sign(s44.data(), dg, 32, ctx, 22, rnd, g44.data());
    MLDSA87KeyGen(seed, p87.data(), s87.data()); MLDSA87Sign(s87.data(), dg, 32, ctx, 22, rnd, g87.data());
    double m44 = best(5000, [&] { return MLDSA44Verify(p44.data(), 1312, dg, 32, ctx, 22, g44.data(), 2420); });
    double m87 = best(3000, [&] { return MLDSA87Verify(p87.data(), 2592, dg, 32, ctx, 22, g87.data(), 4627); });

    unsigned char hpk[32], hsk[64]; std::vector<unsigned char> hsig(7856);
    SLHDSASHA2128sKeyGen(seed, hpk, hsk); SLHDSASHA2128sSign(hsk, dg, 32, ctx, 22, NULL, hsig.data());
    double h = best(300, [&] { return SLHDSASHA2128sVerify(hpk, 32, dg, 32, ctx, 22, hsig.data(), 7856); });

    printf("algorithm           us/verify  x ecdsa  sigops\n");
    printf("ecdsa secp256k1     %9.1f  %7.2f  1\n", e, 1.0);
    printf("falcon-512          %9.1f  %7.2f  1\n", f, f / e);
    printf("ml-dsa-44           %9.1f  %7.2f  3\n", m44, m44 / e);
    printf("ml-dsa-87           %9.1f  %7.2f  8\n", m87, m87 / e);
    printf("slh-dsa-sha2-128s   %9.1f  %7.2f  20\n", h, h / e);
    for (int a = 1; a < argc; a++) {
        FILE* fp = fopen(argv[a], "rb"); if (!fp) { perror(argv[a]); return 2; }
        std::vector<unsigned char> b(8192); b.resize(fread(b.data(), 1, b.size(), fp)); fclose(fp);
        if (b.size() < 52) return 2;
        size_t cl = b[1], ml = (((size_t)b[2] << 8) | b[3]) % 513, o = 52 + cl + ml;
        if (o >= b.size()) return 2;
        const unsigned char* sg = b.data() + o; size_t sl = b.size() - o;
        double t = best(300, [&] { return ShrincsVerify(b.data() + 4, 48, b.data() + 52 + cl, ml, b.data() + 52, cl, sg, sl); });
        char name[32];
        if (sg[0] == 255) snprintf(name, sizeof(name), "shrincs stateless"); else snprintf(name, sizeof(name), "shrincs depth %d", 255 - sg[0]);
        printf("%-19s %9.1f  %7.2f  16\n", name, t, t / e);
    }
    return 0;
}
