// ctgrind-style constant-time harness. Key material and signing randomness are marked
// undefined with memcheck client requests; memcheck then reports every conditional branch,
// memory address or syscall argument that depends on them.
// usage: ct <mldsa44|mldsa87|slhdsa|falcon-sign|falcon-keygen> <iterations>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "crypto/falcon512.h"
#include "crypto/mldsa44.h"
#include "crypto/mldsa87.h"
#include "crypto/slhdsa_sha2_128s.h"

#define SECRET(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define PUBLIC(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))

static void fill(unsigned char* p, size_t n, unsigned int tag)
{
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(i * 131 + tag * 29 + 7);
}

template <size_t PK, size_t SK, size_t SIG,
          void (*KEYGEN)(const unsigned char*, unsigned char*, unsigned char*),
          bool (*SIGN)(const unsigned char*, const unsigned char*, size_t, const unsigned char*, size_t,
                       const unsigned char*, unsigned char*)>
static void mldsa(unsigned int iters, size_t l, size_t k, size_t sbytes, size_t t0bytes)
{
    for (unsigned int it = 0; it < iters; it++) {
        unsigned char seed[32], pk[PK], sk[SK], rnd[32], msg[33], sig[SIG];
        fill(seed, sizeof seed, it);
        KEYGEN(seed, pk, sk);
        fill(rnd, sizeof rnd, it + 1000);
        fill(msg, sizeof msg, it + 2000);
        // secret: K (sk[32..64)), s1, s2, t0 (sk[128..)) and rnd. rho and tr are public.
        SECRET(sk + 32, 32);
        SECRET(sk + 128, (l + k) * sbytes + k * t0bytes);
        SECRET(rnd, sizeof rnd);
        bool ok = SIGN(sk, msg, sizeof msg, NULL, 0, rnd, sig);
        PUBLIC(sig, sizeof sig);
        PUBLIC(&ok, sizeof ok);
        if (!ok) { puts("sign failed"); exit(1); }
    }
}

int main(int argc, char** argv)
{
    if (argc != 3) return 2;
    const char* s = argv[1];
    unsigned int iters = (unsigned int)atoi(argv[2]);
    if (!strcmp(s, "mldsa44")) {
        mldsa<MLDSA44_PUBLICKEY_BYTES, MLDSA44_SECRETKEY_BYTES, MLDSA44_SIG_BYTES, MLDSA44KeyGen, MLDSA44Sign>(iters, 4, 4, 96, 416);
    } else if (!strcmp(s, "mldsa87")) {
        mldsa<MLDSA87_PUBLICKEY_BYTES, MLDSA87_SECRETKEY_BYTES, MLDSA87_SIG_BYTES, MLDSA87KeyGen, MLDSA87Sign>(iters, 7, 8, 96, 416);
    } else if (!strcmp(s, "slhdsa")) {
        for (unsigned int it = 0; it < iters; it++) {
            unsigned char seed[48], pk[32], sk[64], rnd[16], msg[33], sig[SLHDSA_SHA2_128S_SIG_BYTES];
            fill(seed, sizeof seed, it);
            SLHDSASHA2128sKeyGen(seed, pk, sk);
            fill(rnd, sizeof rnd, it + 1000);
            fill(msg, sizeof msg, it + 2000);
            // secret: SK.seed, SK.prf and opt_rand. PK.seed and PK.root (sk[32..64)) are public.
            SECRET(sk, 32);
            SECRET(rnd, sizeof rnd);
            bool ok = SLHDSASHA2128sSign(sk, msg, sizeof msg, NULL, 0, rnd, sig);
            PUBLIC(sig, sizeof sig);
            PUBLIC(&ok, sizeof ok);
            if (!ok) { puts("sign failed"); exit(1); }
        }
    } else if (!strcmp(s, "falcon-sign") || !strcmp(s, "falcon-keygen")) {
        const bool kg = !strcmp(s, "falcon-keygen");
        for (unsigned int it = 0; it < iters; it++) {
            unsigned char seed[FALCON512_SIGN_SEED_BYTES], pk[FALCON512_VERIFY_PUBLICKEY_BYTES];
            unsigned char sk[FALCON512_SIGN_SECRETKEY_BYTES], nonce[FALCON512_SIGN_NONCE_BYTES];
            unsigned char sseed[FALCON512_SIGN_SEED_BYTES], msg[33], sig[FALCON512_SIGN_MAX_SIG_BYTES];
            size_t siglen = 0;
            fill(seed, sizeof seed, it);
            if (kg) SECRET(seed, sizeof seed);
            Falcon512KeyGen(seed, pk, sk);
            if (kg) {
                // the public key is output; the secret key stays secret and is not looked at
                PUBLIC(pk, sizeof pk);
                continue;
            }
            fill(nonce, sizeof nonce, it + 1000);
            fill(sseed, sizeof sseed, it + 3000);
            fill(msg, sizeof msg, it + 2000);
            // secret: the key body (the header byte sk[0] is public) and the signing seed.
            SECRET(sk + 1, sizeof sk - 1);
            SECRET(sseed, sizeof sseed);
            bool ok = Falcon512Sign(sk, msg, sizeof msg, nonce, sseed, sig, &siglen);
            PUBLIC(&ok, sizeof ok);
            PUBLIC(&siglen, sizeof siglen);
            PUBLIC(sig, sizeof sig);
            if (!ok) { puts("sign failed"); exit(1); }
        }
    } else {
        return 2;
    }
    puts("done");
    return 0;
}
