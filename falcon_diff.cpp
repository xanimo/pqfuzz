// Key generation and signing: in-house Falcon-512 against PQClean falcon-512 (clean).
// Input: 48 keygen seed, 40 nonce, 48 signing seed, msg = rest (capped).
// PQClean draws the seed, the nonce and the signing seed from randombytes, which
// this file supplies from the input in that order. Requires the same keys, the
// same success of signing and the same signature bytes, and each verifier to accept.
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "crypto/falcon512.h"
static const uint8_t* g_rand; static size_t g_left;
extern "C" {
int PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(uint8_t* pk, uint8_t* sk);
int PQCLEAN_FALCON512_CLEAN_crypto_sign_signature(uint8_t* sig, size_t* siglen, const uint8_t* m, size_t mlen, const uint8_t* sk);
int PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(const uint8_t* sig, size_t siglen, const uint8_t* m, size_t mlen, const uint8_t* pk);
int PQCLEAN_randombytes(uint8_t* out, size_t outlen)
{
    if (outlen > g_left) { fprintf(stderr, "randombytes: asked for more than supplied\n"); abort(); }
    memcpy(out, g_rand, outlen); g_rand += outlen; g_left -= outlen; return 0;
}
}
enum { PK = 897, SK = 1281, MAXSIG = 752 };
static void die(const char* what) { fprintf(stderr, "DISAGREE: %s\n", what); abort(); }
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 136) return 0;
    const uint8_t* kseed = data; const uint8_t* nonce = data + 48; const uint8_t* sseed = data + 88;
    const uint8_t* msg = data + 136; size_t mlen = size - 136; if (mlen > 512) mlen = 512;

    uint8_t pk1[PK], sk1[SK], pk2[PK], sk2[SK];
    Falcon512KeyGen(kseed, pk1, sk1);
    g_rand = kseed; g_left = 48;
    if (PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk2, sk2) != 0) die("reference keygen failed");
    if (memcmp(pk1, pk2, PK)) die("public key");
    if (memcmp(sk1, sk2, SK)) die("secret key");

    uint8_t s1[MAXSIG], s2[MAXSIG]; size_t l1 = 0, l2 = 0;
    bool ok1 = Falcon512Sign(sk1, msg, mlen, nonce, sseed, s1, &l1);
    g_rand = nonce; g_left = 88;
    bool ok2 = PQCLEAN_FALCON512_CLEAN_crypto_sign_signature(s2, &l2, msg, mlen, sk2) == 0;
    if (ok1 != ok2) die("signing success");
    if (!ok1) return 0;
    if (l1 != l2) die("signature length");
    if (memcmp(s1, s2, l1)) die("signature");
    if (!Falcon512Verify(pk1, PK, msg, mlen, s1, l1)) die("in-house rejects");
    if (PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(s1, l1, msg, mlen, pk1) != 0) die("reference rejects");
    return 0;
}
