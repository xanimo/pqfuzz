// Writes a valid (pk, msg, sig) for ML-DSA-44, ML-DSA-87 and SLH-DSA-SHA2-128s as C arrays,
// produced by the in-house KeyGen and Sign, and checks each verifies.
#include "crypto/mldsa44.h"
#include "crypto/mldsa87.h"
#include "crypto/slhdsa_sha2_128s.h"
#include <stdio.h>
#include <string.h>
static void arr(FILE* f, const char* name, const unsigned char* p, size_t n)
{
    fprintf(f, "unsigned char %s[%zu] = {", name, n);
    for (size_t i = 0; i < n; i++) fprintf(f, "%s%u", i ? "," : "", p[i]);
    fprintf(f, "};\n");
}
int main()
{
    unsigned char seed[64], rnd[32] = {0};
    for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(i * 37 + 11);
    const unsigned char msg[] = "pqfuzz final comparison";
    const size_t ml = sizeof(msg) - 1;
    {
        static unsigned char pk[MLDSA44_PUBLICKEY_BYTES], sk[MLDSA44_SECRETKEY_BYTES], sig[MLDSA44_SIG_BYTES];
        MLDSA44KeyGen(seed, pk, sk);
        if (!MLDSA44Sign(sk, msg, ml, NULL, 0, rnd, sig) || !MLDSA44Verify(pk, sizeof pk, msg, ml, NULL, 0, sig, sizeof sig)) return 1;
        FILE* f = fopen("tuple44.h", "w"); arr(f, "pk", pk, sizeof pk); arr(f, "msg", msg, ml); arr(f, "sig", sig, sizeof sig); fclose(f);
    }
    {
        static unsigned char pk[MLDSA87_PUBLICKEY_BYTES], sk[MLDSA87_SECRETKEY_BYTES], sig[MLDSA87_SIG_BYTES];
        MLDSA87KeyGen(seed, pk, sk);
        if (!MLDSA87Sign(sk, msg, ml, NULL, 0, rnd, sig) || !MLDSA87Verify(pk, sizeof pk, msg, ml, NULL, 0, sig, sizeof sig)) return 2;
        FILE* f = fopen("tuple87.h", "w"); arr(f, "pk", pk, sizeof pk); arr(f, "msg", msg, ml); arr(f, "sig", sig, sizeof sig); fclose(f);
    }
    {
        static unsigned char pk[SLHDSA_SHA2_128S_PUBLICKEY_BYTES], sk[SLHDSA_SHA2_128S_SECRETKEY_BYTES], sig[SLHDSA_SHA2_128S_SIG_BYTES];
        SLHDSASHA2128sKeyGen(seed, pk, sk);
        if (!SLHDSASHA2128sSign(sk, msg, ml, NULL, 0, rnd, sig) || !SLHDSASHA2128sVerify(pk, sizeof pk, msg, ml, NULL, 0, sig, sizeof sig)) return 3;
        FILE* f = fopen("tuple_slh.h", "w"); arr(f, "pk", pk, sizeof pk); arr(f, "msg", msg, ml); arr(f, "sig", sig, sizeof sig); fclose(f);
    }
    puts("three valid tuples written");
    return 0;
}
