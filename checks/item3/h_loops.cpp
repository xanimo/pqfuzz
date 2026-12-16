// Item 3, the loops whose trip count depends on hash output. Each harness includes the
// unmodified translation unit so the anonymous-namespace function can be called with the
// buffer sizes its callers in the verify path use. The hash stub is unconstrained.
#if defined(MLDSA44)
#include "crypto/mldsa44.cpp"
#elif defined(MLDSA87)
#include "crypto/mldsa87.cpp"
#else
#include "crypto/falcon512.cpp"
#endif
unsigned char nondet_uchar();
size_t nondet_size();
#include <stdlib.h>
int main()
{
#if defined(REJ)
    unsigned char rho[32];
    Poly a;
    RejNTTPoly(a, rho, nondet_uchar(), nondet_uchar());
#elif defined(SIB)
    unsigned char seed[CTILDE];
    Poly c;
    SampleInBall(c, seed);
#elif defined(DECOMP)
    // the call in Falcon512Verify: body = sig + 41, bodyLen = siglen - 41 for any siglen > 41
    size_t len = nondet_size();
    __ESBMC_assume(len >= 1);
    unsigned char* in = (unsigned char*)malloc(len);
    __ESBMC_assume(in != 0);
    uint32_t s2[N], norm;
    size_t used = Decompress(s2, norm, in, len);
    __ESBMC_assert(used <= len, "Decompress reports no more bytes than it was given");
#elif defined(KEYBITS)
    // the key decode in Falcon512Verify: 512 values of 14 bits from pk + 1, 896 bytes
    unsigned char* pk = (unsigned char*)malloc(FALCON512_VERIFY_PUBLICKEY_BYTES - 1);
    __ESBMC_assume(pk != 0);
    BitReader keyBits(pk, FALCON512_VERIFY_PUBLICKEY_BYTES - 1);
    uint32_t h[N];
    for (unsigned int i = 0; i < N; i++)
        if (!keyBits.Read(14, h[i]) || h[i] >= Q) return 0;
#elif defined(HTP)
    unsigned char nonce[NONCE], msg[1];
    uint32_t c[N];
    HashToPoint(c, nonce, msg, 1);
#endif
    return 0;
}
