// Item 3 harness for SLHDSASHA2128sVerifyInternal, which is everything SLHDSASHA2128sVerify
// runs after building M' = 0 || ctxlen || ctx || msg. M' has length 2 + ctxlen + mlen, so with
// the fuzz harness's ranges its length is 2..769; it is its own exact-length allocation here.
#include <stdlib.h>
#include "crypto/slhdsa_sha2_128s.h"
size_t nondet_size();
unsigned char nondet_uchar();
int main()
{
    const size_t PK = SLHDSA_SHA2_128S_PUBLICKEY_BYTES;
    size_t pklen = (nondet_uchar() & 1) ? PK - 1 : PK;
    size_t mplen = nondet_size();
    __ESBMC_assume(mplen >= 2 && mplen <= 2 + 255 + 512);
    size_t siglen = nondet_size(); // any value
    unsigned char* pk = (unsigned char*)malloc(pklen);
    unsigned char* mp = (unsigned char*)malloc(mplen);
    unsigned char* sig = (unsigned char*)malloc(siglen ? siglen : 1);
    __ESBMC_assume(pk && mp && sig);
    bool r = SLHDSASHA2128sVerifyInternal(pk, pklen, mp, mplen, sig, siglen);
#if defined(NONVACUITY)
    __ESBMC_assert(!r, "verify never accepts");
#endif
    (void)r;
    return 0;
}
