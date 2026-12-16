// Item 3 harness for MLDSA44Verify / MLDSA87Verify: arbitrary bytes at every length the fuzz
// harness (mldsa_verify.cpp) can pass. Each buffer is its own allocation of exactly the
// stated length, so a read past a stated length is a bounds violation even where the fuzz
// harness would have read into a neighbouring field.
#include <stdlib.h>
#include "crypto/mldsa44.h"
#include "crypto/mldsa87.h"
size_t nondet_size();
unsigned char nondet_uchar();
#if SET == 44
#define PK MLDSA44_PUBLICKEY_BYTES
#define VERIFY MLDSA44Verify
#else
#define PK MLDSA87_PUBLICKEY_BYTES
#define VERIFY MLDSA87Verify
#endif
int main()
{
    size_t pklen = (nondet_uchar() & 1) ? PK - 1 : PK;
    size_t ctxlen = nondet_size();
    __ESBMC_assume(ctxlen <= 255);
    size_t mlen = nondet_size();
    __ESBMC_assume(mlen <= 512);
    size_t siglen = nondet_size(); // any value

    unsigned char* pk = (unsigned char*)malloc(pklen);
    unsigned char* ctx = (unsigned char*)malloc(ctxlen ? ctxlen : 1);
    unsigned char* msg = (unsigned char*)malloc(mlen ? mlen : 1);
    unsigned char* sig = (unsigned char*)malloc(siglen ? siglen : 1);
    __ESBMC_assume(pk && ctx && msg && sig);
    bool r = VERIFY(pk, pklen, msg, mlen, ctx, ctxlen, sig, siglen);
#if defined(NONVACUITY)
    // must fail: an accepting path exists under the harness assumptions and the stub
    __ESBMC_assert(!r, "verify never accepts");
#endif
    (void)r;
    return 0;
}
