// Item 3 harness for SLHDSASHA2128sVerify: arbitrary bytes at every length the fuzz harness
// (slhdsa_verify.cpp) can pass, each buffer its own allocation of exactly the stated length.
#include <stdlib.h>
#include "crypto/slhdsa_sha2_128s.h"
size_t nondet_size();
unsigned char nondet_uchar();
int main()
{
    const size_t PK = SLHDSA_SHA2_128S_PUBLICKEY_BYTES;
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
    bool r = SLHDSASHA2128sVerify(pk, pklen, msg, mlen, ctx, ctxlen, sig, siglen);
    (void)r;
    return 0;
}
