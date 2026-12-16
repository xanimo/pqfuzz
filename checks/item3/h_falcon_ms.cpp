// Item 3 harness for Falcon512Verify: arbitrary bytes at every length the fuzz harness
// (falcon_verify.cpp) can pass, each buffer its own allocation of exactly the stated length.
#include <stdlib.h>
#include "crypto/falcon512.h"
size_t nondet_size();
unsigned char nondet_uchar();
int main()
{
    const size_t PK = FALCON512_VERIFY_PUBLICKEY_BYTES;
    size_t pklen = (nondet_uchar() & 1) ? PK - 1 : PK;
    size_t mlen = nondet_size();
    __ESBMC_assume(mlen <= 512);
    size_t siglen = nondet_size(); // any value
    unsigned char* pk = (unsigned char*)malloc(pklen);
    unsigned char* msg = (unsigned char*)malloc(mlen ? mlen : 1);
    unsigned char* sig = (unsigned char*)malloc(siglen ? siglen : 1);
    __ESBMC_assume(pk && msg && sig);
    bool r = Falcon512Verify(pk, pklen, msg, mlen, sig, siglen);
    (void)r;
    return 0;
}
