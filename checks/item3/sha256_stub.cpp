// Contract stub for CSHA256 used by the item-3 SLH-DSA harness. It replaces sha256.cpp.
//   Write(data, len): requires data[0..len) readable (both ends are read); returns *this; no
//     effect on the modelled state.
//   Finalize(hash): requires hash[0..32) writable; ensures every hash[i] is an arbitrary byte.
// Every digest SHA-256 can produce is allowed, so memory safety under the stub implies it
// under SHA-256.
#include "crypto/sha256.h"
unsigned char nondet_uchar();
CSHA256::CSHA256() : bytes(0) {}
CSHA256& CSHA256::Write(const unsigned char* data, size_t len)
{
    if (len) {
        volatile unsigned char a = data[0];
        volatile unsigned char b = data[len - 1];
        (void)a; (void)b;
    }
    return *this;
}
void CSHA256::Finalize(unsigned char hash[OUTPUT_SIZE])
{
    for (size_t i = 0; i < OUTPUT_SIZE; i++) hash[i] = nondet_uchar();
}
CSHA256& CSHA256::Reset() { bytes = 0; return *this; }
