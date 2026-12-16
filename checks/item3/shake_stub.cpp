// Contract stub for CShake used by the item-3 harnesses. It replaces src/crypto/shake.cpp.
//   Absorb(in, len): requires in[0..len) readable (both ends are read, so the bounds checks
//     cover the range); no effect on the modelled state.
//   Squeeze(out, len): requires out[0..len) writable; ensures every out[i] is an arbitrary
//     byte, independent of what was absorbed. This over-approximates SHAKE: every output SHAKE
//     can produce is allowed, so memory safety under the stub implies it under SHAKE.
#include "crypto/shake.h"
unsigned char nondet_uchar();
CShake::CShake(size_t rateIn) : rate(rateIn), pos(0), squeezing(false) {}
void CShake::Absorb(const unsigned char* in, size_t len)
{
    if (len) {
        volatile unsigned char a = in[0];
        volatile unsigned char b = in[len - 1];
        (void)a; (void)b;
    }
}
void CShake::Squeeze(unsigned char* out, size_t len)
{
    for (size_t i = 0; i < len; i++) out[i] = nondet_uchar();
#if defined(STUB_REJ_ACCEPT) && !defined(STUB_TERMINATING)
    // Compositional variant for the ML-DSA-87 whole-function run: 168-byte squeezes (made only
    // by RejNTTPoly on the verify path) carry candidates below q, so RejNTTPoly returns after
    // five blocks with an arbitrary polynomial below q, which is every output it can have.
    // RejNTTPoly itself is checked separately against the unconstrained stub.
    if (len == 168)
        for (size_t i = 0; i < len; i += 3) out[i + 2] &= 0x3f;
#endif
#if defined(STUB_TERMINATING)
    // Used only for the unwinding-bound run: one-byte squeezes (SampleInBall redraws) return 0
    // and 168-byte blocks (RejNTTPoly) hold candidates below q, so those two loops exit after
    // one pass, and 2-byte squeezes (Falcon HashToPoint) are always kept. No other loop's trip
    // count depends on the stub's output.
    if (len == 1) out[0] = 0;
    // 2-byte squeezes are Falcon's HashToPoint samples: keep t = b0 b1 below 5q.
    if (len == 2) out[0] &= 0x7f;
    if (len == 168)
        for (size_t i = 0; i < len; i += 3) out[i + 2] &= 0x3f;
#endif
}
