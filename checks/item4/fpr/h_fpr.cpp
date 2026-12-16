// Calls one function of falcon512_fpr.cpp on secret operands for Binsec checkct.
// The operands are globals so the script can mark them secret; the result is stored to a
// global so the call is kept.
#include <stdint.h>
#include <stdlib.h>
#include "crypto/falcon512_fpr.h"
uint64_t x = 1, y = 2;
int sc = 3;
volatile uint64_t r;
int main()
{
#if defined(F_ADD)
    r = FprAdd(x, y);
#elif defined(F_MUL)
    r = FprMul(x, y);
#elif defined(F_DIV)
    r = FprDiv(x, y);
#elif defined(F_SQRT)
    r = FprSqrt(x);
#elif defined(F_HALF)
    r = FprHalf(x);
#elif defined(F_DOUBLE)
    r = FprDouble(x);
#elif defined(F_RINT)
    r = (uint64_t)FprRint(x);
#elif defined(F_FLOOR)
    r = (uint64_t)FprFloor(x);
#elif defined(F_TRUNC)
    r = (uint64_t)FprTrunc(x);
#elif defined(F_LT)
    r = (uint64_t)FprLt(x, y);
#elif defined(F_SCALED)
    r = FprScaled((int64_t)x, sc);
#elif defined(F_LEAKY)
    // negative control: a secret-dependent branch and a secret-indexed load
    static const uint64_t T[4] = {1, 2, 3, 4};
    r = (x & 1) ? T[y & 3] : 0;
#endif
    exit(0);
}
