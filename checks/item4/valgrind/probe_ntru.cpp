// Checks, from the trace hook of Falcon512SolveNTRUTraced, whether the loop state of
// Intermediate (depth, scaleK, FGlen, n) is defined when only f and g are secret.
#include <stdio.h>
#include <valgrind/memcheck.h>
#include "crypto/falcon512.h"
#include "crypto/falcon512_ntru.h"
#include "crypto/shake.h"
static void tr(void*, unsigned int depth, int scaleK, size_t FGlen, const int*, size_t n)
{
    long e[4];
    e[0] = VALGRIND_CHECK_VALUE_IS_DEFINED(depth) ? 1 : 0;
    e[1] = VALGRIND_CHECK_VALUE_IS_DEFINED(scaleK) ? 1 : 0;
    e[2] = VALGRIND_CHECK_VALUE_IS_DEFINED(FGlen) ? 1 : 0;
    e[3] = VALGRIND_CHECK_VALUE_IS_DEFINED(n) ? 1 : 0;
    static int last = -1;
    int code = (int)(e[0] | e[1] << 1 | e[2] << 2 | e[3] << 3);
    if (code != last) printf("trace depth=%u undefined: depth=%ld scaleK=%ld FGlen=%ld n=%ld\n", depth, e[0], e[1], e[2], e[3]);
    last = code;
}
int main()
{
    unsigned char seed[48], pk[897], sk[1281];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i * 131 + 7);
    Falcon512KeyGen(seed, pk, sk);
    // f and g from sk, 6 bits each
    signed char f[512], g[512], F[512], G[512];
    unsigned int acc = 0; int bits = 0; size_t k = 1;
    for (int i = 0; i < 1024; i++) {
        while (bits < 6) { acc = (acc << 8) | sk[k++]; bits += 8; }
        int v = (acc >> (bits - 6)) & 63; bits -= 6; if (v >= 32) v -= 64;
        (i < 512 ? f[i] : g[i - 512]) = (signed char)v;
    }
    VALGRIND_MAKE_MEM_UNDEFINED(f, sizeof f);
    VALGRIND_MAKE_MEM_UNDEFINED(g, sizeof g);
    bool ok = Falcon512SolveNTRUTraced(F, G, f, g, tr, NULL);
    VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof ok);
    printf("ok=%d\n", ok);
}
