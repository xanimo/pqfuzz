// Verify-only harness for the in-house SHRINCS verifier. The reference of draft
// BIP 363 is Python, so no second verifier runs here: shrincs_replay.py gives its
// verdicts for the kept inputs and -DREPLAY prints the in-house ones.
// Input: [0] flags, [1] ctxlen, [2..3] msglen (capped), pk, ctx, msg, sig = rest.
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "crypto/shrincs.h"
enum { PK = 48 };
static int One(const uint8_t* data, size_t size)
{
    if (size < 4 + (size_t)PK) return -1;
    const uint8_t flags = data[0];
    size_t ctxlen = data[1];
    size_t mlen = (((size_t)data[2] << 8) | data[3]) % 513;
    size_t p = 4;
    const uint8_t* pk = data + p; p += PK;
    if (p + ctxlen + mlen > size) return -1;
    size_t siglen = size - p - ctxlen - mlen;
    size_t pklen = (flags & 1) ? PK - 1 : PK;
    // exact-size copies, so that a read past any part is a heap overflow
    uint8_t* pkc = (uint8_t*)malloc(pklen); memcpy(pkc, pk, pklen);
    uint8_t* ctxc = (uint8_t*)malloc(ctxlen ? ctxlen : 1); memcpy(ctxc, data + p, ctxlen); p += ctxlen;
    uint8_t* msgc = (uint8_t*)malloc(mlen ? mlen : 1); memcpy(msgc, data + p, mlen); p += mlen;
    uint8_t* sigc = (uint8_t*)malloc(siglen ? siglen : 1); memcpy(sigc, data + p, siglen);
    const bool ok = ShrincsVerify(pkc, pklen, msgc, mlen, ctxc, ctxlen, sigc, siglen);
    // an accepted signature has the length its first byte fixes
    if (ok && (pklen != PK || siglen != ShrincsSignatureSize(sigc[0]))) abort();
    free(pkc); free(ctxc); free(msgc); free(sigc);
    return ok;
}
#ifdef REPLAY
int main(int argc, char** argv)
{
    for (int i = 1; i < argc; i++) {
        FILE* f = fopen(argv[i], "rb"); if (!f) return 2;
        static uint8_t buf[1 << 16];
        size_t n = fread(buf, 1, sizeof(buf), f); fclose(f);
        const char* name = strrchr(argv[i], '/');
        printf("%s %d\n", name ? name + 1 : argv[i], One(buf, n));
    }
    return 0;
}
#else
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    One(data, size);
    return 0;
}
#endif
