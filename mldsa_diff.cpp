// Differential fuzz harness: Dogecoin in-house ML-DSA-44 (src/crypto/mldsa44.cpp)
// against PQ Code Package mldsa-native, FIPS 204 pure ML-DSA-44 or -87.
//
// Any disagreement in a verify verdict, a keygen output, or a deterministic
// signature aborts. Inputs are structured so most executions verify a
// signature that was valid before mutation, which is where an accepting bug
// (malleable hint encoding, norm check off by one) can show.
//
// Input layout:
//   [0]      mode
//   [1..32]  keygen seed
//   [33..64] signing rnd (all zero selects deterministic signing)
//   [65]     context length (capped at 64)
//   [66..]   context, then message length byte, then message, then mutations
//   mutation = op, offset_hi, offset_lo, value  (4 bytes each)

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Parameter set is chosen at build time: -DSET=44 or -DSET=87.
#ifndef SET
#define SET 44
#endif
#define CAT_(a,b,c) a##b##c
#define CAT(a,b,c) CAT_(a,b,c)
#define REF(f) CAT(PQCP_MLDSA_NATIVE_MLDSA, SET, _##f)
#define OWN(f) CAT(MLDSA, SET, f)
#if SET == 44
#include "crypto/mldsa44.h"
enum { PK = 1312, SK = 2560, SIG = 2420, CT_END = 32, Z_END = 32 + 2304 };   // c~ | z 4x256x18 bits | h 80+4
#else
#include "crypto/mldsa87.h"
enum { PK = 2592, SK = 4896, SIG = 4627, CT_END = 64, Z_END = 64 + 4480 };   // c~ | z 7x256x20 bits | h 75+8
#endif

extern "C" {
int REF(keypair_internal)(uint8_t* pk, uint8_t* sk, const uint8_t seed[32]);
int REF(signature_internal)(uint8_t* sig, const uint8_t* m, size_t mlen,
                                                 const uint8_t* pre, size_t prelen,
                                                 const uint8_t rnd[32], const uint8_t* sk, int externalmu);
int REF(verify)(const uint8_t* sig, const uint8_t* m, size_t mlen,
                                     const uint8_t* ctx, size_t ctxlen, const uint8_t* pk);
int randombytes(uint8_t* out, size_t outlen) { memset(out, 0, outlen); return 0; }
}


#define DISAGREE(what) do { fprintf(stderr, "DISAGREE: %s\n", what); abort(); } while (0)

static int ref_verify(const uint8_t* sig, size_t siglen, const uint8_t* m, size_t mlen,
                      const uint8_t* ctx, size_t ctxlen, const uint8_t* pk)
{
    // The reference takes fixed sizes; a wrong length is a rejection by definition.
    if (siglen != SIG) return 0;
    return REF(verify)(sig, m, mlen, ctx, ctxlen, pk) == 0;
}

static void apply(uint8_t* buf, size_t len, size_t lo, size_t hi, uint8_t op, uint16_t off, uint8_t val)
{
    if (hi <= lo) return;
    size_t pos = lo + off % (hi - lo);
    switch (op % 4) {
    case 0: buf[pos] ^= (uint8_t)(1u << (val & 7)); break;   // single bit
    case 1: buf[pos] = val; break;                             // overwrite byte
    case 2: buf[pos] ^= val; break;                            // xor byte
    case 3: if (pos + 1 < len) { uint8_t t = buf[pos]; buf[pos] = buf[pos + 1]; buf[pos + 1] = t; } break; // swap
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 67) return 0;
    const uint8_t mode = data[0];
    const uint8_t* seed = data + 1;
    const uint8_t* rnd = data + 33;
    size_t p = 65;
    size_t ctxlen = data[p++] % 65;
    if (p + ctxlen + 1 > size) return 0;
    const uint8_t* ctx = data + p; p += ctxlen;
    size_t mlen = data[p++];
    if (p + mlen > size) return 0;
    const uint8_t* msg = data + p; p += mlen;

    // Keygen must agree byte for byte.
    uint8_t pk_r[PK], sk_r[SK], pk_d[PK], sk_d[SK];
    REF(keypair_internal)(pk_r, sk_r, seed);
    OWN(KeyGen)(seed, pk_d, sk_d);
    if (memcmp(pk_r, pk_d, PK)) DISAGREE("keygen pk");
    if (memcmp(sk_r, sk_d, SK)) DISAGREE("keygen sk");

    // Signing with the same rnd is deterministic in FIPS 204, so both must agree.
    uint8_t pre[2 + 64];
    pre[0] = 0; pre[1] = (uint8_t)ctxlen; memcpy(pre + 2, ctx, ctxlen);
    uint8_t sig_r[SIG], sig_d[SIG];
    if (REF(signature_internal)(sig_r, msg, mlen, pre, 2 + ctxlen, rnd, sk_r, 0) != 0)
        DISAGREE("reference failed to sign");
    if (!OWN(Sign)(sk_d, msg, mlen, ctx, ctxlen, rnd, sig_d)) DISAGREE("in-house failed to sign");
    if (memcmp(sig_r, sig_d, SIG)) DISAGREE("signature bytes");

    // Unmutated: both must accept.
    if (!OWN(Verify)(pk_d, PK, msg, mlen, ctx, ctxlen, sig_d, SIG)) DISAGREE("in-house rejects valid");
    if (!ref_verify(sig_r, SIG, msg, mlen, ctx, ctxlen, pk_r)) DISAGREE("reference rejects valid");

    // Mutate. The mode picks which region mutations land in, so the hint
    // encoding gets most of the attention.
    uint8_t sig[SIG + 8], pk[PK], m2[256], c2[64];
    memcpy(sig, sig_r, SIG); memset(sig + SIG, 0, 8);
    memcpy(pk, pk_r, PK);
    memcpy(m2, msg, mlen); memcpy(c2, ctx, ctxlen);
    size_t siglen = SIG, mlen2 = mlen, ctxlen2 = ctxlen;

    for (; p + 4 <= size; p += 4) {
        uint8_t op = data[p];
        uint16_t off = (uint16_t)((data[p + 1] << 8) | data[p + 2]);
        uint8_t val = data[p + 3];
        switch ((mode >> 0) % 8) {
        case 0: case 1: case 2: apply(sig, SIG, Z_END, SIG, op, off, val); break;   // hint region
        case 3: apply(sig, SIG, CT_END, Z_END, op, off, val); break;                // z
        case 4: apply(sig, SIG, 0, CT_END, op, off, val); break;                    // c~
        case 5: apply(pk, PK, 0, PK, op, off, val); break;                          // public key
        case 6: if (mlen2) apply(m2, mlen2, 0, mlen2, op, off, val);
                else if (ctxlen2) apply(c2, ctxlen2, 0, ctxlen2, op, off, val); break; // message, context
        case 7: apply(sig, SIG, 0, SIG, op, off, val); break;                       // anywhere
        }
    }
    // Length variation: the in-house verifier takes siglen and must reject any other size.
    if (mode & 0x80) siglen = SIG - 1 + (mode & 0x03); // SIG-1 .. SIG+2

    int d = OWN(Verify)(pk, PK, m2, mlen2, c2, ctxlen2, sig, siglen) ? 1 : 0;
    int r = ref_verify(sig, siglen, m2, mlen2, c2, ctxlen2, pk);
    if (d != r) {
        fprintf(stderr, "in-house=%d reference=%d mode=%u siglen=%zu\n", d, r, mode, siglen);
        DISAGREE("verify verdict");
    }
    // A changed input that still verifies under both is a strong-unforgeability
    // event worth seeing even when the two agree.
    if (d && (memcmp(sig, sig_r, SIG) || memcmp(pk, pk_r, PK) || siglen != SIG)) {
        fprintf(stderr, "both accept a mutated signature or key, mode=%u\n", mode);
        abort();
    }
    return 0;
}
