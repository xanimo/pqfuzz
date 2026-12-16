// Link-time wrappers (-Wl,--wrap=<symbol>) that log every in-house and reference
// verify verdict, and a hash of every key and signature the diff harnesses produce,
// to stdout. Lines are compared between an x86_64 and an s390x run.
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
extern "C" {
static const char* cur = "";
void verdict_file(const char* name) { cur = name; printf("file %s\n", name); }
static uint64_t fnv(const uint8_t* p, size_t n) { uint64_t h = 1469598103934665603ULL; for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ULL; } return h; }
#define U8 const unsigned char*

#ifdef W_MLDSA
#define PFX(x) _Z13MLDSA##x
#if SET == 44
enum { PK = 1312, SK = 2560, SIG = 2420 };
#define MV _Z13MLDSA44VerifyPKhmS0_mS0_mS0_m
#define MK _Z13MLDSA44KeyGenPKhPhS1_
#define MS _Z11MLDSA44SignPKhS0_mS0_mS0_Ph
#define RV PQCP_MLDSA_NATIVE_MLDSA44_verify
#define RK PQCP_MLDSA_NATIVE_MLDSA44_keypair_internal
#define RS PQCP_MLDSA_NATIVE_MLDSA44_signature_internal
#else
enum { PK = 2592, SK = 4896, SIG = 4627 };
#define MV _Z13MLDSA87VerifyPKhmS0_mS0_mS0_m
#define MK _Z13MLDSA87KeyGenPKhPhS1_
#define MS _Z11MLDSA87SignPKhS0_mS0_mS0_Ph
#define RV PQCP_MLDSA_NATIVE_MLDSA87_verify
#define RK PQCP_MLDSA_NATIVE_MLDSA87_keypair_internal
#define RS PQCP_MLDSA_NATIVE_MLDSA87_signature_internal
#endif
#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
bool CAT(__real_, MV)(U8, size_t, U8, size_t, U8, size_t, U8, size_t);
bool CAT(__wrap_, MV)(U8 pk, size_t pkl, U8 m, size_t ml, U8 c, size_t cl, U8 s, size_t sl)
{ bool r = CAT(__real_, MV)(pk, pkl, m, ml, c, cl, s, sl); printf("own_verify %d\n", r); return r; }
int CAT(__real_, RV)(const uint8_t*, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);
int CAT(__wrap_, RV)(const uint8_t* s, const uint8_t* m, size_t ml, const uint8_t* c, size_t cl, const uint8_t* pk)
{ int r = CAT(__real_, RV)(s, m, ml, c, cl, pk); printf("ref_verify %d\n", r == 0); return r; }
#ifdef W_SIGN
void CAT(__real_, MK)(U8, unsigned char*, unsigned char*);
void CAT(__wrap_, MK)(U8 seed, unsigned char* pk, unsigned char* sk)
{ CAT(__real_, MK)(seed, pk, sk); printf("own_keygen %016llx %016llx\n", (unsigned long long)fnv(pk, PK), (unsigned long long)fnv(sk, SK)); }
bool CAT(__real_, MS)(U8, U8, size_t, U8, size_t, U8, unsigned char*);
bool CAT(__wrap_, MS)(U8 sk, U8 m, size_t ml, U8 c, size_t cl, U8 rnd, unsigned char* sig)
{ bool r = CAT(__real_, MS)(sk, m, ml, c, cl, rnd, sig); printf("own_sign %d %016llx\n", r, (unsigned long long)fnv(sig, SIG)); return r; }
int CAT(__real_, RK)(uint8_t*, uint8_t*, const uint8_t*);
int CAT(__wrap_, RK)(uint8_t* pk, uint8_t* sk, const uint8_t* seed)
{ int r = CAT(__real_, RK)(pk, sk, seed); printf("ref_keygen %016llx %016llx\n", (unsigned long long)fnv(pk, PK), (unsigned long long)fnv(sk, SK)); return r; }
int CAT(__real_, RS)(uint8_t*, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, const uint8_t*, int);
int CAT(__wrap_, RS)(uint8_t* sig, const uint8_t* m, size_t ml, const uint8_t* pre, size_t pl, const uint8_t* rnd, const uint8_t* sk, int ext)
{ int r = CAT(__real_, RS)(sig, m, ml, pre, pl, rnd, sk, ext); printf("ref_sign %d %016llx\n", r == 0, (unsigned long long)fnv(sig, SIG)); return r; }
#endif
#endif

#ifdef W_FALCON
bool __real__Z15Falcon512VerifyPKhmS0_mS0_m(U8, size_t, U8, size_t, U8, size_t);
bool __wrap__Z15Falcon512VerifyPKhmS0_mS0_m(U8 pk, size_t pkl, U8 m, size_t ml, U8 s, size_t sl)
{ bool r = __real__Z15Falcon512VerifyPKhmS0_mS0_m(pk, pkl, m, ml, s, sl); printf("own_verify %d\n", r); return r; }
int __real_PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);
int __wrap_PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(const uint8_t* s, size_t sl, const uint8_t* m, size_t ml, const uint8_t* pk)
{ int r = __real_PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(s, sl, m, ml, pk); printf("ref_verify %d\n", r == 0); return r; }
#endif

#ifdef W_SLHDSA
struct slh_param_s;
bool __real__Z20SLHDSASHA2128sVerifyPKhmS0_mS0_mS0_m(U8, size_t, U8, size_t, U8, size_t, U8, size_t);
bool __wrap__Z20SLHDSASHA2128sVerifyPKhmS0_mS0_mS0_m(U8 pk, size_t pkl, U8 m, size_t ml, U8 c, size_t cl, U8 s, size_t sl)
{ bool r = __real__Z20SLHDSASHA2128sVerifyPKhmS0_mS0_mS0_m(pk, pkl, m, ml, c, cl, s, sl); printf("own_verify %d\n", r); return r; }
int __real_slh_verify(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, const struct slh_param_s*);
int __wrap_slh_verify(const uint8_t* m, size_t ml, const uint8_t* s, size_t sl, const uint8_t* c, size_t cl, const uint8_t* pk, const struct slh_param_s* p)
{ int r = __real_slh_verify(m, ml, s, sl, c, cl, pk, p); printf("ref_verify %d\n", r == 1); return r; }
#endif
}
