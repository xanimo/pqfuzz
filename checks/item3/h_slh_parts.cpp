// Item 3, SLH-DSA verify by parts. Includes the translation unit (the copy without the two
// std::vector wrappers; every function used here is unchanged) and calls each function on the
// verify path with arbitrary contents and the exact buffer sizes VerifyInternal passes:
//   MessageDigest(digest, ., ., sig, pk, M', |M'|)  sig: R, 16 bytes; pk 32; |M'| in 2..769
//   ForsPkFromSig(node, sig + 16, digest, hash, adrs) FORS part: 14 * 13 * 16 = 2912 bytes
//   XmssPkFromSig(node, idxLeaf, ht + j * 704, hash, layer)  704 = (9 + 35) * 16 bytes,
//     idxLeaf < 2^9 (masked at both places it is set), node 16 bytes
#include <stdlib.h>
#include "slhcopy/slhdsa_sha2_128s.cpp"
size_t nondet_size();
unsigned int nondet_uint();
unsigned long nondet_ulong();
int main()
{
    unsigned char* pk = (unsigned char*)malloc(32);
    __ESBMC_assume(pk != 0);
#if defined(PART_DIGEST)
    unsigned char* r = (unsigned char*)malloc(N);
    size_t mplen = nondet_size();
    __ESBMC_assume(mplen >= 2 && mplen <= 769);
    unsigned char* mp = (unsigned char*)malloc(mplen);
    __ESBMC_assume(r && mp);
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    uint64_t idxTree;
    uint32_t idxLeaf;
    MessageDigest(digest, idxTree, idxLeaf, r, pk, mp, mplen);
    __ESBMC_assert(idxLeaf < 512, "leaf index below 2^9");
#elif defined(PART_FORS)
    unsigned char* fors = (unsigned char*)malloc(FORS_BYTES);
    __ESBMC_assume(fors != 0);
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    const Hasher hash(pk);
    Adrs adrs;
    adrs.SetTree(nondet_ulong());
    adrs.SetTypeAndClear(FORS_TREE);
    adrs.SetKeyPair(nondet_uint() & 511);
    unsigned char node[N];
    ForsPkFromSig(node, fors, digest, hash, adrs);
#elif defined(PART_XMSS)
    unsigned char* xmss = (unsigned char*)malloc(XMSS_BYTES);
    __ESBMC_assume(xmss != 0);
    const Hasher hash(pk);
    Adrs layer;
    layer.SetLayer(nondet_uint() % LAYERS);
    layer.SetTree(nondet_ulong());
    unsigned char node[N];
    uint32_t idx = nondet_uint();
    __ESBMC_assume(idx < 512);
    XmssPkFromSig(node, idx, xmss, hash, layer);
#endif
    return 0;
}
