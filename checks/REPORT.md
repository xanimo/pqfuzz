# pqfuzz 6122c2c: big-endian replay, final comparisons, verifier memory safety, signing constant time

target: xanimo/pqfuzz at 6122c2c1a3bc286494238d579c1d40758e2559a8, `src/` as shipped, `ref/` from `./fetch.sh` (mldsa-native dc29c507bb, PQClean 0586a824fc, slhdsa-c 4d41884ab2, wycheproof cb2308fa39). everything ran in an ubuntu 24.04 x86_64 container with two cores and 8 GB of memory. the KAT vectors, the gcc and 32-bit replays and the Falcon/SLH-DSA signing comparisons are in `EVIDENCE.md` and are not here.

tools: gcc/g++ 13.3.0, clang 18.1.3, s390x-linux-gnu-g++ 13.3.0, qemu-s390x 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20), binsec 0.11.3 with bitwuzla 0.11.1, valgrind 3.22.0, ESBMC 8.8.0 built from esbmc/esbmc 3812c9c311 (gcc 14, clang 18 front end, linked z3 4.8.12), standalone bitwuzla 0.11.1, z3 5.5.0, python 3.13.

summary of status: item 1 done, no differing verdict. item 2 proven for ML-DSA-44, ML-DSA-87 and SLH-DSA, gcc -O2 and clang -O2, on the compiled binaries. item 3: ML-DSA-44 and ML-DSA-87 proven within stated bounds for the two hash-driven loops (beyond them by written argument), SLH-DSA partly done (each function proven alone, composition and vector wrapper by argument), Falcon partly done (key decode and HashToPoint proven, Decompress and the function body by argument; the whole function does not fit ESBMC in 8 GB). item 4 done with valgrind for all five functions on gcc and clang; binsec checkct proves the whole of falcon512_fpr.cpp; no unintended leak found. no bug was found in any item.

## item 1: big-endian replay

files: `item1/build.sh` (one script for both targets), `item1/replay_main.cpp` (plain driver: reads every file named on the command line, calls `LLVMFuzzerTestOneInput`), `item1/verdicts.cpp` (link-time `--wrap` wrappers that print each in-house and reference verdict without touching the harness sources), `item1/replay_all.sh`, `item1/run_item1.sh`, `item1/shake_memcpy.cpp` (negative control), logs in `item1/logs/`.

each harness (`mldsa_verify.cpp` for 44 and 87, `mldsa_diff.cpp` for 44 and 87, `falcon_verify.cpp`, `slhdsa_verify.cpp`, `wyche.cpp`) is built with its matching reference from `ref/` twice: native x86_64 with `-fsanitize=address,undefined`, and s390x with `-fsanitize=undefined` run under qemu-user. ASan cannot map its shadow under qemu-s390x, so the s390x run has no ASan. the s390x build appends `#define WORDS_BIGENDIAN 1` to the copied `bitcoin-config.h`, which is what selects the big-endian paths in `compat/endian.h`; the harness sources are unchanged. `-fno-sanitize-recover=undefined` makes any UB report fatal.

```
./run_item1.sh /path/to/pqfuzz /path/to/workdir
```

```
/work/item1/out_s390x_ubsan/verify44: ELF 64-bit MSB pie executable, IBM S/390
== corpus replay
verify44: files=132 exit x86_64=0 s390x=0 own_accepts=64 disagreements=0 logs identical
verify87: files=150 exit x86_64=0 s390x=0 own_accepts=64 disagreements=0 logs identical
diff44: files=797 exit x86_64=0 s390x=0 own_accepts=850 disagreements=0 logs identical
diff87: files=410 exit x86_64=0 s390x=0 own_accepts=579 disagreements=0 logs identical
falcon: files=268 exit x86_64=0 s390x=0 own_accepts=96 disagreements=0 logs identical
slhdsa: files=75 exit x86_64=0 s390x=0 own_accepts=12 disagreements=0 logs identical
== wycheproof
wyche44: x86_64 exit=0: 180 passed, 0 failed
wyche44: s390x  exit=0: 180 passed, 0 failed
wyche44: outputs identical
wyche87: x86_64 exit=0: 241 passed, 0 failed
wyche87: s390x  exit=0: 241 passed, 0 failed
wyche87: outputs identical
== negative control: s390x build of verify44 with SHAKE lanes copied in host order
negative control exit=134 DISAGREE: in-house=0 reference=1 pklen=1312 siglen=2420 ctxlen=0 mlen=0
```

"logs identical" compares the per-file verdict logs (in-house and reference verdict for every file, plus signature hashes for the diff harnesses) byte for byte between the two architectures. the diff harnesses also compare keygen and signing output against mldsa-native, so the signing paths were replayed on big-endian too. own_accepts counts verdicts, not files (one diff input can verify more than once). no verdict differs, so there was nothing to attribute to either side.

the negative control shows the replay can see an endian bug: `shake_memcpy.cpp` is shake.cpp with the squeezed lane copied by `memcpy` in host order, which is right on little-endian and wrong on s390x, and the first corpus file already aborts.

what this does not cover: s390x without ASan, so an out-of-bounds read that does not change a verdict would go unseen there (x86_64 ASan covers the same inputs on the other byte order); ppc64 was not run, since s390x already exercises every big-endian path in the code and the code has no other target-specific branch; only the corpus and Wycheproof inputs, no new fuzzing.

## item 2: the two final comparisons

files: `item2/h_mldsa.cpp`, `item2/h_slh.cpp` (callers), `item2/gen.cpp` (writes a valid pk/msg/sig for each scheme using the in-house keygen and sign), `item2/memfns.c` (byte-wise memset/memcpy/memmove/memcmp, because starting symbolic execution at `main` skips glibc's ifunc setup), `item2/mk_ini.py` (writes the binsec scripts), `item2/build_cmp.sh`, `item2/run_cmp.sh`, scripts and logs in `item2/logs/`.

the property, for `mldsa_impl.h` 601-603 and `slhdsa_sha2_128s.cpp` 392-394: the function returns true exactly when the recomputed value equals the stored one in all bytes (32 bytes for ML-DSA-44, 64 for ML-DSA-87, 16 for SLH-DSA). it is checked with binsec 0.11.3 symbolic execution on static x86_64 binaries linked from objects compiled from the unmodified files, at `-O2` with g++ and with clang++. the comparison runs in the compiled `MLDSA44Verify`, `MLDSA87Verify` and `SLHDSASHA2128sVerifyInternal` themselves; no copy of the loop is analysed.

setup: the caller passes a fixed valid tuple. the stored field is made symbolic in memory (`sig[0..ctilde)` for ML-DSA, `pk[16..32)` = PK.root for SLH-DSA). hashing is stubbed at the binary level with `replace` directives:

- `CShake::Absorb`: no effect. `CShake::Squeeze(out, len)`: when `len` is the c~ length it writes fresh symbolic bytes; otherwise fixed pattern bytes. the last squeeze of that length is the recomputed c~ (in ML-DSA-87 `tr` and `mu` are 64 bytes too, but each is overwritten by the final squeeze, and a wrong pairing could only make the violation goal reachable, never hide it).
- `CSHA256::Write`: no effect, returns `this`. `CSHA256::Finalize(out)`: call number 2040 writes symbolic bytes (its first 16 become the computed root through the `Hasher`'s `memcpy`); the others write pattern bytes. 2040 is the number of Finalize calls on the verify path, counted by a separate run on each binary (`count tslh_gcc_orig Finalize calls = 2040`, same for clang).

the script loads `.rodata`, `.data`, `.data.rel.ro`, `.got`, `.got.plt` and `.tdata` from the file, zeroes `.bss` and the vector registers (a fresh process has them zero; left symbolic, binsec forks on the `GetZetas` static-init guard and reads unknown SSE constants), and sets `fs_base` and `df`. with that every binary runs as one path. three goals per binary, each in its own binsec run: exit with `edi != 0` reachable (accept), exit with `edi == 0` reachable (reject), and the violation, exit where `(edi != 0) != (computed == stored)`.

as a negative control, `build_cmp.sh` compiles a copy of `src/crypto` where each loop bound is reduced by one (`CTILDE - 1`, `N - 1`; `diff` confirms one changed line per file), and the violation goal must be reachable there.

```
./build_cmp.sh /path/to/pqfuzz /path/to/pqfuzz/cfg && ./run_cmp.sh
```

```
binary             goal   outcome    paths  pending  note
count tslh_gcc_orig Finalize calls = 2040
t44_gcc_orig       1      REACHED    1      1
t44_gcc_orig       2      REACHED    1      1
t44_gcc_orig       3      UNREACHABLE 1      0
t87_gcc_orig       1      REACHED    1      1
t87_gcc_orig       2      REACHED    1      1
t87_gcc_orig       3      UNREACHABLE 1      0
tslh_gcc_orig      1      REACHED    1      1
tslh_gcc_orig      2      REACHED    1      1
tslh_gcc_orig      3      UNREACHABLE 1      0
t44_gcc_mut        3      REACHED    1      1
t87_gcc_mut        3      REACHED    1      1
tslh_gcc_mut       3      REACHED    1      1
count tslh_clang_orig Finalize calls = 2040
t44_clang_orig     1      REACHED    1      1
t44_clang_orig     2      REACHED    1      1
t44_clang_orig     3      UNREACHABLE 1      0
t87_clang_orig     1      REACHED    1      1
t87_clang_orig     2      REACHED    1      1
t87_clang_orig     3      UNREACHABLE 1      0
tslh_clang_orig    1      REACHED    1      1
tslh_clang_orig    2      REACHED    1      1
tslh_clang_orig    3      UNREACHABLE 1      0
t44_clang_mut      3      REACHED    1      1
t87_clang_mut      3      REACHED    1      1
tslh_clang_mut     3      REACHED    1      1
```

(goals 1 and 2 are also reached on every mutant; the full table is in `run_cmp.out`.) UNREACHABLE means the path worklist emptied with the violation query unsat and no "threat to completeness" warning. the mutant counterexamples differ only in the byte the mutant skips, for example `c2v!9 : 0x8000…00` against `sig0!1 : 0x0000…00` for 44 (binsec prints the most significant byte first, which is the last byte in memory), and `node!9 : 0x8000…00` against `root0!1 : 0x0000…00` for SLH-DSA. the whole table takes 38 s.

status: proven, for these two compilers at -O2 on x86_64, from the unmodified sources. not covered: other optimisation levels and targets, and the 32-bit-limb build. the stubs only fix which bytes are compared; the property is about the comparison and the return, so nothing about the hash functions is assumed beyond "Squeeze/Finalize write their output buffer".

## item 3: memory safety of the four verifiers

files: `item3/h_mldsa_ms.cpp`, `item3/h_slh_ms.cpp`, `item3/h_falcon_ms.cpp` (one per verifier), `item3/h_loops.cpp` (isolated hash-driven loops and Falcon's decoders), `item3/shake_stub.cpp`, `item3/sha256_stub.cpp`, `item3/run_ms.sh`, `item3/loopid.sh`, logs in `item3/logs/`, the ML-DSA-87 pointer formula hash in `item3/smt/`.

tool: ESBMC 8.8.0, which takes C++ through its clang 18 front end and its own model of the C++ library (CBMC 6.4.1's C++ front end rejects these files: "unique namespace not supported yet" on `mldsa_impl.h:13`, then parse errors in `<type_traits>`). ESBMC compiles the files as they are; the harnesses link them with stubs for the hash classes, and some isolated harnesses `#include` the `.cpp` to reach anonymous-namespace functions without changing them. checks enabled: array bounds, pointer validity (null, freed, out of object), alignment, division by zero; integer overflow is not checked (wrapping unsigned arithmetic is intended throughout). solving uses ESBMC's external-solver mode with the standalone bitwuzla 0.11.1 (`--bitwuzllob --bitwuzllob-prog 'bitwuzla %f' --result-only`), except where noted.

lengths: each harness takes every length the fuzz harness can pass, which from `mldsa_verify.cpp`, `slhdsa_verify.cpp` and `falcon_verify.cpp` is pklen in {PK-1, PK}, ctxlen in [0, 255], mlen in [0, 512] and siglen any `size_t`. each buffer is its own `malloc` of exactly its stated length with arbitrary contents, so reading past a stated length is a violation even where the fuzz harness would have read into the next field.

hash stub contracts (`shake_stub.cpp`, `sha256_stub.cpp`): `Absorb(in, len)` and `Write(data, len)` require `in[0..len)` readable (both ends are read, so the bounds checks cover the range) and have no other effect; `Squeeze(out, len)` and `Finalize(out)` require the output range writable and write an arbitrary byte to each position, independent of the input. every output the real hash can give is allowed, so safety under the stub implies safety with the real hash. the stubs do not check the hash implementations themselves.

method per verifier, because one ESBMC run with every check over the whole function does not fit: run (a) has only unwinding assertions and a terminating hash stub, and shows that the chosen bounds fully unroll every loop whose trip count does not depend on hash output; run (b) has every memory check, the unconstrained stub, unwinding assertions off, and all claims in one formula. the loops whose trip count does depend on hash output (ML-DSA `RejNTTPoly` blocks, ML-DSA `SampleInBall` redraws, Falcon `HashToPoint` samples) get explicit bounds in (b) and are also checked alone at much larger bounds.

ML-DSA-44 and ML-DSA-87, `MLDSA44Verify` and `MLDSA87Verify` on the whole function:

```
./run_ms.sh mldsa44 a h_mldsa_ms.cpp $P/src/crypto/mldsa44.cpp shake_stub.cpp -DSET=44 --unwind 260 --unwindset 107:6,108:2
./run_ms.sh mldsa44 b h_mldsa_ms.cpp $P/src/crypto/mldsa44.cpp shake_stub.cpp -DSET=44 --unwind 260 --unwindset 106:6,107:3
./run_ms.sh mldsa87 a h_mldsa_ms.cpp $P/src/crypto/mldsa87.cpp shake_stub.cpp -DSET=87 --unwind 260 --unwindset 107:6,108:2
./run_ms.sh mldsa87-bounds b  ... -DSET=87 --unwind 260 --unwindset 106:6,107:3 --no-pointer-check
./run_ms.sh mldsa87-pointer b ... -DSET=87 --unwind 260 --unwindset 106:6,107:3 --no-bounds-check
```

(loop numbers differ between the (a) and (b) builds because the terminating stub has a loop of its own; `loopid.sh` looks them up by function and line: 106/107 are `RejNTTPoly`'s block loop at `mldsa_impl.h:197` and `SampleInBall`'s redraw loop at `:242`.)

```
mldsa44 a         symex 73s,  510153 assignments, 21 VCCs        0 of 3 properties failed     VERIFICATION SUCCESSFUL
mldsa44 b         symex 88s,  555830 assignments, 49448 VCCs     0 of 108 properties failed   VERIFICATION SUCCESSFUL
mldsa87 a         symex 264s, 1294224 assignments, 65 VCCs       0 of 3 properties failed     VERIFICATION SUCCESSFUL
mldsa87 b bounds  symex 269s, 1257331 assignments                0 of 22 properties failed    VERIFICATION SUCCESSFUL
mldsa87 b pointer symex 334s, 1349780 assignments, 84529 VCCs    see below
```

the ML-DSA-87 run (b) does not fit in 8 GB as one formula, so it was split into the array-bounds family and the pointer family (null, freed, out-of-object, which includes the reads of `sig` and `pk`). in the pointer half ESBMC was killed while the external solver ran, both together being over the limit; the formula ESBMC had written (`smt/mldsa87-pointer.sha256`, 165 MB, not shipped) was then solved alone:

```
$ bitwuzla smt/mldsa87-pointer.smt2
unsat
rc=0 wall 96s
```

the file holds the negated claims, so unsat means every pointer claim holds. to show the harness does not exclude the interesting paths, a variant asserts that verify never accepts (`-DNONVACUITY`, memory checks off); it must fail and does, `mldsa44-nonvacuity b: VERIFICATION FAILED` and `mldsa87-nonvacuity b: VERIFICATION FAILED`.

unwinding bounds. run (a) uses a stub variant (`STUB_TERMINATING`) in which `RejNTTPoly`'s blocks hold only candidates below q and `SampleInBall`'s one-byte redraws are 0, so those two loops exit after one pass; no other loop's trip count depends on the hash output (they depend on constants, or, for `HintBitUnpack`, on signature bytes bounded by OMEGA). under that stub every unwinding assertion holds at `--unwind 260`, so 260 fully unrolls every other loop for every input. in run (b) the two hash-driven loops are cut at 6 blocks (336 candidates for 256 slots) and 3 draws per position. they are then checked alone (`h_loops.cpp`, unconstrained stub, the unmodified translation unit included) at much larger bounds:

```
loop-rej44  RejNTTPoly, 60 blocks (3360 candidates)      0 of 13 properties failed  VERIFICATION SUCCESSFUL
loop-rej87  RejNTTPoly, 60 blocks                        0 of 13 properties failed  VERIFICATION SUCCESSFUL
loop-sib44  SampleInBall, 16 draws per position          0 of 15 properties failed  VERIFICATION SUCCESSFUL
loop-sib87  SampleInBall, 16 draws per position          0 of 15 properties failed  VERIFICATION SUCCESSFUL
```

beyond those bounds the argument is by hand, not machine-checked. ESBMC's k-induction does it in principle, but its inductive step for SampleInBall at k = 40 (needed so `bit = i + TAU - 256` cannot underflow under a havocked i) reached 533k assignments and z3 ran out of memory. the argument: in `RejNTTPoly` every iteration of the block loop starts with `j < 256` (the loop guard), squeezes into the fixed 168-byte `block`, reads `block[i..i+2]` with i a multiple of 3 below 168, and stores to `a[j]` only under `j < 256`, so no iteration's accesses depend on how many came before; in `SampleInBall` a redraw writes one byte to the local `j` and the loop exits only with `j <= i <= 255`, after which `c[i]`, `c[j]` and `signs[bit / 8]` with `bit < TAU <= 64` are in bounds whatever the number of redraws. the state after either loop (a polynomial below q; a ball of weight TAU) is the same set whatever the number of iterations, so the whole-function result does not depend on the cut.

status ML-DSA-44 and ML-DSA-87: proven for every input at every length the fuzz harness can pass, within the stated loop bounds for the two hash-driven loops; beyond them by the written argument above.

SLH-DSA, `SLHDSASHA2128sVerify`. ESBMC cannot parse `slhdsa_sha2_128s.cpp` with its own C++ library model, because `std::vector::insert(pos, first, last)` is missing from it (`error: no matching member function for call to 'insert'` at lines 354-356 and 409-411). with the real libstdc++ headers (`--no-abstracted-cpp-includes`) the front end was still parsing after 45 minutes (`logs/slh_parse_libstdcxx.log`, rc=124). so the analysis uses a copy written by `strip_wrappers.py` that drops only the two wrappers that build M' in a vector (`SLHDSASHA2128sSign`, `SLHDSASHA2128sVerify`) and `#include <vector>`: 33 lines removed, none added, every function on the verify path byte-identical. `SLHDSASHA2128sVerifyInternal` as a whole was killed for memory in symex (about 3900 stubbed hash calls), so it is checked by parts (`h_slh_parts.cpp`), each function with arbitrary contents and the exact buffer sizes `VerifyInternal` passes, every memory check and the unwinding assertions on (`--unwind 40`; the largest loop is the 35 WOTS chains, data-driven chains are at most 15 steps):

```
MessageDigest (R 16 bytes, pk 32, M' 2..769 bytes)   0 of 25 properties failed  VERIFICATION SUCCESSFUL  1s
ForsPkFromSig (2912-byte FORS part)                  0 of 51 properties failed  VERIFICATION SUCCESSFUL  7s
XmssPkFromSig (704-byte layer, any leaf < 2^9)       0 of 57 properties failed  VERIFICATION SUCCESSFUL  37s
```

the `MessageDigest` harness also proves `idxLeaf < 2^9`. what is left is by hand: `VerifyInternal` returns before any access unless pklen = 32 and siglen = 7856, then reads R at `sig`, the FORS part at `sig + 16`, and layer j at `sig + 16 + 2912 + 704 j` for j < 7, ending at 16 + 2912 + 4928 = 7856, and `pk[0..32)`, so every access is inside the buffers; the tree index is shifted right by 9 per layer and only masked below 2^9 for the leaf. the wrapper rejects ctxlen > 255 and wrong lengths before touching anything, then reads exactly `ctx[0..ctxlen)` and `msg[0..msglen)` (each only when its length is nonzero) into a vector reserved to 2 + ctxlen + msglen and passes `data()`/`size()`; that relies on the standard library being correct and was not model-checked. the item 1 ASan replay ran this wrapper on every corpus input.

status SLH-DSA: partly done. every function on the verify path is proven alone at the sizes it is called with; the composition in `VerifyInternal` and the vector wrapper are argued by hand.

Falcon-512, `Falcon512Verify`. run (b) on the whole function was killed for memory during symex, and so was `Decompress` alone: it makes about 12800 one-bit reads at a symbolic bit position from a buffer of symbolic length. with the unary loop bounded at 18 (it always stops by 17 because `mag > 2047`), symex finished (558747 assignments, 53225 VCCs), but the external-solver formula grew past 25 GB of SMT-LIB text before it was stopped, and the linked z3 was killed for memory. checked alone:

```
loop-keybits  key decode, 512 x 14 bits from 896 bytes   0 of 36 properties failed  VERIFICATION SUCCESSFUL
loop-htp      HashToPoint, 640 samples (128 rejections)  0 of 31 properties failed  VERIFICATION SUCCESSFUL
```

`Decompress` by hand: every buffer access goes through `BitReader`. `Read(n)` returns before reading unless `bits - pos >= n`, and `pos` only moves inside a successful read, so `pos <= bits` always holds and every read is at `pos < bits`, that is `buf[pos / 8]` with `pos / 8 < len`; `Finish` reads `buf[pos / 8]` only when `pos % 8 != 0`, and since `bits` is a multiple of 8 and `pos <= bits` that means `pos < bits`. for len of 2^61 or more, `len * 8` wraps to a smaller multiple of 8, which only makes the reader stop earlier. `Falcon512Verify` itself: `pk[0]` only after `pklen == 897`; `sig[0]` only after `siglen > 41`; the zero-padding loop reads `body[used]` for `used < bodyLen = siglen - 41`; `HashToPoint` reads 40 nonce bytes at `sig + 1` of a buffer of at least 42; the NTT and norm loops index local arrays with constant bounds.

status Falcon: not achievable with ESBMC on this machine for the whole function or for `Decompress` (8 GB, see above). the key decode and `HashToPoint` are proven alone; `Decompress` and the function body are argued by hand. bounded checks of `Decompress` at small lengths were not run.

## item 4: constant time of signing and Falcon keygen

files: `item4/valgrind/ct.cpp` (harness), `build_ct.sh`, `run_ct.sh`, `declassify.py`, `decl.diff`, `probe_ntru.cpp`, logs in `item4/valgrind/logs/`; `item4/fpr/h_fpr.cpp`, `fpr.ini`, `run_fpr.sh`, `run_fpr.out`, logs in `item4/fpr/logs/`.

secrets marked with `VALGRIND_MAKE_MEM_UNDEFINED` before each call: ML-DSA K (sk[32..64)), s1, s2 and t0 (sk[128..]) and rnd (rho and tr are public); SLH-DSA SK.seed, SK.prf and opt_rand; Falcon sign the whole key body (sk[1..]) and the 48-byte signing seed (the nonce is public); Falcon keygen the seed. outputs (signature, public key, return value) are marked defined after the call. memcheck then reports every conditional branch, address or syscall argument that depends on a secret. builds: g++ -O2 -g and clang++ -O2 -g, x86_64.

raw run on the unmodified sources (`./run_ct.sh out 2 raw`), errors/contexts:

```
mldsa44       gcc 3120/6     clang 3120/13
mldsa87       gcc 4608/6     clang 4608/21
slhdsa        gcc 8668/8     clang 8668/8
falcon-sign   gcc 9384/29    clang 10408/23
falcon-keygen gcc 2157668/459  clang 27436/17
```

classification. every report location was read against the source.

- ML-DSA: `mldsa_impl.h` 244/246 (SampleInBall branches and indexes on c~), 485, 503, 520 (the z, r0 and ct0/hint-weight rejection checks), 532 (hint encoding after acceptance). all intended, and the same points mldsa-native declassifies in its `sign.c`: c~ is a random-oracle output and public even for rejected iterations, the check outcomes may leak, and after acceptance h is part of the signature. `Exceeds` is mask-only and is not reported. clang reports 532 in several contexts because it unrolls the loop.
- SLH-DSA: `Climb` (`slhdsa_sha2_128s.cpp` 80-81, and the inlined `memcpy` choosing the order of the pair), `XmssSign` 214 and the inlined `XmssPkFromSig` at 338. the first branches on the leaf index, which comes from R, the first 16 bytes of the signature; the others branch on WOTS digits of the node being signed, which the verifier recomputes from the signature. intended: all of it is public once the signature is out.
- Falcon sign: `falcon512.cpp` 613/614 (secret-key format and SolveG checks, constant for a well-formed key), 404/405 and 422 (BerExp's byte-compare loop and SamplerZ's accept loop, the same code and the same documented behaviour as the Falcon reference sampler), 693 (the signature norm bound), 527-538 (`Compress` encoding s2, which is the signature). all intended.
- Falcon keygen: 763 (SmallPoly redraw of a coefficient out of range or, for the last one, of the wrong parity; same as the reference `poly_small_mkgauss`; the parity bias is about exp(-2 pi^2 sigma^2) for sigma = 4.05, negligible), 790/812/825 (rejection of f, g), 843 and the `if (bad) return false` lines in `falcon512_ntru.cpp` 503, 560, 608, 634, 841, 847, 848 (NTRU solve failure, after which f, g is discarded). all intended.
- the remaining gcc keygen reports (FFT addresses, `std::vector` allocation and fill, `~Secret`'s `empty()` test) are not leaks. gcc keeps Bezout's 0/1 result in the stack slot `-0x408(%rbp)` and, on the path past `if (!Bezout(...)) return false`, where that value is always 1, reuses it as the initial `logn` (1 at depth 8). memcheck is not path-sensitive, so the loop counter, and every size and address derived from it, carries "undefined" although its value is the constant 1 on every path that reaches it. `probe_ntru.cpp` checks this from `Falcon512SolveNTRUTraced`'s trace hook: on the gcc build `depth` is reported undefined from the first call and `n` from depth 7, while their values follow the public schedule (depth 8 down to 2, n = 2 up to 128). the disassembly is in the gcc object at 0x5227 (`mov %eax,-0x408(%rbp)` right after Bezout's `and`) and 0x5a89/0x5b24 (`mov -0x408(%rbp),%r14d`, `9 - r14d` stored as depth).

to separate intended from unintended mechanically, `declassify.py` writes a copy of `src/crypto` with a `VALGRIND_MAKE_MEM_DEFINED` at each intended point above (19 edits, each an exact fragment that must occur the stated number of times; `decl.diff` is the full diff, 50 lines added and 8 changed, nothing else). this is what mldsa-native does with `MLD_CT_TESTING_DECLASSIFY`. anything memcheck still reports in the copy is a secret-dependent branch or address not on the list. 5 iterations per target (`./run_ct.sh decl_out 5 decl`):

```
== mldsa44 gcc: errors/contexts = 0 0
== mldsa87 gcc: errors/contexts = 0 0
== slhdsa gcc: errors/contexts = 0 0
== falcon-sign gcc: errors/contexts = 0 0
== falcon-keygen gcc: errors/contexts = 210 2
   branch   x2     (anonymous namespace)::SmallPoly(CShake&, signed char*) (falcon512.cpp:772)
== mldsa44 clang: errors/contexts = 0 0
== mldsa87 clang: errors/contexts = 0 0
== slhdsa clang: errors/contexts = 0 0
== falcon-sign clang: errors/contexts = 0 0
== falcon-keygen clang: errors/contexts = 210 2
   branch   x2     SmallPoly (decl/src/crypto/falcon512.cpp:772)
```

line 772 of the copy is the redraw condition of SmallPoly itself (`v < -127 || v > 127 || ...`, line 763 in the original). the short-circuit `||` makes the compiler branch on `v < -127` and `v > 127` before the declassified flag exists. for a coefficient that is kept, both comparisons are always false, so the branch pattern says only whether the draw was redrawn, the information the flag already carries. intended. the gcc false positives are gone, since they followed from the Bezout outcome now declassified.

falcon512_fpr.cpp with binsec checkct: each of FprAdd, FprMul, FprDiv, FprSqrt, FprHalf, FprDouble, FprRint, FprFloor, FprTrunc, FprLt and FprScaled is called from `main` on secret 64-bit operands (`secret global x, y`), static, -O2, gcc and clang. checkct explores all paths, so this is a proof for these binaries, not a test. a planted control (a branch on `x & 1` and a load from `T[y & 3]`) must be caught.

```
## features: control-flow,memory-access
ADD MUL DIV SQRT HALF DOUBLE RINT FLOOR TRUNC LT SCALED, gcc and clang:  status=secure  paths=1  leaky_instructions=0
LEAKY   gcc    status=insecure  paths=2    leaky_instructions=2
LEAKY   clang  status=insecure  paths=2    leaky_instructions=2
```

the experimental multiplication/division operand checks flag 64-bit `mul`/`imul` on secret operands in FprMul, FprAdd and FprScaled, and `bt reg,reg` in FprAdd, FprMul, FprDiv, FprSqrt and FprScaled (binsec lifts `bt` with a modulo on the bit index and reports it as a dividend). no `div` is emitted. `mul`/`imul` are fixed-latency on x86_64 and `bt reg,reg` is constant time, so this is not a finding on x86_64; on targets with variable-latency multiplication (some Cortex-M, older PowerPC) the multiplications would need a look. full list in `run_fpr.out` and `item4/fpr/logs/`.

status: done. valgrind is a dynamic check: it covers the paths the 2 (raw) and 5 (declassified) signings and keygens per target took, which include rejected iterations for ML-DSA and Falcon and redraws in Falcon keygen, not every path. binsec covers every path of the fpr functions. binsec/rel on the full signing functions was not attempted, because the binaries are far beyond what it scales to (a single ML-DSA verify already needs 600k+ symbolic steps). the 32-bit fallbacks of `Shr`/`Shl`/`MulHi` (`#else` branches) were not compiled or checked; x86_64 only.

## assumptions

- hash functions are modelled only by the stated stub contracts; their own memory safety and constant time are not checked here.
- x86_64 for items 2, 3 and 4; s390x under qemu-user stands in for real big-endian hardware in item 1.
- item 2 is about the compiled comparison and return; the pattern bytes chosen for the other hash outputs do not affect it, since the reached path is the same and the goal is checked over the symbolic compared bytes.
- item 3 checks memory safety (bounds, pointer validity, alignment, division by zero), not integer overflow or other undefined behaviour, and not termination of the hash-driven loops.
- item 4: the intended-leak list is the one argued above, following mldsa-native and the Falcon reference; anyone who disagrees with an entry can drop the edit from `declassify.py` and re-run.
- ESBMC's model of `malloc` and the C++ library is trusted, as is binsec's x86 lifting (one lifting quirk, `bt` as a dividend, is noted above).
