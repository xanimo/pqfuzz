# evidence for the verifiers in src/crypto

records what was run against the four verifiers written for xanimo/dogecoin at e2d961b142 (`pqc-opcode-bip341-expiry`) and what was not, so a reader can repeat each number. none of this is an audit and none of it is a proof.

## what is compared

each verifier runs beside a second implementation on the same input under libFuzzer with AddressSanitizer and UndefinedBehaviorSanitizer, and the process aborts when the two verdicts differ. ml-dsa-44 and ml-dsa-87 are compared with pq-code-package/mldsa-native dc29c507, falcon-512 with PQClean falcon-512 clean 0586a82 and slh-dsa-sha2-128s with pq-code-package/slhdsa-c 4d41884. the two ml-dsa sign harnesses also derive a key from a fuzzed seed and sign with both, and require the same public key, secret key and signature bytes.

## one run of 28800 seconds

14 to 15 december 2026, x86_64, i5-10300H, clang 18.1.3, `-O2 -fsanitize=address,undefined`, eight processes at nice 10.

```
harness          processes  inputs      disagreements  crashes
falcon_verify    1          74138711    0              0
mldsa44_verify   2          57154298    0              0
mldsa87_verify   2          27840497    0              0
slhdsa_verify    1          15099607    0              0
mldsa44_diff     1          1162323     0              0
mldsa87_diff     1          575933      0              0
```

the counts are the `Done N runs` lines of `logs/<harness>/fuzz-*.log`, and `artifacts/` is empty.

## key generation and signing for falcon-512 and slh-dsa

15 to 16 december 2026, same machine and flags, 28800 seconds and three processes a harness, started from the corpora of a 3600-second run that made 20821 and 2613 inputs with no disagreement. `falcon_diff` makes a key from a fuzzed seed with both implementations and signs a fuzzed message with a fuzzed nonce and signing seed, with PQClean's `randombytes` fed the same bytes. `slhdsa_diff` does the same against slhdsa-c with and without the 16 random bytes. each requires the same public key, secret key and signature bytes and that both verifiers accept.

```
harness       processes  inputs  disagreements  crashes
falcon_diff   3          110852  0              0
slhdsa_diff   3          12674   0              0
```

the corpora of the 3600-second run reach 620 of 635 lines of `falcon512.cpp`, 176 of 184 of `falcon512_fft.cpp`, 145 of 148 of `falcon512_fpr.cpp`, 611 of 614 of `falcon512_ntru.cpp` and 289 of 291 of `slhdsa_sha2_128s.cpp`. libFuzzer wrote twelve slow-unit files for `slhdsa_diff`, which are inputs that took 10 to 16 seconds and not failures.

## coverage of the final corpus

the corpus each harness ended with was replayed through a build with `-fprofile-instr-generate -fcoverage-mapping` and read with llvm-cov 18.1.3.

```
function                       lines     branches
Falcon512Verify                33/33     29/30
MLDSA44Verify                  55/55     31/32
MLDSA87Verify                  55/55     31/32
SLHDSASHA2128sVerify           11/11     9/10
SLHDSASHA2128sVerifyInternal   27/28     6/8
mldsa_impl.h, diff harnesses   423/423   169/174
shake.cpp                      190/190   18/18
```

the branches not taken in the verify functions are `ctxlen > 255` in ml-dsa and slh-dsa where the harness holds the length in one byte, the bit reader running out in the falcon key where the length is checked first, the length check in `SLHDSASHA2128sVerifyInternal` which its caller has already made and whose return is the one line not run, and the empty-message branch of the slh-dsa message hash where the message always starts with the two-byte context prefix. 21 of the 73 slh-dsa corpus inputs have an empty message.

the branches not taken in the ml-dsa sign path are the signer's retry when the hint has more than omega ones, `ctxlen > 255` in sign, the bit reader's first loop condition and a wrong key length passed to verify, which the verify harnesses do take.

## planted bugs

each change was made to a copy of the source and the harness named reported a disagreement, except the read past the end which AddressSanitizer reports and the last which is not found. the unchanged source reports none in the run above.

```
verifier  change                                      found by                         time
ml-dsa    hint indices not required to ascend         mldsa44_diff, mldsa44_verify     under 180 s
ml-dsa    hint padding not required to be zero        mldsa44_diff, mldsa44_verify     under 180 s
ml-dsa    z bound > for >=                            wycheproof tcId 125, 126 (44)    not by mutation
                                                      and 151, 152 (87)
falcon    -0 accepted                                 falcon_verify                    under 120 s
falcon    nonzero trailing bits accepted              falcon_verify                    under 120 s
falcon    nonzero padding accepted                    falcon_verify                    under 120 s
falcon    bit reader reads the byte after the one     falcon_verify                    final corpus, 96 of 268
          it should
falcon    Finish reads buf[pos / 8] with pos % 8 == 0 falcon_verify, heap-buffer-      final corpus, 9 of 268
                                                      overflow at falcon512.cpp:128
slh-dsa   context left out of the message             slhdsa_verify                    20 s
slh-dsa   leaf index masked to 8 bits                 slhdsa_verify                    11 s
slh-dsa   signature longer than 7856 accepted         slhdsa_verify                    273 s
slh-dsa   last byte of the root not compared          not by mutation, 1 of 16 inputs  1940021 inputs, 1500 s
                                                      made with a secret key
```

the two bit reader changes are `checks/planted/falcon-read.patch` and `checks/planted/falcon-finish.patch`, and each corpus file was run alone through `build/falcon_verify`.

the last change is not found by mutation because the root is hashed into the slh-dsa message digest, so changing the key's last byte changes every index and the signature fails in both. an input that separates the two verifiers is a signature whose computed root matches the key in 15 bytes of 16. without the secret key that is a forgery against 120 bits, so no input made without it finds this change. the holder of a secret key can sign under its own key with the last root byte changed, which the correct verifier refuses and the changed one accepts. `mkseeds_rootbyte` makes 16 such inputs, one for each byte of the root, which are `corpus/slhdsa/root_byte_*`. both unchanged verifiers refuse all 16 and the changed one, `checks/planted/slhdsa-root-byte.patch`, accepts `root_byte_15` and stops on the disagreement. the 12 accepted corpus inputs with that key byte flipped are rejected by both.

ml-dsa has a comparison of the same kind, where the challenge hash recomputed at the end is compared with the one in the signature and the challenge is derived from that one. the two loops are `slhdsa_sha2_128s.cpp` lines 392 to 394 over 16 bytes and `mldsa_impl.h` lines 601 to 603 over 32 bytes for ml-dsa-44 and 64 for ml-dsa-87. no run here tests their bounds, and the section on checks other than runs proves them.

## wycheproof

C2SP/wycheproof cb2308fa39, the ml-dsa verify files.

```
ML-DSA-44  180 passed, 0 failed
ML-DSA-87  241 passed, 0 failed
```

## planted bugs in the signers

each change was made to a copy of the source and run under `falcon_diff` or `slhdsa_diff` from the final corpus.

```
signer   change                                              result
falcon   FprMul drops the sticky bit before rounding         public key differs, 26 s
slh-dsa  FORS secret made with the WOTS address type          signature differs, 9 s
slh-dsa  the caller's 16 random bytes ignored                 signature differs, 111 s
falcon   sampler table row 3, top word 708981 to 708982      not found, 10882 inputs, 2700 s
                                                            signature length differs, 17536 s, second run
falcon   sampler table row 16, low word 198 to 199           not found, 10789 inputs, 2700 s
```

the two table changes alter a draw with probability 2^-24 and 2^-72. a signature makes about 1450 draws, so the first is expected once in about 11600 signatures and a second run of one process found it near input 22000, and the second is not findable by any run. the sampler table is therefore in the same position as the final comparisons: no run tests its words. its 54 words equal the 54 of `dist[]` in PQClean's `sign.c` at 0586a82, compared as integers.

## verification time

`make build/bench SECP=<a built libsecp256k1 tree>`, gcc 13.3 -O2 without sanitizers, i5-10300H, best of five passes, two runs. each verification parses its key and signature, and the message is a 32-byte digest under the 22-byte context.

```
algorithm           us/verify      x ecdsa
ecdsa secp256k1     42.4, 42.7     1.00
falcon-512          43.2, 45.3     1.02, 1.06
ml-dsa-44           107.8, 113.7   2.54, 2.66
ml-dsa-87           298.1, 315.3   7.03, 7.38
slh-dsa-sha2-128s   667.0, 696.9   15.72, 16.30
```

the same on an Apple M2 with Apple clang 21.0.0 -O2, three runs with a load average of about 4.6 from other programs. libsecp256k1 is the same subtree, 44c2452fd, and has no assembly on arm64.

```
algorithm           us/verify             x ecdsa
ecdsa secp256k1     28.1, 28.0, 27.9      1.00
falcon-512          13.8, 13.8, 13.6      0.49, 0.49, 0.49
ml-dsa-44           48.2, 47.8, 48.1      1.71, 1.71, 1.72
ml-dsa-87           126.5, 128.7, 127.1   4.50, 4.59, 4.55
slh-dsa-sha2-128s   444.2, 444.7, 440.4   15.81, 15.87, 15.76
```

shrincs, 19 december 2026: `build/bench` followed by four accepted files of `corpus/shrincs`, `b_b-first-right_10579`, `_8517`, `_8970` and `_9554`, which are one stateless signature and stateful ones at depths 1, 32 and 255, each over a 32-byte message under the 22-byte context. three runs on each machine, and the other rows of those runs are within the ranges above. `logs/bench/x86_shrincs.txt` is the x86_64 output.

```
                    i5-10300H             Apple M2
signature           us/verify  x ecdsa    us/verify       x ecdsa
shrincs stateless   511.3 to 511.7  12.07 to 12.08   337.3 to 339.4  11.90 to 12.09
shrincs depth 1     77.3 to 77.4    1.82 to 1.83     49.9 to 50.6    1.76 to 1.80
shrincs depth 32    86.7            2.04 to 2.05     56.2 to 56.5    1.99 to 2.00
shrincs depth 255   154.2 to 154.4  3.64             100.1 to 100.7  3.54 to 3.57
```

each is one signature and not a mean over signatures.

## vectors for falcon-512 and slh-dsa

`vectors/` is three files of `src/test/data` at e2d961b142: the falcon round 3 submission's known answers and the NIST ACVP key generation, signature verification and deterministic signature generation groups for SLH-DSA-SHA2-128s. `python3 kat.py vectors/*.json | build/kat`.

```
falcon verify 40, slh-dsa keygen 10, slh-dsa sigver 42, slh-dsa siggen 4 passed, 0 failed
```

the 40 falcon cases are the 20 published signatures in the compressed and in the padded form. falcon key generation and signing from the published seeds need the NIST DRBG and are not run here.

## a second compiler and 32 bits

`replay.sh` builds every harness with `driver.cpp` in place of libFuzzer, replays each corpus and runs the vectors. `./replay.sh gcc g++` and `./replay.sh gcc g++ -m32` with gcc 13.3.0 and the same sanitizers both end with no disagreement in any of the eight harnesses, 180 and 241 wycheproof cases passed and the line above.

arm64: `./replay.sh clang clang++` at dbdd1d1 on an Apple M2 with macOS 26.3.1 and Apple clang 21.0.0 ends the same way, and `checks/rerun/replay_arm64.log` is its output. `cfg/config/bitcoin-config.h` is empty on macOS for this. the 2570 inputs of `corpus/shrincs` get the same verdicts there from `shrincs_replay` under the sanitizers as on x86_64, and from the reference under python 3.9.6. libFuzzer is not in that toolchain, so nothing was fuzzed on arm64.

## checks other than runs

`checks/REPORT.md` has the commands, tool versions, output and assumptions for the four below, and `checks/item1` to `checks/item4` have the scripts and logs. they were made at 6122c2c in an ubuntu 24.04 container, and `src` and the verify harnesses are unchanged since.

big-endian: every corpus file of the four verify and two ml-dsa diff harnesses and the wycheproof vectors replayed on s390x under qemu-user with UBSan, with per-file verdicts identical to x86_64 and 180 of 180 and 241 of 241 passing. a build with the SHAKE lanes copied in host order disagrees on the first file.

the two final comparisons: binsec 0.11.3 on the binaries compiled from the unmodified files with g++ and clang++ at -O2 finds no path where the return value differs from equality of all 32, 64 or 16 bytes. a build with either bound reduced by one gives a counterexample in the skipped byte.

memory safety of the verifiers, with ESBMC 8.8.0 and the hash functions replaced by stubs that write arbitrary output. `MLDSA44Verify` and `MLDSA87Verify` are proven at every length the harness passes with the two hash-driven loops cut at 6 blocks and 3 draws, and those loops are proven alone at 60 blocks and 16 draws. for slh-dsa `MessageDigest`, `ForsPkFromSig` and `XmssPkFromSig` are proven alone, and their composition and the `std::vector` wrapper are argued in writing. for falcon the key decode and `HashToPoint` are proven alone, and `Decompress` and the body of `Falcon512Verify` are argued in writing since neither fits in 8 GB.

constant time of the signers: valgrind memcheck with the secret key and the signing randomness marked undefined, over 2 signings or key generations a function with gcc and clang. every report was read against the source and is a rejection outcome, a value that is in the signature, or a gcc stack slot reused for a constant. in a copy with those 19 points marked public, memcheck over 5 runs a function reports nothing for the four signers and one line for falcon key generation, which is the redraw condition already on the list. binsec checkct finds the eleven functions of `falcon512_fpr.cpp` free of secret-dependent branches and addresses on every path. the memcheck runs were repeated on the machine of the fuzz runs with gcc 13.3, clang 18.1.3 and valgrind 3.22.0 and gave the same counts.

## shrincs

`src/crypto/shrincs.cpp` and `shrincs.h` are from xanimo/dogecoin at 96527b1685 (`review/pq-hd-address`), which follows draft BIP 363 at SHRINCS/shrincs-bip cd5a7f96b9. the reference is Python, so `shrincs_verify` runs the in-house verifier alone under AddressSanitizer and UndefinedBehaviorSanitizer and aborts on an accepted signature of the wrong length for its first byte. the verdicts are compared afterwards: `shrincs_replay.py` prints the reference's for each kept input and `build/shrincs_replay` the in-house ones.

17 to 18 december 2026, same machine and flags, 28800 seconds and four processes at nice 10, started from 1012 seeds that `shrincs_seeds.py` takes from cases signed and mutated with the reference, which are stateful signatures at each of 256 depths of an unbalanced tree, 6 of a balanced tree of depth 6 and stateless ones.

```
harness          processes  inputs      crashes  kept  reference accepts  verdicts that differ
shrincs_verify   4          706667386   0        1202  275                0
```

two stateless signatures made with the reference, one with an empty context and one with a 255-byte context and an empty message, were added after the run and both verifiers accept them. the 1204 inputs reach every line of `ShrincsVerify`, `VerifyStateful`, `VerifyStateless` and the functions under them, and every branch but `ctxlen > 255`, which the one-byte length in the harness input cannot reach.

the comparison is over the inputs kept and not over the 706667386.

`checks/shrincs/` has the work that is not the run, and its `README.md` says how each number is made. 10580 cases generated with the reference, which have a valid stateful signature at every depth from 1 to 255, the index at its highest value at each, every first byte at the right and the wrong length, lengths one byte and one node under and over, and cases only the holder of a secret can make, give the same verdict in `ShrincsVerify` as in the reference, plain and under the sanitizers, repeated here. `ShrincsKeyGen` and `ShrincsSignStateless` give the reference's bytes for 1400 keys and 1403 signatures there and for 20 and 23 here.

1335 of those cases were added to `corpus/shrincs`, which is 2537 inputs, 1054 accepted, and the two verifiers agree on all of them.

22 one-line changes were made to copies of `shrincs.cpp` and replayed through that corpus against the reference's verdicts. `checks/shrincs/planted_corpus.txt` is the result and `planted_rerun.log` the same changes through the 10580 cases.

```
found by a verdict that differs       16
found by a verdict and AddressSanitizer  2   index-cap, indicator-dispatch
found by AddressSanitizer alone        1   empty
not found, the same function           3   tw-checksum-top, ancestor-shift, index-range-32
```

four of the sixteen, `index-range`, `grind-sum`, `root-byte` and `sl-root-byte`, are found only by the cases made with a secret, and none of the inputs the run made finds them. `empty` was not found until the harness was changed: it gave an empty signature a one-byte block, so the read of its first byte was inside it. an empty part is now the end of a block. the 28800 seconds ran with the earlier harness, and the unchanged source refuses an empty signature at line 366 before it reads one.

18 december 2026, the changed harness from that corpus, four processes at nice 10. it was to run 28800 seconds and was stopped from outside at 23506 when the machine ran short of memory, with each process at 428 MB or under.

```
harness          processes  inputs      crashes  kept  reference accepts  verdicts that differ
shrincs_verify   4          575528619   0        2570  1054               0
```

the run added 33 inputs and the reference refuses all of them.

18 to 19 december 2026, the same harness from those 2570 inputs, four processes at nice 10 for 28800 seconds.

```
harness          processes  inputs      crashes  kept  reference accepts  verdicts that differ
shrincs_verify   4          752603240   0        2578  1054               0
```

the run added 8 inputs and the reference refuses all of them.

not done: stateful signing which `shrincs.cpp` does not have, and a machine check of the parser, which is read in `checks/shrincs/README.md`.

## not done

no audit and no review by anyone outside the project. the big-endian replay was not repeated on a second machine; the binsec runs and the ESBMC runs that finished were, with the same verdicts, and `checks/rerun/RERUN.md` has them. memory safety is not machine-proven for the composition of the slh-dsa verifier, for falcon's `Decompress` or for the body of `Falcon512Verify`, nor past the stated loop bounds in ml-dsa. constant time of the signers is tested on the paths a few signings took and proven only for `falcon512_fpr.cpp`, on x86_64 only, and the hash functions are in neither check. the comparison proofs are for gcc and clang at -O2 on x86_64. the falcon sampler table is compared with PQClean's and not with the specification. no real big-endian hardware.
