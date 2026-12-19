# pqfuzz

differential libFuzzer harnesses for the four verifiers in `src/crypto` of xanimo/dogecoin at e2d961b142 (`pqc-opcode-bip341-expiry`), each against a maintained or reference implementation, plus the wycheproof ml-dsa verify vectors. `src/` here is `git archive e2d961b142 src/crypto src/compat src/support`.

| harness | in-house | reference |
|---|---|---|
| mldsa44_diff, mldsa87_diff | keygen, sign, verify | pq-code-package/mldsa-native dc29c507 |
| mldsa44_verify, mldsa87_verify | verify | same |
| falcon_verify | Falcon512Verify | PQClean falcon-512 clean 0586a82 |
| slhdsa_verify | SLHDSASHA2128sVerify | pq-code-package/slhdsa-c 4d41884 |
| falcon_diff | Falcon512KeyGen, Falcon512Sign | PQClean falcon-512 clean 0586a82 |
| slhdsa_diff | SLHDSASHA2128sKeyGen, SLHDSASHA2128sSign | pq-code-package/slhdsa-c 4d41884 |

the diff harnesses derive a key from a fuzzed seed, sign, require identical pk, sk and signature bytes, then mutate with weight on the hint region and abort on a differing verdict or on both accepting a changed input. the verify harnesses take raw (pk, ctx, msg, sig) and start from valid tuples written by the mkseeds programs, so they run without a keygen or sign per input. a wrong key or signature length is a rejection by definition where the reference takes a fixed size.

## build and run

```
sudo apt install clang libclang-rt-18-dev
./fetch.sh
make all more sign vectors
./run.sh 28800
./cov.sh
./replay.sh gcc g++ -m32
```

`fetch.sh` puts the references and the wycheproof files in `ref/` at the commits above. `corpus/` is what the run in `EVIDENCE.md` ended with and `logs/` is its output.

a crash file reproduces with `build/<harness> artifacts/<harness>/crash-<hash>`.

## planted bugs

each was applied to a copy of the source and found by the harness named, and none is found with the line restored.

- ml-dsa hint indices not required to ascend: mldsa44_diff and mldsa44_verify, under 180 s
- ml-dsa hint padding not required to be zero: mldsa44_diff and mldsa44_verify, under 180 s
- ml-dsa z bound off by one (`>` for `>=`): not reachable by mutation since it needs a valid signature at the bound. wycheproof tcId 125 and 126 (ml-dsa-44) and 151 and 152 (ml-dsa-87) fail with it.
- falcon -0 accepted, nonzero trailing bits accepted, nonzero padding accepted: falcon_verify, under 120 s each
- falcon bit reader one byte ahead, and `Finish` reading the byte after a body that ends on a byte boundary: falcon_verify on the final corpus with no fuzzing, the first as a disagreement on 96 of 268 inputs and the second as an AddressSanitizer heap-buffer-overflow on 9
- slh-dsa last byte of the root not compared: not reachable by mutation. `build/mkseeds_rootbyte` signs with a secret key whose root has one byte changed, and slhdsa_verify stops on `corpus/slhdsa/root_byte_15`.

## wycheproof

C2SP/wycheproof cb2308fa39, `python3 wyche.py ref/wycheproof/mldsa_44_verify_test.json | build/wyche44`.

```
ML-DSA-44  180 passed, 0 failed
ML-DSA-87  241 passed, 0 failed
```

## results

`EVIDENCE.md` records the 28800 second run, the coverage of the final corpus, the planted bugs for all three algorithms and what was not done. `checks/` has a big-endian replay, proofs of the final comparisons, memory safety checks of the verifiers and constant-time checks of the signers.
