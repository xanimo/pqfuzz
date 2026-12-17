# binsec and ESBMC runs repeated on a second machine

reran item 2, the ESBMC runs of item 3 that finished in the first report and the binsec half of item 4 at 9499f8d, on an ubuntu 24.04 x86_64 host (i5-10300H, 16 GB) outside a container, with gcc 13.3.0, clang 18.1.3, binsec 0.11.3 and unisim_archisec 0.0.14 from opam on ocaml 4.14.2, standalone bitwuzla 0.11.1 and the ESBMC 8.9.0 release binary where the first report used a build of 3812c9c311. `src` is unchanged since 6122c2c.

item 2: `run_cmp.out` is identical to `item2/run_cmp.out`, which is 2040 Finalize calls on both compilers, goal 3 unreachable on the six original binaries and reached on the six mutants.

item 4: `run_fpr.out` is identical to `item4/fpr/run_fpr.out`.

item 3: every run gives the verdict and the property counts of the first report, with the logs in `item3-logs/`.

```
run                  assignments  first report  properties
mldsa44 a                 510153        510153  0 of 3 failed
mldsa44 b                 556122        555830  0 of 108 failed
mldsa44-nonvacuity        500026        500026  fails, as it must
mldsa87 a                1294224       1294224  0 of 3 failed
mldsa87-bounds b         1257331       1257331  0 of 22 failed
mldsa87-pointer b        1349780       1349780  0 of 56 failed
mldsa87-nonvacuity       1257332       1257332  fails, as it must
loop-rej44, loop-rej87     94518         94515  0 of 13 failed
loop-sib44                  5606          5603  0 of 15 failed
loop-sib87                  8567          8564  0 of 15 failed
loop-keybits               56611         56611  0 of 36 failed
loop-htp                   18852         18852  0 of 31 failed
slh-part-DIGEST              319           319  0 of 25 failed
slh-part-FORS              54312         54312  0 of 51 failed
slh-part-XMSS              75278        167025  0 of 57 failed
```

`mldsa87-pointer` finished inside ESBMC under a 14 GB limit, where the first report solved the written formula alone after ESBMC was killed at 8 GB.

the first report does not record the arguments of the loop and part runs, so these are mine: `--unwind 260 --unwindset 106:60` for `loop-rej`, `--unwind 260 --unwindset 107:16` for `loop-sib`, `--unwind 520` for `loop-keybits`, `--unwind 640` for `loop-htp`, `--unwind 3000` for DIGEST and FORS. `slh-part-XMSS` ran with `--unwind 40 --unwindset 65:17` and unwinding assertions on, so the assertion on the chain loop at `slhdsa_sha2_128s.cpp` 140 is one of the 57 and the bound is proven enough, and it ran out of memory at `--unwind 3000`.

not rerun: item 1, the valgrind half of item 4, and the item 3 runs that did not finish in the first report (`Falcon512Verify`, `Decompress`, `SLHDSASHA2128sVerifyInternal`, the k-induction step).
