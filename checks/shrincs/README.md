# shrincs

the half of the shrincs work that runs without the 28800 second fuzz: planted bugs, boundary cases with the reference's verdicts, the signer against the reference byte for byte, and a read of the parser. the tree is xanimo/dogecoin `review/pq-hd-address` at 96527b1685 (`src/crypto/shrincs.cpp`, `shrincs.h`), and the reference is SHRINCS/shrincs-bip at cd5a7f96b9, `impl/shrincs.py`. python 3.13.18, clang 18.1.3, ubuntu 24.04, two cores.

```
shrincs_gen.py         cases with the reference's verdicts, the tarball's random part plus the boundary kinds b-*
shrincs_run.cpp        ShrincsVerify against those verdicts
shrincs_sign_gen.py    keys and stateless signatures from the reference
shrincs_sign_run.cpp   ShrincsKeyGen and ShrincsSignStateless against them
planted.sh             each patch built plain and with ASan+UBSan, replayed through both
planted/               22 one-line patches against src/crypto/shrincs.cpp at 96527b1685
planted.log            planted.sh over all 22, the run in the table below
cases.txt.gz           the output of shrincs_gen.py 1 cases.txt 2
```

## the generator and runner

`shrincs_gen.py` and `shrincs_run.cpp` are the tarball's files, which i recovered from the chat they were written in, with four changes. the index width is 32 bits at cd5a7f9 where it was 64 at f6ec72b. the stateless part used an unbalanced key of depth 0, which `shrincs_keygen` refuses at cd5a7f9, so it uses depth 1 as `ShrincsKeyGen` does. the reference path comes from `SHRINCS_BIP` because `-I` ignores `PYTHONPATH` and the tarball had my path written in. the runner now copies each field into a heap buffer of exactly its length and prints the line number of a mismatch.

the buffer change matters: the tarball's runner passed `std::vector::data()` after `push_back`, so a read up to the vector's spare capacity was invisible to ASan. under `shrincs-index-cap.patch` 64 cases reach the over-read and ASan reported none of them until the runner was changed. libFuzzer hands its target an exactly sized copy of each input, so this affects the runner and not the fuzz half.

the line format is unchanged (`kind pk msg sig verdict`, hex, `-` for an empty field, context `dogecoin-checksigpq-v1`). the boundary kinds are described at the top of `shrincs_gen.py`. b-valid signs with a depth-255 unbalanced key at every counter, which puts a leaf at every depth from 1 to 255 (index 1, and index 0 at depth 255). index 1 never fills a high index byte, so b-valid-maxindex and b-valid-index make a key at every depth by hashing the signing leaf up a path of random nodes and taking the top as sf_root, with the index at 2^min(depth, 32) - 1 and at a value with every byte nonzero. the verifier cannot tell such a key from a generated one. the same construction gives the cases that only the holder of a secret can make: b-index-oob (a key whose root was made from an index of 2^depth or above), b-counter-low and b-counter-high (chains signed at a counter whose positions do not sum to 240), b-root-byte and b-sl-root-byte (a signature by the key's tree under a key whose root differs in byte 0 or 15).

```
$ SHRINCS_BIP=~/shrincs-bip python3 -I shrincs_gen.py 1 cases.txt 2
b-counter-high         9 cases, reference accepts 0
b-counter-low          9 cases, reference accepts 0
b-empty                1 cases, reference accepts 0
b-first-right       1280 cases, reference accepts 5
b-first-wrong       1275 cases, reference accepts 0
b-index-oob           62 cases, reference accepts 0
b-over               258 cases, reference accepts 0
b-over16             256 cases, reference accepts 0
b-pk47                10 cases, reference accepts 0
b-pk49                10 cases, reference accepts 0
b-root-byte           18 cases, reference accepts 0
b-sl-root-byte         2 cases, reference accepts 0
b-sl-valid             2 cases, reference accepts 2
b-under              258 cases, reference accepts 0
b-under16            256 cases, reference accepts 0
b-valid              256 cases, reference accepts 256
b-valid-emptymsg       4 cases, reference accepts 4
b-valid-index        255 cases, reference accepts 255
b-valid-maxindex     255 cases, reference accepts 255
counter              786 cases, reference accepts 7
flip                3168 cases, reference accepts 0
index                312 cases, reference accepts 0
indicator            522 cases, reference accepts 0
long                 262 cases, reference accepts 0
msgflip              264 cases, reference accepts 0
pkflip               264 cases, reference accepts 0
short                262 cases, reference accepts 0
valid-balanced6        6 cases, reference accepts 6
valid-stateless        2 cases, reference accepts 2
valid-unbalanced     256 cases, reference accepts 256
seconds 149
$ ./run cases.txt | tail -1
mismatches 0
$ ./run_san cases.txt | tail -1
mismatches 0
```

10580 cases. a second run with seed 1 wrote the same file byte for byte. the 5 accepted b-first-right cases are the five starting signatures with their own first byte. the 7 accepted counter cases set the counter to the value it already had.

## planted bugs

each patch was applied to a copy of `shrincs.cpp` and replayed through the 10580 cases plain and under ASan+UBSan, and through the first 20 seeds of the signing lines. the unchanged source gives no mismatch and no report.

```
patch                       line  change                                        found by
shrincs-empty               366   an empty signature not refused                b-empty: null load at 367 (UBSan), SIGSEGV plain
shrincs-length              367   != to <, so a longer signature passes         b-over 258/258, b-over16 256/256, long 262/262
shrincs-indicator-size      356   254 given the stateless length                b-valid at depth 1, 1/256
shrincs-indicator-dispatch  369   254 sent down the stateless path              b-valid at depth 1, 1/256, ASan heap-buffer-overflow
shrincs-index-bits64        33    the index width of f6ec72b                    b-valid 224/256 (depths 33 to 255), and the signer
                                                                                takes a balanced depth-33 key the reference refuses
shrincs-index-cap           305   the parser drops the 32 cap, the size keeps   b-valid 224/256, ASan heap-buffer-overflow
shrincs-index-endian        308   index read little-endian                      b-valid 247/256 (depths 9 up), b-valid-maxindex 21/255
shrincs-counter-byte        331   the counter's high byte read twice            b-valid 252/256 (every counter but 0)
shrincs-chain-end           342   chains stop one step short                    b-valid 256/256
shrincs-path-order          348   the auth path read from the top               b-valid 255/256 (every depth but 1)
shrincs-path-side           348   the side taken from index & 1 at every level  b-valid 254/256
shrincs-tw-checksum         121   the last checksum digit cut to 3 bits         b-sl-valid 2/2, valid-stateless 2/2, signer 23/23
shrincs-sl-leafmask         262   the stateless leaf index cut to 8 bits        b-sl-valid 1/2 (leaf bit 8 set), signer 8/23
shrincs-sl-treemask         261   the stateless tree index kept to 45 bits      b-sl-valid 1/2 (bits 36 to 39 set), signer 23/23
shrincs-sl-bind             273   sl_root bound in place of sf_root             b-sl-valid 2/2, signer 23/23
shrincs-index-range         309   an index of exactly 2^depth passes            b-index-oob 29/62, nothing else
shrincs-grind-sum           336   != to >, sums below 240 pass                  b-counter-low 9/9, nothing else
shrincs-root-byte           350   sf_root compared in 15 bytes                  b-root-byte 9/18 (byte 15 changed), nothing else
shrincs-sl-root-byte        296   sl_root compared in 15 bytes                  b-sl-root-byte 1/2 (byte 15 changed), nothing else
shrincs-tw-checksum-top     119   the top checksum digit masked to 1 bit        not found, equivalent
shrincs-ancestor-shift      347   the ancestor taken as 0 from level 32         not found, equivalent
shrincs-index-range-32      309   the range check run at depth 32 too           not found, equivalent
```

`planted.log` is the raw output. the first fifteen make a valid signature fail, pass one a byte or a node long, or read an empty one, so a libFuzzer run from valid seeds should show them on replay through the reference, the two stateless masks only if a seed has the bits they drop. `shrincs-index-cap` and `shrincs-indicator-dispatch` are also over-reads, and `shrincs-empty` is a read of the first byte of an empty buffer, which ASan reports in the fuzzer as a heap overflow.

four are found only by an input the holder of a secret makes, so i expect the fuzz half not to find them. `shrincs-index-range` passes an index of 2^depth, and the top climb of such a signature is hashed under node index 1 at height 255 where a generated key's root is at index 0, so the input that separates the two verifiers is a key made from that index. 29 of the 62 b-index-oob cases separate: the 28 at index exactly 2^depth and one random case at depth 1 that drew 2. at depths 8, 16 and 24 the index bytes cannot hold 2^depth, and from 32 up no index is out of range, so the check at line 309 can fire at the other 28 depths only. `shrincs-grind-sum` passes sums below 240, and a signature whose positions sum below 240 has at least one chain below where a valid signature put it, which only the secret can produce, so it splits the chain for a key's owner and forges nothing. `shrincs-root-byte` and `shrincs-sl-root-byte` compare 15 bytes of the root, and the separating input is a signature made with the secret under a key whose root differs in its last byte: the digest is taken under the key as given and the tree's own root comes out at the top. without the secret that input is a forgery against 120 bits, and with it the generator writes it in a few milliseconds for the stateful path and one signing for the stateless one.

the same construction finds the slh-dsa root byte change that pqfuzz EVIDENCE.md says no test finds: sign under a key whose sl_root differs in its last byte. the argument there holds for tests that start from valid tuples without the secret, which the libFuzzer harnesses are. i did not run it against `slhdsa_sha2_128s.cpp`.

three changes are not found by any input because they compute the same function. in `shrincs-tw-checksum-top` the checksum is 480 minus 32 digits of at most 15, so it lies in 0 to 480, `checksum >> 8` is 0 or 1, and `& 15` and `& 1` agree. in `shrincs-ancestor-shift` the index is read from at most 4 bytes (line 305 caps the width at 32 bits), so `index >> level` is 0 for every level from 32 to 63 and the two branches agree there. in `shrincs-index-range-32` the only new depth checked is 32, where the index is under 2^32, so `index >> 32` is 0 and the check passes as it would have been skipped. the shift by 32 is of a uint64_t and defined.

## signing

`shrincs_sign_gen.py` makes, for each seed, the reference's key with the unbalanced depth-1 tree `ShrincsKeyGen` makes and one stateless signature. the message length is one of 0, 1, 32, 55, 56, 64, 119, 200, the context is empty, the 22-byte one, a random length or 255 bytes, and opt_rand is present or not, each picked from the seed. seed 0 also signs with eight other shape bytes in the secret key and with a 256-byte context. `shrincs_sign_run.cpp` requires the same sk and pk from the seed, the same signature or a refusal where the reference refused, and the signature to pass `ShrincsVerify`.

```
$ SHRINCS_BIP=~/shrincs-bip python3 -I shrincs_sign_gen.py 0 300 sign_a.txt      # and 300 300, 600 400, 1000 400, two at a time
$ time ./sign_run sign_a.txt sign_b.txt sign_c.txt sign_d.txt
keys 1400, stateless signatures 1403 (refused by both 6), differences 0

real	8m13.761s
```

the same files under ASan+UBSan, in two runs of 600 and 800 seeds, also gave 0 differences. the python took about 75 minutes on two cores.

the refused six are shapes (0, 0), (1, 0), (1, 33), (2, 1), (255, 255) and the 256-byte context, and the three other shapes signed are (0, 255), (1, 1) and (1, 32). the reference takes 0.53 s for a key and 3.1 s for a stateless signature on one core here.

## the read of the parser

line numbers are of `src/crypto/shrincs.cpp` at 96527b1685, with N = 16 (line 16).

`ShrincsVerify` refuses `siglen == 0` at line 366 before line 367 reads `sig[0]`, and line 367 then requires `siglen == ShrincsSignatureSize(sig[0])`. that function (lines 354 to 359) gives 5777 for 255 and `1 + N + ib + C_SIG + N * depth` otherwise, with `depth = 255 - sig[0]` from 1 to 255, `ib = (min(depth, 32) + 7) / 8` from 1 to 4 and `C_SIG = 2 + N * 32 = 514` (line 36). every read below is of `sig[0, siglen)` for that length. line 366 also fixes `pklen == 48`, so the three roots at line 368 are `pk[0, 16)`, `pk[16, 32)` and `pk[32, 48)`, and `ctxlen <= 255`.

stateless, `siglen = 5777`. line 369 passes `sig + 1`, so `VerifyStateless` has 5776 bytes, offsets below from that pointer. line 276 reads R as `[0, 16)` through `MessageDigest` (line 166). line 284 passes `sig + 16` to `ForsPublicKey`, where tree i of 10 reads its leaf at `16 + 224i` (line 152) and its 13 siblings at `16 + 224i + 16(j + 1)` for j up to 12 (line 154), so the last byte read is `16 + 224 * 9 + 224 - 1 = 2255`. line 286 sets the first layer at 2256, and line 287 steps by `XMSS_SIG = 16 * (35 + 9) = 704` (line 29) for 5 layers. in a layer, line 133 reads 35 chain values `[0, 560)` and line 291 reads 9 siblings `[560, 704)`. the last layer ends at `2256 + 5 * 704 = 5776`.

stateful, `siglen = 17 + ib + 514 + 16 * depth`. line 303 reads `sig[0]`, line 306 takes R as `sig[1, 17)`, and line 308 reads `sig[17, 17 + ib)` with the same ib as `ShrincsSignatureSize`, since lines 305 and 358 are the same expression of the same depth. line 310 puts the WOTS+C part at `17 + ib`: lines 330 and 331 read its two counter bytes and line 341 reads 32 values at `17 + ib + 2 + 16i`, the last ending at `17 + ib + 514`. line 311 puts the path there, and line 348 reads `path + 16 * level` for level below depth, ending at `17 + ib + 514 + 16 * depth = siglen`. both paths therefore read their buffer to the last byte and not past it, and only if lines 305 and 358 give the same width, which `shrincs-index-cap.patch` breaks.

the other buffers are fixed. `bound` is 273 bytes at line 269 and takes `2 + ctxlen + 16`, and 282 bytes at line 317 and takes `11 + ctxlen + 16`, both within for `ctxlen <= 255`. `grind` (line 328) is 42 bytes and takes 32 at 0 and two at 40 and 41. line 332 reads 10 of the address's 22 bytes, and `Nibbles` at line 334 reads `mapped[0, 16)`. the message is read only if `msglen` is nonzero (line 168) and the context only if `ctxlen` is (lines 272, 321). the shifts at lines 309 and 347 are guarded below 32 and 64.

both comparisons cover the whole root. line 296 is `memcmp(node, slRoot, N)` and line 350 is `memcmp(node, sfRoot, N)`, with `node` a 16-byte array (lines 283, 338) holding the last climb's output and the roots 16 bytes of the key, and each function returns the comparison and does nothing after it. the two `N - 1` patches above are found by b-root-byte and b-sl-root-byte, so a run of these cases also tests these bounds.

## run

```
cd ~/Downloads && tar xzf shrincs-fuzz.tar.gz && cd shrincs-fuzz && gunzip -k cases.txt.gz
S=~/dogecoin/src   # configured, at 96527b1685
CF="-DHAVE_CONFIG_H -I$S -I$S/config"
clang++ -O2 -std=c++17 $CF -o run shrincs_run.cpp $S/crypto/shrincs.cpp $S/crypto/sha256.cpp $S/crypto/hmac_sha256.cpp
clang++ -O1 -g -std=c++17 -fsanitize=address,undefined -fno-sanitize-recover=undefined $CF -o run_san shrincs_run.cpp $S/crypto/shrincs.cpp $S/crypto/sha256.cpp $S/crypto/hmac_sha256.cpp
./run cases.txt && ./run_san cases.txt
clang++ -O2 -std=c++17 $CF -o sign_run shrincs_sign_run.cpp $S/crypto/shrincs.cpp $S/crypto/sha256.cpp $S/crypto/hmac_sha256.cpp
SHRINCS_BIP=~/shrincs-bip python3 -I shrincs_sign_gen.py 0 20 sign.txt && ./sign_run sign.txt
DOGECOIN=~/dogecoin ./planted.sh planted/shrincs-*.patch
cd ~/dogecoin && git apply ~/Downloads/shrincs-fuzz/planted/shrincs-root-byte.patch
```

`planted.sh` reads `cases.txt` and `sign.txt` in the current directory. the cases are regenerated with `SHRINCS_BIP=~/shrincs-bip python3 -I shrincs_gen.py 1 cases.txt 2`.

## not done

no long fuzzing here, which is the other half. i did not write the libFuzzer harness or know its input format, so the b-* cases are not yet in its seeds, and the four secret-only patches will show up in that half only if they are. the generated keys for the high-index, out-of-range, counter and root-byte cases come from a path of random nodes, not from `shrincs_keygen`, because a balanced tree deeper than about 10 is too slow to build in python; the verifier sees no difference, but no case has a high index under a key `shrincs_keygen` made. stateful signing is not compared because `shrincs.cpp` has no stateful signer. the planted runs checked the signer on 20 seeds, not all of them. the read of the parser is written, not machine-checked, and pqfuzz's ESBMC setup was not run on `VerifyStateful`. the stateless verifier was replayed against 2 random and 2 chosen signatures in the case file, plus every signature of the signing run through `ShrincsVerify`. one machine, x86_64, clang only.
