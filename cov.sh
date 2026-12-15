#!/bin/sh
# Replays each corpus through a coverage build and prints llvm-cov's report for src/crypto.
set -e
cd "$(dirname "$0")"
make -s all more sign B=cov FLAGS="-g -O1 -fprofile-instr-generate -fcoverage-mapping"
for j in "mldsa44_verify verify44" "mldsa87_verify verify87" "mldsa44_diff diff44" "mldsa87_diff diff87" "falcon_verify falcon" "slhdsa_verify slhdsa" "falcon_diff falcon_diff" "slhdsa_diff slhdsa_diff"; do
  set -- $j
  LLVM_PROFILE_FILE=cov/$1.profraw ./cov/$1 -runs=0 corpus/$2 >/dev/null 2>&1
  llvm-profdata merge -o cov/$1.profdata cov/$1.profraw
  echo "== $1"
  llvm-cov report cov/$1 -instr-profile=cov/$1.profdata -show-functions src/crypto/*.cpp src/crypto/*.h 2>/dev/null | c++filt | grep -E "Verify|Sign|KeyGen|TOTAL"
done
