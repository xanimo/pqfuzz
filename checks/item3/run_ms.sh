#!/bin/bash
# environment: PQFUZZ (pqfuzz checkout), ESBMC (esbmc binary); bitwuzla on PATH. "Unwinding loop" progress lines are stripped from the shipped logs.
# Item 3 ESBMC runs for one verifier harness.
#   a: loop bounds. Unwinding assertions only, terminating hash stub, one formula.
#   b: memory safety. All memory checks, arbitrary hash stub, unwinding assertions off for the
#      bounded hash-driven loops (their own proof is separate), one formula.
# usage: run_ms.sh <tag> <a|b> <esbmc args...>
T=$1; M=$2; shift 2
P=${PQFUZZ:-/work/pqfuzz}; E=${ESBMC:-esbmc}
C="-DHAVE_CONFIG_H -I$P/cfg -I$P/cfg/config -I$P/src --std c++17 --bitwuzllob --bitwuzllob-prog 'bitwuzla %f' --result-only"
mkdir -p logs
if [ $M = a ]; then
  X="-DSTUB_TERMINATING --no-bounds-check --no-pointer-check --no-div-by-zero-check --no-align-check"
else
  X="--no-unwinding-assertions"
fi
s=$(date +%s)
eval $E $C $X "$@" > logs/$T.$M.log 2>&1
echo "$T $M: $(grep -E '^VERIFICATION' logs/$T.$M.log) wall $(( $(date +%s) - s ))s"
