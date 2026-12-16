#!/bin/bash
# Binsec checkct on each falcon512_fpr.cpp function, gcc and clang -O2, operands secret.
# Checks control flow and memory addresses; also reports the experimental multiplication and
# division operand checks separately (variable-latency mul/div on secrets).
set -u
cd "$(dirname "$0")"
eval "$(opam env --root=/root/.opam --switch=binsec)" 2>/dev/null
mkdir -p logs
for feat in "control-flow,memory-access" "multiplication,dividend,divisor"; do
  echo "## features: $feat"
  for cc in gcc clang; do
    for f in ADD MUL DIV SQRT HALF DOUBLE RINT FLOOR TRUNC LT SCALED LEAKY; do
      L=logs/${f}_${cc}_${feat//,/_}.log
      timeout 3600 binsec -sse -checkct -checkct-features $feat -sse-script fpr.ini -smt-solver bitwuzla \
        -sse-depth 100000000 t_${f}_$cc > $L 2>&1
      st=$(sed -n 's/.*Program status is : \([a-z]*\).*/\1/p' $L)
      paths=$(sed -n 's/^ *total paths *//p' $L)
      leaks=$(grep -c 'has .* leak' $L)
      printf '%-7s %-6s status=%-9s paths=%-4s leaky_instructions=%s\n' $f $cc "${st:-NONE}" "$paths" "$leaks"
    done
  done
done
