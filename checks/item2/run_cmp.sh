#!/bin/bash
# Runs the item-2 Binsec goals, one Binsec invocation per goal, on every binary built by
# build_cmp.sh. Goal 1 (accept reachable) and goal 2 (reject reachable) are non-vacuity checks;
# goal 3 is the property violation: "Verify returned true" differs from "computed == stored".
# Goal 3 must be unreachable on the original builds and reachable on the N-1 mutants.
set -u
cd "$(dirname "$0")"
eval "$(opam env --root=/root/.opam --switch=binsec)" 2>/dev/null
mkdir -p logs
SLHFINAL=2040   # number of CSHA256::Finalize calls on the verify path, from the count runs below
printf '%-18s %-6s %-10s %-6s %-8s %s\n' binary goal outcome paths pending note
for cc in gcc clang; do
  BIN=tslh_${cc}_orig python3 mk_ini.py slh 0 > logs/count_slh_$cc.ini
  c=$(binsec -sse -sse-script logs/count_slh_$cc.ini -smt-solver bitwuzla -sse-depth 1000000000 tslh_${cc}_orig 2>&1 \
      | tee logs/count_slh_$cc.log | sed -n 's/.*Value cnt<64> : //p')
  echo "count tslh_${cc}_orig Finalize calls = $((c))"
  [ $((c)) = $SLHFINAL ] || { echo "unexpected Finalize count"; exit 1; }
  for v in orig mut; do
    for t in t44 t87 tslh; do
      b=${t}_${cc}_$v
      case $t in t44) a="mldsa 32";; t87) a="mldsa 64";; tslh) a="slh $SLHFINAL";; esac
      BIN=$b python3 mk_ini.py $a > logs/$b.all.ini
      for g in 1 2 3; do
        python3 - logs/$b.all.ini $g > logs/$b.g$g.ini <<'EOF'
import sys
lines = open(sys.argv[1]).read().splitlines()
reach = [l for l in lines if l.startswith("reach ")]
keep = reach[int(sys.argv[2]) - 1]
print("\n".join(l for l in lines if not l.startswith("reach ") or l == keep))
EOF
        timeout 3600 binsec -sse -sse-script logs/$b.g$g.ini -smt-solver bitwuzla -sse-depth 1000000000 $b > logs/$b.g$g.log 2>&1
        rc=$?
        L=logs/$b.g$g.log
        paths=$(sed -n 's/^ *total paths *//p' $L); pend=$(sed -n 's/^ *pending paths *//p' $L)
        if grep -q 'reached address' $L; then out=REACHED
        elif grep -q 'Empty path worklist' $L; then out=UNREACHABLE
        else out="NO-RESULT(rc=$rc)"; fi
        note=""
        grep -q 'Threat to completeness' $L && note="incomplete:$(grep -A3 'Threat to completeness' $L | tail -n +2 | tr -s ' ' | tr '\n' ' ')"
        printf '%-18s %-6s %-10s %-6s %-8s %s\n' $b $g "$out" "$paths" "$pend" "$note"
      done
    done
  done
done
