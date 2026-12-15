#!/bin/sh
# usage: run.sh <seconds>. Six workers: two per verify harness, one per sign harness.
T=${1:-28800}; D=$(cd "$(dirname "$0")" && pwd); cd "$D"
for j in "mldsa44_verify verify44 2" "mldsa87_verify verify87 2" "mldsa44_diff diff44 1" "mldsa87_diff diff87 1"; do
  set -- $j; mkdir -p logs/$1 artifacts/$1
  ( cd logs/$1 && nice -n 10 "$D/build/$1" -jobs=$3 -workers=$3 -max_total_time=$T -max_len=8192 -print_final_stats=1 -artifact_prefix="$D/artifacts/$1/" "$D/corpus/$2" >/dev/null 2>&1 ) &
done
wait
