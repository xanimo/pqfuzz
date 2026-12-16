#!/bin/sh
# Replays every corpus file through its harness on x86_64 and s390x and compares the logs.
# usage: replay_all.sh <pqfuzz checkout> <x86 outdir> <s390x outdir> <logdir>
P=$1; X=$2; S=$3; L=$4; mkdir -p "$L"
for pair in verify44:verify44 verify87:verify87 diff44:diff44 diff87:diff87 falcon:falcon slhdsa:slhdsa; do
  b=${pair%%:*}; c=${pair#*:}
  files=$(ls "$P/corpus/$c" | sort | sed "s|^|$P/corpus/$c/|")
  "$X/$b" $files > "$L/$b.x86_64.log" 2> "$L/$b.x86_64.err"; ex=$?
  qemu-s390x -L /usr/s390x-linux-gnu "$S/$b" $files > "$L/$b.s390x.log" 2> "$L/$b.s390x.err"; es=$?
  n=$(grep -c '^file ' "$L/$b.s390x.log")
  acc=$(grep -c '^own_verify 1' "$L/$b.s390x.log")
  dis=$(grep -c DISAGREE "$L/$b.x86_64.err" "$L/$b.s390x.err" | awk -F: '{s+=$2} END {print s}')
  if cmp -s "$L/$b.x86_64.log" "$L/$b.s390x.log"; then same=identical; else same=DIFFERENT; fi
  echo "$b: files=$n exit x86_64=$ex s390x=$es own_accepts=$acc disagreements=$dis logs $same"
done
