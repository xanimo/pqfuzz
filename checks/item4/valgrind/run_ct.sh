#!/bin/bash
# Runs the ctgrind-style check for every target and compiler and summarises each memcheck
# report by kind and by source location of the innermost frame inside pqfuzz code.
# usage: run_ct.sh <out dir> <iterations> [tag]
set -u
O=$1; IT=$2; TAG=${3:-raw}
mkdir -p "$O/logs"
for cc in gcc clang; do
  for t in mldsa44 mldsa87 slhdsa falcon-sign falcon-keygen; do
    L=$O/logs/$TAG.$t.$cc.log
    valgrind --tool=memcheck --error-limit=no --num-callers=40 --track-origins=no \
      --exit-on-first-error=no "$O/ct_$cc" $t $IT > "$L.stdout" 2> "$L"
    n=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors from \([0-9]*\) contexts.*/\1 \2/p' "$L")
    echo "== $t $cc: errors/contexts = $n, program says: $(cat "$L.stdout" | tr '\n' ' ')"
    python3 - "$L" <<'EOF'
import re, sys, collections
txt = open(sys.argv[1]).read()
blocks = re.split(r'\n==\d+== \n', txt)
c = collections.Counter()
for b in blocks:
    m = re.search(r'==\d+== (Conditional jump or move depends on uninitialised value\(s\)|Use of uninitialised value of size \d+|Syscall param .*)', b)
    if not m: continue
    kind = "branch" if m.group(1).startswith("Conditional") else ("address" if m.group(1).startswith("Use") else "syscall")
    frames = re.findall(r'(?:at|by) 0x[0-9A-F]+: (.*?) \((.*?)\)', b)
    loc = next((f"{fn} ({src})" for fn, src in frames if '.cpp' in src or '.h:' in src), frames[0] if frames else "?")
    c[(kind, loc)] += 1
for (k, loc), n in sorted(c.items(), key=lambda x: -x[1]):
    print(f"   {k:8s} x{n:<5d} {loc}")
EOF
  done
done
