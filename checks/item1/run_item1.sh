#!/bin/sh
# Item 1: big-endian replay. Builds every harness for x86_64 (ASan+UBSan) and s390x under
# qemu-user (UBSan; ASan cannot map its shadow under qemu-s390x), replays corpus/, runs the
# Wycheproof ML-DSA vectors on both, and runs the negative control (SHAKE lanes copied in
# host byte order, which is wrong on big-endian).
# usage: run_item1.sh <pqfuzz checkout> <work dir>
set -u
P=$1; W=$2; H=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$W"
"$H/build.sh" native "$P" "$W/out_x86" > "$W/build_x86.log" 2>&1 || { echo "x86 build failed"; exit 1; }
SAN=-fsanitize=undefined "$H/build.sh" s390x "$P" "$W/out_s390x_ubsan" > "$W/build_s390x.log" 2>&1 || { echo "s390x build failed"; exit 1; }
file "$W/out_s390x_ubsan/verify44" | cut -d, -f1-2

echo "== corpus replay"
"$H/replay_all.sh" "$P" "$W/out_x86" "$W/out_s390x_ubsan" "$W/replay_logs"

echo "== wycheproof"
for s in 44 87; do
  python3 "$P/wyche.py" "$P/ref/wycheproof/mldsa_${s}_verify_test.json" > "$W/wyche$s.in"
  "$W/out_x86/wyche$s" < "$W/wyche$s.in" > "$W/replay_logs/wyche$s.x86_64.log" 2>&1; ex=$?
  qemu-s390x -L /usr/s390x-linux-gnu "$W/out_s390x_ubsan/wyche$s" < "$W/wyche$s.in" > "$W/replay_logs/wyche$s.s390x.log" 2>&1; es=$?
  echo "wyche$s: x86_64 exit=$ex: $(tail -1 "$W/replay_logs/wyche$s.x86_64.log")"
  echo "wyche$s: s390x  exit=$es: $(tail -1 "$W/replay_logs/wyche$s.s390x.log")"
  cmp -s "$W/replay_logs/wyche$s.x86_64.log" "$W/replay_logs/wyche$s.s390x.log" && echo "wyche$s: outputs identical" || echo "wyche$s: outputs DIFFERENT"
done

echo "== negative control: s390x build of verify44 with SHAKE lanes copied in host order"
N=$W/neg; mkdir -p "$N"
cp -r "$W/out_s390x_ubsan/cfg" "$N/"
s390x-linux-gnu-g++ -g -O2 -fsanitize=undefined -DHAVE_CONFIG_H -I"$N/cfg" -I"$N/cfg/config" -I"$P/src" \
  -c "$H/../neg/shake_memcpy.cpp" -o "$N/own_shake.o"
s390x-linux-gnu-g++ -g -O2 -fsanitize=undefined -DSET=44 -I"$P/src" "$P/mldsa_verify.cpp" "$H/replay_main.cpp" \
  -x c++ "$H/verdicts.cpp" -x none -DW_MLDSA "$W/out_s390x_ubsan/obj/own_mldsa44.o" "$N/own_shake.o" \
  "$W/out_s390x_ubsan/obj/ref_mldsa44.o" -Wl,--wrap=_Z13MLDSA44VerifyPKhmS0_mS0_mS0_m \
  -Wl,--wrap=PQCP_MLDSA_NATIVE_MLDSA44_verify -o "$N/verify44"
qemu-s390x -L /usr/s390x-linux-gnu "$N/verify44" $(ls "$P/corpus/verify44" | sort | sed "s|^|$P/corpus/verify44/|") > "$N/verify44.log" 2> "$N/verify44.err"
echo "negative control exit=$? $(grep -m1 DISAGREE "$N/verify44.err")"
