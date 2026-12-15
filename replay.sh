#!/bin/sh
# usage: replay.sh <cc> <c++> [flags]. Builds each harness with driver.cpp in place of
# libFuzzer and replays its corpus, then runs the vectors. For a second compiler or -m32.
set -e
cd "$(dirname "$0")"
CC=$1; CXX=$2; shift 2
F="-O2 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined $*"
O=replay-build; rm -rf "$O"; mkdir -p "$O"
I="-Isrc -DHAVE_CONFIG_H -Icfg -Icfg/config"
P=ref/pqclean/crypto_sign/falcon-512/clean
for s in 44 87; do
  $CC $F -std=c99 -DMLD_CONFIG_PARAMETER_SET=$s -Iref/mldsa-native/mldsa -c ref/mldsa-native/mldsa/mldsa_native.c -o $O/ref$s.o
  for h in verify diff; do
    $CXX $F $I -DSET=$s mldsa_$h.cpp driver.cpp src/crypto/mldsa$s.cpp src/crypto/shake.cpp $O/ref$s.o -o $O/mldsa${s}_$h
  done
  $CXX $F $I -DSET=$s wyche.cpp src/crypto/mldsa$s.cpp src/crypto/shake.cpp -o $O/wyche$s
done
for c in $P/*.c ref/pqclean/common/fips202.c; do $CC $F -std=c99 -Iref/pqclean/common -c $c -o $O/pq_$(basename $c .c).o; done
for c in slh_dsa slh_sha2 sha2_256 sha2_512 slh_shake sha3_api sha3_f1600; do $CC $F -std=c99 -Iref/slhdsa-c -c ref/slhdsa-c/$c.c -o $O/sl_$c.o; done
FAL="src/crypto/falcon512.cpp src/crypto/falcon512_fft.cpp src/crypto/falcon512_fpr.cpp src/crypto/falcon512_ntru.cpp src/crypto/shake.cpp"
SLH="src/crypto/slhdsa_sha2_128s.cpp src/crypto/sha256.cpp src/crypto/hmac_sha256.cpp"
for h in verify diff; do
  $CXX $F $I falcon_$h.cpp driver.cpp $FAL $O/pq_*.o -o $O/falcon_$h
  $CXX $F $I -Iref/slhdsa-c slhdsa_$h.cpp driver.cpp $SLH $O/sl_*.o -o $O/slhdsa_$h
done
$CXX $F $I kat.cpp $FAL $SLH -o $O/kat
for j in "mldsa44_verify verify44" "mldsa87_verify verify87" "mldsa44_diff diff44" "mldsa87_diff diff87" "falcon_verify falcon" "slhdsa_verify slhdsa" "falcon_diff falcon_diff" "slhdsa_diff slhdsa_diff"; do
  set -- $j; printf '%-16s ' $1; $O/$1 corpus/$2
done
for s in 44 87; do python3 wyche.py ref/wycheproof/mldsa_${s}_verify_test.json | $O/wyche$s | tail -1; done
python3 kat.py vectors/*.json | $O/kat
