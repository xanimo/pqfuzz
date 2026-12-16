#!/bin/sh
# Builds the item-2 targets: static x86-64 binaries that call the in-house verifiers on a fixed
# valid tuple. Library objects are compiled from the unmodified pqfuzz sources at -O2 with gcc
# and clang. The mutant builds compile a copy of src/crypto in which the bound of the final
# comparison loop is reduced by one (negative control).
# usage: build_cmp.sh <pqfuzz dir> <config dir>
set -eu
P=$1; CFG=$2; H=$(cd "$(dirname "$0")" && pwd)
OWN="-DHAVE_CONFIG_H -I$CFG -I$CFG/config"
M=$H/mut/src; rm -rf "$H/mut"; mkdir -p "$M"; cp -r "$P/src/crypto" "$M/"
sed -i 's/for (size_t i = 0; i < CTILDE; i++)$/for (size_t i = 0; i < CTILDE - 1; i++)/' "$M/crypto/mldsa_impl.h"
sed -i 's/for (unsigned int i = 0; i < N; i++)$/for (unsigned int i = 0; i < N - 1; i++)/' "$M/crypto/slhdsa_sha2_128s.cpp"
# each sed must have changed exactly the line of the final comparison
diff "$P/src/crypto/mldsa_impl.h" "$M/crypto/mldsa_impl.h" | grep -c '^>' | grep -qx 1
diff "$P/src/crypto/slhdsa_sha2_128s.cpp" "$M/crypto/slhdsa_sha2_128s.cpp" | grep -c '^>' | grep -qx 1
cd "$H"
# the fixed valid tuples (pk, msg, sig), made by the in-house KeyGen and Sign with real hashes
g++ -O2 $OWN -I"$P/src" gen.cpp "$P/src/crypto/mldsa44.cpp" "$P/src/crypto/mldsa87.cpp" "$P/src/crypto/shake.cpp" \
  "$P/src/crypto/slhdsa_sha2_128s.cpp" "$P/src/crypto/sha256.cpp" "$P/src/crypto/hmac_sha256.cpp" -o gen
./gen
for cc in gcc clang; do
  [ $cc = gcc ] && CXX=g++ || CXX=clang++
  $cc -O2 -fno-builtin -c memfns.c -o memfns_$cc.o
  for v in orig mut; do
    [ $v = orig ] && S=$P/src || S=$M
    for s in 44 87; do
      $CXX -O2 $OWN -I"$S" -c "$S/crypto/mldsa$s.cpp" -o mldsa${s}_${cc}_$v.o
    done
    $CXX -O2 $OWN -I"$S" -c "$S/crypto/slhdsa_sha2_128s.cpp" -o slh_${cc}_$v.o
  done
  $CXX -O2 $OWN -I"$P/src" -c "$P/src/crypto/shake.cpp" -o shake_$cc.o
  $CXX -O2 $OWN -I"$P/src" -c "$P/src/crypto/sha256.cpp" -o sha256_$cc.o
  $CXX -O2 $OWN -I"$P/src" -c "$P/src/crypto/hmac_sha256.cpp" -o hmac_$cc.o
  for v in orig mut; do
    for s in 44 87; do
      $CXX -O1 -fno-builtin -static -DSET=$s -I"$P/src" h_mldsa.cpp mldsa${s}_${cc}_$v.o shake_$cc.o memfns_$cc.o -o t${s}_${cc}_$v
    done
    $CXX -O1 -fno-builtin -static -I"$P/src" h_slh.cpp slh_${cc}_$v.o sha256_$cc.o hmac_$cc.o memfns_$cc.o -o tslh_${cc}_$v
  done
done
# with the real hash functions every original binary accepts its tuple (exit 1)
for t in t44_gcc_orig t87_gcc_orig tslh_gcc_orig t44_clang_orig t87_clang_orig tslh_clang_orig; do
  set +e; ./$t; r=$?; set -e; echo "$t native exit $r"; [ $r = 1 ]
done
