#!/bin/sh
# Builds the constant-time harness against the unmodified pqfuzz sources (or a source tree
# given as the third argument), at -O2 -g with gcc and clang.
# usage: build_ct.sh <pqfuzz dir> <out dir> [src dir]
set -eu
P=$1; O=$2; S=${3:-$1/src}; H=$(cd "$(dirname "$0")" && pwd)
OWN="-DHAVE_CONFIG_H -I$P/cfg -I$P/cfg/config -I$S"
SRCS="mldsa44 mldsa87 shake slhdsa_sha2_128s sha256 hmac_sha256 falcon512 falcon512_fft falcon512_fpr falcon512_ntru"
mkdir -p "$O"
for cc in gcc clang; do
  [ $cc = gcc ] && CXX=g++ || CXX=clang++
  objs=""
  for f in $SRCS; do
    $CXX -O2 -g $OWN -c "$S/crypto/$f.cpp" -o "$O/${f}_$cc.o"
    objs="$objs $O/${f}_$cc.o"
  done
  $CXX -O2 -g -I"$S" "$H/ct.cpp" $objs -o "$O/ct_$cc"
done
