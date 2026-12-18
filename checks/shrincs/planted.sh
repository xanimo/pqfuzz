#!/bin/bash
# Each planted patch, applied to a copy of src/crypto/shrincs.cpp: the runners built plain and with
# ASan+UBSan, cases.txt replayed, and the signing lines compared. Prints the kinds of case that
# disagree with the reference, the first sanitizer report, and the signer's line.
#
#   DOGECOIN=~/dogecoin ./planted.sh shrincs-*.patch
#
# DOGECOIN is a configured tree at 96527b1685 (src/config/bitcoin-config.h present). The runner and
# signer sources, cases.txt and sign.txt are taken from the current directory; CASES and SIGN
# override the last two.
set -u
S=${DOGECOIN:?set DOGECOIN to the tree}/src
CF="-DHAVE_CONFIG_H -I$S -I$S/config"
CASES=${CASES:-cases.txt}
SIGN=${SIGN:-sign.txt}
SAN="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined"
mkdir -p obj
for f in sha256 hmac_sha256; do
  [ -f obj/$f.o ] || clang++ -O2 -std=c++17 $CF -c $S/crypto/$f.cpp -o obj/$f.o
  [ -f obj/$f.san.o ] || clang++ $SAN -std=c++17 $CF -c $S/crypto/$f.cpp -o obj/$f.san.o
done
for p in "$@"; do
  name=$(basename $p .patch)
  rm -rf mut && mkdir -p mut/src/crypto && cp $S/crypto/shrincs.cpp $S/crypto/shrincs.h mut/src/crypto/
  ap=$(realpath "$p")
  (cd mut && patch -s -p1 < "$ap") || { echo "$name: does not apply"; continue; }
  I="-Imut/src $CF"
  clang++ -O2 -std=c++17 $I -o mut/run shrincs_run.cpp mut/src/crypto/shrincs.cpp obj/sha256.o obj/hmac_sha256.o
  clang++ -O2 -std=c++17 $I -o mut/sign shrincs_sign_run.cpp mut/src/crypto/shrincs.cpp obj/sha256.o obj/hmac_sha256.o
  clang++ $SAN -std=c++17 $I -o mut/run_san shrincs_run.cpp mut/src/crypto/shrincs.cpp obj/sha256.san.o obj/hmac_sha256.san.o
  plain=$(timeout 600 ./mut/run $CASES 2>&1); rc=$?
  kinds=$(echo "$plain" | awk '/agree$/ { split($2, a, "/"); if (a[1] != a[2]) printf "%s %d/%d, ", $1, a[2]-a[1], a[2] }')
  [ $rc -gt 1 ] && kinds="runner died rc=$rc, $kinds"
  san=$(ASAN_OPTIONS=detect_leaks=0 timeout 600 ./mut/run_san $CASES 2>&1 | grep -m1 -E 'ERROR: AddressSanitizer|runtime error' | sed -E 's/^==[0-9]+==//')
  sign=$(./mut/sign $SIGN | tail -1)
  echo "$name"
  echo "  disagree: ${kinds:-none}"
  echo "  sanitizer: ${san:-none}"
  echo "  signer: $sign"
done
