#!/bin/sh
# Builds the six harnesses and the two wycheproof drivers with a plain replay driver.
# usage: build.sh <native|s390x> <pqfuzz checkout> <outdir> [extra flags]
# ASan cannot map its shadow under qemu-user on s390x, so the s390x build uses SAN=-fsanitize=undefined.
set -e
ARCH=$1; P=$(cd "$2" && pwd); O=$3; X=$4; HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$O/cfg/config" "$O/obj"
cp "$P/cfg/config/bitcoin-config.h" "$O/cfg/config/"
if [ "$ARCH" = s390x ]; then
  CC=s390x-linux-gnu-gcc; CXX=s390x-linux-gnu-g++
  # what Core's configure records on a big-endian host
  echo '#define WORDS_BIGENDIAN 1' >> "$O/cfg/config/bitcoin-config.h"
else
  CC=gcc; CXX=g++
fi
SAN=${SAN:--fsanitize=address,undefined}
F="-g -O2 $SAN -fno-sanitize-recover=undefined $X"
OWN="-DHAVE_CONFIG_H -I$O/cfg -I$O/cfg/config -I$P/src"
o() { echo "$O/obj/$1.o"; }
for s in mldsa44 mldsa87 shake falcon512 falcon512_fft falcon512_fpr falcon512_ntru slhdsa_sha2_128s sha256 hmac_sha256; do
  $CXX $F $OWN -c "$P/src/crypto/$s.cpp" -o $(o own_$s)
done
for s in 44 87; do
  $CC $F -std=c99 -DMLD_CONFIG_PARAMETER_SET=$s -I"$P/ref/mldsa-native/mldsa" -c "$P/ref/mldsa-native/mldsa/mldsa_native.c" -o $(o ref_mldsa$s)
done
for s in codec common fft fpr keygen pqclean rng sign vrfy; do
  $CC $F -std=c99 -I"$P/ref/pqclean/common" -c "$P/ref/pqclean/crypto_sign/falcon-512/clean/$s.c" -o $(o pqcf_$s)
done
$CC $F -std=c99 -I"$P/ref/pqclean/common" -c "$P/ref/pqclean/common/fips202.c" -o $(o pqc_fips202)
for s in slh_dsa slh_sha2 sha2_256 sha2_512 slh_shake sha3_api sha3_f1600; do
  $CC $F -std=c99 -I"$P/ref/slhdsa-c" -c "$P/ref/slhdsa-c/$s.c" -o $(o slhc_$s)
done
W() { for s in "$@"; do printf ' -Wl,--wrap=%s' $s; done; }
for s in 44 87; do
  V="_Z13MLDSA${s}VerifyPKhmS0_mS0_mS0_m PQCP_MLDSA_NATIVE_MLDSA${s}_verify"
  S="_Z13MLDSA${s}KeyGenPKhPhS1_ _Z11MLDSA${s}SignPKhS0_mS0_mS0_Ph PQCP_MLDSA_NATIVE_MLDSA${s}_keypair_internal PQCP_MLDSA_NATIVE_MLDSA${s}_signature_internal"
  $CXX $F -DSET=$s -I"$P/src" "$P/mldsa_verify.cpp" "$HERE/replay_main.cpp" -x c++ "$HERE/verdicts.cpp" -x none -DW_MLDSA \
    $(o own_mldsa$s) $(o own_shake) $(o ref_mldsa$s) $(W $V) -o "$O/verify$s"
  $CXX $F -DSET=$s -I"$P/src" "$P/mldsa_diff.cpp" "$HERE/replay_main.cpp" -x c++ "$HERE/verdicts.cpp" -x none -DW_MLDSA -DW_SIGN \
    $(o own_mldsa$s) $(o own_shake) $(o ref_mldsa$s) $(W $V $S) -o "$O/diff$s"
  $CXX $F -DSET=$s -I"$P/src" "$P/wyche.cpp" $(o own_mldsa$s) $(o own_shake) -o "$O/wyche$s"
done
$CXX $F -I"$P/src" "$P/falcon_verify.cpp" "$HERE/replay_main.cpp" -x c++ "$HERE/verdicts.cpp" -x none -DW_FALCON \
  $(for s in falcon512 falcon512_fft falcon512_fpr falcon512_ntru shake; do o own_$s; done) \
  $(for s in codec common fft fpr keygen pqclean rng sign vrfy; do o pqcf_$s; done) $(o pqc_fips202) \
  $(W _Z15Falcon512VerifyPKhmS0_mS0_m PQCLEAN_FALCON512_CLEAN_crypto_sign_verify) -o "$O/falcon"
$CXX $F -I"$P/src" -I"$P/ref/slhdsa-c" "$P/slhdsa_verify.cpp" "$HERE/replay_main.cpp" -x c++ "$HERE/verdicts.cpp" -x none -DW_SLHDSA \
  $(for s in slhdsa_sha2_128s sha256 hmac_sha256; do o own_$s; done) \
  $(for s in slh_dsa slh_sha2 sha2_256 sha2_512 slh_shake sha3_api sha3_f1600; do o slhc_$s; done) \
  $(W _Z20SLHDSASHA2128sVerifyPKhmS0_mS0_mS0_m slh_verify) -o "$O/slhdsa"
echo built
