#!/bin/sh
# Fetches the reference implementations and the Wycheproof vectors at the pinned commits into ref/.
set -e
cd "$(dirname "$0")"; mkdir -p ref/wycheproof
get() { # dir url commit
  [ -d "ref/$1/.git" ] || git clone -q --filter=blob:none --no-checkout "$2" "ref/$1"
  git -C "ref/$1" checkout -q "$3"
}
get mldsa-native https://github.com/pq-code-package/mldsa-native dc29c507bb0d9bae4e6c64b8095dc0518f5c58d2
get pqclean https://github.com/PQClean/PQClean 0586a824fc0d49df0b6b6e9179d8d15d06d0974f
get slhdsa-c https://github.com/pq-code-package/slhdsa-c 4d41884ab277ad7511fdc54123744a565b79b9a1
W=https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1
for s in 44 87; do
  curl -fsSL "$W/mldsa_${s}_verify_test.json" -o "ref/wycheproof/mldsa_${s}_verify_test.json"
done
