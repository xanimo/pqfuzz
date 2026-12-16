#!/bin/bash
# Prints the ESBMC loop number of the loop at <file-suffix>:<line> for the given ESBMC args.
# usage: loopid.sh <line> <function> <esbmc args...>
L=$1; F=$2; shift 2
P=${PQFUZZ:-/work/pqfuzz}; E=${ESBMC:-esbmc}
eval $E -DHAVE_CONFIG_H -I$P/cfg -I$P/cfg/config -I$P/src --std c++17 --show-loops "$@" 2>&1 \
  | grep -B1 -E "line $L column [0-9]+ function $F\$" | sed -n 's/^goto-loop Loop \([0-9]*\) .*/\1/p' | head -1
