# Writes a copy of slhdsa_sha2_128s.cpp without the two std::vector wrappers
# (SLHDSASHA2128sSign and SLHDSASHA2128sVerify), which ESBMC's C++ library model cannot
# parse (no range insert). Every other line is kept as it is.
# usage: strip_wrappers.py <in> <out>
import re, sys
s = open(sys.argv[1]).read()
for name in ("bool SLHDSASHA2128sSign(", "bool SLHDSASHA2128sVerify("):
    i = s.index(name)
    j = s.index("\n}\n", i) + 3
    s = s[:i] + s[j:]
s = s.replace("#include <vector>\n", "")
open(sys.argv[2], "w").write(s)
