# Writes a copy of src/crypto in which every intended leak is declassified with a memcheck
# client request, in the way mldsa-native uses MLD_CT_TESTING_DECLASSIFY. Each edit replaces
# one exact source fragment that must occur the stated number of times (once unless noted). Nothing else changes, so memcheck
# reports that survive in the copy are secret-dependent branches or addresses that are not on
# this list. The copy is used for classification only; item 4's raw runs use the originals.
# usage: declassify.py <pqfuzz src dir> <out src dir>
import os, shutil, sys

src, out = sys.argv[1], sys.argv[2]
if os.path.exists(out):
    shutil.rmtree(out)
shutil.copytree(src, out)
HDR = '#include <valgrind/memcheck.h>\n#define CT_PUBLIC(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))\n'

# (file, old, new, reason)
EDITS = [
    # ML-DSA, the same points as mldsa-native's sign.c
    ("mldsa_impl.h", "        hc.Squeeze(sig, CTILDE);\n",
     "        hc.Squeeze(sig, CTILDE);\n        CT_PUBLIC(sig, CTILDE);\n",
     "c~ is a random-oracle output, public for rejected iterations too (FIPS 204 / Round 3 spec 5.5)"),
    ("mldsa_impl.h", "            reject |= Exceeds(st.z[r], GAMMA1 - BETA);\n        }\n        if (reject) continue;\n",
     "            reject |= Exceeds(st.z[r], GAMMA1 - BETA);\n        }\n        CT_PUBLIC(&reject, sizeof reject);\n        if (reject) continue;\n",
     "outcome of the z norm check"),
    ("mldsa_impl.h", "            wipe(low, 0, sizeof(low));\n        }\n        if (reject) continue;\n",
     "            wipe(low, 0, sizeof(low));\n        }\n        CT_PUBLIC(&reject, sizeof reject);\n        if (reject) continue;\n",
     "outcome of the r0 norm check"),
    ("mldsa_impl.h", "        if (reject || ones > OMEGA) continue;\n        break;\n    }\n",
     "        CT_PUBLIC(&reject, sizeof reject);\n        CT_PUBLIC(&ones, sizeof ones);\n        if (reject || ones > OMEGA) continue;\n        break;\n    }\n    CT_PUBLIC(hint, sizeof hint);\n",
     "outcome of the ct0 and hint-weight checks; after acceptance h is part of the signature"),
    # SLH-DSA
    ("slhdsa_sha2_128s.cpp", "    memcpy(sig, mac, N);\n    wipe(mac, 0, sizeof(mac));\n",
     "    memcpy(sig, mac, N);\n    CT_PUBLIC(sig, N);\n    wipe(mac, 0, sizeof(mac));\n",
     "R is the first n bytes of the signature; the tree and leaf indices follow from it"),
    ("slhdsa_sha2_128s.cpp", "        XmssSign(ht + j * XMSS_BYTES, node, idxLeaf, skSeed, hash, layer);\n",
     "        CT_PUBLIC(node, N);\n        XmssSign(ht + j * XMSS_BYTES, node, idxLeaf, skSeed, hash, layer);\n",
     "the message WOTS signs at layer j is recomputed by the verifier from the signature"),
    # Falcon signing
    ("falcon512.cpp", "    DecodeSmall(s.F, key, 8, bad);\n    if (bad) return false;\n    if (!SolveG(s.G, s.f, s.g, s.F)) return false;\n",
     "    DecodeSmall(s.F, key, 8, bad);\n    CT_PUBLIC(&bad, sizeof bad);\n    if (bad) return false;\n    bool okG = SolveG(s.G, s.f, s.g, s.F);\n    CT_PUBLIC(&okG, sizeof okG);\n    if (!okG) return false;\n",
     "secret-key format checks; constant for a well-formed key"),
    ("falcon512.cpp", "        w = p.U8() - ((uint32_t)(z >> i) & 0xff);\n    } while (!w && i > 0);\n    return (w >> 31) != 0;\n",
     "        w = p.U8() - ((uint32_t)(z >> i) & 0xff);\n        CT_PUBLIC(&w, sizeof w);\n    } while (!w && i > 0);\n    return (w >> 31) != 0;\n",
     "BerExp byte-compare loop and result; same as the Falcon reference sampler"),
    ("falcon512.cpp", "        const bool fShort = ((high >> 31) == 0) & (norm <= BOUND);\n        if (fShort) break;\n    }\n",
     "        bool fShort = ((high >> 31) == 0) & (norm <= BOUND);\n        CT_PUBLIC(&fShort, sizeof fShort);\n        if (fShort) break;\n    }\n    CT_PUBLIC(s.s2, sizeof s.s2);\n",
     "signature norm bound; after acceptance s2 is the signature"),
    # Falcon key generation
    ("falcon512.cpp", "        do {\n            v = SmallGauss(rng);\n        } while (v < -127 || v > 127 || (i == N - 1 && ((parity ^ (unsigned int)v) & 1) == 0));\n",
     "        bool again;\n        do {\n            v = SmallGauss(rng);\n            again = v < -127 || v > 127 || (i == N - 1 && ((parity ^ (unsigned int)v) & 1) == 0);\n            CT_PUBLIC(&again, sizeof again);\n        } while (again);\n",
     "redraw of a coefficient out of range or of the wrong parity; same as the Falcon reference"),
    ("falcon512.cpp", "        if (wide | (norm >= 16823)) continue;\n",
     "        uint32_t rej1 = wide | (norm >= 16823);\n        CT_PUBLIC(&rej1, sizeof rej1);\n        if (rej1) continue;\n",
     "rejection of (f, g): size and norm"),
    ("falcon512.cpp", "        if (!FprLt(bnorm, BNORM_MAX)) continue;\n",
     "        int rej2 = !FprLt(bnorm, BNORM_MAX);\n        CT_PUBLIC(&rej2, sizeof rej2);\n        if (rej2) continue;\n",
     "rejection of (f, g): Gram-Schmidt norm"),
    ("falcon512.cpp", "        if (zero) continue;\n",
     "        CT_PUBLIC(&zero, sizeof zero);\n        if (zero) continue;\n",
     "rejection of (f, g): f not invertible mod q"),
    ("falcon512_ntru.cpp", "        bad |= Narrow(gd[d + 1].data(), next, w.data(), wide, n / 2, d + 1 == LOGN);\n        if (bad) return false;\n",
     "        bad |= Narrow(gd[d + 1].data(), next, w.data(), wide, n / 2, d + 1 == LOGN);\n        CT_PUBLIC(&bad, sizeof bad);\n        if (bad) return false;\n",
     "NTRU solve failure (field norms out of range): (f, g) is rejected"),
    ("falcon512_ntru.cpp", "    if (!Bezout(Gd.data(), Fd.data(), fd[LOGN].data(), gd[LOGN].data(), deep)) return false;\n    if (MulSmall(Fd.data(), deep, Q) | MulSmall(Gd.data(), deep, Q)) return false;\n",
     "    bool okB = Bezout(Gd.data(), Fd.data(), fd[LOGN].data(), gd[LOGN].data(), deep);\n    CT_PUBLIC(&okB, sizeof okB);\n    if (!okB) return false;\n    Limb carry = MulSmall(Fd.data(), deep, Q) | MulSmall(Gd.data(), deep, Q);\n    CT_PUBLIC(&carry, sizeof carry);\n    if (carry) return false;\n",
     "NTRU solve failure at depth 9: (f, g) is rejected"),
    ("falcon512_ntru.cpp", "        bad |= Narrow(Gt.data(), llen, w.data(), wide, n, false);\n        if (bad) return false;\n",
     "        bad |= Narrow(Gt.data(), llen, w.data(), wide, n, false);\n        CT_PUBLIC(&bad, sizeof bad);\n        if (bad) return false;\n",
     "NTRU solve failure (lift out of range), in Intermediate and in DepthOne: (f, g) is rejected", 2),
    ("falcon512_ntru.cpp", "            k[i] = (int32_t)FprRint(xv);\n        }\n        if (bad) return false;\n",
     "            k[i] = (int32_t)FprRint(xv);\n        }\n        CT_PUBLIC(&bad, sizeof bad);\n        if (bad) return false;\n",
     "NTRU solve failure (reduction factor out of range): (f, g) is rejected"),
    ("falcon512_ntru.cpp", "    if (bad) return false;\n    FalconFFT(rt5.data(), logn);\n",
     "    CT_PUBLIC(&bad, sizeof bad);\n    if (bad) return false;\n    FalconFFT(rt5.data(), logn);\n",
     "NTRU solve failure at depth 1: (f, g) is rejected"),
    ("falcon512.cpp", "    do {\n        DrawFG(rng, t.f, t.g, t.h);\n    } while (!Falcon512SolveNTRU(t.F, t.G, t.f, t.g));\n",
     "    bool solved;\n    do {\n        DrawFG(rng, t.f, t.g, t.h);\n        solved = Falcon512SolveNTRU(t.F, t.G, t.f, t.g);\n        CT_PUBLIC(&solved, sizeof solved);\n    } while (!solved);\n",
     "NTRU solve outcome: (f, g) is rejected"),
]

done = {}
for e in EDITS:
    f, old, new, why = e[:4]
    want = e[4] if len(e) > 4 else 1
    p = os.path.join(out, "crypto", f)
    s = open(p).read()
    if s.count(old) != want:
        sys.exit(f"{f}: fragment occurs {s.count(old)} times: {old!r}")
    s = s.replace(old, new)
    if f not in done:
        # after the first include line of the file
        i = s.index("#include")
        j = s.index("\n", i) + 1
        s = s[:j] + HDR + s[j:]
        done[f] = True
    open(p, "w").write(s)
for e in EDITS:
    print(f"{e[0]}: {e[3]}")
