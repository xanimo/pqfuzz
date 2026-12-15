# Turns the vector files of xanimo/dogecoin src/test/data into one case per line for kat.cpp.
import json, sys
h = lambda s: s if s else "-"
for path in sys.argv[1:]:
    for e in json.load(open(path)):
        if len(e) == 6 and isinstance(e[0], int):
            # falcon round 3 kat: sm is siglen, nonce, msg, 0x29, body
            pk, msg, sm = e[2], e[4], bytes.fromhex(e[5])
            n = (sm[0] << 8) | sm[1]
            sig = b"\x39" + sm[2:42] + sm[len(sm) - (n - 1):]
            print("fv", pk, h(msg), sig.hex(), 1)
            print("fv", pk, h(msg), (sig + bytes(666 - len(sig))).hex(), 1)
        elif len(e) > 1 and e[0] == "keygen":
            print("sk", e[1] + e[2] + e[3], e[4], e[5])
        elif len(e) > 1 and e[0] == "sigver":
            print("sv", e[1], e[2], h(e[3]), h(e[4]), e[5], 1 if e[6] else 0)
        elif len(e) > 1 and e[0] == "siggen":
            print("sg", e[1], e[2], h(e[3]), h(e[4]), h(e[5]), e[6])
