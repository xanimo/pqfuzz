// Runs the Falcon-512 round 3 known answers and the SLH-DSA-SHA2-128s ACVP
// vectors through the in-house code. stdin: lines written by kat.py.
#include <stdint.h>
#include <string.h>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include "crypto/falcon512.h"
#include "crypto/slhdsa_sha2_128s.h"
typedef std::vector<uint8_t> B;
static B unhex(const std::string& s)
{
    B v; if (s == "-") return v;
    for (size_t i = 0; i + 1 < s.size(); i += 2) v.push_back((uint8_t)std::stoi(s.substr(i, 2), 0, 16));
    return v;
}
int main()
{
    std::string line; int pass[4] = {0, 0, 0, 0}, fail = 0;
    while (std::getline(std::cin, line)) {
        std::istringstream is(line); std::string k; is >> k;
        bool ok = false; int which = 0;
        if (k == "fv") {
            std::string pk, msg, sig; int expect; is >> pk >> msg >> sig >> expect;
            B p = unhex(pk), m = unhex(msg), s = unhex(sig);
            ok = Falcon512Verify(p.data(), p.size(), m.data(), m.size(), s.data(), s.size()) == (expect == 1);
            which = 0;
        } else if (k == "sk") {
            std::string seed, sk, pk; is >> seed >> sk >> pk;
            B sd = unhex(seed), wsk = unhex(sk), wpk = unhex(pk); uint8_t gpk[32], gsk[64];
            SLHDSASHA2128sKeyGen(sd.data(), gpk, gsk);
            ok = sd.size() == 48 && wsk.size() == 64 && wpk.size() == 32 && !memcmp(gpk, wpk.data(), 32) && !memcmp(gsk, wsk.data(), 64);
            which = 1;
        } else if (k == "sv") {
            std::string iface, pk, msg, ctx, sig; int expect; is >> iface >> pk >> msg >> ctx >> sig >> expect;
            B p = unhex(pk), m = unhex(msg), c = unhex(ctx), s = unhex(sig);
            bool r = iface == "external" ? SLHDSASHA2128sVerify(p.data(), p.size(), m.data(), m.size(), c.data(), c.size(), s.data(), s.size())
                                         : SLHDSASHA2128sVerifyInternal(p.data(), p.size(), m.data(), m.size(), s.data(), s.size());
            ok = r == (expect == 1);
            which = 2;
        } else if (k == "sg") {
            std::string iface, sk, msg, ctx, rnd, sig; is >> iface >> sk >> msg >> ctx >> rnd >> sig;
            B s = unhex(sk), m = unhex(msg), c = unhex(ctx), a = unhex(rnd), want = unhex(sig); B got(7856);
            const uint8_t* ar = a.empty() ? NULL : a.data();
            if (iface == "external") SLHDSASHA2128sSign(s.data(), m.data(), m.size(), c.data(), c.size(), ar, got.data());
            else SLHDSASHA2128sSignInternal(s.data(), m.data(), m.size(), ar, got.data());
            ok = got == want;
            which = 3;
        } else continue;
        if (ok) pass[which]++; else { fail++; std::cout << "FAIL " << line.substr(0, 60) << "\n"; }
    }
    std::cout << "falcon verify " << pass[0] << ", slh-dsa keygen " << pass[1] << ", slh-dsa sigver " << pass[2]
              << ", slh-dsa siggen " << pass[3] << " passed, " << fail << " failed\n";
    return fail != 0;
}
