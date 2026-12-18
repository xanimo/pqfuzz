// ShrincsKeyGen and ShrincsSignStateless against the lines shrincs_sign_gen.py writes from the reference.
// A key line must give the same sk and pk from its seed. A sign line must give the same signature, or
// a refusal where the reference refused ('-'), and the signature must pass ShrincsVerify.
#include "crypto/shrincs.h"

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

typedef std::vector<unsigned char> Bytes;
static Bytes Unhex(const std::string& h)
{
    Bytes b;
    if (h == "-") return b;
    for (size_t i = 0; i + 1 < h.size(); i += 2) b.push_back((unsigned char)std::stoi(h.substr(i, 2), nullptr, 16));
    return b;
}

int main(int argc, char** argv)
{
    unsigned long keys = 0, signs = 0, refused = 0, bad = 0;
    for (int a = 1; a < argc; a++) {
        std::ifstream in(argv[a]);
        std::string kind;
        while (in >> kind) {
            if (kind == "key") {
                std::string seed, sk, pk;
                in >> seed >> sk >> pk;
                unsigned char mypk[SHRINCS_PUBLICKEY_BYTES], mysk[SHRINCS_SECRETKEY_BYTES];
                ShrincsKeyGen(Unhex(seed).data(), mypk, mysk);
                keys++;
                if (Bytes(mysk, mysk + sizeof(mysk)) != Unhex(sk) || Bytes(mypk, mypk + sizeof(mypk)) != Unhex(pk)) {
                    if (bad++ < 10) std::printf("KEY DIFFERS seed=%s\n", seed.c_str());
                }
            } else if (kind == "sign") {
                std::string sk, msg, ctx, opt, sig;
                in >> sk >> msg >> ctx >> opt >> sig;
                Bytes K = Unhex(sk), M = Unhex(msg), C = Unhex(ctx), O = Unhex(opt), want = Unhex(sig);
                Bytes got(SHRINCS_STATELESS_SIG_BYTES);
                // ShrincsSignStateless returns whether the signature leads to the key's sl_root, false for a refused key
                const bool ok = ShrincsSignStateless(K.data(), M.data(), M.size(), C.data(), C.size(), O.empty() ? nullptr : O.data(), got.data());
                signs++;
                if (want.empty()) {
                    refused++;
                    if (ok && bad++ < 10) std::printf("SIGNED WHERE THE REFERENCE REFUSED sk=%s ctxlen=%zu\n", sk.c_str(), C.size());
                    continue;
                }
                Bytes pk(K.begin() + 32, K.begin() + 64);
                pk.insert(pk.end(), K.begin() + 66, K.end());
                const bool verifies = ShrincsVerify(pk.data(), pk.size(), M.data(), M.size(), C.data(), C.size(), got.data(), got.size());
                if (!ok || got != want || !verifies) {
                    if (bad++ < 10) std::printf("SIGNATURE DIFFERS ok=%d same=%d verifies=%d sk=%s\n", ok, got == want, verifies, sk.c_str());
                }
            }
        }
    }
    std::printf("keys %lu, stateless signatures %lu (refused by both %lu), differences %lu\n", keys, signs - refused, refused, bad);
    return bad != 0;
}
