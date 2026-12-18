// ShrincsVerify against the reference's verdicts in the lines shrincs_gen.py writes.
#include "crypto/shrincs.h"
#include <cstdio>
#include <fstream>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>
typedef std::vector<unsigned char> Bytes;
// A heap copy of exactly b.size() bytes, so AddressSanitizer sees a read past the end, which the
// spare capacity of a vector would hide. Null for an empty field, as a caller with nothing may pass.
static std::unique_ptr<unsigned char[]> Exact(const Bytes& b)
{
    if (b.empty()) return nullptr;
    std::unique_ptr<unsigned char[]> p(new unsigned char[b.size()]);
    memcpy(p.get(), b.data(), b.size());
    return p;
}
static Bytes Unhex(const std::string& h) { Bytes b; if (h == "-") return b; for (size_t i = 0; i + 1 < h.size(); i += 2) b.push_back((unsigned char)std::stoi(h.substr(i, 2), nullptr, 16)); return b; }
int main(int argc, char** argv)
{
    std::ifstream in(argc > 1 ? argv[1] : "cases.txt");
    std::string kind, pk, msg, sig; int want;
    std::map<std::string, std::pair<int, int> > t;
    int bad = 0;
    unsigned long line = 0;
    const unsigned char* ctx = (const unsigned char*)"dogecoin-checksigpq-v1";
    while (in >> kind >> pk >> msg >> sig >> want) {
        line++;
        Bytes P = Unhex(pk), M = Unhex(msg), S = Unhex(sig);
        auto p = Exact(P), m = Exact(M), s = Exact(S);
        bool got = ShrincsVerify(p.get(), P.size(), m.get(), M.size(), ctx, 22, s.get(), S.size());
        t[kind].first++;
        if (got == (bool)want) t[kind].second++;
        else if (bad++ < 10) std::printf("MISMATCH line %lu %s reference=%d branch=%d siglen=%zu indicator=%d pklen=%zu\n", line, kind.c_str(), want, got, S.size(), S.empty() ? -1 : S[0], P.size());
    }
    for (auto& k : t) std::printf("%-18s %d/%d agree\n", k.first.c_str(), k.second.second, k.second.first);
    std::printf("mismatches %d\n", bad);
    return bad != 0;
}
