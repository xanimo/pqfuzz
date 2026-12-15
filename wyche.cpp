// Runs Wycheproof mldsa_*_verify vectors through the in-house verifier.
// stdin: one case per line "tcId pkhex ctxhex msghex sighex expect" with "-" for empty.
#include <stdint.h>
#include <stdio.h>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#ifndef SET
#define SET 44
#endif
#define CAT_(a,b,c) a##b##c
#define CAT(a,b,c) CAT_(a,b,c)
#define OWN(f) CAT(MLDSA, SET, f)
#if SET == 44
#include "crypto/mldsa44.h"
#else
#include "crypto/mldsa87.h"
#endif
static std::vector<uint8_t> unhex(const std::string& s)
{
    std::vector<uint8_t> v; if (s == "-") return v;
    for (size_t i = 0; i + 1 < s.size(); i += 2) v.push_back((uint8_t)std::stoi(s.substr(i, 2), 0, 16));
    return v;
}
int main()
{
    std::string line; int pass = 0, fail = 0;
    while (std::getline(std::cin, line)) {
        std::istringstream is(line); std::string id, pk, ctx, msg, sig; int expect;
        is >> id >> pk >> ctx >> msg >> sig >> expect;
        std::vector<uint8_t> p = unhex(pk), c = unhex(ctx), m = unhex(msg), s = unhex(sig);
        int got = OWN(Verify)(p.data(), p.size(), m.data(), m.size(), c.data(), c.size(), s.data(), s.size()) ? 1 : 0;
        if (got == expect) pass++; else { fail++; printf("MISMATCH tcId %s expect %d got %d\n", id.c_str(), expect, got); }
    }
    printf("%d passed, %d failed\n", pass, fail);
    return fail != 0;
}
