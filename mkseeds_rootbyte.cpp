// Writes slhdsa_verify inputs that only a secret key makes: byte b of the
// root is changed in the secret key before signing and in the public key.
#include <stdint.h>
#include <stdio.h>
#include <string>
#include <vector>
#include "crypto/slhdsa_sha2_128s.h"
int main(int argc, char** argv)
{
    if (argc < 2) return 1;
    for (int b = 0; b < 16; b++) {
        uint8_t seed[48] = {0}; seed[0] = (uint8_t)b; seed[47] = 0x5E;
        std::vector<uint8_t> pk(32), sk(64), sig(7856), msg(32, (uint8_t)b);
        SLHDSASHA2128sKeyGen(seed, pk.data(), sk.data());
        sk[48 + b] ^= 1; pk[16 + b] ^= 1;
        if (!SLHDSASHA2128sSign(sk.data(), msg.data(), msg.size(), NULL, 0, NULL, sig.data())) return 2;
        const uint8_t h[4] = {0, 0, 0, 32};
        FILE* f = fopen((std::string(argv[1]) + "/root_byte_" + std::to_string(b)).c_str(), "wb"); if (!f) return 4;
        fwrite(h, 1, 4, f); fwrite(pk.data(), 1, 32, f); fwrite(msg.data(), 1, 32, f); fwrite(sig.data(), 1, 7856, f);
        fclose(f);
    }
    return 0;
}
