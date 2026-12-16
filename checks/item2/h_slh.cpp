// Calls the in-house SLH-DSA verifier core on a fixed valid tuple. M' = 0 || 0 || msg is
// built here (empty context), which is what SLHDSASHA2128sVerify builds in its std::vector.
// The Binsec script makes PK.root (pk[16..31]) symbolic and stubs SHA-256 (see mk_ini.py).
#include <stdlib.h>
#include "crypto/slhdsa_sha2_128s.h"
#include "tuple_slh.h"
static unsigned char mp[2 + sizeof msg];
int main()
{
    mp[0] = 0;
    mp[1] = 0;
    for (size_t i = 0; i < sizeof msg; i++) mp[2 + i] = msg[i];
    int r = SLHDSASHA2128sVerifyInternal(pk, sizeof pk, mp, sizeof mp, sig, sizeof sig);
    exit(r);
}
