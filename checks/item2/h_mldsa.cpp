// Calls the in-house ML-DSA verifier on a fixed valid tuple; the Binsec script makes
// the first CTILDE bytes of sig symbolic and stubs SHAKE (see cmp_mldsa.ini).
#include <stdlib.h>
#if SET == 44
#include "crypto/mldsa44.h"
#include "tuple44.h"
#define VERIFY MLDSA44Verify
#else
#include "crypto/mldsa87.h"
#include "tuple87.h"
#define VERIFY MLDSA87Verify
#endif
int main()
{
    int r = VERIFY(pk, sizeof pk, msg, sizeof msg, NULL, 0, sig, sizeof sig);
    exit(r);
}
