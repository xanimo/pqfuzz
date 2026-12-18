# Keys and stateless signatures from the SHRINCS reference, for shrincs_sign_run.cpp to compare byte for byte.
#
#   SHRINCS_BIP=<shrincs-bip checkout> python3 -I shrincs_sign_gen.py <first seed> <count> <out>
#
# Seeds first .. first + count - 1 each give a line
#   key <seed> <sk> <pk>
# for the depth-1 unbalanced tree ShrincsKeyGen makes, and a line
#   sign <sk> <msg> <ctx> <optrand> <sig>
# for one stateless signature with that key. Seed number 0 also gives the
# lines for other tree shapes in the secret key and for contexts of 255 and
# 256 bytes, where <sig> is '-' if the reference refuses to sign.
# An empty field is '-'. optrand is '-' for the deterministic signature.
import hashlib
import os
import sys

sys.path.insert(0, os.environ.get('SHRINCS_BIP', 'shrincs-bip'))
from impl import shrincs as S  # noqa: E402

FIRST, COUNT, OUT = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
CTX = b'dogecoin-checksigpq-v1'


def stream(tag, n):
    out = b''
    for i in range((n + 31) // 32):
        out += hashlib.sha256(('%s/%d' % (tag, i)).encode()).digest()
    return out[:n]


def h(b):
    return b.hex() if b else '-'


def sign_line(f, sk, msg, ctx, opt):
    sig = S.shrincs_sign(msg, ctx, sk, None, opt)
    if isinstance(sig, S.Err):
        sig = b''
    f.write('sign %s %s %s %s %s\n' % (h(sk), h(msg), h(ctx), h(opt), h(sig)))


with open(OUT, 'w') as f:
    for n in range(FIRST, FIRST + COUNT):
        seed = stream('seed/%d' % n, 48)
        sk, pk = S.shrincs_keygen(seed, bytes([S.FXMSS_SHAPE_UNBALANCED, 1]))
        f.write('key %s %s %s\n' % (h(seed), h(sk), h(pk)))
        r = stream('choice/%d' % n, 4)
        msg = stream('msg/%d' % n, (0, 1, 32, 55, 56, 64, 119, 200)[r[0] % 8])
        ctx = (b'', CTX, stream('ctx/%d' % n, 1 + r[1] % 254), stream('ctx255/%d' % n, 255))[r[2] % 4]
        opt = stream('opt/%d' % n, 16) if r[3] % 2 else None
        sign_line(f, sk, msg, ctx, opt)
        if n == 0:
            # the shape bytes of the secret key: the signer refuses the trees the draft does not allow
            for shape, depth in ((0, 0), (0, 255), (1, 0), (1, 1), (1, 32), (1, 33), (2, 1), (255, 255)):
                sign_line(f, sk[:64] + bytes([shape, depth]) + sk[66:], msg, CTX, None)
            sign_line(f, sk, msg, stream('ctx256', 256), None)
        f.flush()
