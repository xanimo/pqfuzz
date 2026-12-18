# The reference's verdict for each shrincs_verify input in a directory, in the format of -DREPLAY.
# usage: shrincs_replay.py <shrincs-bip checkout> <dir>
import os, sys
sys.path.insert(0, sys.argv[1])
from impl import shrincs as S
for name in sorted(os.listdir(sys.argv[2])):
    d = open(os.path.join(sys.argv[2], name), 'rb').read()
    v = -1
    if len(d) >= 52:
        ctxlen, mlen = d[1], int.from_bytes(d[2:4], 'big') % 513
        if 52 + ctxlen + mlen <= len(d):
            pk, ctx, msg, sig = d[4:52], d[52:52 + ctxlen], d[52 + ctxlen:52 + ctxlen + mlen], d[52 + ctxlen + mlen:]
            if d[0] & 1:
                v = 0  # a 47-byte key is a rejection by definition
            else:
                try: v = int(bool(S.shrincs_verify(msg, sig, ctx, pk)))
                except Exception as e: v = 0; sys.stderr.write('%s raised %r\n' % (name, e))
    print(name, v)
