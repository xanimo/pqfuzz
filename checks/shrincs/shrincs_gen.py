# Generate SHRINCS signatures and mutations with the reference, with its verdicts.
#
#   SHRINCS_BIP=<shrincs-bip checkout at cd5a7f9> python3 -I shrincs_gen.py <seed> cases.txt <stateless count>
#
# Each line is: kind pk msg sig verdict, hex, '-' for an empty field. The context is always
# dogecoin-checksigpq-v1, which shrincs_run.cpp passes.
#
# The random part is the one in the audit tarball, at the 32-bit index width of cd5a7f9. The
# boundary part (kinds b-*) is:
#   b-valid           a signature from a depth-255 unbalanced key at every leaf depth 1 to 255
#   b-valid-maxindex  a signature at every depth with the largest index it can hold, 2^min(depth, 32) - 1
#   b-valid-index     a signature at every depth with an index whose every byte is nonzero where it can be
#   b-valid-emptymsg  a signature of the empty message, at depths 1, 32, 33 and 255
#   b-sl-valid        stateless signatures with the bits next to the digest's tree and leaf fields set and clear
#   b-under, b-over   each valid signature one byte short and one byte long
#   b-under16, b-over16  the same by one tree node
#   b-first-right     every first byte 0 to 255 on the body of a valid signature, cut or zero-filled to the
#                     length that byte asks for
#   b-first-wrong     every first byte 0 to 255 on the body of a valid signature, left at its own length
#   b-empty           the empty signature
#   b-pk47, b-pk49    the key of a valid case cut to 47 bytes or grown to 49, at both ends
#   b-index-oob       an index of 2^depth, and of 2^depth + i, at depths 1 to 31, under a key whose root was made with it
#   b-counter-low, b-counter-high  a counter whose chain positions sum below or above 240, signed by the key
#   b-root-byte       a signature by the key's tree under a key whose sf_root differs in byte 0 or 15
#   b-sl-root-byte    a stateless signature under a key whose sl_root differs in byte 0 or 15
# The b-valid-maxindex, b-valid-index, b-index-oob, b-counter-* and b-root-byte keys are made by
# hashing the signing leaf up a path of random nodes and taking the top as sf_root. The verifier
# cannot tell such a key from one shrincs_keygen makes.
import hashlib
import os
import random
import sys
import time

sys.path.insert(0, os.environ.get('SHRINCS_BIP', 'shrincs-bip'))
from impl import shrincs as S  # noqa: E402

rng = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1)
CTX = b'dogecoin-checksigpq-v1'
out = open(sys.argv[2] if len(sys.argv) > 2 else 'cases.txt', 'w')
stats = {}


def h(b):
    return b.hex() if b else '-'


def emit(kind, pk, msg, sig, want=None):
    ok = S.shrincs_verify(msg, sig, CTX, pk)
    assert want is None or ok == want, kind
    out.write('%s %s %s %s %d\n' % (kind, h(pk), h(msg), h(sig), ok))
    stats.setdefault(kind, [0, 0]); stats[kind][0] += 1; stats[kind][1] += ok


def index_bytes(depth):
    return (min(depth, S.FXMSS_INDEX_BITS) + 7) // 8


def sig_size(first):
    if first == S.FXMSS_HEIGHT:
        return S.SHRINCS_SL_SIGNATURE_SIZE
    depth = S.FXMSS_HEIGHT - first
    return 1 + 16 + index_bytes(depth) + 2 + S.WOTS_C_CHAINS_SIZE + 16 * depth


def mutations(pk, msg, sig):
    sig = bytearray(sig)
    cases = []
    for _ in range(12):  # random bit flips anywhere
        s = bytearray(sig); i = rng.randrange(len(s)); s[i] ^= 1 << rng.randrange(8); cases.append(('flip', pk, msg, bytes(s)))
    if sig[0] != S.FXMSS_HEIGHT:
        depth = S.FXMSS_HEIGHT - sig[0]
        ib = index_bytes(depth)
        for d in (1, -1):  # indicator moved, length unchanged and adjusted
            if 0 <= sig[0] + d <= 255:
                s = bytearray(sig); s[0] = (sig[0] + d) & 255; cases.append(('indicator', pk, msg, bytes(s)))
        # index with a bit set at or above the depth, or in a high byte
        idx = int.from_bytes(sig[17:17 + ib], 'big')
        for bit in sorted({depth, min(depth + 1, ib * 8 - 1), ib * 8 - 1}):
            if bit < ib * 8:
                s = bytearray(sig); s[17:17 + ib] = (idx | (1 << bit)).to_bytes(ib, 'big'); cases.append(('index', pk, msg, bytes(s)))
        wots = 17 + ib
        for v in (0, 1, 0xffff):  # grind counter
            s = bytearray(sig); s[wots:wots + 2] = v.to_bytes(2, 'big'); cases.append(('counter', pk, msg, bytes(s)))
        s = bytes(sig) + b'\x00'; cases.append(('long', pk, msg, s))
        s = bytes(sig[:-1]); cases.append(('short', pk, msg, s))
    s = bytearray(pk); s[rng.randrange(48)] ^= 1 << rng.randrange(8); cases.append(('pkflip', bytes(s), msg, bytes(sig)))
    m = bytearray(msg); m[rng.randrange(32)] ^= 1; cases.append(('msgflip', pk, bytes(m), bytes(sig)))
    return cases


def rbytes(n):
    return bytes(rng.randrange(256) for _ in range(n))


def synth(depth, index, msg, counter=None, root_flip=None):
    '''A stateful signature at (depth, index) and a key whose sf_root is its leaf hashed up a random path.
    counter: a function of (pk_seed, height, index, digest) giving the grinding counter to sign at, whatever
    its chain positions sum to, instead of grinding.
    root_flip: the byte of sf_root to change in the key, after the root is made.'''
    height = S.FXMSS_HEIGHT - depth
    sk_seed, pk_seed, sl_root = rbytes(16), rbytes(16), rbytes(16)
    node = S.wots_c_pubkey_gen(sk_seed, pk_seed, height, index, S.FXMSS_SHAPE_BALANCED, depth)
    path = [rbytes(16) for _ in range(depth)]
    for level in range(depth):
        ancestor = index >> level
        parent = S.FxmssTree(height + level + 1, ancestor >> 1)
        node = S.H(pk_seed, parent, node + path[level] if ancestor % 2 == 0 else path[level] + node)
    sf_root = node
    if root_flip is not None:
        sf_root = bytearray(sf_root); sf_root[root_flip] ^= 1; sf_root = bytes(sf_root)
    pk = pk_seed + sl_root + sf_root
    R = rbytes(16)
    bound = bytes([0, len(CTX)]) + CTX + sl_root + msg
    digest = S.H_msg_sf(R, pk_seed, sf_root, height, index, bound)
    if counter is None:
        wots = S.wots_c_sign(digest, sk_seed, pk_seed, height, index, S.FXMSS_SHAPE_BALANCED, depth)
    else:
        counter = counter(pk_seed, height, index, digest)
        hashed = S.H_grind(pk_seed, S.WotsCGrind(height, index), digest, counter)
        steps = S.base_2b(hashed, S.WOTS_C_CHAIN_BITS, S.WOTS_C_CHAIN_COUNT)
        chains = []
        for i in range(S.WOTS_C_CHAIN_COUNT):
            sk = S.PRF(pk_seed, sk_seed, S.WotsCPrf(height, index, S.FXMSS_SHAPE_BALANCED, depth, i))
            chains.append(S.wots_c_chain_iter(sk, 0, steps[i], pk_seed, height, index, i))
        wots = counter.to_bytes(2, 'big') + b''.join(chains)
    ib = index_bytes(depth)
    sig = bytes([height]) + R + (index % 2**(8 * ib)).to_bytes(ib, 'big') + wots + b''.join(path)
    return pk, sig, (pk_seed, height, index, digest)


def counter_with_sum(pk_seed, height, index, digest, low):
    for c in range(2**16):
        steps = S.base_2b(S.H_grind(pk_seed, S.WotsCGrind(height, index), digest, c), S.WOTS_C_CHAIN_BITS, S.WOTS_C_CHAIN_COUNT)
        if (sum(steps) < S.WOTS_C_CONSTANT_SUM) if low else (sum(steps) > S.WOTS_C_CONSTANT_SUM):
            return c


def boundary():
    msg = lambda: rbytes(32)  # noqa: E731
    probes = {}  # depth -> (pk, msg, sig), valid cases the size and key changes start from

    # an unbalanced depth-255 key: counter c signs at depth c + 1 with index 1, and counter 255 at depth 255 with index 0
    sk, pk = S.shrincs_keygen(rbytes(48), bytes([S.FXMSS_SHAPE_UNBALANCED, 255]))
    for c in range(256):
        m = msg()
        sig = S.shrincs_sign(m, CTX, sk, c, None)
        depth = S.FXMSS_HEIGHT - sig[0]
        assert len(sig) == sig_size(sig[0])
        emit('b-valid', pk, m, sig, True)
        emit('b-under', pk, m, sig[:-1], False)
        emit('b-over', pk, m, sig + b'\0', False)
        emit('b-under16', pk, m, sig[:-16], False)
        emit('b-over16', pk, m, sig + bytes(16), False)
        probes.setdefault(depth, (pk, m, sig))
    for depth in (1, 32, 33, 255):
        c = depth - 1 if depth < 255 else 255
        sig = S.shrincs_sign(b'', CTX, sk, c, None)
        emit('b-valid-emptymsg', pk, b'', sig, True)

    for depth in range(1, 256):
        width = min(depth, S.FXMSS_INDEX_BITS)
        top = 2**width - 1
        p, s, _ = synth(depth, top, m := msg())
        emit('b-valid-maxindex', p, m, s, True)
        # every byte nonzero, top bit of the top byte set where the width allows it
        idx = int.from_bytes(bytes(rng.randrange(1, 256) for _ in range(index_bytes(depth))), 'big') & top
        idx |= 1 << (width - 1)
        p, s, _ = synth(depth, idx, m := msg())
        emit('b-valid-index', p, m, s, True)
        if depth < S.FXMSS_INDEX_BITS:
            # past the leaves of the level, under a key made from that index
            for idx in (2**depth, 2**depth + rng.randrange(2**depth)):
                p, s, _ = synth(depth, idx, m := msg())
                emit('b-index-oob', p, m, s, False)

    for depth in (1, 8, 9, 31, 32, 33, 64, 65, 255):
        for low in (True, False):
            pick = lambda pk_seed, height, index, digest, low=low: counter_with_sum(pk_seed, height, index, digest, low)  # noqa: E731
            p, s, _ = synth(depth, rng.randrange(2**min(depth, 32)), m := msg(), counter=pick)
            emit('b-counter-low' if low else 'b-counter-high', p, m, s, False)
        for flip in (0, 15):
            p, s, _ = synth(depth, rng.randrange(2**min(depth, 32)), m := msg(), root_flip=flip)
            emit('b-root-byte', p, m, s, False)

    # stateless: one signature with every bit next to the tree and leaf fields set, one with them clear
    sk, pk = S.shrincs_keygen(rbytes(48), bytes([S.FXMSS_SHAPE_UNBALANCED, 1]))
    sl_root, sf_root, pk_seed = sk[48:64], sk[66:82], sk[32:48]
    want = {True: None, False: None}
    while None in want.values():
        m, opt = msg(), rbytes(16)
        bound = bytes([0, len(CTX)]) + CTX + sf_root + m
        R = S.PRF_msg_sl(sk[16:32], opt, bound)
        d = S.H_msg_sl(R, pk_seed, sl_root, bound)
        # d[17] top nibble: above the 36-bit tree index; d[22] bits 1 to 7: above the 9-bit leaf index; d[22] bit 0: leaf bit 8
        if d[17] >> 4 == 15 and d[22] == 0xff and want[True] is None:
            want[True] = (m, opt)
        if d[17] >> 4 == 0 and d[22] == 0 and want[False] is None:
            want[False] = (m, opt)
    for high in (True, False):
        m, opt = want[high]
        sig = S.shrincs_sign(m, CTX, sk, None, opt)
        emit('b-sl-valid', pk, m, sig, True)
        emit('b-under', pk, m, sig[:-1], False)
        emit('b-over', pk, m, sig + b'\0', False)
        probes.setdefault(256 if high else 257, (pk, m, sig))
    for flip in (0, 15):
        bad = bytearray(sk); bad[48 + flip] ^= 1; bad = bytes(bad)
        m = msg()
        sig = S.shrincs_sign(m, CTX, bad, None, rbytes(16))
        emit('b-sl-root-byte', bad[32:64] + bad[66:82], m, sig, False)

    emit('b-empty', pk, msg(), b'', False)
    for depth in (1, 32, 33, 255, 256):
        p, m, s = probes[depth]
        for key in (p[:47], p[1:]):
            emit('b-pk47', key, m, s, False)
        for key in (p + b'\0', b'\0' + p):
            emit('b-pk49', key, m, s, False)
        for first in range(256):
            body = bytes([first]) + s[1:]
            n = sig_size(first)
            right = body[:n] + bytes(max(0, n - len(body)))
            emit('b-first-right', p, m, right, None if right == s else False)
            if len(body) != n:
                emit('b-first-wrong', p, m, body, False)


t0 = time.time()
# unbalanced depth 255: counter c signs at height 254-c, and counter 255 at height 0
seed = bytes(rng.randrange(256) for _ in range(48))
sk, pk = S.shrincs_keygen(seed, bytes([S.FXMSS_SHAPE_UNBALANCED, 255]))
ctrs = list(range(256))
for c in ctrs:
    msg = bytes(rng.randrange(256) for _ in range(32))
    sig = S.shrincs_sign(msg, CTX, sk, c, bytes(rng.randrange(256) for _ in range(16)))
    emit('valid-unbalanced', pk, msg, sig)
    for case in mutations(pk, msg, sig): emit(*case)
# balanced depth 6: 64 leaves, a one-byte index
seed = bytes(rng.randrange(256) for _ in range(48))
sk, pk = S.shrincs_keygen(seed, bytes([S.FXMSS_SHAPE_BALANCED, 6]))
for c in (0, 1, 31, 32, 62, 63):
    msg = bytes(rng.randrange(256) for _ in range(32))
    sig = S.shrincs_sign(msg, CTX, sk, c, bytes(rng.randrange(256) for _ in range(16)))
    emit('valid-balanced6', pk, msg, sig)
    for case in mutations(pk, msg, sig): emit(*case)
# stateless, with the depth-1 key ShrincsKeyGen makes (the tarball's depth 0 is refused at cd5a7f9)
seed = bytes(rng.randrange(256) for _ in range(48))
sk, pk = S.shrincs_keygen(seed, bytes([S.FXMSS_SHAPE_UNBALANCED, 1]))
for _ in range(int(sys.argv[3]) if len(sys.argv) > 3 else 2):
    msg = bytes(rng.randrange(256) for _ in range(32))
    sig = S.shrincs_sign(msg, CTX, sk, None, bytes(rng.randrange(256) for _ in range(16)))
    emit('valid-stateless', pk, msg, sig)
    for case in mutations(pk, msg, sig): emit(*case)
boundary()
for k, (n, a) in sorted(stats.items()): print('%-18s %5d cases, reference accepts %d' % (k, n, a))
print('seconds %.0f' % (time.time() - t0))
