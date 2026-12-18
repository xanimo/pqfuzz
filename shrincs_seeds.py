# Writes shrincs_verify seeds from a case file of checks/shrincs/gen.py: every case the reference
# accepts and every nth it rejects. usage: shrincs_seeds.py cases.txt outdir [n]
import sys
CTX = b'dogecoin-checksigpq-v1'
n = int(sys.argv[3]) if len(sys.argv) > 3 else 8
kept = 0
for i, line in enumerate(open(sys.argv[1])):
    kind, pk, msg, sig, ok = line.split()
    if ok != '1' and i % n: continue
    pk, msg, sig = [b'' if x == '-' else bytes.fromhex(x) for x in (pk, msg, sig)]
    if len(pk) not in (47, 48): continue  # the input holds a key of 48 bytes, or of 47 with flag 1
    head = bytes([48 - len(pk), len(CTX)]) + len(msg).to_bytes(2, 'big')
    open('%s/%s_%d' % (sys.argv[2], kind, i), 'wb').write(head + pk.ljust(48, b'\0') + CTX + msg + sig)
    kept += 1
print(kept, 'seeds')
