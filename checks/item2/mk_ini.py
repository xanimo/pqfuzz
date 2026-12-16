# Writes the Binsec script for one final comparison.
# usage: mk_ini.py mldsa <ctilde bytes> | slh <final finalize index or 0 to count>
import sys
kind = sys.argv[1]
import subprocess, os
binf = os.environ["BIN"]
for l in subprocess.run(["readelf","-S","-W",binf],capture_output=True,text=True).stdout.splitlines():
    f=l.replace("[ ","[").split()
    if len(f)>5 and f[1]==".bss": BSS=(int(f[3],16),int(f[5],16))
head = """starting from <main>
# writable sections hold the concrete pk/msg/sig tuple; Binsec leaves them symbolic unless loaded
load sections .rodata, rodata.cst32, .data, .data.rel.ro, .got, .got.plt, .tdata from file
with concrete stack pointer
fs_base<64> := 0x7ffff7f00000
df<1> := 0
halt at <exit>
# a fresh process has .bss and the vector registers zeroed; Binsec would otherwise leave them
# symbolic (the GetZetas static-init guard lives in .bss)
@[BSSSTART, BSSDEC] := 0<BSSBITS>
ymm0 := 0<256>
ymm1 := 0<256>
ymm2 := 0<256>
ymm3 := 0<256>
ymm4 := 0<256>
ymm5 := 0<256>
ymm6 := 0<256>
ymm7 := 0<256>
ymm8 := 0<256>
ymm9 := 0<256>
ymm10 := 0<256>
ymm11 := 0<256>
ymm12 := 0<256>
ymm13 := 0<256>
ymm14 := 0<256>
ymm15 := 0<256>
"""
if kind == "mldsa":
    n = int(sys.argv[2]); b = 8 * n
    s = head + f"""
# the compared field of the signature, c~, is symbolic
sig0<{b}> := nondet
@[<sig>, {n}] := sig0
c2v<{b}> := 0
cnt<64> := 0
i<64> := 0
# stub contract: Absorb has no effect; every Squeeze of exactly {n} bytes returns fresh symbolic
# bytes, the last of which is the recomputed c~; every other Squeeze returns fixed pattern bytes.
replace <_ZN6CShake6AbsorbEPKhm>(this, inp, len) by
  return
end
replace <_ZN6CShake7SqueezeEPhm>(this, out, len) by
  if len = {n} then
    c2v := nondet
    @[out, {n}] := c2v
  else
    i := 0
    while i < len do
      @[out + i] := (cnt * 41 + i * 7 + 3){{7..0}}
      i := i + 1
    end
  end
  cnt := cnt + 1
  return
end
reach <exit> such that edi <> 0 then print model
reach <exit> such that edi = 0 then print model
reach <exit> such that (edi <> 0) <> (c2v = sig0) then print model
"""
else:
    final = int(sys.argv[2]); n = 16
    s = head + f"""
# the compared field of the key, PK.root, is symbolic
root0<128> := nondet
@[<pk> + 16, 16] := root0
cnt<64> := 0
i<64> := 0
node<128> := 0
# stub contract: Write has no effect; Finalize number {final} returns symbolic bytes (its first 16
# bytes become the computed root); every other Finalize returns fixed pattern bytes.
replace <_ZN7CSHA2565WriteEPKhm>(this, inp, len) by
  return this
end
replace <_ZN7CSHA2568FinalizeEPh>(this, out) by
  cnt := cnt + 1
  if cnt = {final} then
    node := nondet
    @[out, 16] := node
    @[out + 16, 16] := nondet
  else
    i := 0
    while i < 32 do
      @[out + i] := (cnt * 41 + i * 7 + 3){{7..0}}
      i := i + 1
    end
  end
  return
end
"""
    if final:
        s += """reach <exit> such that edi <> 0 then print model
reach <exit> such that edi = 0 then print model
reach <exit> such that (edi <> 0) <> (node = root0) then print model
"""
    else:
        s += "reach <exit> then print cnt\n"
s=s.replace("BSSSTART",hex(BSS[0])).replace("BSSDEC",str(BSS[1])).replace("BSSBITS",str(8*BSS[1]))
sys.stdout.write(s)
