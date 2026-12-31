#!/usr/bin/env python3
# Oraculo independiente + simulador AArch64 (C) con stdin
# para void-prueba-dura-arm64. Sin emojis.
import hashlib, json, os, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import hace_arm_grande

M = (1 << 64) - 1
PRIME = 1099511628211
GOLD = 0x9E3779B97F4A7C15

def oracle(seed, qty, token):
    state = seed & M
    ids = []
    iam_sum = iam_xor = 0
    for i in range(2000000):
        state = (state * 6364136223846793005
                 + 1442695040888963407) & M
        risk = (state >> 32) % 101
        active = (state >> 16) & 1
        if risk > 80 and active == 0:
            uid = 5000000 + i
            ids.append(uid); iam_sum = (iam_sum + uid) & M
            iam_xor ^= uid
    srt = sorted(ids)
    sort_bad = sum(1 for a, b in zip(srt, srt[1:]) if a > b)
    sort_w = sum(uid * (i + 1) for i, uid in enumerate(srt)) & M
    table = [0] * 524288
    coll = 0
    for uid in srt:
        h = (uid * 2654435761) & 524287
        while table[h]:
            coll += 1; h = (h + 1) & 524287
        table[h] = uid
    found = probes = 0
    for uid in srt:
        h = (uid * 2654435761) & 524287
        while True:
            probes += 1
            if table[h] == uid:
                found += 1; break
            h = (h + 1) & 524287
    fnv = 0xCBF29CE484222325
    for uid in srt:
        fnv = ((fnv ^ uid) * PRIME) & M
    mat = 0
    for k in range(128):
        sa = sum((i * 31 + k * 17) % 97 for i in range(128))
        sb = sum((k * 13 + j * 29) % 89 for j in range(128))
        mat += sa * sb
    sieve = bytearray(1000000)
    for i in range(2, 1000):
        if not sieve[i]:
            sieve[i*i:1000000:i] = b"\1" * len(range(i*i, 1000000, i))
    primes = [i for i in range(2, 1000000) if not sieve[i]]

    chain = 0xCBF29CE484222325 ^ (seed & M)
    counter = 0
    def mix(value):
        nonlocal chain, counter
        counter += 1
        chain = ((chain ^ ((value + counter * GOLD) & M)) * PRIME) & M
        return chain
    lines = [("VOID_V=", 3), ("SEED=", seed & M),
             ("IAM_N=", len(ids)), ("IAM_SUM=", iam_sum),
             ("IAM_XOR=", iam_xor)]
    mix(len(ids)); mix(iam_sum); mix(iam_xor)
    lines.append(("CH1=", chain))
    lines += [("SORTBAD=", sort_bad), ("SORT_W=", sort_w)]
    mix(sort_bad); mix(sort_w); lines.append(("CH2=", chain))
    lines += [("HASHCOL=", coll), ("HASH_OK=", found),
              ("HASH_PR=", probes)]
    mix(coll); mix(found); mix(probes); lines.append(("CH3=", chain))
    lines.append(("FNV=", fnv)); mix(fnv); lines.append(("CH4=", chain))
    lines.append(("MAT_SUM=", mat)); mix(mat); lines.append(("CH5=", chain))
    lines += [("PRIME_N=", len(primes)), ("PRIME_S=", sum(primes))]
    mix(len(primes)); mix(sum(primes)); lines.append(("CH6=", chain))
    mix(qty)  # contador 13: token ligado a la cantidad exacta
    need = 100000 + chain % 900000
    opbad = 1 if qty == 0 or qty > len(ids) else 0
    lines += [("OPQ=", qty), ("NEED=", need), ("OPBAD=", opbad)]
    if token == need and not opbad:
        lines += [("VETO=", 0), ("ACT=", 1), ("EXEC=", qty)]
        mix(len(ids)); lines.append(("FOOT=", chain))
    else:
        lines += [("VETO=", 1), ("ACT=", 0), ("EXEC=", 0), ("FOOT=", 0)]
    return lines, need

# ELF byte a byte contra oraculo de codificacion.
regs = []
for line in open(os.path.join(here, "prueba-dura.cfg")).read().splitlines()[2:]:
    if line.strip():
        regs.append(tuple(map(int, line.split())))
elf_path = os.path.join(here, "void-prueba-dura-arm64")
elf = open(elf_path, "rb").read()
assert elf == hace_arm_grande.elf_general(regs), "ELF difiere del oraculo"
sha = hashlib.sha256(elf).hexdigest()
print("ELF byte a byte contra oraculo:", len(elf), "bytes")
print("SHA256:", sha)
print("instrucciones:", sum(1 for r in regs if r[0] != 0))

# Reproducibilidad: reconstruir y comparar hash.
subprocess.run([sys.executable, os.path.join(here, "hace_prueba_dura.py")],
               cwd=here, check=True, capture_output=True, text=True)
elf2 = open(elf_path, "rb").read()
assert elf2 == elf, "reconstruccion difiere"
print("reconstruccion reproducible byte a byte")

# Simulador AArch64 independiente en C, con read de stdin.
sim = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
static uint8_t mem[32*1024*1024];
static uint64_t R[32]; static int64_t cmpa, cmpb;
static uint64_t rd(int r){ return r==31?0:R[r]; }
static void wr(int r,uint64_t v){ if(r!=31) R[r]=v; }
int main(int argc,char**argv){
  FILE*f=fopen(argv[1],"rb"); fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET);
  uint8_t*elf=malloc(n); if(fread(elf,1,n,f)!=(size_t)n) return 9; fclose(f);
  if(memcmp(elf,"\177ELF",4)||elf[4]!=2) return 9;
  uint16_t mach; memcpy(&mach,elf+18,2); if(mach!=183) return 9;
  int nw=(n-120)/4; uint32_t*code=(uint32_t*)(elf+120);
  R[31]=0x1F00000; long pc=0; long long steps=0;
  while(1){
    if(++steps>300000000LL){fprintf(stderr,"pasos\n");return 8;}
    uint32_t w=code[pc]; int rd_=w&31, rn=(w>>5)&31, rm=(w>>16)&31;
    if(w==0xD4000001){
      if(R[8]==93){ fprintf(stderr,"exit=%llu pasos=%lld\n",(unsigned long long)R[0],steps); return (int)R[0]; }
      else if(R[8]==64){ fwrite(mem+R[1],1,R[2],stdout); R[0]=R[2]; }
      else if(R[8]==63){ ssize_t k=read(0,mem+R[1],R[2]); R[0]=(uint64_t)k; }
      else if(R[8]==222){ R[0]=0x100000; }
      else if(R[8]==113){ uint64_t z=0; memcpy(mem+R[1],&z,8); memcpy(mem+R[1]+8,&z,8); R[0]=0; }
      else { fprintf(stderr,"svc %llu\n",(unsigned long long)R[8]); return 7; }
      pc++;
    }
    else if((w>>23)==0x1A5){ int sh=16*((w>>21)&3); wr(rd_,(uint64_t)((w>>5)&0xFFFF)<<sh); pc++; }
    else if((w>>23)==0x1E5){ int sh=16*((w>>21)&3); wr(rd_,(rd(rd_)&~(0xFFFFULL<<sh))|((uint64_t)((w>>5)&0xFFFF)<<sh)); pc++; }
    else if((w&0xFFE0FFE0)==0xAA0003E0){ wr(rd_,rd(rm)); pc++; }
    else if((w>>24)==0x8B){ wr(rd_,rd(rn)+rd(rm)); pc++; }
    else if((w>>24)==0xCB){ wr(rd_,rd(rn)-rd(rm)); pc++; }
    else if((w&0xFFE0FC00)==0x9B007C00){ wr(rd_,rd(rn)*rd(rm)); pc++; }
    else if((w>>24)==0x91){ uint64_t base=(rn==31?R[31]:rd(rn)); uint64_t v=base+((w>>10)&0xFFF); if(rd_==31)R[31]=v; else wr(rd_,v); pc++; }
    else if((w>>24)==0xD1){ uint64_t base=(rn==31?R[31]:rd(rn)); uint64_t v=base-((w>>10)&0xFFF); if(rd_==31)R[31]=v; else wr(rd_,v); pc++; }
    else if((w>>24)==0xEB){ cmpa=(int64_t)rd(rn); cmpb=(int64_t)rd(rm); pc++; }
    else if((w>>24)==0xF1){ cmpa=(int64_t)rd(rn); cmpb=(w>>10)&0xFFF; pc++; }
    else if((w>>26)==0x05){ int32_t d=w&0x3FFFFFF; if(d>>25)d-=1<<26; pc+=d; }
    else if((w>>24)==0x54){ int c=w&15; int take=(c==0&&cmpa==cmpb)||(c==1&&cmpa!=cmpb)||(c==10&&cmpa>=cmpb)||(c==11&&cmpa<cmpb)||(c==12&&cmpa>cmpb)||(c==13&&cmpa<=cmpb);
      int32_t d=(w>>5)&0x7FFFF; if(d>>18)d-=1<<19; pc+=take?d:1; }
    else if((w>>26)==0x25){ int32_t d=w&0x3FFFFFF; if(d>>25)d-=1<<26; R[30]=pc+1; pc+=d; }
    else if((w&0xFFFFFC1F)==0xD65F0000){ pc=R[rn]; }
    else if((w>>24)==0xF9 && ((w>>22)&3)==1){ uint64_t base=(rn==31?R[31]:rd(rn)); uint64_t v; memcpy(&v,mem+base+8*((w>>10)&0xFFF),8); wr(rd_,v); pc++; }
    else if((w>>24)==0xF9){ uint64_t base=(rn==31?R[31]:rd(rn)); uint64_t v=rd(rd_); memcpy(mem+base+8*((w>>10)&0xFFF),&v,8); pc++; }
    else if((w>>24)==0x39 && ((w>>22)&3)==1){ uint64_t base=(rn==31?R[31]:rd(rn)); wr(rd_,mem[base+((w>>10)&0xFFF)]); pc++; }
    else if((w>>24)==0x39){ uint64_t base=(rn==31?R[31]:rd(rn)); mem[base+((w>>10)&0xFFF)]=rd(rd_)&255; pc++; }
    else if((w&0xFFE0FC00)==0x9AC00800){ wr(rd_,rd(rn)/rd(rm)); pc++; }
    else if((w&0xFFE08000)==0x9B008000){ int ra=(w>>10)&31; wr(rd_,rd(ra)-rd(rn)*rd(rm)); pc++; }
    else if((w>>24)==0x8A){ wr(rd_,rd(rn)&rd(rm)); pc++; }
    else if((w>>24)==0xAA){ wr(rd_,rd(rn)|rd(rm)); pc++; }
    else if((w>>24)==0xCA){ wr(rd_,rd(rn)^rd(rm)); pc++; }
    else if((w>>24)==0xB4){ int32_t d=(w>>5)&0x7FFFF; if(d>>18)d-=1<<19; pc+=rd(rd_)==0?d:1; }
    else if((w>>24)==0xB5){ int32_t d=(w>>5)&0x7FFFF; if(d>>18)d-=1<<19; pc+=rd(rd_)!=0?d:1; }
    else { fprintf(stderr,"palabra %08x pc=%ld\n",w,pc); return 6; }
  }
}
'''
open("/tmp/sim_arm64_dura.c", "w").write(sim)
subprocess.run(["gcc", "-O2", "-o", "/tmp/sim_arm64_dura",
                "/tmp/sim_arm64_dura.c"], check=True)

def run_sim(inp):
    return subprocess.run(["/tmp/sim_arm64_dura", elf_path], input=inp,
                          capture_output=True, text=True, timeout=180)

cases = {}
exp_a, need_a = oracle(731904217, 1000, 0)
exp_b, _ = oracle(731904217, 1000, need_a)
exp_c, need_c = oracle(123456789, 1000, 0)
assert need_c != need_a, "semillas de prueba con NEED igual"
exp_d, _ = oracle(123456789, 1000, need_a)
exp_e, need_e = oracle(731904217, 1001, need_a)
assert need_e != need_a, "cantidades de prueba con NEED igual"
exp_f, need_f = oracle(731904217, 999999, 0)
exp_g, _ = oracle(731904217, 999999, need_f)
for name, inp, exp in (
        ("A_veto_sin_token", "731904217 1000 0\n", exp_a),
        ("B_aprobado_exacto", f"731904217 1000 {need_a}\n", exp_b),
        ("C_semilla_distinta", "123456789 1000 0\n", exp_c),
        ("D_token_valido_otra_semilla", f"123456789 1000 {need_a}\n", exp_d),
        ("E_token_valido_otra_cantidad", f"731904217 1001 {need_a}\n", exp_e),
        ("F_cantidad_invalida_sin_token", "731904217 999999 0\n", exp_f),
        ("G_cantidad_invalida_token_exacto", f"731904217 999999 {need_f}\n", exp_g)):
    r = run_sim(inp)
    assert r.returncode == 0, (name, r.returncode, r.stderr, r.stdout)
    lines = r.stdout.strip().splitlines()
    exp_lines = [k + str(v) for k, v in exp]
    assert lines[:-1] == exp_lines, (name, lines, exp_lines)
    assert lines[-1].startswith("TIME_MS=")
    cases[name] = {"entrada": inp.strip(), "salida": exp_lines}
    print(name, "exacto;", r.stderr.strip())

for name, inp in (("H_sin_token", "731904217 1000\n"),
                  ("I_extra", "731904217 1000 123456 extra\n"),
                  ("J_letra", "73190421x 1000 0\n"),
                  ("K_token_modificado_letra", "731904217 1000 22243x\n")):
    r = run_sim(inp)
    assert r.returncode == 2, (name, r.returncode, r.stdout)
    assert r.stdout.strip() == "BAD=1", (name, r.stdout)
    cases[name] = {"entrada": inp.strip(), "salida": ["BAD=1"],
                   "exit": 2}
    print(name, "BAD=1 exit 2 exacto")

# Backend: ruta fuera del cwd y etiqueta ausente no tocan salida.
import tempfile
with tempfile.TemporaryDirectory() as td:
    sentinel = os.path.join(td, "salida")
    open(sentinel, "wb").write(b"centinela")
    for name, cfg in (
            ("ruta_fuera", "VOID-ARM64-GEN-1\n../fuera\n1 0 0 0 0\n"),
            ("etiqueta_ausente", "VOID-ARM64-GEN-1\nsalida\n11 7 0 0 0\n")):
        cfgp = os.path.join(td, "cfg")
        open(cfgp, "w").write(cfg)
        r = subprocess.run([os.path.join(here, "arm64-general-grande"), cfgp],
                           cwd=td, capture_output=True, text=True)
        assert r.returncode == 9, (name, r.returncode, r.stdout)
        assert open(sentinel, "rb").read() == b"centinela", name
        print("backend", name, "exit 9, salida intacta")

out = {"sha256": sha, "bytes": len(elf),
       "instrucciones": sum(1 for r in regs if r[0] != 0),
       "need_731904217_q1000": need_a, "need_123456789_q1000": need_c,
       "need_731904217_q1001": need_e, "need_731904217_q999999": need_f,
       "casos": cases}
open(os.path.join(here, "prueba-dura-esperado.json"), "w").write(
    json.dumps(out, indent=2) + "\n")
print(json.dumps(out, indent=2))
print("VERIFICACION OK")
