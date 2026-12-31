#!/usr/bin/env python3
# Oraculo independiente + simulador AArch64 (C) para void-demo-731904217-arm64.
import os, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, "..", "eco"))
import hace_arm

M = (1 << 64) - 1
# --- oraculo ---
state = 731904217
ids = []
iam_sum = iam_xor = 0
for i in range(2000000):
    state = (state * 6364136223846793005 + 1442695040888963407) & M
    risk = (state >> 32) % 101
    active = (state >> 16) & 1
    if risk > 80 and active == 0:
        uid = 5000000 + i
        ids.append(uid); iam_sum += uid; iam_xor ^= uid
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
    fnv = ((fnv ^ uid) * 1099511628211) & M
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
expected = [
    ("VOID_V=", 2), ("SEED=", 731904217), ("IAM_N=", len(ids)), ("IAM_SUM=", iam_sum),
    ("IAM_XOR=", iam_xor), ("SORTBAD=", sort_bad), ("SORT_W=", sort_w),
    ("HASHCOL=", coll), ("HASH_OK=", found), ("HASH_PR=", probes),
    ("FNV=", fnv), ("MAT_SUM=", mat), ("PRIME_N=", len(primes)),
    ("PRIME_S=", sum(primes)),
]
for k, v in expected:
    print(k + str(v))

# --- ELF byte a byte contra oraculo de codificacion ---
regs = []
for line in open(os.path.join(here, "demo-731904217.cfg")).read().splitlines()[2:]:
    if line.strip():
        regs.append(tuple(map(int, line.split())))
elf = open(os.path.join(here, "void-demo-731904217-arm64"), "rb").read()
assert elf == hace_arm.elf_general(regs), "ELF difiere del oraculo"
print("ELF byte a byte contra oraculo:", len(elf), "bytes")

# --- simulador AArch64 independiente en C ---
sim = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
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
    if(++steps>200000000LL){fprintf(stderr,"pasos\n");return 8;}
    uint32_t w=code[pc]; int rd_=w&31, rn=(w>>5)&31, rm=(w>>16)&31;
    if(w==0xD4000001){ /* svc */
      if(R[8]==93){ fprintf(stderr,"exit=%llu pasos=%lld\n",(unsigned long long)R[0],steps); return (int)R[0]; }
      else if(R[8]==64){ fwrite(mem+R[1],1,R[2],stdout); R[0]=R[2]; }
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
open("/tmp/sim_arm64.c", "w").write(sim)
subprocess.run(["gcc", "-O2", "-o", "/tmp/sim_arm64", "/tmp/sim_arm64.c"], check=True)
r = subprocess.run(["/tmp/sim_arm64", os.path.join(here, "void-demo-731904217-arm64")],
                   capture_output=True, text=True, timeout=120)
print("simulador stderr:", r.stderr.strip())
assert r.returncode == 0, r.returncode
lines = r.stdout.strip().splitlines()
exp_lines = [k + str(v) for k, v in expected]
assert lines[:-1] == exp_lines, (lines, exp_lines)
assert lines[-1].startswith("TIME_MS=") and int(lines[-1][8:]) >= 0
print("salida simulada exacta; TIME_MS simulado =", lines[-1][8:])
print("VERIFICACION OK")
