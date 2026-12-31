#!/usr/bin/env python3
# Verifica void v67 voidc corriendo en ARM: el
# compilador AArch64 eco/voidc-arm64 lee grafo VOID2
# FORMA=3 por stdin y emite ELF ARM64 por stdout.
# Oraculo de bytes en hace_voidc_arm, oraculo
# semantico independiente aqui (interpreta el grafo),
# simulador AArch64 en C que ejecuta el compilador
# con stdin y luego el ELF emitido, rechazos exit 9
# sin salida, bench honesto, punto fijo y regresion
# verifica_v66 (que encadena v65..v57..). Sin emojis.
import hashlib, os, statistics, struct, subprocess
import sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_arm, hace_eco, hace_voidc_arm as hv
O = voidc.OPS
M64 = (1 << 64) - 1

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113, len(entradas)
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")

datos = hv.construye()
regs_ir = hv.registros()
insns = sum(1 for r in regs_ir if r[0] != 0)
assert insns <= hace_arm.GEN_LIMITE, insns
assert datos == hace_arm.elf_general(regs_ir)
copia = open(os.path.join(
    RAIZ, "prueba-termux", "voidc-arm64"), "rb").read()
assert copia == datos
assert os.path.exists(os.path.join(ECO, "voidc-arm64.cfg"))
print(f"eco/voidc-arm64: {len(datos)} B, {insns} "
      f"instrucciones ARM64, sha256 "
      f"{hashlib.sha256(datos).hexdigest()[:16]}, "
      f"copia prueba-termux identica")

# Backend general extendido: >512 instrucciones y
# ops nuevas 28..36 emiten exacto; limite+1 rechaza
# (limite 4096 en v67, 8192 desde v73).
with tempfile.TemporaryDirectory() as td:
    backend = os.path.join(td, "arm64-general")
    with open(backend, "w", encoding="utf-8") as f:
        f.write(open(os.path.join(
            ECO, "arm64-general.signos"),
            encoding="utf-8").read())
    for herramienta in ("signos", "voidc-auto"):
        subprocess.run([os.path.join(EJ, herramienta),
                        backend], check=True,
                       capture_output=True, text=True)
        os.chmod(backend, 0o755)
    regs2002 = ([(1, 0, 1, 0, 0)]
                + [(7, 0, 0, 1, 0)] * 1996
                + [(28, 1, 0, 0, 0), (29, 0, 0, 1, 0),
                   (30, 0, 0, 1, 0), (31, 0, 0, 1, 0),
                   (32, 2, 31, 0, 0), (33, 2, 31, 0, 0),
                   (34, 2, 31, 0, 0), (35, 2, 31, 0, 0),
                   (36, 0, 0, 0, 0), (1, 8, 93, 0, 0),
                   (21, 0, 0, 0, 0)])
    cfg = ("VOID-ARM64-GEN-1\nsalida\n" + "\n".join(
        " ".join(map(str, r)) for r in regs2002) + "\n")
    with open(os.path.join(td, "cfg"), "w") as f:
        f.write(cfg)
    subprocess.run([backend, "cfg"], cwd=td, check=True,
                   capture_output=True, text=True)
    salida = open(os.path.join(td, "salida"), "rb").read()
    assert salida == hace_arm.elf_general(regs2002)
    regs4097 = [(7, 0, 0, 1, 0)] * (hace_arm.GEN_LIMITE + 1)
    with open(os.path.join(td, "cfg"), "w") as f:
        f.write("VOID-ARM64-GEN-1\nsalida\n" + "\n".join(
            " ".join(map(str, r)) for r in regs4097)
            + "\n")
    r = subprocess.run([backend, "cfg"], cwd=td,
                       capture_output=True, text=True)
    assert r.returncode == 9
    assert open(os.path.join(td, "salida"),
                "rb").read() == salida
print(f"backend general: {len(regs2002)} instrucciones "
      f"con ops 28..36 exactas, limite+1 exit 9 intacto")

# Punto fijo doble intacto (voidc y signos gen1=gen2).
def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v67-{nombre}{sufijo}"
    with open(ruta, "wb") as f:
        f.write(open(os.path.join(EJ, nombre + ".signos"),
                     encoding="utf-8").read().encode())
    subprocess.run([conversor, ruta], check=True,
                   capture_output=True, text=True)
    os.chmod(ruta, 0o755)
    subprocess.run([compilador, ruta], check=True,
                   capture_output=True, text=True)
    return ruta, open(ruta, "rb").read()


AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
for nombre in ("voidc", "signos"):
    gen1_ruta, gen1 = bootstrap(nombre, SIGNOS, AUTO)
    if nombre == "voidc":
        _, gen2 = bootstrap(nombre, SIGNOS, gen1_ruta, "2")
    else:
        _, gen2 = bootstrap(nombre, gen1_ruta, AUTO, "2")
    assert gen1 == gen2, nombre
    destinos = ([AUTO, os.path.join(EJ, "voidc")]
                if nombre == "voidc" else [SIGNOS])
    for destino in destinos:
        with open(destino, "wb") as f:
            f.write(gen2)
        os.chmod(destino, 0o755)
    print(f"punto fijo doble {nombre}: {len(gen2)} B, "
          f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")

# Simulador AArch64 independiente en C: read/write/
# exit/mmap por svc, banderas NZCV completas, brk
# sale 133. mmap bump desde 16 MiB, lejos del codigo
# en 0x400000 y de la pila al tope de 64 MiB.
SIM_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
static uint8_t mem[64*1024*1024];
static uint64_t R[32]; static int N,Z,C,V;
static uint64_t bump=0x1000000;
static uint64_t rd(int r){ return r==31?0:R[r]; }
static void wr(int r,uint64_t v){ if(r!=31) R[r]=v; }
static uint64_t base_of(int r){ return r==31?R[31]:R[r]; }
static void setflags(uint64_t a,uint64_t b){
  uint64_t r=a-b; N=(r>>63)&1; Z=(r==0); C=(a>=b);
  V=(((a^b)&(a^r))>>63)&1;
}
static int cond_ok(int c){
  switch(c){
    case 0: return Z; case 1: return !Z;
    case 2: return C; case 3: return !C;
    case 4: return N; case 5: return !N;
    case 6: return V; case 7: return !V;
    case 8: return C&&!Z; case 9: return !C||Z;
    case 10: return N==V; case 11: return N!=V;
    case 12: return !Z&&(N==V); case 13: return Z||(N!=V);
    default: return 1;
  }
}
int main(int argc,char**argv){
  FILE*f=fopen(argv[1],"rb"); if(!f) return 9;
  fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET);
  uint8_t*elf=malloc(n); if(fread(elf,1,n,f)!=(size_t)n) return 9; fclose(f);
  if(memcmp(elf,"\177ELF",4)||elf[4]!=2) return 9;
  uint16_t mach; memcpy(&mach,elf+18,2); if(mach!=183) return 9;
  uint64_t entry; memcpy(&entry,elf+24,8);
  long nw=(n-120)/4; uint32_t*code=(uint32_t*)(elf+120);
  memcpy(mem+0x400000,elf,n);
  R[31]=sizeof(mem)-16; long pc=(entry-0x400000-120)/4;
  long long steps=0; long long cap=4000000000LL;
  if(argc>2) cap=atoll(argv[2]);
  while(1){
    if(++steps>cap){fprintf(stderr,"pasos\n");return 8;}
    if(pc<0||pc>=nw){fprintf(stderr,"pc %ld\n",pc);return 6;}
    uint32_t w=code[pc]; int rt=w&31, rn=(w>>5)&31, rm=(w>>16)&31;
    if(w==0xD4000001){
      if(R[8]==93){ fprintf(stderr,"exit=%llu pasos=%lld\n",(unsigned long long)R[0],steps); return (int)(R[0]&255); }
      else if(R[8]==64){ if(R[1]+R[2]>sizeof(mem))return 6; fwrite(mem+R[1],1,R[2],stdout); fflush(stdout); R[0]=R[2]; }
      else if(R[8]==63){ if(R[1]+R[2]>sizeof(mem))return 6; ssize_t k=read(0,mem+R[1],R[2]); R[0]=(uint64_t)k; }
      else if(R[8]==222){ uint64_t len=(R[1]+4095)&~4095ULL; if(bump+len>sizeof(mem)-0x100000){R[0]=(uint64_t)-12;} else {R[0]=bump; bump+=len;} }
      else { fprintf(stderr,"svc %llu\n",(unsigned long long)R[8]); return 7; }
      pc++;
    }
    else if((w&0xFFE00000)==0xD4200000){ fprintf(stderr,"brk pasos=%lld\n",steps); return 133; }
    else if((w>>23)==0x1A5){ int sh=16*((w>>21)&3); wr(rt,(uint64_t)((w>>5)&0xFFFF)<<sh); pc++; }
    else if((w>>23)==0x1E5){ int sh=16*((w>>21)&3); wr(rt,(rd(rt)&~(0xFFFFULL<<sh))|((uint64_t)((w>>5)&0xFFFF)<<sh)); pc++; }
    else if((w>>23)==0x125){ int sh=16*((w>>21)&3); wr(rt,~((uint64_t)((w>>5)&0xFFFF)<<sh)); pc++; }
    else if((w&0xFFE0FFE0)==0xAA0003E0){ wr(rt,rd(rm)); pc++; }
    else if((w>>24)==0x8B){ wr(rt,rd(rn)+rd(rm)); pc++; }
    else if((w>>24)==0xCB){ wr(rt,rd(rn)-rd(rm)); pc++; }
    else if((w>>24)==0xEB){ setflags(rd(rn),rd(rm)); if(rt!=31)wr(rt,rd(rn)-rd(rm)); pc++; }
    else if((w&0xFFE0FC00)==0x9B007C00){ wr(rt,rd(rn)*rd(rm)); pc++; }
    else if((w>>24)==0x91){ uint64_t v=base_of(rn)+((w>>10)&0xFFF); if(rt==31)R[31]=v; else wr(rt,v); pc++; }
    else if((w>>24)==0xD1){ uint64_t v=base_of(rn)-((w>>10)&0xFFF); if(rt==31)R[31]=v; else wr(rt,v); pc++; }
    else if((w>>24)==0xF1){ setflags(rd(rn),(w>>10)&0xFFF); pc++; }
    else if((w>>26)==0x05){ int32_t d=w&0x3FFFFFF; if(d>>25)d-=1<<26; pc+=d; }
    else if((w>>24)==0x54){ int32_t d=(w>>5)&0x7FFFF; if(d>>18)d-=1<<19; pc+=cond_ok(w&15)?d:1; }
    else if((w>>26)==0x25){ int32_t d=w&0x3FFFFFF; if(d>>25)d-=1<<26; R[30]=pc+1; pc+=d; }
    else if((w&0xFFFFFC1F)==0xD65F0000){ pc=R[rn]; }
    else if((w&0xFFC00000)==0xF9400000){ uint64_t a=base_of(rn)+8*((w>>10)&0xFFF); uint64_t v; memcpy(&v,mem+a,8); wr(rt,v); pc++; }
    else if((w&0xFFC00000)==0xF9000000){ uint64_t a=base_of(rn)+8*((w>>10)&0xFFF); uint64_t v=rd(rt); memcpy(mem+a,&v,8); pc++; }
    else if((w&0xFFC00000)==0x39400000){ uint64_t a=base_of(rn)+((w>>10)&0xFFF); wr(rt,mem[a]); pc++; }
    else if((w&0xFFC00000)==0x39000000){ uint64_t a=base_of(rn)+((w>>10)&0xFFF); mem[a]=rd(rt)&255; pc++; }
    else if((w&0xFFE0FC00)==0x9AC00800){ wr(rt,rd(rm)?rd(rn)/rd(rm):0); pc++; }
    else if((w&0xFFE08000)==0x9B008000){ int ra=(w>>10)&31; wr(rt,rd(ra)-rd(rn)*rd(rm)); pc++; }
    else if((w>>24)==0x8A){ wr(rt,rd(rn)&rd(rm)); pc++; }
    else if((w>>24)==0xAA){ wr(rt,rd(rn)|rd(rm)); pc++; }
    else if((w>>24)==0xCA){ wr(rt,rd(rn)^rd(rm)); pc++; }
    else if((w&0xFFE0FC00)==0x9AC02000){ wr(rt,rd(rn)<<(rd(rm)&63)); pc++; }
    else if((w&0xFFE0FC00)==0x9AC02400){ wr(rt,rd(rn)>>(rd(rm)&63)); pc++; }
    else if((w&0xFFE0FC00)==0x9AC02800){ wr(rt,(uint64_t)((int64_t)rd(rn)>>(rd(rm)&63))); pc++; }
    else if((w&0xFFE0FC00)==0xF8607800){ uint64_t a=base_of(rn)+rd(rm)*8; uint64_t v; memcpy(&v,mem+a,8); wr(rt,v); pc++; }
    else if((w&0xFFE0FC00)==0xF8207800){ uint64_t a=base_of(rn)+rd(rm)*8; uint64_t v=rd(rt); memcpy(mem+a,&v,8); pc++; }
    else if((w&0xFFE0FC00)==0x38606800){ uint64_t a=base_of(rn)+rd(rm); wr(rt,mem[a]); pc++; }
    else if((w&0xFFE0FC00)==0x38206800){ uint64_t a=base_of(rn)+rd(rm); mem[a]=rd(rt)&255; pc++; }
    else if((w>>24)==0x10){ int32_t d=(((w>>5)&0x7FFFF)<<2)|((w>>29)&3); if(d>>20)d-=1<<21; wr(rt,0x400000+120+4*pc+d); pc++; }
    else if((w>>24)==0xB4){ int32_t d=(w>>5)&0x7FFFF; if(d>>18)d-=1<<19; pc+=rd(rt)==0?d:1; }
    else if((w>>24)==0xB5){ int32_t d=(w>>5)&0x7FFFF; if(d>>18)d-=1<<19; pc+=rd(rt)!=0?d:1; }
    else { fprintf(stderr,"palabra %08x pc=%ld\n",w,pc); return 6; }
  }
}
'''
with open("/tmp/sim_arm64_v67.c", "w") as f:
    f.write(SIM_C)
subprocess.run(["gcc", "-O2", "-o", "/tmp/sim_arm64_v67",
                "/tmp/sim_arm64_v67.c"], check=True)
SIM = "/tmp/sim_arm64_v67"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_arm(grafo):
    r = subprocess.run([SIM, VOIDC_ARM], input=grafo,
                       capture_output=True, timeout=120)
    return r


def corre_emitido(elf, nombre):
    ruta = f"/tmp/void-v67-{nombre}-arm64"
    with open(ruta, "wb") as f:
        f.write(elf)
    return subprocess.run([SIM, ruta], capture_output=True,
                          timeout=600)


def grafo_de(nodos):
    return voidc.encode(voidc.con_huella(
        [(O["FORMA"], 3, 0)] + nodos))


# Oraculo semantico independiente: interpreta el
# grafo void y predice salida/exit del ELF emitido.
def interpreta(nodos):
    cuerpo = nodos
    etiquetas = {a: i for i, (op, a, b) in enumerate(cuerpo)
                 if op == O["LABEL"]}
    regs = [0] * 8
    mem = bytearray(1 << 24)
    bump = [0x100000]
    pila, llamadas, salida = [], [], []
    cmp_par = (0, 0)
    pc = pasos = 0

    def con_signo(v):
        return v - (1 << 64) if v >> 63 else v

    while True:
        pasos += 1
        assert pasos < 10000000
        if pc >= len(cuerpo):
            return salida, 0
        op, a, b = cuerpo[pc]
        pc += 1
        if op in hv.DECL or op == O["LABEL"]:
            continue
        elif op == O["CONST"]:
            regs[a] = b & M64
        elif op == O["MOV"]:
            regs[a] = regs[b]
        elif op == O["ADD"]:
            regs[a] = (regs[a] + regs[b]) & M64
        elif op == O["SUB"]:
            regs[a] = (regs[a] - regs[b]) & M64
        elif op == O["MUL"]:
            regs[a] = (regs[a] * regs[b]) & M64
        elif op == O["DIV"]:
            if regs[b] == 0:
                return salida, 133
            regs[a] //= regs[b]
        elif op == O["MOD"]:
            if regs[b] == 0:
                return salida, 133
            regs[a] %= regs[b]
        elif op == O["AND"]:
            regs[a] &= regs[b]
        elif op == O["OR"]:
            regs[a] |= regs[b]
        elif op == O["XOR"]:
            regs[a] ^= regs[b]
        elif op == O["SHL"]:
            regs[a] = (regs[a] << (regs[b] & 63)) & M64
        elif op == O["SHR"]:
            regs[a] >>= regs[b] & 63
        elif op == O["CMP"]:
            cmp_par = (regs[a], regs[b])
        elif op == O["JMP"]:
            pc = etiquetas[a]
        elif op == O["JZ"]:
            if regs[a] == 0:
                pc = etiquetas[b]
        elif op == O["JNZ"]:
            if regs[a] != 0:
                pc = etiquetas[b]
        elif op in hv.COND_SALTO:
            x, y = cmp_par
            toma = {37: x == y, 38: x != y, 39: x < y,
                    40: x >= y,
                    41: con_signo(x) < con_signo(y),
                    42: con_signo(x) >= con_signo(y)}[op]
            if toma:
                pc = etiquetas[a]
        elif op == O["LOAD8"]:
            regs[a] = mem[regs[b]]
        elif op == O["STORE8"]:
            mem[regs[a]] = regs[b] & 255
        elif op == O["LOAD64"]:
            regs[a] = struct.unpack_from(
                "<Q", mem, regs[b])[0]
        elif op == O["STORE64"]:
            struct.pack_into("<Q", mem, regs[a], regs[b])
        elif op == O["ALLOC"]:
            regs[a] = bump[0]
            bump[0] += (regs[b] + 15) & ~15
        elif op == O["PRINT"]:
            salida.append(str(regs[a]))
        elif op == O["EXIT"]:
            return salida, regs[a] & 255
        elif op == O["CALL"]:
            llamadas.append(pc)
            pc = etiquetas[a]
        elif op == O["RET"]:
            pc = llamadas.pop()
        elif op == O["PUSH"]:
            pila.append(regs[a])
        elif op == O["POP"]:
            regs[a] = pila.pop()
        elif 58 <= op <= 62:
            base, idx, escala, disp = voidc.unpack_x(b)
            addr = regs[base] + regs[idx] * escala + disp
            if op == 58:
                regs[a] = mem[addr]
            elif op == 59:
                mem[addr] = regs[a] & 255
            elif op == 60:
                regs[a] = struct.unpack_from(
                    "<Q", mem, addr)[0]
            elif op == 61:
                struct.pack_into("<Q", mem, addr, regs[a])
            else:
                valor = struct.unpack_from(
                    "<Q", mem, addr)[0]
                struct.pack_into(
                    "<Q", mem, addr,
                    (valor + regs[a]) & M64)
        else:
            raise AssertionError(f"op {op} en oraculo")


def caso_valido(nombre, grafo, nodos=None,
                esperado=None):
    r = compila_arm(grafo)
    assert r.returncode == 0, (nombre, r.returncode,
                               r.stderr)
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    assert r.stdout == oraculo, f"{nombre}: bytes difieren"
    r2 = corre_emitido(r.stdout, nombre)
    salida = r2.stdout.decode().strip().splitlines()
    if esperado is None:
        esperado = interpreta(nodos)
    assert (salida, r2.returncode) == (
        esperado[0], esperado[1]), (
        nombre, salida, r2.returncode, esperado)
    print(f"{nombre}: ELF {len(r.stdout)} B exacto, "
          f"emitido exit {r2.returncode} salida "
          f"{salida[:4]}{'...' if len(salida) > 4 else ''} "
          f"({r2.stderr.decode().strip()})")
    return r.stdout


# Ejemplos reales desde .signos contra binario x86.
for nombre in ("fib", "primos", "iam-general"):
    texto = open(os.path.join(EJ, nombre + ".signos"),
                 encoding="utf-8").read()
    grafo = voidc.encode(voidc.de_signos(texto))
    r_x86 = subprocess.run([os.path.join(EJ, nombre)],
                           capture_output=True, text=True,
                           timeout=120)
    esperado = (r_x86.stdout.strip().splitlines(),
                r_x86.returncode)
    caso_valido(nombre, grafo, esperado=esperado)

# Programa generado amplio: todo el subconjunto.
def N(op, a=0, b=0):
    return (O[op], a, b)


amplio = [N("REGISTRO"), N("ARENA")]
amplio += [N("CONST", 0, M64), N("PRINT", 0),
           N("CONST", 0, 0), N("PRINT", 0),
           N("CONST", 1, 12345678901234567890),
           N("CONST", 2, 987654321)]
for op in ("ADD", "SUB", "MUL", "DIV", "MOD", "AND",
           "OR", "XOR"):
    amplio += [N("MOV", 3, 1), N(op, 3, 2), N("PRINT", 3)]
amplio += [N("CONST", 3, 1), N("CONST", 4, 63),
           N("SHL", 3, 4), N("PRINT", 3),
           N("CONST", 4, 60), N("SHR", 3, 4),
           N("PRINT", 3),
           N("CONST", 3, 1), N("CONST", 4, 69),
           N("SHL", 3, 4), N("PRINT", 3)]
# Saltos condicionales con signo y sin signo.
etq = 100
for op, va, vb in (("JEQ", 5, 5), ("JNE", 5, 6),
                   ("JB", 3, 5), ("JAE", 5, 5),
                   ("JL", M64, 1), ("JGE", 1, M64),
                   ("JEQ", 5, 6), ("JB", 5, 3)):
    etq += 2
    amplio += [N("CONST", 0, va), N("CONST", 1, vb),
               N("CMP", 0, 1), N(op, etq),
               N("CONST", 2, 111), N("JMP", etq + 1),
               N("LABEL", etq), N("CONST", 2, 222),
               N("LABEL", etq + 1), N("PRINT", 2)]
amplio += [N("CONST", 0, 0), N("JZ", 0, 200),
           N("CONST", 2, 111), N("JMP", 201),
           N("LABEL", 200), N("CONST", 2, 222),
           N("LABEL", 201), N("PRINT", 2),
           N("CONST", 0, 9), N("JNZ", 0, 202),
           N("CONST", 2, 111), N("JMP", 203),
           N("LABEL", 202), N("CONST", 2, 222),
           N("LABEL", 203), N("PRINT", 2)]
# CALL anidado con PUSH/POP y PRINT dentro de funcion.
amplio += [N("CONST", 0, 10), N("CALL", 300),
           N("PRINT", 0), N("JMP", 302),
           N("LABEL", 300), N("PUSH", 0),
           N("CONST", 0, 999), N("POP", 0),
           N("CONST", 1, 5), N("ADD", 0, 1),
           N("CALL", 301), N("RET"),
           N("LABEL", 301), N("CONST", 1, 7),
           N("ADD", 0, 1), N("PRINT", 0), N("RET"),
           N("LABEL", 302)]
# Memoria simple e indexada, indice 4 incluido.
amplio += [N("CONST", 7, 4096), N("ALLOC", 6, 7),
           N("CONST", 0, 0x1122334455667788),
           N("STORE64", 6, 0), N("LOAD64", 1, 6),
           N("PRINT", 1), N("LOAD8", 1, 6),
           N("PRINT", 1), N("CONST", 0, 0xAB),
           N("STORE8", 6, 0), N("LOAD64", 1, 6),
           N("PRINT", 1),
           N("CONST", 5, 2), N("CONST", 0, 777),
           N("STORE64X", 0, voidc.pack_x(6, 5, 8, 16)),
           N("LOAD64X", 1, voidc.pack_x(6, 5, 8, 16)),
           N("PRINT", 1), N("CONST", 0, 3),
           N("ADD64X", 0, voidc.pack_x(6, 5, 8, 16)),
           N("CONST", 4, 1),
           N("LOAD64X", 1, voidc.pack_x(6, 4, 8, 24)),
           N("PRINT", 1),
           N("CONST", 5, 4), N("CONST", 0, 0x5A),
           N("STORE8X", 0, voidc.pack_x(6, 5, 1, -4)),
           N("LOAD8X", 1, voidc.pack_x(6, 5, 1, -4)),
           N("PRINT", 1),
           N("CONST", 7, 0), N("EXIT", 7)]
caso_valido("amplio", grafo_de(amplio), nodos=amplio)

# Memoria con bucle: suma de cuadrados en arena.
memoria = [N("REGISTRO"), N("ARENA"),
           N("CONST", 7, 800), N("ALLOC", 6, 7),
           N("CONST", 1, 0),
           N("LABEL", 1),
           N("MOV", 3, 1), N("CONST", 4, 8),
           N("MUL", 3, 4), N("ADD", 3, 6),
           N("MOV", 0, 1), N("MUL", 0, 1),
           N("STORE64", 3, 0),
           N("CONST", 4, 1), N("ADD", 1, 4),
           N("CONST", 4, 100), N("CMP", 1, 4),
           N("JL", 1),
           N("CONST", 1, 0), N("CONST", 2, 0),
           N("LABEL", 2),
           N("LOAD64X", 0, voidc.pack_x(6, 1, 8, 0)),
           N("ADD", 2, 0),
           N("CONST", 4, 1), N("ADD", 1, 4),
           N("CONST", 4, 100), N("CMP", 1, 4),
           N("JL", 2),
           N("PRINT", 2),
           N("CONST", 7, 0), N("EXIT", 7)]
caso_valido("memoria", grafo_de(memoria), nodos=memoria)

# Etiqueta grande, exit con codigo y caida exit 0.
grande = [N("REGISTRO"), N("JMP", 1000000),
          N("CONST", 0, 111), N("PRINT", 0),
          N("LABEL", 1000000), N("CONST", 0, 42),
          N("PRINT", 0), N("EXIT", 0)]
caso_valido("etiqueta-grande", grafo_de(grande),
            nodos=grande)
caida = [N("REGISTRO"), N("CONST", 0, 7),
         N("PRINT", 0), N("JMP", 5),
         N("CONST", 7, 9), N("EXIT", 7),
         N("LABEL", 5)]
caso_valido("caida", grafo_de(caida), nodos=caida)

# Division por cero: brk, salida previa intacta.
div0 = [N("REGISTRO"), N("CONST", 0, 5),
        N("PRINT", 0), N("CONST", 1, 0),
        N("DIV", 0, 1), N("PRINT", 0),
        N("CONST", 7, 0), N("EXIT", 7)]
caso_valido("div0", grafo_de(div0), nodos=div0)
mod0 = [N("REGISTRO"), N("CONST", 0, 5),
        N("CONST", 1, 0), N("MOD", 0, 1),
        N("CONST", 7, 0), N("EXIT", 7)]
caso_valido("mod0", grafo_de(mod0), nodos=mod0)

# Rechazos: exit 9 sin un byte de salida.
base = [N("REGISTRO"), N("CONST", 0, 5), N("PRINT", 0),
        N("CONST", 7, 0), N("EXIT", 7)]
grafo_base = grafo_de(base)
alterado = bytearray(grafo_base)
alterado[-3] ^= 1
sin_registro = [N("CONST", 0, 5), N("PRINT", 0),
                N("CONST", 7, 0), N("EXIT", 7)]
sin_arena = [N("REGISTRO"), N("CONST", 7, 64),
             N("ALLOC", 0, 7), N("CONST", 7, 0),
             N("EXIT", 7)]
rechazos = {
    "vacio": b"",
    "magia": b"\xa7\x03" + grafo_base[2:],
    "truncado": grafo_base[:-2],
    "sobrante": grafo_base + b"\x00",
    "alterado": bytes(alterado),
    "sin-registro": grafo_de(sin_registro),
    "sin-arena": grafo_de(sin_arena),
    # v73: VEC ya se acepta; paquete invalido no.
    "vec-pack-sobrante": grafo_de(
        [N("REGISTRO"),
         N("VEC", 0, voidc.pack_vec_reg("ADDQ", 1) | 128),
         N("CONST", 7, 0), N("EXIT", 7)]),
    # v68: READFILE con llave ya se acepta; sin
    # llave sigue rechazado exit 9.
    "readfile-sin-llave": grafo_de(
        [N("REGISTRO"),
         N("READFILE", 0, 1), N("CONST", 7, 0),
         N("EXIT", 7)]),
    "op-red-epoll-sin-llave": grafo_de([N("REGISTRO"),
                        N("RED", 0, 10), N("CONST", 7, 0),
                        N("EXIT", 7)]),
    "etiqueta-dup": grafo_de(
        [N("REGISTRO"), N("LABEL", 1), N("LABEL", 1),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "etiqueta-ausente": grafo_de(
        [N("REGISTRO"), N("JMP", 99),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "registro-8": grafo_de(
        [N("REGISTRO"), N("CONST", 8, 1),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "indexada-mala": grafo_de(
        [N("REGISTRO"), N("ARENA"),
         N("LOAD64X", 0, 1 << 40),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "sin-exit": grafo_de([N("REGISTRO"),
                          N("CONST", 0, 1)]),
    "forma-2": voidc.encode(voidc.con_huella(
        [(O["FORMA"], 2, 0)] + base)),
    "sin-huella": voidc.encode(
        [(O["FORMA"], 3, 0)] + base),
    "varint-no-canonico": (
        b"\xa7\x02" + bytes([len(base) + 2 | 0x80, 0])
        + grafo_base[3:]),
    "varint-overflow": b"\xa7\x02\xff\xff\xff\xff\xff"
                       b"\xff\xff\xff\xff\x7f",
    "nodos-de-mas": b"\xa7\x02"
                    + voidc.varint(hv.MAXN + 1),
    "entrada-de-mas": b"\xa7\x02" + b"\x00" * hv.IN_CAP,
}
for nombre, grafo in rechazos.items():
    r = compila_arm(grafo)
    assert r.returncode == 9, (nombre, r.returncode)
    assert r.stdout == b"", (nombre, r.stdout[:32])
    assert hv.compila_oraculo(grafo) is None, nombre
print(f"rechazos exit 9 sin salida: {len(rechazos)} casos")

# Bench honesto: compilar iam-general en ARM
# simulado contra oraculo Python en proceso y
# voidc-auto x86 proceso entero; emitido IAM
# simulado contra x86 nativo. ARM nativo en Termux
# no se mide aqui: el simulador no es el telefono.
texto_iam = open(os.path.join(EJ, "iam-general.signos"),
                 encoding="utf-8").read()
grafo_iam = voidc.encode(voidc.de_signos(texto_iam))
t_arm, t_py, t_x86 = [], [], []
for _ in range(11):
    t0 = time.perf_counter()
    r = compila_arm(grafo_iam)
    t_arm.append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0
    t0 = time.perf_counter()
    assert hv.compila_oraculo(grafo_iam) == r.stdout
    t_py.append((time.perf_counter() - t0) * 1000)
    ruta = "/tmp/void-v67-bench-iam"
    with open(ruta, "wb") as f:
        f.write(grafo_iam)
    t0 = time.perf_counter()
    subprocess.run([AUTO, ruta], check=True,
                   capture_output=True, text=True)
    t_x86.append((time.perf_counter() - t0) * 1000)
print(f"bench compilar iam: voidc-arm64 simulado "
      f"{statistics.median(t_arm):.2f} ms proceso, "
      f"oraculo Python {statistics.median(t_py):.2f} ms "
      f"en proceso, voidc-auto x86 "
      f"{statistics.median(t_x86):.2f} ms proceso, "
      f"mediana intercalada de 11")
elf_iam = compila_arm(grafo_iam).stdout
t_sim, t_nat = [], []
for _ in range(5):
    t0 = time.perf_counter()
    r2 = corre_emitido(elf_iam, "iam-bench")
    t_sim.append((time.perf_counter() - t0) * 1000)
    t0 = time.perf_counter()
    subprocess.run([os.path.join(EJ, "iam-general")],
                   check=True, capture_output=True,
                   text=True)
    t_nat.append((time.perf_counter() - t0) * 1000)
print(f"bench iam emitido: ARM simulado "
      f"{statistics.median(t_sim):.1f} ms "
      f"({r2.stderr.decode().strip()}) contra x86 "
      f"nativo {statistics.median(t_nat):.1f} ms, "
      f"mediana de 5; simulador no es Termux")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v66.py")],
               check=True, timeout=3600)
print("regresion verifica_v66 completa verde "
      "(encadena v65..v57..)")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v67 OK")
