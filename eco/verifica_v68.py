#!/usr/bin/env python3
# Verifica void v68 disco con llave en ARM:
# voidc-arm64 acepta READFILE solo con
# LLAVE_DISCO_LEER y WRITEFILE solo con
# LLAVE_DISCO_ESCRIBIR (SIN_DISCO prohibe ambos,
# READFILE a==b no compila), rechaza exit 9 sin
# salida sin llave, y emite codigo ARM64 con la
# semantica exacta x86: unico camino argv[1],
# READFILE mmap solo lectura a=base b=tamano,
# WRITEFILE crea/trunca 0644 una escritura y
# cierra, fallo al abrir/mmap exit 3. Oraculo de
# bytes en hace_voidc_arm, oraculo semantico
# independiente aqui, simulador AArch64 en C con
# openat/fstat/mmap/write/close reales sobre
# archivo real, comparacion contra el binario x86
# de voidc-auto con el mismo grafo, bench honesto,
# punto fijo doble y regresion verifica_v67
# completa (encadena v66..v57..). Sin emojis.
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
print(f"eco/voidc-arm64: {len(datos)} B, {insns} "
      f"instrucciones ARM64, sha256 "
      f"{hashlib.sha256(datos).hexdigest()[:16]}, "
      f"copia prueba-termux identica")

# Punto fijo doble intacto (voidc y signos gen1=gen2).
def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v68-{nombre}{sufijo}"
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

# Simulador AArch64 independiente en C, como el de
# v67 mas argv en la pila y syscalls de disco reales:
# openat 56, close 57, fstat 80, mmap 222 con fd
# (pread al bump, largo 0 = -EINVAL como el kernel),
# write 64 a fd real o stdout, read 63. El archivo
# es real en el host; el guest solo ve argv[1].
# Limite honesto: mmap con fd copia el contenido,
# no modela SIGBUS/EFAULT si el archivo se trunca
# despues de mapearlo (el kernel real si).
# Uso: sim elf [archivo|-] [tope-pasos].
SIM_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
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
  /* argv guest: cadenas en 0x3F80000, pila al tope */
  const char*arg1=(argc>2&&strcmp(argv[2],"-"))?argv[2]:0;
  uint64_t s0=0x3F80000, s1=0x3F80200;
  strcpy((char*)mem+s0,"programa");
  if(arg1) strcpy((char*)mem+s1,arg1);
  R[31]=sizeof(mem)-256;
  uint64_t gargc=arg1?2:1;
  memcpy(mem+R[31],&gargc,8);
  memcpy(mem+R[31]+8,&s0,8);
  uint64_t p1=arg1?s1:0;
  memcpy(mem+R[31]+16,&p1,8);
  long pc=(entry-0x400000-120)/4;
  long long steps=0; long long cap=4000000000LL;
  if(argc>3) cap=atoll(argv[3]);
  while(1){
    if(++steps>cap){fprintf(stderr,"pasos\n");return 8;}
    if(pc<0||pc>=nw){fprintf(stderr,"pc %ld\n",pc);return 6;}
    uint32_t w=code[pc]; int rt=w&31, rn=(w>>5)&31, rm=(w>>16)&31;
    if(w==0xD4000001){
      if(R[8]==93){ fprintf(stderr,"exit=%llu pasos=%lld\n",(unsigned long long)R[0],steps); return (int)(R[0]&255); }
      else if(R[8]==64){
        if(R[1]+R[2]>sizeof(mem))return 6;
        if(R[0]==1){ fwrite(mem+R[1],1,R[2],stdout); fflush(stdout); R[0]=R[2]; }
        else { ssize_t k=write((int)R[0],mem+R[1],R[2]); R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k; }
      }
      else if(R[8]==63){
        if(R[1]+R[2]>sizeof(mem))return 6;
        ssize_t k=read((int)R[0],mem+R[1],R[2]);
        R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k;
      }
      else if(R[8]==56){ /* openat */
        if(R[1]==0||R[1]>=sizeof(mem)) R[0]=(uint64_t)-14;
        else { int fd=open((char*)mem+R[1],(int)R[2],(mode_t)R[3]);
               R[0]=fd<0?(uint64_t)-(int64_t)errno:(uint64_t)fd; }
      }
      else if(R[8]==57){ /* close */
        int k=close((int)R[0]);
        R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(R[8]==80){ /* fstat: st_mode +16, st_size +48 */
        struct stat st;
        if(R[1]+128>sizeof(mem))return 6;
        if(fstat((int)R[0],&st)<0) R[0]=(uint64_t)-(int64_t)errno;
        else { memset(mem+R[1],0,128);
               uint32_t modo=st.st_mode; int64_t tam=st.st_size;
               memcpy(mem+R[1]+16,&modo,4);
               memcpy(mem+R[1]+48,&tam,8);
               R[0]=0; }
      }
      else if(R[8]==222){ /* mmap */
        uint64_t len=R[1];
        if(len==0) R[0]=(uint64_t)-22;
        else {
          uint64_t red=(len+4095)&~4095ULL;
          if(bump+red>sizeof(mem)-0x100000) R[0]=(uint64_t)-12;
          else if((int64_t)R[4]!=-1){
            uint64_t hecho=0; int mal=0;
            while(hecho<len){
              ssize_t k=pread((int)R[4],mem+bump+hecho,len-hecho,hecho);
              if(k<0){ mal=errno; break; }
              if(k==0) break;
              hecho+=k;
            }
            if(mal) R[0]=(uint64_t)-(int64_t)mal;
            else { if(hecho<len) memset(mem+bump+hecho,0,len-hecho);
                   R[0]=bump; bump+=red; }
          }
          else { R[0]=bump; bump+=red; }
        }
      }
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
with open("/tmp/sim_arm64_v68.c", "w") as f:
    f.write(SIM_C)
subprocess.run(["gcc", "-O2", "-o", "/tmp/sim_arm64_v68",
                "/tmp/sim_arm64_v68.c"], check=True)
SIM = "/tmp/sim_arm64_v68"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def grafo_de(nodos):
    return voidc.encode(voidc.con_huella(
        [(O["FORMA"], 3, 0)] + nodos))


def N(op, a=0, b=0):
    return (O[op], a, b)


def compila_arm(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=120)


def corre_emitido(elf, nombre, archivo=None):
    ruta = f"/tmp/void-v68-{nombre}-arm64"
    with open(ruta, "wb") as f:
        f.write(elf)
    return subprocess.run(
        [SIM, ruta, archivo if archivo else "-"],
        capture_output=True, timeout=600)


def compila_x86(grafo, nombre):
    ruta = f"/tmp/void-v68-{nombre}-x86"
    with open(ruta, "wb") as f:
        f.write(grafo)
    subprocess.run([AUTO, ruta], check=True,
                   capture_output=True, text=True)
    os.chmod(ruta, 0o755)
    return ruta


def corre_x86(ruta, archivo=None):
    cmd = [ruta] + ([archivo] if archivo else [])
    return subprocess.run(cmd, capture_output=True,
                          timeout=600)


# Oraculo semantico independiente: interpreta el
# grafo con un archivo virtual (contenido bytes, o
# None si no existe/sin argv). READFILE sin archivo
# o vacio sale 3; WRITEFILE sin destino sale 3.
def interpreta(nodos, contenido):
    etiquetas = {a: i for i, (op, a, b) in enumerate(nodos)
                 if op == O["LABEL"]}
    regs = [0] * 8
    mem = bytearray(1 << 26)
    bump = [0x100000]
    pila, llamadas, salida = [], [], []
    cmp_par = (0, 0)
    pc = pasos = 0

    def con_signo(v):
        return v - (1 << 64) if v >> 63 else v

    while True:
        pasos += 1
        assert pasos < 100000000
        if pc >= len(nodos):
            return salida, 0, contenido
        op, a, b = nodos[pc]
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
                return salida, 133, contenido
            regs[a] //= regs[b]
        elif op == O["MOD"]:
            if regs[b] == 0:
                return salida, 133, contenido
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
            bump[0] += (regs[b] + 4095) & ~4095
        elif op == O["PRINT"]:
            salida.append(str(regs[a]))
        elif op == O["EXIT"]:
            return salida, regs[a] & 255, contenido
        elif op == O["CALL"]:
            llamadas.append(pc)
            pc = etiquetas[a]
        elif op == O["RET"]:
            pc = llamadas.pop()
        elif op == O["PUSH"]:
            pila.append(regs[a])
        elif op == O["POP"]:
            regs[a] = pila.pop()
        elif op == O["READFILE"]:
            if not contenido:
                return salida, 3, contenido
            regs[a] = bump[0]
            mem[bump[0]:bump[0] + len(contenido)] = \
                contenido
            bump[0] += (len(contenido) + 4095) & ~4095
            regs[b] = len(contenido)
        elif op == O["WRITEFILE"]:
            if contenido is None:
                return salida, 3, contenido
            contenido = bytes(
                mem[regs[a]:regs[a] + regs[b]])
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


def caso_disco(nombre, nodos, inicial):
    # inicial: bytes (archivo existe) o None (no
    # existe, WRITEFILE lo crea). Compara ARM
    # simulado, x86 nativo y oraculo semantico en
    # salida, exit y contenido final del archivo.
    grafo = grafo_de(nodos)
    r = compila_arm(grafo)
    assert r.returncode == 0, (nombre, r.returncode,
                               r.stderr)
    assert r.stdout == hv.compila_oraculo(grafo), nombre
    esperado = interpreta(
        nodos, inicial if inicial is not None else b"")
    with tempfile.TemporaryDirectory() as td:
        rutas = {}
        for lado in ("arm", "x86"):
            ruta = os.path.join(td, lado + ".bin")
            if inicial is not None:
                with open(ruta, "wb") as f:
                    f.write(inicial)
            rutas[lado] = ruta
        r_arm = corre_emitido(r.stdout, nombre,
                              rutas["arm"])
        r_x86 = corre_x86(compila_x86(grafo, nombre),
                          rutas["x86"])
        finales = {}
        for lado, ruta in rutas.items():
            finales[lado] = (open(ruta, "rb").read()
                             if os.path.exists(ruta)
                             else None)
        modo = (os.stat(rutas["arm"]).st_mode & 0o777
                if os.path.exists(rutas["arm"]) else None)
    salida_arm = r_arm.stdout.decode().strip().splitlines()
    salida_x86 = r_x86.stdout.decode().strip().splitlines()
    assert (salida_arm, r_arm.returncode) == \
        (esperado[0], esperado[1]), \
        (nombre, salida_arm, r_arm.returncode, esperado)
    assert (salida_x86, r_x86.returncode) == \
        (esperado[0], esperado[1]), \
        (nombre, "x86", salida_x86, r_x86.returncode)
    assert finales["arm"] == esperado[2], \
        (nombre, "archivo arm", finales["arm"],
         esperado[2])
    assert finales["x86"] == esperado[2], \
        (nombre, "archivo x86")
    print(f"{nombre}: ELF {len(r.stdout)} B exacto, "
          f"exit {r_arm.returncode} salida {salida_arm} "
          f"archivo final {len(esperado[2])} B "
          f"modo {oct(modo) if modo else '-'} "
          f"ARM==x86==oraculo")
    return r.stdout, modo


# Lector: tamano, suma, primer y ultimo byte.
def lector_nodos(indexado=False):
    nodos = [N("REGISTRO"), N("LLAVE_DISCO_LEER"),
             N("READFILE", 0, 1), N("PRINT", 1),
             N("CONST", 2, 0), N("CONST", 3, 0),
             N("LABEL", 1),
             N("CMP", 2, 1), N("JAE", 2)]
    if indexado:
        nodos += [N("LOAD8X", 5, voidc.pack_x(0, 2, 1, 0))]
    else:
        nodos += [N("MOV", 4, 0), N("ADD", 4, 2),
                  N("LOAD8", 5, 4)]
    nodos += [N("ADD", 3, 5),
              N("CONST", 7, 1), N("ADD", 2, 7),
              N("JMP", 1),
              N("LABEL", 2), N("PRINT", 3),
              N("LOAD8", 5, 0), N("PRINT", 5),
              N("MOV", 4, 0), N("ADD", 4, 1),
              N("CONST", 7, 1), N("SUB", 4, 7),
              N("LOAD8", 5, 4), N("PRINT", 5),
              N("CONST", 7, 0), N("EXIT", 7)]
    return nodos


contenido = bytes(range(256)) * 3 + b"\x00\xff\nvoid\x00"
caso_disco("lector", lector_nodos(), contenido)
caso_disco("lector-indexado", lector_nodos(True),
           contenido)
caso_disco("lector-un-byte", lector_nodos(), b"\xa7")

# Escritor: patron en arena, trunca archivo largo.
escritor = [N("REGISTRO"), N("ARENA"),
            N("LLAVE_DISCO_ESCRIBIR"),
            N("CONST", 7, 64), N("ALLOC", 6, 7),
            N("CONST", 2, 0),
            N("LABEL", 1),
            N("CONST", 7, 40), N("CMP", 2, 7),
            N("JAE", 2),
            N("MOV", 0, 2), N("CONST", 7, 7),
            N("MUL", 0, 7), N("CONST", 7, 3),
            N("ADD", 0, 7),
            N("STORE8X", 0, voidc.pack_x(6, 2, 1, 0)),
            N("CONST", 7, 1), N("ADD", 2, 7),
            N("JMP", 1),
            N("LABEL", 2),
            N("WRITEFILE", 6, 2), N("PRINT", 2),
            N("CONST", 7, 0), N("EXIT", 7)]
caso_disco("escritor-trunca", escritor, b"X" * 200)
_, modo = caso_disco("escritor-crea", escritor, None)
mascara = os.umask(0)
os.umask(mascara)
assert modo == (0o644 & ~mascara), (oct(modo),
                                     oct(mascara))
print(f"escritor-crea: modo {oct(modo)} = 0644 "
      f"menos umask {oct(mascara)}")

# Copia transforma en el mismo argv[1]: lee, copia
# byte+1 a arena, escribe truncando el mismo camino.
copia_nodos = [N("REGISTRO"), N("ARENA"),
               N("LLAVE_DISCO_LEER"),
               N("LLAVE_DISCO_ESCRIBIR"),
               N("READFILE", 0, 1),
               N("ALLOC", 6, 1),
               N("CONST", 2, 0), N("CONST", 3, 0),
               N("LABEL", 1),
               N("CMP", 2, 1), N("JAE", 2),
               N("LOAD8X", 5, voidc.pack_x(0, 2, 1, 0)),
               N("CONST", 7, 1), N("ADD", 5, 7),
               N("CONST", 7, 255), N("AND", 5, 7),
               N("ADD", 3, 5),
               N("STORE8X", 5, voidc.pack_x(6, 2, 1, 0)),
               N("CONST", 7, 1), N("ADD", 2, 7),
               N("JMP", 1),
               N("LABEL", 2),
               N("WRITEFILE", 6, 1),
               N("PRINT", 1), N("PRINT", 3),
               N("CONST", 7, 0), N("EXIT", 7)]
caso_disco("copia-transforma", copia_nodos,
           b"hola void\x00\xff\xfe" * 17)

# Escribe y lee de vuelta en el mismo programa.
escribe_lee = [N("REGISTRO"), N("ARENA"),
               N("LLAVE_DISCO_LEER"),
               N("LLAVE_DISCO_ESCRIBIR"),
               N("CONST", 7, 64), N("ALLOC", 6, 7),
               N("CONST", 0,
                 int.from_bytes(b"hola voi", "little")),
               N("STORE64", 6, 0),
               N("MOV", 4, 6), N("CONST", 7, 8),
               N("ADD", 4, 7), N("CONST", 0, ord("d")),
               N("STORE8", 4, 0),
               N("CONST", 2, 9), N("WRITEFILE", 6, 2),
               N("READFILE", 0, 1), N("PRINT", 1),
               N("CONST", 2, 0), N("CONST", 3, 0),
               N("LABEL", 1),
               N("CMP", 2, 1), N("JAE", 2),
               N("LOAD8X", 5, voidc.pack_x(0, 2, 1, 0)),
               N("ADD", 3, 5),
               N("CONST", 7, 1), N("ADD", 2, 7),
               N("JMP", 1),
               N("LABEL", 2), N("PRINT", 3),
               N("CONST", 7, 0), N("EXIT", 7)]
caso_disco("escribe-y-lee", escribe_lee, b"viejo" * 40)

# Doble escritura: la segunda trunca la primera.
doble = [N("REGISTRO"), N("ARENA"),
         N("LLAVE_DISCO_ESCRIBIR"),
         N("CONST", 7, 64), N("ALLOC", 6, 7),
         N("CONST", 0, 0x4141414141414141),
         N("STORE64", 6, 0),
         N("MOV", 4, 6), N("CONST", 7, 8),
         N("ADD", 4, 7), N("STORE64", 4, 0),
         N("CONST", 2, 30), N("WRITEFILE", 6, 2),
         N("CONST", 0, 0x4242424242),
         N("STORE64", 6, 0),
         N("CONST", 2, 5), N("WRITEFILE", 6, 2),
         N("PRINT", 2),
         N("CONST", 7, 0), N("EXIT", 7)]
caso_disco("doble-escritura", doble, b"Z" * 100)

# Registros preservados, CALL/PUSH/POP con disco:
# centinelas en 2..6 sobreviven READFILE dentro de
# funcion y WRITEFILE despues.
preserva = [N("REGISTRO"), N("ARENA"),
            N("LLAVE_DISCO_LEER"),
            N("LLAVE_DISCO_ESCRIBIR")]
for r in range(2, 7):
    preserva += [N("CONST", r, 1000 + r)]
preserva += [N("PUSH", 2), N("CALL", 10),
             N("POP", 2),
             N("PRINT", 1),
             N("PRINT", 2), N("PRINT", 3),
             N("PRINT", 4), N("PRINT", 5),
             N("PRINT", 6),
             # Escribe desde arena, no desde el mmap:
             # truncar el archivo invalida su mmap en
             # el kernel real (write EFAULT, archivo
             # vacio, igual x86/ARM) y el simulador,
             # que copia al mapear, no modela eso.
             N("CONST", 7, 64), N("ALLOC", 0, 7),
             N("CONST", 7, ord("Q")),
             N("STORE8", 0, 7),
             N("CONST", 7, 1), N("WRITEFILE", 0, 7),
             N("PRINT", 2), N("PRINT", 6),
             N("CONST", 7, 0), N("EXIT", 7),
             N("LABEL", 10),
             N("READFILE", 0, 1), N("RET")]
caso_disco("preserva-registros", preserva,
           b"centinela\x00\x01\x02")

# READFILE en registros altos (7=base, 6=tamano) y
# WRITEFILE largo cero que trunca a vacio.
lector76 = [N("REGISTRO"), N("LLAVE_DISCO_LEER"),
            N("READFILE", 7, 6), N("PRINT", 6),
            N("LOAD8", 5, 7), N("PRINT", 5),
            N("CONST", 7, 0), N("EXIT", 7)]
caso_disco("lector-regs-7-6", lector76, b"\x2a\x00\xff")
escritor0 = [N("REGISTRO"), N("ARENA"),
             N("LLAVE_DISCO_ESCRIBIR"),
             N("CONST", 7, 64), N("ALLOC", 6, 7),
             N("CONST", 2, 0), N("WRITEFILE", 6, 2),
             N("PRINT", 2),
             N("CONST", 7, 0), N("EXIT", 7)]
caso_disco("escritor-largo-cero", escritor0, b"Y" * 50)

# Archivo grande 1 MiB: suma exacta ARM/x86/oraculo.
grande = bytes(((i * 31 + 7) & 255)
               for i in range(1 << 20))
caso_disco("lector-1mib", lector_nodos(), grande)

# Errores en corrida: exit 3, salida previa intacta,
# igual que x86. PRINT 111 antes, 222 nunca sale.
def caso_error(nombre, nodos, prepara):
    grafo = grafo_de(nodos)
    r = compila_arm(grafo)
    assert r.returncode == 0, (nombre, r.returncode)
    assert r.stdout == hv.compila_oraculo(grafo), nombre
    with tempfile.TemporaryDirectory() as td:
        ruta_arm, ruta_x86 = prepara(td)
        r_arm = corre_emitido(r.stdout, nombre, ruta_arm)
        r_x86 = corre_x86(compila_x86(grafo, nombre),
                          ruta_x86)
    for lado, rr in (("arm", r_arm), ("x86", r_x86)):
        assert rr.returncode == 3, (nombre, lado,
                                    rr.returncode)
        assert rr.stdout.decode().strip().splitlines() \
            == ["111"], (nombre, lado, rr.stdout)
    print(f"{nombre}: exit 3 ARM==x86, salida previa "
          f"[111] intacta")


def nodos_error(efecto):
    llave = ("LLAVE_DISCO_LEER" if efecto == "READFILE"
             else "LLAVE_DISCO_ESCRIBIR")
    nodos = [N("REGISTRO"), N("ARENA"), N(llave),
             N("CONST", 0, 111), N("PRINT", 0)]
    if efecto == "READFILE":
        nodos += [N("READFILE", 0, 1)]
    else:
        nodos += [N("CONST", 7, 64), N("ALLOC", 6, 7),
                  N("CONST", 2, 4), N("WRITEFILE", 6, 2)]
    nodos += [N("CONST", 0, 222), N("PRINT", 0),
              N("CONST", 7, 0), N("EXIT", 7)]
    return nodos


caso_error("leer-inexistente", nodos_error("READFILE"),
           lambda td: (os.path.join(td, "no-arm.bin"),
                       os.path.join(td, "no-x86.bin")))
caso_error("leer-sin-argv", nodos_error("READFILE"),
           lambda td: (None, None))
caso_error("escribir-sin-argv", nodos_error("WRITEFILE"),
           lambda td: (None, None))


def prepara_vacio(td):
    rutas = []
    for lado in ("arm", "x86"):
        ruta = os.path.join(td, lado + ".bin")
        open(ruta, "wb").close()
        rutas.append(ruta)
    return rutas


caso_error("leer-vacio", nodos_error("READFILE"),
           prepara_vacio)


def prepara_dir(td):
    rutas = []
    for lado in ("arm", "x86"):
        ruta = os.path.join(td, lado)
        os.mkdir(ruta)
        rutas.append(ruta)
    return rutas


caso_error("leer-directorio", nodos_error("READFILE"),
           prepara_dir)
caso_error("escribir-directorio",
           nodos_error("WRITEFILE"), prepara_dir)
caso_error("escribir-sin-directorio",
           nodos_error("WRITEFILE"),
           lambda td: (os.path.join(td, "no", "a.bin"),
                       os.path.join(td, "no", "x.bin")))

# Llaves/declaraciones sin efecto: aceptado y bytes
# identicos al programa sin declaraciones (sin
# prologo argv, como v67).
base = [N("REGISTRO"), N("CONST", 0, 5), N("PRINT", 0),
        N("CONST", 7, 0), N("EXIT", 7)]
elf_base = compila_arm(grafo_de(base)).stdout
for nombre, extra in (
        ("llave-leer-sola", [N("LLAVE_DISCO_LEER")]),
        ("llave-escribir-sola",
         [N("LLAVE_DISCO_ESCRIBIR")]),
        ("sin-disco-solo", [N("SIN_DISCO")]),
        ("ambas-llaves", [N("LLAVE_DISCO_LEER"),
                          N("LLAVE_DISCO_ESCRIBIR")])):
    grafo = grafo_de(extra + base)
    r = compila_arm(grafo)
    assert r.returncode == 0, nombre
    assert r.stdout == elf_base, nombre
    assert r.stdout == hv.compila_oraculo(grafo), nombre
    print(f"{nombre}: aceptado, ELF {len(r.stdout)} B "
          f"identico a sin-declaraciones")

# Rechazos del compilador: exit 9 sin un byte.
def con_efecto(decls, efecto):
    nodos = [N("REGISTRO")] + decls
    if efecto == "READFILE":
        nodos += [N("READFILE", 0, 1)]
    else:
        nodos += [N("WRITEFILE", 0, 1)]
    nodos += [N("CONST", 7, 0), N("EXIT", 7)]
    return grafo_de(nodos)


alterado = bytearray(grafo_de(
    [N("REGISTRO"), N("LLAVE_DISCO_LEER"),
     N("READFILE", 0, 1), N("CONST", 7, 0),
     N("EXIT", 7)]))
alterado[-3] ^= 1
rechazos = {
    "leer-sin-llave": con_efecto([], "READFILE"),
    "escribir-sin-llave": con_efecto([], "WRITEFILE"),
    "leer-llave-equivocada": con_efecto(
        [N("LLAVE_DISCO_ESCRIBIR")], "READFILE"),
    "escribir-llave-equivocada": con_efecto(
        [N("LLAVE_DISCO_LEER")], "WRITEFILE"),
    "leer-sin-disco": con_efecto(
        [N("LLAVE_DISCO_LEER"), N("SIN_DISCO")],
        "READFILE"),
    "escribir-sin-disco": con_efecto(
        [N("LLAVE_DISCO_ESCRIBIR"), N("SIN_DISCO")],
        "WRITEFILE"),
    "leer-a-igual-b": grafo_de(
        [N("REGISTRO"), N("LLAVE_DISCO_LEER"),
         N("READFILE", 3, 3), N("CONST", 7, 0),
         N("EXIT", 7)]),
    "leer-b-8": grafo_de(
        [N("REGISTRO"), N("LLAVE_DISCO_LEER"),
         N("READFILE", 0, 8), N("CONST", 7, 0),
         N("EXIT", 7)]),
    "leer-a-8": grafo_de(
        [N("REGISTRO"), N("LLAVE_DISCO_LEER"),
         N("READFILE", 8, 1), N("CONST", 7, 0),
         N("EXIT", 7)]),
    "escribir-b-8": grafo_de(
        [N("REGISTRO"), N("LLAVE_DISCO_ESCRIBIR"),
         N("WRITEFILE", 0, 8), N("CONST", 7, 0),
         N("EXIT", 7)]),
    "escribir-a-8": grafo_de(
        [N("REGISTRO"), N("LLAVE_DISCO_ESCRIBIR"),
         N("WRITEFILE", 8, 1), N("CONST", 7, 0),
         N("EXIT", 7)]),
    "disco-alterado": bytes(alterado),
    "op-archivo": grafo_de(
        [N("REGISTRO"), N("ARCHIVO", 0, 0),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "op-red-epoll-sin-llave": grafo_de(
        [N("REGISTRO"), N("RED", 0, 10),
         N("CONST", 7, 0), N("EXIT", 7)]),
}
for nombre, grafo in rechazos.items():
    r = compila_arm(grafo)
    assert r.returncode == 9, (nombre, r.returncode)
    assert r.stdout == b"", (nombre, r.stdout[:32])
    assert hv.compila_oraculo(grafo) is None, nombre
print(f"rechazos exit 9 sin salida: {len(rechazos)} casos")

# Bench honesto: compilar el grafo copia-transforma
# en ARM simulado contra oraculo Python en proceso y
# voidc-auto x86 proceso; lector 1 MiB emitido ARM
# simulado contra x86 nativo. El simulador no es
# Termux: ARM nativo en telefono queda por medir.
grafo_copia = grafo_de(copia_nodos)
t_arm, t_py, t_x86 = [], [], []
for _ in range(11):
    t0 = time.perf_counter()
    r = compila_arm(grafo_copia)
    t_arm.append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0
    t0 = time.perf_counter()
    assert hv.compila_oraculo(grafo_copia) == r.stdout
    t_py.append((time.perf_counter() - t0) * 1000)
    ruta = "/tmp/void-v68-bench-copia"
    with open(ruta, "wb") as f:
        f.write(grafo_copia)
    t0 = time.perf_counter()
    subprocess.run([AUTO, ruta], check=True,
                   capture_output=True, text=True)
    t_x86.append((time.perf_counter() - t0) * 1000)
print(f"bench compilar copia-disco: voidc-arm64 "
      f"simulado {statistics.median(t_arm):.2f} ms "
      f"proceso, oraculo Python "
      f"{statistics.median(t_py):.2f} ms en proceso, "
      f"voidc-auto x86 {statistics.median(t_x86):.2f} "
      f"ms proceso, mediana intercalada de 11")
elf_lector = compila_arm(grafo_de(lector_nodos())).stdout
x86_lector = compila_x86(grafo_de(lector_nodos()),
                         "bench-lector")
with tempfile.TemporaryDirectory() as td:
    ruta = os.path.join(td, "grande.bin")
    with open(ruta, "wb") as f:
        f.write(grande)
    t_sim, t_nat = [], []
    for _ in range(5):
        t0 = time.perf_counter()
        r2 = corre_emitido(elf_lector, "bench-lector",
                           ruta)
        t_sim.append((time.perf_counter() - t0) * 1000)
        assert r2.returncode == 0
        t0 = time.perf_counter()
        r3 = corre_x86(x86_lector, ruta)
        t_nat.append((time.perf_counter() - t0) * 1000)
        assert r3.stdout == r2.stdout
print(f"bench lector 1 MiB emitido: ARM simulado "
      f"{statistics.median(t_sim):.1f} ms "
      f"({r2.stderr.decode().strip()}) contra x86 "
      f"nativo {statistics.median(t_nat):.1f} ms, "
      f"mediana de 5; simulador no es Termux")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v67.py")],
               check=True, timeout=3600)
print("regresion verifica_v67 completa verde "
      "(encadena v66..v57..)")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v68 OK")
