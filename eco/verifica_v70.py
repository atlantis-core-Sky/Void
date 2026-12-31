#!/usr/bin/env python3
# Verifica void v70 epoll con layout traducido en
# ARM: voidc-arm64 acepta RED sub-ops 10..15 solo
# con LLAVE_RED (SIN_RED_ENVIAR lo prohibe aunque
# haya llave, paquete con bits sobrantes no
# compila), rechaza exit 9 sin salida sin llave, y
# emite codigo ARM64 con la semantica exacta x86:
# epoll_crea/agrega/cambia/quita/espera/espera0.
# El epoll_event del kernel ARM mide 16 B (events
# u32, hueco, dato u64 en +8); el layout void en
# arena sigue 12 B (events u32, dato u64 en +4).
# Ctl arma 16 B en pila; espera recibe en mmap
# temporal max*16 y compacta 16->12 al puntero del
# programa. Oraculo de bytes en hace_voidc_arm,
# oraculo semantico independiente aqui (sockets y
# select.epoll Python reales, layout 12 B),
# simulador AArch64 en C que emula syscalls epoll
# con layout guest ARM 16 B sobre epoll host real,
# comparacion contra x86 nativo con el mismo grafo
# (bordes-epoll, red-epoll 8 clientes, bordes
# red/evento), bench honesto, punto fijo doble y
# regresion verifica_v69 completa (encadena
# v68..v57..). Sin emojis.
import errno, hashlib, os, queue, select, socket
import statistics, struct, subprocess, sys, tempfile
import threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_arm, hace_eco, hace_todo
import hace_voidc_arm as hv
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
    ruta = f"/tmp/void-v70-{nombre}{sufijo}"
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
# v68 (argv en la pila, disco real) mas syscalls de
# red reales sobre 127.0.0.1 del host: epoll
# 20/21/22 con layout guest ARM 16 B traducido al
# epoll host, munmap 215, fcntl 25, ppoll 73,
# socket 198, bind 200, listen 201,
# accept 202, connect 203, getsockname 204,
# sendto 206, setsockopt 208, shutdown 210. Los
# punteros guest son offsets a mem y se traducen
# copiando sockaddr/pollfd/timespec al host; los
# fd guest son fd reales del proceso simulador.
# Limite honesto: mmap con fd copia el contenido,
# no modela SIGBUS/EFAULT si el archivo se trunca
# despues de mapearlo (el kernel real si).
# Uso: sim elf [archivo|-] [tope-pasos].
SIM_C = r'''
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/epoll.h>
#include <time.h>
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
      else if(R[8]==198){ /* socket */
        int fd=socket((int)R[0],(int)R[1],(int)R[2]);
        R[0]=fd<0?(uint64_t)-(int64_t)errno:(uint64_t)fd;
      }
      else if(R[8]==200||R[8]==203){ /* bind/connect */
        if(R[1]+16>sizeof(mem))return 6;
        int k=(R[8]==200)?bind((int)R[0],(struct sockaddr*)(mem+R[1]),(socklen_t)R[2])
                         :connect((int)R[0],(struct sockaddr*)(mem+R[1]),(socklen_t)R[2]);
        R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(R[8]==201){ /* listen */
        int k=listen((int)R[0],(int)R[1]);
        R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(R[8]==202){ /* accept, addr NULL */
        int fd=accept((int)R[0],0,0);
        R[0]=fd<0?(uint64_t)-(int64_t)errno:(uint64_t)fd;
      }
      else if(R[8]==204){ /* getsockname */
        if(R[1]+16>sizeof(mem)||R[2]+4>sizeof(mem))return 6;
        socklen_t len; memcpy(&len,mem+R[2],4);
        int k=getsockname((int)R[0],(struct sockaddr*)(mem+R[1]),&len);
        if(k<0) R[0]=(uint64_t)-(int64_t)errno;
        else { memcpy(mem+R[2],&len,4); R[0]=0; }
      }
      else if(R[8]==206){ /* sendto, dest NULL */
        if(R[1]+R[2]>sizeof(mem))return 6;
        ssize_t k=sendto((int)R[0],mem+R[1],R[2],(int)R[3],0,0);
        R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k;
      }
      else if(R[8]==208){ /* setsockopt */
        if(R[3]+R[4]>sizeof(mem))return 6;
        int k=setsockopt((int)R[0],(int)R[1],(int)R[2],mem+R[3],(socklen_t)R[4]);
        R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(R[8]==210){ /* shutdown */
        int k=shutdown((int)R[0],(int)R[1]);
        R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(R[8]==25){ /* fcntl */
        int k=fcntl((int)R[0],(int)R[1],(int)R[2]);
        R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k;
      }
      else if(R[8]==73){ /* ppoll: pollfd 8 B igual host */
        if(R[0]+R[1]*8>sizeof(mem)||R[1]>100000)return 6;
        struct timespec ts; struct timespec*tsp=0;
        if(R[2]){ if(R[2]+16>sizeof(mem))return 6;
                  memcpy(&ts,mem+R[2],16); tsp=&ts; }
        int k=ppoll((struct pollfd*)(mem+R[0]),(nfds_t)R[1],tsp,0);
        R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k;
      }
      else if(R[8]==20){ /* epoll_create1 */
        int fd=epoll_create1((int)R[0]);
        R[0]=fd<0?(uint64_t)-(int64_t)errno:(uint64_t)fd;
      }
      else if(R[8]==21){ /* epoll_ctl, evento guest 16 B */
        struct epoll_event ev; struct epoll_event*evp=0;
        if(R[3]){ if(R[3]+16>sizeof(mem))return 6;
                  uint32_t eventos; uint64_t dato;
                  memcpy(&eventos,mem+R[3],4);
                  memcpy(&dato,mem+R[3]+8,8);
                  ev.events=eventos; ev.data.u64=dato; evp=&ev; }
        int k=epoll_ctl((int)R[0],(int)R[1],(int)R[2],evp);
        R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(R[8]==22){ /* epoll_pwait, salida guest 16 B */
        int maximo=(int)R[2]; int timeout=(int)R[3];
        if(maximo<=0){ struct epoll_event dummy;
          int k=epoll_wait((int)R[0],&dummy,maximo,timeout);
          R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k; }
        else { if(R[1]+(uint64_t)maximo*16>sizeof(mem))return 6;
          struct epoll_event*evs=malloc(sizeof(*evs)*maximo);
          int k=epoll_wait((int)R[0],evs,maximo,timeout);
          if(k<0) R[0]=(uint64_t)-(int64_t)errno;
          else { for(int i=0;i<k;i++){
                   uint64_t base=R[1]+(uint64_t)i*16;
                   uint32_t eventos=evs[i].events;
                   uint32_t cero=0; uint64_t dato=evs[i].data.u64;
                   memcpy(mem+base,&eventos,4);
                   memcpy(mem+base+4,&cero,4);
                   memcpy(mem+base+8,&dato,8); }
                 R[0]=(uint64_t)k; }
          free(evs); }
      }
      else if(R[8]==215){ /* munmap: bump no reusa */
        R[0]=0;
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
    else if((w&0xFFC00000)==0xB9400000){ uint64_t a=base_of(rn)+4*((w>>10)&0xFFF); uint32_t v; memcpy(&v,mem+a,4); wr(rt,v); pc++; }
    else if((w&0xFFC00000)==0xB9000000){ uint64_t a=base_of(rn)+4*((w>>10)&0xFFF); uint32_t v=rd(rt); memcpy(mem+a,&v,4); pc++; }
    else if((w&0xFFE00C00)==0xF8000000){ int32_t d=(w>>12)&0x1FF; if(d>>8)d-=1<<9; uint64_t a=base_of(rn)+d; uint64_t v=rd(rt); memcpy(mem+a,&v,8); pc++; }
    else if((w>>24)==0xB4){ int32_t d=(w>>5)&0x7FFFF; if(d>>18)d-=1<<19; pc+=rd(rt)==0?d:1; }
    else if((w>>24)==0xB5){ int32_t d=(w>>5)&0x7FFFF; if(d>>18)d-=1<<19; pc+=rd(rt)!=0?d:1; }
    else { fprintf(stderr,"palabra %08x pc=%ld\n",w,pc); return 6; }
  }
}
'''
with open("/tmp/sim_arm64_v70.c", "w") as f:
    f.write(SIM_C)
subprocess.run(["gcc", "-O2", "-o", "/tmp/sim_arm64_v70",
                "/tmp/sim_arm64_v70.c"], check=True)
SIM = "/tmp/sim_arm64_v70"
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
    ruta = f"/tmp/void-v70-{nombre}-arm64"
    with open(ruta, "wb") as f:
        f.write(elf)
    return subprocess.run(
        [SIM, ruta, archivo if archivo else "-"],
        capture_output=True, timeout=600)


def compila_x86(grafo, nombre):
    ruta = f"/tmp/void-v70-{nombre}-x86"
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
# grafo con sockets Python reales en 127.0.0.1 y
# un archivo virtual (contenido bytes, o None si
# no existe/sin argv). RED deja resultado o
# -errno en el destino igual que la plantilla;
# READFILE sin archivo o vacio sale 3.
def interpreta(nodos, contenido=b"", cola=None):
    etiquetas = {a: i for i, (op, a, b) in enumerate(nodos)
                 if op == O["LABEL"]}
    regs = [0] * 8
    mem = bytearray(1 << 26)
    bump = [0x100000]
    pila, llamadas, salida = [], [], []
    cmp_par = (0, 0)
    pc = pasos = 0
    socks = {}
    epoll_datos = {}
    fileno_a_fd = {}
    siguiente_fd = [10]

    def con_signo(v):
        return v - (1 << 64) if v >> 63 else v

    def nuevo_fd(sock):
        fd = siguiente_fd[0]
        siguiente_fd[0] += 1
        socks[fd] = sock
        if isinstance(sock, socket.socket):
            fileno_a_fd[sock.fileno()] = fd
        return fd

    def red(sub, a, b):
        s0 = regs[(b >> 4) & 7]
        s1 = regs[(b >> 7) & 7]
        s2 = regs[(b >> 10) & 7]
        try:
            if sub in (0, 2):
                sock = socket.socket()
                try:
                    if sub == 0:
                        sock.setsockopt(
                            socket.SOL_SOCKET,
                            socket.SO_REUSEADDR, 1)
                        sock.bind(("127.0.0.1",
                                   s0 & 0xFFFF))
                        sock.listen(128)
                    else:
                        sock.connect(("127.0.0.1",
                                      s0 & 0xFFFF))
                except OSError:
                    sock.close()
                    raise
                return nuevo_fd(sock)
            if sub == 7:
                return espera(s0, s1, s2)
            if sub == 10:
                return nuevo_fd(select.epoll())
            if sub in (11, 12, 13, 14, 15):
                ep = socks.get(s0)
                if not isinstance(ep, select.epoll):
                    return -errno.EBADF
                if sub in (14, 15):
                    maximo = con_signo(s2)
                    if maximo <= 0:
                        return -errno.EINVAL
                    listos = ep.poll(
                        -1 if sub == 14 else 0,
                        maxevents=maximo)
                    datos = epoll_datos.get(s0, {})
                    for i, (fileno, eventos) in \
                            enumerate(listos):
                        fd = fileno_a_fd.get(fileno)
                        struct.pack_into(
                            "<IQ", mem, s1 + 12 * i,
                            eventos, datos.get(fd, 0))
                    return len(listos)
                destino = socks.get(s1)
                if destino is None:
                    return -errno.EBADF
                fileno = (destino.fileno()
                          if isinstance(
                              destino, socket.socket)
                          else s1)
                if sub == 11:
                    ep.register(fileno, s2 & 0xFFFFFFFF)
                elif sub == 12:
                    ep.modify(fileno, s2 & 0xFFFFFFFF)
                else:
                    ep.unregister(fileno)
                datos = epoll_datos.setdefault(s0, {})
                if sub == 13:
                    datos.pop(s1, None)
                else:
                    datos[s1] = s2 >> 32
                return 0
            sock = socks.get(s0)
            if sock is None:
                return -errno.EBADF
            if sub == 1:
                conn, _ = sock.accept()
                return nuevo_fd(conn)
            if sub == 3:
                datos = sock.recv(s2)
                mem[s1:s1 + len(datos)] = datos
                return len(datos)
            if sub == 4:
                return sock.send(
                    bytes(mem[s1:s1 + s2]))
            if sub == 5:
                if isinstance(sock, socket.socket):
                    fileno_a_fd.pop(sock.fileno(), None)
                sock.close()
                del socks[s0]
                epoll_datos.pop(s0, None)
                return 0
            if sub == 6:
                return sock.getsockname()[1]
            if sub == 8:
                sock.shutdown(s1)
                return 0
            if sub == 9:
                sock.setblocking(False)
                return 0
        except (OSError, OverflowError, ValueError) as e:
            return -(e.errno or errno.EINVAL)
        raise AssertionError(sub)

    def espera(ptr, nfds, timeout):
        # poll: fd i32, events i16, revents i16 por
        # entrada; timeout ms int32, negativo espera.
        timeout32 = timeout & 0xFFFFFFFF
        if timeout32 >> 31:
            timeout32 -= 1 << 32
        entradas = []
        for i in range(nfds):
            fd, eventos = struct.unpack_from(
                "<ih", mem, ptr + 8 * i)
            entradas.append([fd, eventos, 0])
        poller = select.poll()
        mapa = {}
        listos = 0
        for i, (fd, eventos, _) in enumerate(entradas):
            if fd < 0:
                continue
            sock = socks.get(fd)
            if sock is None:
                entradas[i][2] = 0x20       # POLLNVAL
                listos += 1
            else:
                poller.register(sock.fileno(), eventos)
                mapa[sock.fileno()] = i
        if not listos:
            ms = None if timeout32 < 0 else timeout32
            for fileno, revents in poller.poll(ms):
                entradas[mapa[fileno]][2] = revents
                listos += 1
        for i, (fd, eventos, revents) in enumerate(entradas):
            struct.pack_into("<ihh", mem, ptr + 8 * i,
                             fd, eventos, revents)
        return listos

    try:
        while True:
            pasos += 1
            assert pasos < 200000000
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
                if cola is not None:
                    cola.put(str(regs[a]))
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
            elif op == O["RED"]:
                regs[a] = red(b & 15, a, b) & M64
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
    finally:
        for sock in socks.values():
            try:
                sock.close()
            except OSError:
                pass


def nodos_de(prog):
    # prog de hace_todo: nodes[0] es FORMA.
    return prog.nodes[1:]


def grafo_prog(prog):
    return voidc.encode(voidc.con_huella(prog.nodes))


def compila_caso(nombre, grafo):
    r = compila_arm(grafo)
    assert r.returncode == 0, (nombre, r.returncode,
                               r.stderr)
    assert r.stdout == hv.compila_oraculo(grafo), nombre
    return r.stdout

def caso_self(nombre, grafo, nodos, contenido=None,
              normaliza=None, chequea=None):
    # Programa que se habla a si mismo o falla solo:
    # ARM simulado == x86 nativo == oraculo semantico
    # en salida (normalizada si fd/puerto varian),
    # exit y archivo final. ELF byte a byte oraculo.
    elf = compila_caso(nombre, grafo)
    esperado = interpreta(
        nodos, contenido if contenido is not None else b"")
    resultados = {}
    with tempfile.TemporaryDirectory() as td:
        rutas = {}
        for lado in ("arm", "x86"):
            ruta = os.path.join(td, lado + ".bin")
            if contenido is not None:
                with open(ruta, "wb") as f:
                    f.write(contenido)
            rutas[lado] = ruta if contenido is not None \
                else None
        r_arm = corre_emitido(elf, nombre, rutas["arm"])
        r_x86 = corre_x86(compila_x86(grafo, nombre),
                          rutas["x86"])
        for lado, r in (("arm", r_arm), ("x86", r_x86)):
            final = None
            if contenido is not None:
                final = open(rutas[lado], "rb").read() \
                    if os.path.exists(rutas[lado]) else None
            resultados[lado] = (
                r.stdout.decode().strip().splitlines()
                if r.stdout.strip() else [],
                r.returncode, final)
    resultados["oraculo"] = (esperado[0], esperado[1],
                             esperado[2]
                             if contenido is not None
                             else None)
    if normaliza:
        for lado in resultados:
            sal, cod, fin = resultados[lado]
            resultados[lado] = (normaliza(sal), cod, fin)
    assert resultados["arm"] == resultados["x86"], \
        (nombre, resultados)
    assert resultados["arm"] == resultados["oraculo"], \
        (nombre, resultados)
    if chequea:
        chequea(resultados["arm"][0])
    print(f"{nombre}: ELF {len(elf)} B exacto, exit "
          f"{resultados['arm'][1]} salida "
          f"{resultados['arm'][0]} ARM==x86==oraculo")
    return elf


def caso_peer(nombre, grafo, nodos, peer,
              contenido=None):
    # Servidor: imprime puerto efimero, el peer
    # Python habla con el. Compara salida tras el
    # puerto, exit, bytes que vio el peer y archivo
    # final en ARM simulado, x86 y oraculo.
    elf = compila_caso(nombre, grafo)
    resultados = {}
    with tempfile.TemporaryDirectory() as td:
        for lado in ("arm", "x86", "oraculo"):
            ruta = None
            if contenido is not None and lado != "oraculo":
                ruta = os.path.join(td, lado + ".bin")
                with open(ruta, "wb") as f:
                    f.write(contenido)
            if lado == "oraculo":
                cola = queue.Queue()
                caja = {}

                def corre_oraculo():
                    try:
                        caja["r"] = interpreta(
                            nodos,
                            contenido
                            if contenido is not None
                            else b"", cola)
                    except BaseException as e:
                        caja["e"] = e
                hilo = threading.Thread(
                    target=corre_oraculo, daemon=True)
                hilo.start()
                puerto = int(cola.get(timeout=30))
                visto = peer(puerto)
                hilo.join(timeout=120)
                assert not hilo.is_alive(), nombre
                assert "e" not in caja, (nombre, caja["e"])
                salida, codigo, final = caja["r"]
                if contenido is None:
                    final = None
            else:
                if lado == "arm":
                    ruta_elf = f"/tmp/void-v70-{nombre}-arm64"
                    with open(ruta_elf, "wb") as f:
                        f.write(elf)
                    cmd = [SIM, ruta_elf,
                           ruta if ruta else "-"]
                else:
                    cmd = [compila_x86(grafo, nombre)]
                    if ruta:
                        cmd.append(ruta)
                proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True)
                vigilante = threading.Timer(
                    120, proc.kill)
                vigilante.start()
                try:
                    linea = proc.stdout.readline()
                    assert linea, (nombre, lado, "sin puerto")
                    puerto = int(linea)
                    visto = peer(puerto)
                    resto, err = proc.communicate(
                        timeout=120)
                finally:
                    vigilante.cancel()
                    if proc.poll() is None:
                        proc.kill()
                codigo = proc.returncode
                salida = [linea.strip()] + \
                    resto.strip().splitlines() \
                    if resto.strip() else [linea.strip()]
                final = open(ruta, "rb").read() \
                    if ruta and os.path.exists(ruta) \
                    else None
            assert 0 < puerto < 65536, (nombre, puerto)
            resultados[lado] = (salida[1:], codigo,
                                visto, final)
    assert resultados["arm"] == resultados["x86"], \
        (nombre, resultados)
    assert resultados["arm"] == resultados["oraculo"], \
        (nombre, resultados)
    sal, cod, visto, _ = resultados["arm"]
    print(f"{nombre}: ELF {len(elf)} B exacto, exit "
          f"{cod} salida tras puerto {sal} peer vio "
          f"{len(visto) if isinstance(visto, (bytes, list)) else visto} "
          f"ARM==x86==oraculo")
    return elf


def caso_cliente(nombre, construye, servidor_peer):
    # Cliente void contra servidor Python: el puerto
    # va en el grafo, se reconstruye por lado.
    resultados = {}
    for lado in ("arm", "x86", "oraculo"):
        puerto, fin = servidor_peer()
        grafo, nodos = construye(puerto)
        elf = compila_caso(nombre, grafo)
        if lado == "oraculo":
            salida, codigo, _ = interpreta(nodos)
        elif lado == "arm":
            r = corre_emitido(elf, nombre)
            salida = r.stdout.decode().strip().splitlines()
            codigo = r.returncode
        else:
            r = corre_x86(compila_x86(grafo, nombre))
            salida = r.stdout.decode().strip().splitlines()
            codigo = r.returncode
        resultados[lado] = (salida, codigo, fin())
    assert resultados["arm"] == resultados["x86"], \
        (nombre, resultados)
    assert resultados["arm"] == resultados["oraculo"], \
        (nombre, resultados)
    print(f"{nombre}: exit {resultados['arm'][1]} "
          f"salida {resultados['arm'][0]} "
          f"ARM==x86==oraculo")

def u64(v):
    v = int(v)
    return v - (1 << 64) if v >= (1 << 63) else v


def normaliza_puerto(salida, idx=0):
    salida = list(salida)
    assert 0 < int(salida[idx]) < 65536, salida
    salida[idx] = "puerto"
    return salida


# Bordes reales de hace_todo: centinelas, destino
# == fuente, EADDRINUSE/EBADF/ECONNREFUSED exactos.
prog = hace_todo.bordes_red()
caso_self(
    "bordes-red", grafo_prog(prog), nodos_de(prog),
    normaliza=lambda s: normaliza_puerto(s, 5),
    chequea=lambda s: (
        (_ for _ in ()).throw(AssertionError(s))
        if s[:5] != ["111", "222", "0", "555", "666"]
        or [u64(v) for v in s[6:]]
        != [-98, -9, 0, -111, 1] else None))

# Bordes poll/apaga/suelta contra si mismo:
# POLLIN/POLLHUP, EOF, poll vacio, POLLNVAL, -9.
prog = hace_todo.bordes_evento()


def normaliza_bordes_evento(salida):
    salida = normaliza_puerto(salida, 0)
    assert int(salida[1]) >= 0 and int(salida[2]) >= 0
    salida[1] = salida[2] = "fd"
    return salida


caso_self(
    "bordes-evento", grafo_prog(prog), nodos_de(prog),
    normaliza=normaliza_bordes_evento,
    chequea=lambda s: (
        (_ for _ in ()).throw(AssertionError(s))
        if len(s) != 19 or s[3] != "0" or s[4] != "0"
        or s[5] != "1" or not int(s[6]) & 1
        or s[7] != "0" or s[11] != "0" or s[12] != "0"
        or s[13] != "1" or s[14] != "32"
        or u64(s[15]) != -9 or u64(s[16]) != -9
        or s[17] != "0" or s[18] != "0" else None))



# Bordes epoll reales contra si mismo: crea,
# agrega duplicado -17, espera0 vacio/evento con
# dato 777, EOF, cambia, quita, quita ausente -2,
# epfd/fd malos -9. Layout arena 12 B.
prog = hace_todo.bordes_epoll()


def normaliza_bordes_epoll(salida):
    salida = normaliza_puerto(salida, 0)
    for i in (1, 5, 9):
        assert int(salida[i]) >= 0, salida
        salida[i] = "fd"
    return salida


caso_self(
    "bordes-epoll", grafo_prog(prog), nodos_de(prog),
    normaliza=normaliza_bordes_epoll,
    chequea=lambda s: (
        (_ for _ in ()).throw(AssertionError(s))
        if len(s) != 27 or s[2] != "0"
        or u64(s[3]) != -17 or s[4] != "0"
        or s[6] != "1" or s[7] != "1" or s[8] != "777"
        or s[10] != "0" or s[11] != "0" or s[12] != "1"
        or not int(s[13]) & 1 or s[14] != "888"
        or s[15] != "0" or s[16] != "0" or s[17] != "0"
        or u64(s[18]) != -2 or s[19] != "0"
        or u64(s[20]) != -9 or u64(s[21]) != -9
        or s[22:] != ["0"] * 5 else None))

# Layout multi-evento: dos listos a la vez deben
# quedar compactos en 12 B por entrada y el
# centinela tras 2*12 B intacto. Si ARM escribiera
# el epoll_event crudo de 16 B, la segunda entrada
# y el centinela saldrian corridos. Max 0/-1 da
# -22 exacto del kernel.
p = hace_todo.P()
p.llave_red().arena(8192)


def guarda(off, reg):
    p.mov(6, 0).const(7, off).n("ADD", 6, 7)
    p.n("STORE64", 6, reg)
    return p


def carga(reg, off):
    p.mov(6, 0).const(7, off).n("ADD", 6, 7)
    p.n("LOAD64", reg, 6)
    return p


p.const(4, 0).red_escucha(1, 4)
guarda(0, 1)
p.red_puerto(4, 1)
guarda(48, 4)
p.epoll_crea(2)
guarda(8, 2)
carga(4, 48).red_conecta(3, 4)
guarda(16, 3)
carga(1, 0).red_acepta(3, 1)
guarda(24, 3)
carga(4, 48).red_conecta(3, 4)
guarda(32, 3)
carga(1, 0).red_acepta(3, 1)
guarda(40, 3)
carga(2, 8); carga(3, 24)
p.const(4, 1 | (4000000000 << 32))
p.epoll_agrega(4, 2, 3, 4).n("PRINT", 4)
carga(2, 8); carga(3, 40)
p.const(4, 1 | (777 << 32))
p.epoll_agrega(4, 2, 3, 4).n("PRINT", 4)
# Byte en cada cliente; centinela en eventos+24.
for off_cliente, byte in ((16, 65), (32, 66)):
    carga(3, off_cliente)
    p.mov(6, 0).const(7, 1024).n("ADD", 6, 7)
    p.const(7, byte).n("STORE8", 6, 7)
    p.const(7, 1).red_escribe(7, 3, 6, 7)
p.mov(6, 0).const(7, 512 + 24).n("ADD", 6, 7)
p.const(7, 0x1122334455667788).n("STORE64", 6, 7)
carga(2, 8)
p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
p.const(5, 4).epoll_espera0(4, 2, 6, 5).n("PRINT", 4)
for entrada in (512, 524):
    p.const(6, 0).loadx(4, 0, 6, 1, entrada)
    p.const(7, 0xFFFFFFFF).n("AND", 4, 7).n("PRINT", 4)
    p.const(6, 0).loadx(4, 0, 6, 1, entrada + 4)
    p.n("PRINT", 4)
p.const(6, 0).loadx(4, 0, 6, 1, 512 + 24).n("PRINT", 4)
carga(2, 8)
p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
p.const(5, 0).epoll_espera0(4, 2, 6, 5).n("PRINT", 4)
carga(2, 8)
p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
p.const(5, -1).epoll_espera0(4, 2, 6, 5).n("PRINT", 4)
for off in (16, 24, 32, 40, 0, 8):
    carga(3, off).red_cierra(4, 3).n("PRINT", 4)
p.salir()


def normaliza_layout_epoll(salida):
    salida = list(salida)
    pares = sorted([(salida[3], salida[4]),
                    (salida[5], salida[6])],
                   key=lambda par: int(par[1]))
    salida[3:7] = [pares[0][0], pares[0][1],
                   pares[1][0], pares[1][1]]
    return salida


caso_self(
    "epoll-layout-12b", grafo_prog(p), nodos_de(p),
    normaliza=normaliza_layout_epoll,
    chequea=lambda s: (
        (_ for _ in ()).throw(AssertionError(s))
        if s[:3] != ["0", "0", "2"]
        or s[3] != "1" or s[4] != "777"
        or s[5] != "1" or s[6] != "4000000000"
        or s[7] != str(0x1122334455667788)
        or u64(s[8]) != -22 or u64(s[9]) != -22
        or s[10:] != ["0"] * 6 else None))

def eco_peer(datos_por_cliente):
    def peer(puerto):
        vistos = []
        for datos in datos_por_cliente:
            with socket.create_connection(
                    ("127.0.0.1", puerto), timeout=30) as c:
                def manda():
                    c.sendall(datos)
                    c.shutdown(socket.SHUT_WR)
                hilo = threading.Thread(target=manda)
                hilo.start()
                eco = b""
                while True:
                    trozo = c.recv(65536)
                    if not trozo:
                        break
                    eco += trozo
                hilo.join(timeout=30)
            vistos.append(eco)
        return vistos
    return peer


# Servidor eco real, 2 clientes en secuencia, uno
# de 200000 B y otro chico con NUL.
prog = hace_todo.red_servidor(clientes=2)
datos1 = bytes(i % 251 for i in range(200000))
datos2 = b"hola\x00void\xff"
caso_peer("red-servidor-2-clientes", grafo_prog(prog),
          nodos_de(prog), eco_peer([datos1, datos2]))

# Servidor eco 1 MiB en un cliente.
prog = hace_todo.red_servidor(clientes=1, chunk=4096)
datos = bytes(((i * 31 + 7) & 255)
              for i in range(1 << 20))
caso_peer("red-servidor-1mib", grafo_prog(prog),
          nodos_de(prog), eco_peer([datos]))


def peer_evento(puerto):
    # 8 clientes abiertos a la vez: byte y eco sin
    # cerrar prueba poll, luego 50000 B cada uno.
    conns = [socket.create_connection(
        ("127.0.0.1", puerto), timeout=30)
        for _ in range(8)]
    vistos = []
    try:
        for i, c in enumerate(conns):
            c.sendall(bytes([i]))
        for i, c in enumerate(conns):
            vistos.append(c.recv(1))
        datos = bytes(j % 251 for j in range(50000))
        for c in conns:
            def manda(c=c):
                c.sendall(datos)
                c.shutdown(socket.SHUT_WR)
            threading.Thread(target=manda,
                             daemon=True).start()
        for c in conns:
            eco = b""
            while True:
                trozo = c.recv(65536)
                if not trozo:
                    break
                eco += trozo
            vistos.append(eco)
    finally:
        for c in conns:
            c.close()
    return vistos


# Event loop real de un obrero: poll/suelta/apaga
# componen 8 clientes concurrentes sin hilos.
prog = hace_todo.red_evento(clientes=8)
caso_peer("red-evento-8-clientes", grafo_prog(prog),
          nodos_de(prog), peer_evento)



# Servidor epoll real de un obrero, 8 clientes
# concurrentes: espera bloqueante, dato=slot+1,
# cambia/quita en el bucle, layout 12 B en arena.
prog = hace_todo.red_epoll(clientes=8)
caso_peer("red-epoll-8-clientes", grafo_prog(prog),
          nodos_de(prog), peer_evento)


def servidor_eco_peer():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET,
                   socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    puerto = srv.getsockname()[1]
    caja = {}

    def corre():
        conn, _ = srv.accept()
        visto = b""
        with conn:
            while True:
                trozo = conn.recv(65536)
                if not trozo:
                    break
                visto += trozo
                conn.sendall(trozo)
        srv.close()
        caja["visto"] = visto
    hilo = threading.Thread(target=corre, daemon=True)
    hilo.start()

    def fin():
        hilo.join(timeout=60)
        assert not hilo.is_alive()
        return caja["visto"]
    return puerto, fin


# Cliente real contra servidor Python.
caso_cliente(
    "red-cliente",
    lambda puerto: (
        grafo_prog(hace_todo.red_cliente(
            puerto, total=100000, chunk=1000)),
        nodos_de(hace_todo.red_cliente(
            puerto, total=100000, chunk=1000))),
    servidor_eco_peer)


def prog_apaga(puerto):
    p = hace_todo.P()
    p.llave_red().arena(8192)
    p.const(4, puerto).red_conecta(1, 4)
    p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
    p.const(7, int.from_bytes(b"hola", "little"))
    p.n("STORE64", 6, 7)
    p.const(7, 4).red_escribe(7, 1, 6, 7).n("PRINT", 7)
    p.const(4, 1).red_apaga(4, 1, 4).n("PRINT", 4)
    p.const(2, 0).const(3, 0)
    p.etiqueta("lee")
    p.const(7, 64).red_lee(4, 1, 6, 7)
    p.cmpi(4, 0).salto("JEQ", "fin")
    p.n("ADD", 2, 4).const(5, 0)
    p.etiqueta("suma")
    p.n("CMP", 5, 4).salto("JAE", "lee")
    p.loadx(7, 6, 5, 1, 0, byte=True)
    p.n("ADD", 3, 7).inc(5).jmp("suma")
    p.etiqueta("fin")
    p.n("PRINT", 2).n("PRINT", 3)
    p.red_cierra(4, 1).n("PRINT", 4)
    return p.salir()


def servidor_apaga_peer():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET,
                   socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    puerto = srv.getsockname()[1]
    caja = {}

    def corre():
        conn, _ = srv.accept()
        visto = b""
        with conn:
            while True:
                trozo = conn.recv(65536)
                if not trozo:
                    break
                visto += trozo
            conn.sendall(b"respuesta-void")
        srv.close()
        caja["visto"] = visto
    hilo = threading.Thread(target=corre, daemon=True)
    hilo.start()

    def fin():
        hilo.join(timeout=60)
        assert not hilo.is_alive()
        return caja["visto"]
    return puerto, fin


# Apaga escritura: el par ve EOF, responde, y el
# cliente lee hasta EOF sumando exacto.
caso_cliente(
    "cliente-apaga",
    lambda puerto: (grafo_prog(prog_apaga(puerto)),
                    nodos_de(prog_apaga(puerto))),
    servidor_apaga_peer)

# EPIPE visible: par cerrado, segunda escritura
# -32 sin SIGPIPE (la primera puede caber en el
# buffer del kernel antes del RST, se normaliza).
p = hace_todo.P()
p.llave_red().arena(8192)
p.const(4, 0).red_escucha(1, 4)
p.red_puerto(4, 1).red_conecta(2, 4)
p.red_acepta(3, 1)
p.red_cierra(4, 3).n("PRINT", 4)
p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
p.const(7, int.from_bytes(b"hola", "little"))
p.n("STORE64", 6, 7)
p.const(7, 4).red_escribe(7, 2, 6, 7).n("PRINT", 7)
p.const(7, 4).red_escribe(7, 2, 6, 7).n("PRINT", 7)
p.red_cierra(4, 2).red_cierra(4, 1)
p.salir()


def normaliza_epipe(salida):
    salida = list(salida)
    assert salida[0] == "0", salida
    assert u64(salida[1]) in (4, -32), salida
    salida[1] = "primera"
    return salida


caso_self(
    "escribe-epipe", grafo_prog(p), nodos_de(p),
    normaliza=normaliza_epipe,
    chequea=lambda s: (
        (_ for _ in ()).throw(AssertionError(s))
        if u64(s[2]) != -32 else None))

# Preserva registros, alias destino==fuente en
# conecta/escribe/lee, poll con timeout 30 -> 0 y
# poll sin timeout con cliente pendiente -> 1.
p = hace_todo.P()
p.llave_red().arena(8192)
p.const(2, 222).const(3, 333)
p.const(4, 0).red_escucha(1, 4)
p.red_puerto(4, 1).n("PRINT", 4)
# pollfd listen POLLIN en arena+512, timeout 30.
p.mov(6, 1).const(7, 1 << 32).n("ADD", 6, 7)
p.const(5, 0).storex(6, 0, 5, 8, 512)
p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
p.const(5, 1).const(4, 30).red_espera(4, 6, 5, 4)
p.n("PRINT", 4)
p.red_puerto(4, 1).red_conecta(4, 4)
p.const(5, 2).storex(4, 0, 5)               # [16]=cliente
p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
p.const(5, 1).const(4, -1).red_espera(4, 6, 5, 4)
p.n("PRINT", 4)
p.red_acepta(5, 1)
p.const(7, 2).loadx(4, 0, 7)                # cliente de vuelta
p.mov(6, 0).const(7, 1024).n("ADD", 6, 7)
p.const(7, 65).n("STORE8", 6, 7)
p.const(7, 1).red_escribe(7, 4, 6, 7).n("PRINT", 7)
p.const(7, 16).red_lee(7, 5, 6, 7).n("PRINT", 7)
p.n("LOAD8", 7, 6).n("PRINT", 7)
p.red_cierra(7, 4).n("PRINT", 7)
p.red_cierra(7, 5).n("PRINT", 7)
p.red_cierra(7, 1).n("PRINT", 7)
p.n("PRINT", 2).n("PRINT", 3)
p.salir()
caso_self(
    "preserva-alias-poll", grafo_prog(p), nodos_de(p),
    normaliza=lambda s: normaliza_puerto(s, 0),
    chequea=lambda s: (
        (_ for _ in ()).throw(AssertionError(s))
        if s[1:] != ["0", "1", "1", "1", "65", "0",
                     "0", "0", "222", "333"]
        else None))

# Disco + red en el mismo programa: READFILE con
# llave disco.leer y el contenido sale por socket
# con llave red; el peer lo recibe byte a byte.
p = hace_todo.P()
p.llave_red().n("LLAVE_DISCO_LEER").arena(8192)
p.n("READFILE", 6, 2)
p.const(4, 0).red_escucha(1, 4)
p.red_puerto(4, 1).n("PRINT", 4)
p.red_acepta(3, 1)
p.const(4, 0)
p.etiqueta("manda")
p.n("CMP", 4, 2).salto("JAE", "fin")
p.mov(5, 6).n("ADD", 5, 4)
p.mov(7, 2).n("SUB", 7, 4)
p.red_escribe(7, 3, 5, 7)
p.n("ADD", 4, 7).jmp("manda")
p.etiqueta("fin")
p.red_cierra(4, 3).red_cierra(4, 1)
p.n("PRINT", 2)
p.salir()
contenido = bytes(((i * 17 + 3) & 255)
                  for i in range(100003))


def peer_recibe(puerto):
    with socket.create_connection(
            ("127.0.0.1", puerto), timeout=30) as c:
        visto = b""
        while True:
            trozo = c.recv(65536)
            if not trozo:
                break
            visto += trozo
    return visto


caso_peer("disco-mas-red", grafo_prog(p), nodos_de(p),
          peer_recibe, contenido=contenido)

# Llave/declaracion sin efecto: aceptado y bytes
# identicos al programa sin declaraciones.
base = [N("REGISTRO"), N("CONST", 0, 5), N("PRINT", 0),
        N("CONST", 7, 0), N("EXIT", 7)]
elf_base = compila_arm(grafo_de(base)).stdout
for nombre, extra in (
        ("llave-red-sola", [N("LLAVE_RED")]),
        ("sin-red-solo", [N("SIN_RED_ENVIAR")]),
        ("llave-y-sin-red", [N("LLAVE_RED"),
                             N("SIN_RED_ENVIAR")])):
    grafo = grafo_de(extra + base)
    r = compila_arm(grafo)
    assert r.returncode == 0, nombre
    assert r.stdout == elf_base, nombre
    assert r.stdout == hv.compila_oraculo(grafo), nombre
    print(f"{nombre}: aceptado, ELF {len(r.stdout)} B "
          f"identico a sin-declaraciones")


def con_red(decls, a, b):
    return grafo_de([N("REGISTRO")] + decls
                    + [N("RED", a, b),
                       N("CONST", 7, 0), N("EXIT", 7)])


alterado = bytearray(con_red(
    [N("LLAVE_RED")], 1,
    voidc.pack_red_reg("ESCUCHA", 4)))
alterado[-3] ^= 1
rechazos = {
    "red-sin-llave": con_red(
        [], 1, voidc.pack_red_reg("ESCUCHA", 4)),
    "red-sin-red-con-llave": con_red(
        [N("LLAVE_RED"), N("SIN_RED_ENVIAR")], 1,
        voidc.pack_red_reg("ESCUCHA", 4)),
    "red-sin-red-sin-llave": con_red(
        [N("SIN_RED_ENVIAR")], 1,
        voidc.pack_red_reg("CONECTA", 4)),
    "red-a-8": con_red(
        [N("LLAVE_RED")], 8,
        voidc.pack_red_reg("ESCUCHA", 4)),
    "escucha-pack-sobrante": con_red(
        [N("LLAVE_RED")], 1,
        voidc.pack_red_reg("ESCUCHA", 4) | 128),
    "acepta-pack-sobrante": con_red(
        [N("LLAVE_RED")], 1,
        voidc.pack_red_reg("ACEPTA", 4) | 128),
    "lee-pack-sobrante": con_red(
        [N("LLAVE_RED")], 1,
        voidc.pack_red_io("LEE", 1, 2, 3) | 8192),
    "escribe-pack-sobrante": con_red(
        [N("LLAVE_RED")], 1,
        voidc.pack_red_io("ESCRIBE", 1, 2, 3) | 8192),
    "espera-pack-sobrante": con_red(
        [N("LLAVE_RED")], 1,
        voidc.pack_red_espera(1, 2, 3) | 8192),
    "epoll-crea-pack-sobrante": con_red(
        [N("LLAVE_RED")], 1, 10 | 128),
    "epoll-agrega-pack-sobrante": con_red(
        [N("LLAVE_RED")], 1,
        voidc.pack_red_epoll("EPOLL_AGREGA", 1, 2, 3)
        | 8192),
    "epoll-espera-pack-sobrante": con_red(
        [N("LLAVE_RED")], 1,
        voidc.pack_red_epoll("EPOLL_ESPERA", 1, 2, 3)
        | 8192),
    "epoll-sin-red-con-llave": con_red(
        [N("LLAVE_RED"), N("SIN_RED_ENVIAR")], 1, 10),
    "apaga-pack-sobrante": con_red(
        [N("LLAVE_RED")], 1,
        voidc.pack_red_apaga(1, 2) | 1024),
    "red-alterado": bytes(alterado),
    "op-archivo": grafo_de(
        [N("REGISTRO"), N("ARCHIVO", 0, 0),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "tiempo-sin-llave": grafo_de(
        [N("REGISTRO"),
         N("TIEMPO", 0, 0), N("CONST", 7, 0),
         N("EXIT", 7)]),
    "hilo-sin-llave": grafo_de(
        [N("REGISTRO"),
         N("HILO", 0, 0), N("CONST", 7, 0),
         N("EXIT", 7)]),
    "disco-sin-llave": grafo_de(
        [N("REGISTRO"), N("READFILE", 0, 1),
         N("CONST", 7, 0), N("EXIT", 7)]),
}
# Epoll 10..15 sin llave: desde v70 se acepta con
# llave y layout traducido; sin llave rechaza.
for sub, nombre_sub in (
        (10, "epoll-crea"), (11, "epoll-agrega"),
        (12, "epoll-cambia"), (13, "epoll-quita"),
        (14, "epoll-espera"), (15, "epoll-espera0")):
    if sub == 10:
        pack = sub
    elif sub in (11, 12, 13):
        pack = voidc.pack_red_epoll(
            {11: "EPOLL_AGREGA", 12: "EPOLL_CAMBIA",
             13: "EPOLL_QUITA"}[sub], 1, 2, 3)
    else:
        pack = voidc.pack_red_epoll(
            {14: "EPOLL_ESPERA",
             15: "EPOLL_ESPERA0"}[sub], 1, 2, 3)
    rechazos[nombre_sub + "-sin-llave"] = con_red([],
                                   1, pack)
for nombre, grafo in rechazos.items():
    r = compila_arm(grafo)
    assert r.returncode == 9, (nombre, r.returncode)
    assert r.stdout == b"", (nombre, r.stdout[:32])
    assert hv.compila_oraculo(grafo) is None, nombre
print(f"rechazos exit 9 sin salida: {len(rechazos)} casos")

# Bench honesto: compilar red-epoll en ARM
# simulado contra oraculo Python en proceso y
# voidc-auto x86 proceso; eco 1 MiB emitido ARM
# simulado contra x86 nativo con el mismo peer.
# El simulador no es Termux: ARM nativo en telefono
# queda por medir.
grafo_evento = grafo_prog(hace_todo.red_epoll(
    clientes=8))
t_arm, t_py, t_x86 = [], [], []
for _ in range(11):
    t0 = time.perf_counter()
    r = compila_arm(grafo_evento)
    t_arm.append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0
    t0 = time.perf_counter()
    assert hv.compila_oraculo(grafo_evento) == r.stdout
    t_py.append((time.perf_counter() - t0) * 1000)
    ruta = "/tmp/void-v70-bench-evento"
    with open(ruta, "wb") as f:
        f.write(grafo_evento)
    t0 = time.perf_counter()
    subprocess.run([AUTO, ruta], check=True,
                   capture_output=True, text=True)
    t_x86.append((time.perf_counter() - t0) * 1000)
print(f"bench compilar red-epoll: voidc-arm64 "
      f"simulado {statistics.median(t_arm):.2f} ms "
      f"proceso, oraculo Python "
      f"{statistics.median(t_py):.2f} ms en proceso, "
      f"voidc-auto x86 {statistics.median(t_x86):.2f} "
      f"ms proceso, mediana intercalada de 11")

prog_eco = hace_todo.red_servidor(clientes=1)
grafo_eco = grafo_prog(prog_eco)
elf_eco = compila_caso("bench-eco", grafo_eco)
ruta_elf_eco = "/tmp/void-v70-bench-eco-arm64"
with open(ruta_elf_eco, "wb") as f:
    f.write(elf_eco)
ruta_x86_eco = compila_x86(grafo_eco, "bench-eco")
datos_bench = bytes(i % 251 for i in range(1 << 20))


def corre_eco(cmd):
    t0 = time.perf_counter()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True)
    puerto = int(proc.stdout.readline())
    visto = eco_peer([datos_bench])(puerto)
    resto, err = proc.communicate(timeout=120)
    dt = (time.perf_counter() - t0) * 1000
    assert proc.returncode == 0, err
    assert visto == [datos_bench]
    assert resto.strip() == str(len(datos_bench))
    return dt, err.strip()


t_sim, t_nat, err_sim = [], [], ""
for _ in range(5):
    dt, err_sim = corre_eco([SIM, ruta_elf_eco, "-"])
    t_sim.append(dt)
    dt, _ = corre_eco([ruta_x86_eco])
    t_nat.append(dt)
print(f"bench eco 1 MiB emitido: ARM simulado "
      f"{statistics.median(t_sim):.1f} ms ({err_sim}) "
      f"contra x86 nativo "
      f"{statistics.median(t_nat):.1f} ms, mediana "
      f"de 5 con el mismo peer; simulador no es Termux")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v69.py")],
               check=True, timeout=3600)
print("regresion verifica_v69 completa verde "
      "(encadena v68..v57..)")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v70 OK")
