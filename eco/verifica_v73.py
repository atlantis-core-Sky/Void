#!/usr/bin/env python3
# Verifica void v73 SIMD VEC en ARM con NEON:
# voidc-arm64 acepta VEC sub-ops 0..15 con la
# semantica exacta x86 (registro vec 32 B en par
# NEON q bajo/alto, scratch q16/q17), paquete
# invalido como vec_valido no compila y rechazo
# es exit 9 sin salida. LOAD/STORE/ADDQM 32 B,
# ADDQ/SUBQ u64, ADDD/MULLD u32, XOR/AND byte,
# BCASTQ/D, REDQ/REDD con aritmetica por mitades
# AVX2, MOV/ZERO y UPPER ceroando mitades altas.
# Oraculo de bytes en hace_voidc_arm, oraculo
# semantico independiente aqui, simulador
# AArch64 en C con NEON y multihilo, comparacion
# contra x86 nativo (bordes todas las sub-ops,
# suma-vec, matriz-vec, suma-vec-par con hilos),
# bench honesto, punto fijo doble y regresion
# verifica_v72 completa (encadena v71..v57..).
# Sin emojis.
import ctypes, errno, hashlib, os, queue, select, socket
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
    ruta = f"/tmp/void-v73-{nombre}{sufijo}"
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

# Simulador AArch64 independiente en C multihilo:
# estado por hilo (registros/banderas/pc/monitor
# ldxr-stxr), memoria guest compartida, clone
# 220 crea pthread con registros copiados y
# cleartid que limpia y despierta futex real al
# salir, futex 98 real del host, exit 93 de hilo
# y exit_group 94, dmb ish como fence. Syscalls
# de disco/red/epoll/timer como v71. Munmap
# libera el bloque si es el tope del bump (las
# pilas de hilo secuenciales se reusan, como en
# el kernel real). Uso: sim elf [archivo|-].
SIM_C = r'''
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/epoll.h>
#include <time.h>
#include <sys/timerfd.h>
#include <sys/syscall.h>
#include <linux/futex.h>
static uint8_t mem[64*1024*1024];
static uint32_t *code; static long nw;
static uint64_t bump=0x1000000;
static pthread_mutex_t bump_mu=PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t out_mu=PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t act_mu=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t act_cv=PTHREAD_COND_INITIALIZER;
static int activos=0;
static atomic_llong steps=0; static long long cap=4000000000LL;
static atomic_int siguiente_tid=1000;
typedef struct { uint64_t R[32]; uint64_t Q[32][2]; int N,Z,C,V; long pc;
  uint64_t cleartid; uint64_t mon_addr,mon_val; int mon_valid;
  int exit_code; } Estado;
static uint64_t rd(Estado*e,int r){ return r==31?0:e->R[r]; }
static void wr(Estado*e,int r,uint64_t v){ if(r!=31) e->R[r]=v; }
static uint64_t base_of(Estado*e,int r){ return r==31?e->R[31]:e->R[r]; }
static void setflags(Estado*e,uint64_t a,uint64_t b){
  uint64_t r=a-b; e->N=(r>>63)&1; e->Z=(r==0); e->C=(a>=b);
  e->V=(((a^b)&(a^r))>>63)&1;
}
static int cond_ok(Estado*e,int c){
  switch(c){
    case 0: return e->Z; case 1: return !e->Z;
    case 2: return e->C; case 3: return !e->C;
    case 4: return e->N; case 5: return !e->N;
    case 6: return e->V; case 7: return !e->V;
    case 8: return e->C&&!e->Z; case 9: return !e->C||e->Z;
    case 10: return e->N==e->V; case 11: return e->N!=e->V;
    case 12: return !e->Z&&(e->N==e->V);
    case 13: return e->Z||(e->N!=e->V);
    default: return 1;
  }
}
static void fin_hilo(Estado*e,int codigo){
  e->exit_code=codigo;
  if(e->cleartid){
    *(uint32_t*)(mem+e->cleartid)=0;
    syscall(SYS_futex,mem+e->cleartid,FUTEX_WAKE,INT_MAX,0,0,0);
  }
  pthread_mutex_lock(&act_mu); activos--;
  pthread_cond_signal(&act_cv); pthread_mutex_unlock(&act_mu);
}
static void *corre(void *arg){
  Estado *e=(Estado*)arg; long pc=e->pc;
  while(1){
    if(atomic_fetch_add(&steps,1)>cap){
      fprintf(stderr,"pasos\n"); _exit(8); }
    if(pc<0||pc>=nw){ fprintf(stderr,"pc %ld\n",pc); _exit(6); }
    uint32_t w=code[pc]; int rt=w&31, rn=(w>>5)&31, rm=(w>>16)&31;
    if(w==0xD4000001){
      if(e->R[8]==93){ fin_hilo(e,(int)(e->R[0]&255)); return 0; }
      else if(e->R[8]==94){
        fprintf(stderr,"exit=%llu pasos=%lld\n",
          (unsigned long long)e->R[0],(long long)steps);
        _exit((int)(e->R[0]&255)); }
      else if(e->R[8]==220){ /* clone */
        Estado *h=malloc(sizeof(Estado)); *h=*e;
        h->R[31]=e->R[1]; h->R[0]=0; h->pc=pc+1;
        h->mon_valid=0;
        h->cleartid=(e->R[0]&0x200000)?e->R[4]:0;
        int tid=atomic_fetch_add(&siguiente_tid,1);
        if(e->R[2]) *(uint32_t*)(mem+e->R[2])=(uint32_t)tid;
        if(e->R[4]) *(uint32_t*)(mem+e->R[4])=(uint32_t)tid;
        pthread_mutex_lock(&act_mu); activos++;
        pthread_mutex_unlock(&act_mu);
        pthread_t th;
        int k=pthread_create(&th,0,corre,h);
        if(k){ pthread_mutex_lock(&act_mu); activos--;
          pthread_cond_signal(&act_cv);
          pthread_mutex_unlock(&act_mu);
          free(h); e->R[0]=(uint64_t)-(int64_t)k; }
        else { pthread_detach(th); e->R[0]=(uint64_t)tid; }
      }
      else if(e->R[8]==98){ /* futex */
        long k=syscall(SYS_futex,mem+e->R[0],(int)e->R[1],
          (uint32_t)e->R[2],e->R[3]?mem+e->R[3]:0,0,0);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k;
      }
      else if(e->R[8]==64){
        if(e->R[1]+e->R[2]>sizeof(mem))_exit(6);
        if(e->R[0]==1){
          pthread_mutex_lock(&out_mu);
          uint64_t hecho=0;
          while(hecho<e->R[2]){
            ssize_t k=write(1,mem+e->R[1]+hecho,e->R[2]-hecho);
            if(k<=0) break; hecho+=k; }
          pthread_mutex_unlock(&out_mu); e->R[0]=e->R[2]; }
        else { ssize_t k=write((int)e->R[0],mem+e->R[1],e->R[2]);
          e->R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k; }
      }
      else if(e->R[8]==63){
        if(e->R[1]+e->R[2]>sizeof(mem))_exit(6);
        ssize_t k=read((int)e->R[0],mem+e->R[1],e->R[2]);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k;
      }
      else if(e->R[8]==56){
        if(e->R[1]==0||e->R[1]>=sizeof(mem)) e->R[0]=(uint64_t)-14;
        else { int fd=open((char*)mem+e->R[1],(int)e->R[2],(mode_t)e->R[3]);
               e->R[0]=fd<0?(uint64_t)-(int64_t)errno:(uint64_t)fd; }
      }
      else if(e->R[8]==57){
        int k=close((int)e->R[0]);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(e->R[8]==80){
        struct stat st;
        if(e->R[1]+128>sizeof(mem))_exit(6);
        if(fstat((int)e->R[0],&st)<0) e->R[0]=(uint64_t)-(int64_t)errno;
        else { memset(mem+e->R[1],0,128);
               uint32_t modo=st.st_mode; int64_t tam=st.st_size;
               memcpy(mem+e->R[1]+16,&modo,4);
               memcpy(mem+e->R[1]+48,&tam,8); e->R[0]=0; }
      }
      else if(e->R[8]==222){
        uint64_t len=e->R[1];
        if(len==0) e->R[0]=(uint64_t)-22;
        else {
          uint64_t red=(len+4095)&~4095ULL;
          pthread_mutex_lock(&bump_mu);
          if(bump+red>sizeof(mem)-0x100000) e->R[0]=(uint64_t)-12;
          else if((int64_t)e->R[4]!=-1){
            uint64_t hecho=0; int mal=0;
            while(hecho<len){
              ssize_t k=pread((int)e->R[4],mem+bump+hecho,len-hecho,hecho);
              if(k<0){ mal=errno; break; }
              if(k==0) break; hecho+=k; }
            if(mal) e->R[0]=(uint64_t)-(int64_t)mal;
            else { if(hecho<len) memset(mem+bump+hecho,0,len-hecho);
                   e->R[0]=bump; bump+=red; }
          }
          else { e->R[0]=bump; bump+=red; }
          pthread_mutex_unlock(&bump_mu);
        }
      }
      else if(e->R[8]==198){
        int fd=socket((int)e->R[0],(int)e->R[1],(int)e->R[2]);
        e->R[0]=fd<0?(uint64_t)-(int64_t)errno:(uint64_t)fd;
      }
      else if(e->R[8]==200||e->R[8]==203){
        if(e->R[1]+16>sizeof(mem))_exit(6);
        int k=(e->R[8]==200)?bind((int)e->R[0],(struct sockaddr*)(mem+e->R[1]),(socklen_t)e->R[2])
                         :connect((int)e->R[0],(struct sockaddr*)(mem+e->R[1]),(socklen_t)e->R[2]);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(e->R[8]==201){
        int k=listen((int)e->R[0],(int)e->R[1]);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(e->R[8]==202){
        int fd=accept((int)e->R[0],0,0);
        e->R[0]=fd<0?(uint64_t)-(int64_t)errno:(uint64_t)fd;
      }
      else if(e->R[8]==204){
        if(e->R[1]+16>sizeof(mem)||e->R[2]+4>sizeof(mem))_exit(6);
        socklen_t len; memcpy(&len,mem+e->R[2],4);
        int k=getsockname((int)e->R[0],(struct sockaddr*)(mem+e->R[1]),&len);
        if(k<0) e->R[0]=(uint64_t)-(int64_t)errno;
        else { memcpy(mem+e->R[2],&len,4); e->R[0]=0; }
      }
      else if(e->R[8]==206){
        if(e->R[1]+e->R[2]>sizeof(mem))_exit(6);
        ssize_t k=sendto((int)e->R[0],mem+e->R[1],e->R[2],(int)e->R[3],0,0);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k;
      }
      else if(e->R[8]==208){
        if(e->R[3]+e->R[4]>sizeof(mem))_exit(6);
        int k=setsockopt((int)e->R[0],(int)e->R[1],(int)e->R[2],mem+e->R[3],(socklen_t)e->R[4]);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(e->R[8]==210){
        int k=shutdown((int)e->R[0],(int)e->R[1]);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(e->R[8]==25){
        int k=fcntl((int)e->R[0],(int)e->R[1],(int)e->R[2]);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k;
      }
      else if(e->R[8]==73){
        if(e->R[0]+e->R[1]*8>sizeof(mem)||e->R[1]>100000)_exit(6);
        struct timespec ts; struct timespec*tsp=0;
        if(e->R[2]){ if(e->R[2]+16>sizeof(mem))_exit(6);
                  memcpy(&ts,mem+e->R[2],16); tsp=&ts; }
        int k=ppoll((struct pollfd*)(mem+e->R[0]),(nfds_t)e->R[1],tsp,0);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k;
      }
      else if(e->R[8]==20){
        int fd=epoll_create1((int)e->R[0]);
        e->R[0]=fd<0?(uint64_t)-(int64_t)errno:(uint64_t)fd;
      }
      else if(e->R[8]==21){
        struct epoll_event ev; struct epoll_event*evp=0;
        if(e->R[3]){ if(e->R[3]+16>sizeof(mem))_exit(6);
                  uint32_t eventos; uint64_t dato;
                  memcpy(&eventos,mem+e->R[3],4);
                  memcpy(&dato,mem+e->R[3]+8,8);
                  ev.events=eventos; ev.data.u64=dato; evp=&ev; }
        int k=epoll_ctl((int)e->R[0],(int)e->R[1],(int)e->R[2],evp);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(e->R[8]==22){
        int maximo=(int)e->R[2]; int timeout=(int)e->R[3];
        if(maximo<=0){ struct epoll_event dummy;
          int k=epoll_wait((int)e->R[0],&dummy,maximo,timeout);
          e->R[0]=k<0?(uint64_t)-(int64_t)errno:(uint64_t)k; }
        else { if(e->R[1]+(uint64_t)maximo*16>sizeof(mem))_exit(6);
          struct epoll_event*evs=malloc(sizeof(*evs)*maximo);
          int k=epoll_wait((int)e->R[0],evs,maximo,timeout);
          if(k<0) e->R[0]=(uint64_t)-(int64_t)errno;
          else { for(int i=0;i<k;i++){
                   uint64_t base=e->R[1]+(uint64_t)i*16;
                   uint32_t eventos=evs[i].events;
                   uint32_t cero=0; uint64_t dato=evs[i].data.u64;
                   memcpy(mem+base,&eventos,4);
                   memcpy(mem+base+4,&cero,4);
                   memcpy(mem+base+8,&dato,8); }
                 e->R[0]=(uint64_t)k; }
          free(evs); }
      }
      else if(e->R[8]==113){
        if(e->R[1]+16>sizeof(mem))_exit(6);
        struct timespec ts;
        int k=clock_gettime((clockid_t)e->R[0],&ts);
        if(k<0) e->R[0]=(uint64_t)-(int64_t)errno;
        else { memcpy(mem+e->R[1],&ts,16); e->R[0]=0; }
      }
      else if(e->R[8]==101){
        if(e->R[0]+16>sizeof(mem))_exit(6);
        struct timespec ts; memcpy(&ts,mem+e->R[0],16);
        int k=nanosleep(&ts,0);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(e->R[8]==85){
        int fd=timerfd_create((int)e->R[0],(int)e->R[1]);
        e->R[0]=fd<0?(uint64_t)-(int64_t)errno:(uint64_t)fd;
      }
      else if(e->R[8]==86){
        if(e->R[2]+32>sizeof(mem))_exit(6);
        struct itimerspec its; memcpy(&its,mem+e->R[2],32);
        int k=timerfd_settime((int)e->R[0],(int)e->R[1],&its,0);
        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;
      }
      else if(e->R[8]==215){ /* munmap: libera si es el tope */
        pthread_mutex_lock(&bump_mu);
        if(e->R[0]+e->R[1]==bump) bump=e->R[0];
        pthread_mutex_unlock(&bump_mu); e->R[0]=0; }
      else { fprintf(stderr,"svc %llu\n",(unsigned long long)e->R[8]); _exit(7); }
      pc++;
    }
    else if((w&0xFFE00000)==0xD4200000){ fprintf(stderr,"brk pasos=%lld\n",(long long)steps); _exit(133); }
    else if(w==0xD5033BBF){ __atomic_thread_fence(__ATOMIC_SEQ_CST); pc++; }
    else if((w&0xFFFFFC00)==0xC85F7C00){ /* ldxr */
      uint64_t a=base_of(e,rn); uint64_t v;
      memcpy(&v,mem+a,8); e->mon_addr=a; e->mon_val=v;
      e->mon_valid=1; wr(e,rt,v); pc++; }
    else if((w&0xFFE07C00)==0xC8007C00){ /* stxr */
      uint64_t a=base_of(e,rn); int rs=(w>>16)&31;
      int ok=0;
      if(e->mon_valid&&e->mon_addr==a){
        uint64_t esperado=e->mon_val;
        ok=__atomic_compare_exchange_n(
          (uint64_t*)(mem+a),&esperado,rd(e,rt),0,
          __ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST); }
      e->mon_valid=0; wr(e,rs,ok?0:1); pc++; }

    else if((w&0xFFFFFC00)==0x4F00E400){ /* movi q,0 */
      e->Q[rt][0]=0; e->Q[rt][1]=0; pc++; }
    else if((w&0xFFC00000)==0x3DC00000){ /* ldr q */
      uint64_t a=base_of(e,rn)+16*((w>>10)&0xFFF);
      memcpy(&e->Q[rt][0],mem+a,8);
      memcpy(&e->Q[rt][1],mem+a+8,8); pc++; }
    else if((w&0xFFC00000)==0x3D800000){ /* str q */
      uint64_t a=base_of(e,rn)+16*((w>>10)&0xFFF);
      memcpy(mem+a,&e->Q[rt][0],8);
      memcpy(mem+a+8,&e->Q[rt][1],8); pc++; }
    else if((w&0xFFE0FC00)==0x4EE08400||(w&0xFFE0FC00)==0x6EE08400||
            (w&0xFFE0FC00)==0x4E208400||(w&0xFFE0FC00)==0x4E209C00||
            (w&0xFFE0FC00)==0x4E201C00||(w&0xFFE0FC00)==0x6E201C00||
            (w&0xFFE0FC00)==0x4EA01C00){ /* NEON 3-reg */
      uint64_t x0=e->Q[rn][0],x1=e->Q[rn][1];
      uint64_t y0=e->Q[rm][0],y1=e->Q[rm][1];
      uint32_t base=w&0xFFE0FC00;
      if(base==0x4EE08400){ e->Q[rt][0]=x0+y0; e->Q[rt][1]=x1+y1; }
      else if(base==0x6EE08400){ e->Q[rt][0]=x0-y0; e->Q[rt][1]=x1-y1; }
      else if(base==0x4E201C00){ e->Q[rt][0]=x0&y0; e->Q[rt][1]=x1&y1; }
      else if(base==0x6E201C00){ e->Q[rt][0]=x0^y0; e->Q[rt][1]=x1^y1; }
      else if(base==0x4EA01C00){ e->Q[rt][0]=x0|y0; e->Q[rt][1]=x1|y1; }
      else { for(int i=0;i<2;i++){ uint64_t r=0;
          for(int j=0;j<2;j++){ uint32_t a32=(uint32_t)((i?x1:x0)>>(32*j));
            uint32_t b32=(uint32_t)((i?y1:y0)>>(32*j));
            uint32_t v=(base==0x4E208400)?a32+b32:a32*b32;
            r|=(uint64_t)v<<(32*j); }
          e->Q[rt][i]=r; } }
      pc++; }
    else if((w&0xFFE0FC00)==0x4E000C00){ /* dup */
      int imm5=(w>>16)&31;
      if(imm5==8){ e->Q[rt][0]=rd(e,rn); e->Q[rt][1]=rd(e,rn); }
      else { uint64_t v=rd(e,rn)&0xFFFFFFFF;
             e->Q[rt][0]=v|(v<<32); e->Q[rt][1]=v|(v<<32); }
      pc++; }
    else if((w&0xFFE0FC00)==0x4E003C00){ /* umov d */
      int lane=((w>>16)&31)>>4;
      wr(e,rt,e->Q[rn][lane]); pc++; }
    else if((w&0xFFE0FC00)==0x0E003C00){ /* umov s */
      int lane=(((w>>16)&31)>>3)&3;
      wr(e,rt,(uint32_t)(e->Q[rn][lane/2]>>(32*(lane%2))));
      pc++; }
    else if((w>>23)==0x1A5){ int sh=16*((w>>21)&3); wr(e,rt,(uint64_t)((w>>5)&0xFFFF)<<sh); pc++; }
    else if((w>>23)==0x1E5){ int sh=16*((w>>21)&3); wr(e,rt,(rd(e,rt)&~(0xFFFFULL<<sh))|((uint64_t)((w>>5)&0xFFFF)<<sh)); pc++; }
    else if((w>>23)==0x125){ int sh=16*((w>>21)&3); wr(e,rt,~((uint64_t)((w>>5)&0xFFFF)<<sh)); pc++; }
    else if((w&0xFFE0FFE0)==0xAA0003E0){ wr(e,rt,rd(e,rm)); pc++; }
    else if((w>>24)==0x8B){ wr(e,rt,rd(e,rn)+rd(e,rm)); pc++; }
    else if((w>>24)==0xCB){ wr(e,rt,rd(e,rn)-rd(e,rm)); pc++; }
    else if((w>>24)==0xEB){ setflags(e,rd(e,rn),rd(e,rm)); if(rt!=31)wr(e,rt,rd(e,rn)-rd(e,rm)); pc++; }
    else if((w&0xFFE0FC00)==0x9B007C00){ wr(e,rt,rd(e,rn)*rd(e,rm)); pc++; }
    else if((w>>24)==0x91){ uint64_t v=base_of(e,rn)+((w>>10)&0xFFF); if(rt==31)e->R[31]=v; else wr(e,rt,v); pc++; }
    else if((w>>24)==0xD1){ uint64_t v=base_of(e,rn)-((w>>10)&0xFFF); if(rt==31)e->R[31]=v; else wr(e,rt,v); pc++; }
    else if((w>>24)==0xF1){ setflags(e,rd(e,rn),(w>>10)&0xFFF); pc++; }
    else if((w>>26)==0x05){ int32_t d=w&0x3FFFFFF; if(d>>25)d-=1<<26; pc+=d; }
    else if((w>>24)==0x54){ int32_t d=(w>>5)&0x7FFFF; if(d>>18)d-=1<<19; pc+=cond_ok(e,w&15)?d:1; }
    else if((w>>26)==0x25){ int32_t d=w&0x3FFFFFF; if(d>>25)d-=1<<26; e->R[30]=pc+1; pc+=d; }
    else if((w&0xFFFFFC1F)==0xD65F0000){ pc=e->R[rn]; }
    else if((w&0xFFC00000)==0xF9400000){ uint64_t a=base_of(e,rn)+8*((w>>10)&0xFFF); uint64_t v; memcpy(&v,mem+a,8); wr(e,rt,v); pc++; }
    else if((w&0xFFC00000)==0xF9000000){ uint64_t a=base_of(e,rn)+8*((w>>10)&0xFFF); uint64_t v=rd(e,rt); memcpy(mem+a,&v,8); pc++; }
    else if((w&0xFFC00000)==0x39400000){ uint64_t a=base_of(e,rn)+((w>>10)&0xFFF); wr(e,rt,mem[a]); pc++; }
    else if((w&0xFFC00000)==0x39000000){ uint64_t a=base_of(e,rn)+((w>>10)&0xFFF); mem[a]=rd(e,rt)&255; pc++; }
    else if((w&0xFFE0FC00)==0x9AC00800){ wr(e,rt,rd(e,rm)?rd(e,rn)/rd(e,rm):0); pc++; }
    else if((w&0xFFE08000)==0x9B008000){ int ra=(w>>10)&31; wr(e,rt,rd(e,ra)-rd(e,rn)*rd(e,rm)); pc++; }
    else if((w>>24)==0x8A){ wr(e,rt,rd(e,rn)&rd(e,rm)); pc++; }
    else if((w>>24)==0xAA){ wr(e,rt,rd(e,rn)|rd(e,rm)); pc++; }
    else if((w>>24)==0xCA){ wr(e,rt,rd(e,rn)^rd(e,rm)); pc++; }
    else if((w&0xFFE0FC00)==0x9AC02000){ wr(e,rt,rd(e,rn)<<(rd(e,rm)&63)); pc++; }
    else if((w&0xFFE0FC00)==0x9AC02400){ wr(e,rt,rd(e,rn)>>(rd(e,rm)&63)); pc++; }
    else if((w&0xFFE0FC00)==0x9AC02800){ wr(e,rt,(uint64_t)((int64_t)rd(e,rn)>>(rd(e,rm)&63))); pc++; }
    else if((w&0xFFE0FC00)==0xF8607800){ uint64_t a=base_of(e,rn)+rd(e,rm)*8; uint64_t v; memcpy(&v,mem+a,8); wr(e,rt,v); pc++; }
    else if((w&0xFFE0FC00)==0xF8207800){ uint64_t a=base_of(e,rn)+rd(e,rm)*8; uint64_t v=rd(e,rt); memcpy(mem+a,&v,8); pc++; }
    else if((w&0xFFE0FC00)==0x38606800){ uint64_t a=base_of(e,rn)+rd(e,rm); wr(e,rt,mem[a]); pc++; }
    else if((w&0xFFE0FC00)==0x38206800){ uint64_t a=base_of(e,rn)+rd(e,rm); mem[a]=rd(e,rt)&255; pc++; }
    else if((w>>24)==0x10){ int32_t d=(((w>>5)&0x7FFFF)<<2)|((w>>29)&3); if(d>>20)d-=1<<21; wr(e,rt,0x400000+120+4*pc+d); pc++; }
    else if((w&0xFFC00000)==0xB9400000){ uint64_t a=base_of(e,rn)+4*((w>>10)&0xFFF); uint32_t v; memcpy(&v,mem+a,4); wr(e,rt,v); pc++; }
    else if((w&0xFFC00000)==0xB9000000){ uint64_t a=base_of(e,rn)+4*((w>>10)&0xFFF); uint32_t v=rd(e,rt); memcpy(mem+a,&v,4); pc++; }
    else if((w&0xFFE00C00)==0xF8000000){ int32_t d=(w>>12)&0x1FF; if(d>>8)d-=1<<9; uint64_t a=base_of(e,rn)+d; uint64_t v=rd(e,rt); memcpy(mem+a,&v,8); pc++; }
    else if((w>>24)==0xB4){ int32_t d=(w>>5)&0x7FFFF; if(d>>18)d-=1<<19; pc+=rd(e,rt)==0?d:1; }
    else if((w>>24)==0xB5){ int32_t d=(w>>5)&0x7FFFF; if(d>>18)d-=1<<19; pc+=rd(e,rt)!=0?d:1; }
    else { fprintf(stderr,"palabra %08x pc=%ld\n",w,pc); _exit(6); }
  }
}
int main(int argc,char**argv){
  FILE*f=fopen(argv[1],"rb"); if(!f) return 9;
  fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET);
  uint8_t*elf=malloc(n); if(fread(elf,1,n,f)!=(size_t)n) return 9; fclose(f);
  if(memcmp(elf,"\177ELF",4)||elf[4]!=2) return 9;
  uint16_t mach; memcpy(&mach,elf+18,2); if(mach!=183) return 9;
  uint64_t entry; memcpy(&entry,elf+24,8);
  nw=(n-120)/4; code=(uint32_t*)(elf+120);
  memcpy(mem+0x400000,elf,n);
  const char*arg1=(argc>2&&strcmp(argv[2],"-"))?argv[2]:0;
  uint64_t s0=0x3F80000, s1=0x3F80200;
  strcpy((char*)mem+s0,"programa");
  if(arg1) strcpy((char*)mem+s1,arg1);
  Estado *e=calloc(1,sizeof(Estado));
  e->R[31]=sizeof(mem)-256;
  uint64_t gargc=arg1?2:1;
  memcpy(mem+e->R[31],&gargc,8);
  memcpy(mem+e->R[31]+8,&s0,8);
  uint64_t p1=arg1?s1:0;
  memcpy(mem+e->R[31]+16,&p1,8);
  e->pc=(entry-0x400000-120)/4;
  if(argc>3) cap=atoll(argv[3]);
  pthread_mutex_lock(&act_mu); activos=1;
  pthread_mutex_unlock(&act_mu);
  pthread_t th; pthread_create(&th,0,corre,e);
  pthread_detach(th);
  pthread_mutex_lock(&act_mu);
  while(activos>0) pthread_cond_wait(&act_cv,&act_mu);
  pthread_mutex_unlock(&act_mu);
  fprintf(stderr,"exit=%d pasos=%lld\n",e->exit_code,(long long)steps);
  return e->exit_code&255;
}

'''
with open("/tmp/sim_arm64_v73.c", "w") as f:
    f.write(SIM_C)
subprocess.run(["gcc", "-O2", "-pthread", "-o", "/tmp/sim_arm64_v73",
                "/tmp/sim_arm64_v73.c"], check=True)
SIM = "/tmp/sim_arm64_v73"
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
    ruta = f"/tmp/void-v73-{nombre}-arm64"
    with open(ruta, "wb") as f:
        f.write(elf)
    return subprocess.run(
        [SIM, ruta, archivo if archivo else "-"],
        capture_output=True, timeout=600)


def compila_x86(grafo, nombre):
    ruta = f"/tmp/void-v73-{nombre}-x86"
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
# grafo con hilos Python reales (registros por
# hilo, memoria compartida, atomicos con candado,
# futex con condicion), sockets reales en
# 127.0.0.1 y un archivo virtual. RED/TIEMPO dejan
# resultado o -errno en el destino igual que la
# plantilla; READFILE sin archivo o vacio sale 3.
def interpreta(nodos, contenido=b"", cola=None):
    etiquetas = {a: i for i, (op, a, b) in enumerate(nodos)
                 if op == O["LABEL"]}
    mem = bytearray(1 << 26)
    bump = [0x100000]
    salida = []
    salida_lock = threading.Lock()
    bump_lock = threading.Lock()
    atom_lock = threading.Lock()
    futex_cond = threading.Condition()
    futex_gen = [0]
    asas = {}
    siguiente_asa = [1]
    hilos = []
    errores = []
    grupo = [None]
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
        elif isinstance(sock, tuple):
            fileno_a_fd[sock[1]] = fd
        return fd

    timers = {}
    libc = ctypes.CDLL(None, use_errno=True)

    class Timespec(ctypes.Structure):
        _fields_ = [("sec", ctypes.c_long),
                    ("nsec", ctypes.c_long)]

    class Itimerspec(ctypes.Structure):
        _fields_ = [("interval", Timespec),
                    ("value", Timespec)]

    def tiempo(sub, a, b, regs):
        s0 = regs[(b >> 4) & 7]
        s1 = regs[(b >> 7) & 7]
        try:
            if sub == 0:
                return int(time.monotonic() * 1000)
            if sub == 1:
                time.sleep(s0 / 1000)
                return 0
            if sub == 2:
                fd = libc.timerfd_create(1, 2048)
                if fd < 0:
                    return -ctypes.get_errno()
                return nuevo_fd(("timer", fd))
            destino = socks.get(s0)
            if not (isinstance(destino, tuple)
                    and destino[0] == "timer"):
                # CIERRA/LEE/ARMA sobre fd ajeno: el
                # kernel daria -9 o -22 segun el fd;
                # los casos usan fd cerrado/inexistente.
                if sub == 5 and destino is not None:
                    return red(5, a, (5 << 0) | ((b >> 4 & 7) << 4)) if False else -errno.EBADF
                return -errno.EBADF
            fd = destino[1]
            if sub == 3:
                sec, ms = divmod(s1, 1000)
                its = Itimerspec(
                    Timespec(sec, ms * 1000000),
                    Timespec(sec, ms * 1000000))
                k = libc.timerfd_settime(
                    fd, 0, ctypes.byref(its), None)
                return -ctypes.get_errno() if k < 0 else 0
            if sub == 4:
                try:
                    datos = os.read(fd, 8)
                except OSError as e:
                    return -(e.errno or errno.EINVAL)
                if len(datos) != 8:
                    return len(datos)
                return struct.unpack("<Q", datos)[0]
            if sub == 5:
                os.close(fd)
                del socks[s0]
                return 0
        except (OSError, OverflowError, ValueError) as e:
            return -(getattr(e, "errno", None)
                     or errno.EINVAL)
        raise AssertionError(sub)

    def red(sub, a, b, regs):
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
                if isinstance(destino, socket.socket):
                    fileno = destino.fileno()
                elif isinstance(destino, tuple):
                    fileno = destino[1]
                else:
                    fileno = destino.fileno()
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

    def ejecutar(regs, pc, asa, vecs=None):
        if vecs is None:
            vecs = [[0, 0, 0, 0] for _ in range(8)]
        nonlocal contenido
        pila, llamadas = [], []
        cmp_par = (0, 0)
        pasos = 0
        try:
            while True:
                pasos += 1
                assert pasos < 200000000
                if pc >= len(nodos):
                    return 0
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
                        grupo[0] = 133
                        return 133
                    regs[a] //= regs[b]
                elif op == O["MOD"]:
                    if regs[b] == 0:
                        grupo[0] = 133
                        return 133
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
                    with bump_lock:
                        regs[a] = bump[0]
                        bump[0] += (regs[b] + 4095) & ~4095
                elif op == O["PRINT"]:
                    with salida_lock:
                        salida.append(str(regs[a]))
                        if cola is not None:
                            cola.put(str(regs[a]))
                elif op == O["EXIT"]:
                    grupo[0] = regs[a] & 255
                    return grupo[0]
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
                        grupo[0] = 3
                        return 3
                    regs[a] = bump[0]
                    mem[bump[0]:bump[0] + len(contenido)] = \
                        contenido
                    bump[0] += (len(contenido) + 4095) & ~4095
                    regs[b] = len(contenido)
                elif op == O["WRITEFILE"]:
                    if contenido is None:
                        grupo[0] = 3
                        return 3
                    contenido = bytes(
                        mem[regs[a]:regs[a] + regs[b]])
                elif op == O["HILO"]:
                    sub = b & 15
                    if sub == 0:       # lanza
                        hijo_regs = list(regs)
                        hijo_regs[a] = 0
                        with atom_lock:
                            asa_id = siguiente_asa[0]
                            siguiente_asa[0] += 1
                            asas[asa_id] = [0,
                                            threading.Event()]
                        hilo = threading.Thread(
                            target=ejecutar,
                            args=(hijo_regs,
                                  etiquetas[b >> 4], asa_id,
                                  [list(v) for v in vecs]),
                            daemon=True)
                        hilos.append(hilo)
                        hilo.start()
                        regs[a] = asa_id
                    elif sub == 1:     # espera
                        src = regs[(b >> 4) & 7]
                        entrada = asas.get(src)
                        if not src or entrada is None:
                            regs[a] = M64
                        else:
                            entrada[1].wait()
                            regs[a] = entrada[0]
                            del asas[src]
                    elif sub == 2:     # salida
                        if asa is not None:
                            asas[asa][0] = regs[a]
                            asas[asa][1].set()
                        return ("salida", regs[a])
                    elif sub in (3, 4):  # atom suma/cas
                        addr = regs[(b >> 4) & 7]
                        val = regs[(b >> 7) & 7]
                        with atom_lock:
                            viejo = struct.unpack_from(
                                "<Q", mem, addr)[0]
                            if sub == 3:
                                struct.pack_into(
                                    "<Q", mem, addr,
                                    (viejo + val) & M64)
                            elif viejo == regs[a]:
                                struct.pack_into(
                                    "<Q", mem, addr, val)
                        regs[a] = viejo
                    elif sub == 5:     # futex espera
                        addr = regs[a]
                        val = regs[(b >> 4) & 7] & 0xFFFFFFFF
                        with futex_cond:
                            gen = futex_gen[0]
                            while (struct.unpack_from(
                                    "<I", mem, addr)[0] == val
                                    and futex_gen[0] == gen):
                                futex_cond.wait()
                    elif sub == 6:     # futex despierta
                        with futex_cond:
                            futex_gen[0] += 1
                            futex_cond.notify(
                                n=regs[(b >> 4) & 7])
                    elif sub == 7:     # barrera
                        pass
                    else:
                        raise AssertionError(sub)
                elif op == O["VEC"]:
                    sub, src = b & 15, (b >> 4) & 7
                    if sub == 0:
                        vecs[a] = [0, 0, 0, 0]
                    elif sub == 15:
                        for v in vecs:
                            v[2] = v[3] = 0
                    elif sub in (1, 2, 13):
                        base, idx, escala, disp = \
                            voidc.unpack_x(b >> 4)
                        addr = (regs[base]
                                + regs[idx] * escala + disp)
                        if sub == 2:
                            struct.pack_into(
                                "<4Q", mem, addr, *vecs[a])
                        else:
                            lanes = list(struct.unpack_from(
                                "<4Q", mem, addr))
                            if sub == 1:
                                vecs[a] = lanes
                            else:
                                vecs[a] = [
                                    (x + y) & M64 for x, y
                                    in zip(vecs[a], lanes)]
                    elif sub in (3, 14, 5, 6):
                        f = {3: lambda x, y: (x + y) & M64,
                             14: lambda x, y: (x - y) & M64,
                             5: lambda x, y: x ^ y,
                             6: lambda x, y: x & y}[sub]
                        vecs[a] = [f(x, y) for x, y
                                   in zip(vecs[a], vecs[src])]
                    elif sub in (4, 7):
                        def lanes32(v):
                            return [x & 0xFFFFFFFF
                                    for lane in v
                                    for x in (lane, lane >> 32)]
                        la, ls = lanes32(vecs[a]), lanes32(vecs[src])
                        r = [((x + y) if sub == 4 else (x * y))
                             & 0xFFFFFFFF
                             for x, y in zip(la, ls)]
                        vecs[a] = [r[2 * i] | (r[2 * i + 1] << 32)
                                   for i in range(4)]
                    elif sub == 12:
                        vecs[a] = list(vecs[src])
                    elif sub == 8:
                        vecs[a] = [regs[src]] * 4
                    elif sub == 9:
                        v = regs[src] & 0xFFFFFFFF
                        vecs[a] = [v | (v << 32)] * 4
                    elif sub == 10:
                        regs[a] = sum(vecs[src]) & M64
                    elif sub == 11:
                        l32 = [x & 0xFFFFFFFF
                               for lane in vecs[src]
                               for x in (lane, lane >> 32)]
                        regs[a] = sum(
                            (l32[i] + l32[i + 4]) & 0xFFFFFFFF
                            for i in range(4)) & M64
                    else:
                        raise AssertionError(sub)
                elif op == O["RED"]:
                    regs[a] = red(b & 15, a, b, regs) & M64
                elif op == O["TIEMPO"]:
                    regs[a] = tiempo(b & 15, a, b, regs) & M64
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
        except BaseException as e:
            errores.append(e)
            if asa is not None and asa in asas:
                asas[asa][1].set()
            raise
    try:
        resultado = ejecutar([0] * 8, 0, None)
        if isinstance(resultado, tuple):
            for hilo in hilos:
                hilo.join(timeout=30)
            codigo = 0
        else:
            codigo = resultado
        if errores and grupo[0] is None:
            raise errores[0]
        return salida, codigo, contenido
    finally:
        for sock in socks.values():
            try:
                if isinstance(sock, tuple):
                    os.close(sock[1])
                else:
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



# Programas reales de hace_todo: bordes-vec
# (todas las sub-ops, escalas, disp negativo,
# sin alinear, UPPER), suma-vec chica con 8
# acumuladores, matriz-vec y suma-vec-par con
# hilos (vec por hilo + llave hilo). Salidas
# exactas ARM simulado == x86 nativo == oraculo.
for nombre, prog in (
        ("bordes-vec", hace_todo.bordes_vec()),
        ("suma-vec", hace_todo.suma_vec(
            n=200000, reps=5)),
        ("matriz-vec", hace_todo.matriz_vec(m=64)),
        ("suma-vec-par", hace_todo.suma_vec_par(
            n=200000, reps=5, hilos=4))):
    caso_self(nombre, grafo_prog(prog), nodos_de(prog))

# REDD con desborde por mitades: lanes u32 que
# suman mas de 2^32 por par; la reduccion AVX2
# suma pares mod 2^32 y luego 4 lanes en u64.
nodos = [N("REGISTRO"), N("ARENA"),
         N("CONST", 7, 4096), N("ALLOC", 0, 7),
         N("CONST", 1, 0xFFFFFFFF),
         N("VEC", 1, voidc.pack_vec_reg("BCASTD", 1)),
         N("VEC", 2, voidc.pack_vec_reg("REDD", 1)),
         N("PRINT", 2),
         N("CONST", 1, 0),
         N("VEC", 1, voidc.pack_vec_mem(
             "STORE", 0, 1, 8, 0)),
         N("LOAD64", 2, 0), N("PRINT", 2),
         N("CONST", 7, 0), N("EXIT", 7)]
caso_self("redd-desborde", grafo_de(nodos), nodos)

# Llave hilo sola: aceptada y bytes identicos al
# programa sin declaraciones (sin HILO no cambia
# la emision ni EXIT pasa a exit_group).
base = [N("REGISTRO"), N("CONST", 0, 5), N("PRINT", 0),
        N("CONST", 7, 0), N("EXIT", 7)]
elf_base = compila_arm(grafo_de(base)).stdout
for nombre, extra in (
        ("llave-hilo-sola", [N("LLAVE_HILO")]),
        ("llave-hilo-red-tiempo",
         [N("LLAVE_HILO"), N("LLAVE_RED"),
          N("LLAVE_TIEMPO")])):
    grafo = grafo_de(extra + base)
    r = compila_arm(grafo)
    assert r.returncode == 0, nombre
    assert r.stdout == elf_base, nombre
    assert r.stdout == hv.compila_oraculo(grafo), nombre
    print(f"{nombre}: aceptado, ELF {len(r.stdout)} B "
          f"identico a sin-declaraciones")


def con_hilo(decls, a, b, extra=()):
    return grafo_de([N("REGISTRO")] + decls
                    + [N("HILO", a, b)] + list(extra)
                    + [N("CONST", 7, 0), N("EXIT", 7)])


alterado = bytearray(grafo_de(
    [N("REGISTRO"),
     N("VEC", 0, voidc.pack_vec_reg("ADDQ", 1)),
     N("CONST", 7, 0), N("EXIT", 7)]))
alterado[-3] ^= 1
rechazos = {
    "hilo-a-8": con_hilo([N("LLAVE_HILO")], 8, 7),
    "lanza-etiqueta-ausente": con_hilo(
        [N("LLAVE_HILO")], 1, 99 << 4),
    "salida-pack-sobrante": con_hilo(
        [N("LLAVE_HILO")], 1, 2 | 16),
    "barrera-pack-sobrante": con_hilo(
        [N("LLAVE_HILO")], 1, 7 | 16),
    "atom-suma-pack-sobrante": con_hilo(
        [N("LLAVE_HILO")], 1,
        voidc.pack_hilo_atom("ATOM_SUMA", 2, 3) | 1024),
    "atom-cas-pack-sobrante": con_hilo(
        [N("LLAVE_HILO")], 1,
        voidc.pack_hilo_atom("ATOM_CAS", 2, 3) | 1024),
    "espera-pack-sobrante": con_hilo(
        [N("LLAVE_HILO")], 1,
        voidc.pack_hilo_reg("ESPERA", 2) | 128),
    "futex-espera-pack-sobrante": con_hilo(
        [N("LLAVE_HILO")], 1,
        voidc.pack_hilo_reg("FUTEX_ESPERA", 2) | 128),
    "futex-despierta-pack-sobrante": con_hilo(
        [N("LLAVE_HILO")], 1,
        voidc.pack_hilo_reg("FUTEX_DESPIERTA", 2) | 128),
    "sub-8": con_hilo([N("LLAVE_HILO")], 1, 8),
    "sub-15": con_hilo([N("LLAVE_HILO")], 1, 15),
    "vec-alterado": bytes(alterado),
    "archivo-sin-llave": grafo_de(
        [N("REGISTRO"), N("ARCHIVO", 0, 0),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "vec-a-8": grafo_de(
        [N("REGISTRO"), N("VEC", 8, 0),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "vec-reg-pack-sobrante": grafo_de(
        [N("REGISTRO"),
         N("VEC", 0, voidc.pack_vec_reg("ADDQ", 1) | 128),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "vec-zero-pack-sobrante": grafo_de(
        [N("REGISTRO"), N("VEC", 0, 16),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "vec-upper-pack-sobrante": grafo_de(
        [N("REGISTRO"), N("VEC", 0, 15 | 16),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "vec-mem-indice-4": grafo_de(
        [N("REGISTRO"), N("ARENA"),
         N("VEC", 0, voidc.pack_vec_mem(
             "LOAD", 0, 4, 8, 0)),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "vec-mem-pack-sobrante": grafo_de(
        [N("REGISTRO"), N("ARENA"),
         N("VEC", 0, voidc.pack_vec_mem(
             "LOAD", 0, 1, 8, 0) | (1 << 44)),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "op-ancho": grafo_de(
        [N("REGISTRO"), N("ANCHO", 0, 0),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "red-sin-llave": grafo_de(
        [N("REGISTRO"),
         N("RED", 1, voidc.pack_red_reg("ESCUCHA", 4)),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "tiempo-sin-llave": grafo_de(
        [N("REGISTRO"), N("TIEMPO", 1, 0),
         N("CONST", 7, 0), N("EXIT", 7)]),
}
for sub, nombre_sub, pack in (
        (0, "lanza", 10 << 4),
        (1, "espera", voidc.pack_hilo_reg("ESPERA", 2)),
        (2, "salida", 2),
        (3, "atom-suma",
         voidc.pack_hilo_atom("ATOM_SUMA", 2, 3)),
        (4, "atom-cas",
         voidc.pack_hilo_atom("ATOM_CAS", 2, 3)),
        (5, "futex-espera",
         voidc.pack_hilo_reg("FUTEX_ESPERA", 2)),
        (6, "futex-despierta",
         voidc.pack_hilo_reg("FUTEX_DESPIERTA", 2)),
        (7, "barrera", 7)):
    extra = [N("LABEL", 10)] if sub == 0 else []
    rechazos[nombre_sub + "-sin-llave"] = con_hilo(
        [], 1, pack, extra)
for nombre, grafo in rechazos.items():
    r = compila_arm(grafo)
    assert r.returncode == 9, (nombre, r.returncode)
    assert r.stdout == b"", (nombre, r.stdout[:32])
    assert hv.compila_oraculo(grafo) is None, nombre
print(f"rechazos exit 9 sin salida: {len(rechazos)} casos")

# Bench honesto: compilar suma-vec
# en ARM simulado contra oraculo Python en proceso
# y voidc-auto x86 proceso. El simulador no es
# Termux: ARM nativo en telefono queda por medir.
grafo_timer = grafo_prog(hace_todo.suma_vec())
t_arm, t_py, t_x86 = [], [], []
for _ in range(11):
    t0 = time.perf_counter()
    r = compila_arm(grafo_timer)
    t_arm.append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0
    t0 = time.perf_counter()
    assert hv.compila_oraculo(grafo_timer) == r.stdout
    t_py.append((time.perf_counter() - t0) * 1000)
    ruta = "/tmp/void-v73-bench-hilo"
    with open(ruta, "wb") as f:
        f.write(grafo_timer)
    t0 = time.perf_counter()
    subprocess.run([AUTO, ruta], check=True,
                   capture_output=True, text=True)
    t_x86.append((time.perf_counter() - t0) * 1000)
print(f"bench compilar suma-vec: voidc-arm64 "
      f"simulado {statistics.median(t_arm):.2f} ms "
      f"proceso, oraculo Python "
      f"{statistics.median(t_py):.2f} ms en proceso, "
      f"voidc-auto x86 {statistics.median(t_x86):.2f} "
      f"ms proceso, mediana intercalada de 11")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v72.py")],
               check=True, timeout=3600)
print("regresion verifica_v72 completa verde "
      "(encadena v71..v57..)")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v73 OK")
