#!/usr/bin/env python3
# Verifica void v15 pool de hilos + canal MPMC en signos: cola
# acotada con tickets atomicos, celdas de 64 B, giro corto y
# futex con contador de dormidos (wake a todos los de la celda),
# pool que lanza W obreros una vez pa' T tareas, medido contra
# lanza-por-tarea v13 y contra C pthread con el mismo algoritmo.
# Sin opcode nuevo: el compilador no cambia y el punto fijo
# doble tiene que salir identico a v14. Sin emojis en codigo.
import functools, hashlib, os, shutil, statistics, subprocess
import sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc, hace_voidc, hace_signos, hace_todo
EJ = os.path.join(RAIZ, "ejemplos")
AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")


def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def mediana_grupo(cmds, reps=11):
    ts = {i: [] for i in range(len(cmds))}
    salidas = [None] * len(cmds)
    for _ in range(reps):
        for i, cmd in enumerate(cmds):
            t = time.perf_counter()
            salidas[i] = corre(cmd).stdout.strip()
            ts[i].append((time.perf_counter() - t) * 1000)
    return [(salidas[i], statistics.median(ts[i]))
            for i in range(len(cmds))]


for nombre, autor in (("voidc", hace_voidc.construye()),
                      ("signos", hace_signos.construye())):
    txt = open(os.path.join(EJ, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == autor.signos(), nombre
    print(f"{nombre}.signos: {len(autor.nodes) + 1} nodos, autor calza")


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v15-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta]); os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


gen1_ruta, gen1 = bootstrap("voidc", SIGNOS, AUTO)
_, gen2 = bootstrap("voidc", SIGNOS, gen1_ruta, "2")
assert gen1 == gen2, "voidc gen1 != gen2"
escribe(AUTO, gen2); os.chmod(AUTO, 0o755)
print(f"punto fijo voidc: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")

gen1_ruta, gen1 = bootstrap("signos", SIGNOS, AUTO)
_, gen2 = bootstrap("signos", gen1_ruta, AUTO, "2")
assert gen1 == gen2, "signos gen1 != gen2"
escribe(SIGNOS, gen2); os.chmod(SIGNOS, 0o755)
print(f"punto fijo signos: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v15-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
    corre([AUTO, ruta]); os.chmod(ruta, 0o755)
    if destino:
        shutil.copyfile(ruta, destino); os.chmod(destino, 0o755)
        return destino
    return ruta


def compila_disco(nombre, destino=None):
    texto = open(os.path.join(EJ, nombre + ".signos"),
                 encoding="utf-8").read()
    return compila_signos(nombre, texto, destino)


binarios = {}
for nombre, hacer in hace_todo.PROGRAMAS_POOL.items():
    prog = hacer()
    ruta_signos = os.path.join(EJ, nombre + ".signos")
    escribe(ruta_signos, (prog.signos() + "\n").encode("utf-8"))
    binarios[nombre] = compila_disco(nombre, os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{os.path.getsize(binarios[nombre])} B ELF")


def xor_hasta(n):
    return functools.reduce(int.__xor__, range(1, n + 1), 0)


# Canal MPMC exacto: suma+xor+cuenta+enviados prueban que no se
# perdio ni se duplico item. cap=2 con 3P2C es el caso que
# colgaba con wake a uno solo: varios tickets duermen en la
# misma celda y hay que despertar a todos.
for n, cap, prod, cons, reps in (
        (0, 16, 2, 2, 5), (1, 2, 1, 1, 10), (7, 2, 2, 3, 10),
        (5000, 2, 3, 2, 10), (99999, 16, 3, 1, 5),
        (99999, 16, 1, 3, 5), (200000, 1024, 1, 1, 3),
        (200000, 16, 4, 4, 5)):
    prog = hace_todo.canal_mpmc(n=n, cap=cap, productores=prod,
                                consumidores=cons)
    ruta = compila_signos(f"canal-{n}-{cap}-{prod}-{cons}",
                          prog.signos())
    esperado = "\n".join(str(x) for x in (
        n * (n + 1) // 2, xor_hasta(n), n, n, prod + cons))
    for _ in range(reps):
        out = corre([ruta]).stdout.strip()
        assert out == esperado, (n, cap, prod, cons, out)
    print(f"canal-mpmc n={n} cap={cap} {prod}P{cons}C: "
          f"{reps}/{reps} exacto")

# Pool exacto con lanzas == W siempre, y lanza-tareas con
# lanzas == T: el reuso se ve en el recibo, no se canta.
for n, reps_t, tareas, hilos, cap in (
        (0, 3, 0, 4, 16), (1000, 2, 1, 4, 2),
        (100000, 3, 37, 4, 16), (100003, 3, 7, 3, 16),
        (50000, 2, 1000, 4, 16)):
    esperado_total = reps_t * n * (n + 1) // 2
    prog = hace_todo.pool(n=n, reps=reps_t, tareas=tareas,
                          hilos=hilos, cap=cap)
    ruta = compila_signos(f"pool-{n}-{tareas}-{hilos}",
                          prog.signos())
    for _ in range(5):
        out = corre([ruta]).stdout.strip()
        assert out == f"{esperado_total}\n{tareas}\n{hilos}", out
    prog = hace_todo.lanza_tareas(n=n, reps=reps_t, tareas=tareas,
                                  hilos=hilos)
    ruta = compila_signos(f"lanza-{n}-{tareas}-{hilos}",
                          prog.signos())
    out = corre([ruta]).stdout.strip()
    assert out == f"{esperado_total}\n{tareas}\n{tareas}", out
    print(f"pool/lanza n={n} tareas={tareas} hilos={hilos}: exacto")

# Regresion v10-v14 por el camino void.
regresion = {
    "caza": ([], "void cuenta=660066 suma=3300335709573"),
    "datos": ([os.path.join(EJ, "datos.vcol")],
              "void cuenta=3987 suma=198431496"),
    "fib": ([], "75025"),
    "primos": ([], "664579"),
    "iam-general": ([], "1979259\n9898183943636"),
    "suma-vec": ([], str(50 * 2000000 * 2000001 // 2)),
    "contador-par": ([], "400000\n400000\n800000"),
    "canal": ([], f"{100000 * 100001 // 2}\n100000\n100000"),
    "suma-ancha": ([], str(50 * 2000000 * 2000001 // 2)),
    "suma-ancha-par": ([], str(50 * 2000000 * 2000001 // 2)),
}
for nombre, (args, esperado) in regresion.items():
    ruta = compila_disco(nombre)
    out = corre([ruta] + args).stdout.strip()
    assert out == esperado, (nombre, out)
ruta = compila_disco("revoca")
r = corre([ruta, os.path.join(EJ, "sesiones.vcol")], ok=False)
assert r.returncode == 7 and "ejecutadas=0" in r.stdout, r.stdout
print("regresion caza/datos/revoca/fib/primos/iam/suma-vec/"
      "contador/canal/suma-ancha exacta")

# Rival C pthread con el MISMO algoritmo: cola Vyukov celdas
# 64 B, giro 512, seq con store plano + fence seq_cst antes de
# leer dormidos (Dekker), futex con contador de dormidos y wake
# a todos los de la celda, pool con veneno y lanza-por-tarea.
fuente = "/tmp/void-pool.c"
escribe(fuente, rb"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/futex.h>
typedef struct { _Atomic uint64_t seq; uint64_t val; char pad[48]; } Celda;
static Celda *celdas; static int cap;
static _Atomic uint64_t tail_, head_, espera_prod, espera_cons;
static void futex_espera(_Atomic uint64_t *a, uint64_t v){
 syscall(SYS_futex, (uint32_t*)a, FUTEX_WAIT_PRIVATE,
         (uint32_t)v, NULL, NULL, 0);
}
static void futex_despierta(_Atomic uint64_t *a, int n){
 syscall(SYS_futex, (uint32_t*)a, FUTEX_WAKE_PRIVATE, n,
         NULL, NULL, 0);
}
static void encola(uint64_t v){
 uint64_t t = atomic_fetch_add(&tail_, 1);
 Celda *c = &celdas[t & (cap - 1)];
 for (;;) {
  for (int i = 0; i < 512; i++)
   if (atomic_load_explicit(&c->seq, memory_order_acquire) == t)
    goto listo;
  atomic_fetch_add(&espera_prod, 1);
  atomic_thread_fence(memory_order_seq_cst);
  uint64_t s = atomic_load_explicit(&c->seq, memory_order_acquire);
  if (s != t) futex_espera(&c->seq, s);
  atomic_fetch_add(&espera_prod, (uint64_t)-1);
 }
 listo:
 c->val = v;
 atomic_store_explicit(&c->seq, t + 1, memory_order_relaxed);
 atomic_thread_fence(memory_order_seq_cst);
 if (atomic_load(&espera_cons) > 0)
  futex_despierta(&c->seq, INT_MAX);
}
static uint64_t desencola(void){
 uint64_t t = atomic_fetch_add(&head_, 1);
 Celda *c = &celdas[t & (cap - 1)];
 for (;;) {
  for (int i = 0; i < 512; i++)
   if (atomic_load_explicit(&c->seq, memory_order_acquire) == t + 1)
    goto listo;
  atomic_fetch_add(&espera_cons, 1);
  atomic_thread_fence(memory_order_seq_cst);
  uint64_t s = atomic_load_explicit(&c->seq, memory_order_acquire);
  if (s != t + 1) futex_espera(&c->seq, s);
  atomic_fetch_add(&espera_cons, (uint64_t)-1);
 }
 listo:;
 uint64_t v = c->val;
 atomic_store_explicit(&c->seq, t + (uint64_t)cap,
                       memory_order_relaxed);
 atomic_thread_fence(memory_order_seq_cst);
 if (atomic_load(&espera_prod) > 0)
  futex_despierta(&c->seq, INT_MAX);
 return v;
}
static void inicia_cola(int c){
 cap = c; celdas = malloc((size_t)cap * sizeof(Celda));
 for (int i = 0; i < cap; i++) {
  atomic_init(&celdas[i].seq, (uint64_t)i); celdas[i].val = 0;
 }
}
/* canal */
static int cn; static uint64_t slots[8][3];
static void* productor(void *arg){
 long p = (long)arg; int trozo = (cn + 1) / 2;
 int ini = p * trozo, fin = ini + trozo; if (fin > cn) fin = cn;
 for (int i = ini; i < fin; i++) encola((uint64_t)(i + 1));
 return (void*)(uintptr_t)(fin - ini);
}
static void* consumidor(void *arg){
 long c = (long)arg; int cuota = cn / 2;
 uint64_t suma = 0, x = 0;
 for (int i = 0; i < cuota; i++) {
  uint64_t v = desencola(); suma += v; x ^= v;
 }
 slots[c][0] = suma; slots[c][1] = x; slots[c][2] = cuota;
 return (void*)(uintptr_t)suma;
}
/* pool y lanza */
static uint64_t *a; static int n = 2000000, reps = 50, tareas;
static _Atomic uint64_t hechas, main_dormido;
static uint64_t suma_trozo(uint64_t t){
 int trozo = (n + tareas - 1) / tareas;
 int ini = (int)t * trozo, fin = ini + trozo; if (fin > n) fin = n;
 uint64_t s = 0;
 for (int r = 0; r < reps; r++)
  for (int i = ini; i < fin; i++) s += a[i];
 return s;
}
static void* obrero(void *arg){
 (void)arg; uint64_t acc = 0;
 for (;;) {
  uint64_t t = desencola();
  if (t == UINT64_MAX) break;
  acc += suma_trozo(t);
  atomic_fetch_add(&hechas, 1);
  if (atomic_load(&main_dormido))
   futex_despierta(&hechas, 1);
 }
 return (void*)(uintptr_t)acc;
}
static void* trabaja(void *arg){
 return (void*)(uintptr_t)suma_trozo((uint64_t)(uintptr_t)arg);
}
int main(int argc, char **argv){
 int modo = atoi(argv[1]);
 if (modo == 0) {
  cn = 1000000; inicia_cola(1024);
  pthread_t th[4]; uint64_t enviados = 0, suma = 0;
  for (long i = 0; i < 2; i++)
   pthread_create(&th[i], 0, productor, (void*)i);
  for (long i = 0; i < 2; i++)
   pthread_create(&th[2 + i], 0, consumidor, (void*)i);
  for (int i = 0; i < 2; i++) { void *r;
   pthread_join(th[i], &r); enviados += (uintptr_t)r; }
  for (int i = 0; i < 2; i++) { void *r;
   pthread_join(th[2 + i], &r); suma += (uintptr_t)r; }
  printf("%llu\n%llu\n%llu\n%llu\n4\n",
   (unsigned long long)suma,
   (unsigned long long)(slots[0][1] ^ slots[1][1]),
   (unsigned long long)(slots[0][2] + slots[1][2]),
   (unsigned long long)enviados);
  return 0;
 }
 tareas = atoi(argv[2]);
 a = malloc((size_t)n * 8);
 for (int i = 0; i < n; i++) a[i] = i + 1;
 if (modo == 1) {
  inicia_cola(1024);
  pthread_t th[4];
  for (int i = 0; i < 4; i++) pthread_create(&th[i], 0, obrero, 0);
  for (int t = 0; t < tareas; t++) encola((uint64_t)t);
  for (;;) {
   int listo = 0;
   for (int i = 0; i < 512; i++)
    if (atomic_load(&hechas) >= (uint64_t)tareas) { listo = 1; break; }
   if (listo) break;
   atomic_store(&main_dormido, 1);
   atomic_thread_fence(memory_order_seq_cst);
   uint64_t h = atomic_load(&hechas);
   if (h < (uint64_t)tareas) futex_espera(&hechas, h);
   atomic_store(&main_dormido, 0);
   if (atomic_load(&hechas) >= (uint64_t)tareas) break;
  }
  for (int i = 0; i < 4; i++) encola(UINT64_MAX);
  uint64_t total = 0;
  for (int i = 0; i < 4; i++) { void *r;
   pthread_join(th[i], &r); total += (uintptr_t)r; }
  printf("%llu\n%llu\n4\n", (unsigned long long)total,
   (unsigned long long)atomic_load(&hechas));
  return 0;
 }
 uint64_t total = 0;
 for (int base = 0; base < tareas; base += 4) {
  pthread_t th[4]; int lote = tareas - base; if (lote > 4) lote = 4;
  for (int i = 0; i < lote; i++)
   pthread_create(&th[i], 0, trabaja, (void*)(uintptr_t)(base + i));
  for (int i = 0; i < lote; i++) { void *r;
   pthread_join(th[i], &r); total += (uintptr_t)r; }
 }
 printf("%llu\n%d\n%d\n", (unsigned long long)total, tareas, tareas);
 return 0;
}
""")
corre(["gcc", "-O2", fuente, "-o", "/tmp/void-pool-c", "-pthread"])
corre(["gcc", "-O2", "-march=native", fuente, "-o",
       "/tmp/void-pool-cn", "-pthread"])

esperado_canal = "\n".join(str(x) for x in (
    1000000 * 1000001 // 2, xor_hasta(1000000), 1000000, 1000000, 4))
prog11 = hace_todo.canal_mpmc(productores=1, consumidores=1)
ruta11 = compila_signos("canal-11-1m", prog11.signos())
resultados = mediana_grupo(
    [[binarios["canal-mpmc"]], [ruta11],
     ["/tmp/void-pool-c", "0"], ["/tmp/void-pool-cn", "0"]])
nombres = ("void MPMC 2P2C", "void MPMC 1P1C", "C -O2 2P2C",
           "C native 2P2C")
ms = {}
for nombre, (out, mediana) in zip(nombres, resultados):
    esperado = esperado_canal
    if "1P1C" in nombre:
        esperado = esperado_canal[:-1] + "2"
    assert out == esperado, (nombre, out)
    ms[nombre] = mediana
    print(f"canal 1M cap1024 {nombre}: {mediana:.1f} ms")
print(f"canal void/C -O2 {ms['C -O2 2P2C'] / ms['void MPMC 2P2C']:.2f}x, "
      f"void/C native "
      f"{ms['C native 2P2C'] / ms['void MPMC 2P2C']:.2f}x")

esperado_total = 50 * 2000000 * 2000001 // 2
for tareas, reps_b in ((512, 11), (8192, 11), (32768, 7)):
    prog_pool = hace_todo.pool(tareas=tareas)
    ruta_pool = compila_signos(f"pool-{tareas}", prog_pool.signos())
    prog_lanza = hace_todo.lanza_tareas(tareas=tareas)
    ruta_lanza = compila_signos(f"lanza-{tareas}",
                                prog_lanza.signos())
    resultados = mediana_grupo(
        [[ruta_pool], [ruta_lanza],
         ["/tmp/void-pool-c", "1", str(tareas)],
         ["/tmp/void-pool-c", "2", str(tareas)]],
        reps=reps_b)
    nombres = ("void pool", "void lanza-por-tarea", "C pool",
               "C lanza-por-tarea")
    ms = {}
    for nombre, (out, mediana) in zip(nombres, resultados):
        lanzas = 4 if "pool" in nombre else tareas
        assert out == f"{esperado_total}\n{tareas}\n{lanzas}", \
            (nombre, out)
        ms[nombre] = mediana
        print(f"suma 2M u64 x50 tareas={tareas} {nombre}: "
              f"{mediana:.1f} ms")
    print(f"tareas={tareas}: pool contra lanza void "
          f"{ms['void lanza-por-tarea'] / ms['void pool']:.2f}x, "
          f"void pool contra C pool "
          f"{ms['C pool'] / ms['void pool']:.2f}x, "
          f"void pool contra C lanza "
          f"{ms['C lanza-por-tarea'] / ms['void pool']:.2f}x")
print("void v15 pool + canal MPMC verificado")
