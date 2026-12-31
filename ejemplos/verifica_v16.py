#!/usr/bin/env python3
# Verifica void v16 pool por lote en signos: cada obrero reclama
# un rango de tareas con un solo fetch-add, suma el rango
# contiguo del lote con SIMD AVX2 y sube HECHAS por lote con
# otro fetch-add, sin encola/desencola por tarea. La cola MPMC v15
# sigue siendo la pieza general pa' mensajes; pa' rangos de
# trabajo conocidos, la cola por tarea es trabajo eliminable.
# Medido contra void pool v15, void lote=1 (mismo contador sin
# lote, pa' aislar el efecto) y C pthread cola y C pthread lote
# con el mismo algoritmo. Sin opcode nuevo: punto fijo doble
# identico a v14/v15. Sin emojis en codigo.
import hashlib, os, shutil, statistics, subprocess, sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import hace_voidc, hace_signos, hace_todo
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
    ruta = f"/tmp/void-v16-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v16-{nombre}"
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


for nombre, hacer in hace_todo.PROGRAMAS_LOTE.items():
    prog = hacer()
    escribe(os.path.join(EJ, nombre + ".signos"),
            (prog.signos() + "\n").encode("utf-8"))
    ruta = compila_disco(nombre, os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{os.path.getsize(ruta)} B ELF, lote adaptativo "
          f"512/8192/32768 = "
          f"{hace_todo.lote_adaptativo(512, 4)}/"
          f"{hace_todo.lote_adaptativo(8192, 4)}/"
          f"{hace_todo.lote_adaptativo(32768, 4)}")

# Exacto en bordes: tareas 0, lote mayor que tareas (un obrero
# reclama todo y los demas salen), n irregular, hilos != 4.
for n, reps_t, tareas, hilos in (
        (0, 3, 0, 4), (1000, 2, 1, 4), (100003, 3, 37, 3),
        (50000, 2, 1000, 4), (99991, 2, 128, 2), (10, 3, 100, 4)):
    esperado_total = reps_t * n * (n + 1) // 2
    for lote in (None, 1, 4, 16, 64, 100000):
        prog = hace_todo.pool_lote(n=n, reps=reps_t, tareas=tareas,
                                   hilos=hilos, lote=lote)
        ruta = compila_signos(
            f"lote-{n}-{tareas}-{hilos}-{lote}", prog.signos())
        for _ in range(5):
            out = corre([ruta]).stdout.strip()
            assert out == f"{esperado_total}\n{tareas}\n{hilos}", \
                (n, tareas, hilos, lote, out)
    print(f"pool-lote n={n} tareas={tareas} hilos={hilos}: "
          f"lote None/1/4/16/64/100000 exacto 5/5")

# Regresion v10-v15 por el camino void.
regresion = {
    "fib": ([], "75025"),
    "iam-general": ([], "1979259\n9898183943636"),
    "suma-vec": ([], str(50 * 2000000 * 2000001 // 2)),
    "pool": ([], f"{50 * 2000000 * 2000001 // 2}\n512\n4"),
}
for nombre, (args, esperado) in regresion.items():
    ruta = compila_disco(nombre)
    out = corre([ruta] + args).stdout.strip()
    assert out == esperado, (nombre, out)
ruta = compila_disco("revoca")
r = corre([ruta, os.path.join(EJ, "sesiones.vcol")], ok=False)
assert r.returncode == 7 and "ejecutadas=0" in r.stdout, r.stdout
print("regresion fib/iam/suma-vec/pool/revoca exacta")

# Rival C pthread: modo 1 = pool cola Vyukov de v15, modo 3 =
# pool lote con el mismo reclamo por rango que void v16.
fuente = "/tmp/void-pool-lote.c"
escribe(fuente, rb"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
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
static uint64_t *a; static int n = 2000000, reps = 50, tareas, lote;
static _Atomic uint64_t hechas, main_dormido, siguiente;
static uint64_t suma_trozo(uint64_t t){
 int trozo = (n + tareas - 1) / tareas;
 int ini = (int)t * trozo, fin = ini + trozo; if (fin > n) fin = n;
 uint64_t s = 0;
 for (int r = 0; r < reps; r++)
  for (int i = ini; i < fin; i++) s += a[i];
 return s;
}
static void avisa_main(void){
 if (atomic_load(&main_dormido)) futex_despierta(&hechas, 1);
}
static void espera_hechas(void){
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
}
static void* obrero_cola(void *arg){
 (void)arg; uint64_t acc = 0;
 for (;;) {
  uint64_t t = desencola();
  if (t == UINT64_MAX) break;
  acc += suma_trozo(t);
  atomic_fetch_add(&hechas, 1);
  avisa_main();
 }
 return (void*)(uintptr_t)acc;
}
static void* obrero_lote(void *arg){
 (void)arg; uint64_t acc = 0;
 for (;;) {
  uint64_t ini = atomic_fetch_add(&siguiente, (uint64_t)lote);
  if (ini >= (uint64_t)tareas) break;
  uint64_t fin = ini + (uint64_t)lote;
  if (fin > (uint64_t)tareas) fin = tareas;
  for (uint64_t t = ini; t < fin; t++) acc += suma_trozo(t);
  atomic_fetch_add(&hechas, fin - ini);
  avisa_main();
 }
 return (void*)(uintptr_t)acc;
}
int main(int argc, char **argv){
 int modo = atoi(argv[1]);
 tareas = atoi(argv[2]);
 lote = argc > 3 ? atoi(argv[3]) : 1;
 a = malloc((size_t)n * 8);
 for (int i = 0; i < n; i++) a[i] = i + 1;
 pthread_t th[4];
 if (modo == 1) {
  inicia_cola(1024);
  for (int i = 0; i < 4; i++) pthread_create(&th[i], 0, obrero_cola, 0);
  for (int t = 0; t < tareas; t++) encola((uint64_t)t);
  espera_hechas();
  for (int i = 0; i < 4; i++) encola(UINT64_MAX);
 } else {
  for (int i = 0; i < 4; i++) pthread_create(&th[i], 0, obrero_lote, 0);
  espera_hechas();
 }
 uint64_t total = 0;
 for (int i = 0; i < 4; i++) { void *r;
  pthread_join(th[i], &r); total += (uintptr_t)r; }
 printf("%llu\n%llu\n4\n", (unsigned long long)total,
  (unsigned long long)atomic_load(&hechas));
 return 0;
}
""")
corre(["gcc", "-O2", fuente, "-o", "/tmp/void-pool-lote-c", "-pthread"])
corre(["gcc", "-O2", "-march=native", fuente, "-o",
       "/tmp/void-pool-lote-cn", "-pthread"])

esperado_total = 50 * 2000000 * 2000001 // 2
for tareas, reps_b in ((512, 11), (8192, 11), (32768, 11)):
    lote = hace_todo.lote_adaptativo(tareas, 4)
    ruta_cola = compila_signos(
        f"pool-cola-{tareas}",
        hace_todo.pool(tareas=tareas).signos())
    ruta_lote = compila_signos(
        f"pool-lote-{tareas}",
        hace_todo.pool_lote(tareas=tareas).signos())
    ruta_lote1 = compila_signos(
        f"pool-lote1-{tareas}",
        hace_todo.pool_lote(tareas=tareas, lote=1).signos())
    resultados = mediana_grupo(
        [[ruta_cola], [ruta_lote], [ruta_lote1],
         ["/tmp/void-pool-lote-c", "1", str(tareas)],
         ["/tmp/void-pool-lote-c", "3", str(tareas), str(lote)],
         ["/tmp/void-pool-lote-cn", "3", str(tareas), str(lote)]],
        reps=reps_b)
    nombres = ("void pool cola v15", "void pool lote",
               "void pool lote=1", "C pool cola",
               "C pool lote", "C native pool lote")
    ms = {}
    for nombre, (out, mediana) in zip(nombres, resultados):
        assert out == f"{esperado_total}\n{tareas}\n4", (nombre, out)
        ms[nombre] = mediana
        print(f"suma 2M u64 x50 tareas={tareas} lote={lote} "
              f"{nombre}: {mediana:.1f} ms")
    print(f"tareas={tareas}: lote contra cola void "
          f"{ms['void pool cola v15'] / ms['void pool lote']:.2f}x, "
          f"lote contra lote=1 void "
          f"{ms['void pool lote=1'] / ms['void pool lote']:.2f}x, "
          f"void lote contra C cola "
          f"{ms['C pool cola'] / ms['void pool lote']:.2f}x, "
          f"void lote contra C lote "
          f"{ms['C pool lote'] / ms['void pool lote']:.2f}x, "
          f"void lote contra C native lote "
          f"{ms['C native pool lote'] / ms['void pool lote']:.2f}x")
print("void v16 pool por lote verificado")
