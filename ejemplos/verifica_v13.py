#!/usr/bin/env python3
# Verifica void v13 hilos/canales en signos: nodo HILO con
# lanza/espera/salida/atomicos/futex/barrera y llave hilo,
# validacion/vida/emision dentro de voidc-en-void, canal SPSC
# escrito en signos y suma paralela medida contra C pthread.
# Sin emojis en codigo.
import hashlib, os, shutil, statistics, subprocess, sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc, hace_voidc, hace_signos, hace_todo
EJ = os.path.join(RAIZ, "ejemplos")
AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
O = voidc.OPS


def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def mediana_grupo(cmds, reps=15):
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
    ruta = f"/tmp/void-v13-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v13-{nombre}"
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
for nombre, hacer in hace_todo.PROGRAMAS_HILO.items():
    prog = hacer()
    ruta_signos = os.path.join(EJ, nombre + ".signos")
    escribe(ruta_signos, (prog.signos() + "\n").encode("utf-8"))
    binarios[nombre] = compila_disco(nombre, os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{os.path.getsize(binarios[nombre])} B ELF")

esperado_bordes = [100, 123, 123, 200, 200, 200, 200, 201, 202,
                   111, 222, 42, 4096, 18446744073709551615]
out = corre([binarios["bordes-hilo"]]).stdout.splitlines()
assert out == [str(x) for x in esperado_bordes], out
print("bordes hilo exactos: atomicos r12/r13, futex sin dormir, "
      "herencia con asa=0 en hijo, 64 lanzas, espera asa 0 = -1")

out = corre([binarios["contador-par"]]).stdout.splitlines()
assert out == ["400000", "400000", "800000"], out
prog = hace_todo.contador_par(hilos=3, vueltas=10000)
ruta = compila_signos("contador-3", prog.signos())
out = corre([ruta]).stdout.splitlines()
assert out == ["30000", "30000", "60000"], out
print("contador-par exacto: fetch-add y CAS bajo contencion "
      "4x100000 y 3x10000")

for n, cap, reps in ((0, 16, 3), (1, 2, 10), (7, 2, 10),
                     (50000, 2, 5), (100000, 16, 5)):
    prog = hace_todo.canal(n=n, cap=cap)
    ruta = compila_signos(f"canal-{n}-{cap}", prog.signos())
    esperado = f"{n * (n + 1) // 2}\n{n}\n{n}"
    ts = []
    for _ in range(reps):
        t = time.perf_counter()
        out = corre([ruta]).stdout.strip()
        ts.append((time.perf_counter() - t) * 1000)
        assert out == esperado, (n, cap, out)
    print(f"canal n={n} cap={cap}: {reps}/{reps} exacto, "
          f"mediana {statistics.median(ts):.1f} ms")

for hacer in (hace_todo.suma_par, hace_todo.suma_vec_par):
    for n, hilos in ((0, 4), (1, 4), (31, 2), (100, 7),
                     (1000003, 4)):
        prog = hacer(n=n, reps=3, hilos=hilos)
        ruta = compila_signos(f"{hacer.__name__}-{n}-{hilos}",
                              prog.signos())
        out = corre([ruta]).stdout.strip()
        assert out == str(3 * n * (n + 1) // 2), (hacer, n, out)
print("suma-par y suma-vec-par exactas en n=0,1,31,100,1000003")

# Errores duros hilo: exit 9 y archivo intacto en voidc-auto,
# y la partera espejo rechaza los mismos grafos.
base = [n for n in voidc.de_signos(
    hace_todo.bordes_hilo().signos()) if n[0] != O["HUELLA"]]
casos = {
    "sin-llave": [n for n in base if n[0] != O["LLAVE_HILO"]],
}
primera = next(i for i, n in enumerate(base) if n[0] == O["HILO"])
def muta(nombre, nodo):
    nodos = list(base); nodos[primera] = nodo
    casos[nombre] = nodos
muta("sub-imposible", (O["HILO"], 2, 8))
muta("a-imposible", (O["HILO"], 8, 3))
muta("atom-basura", (O["HILO"], 2, 3 | (5 << 4) | (6 << 7) | 1024))
muta("espera-basura", (O["HILO"], 2, 1 | (2 << 4) | 128))
muta("salida-basura", (O["HILO"], 2, 2 | 16))
muta("barrera-basura", (O["HILO"], 0, 7 | 16))
muta("lanza-fantasma", (O["HILO"], 2, voidc.pack_hilo_lanza(999)))
for nombre, nodos in casos.items():
    nodos = voidc.con_huella(nodos)
    ruta = f"/tmp/void-v13-err-{nombre}"
    datos = voidc.encode(nodos)
    escribe(ruta, datos); os.chmod(ruta, 0o755)
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert open(ruta, "rb").read() == datos, nombre
    try:
        voidc.check_general(nodos)
        raise AssertionError(nombre + " partera debio rechazar")
    except SystemExit:
        pass
print(f"errores hilo: exit 9, archivo intacto en {len(casos)} casos")

regresion = {
    "caza": ([], "void cuenta=660066 suma=3300335709573"),
    "datos": ([os.path.join(EJ, "datos.vcol")],
              "void cuenta=3987 suma=198431496"),
    "fib": ([], "75025"),
    "primos": ([], "664579"),
    "iam-general": ([], "1979259\n9898183943636"),
    "suma-vec": ([], str(50 * 2000000 * 2000001 // 2)),
}
for nombre, (args, esperado) in regresion.items():
    ruta = compila_disco(nombre)
    out = corre([ruta] + args).stdout.strip()
    assert out == esperado, (nombre, out)
ruta = compila_disco("revoca")
r = corre([ruta, os.path.join(EJ, "sesiones.vcol")], ok=False)
assert r.returncode == 7 and "ejecutadas=0" in r.stdout, r.stdout
print("regresion caza/datos/revoca/fib/primos/iam/suma-vec exacta")

# Rival C pthread mismo algoritmo: pedazos escalares, reps dentro
# del hilo, llenado incluido en ambos lados.
fuente = "/tmp/void-hilo.c"
escribe(fuente, rb"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <pthread.h>
static uint64_t *a; static int n=2000000, reps=50, hilos;
static void* trabaja(void*arg){
 long t=(long)arg; int chunk=(n+hilos-1)/hilos;
 int ini=t*chunk, fin=ini+chunk; if(fin>n)fin=n;
 uint64_t s=0;
 for(int r=0;r<reps;r++) for(int i=ini;i<fin;i++) s+=a[i];
 return (void*)(uintptr_t)s;
}
int main(int argc,char**argv){
 hilos=atoi(argv[1]); a=malloc((size_t)n*8);
 for(int i=0;i<n;i++) a[i]=i+1;
 pthread_t th[64]; uint64_t total=0;
 for(long t=0;t<hilos;t++) pthread_create(&th[t],0,trabaja,(void*)t);
 for(int t=0;t<hilos;t++){void*res;pthread_join(th[t],&res);
  total+=(uintptr_t)res;}
 printf("%llu\n",(unsigned long long)total);
 return 0;
}
""")
corre(["gcc", "-O2", fuente, "-o", "/tmp/void-hilo-c", "-pthread"])
corre(["gcc", "-O2", "-march=native", fuente, "-o",
       "/tmp/void-hilo-cn", "-pthread"])

esperado = str(50 * 2000000 * 2000001 // 2)
rutas = {}
for hilos in (1, 2, 4):
    prog = hace_todo.suma_par(hilos=hilos)
    rutas[hilos] = compila_signos(f"suma-par-{hilos}", prog.signos())
prog = hace_todo.suma_vec_par(hilos=4)
ruta_vec_par = compila_signos("suma-vec-par-4", prog.signos())
resultados = mediana_grupo(
    [[rutas[1]], [rutas[2]], [rutas[4]],
     ["/tmp/void-hilo-c", "1"], ["/tmp/void-hilo-c", "2"],
     ["/tmp/void-hilo-c", "4"], [ruta_vec_par],
     ["/tmp/void-hilo-cn", "4"]])
nombres = ("void 1h", "void 2h", "void 4h", "C -O2 1h",
           "C -O2 2h", "C -O2 4h", "void SIMD 4h", "C native 4h")
ms = {}
for nombre, (out, mediana) in zip(nombres, resultados):
    assert out == esperado, (nombre, out)
    ms[nombre] = mediana
    print(f"suma 2M u64 x50 {nombre}: {mediana:.1f} ms")
print(f"escala void: 2h {ms['void 1h'] / ms['void 2h']:.2f}x, "
      f"4h {ms['void 1h'] / ms['void 4h']:.2f}x contra 1h; "
      f"void/C -O2 en 4h {ms['C -O2 4h'] / ms['void 4h']:.2f}x; "
      f"SIMD+hilos {ms['void 1h'] / ms['void SIMD 4h']:.2f}x "
      f"contra void 1h y {ms['C native 4h'] / ms['void SIMD 4h']:.2f}x "
      f"contra C native 4h")
print("void v13 hilos/canales verificado")
