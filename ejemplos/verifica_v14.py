#!/usr/bin/env python3
# Verifica void v14 ancho AVX-512 en signos: nodo ANCHO zmm
# 64 B con DETECTA (CPUID+XCR0) obligatorio antes de todo zmm,
# fallback AVX2 en el mismo binario, validacion/vida/emision
# EVEX dentro de voidc-en-void y suma/matriz/hilos medidos
# contra v13 y C -O2/native. Sin emojis en codigo.
import hashlib, os, shutil, statistics, struct, subprocess, sys, time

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
    ruta = f"/tmp/void-v14-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v14-{nombre}"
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
for nombre, hacer in hace_todo.PROGRAMAS_ANCHO.items():
    prog = hacer()
    ruta_signos = os.path.join(EJ, nombre + ".signos")
    escribe(ruta_signos, (prog.signos() + "\n").encode("utf-8"))
    binarios[nombre] = compila_disco(nombre, os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{os.path.getsize(binarios[nombre])} B ELF")

# Bordes: en esta maquina DETECTA=1 y corren las 17 sub-ops.
datos = bytes(range(64)) + bytes(8)
sin_alinear = sum(struct.unpack_from("<8Q", datos, 3)) & (2**64 - 1)
esperado_bordes = [1, 360, sin_alinear, 360, 360, 360, 360, 360,
                   360, 720, 784, 560, 8 * 0x0F00, 8 * 0xF000,
                   0xF000, 0xF000, 1, 12345, 10]
out = corre([binarios["bordes-ancho"]]).stdout.splitlines()
assert out == [str(x) for x in esperado_bordes], out
print("bordes ancho exactos: 17 sub-ops, escalas 1/2/4/8, disp "
      "negativo, bases r12/r13, sin alinear, DETECTA preserva, "
      "vzeroupper")

# Disp EVEX comprimido: multiplo de 64 en el borde disp8
# (8128 y -8192) y no multiplo grande con disp32 (100003).
p = hace_todo.P(); p.arena(262144).adetecta(2)
p.n("JZ", 2, p.lab("sin512"))
for off, val in ((8192, 11), (16384, 22), (100003, 33)):
    p.const(3, 0)
    p.etiqueta(f"llena{off}").cmpi(3, 8).salto("JAE", f"fin{off}")
    p.mov(6, 3).inc(6).const(7, val).n("MUL", 6, 7)
    p.storex(6, 0, 3, 8, off).inc(3).jmp(f"llena{off}")
    p.etiqueta(f"fin{off}")
p.mov(5, 0).const(7, 64).n("ADD", 5, 7)          # base arena+64
p.const(1, 0).aload(1, 5, 1, 8, 8128).aredq(2, 1)
p.n("PRINT", 2)                                    # 11*36=396
p.mov(5, 0).const(7, 24576).n("ADD", 5, 7)
p.const(1, 0).aload(1, 5, 1, 8, -8192).aredq(2, 1)
p.n("PRINT", 2)                                    # 22*36=792
p.const(1, 0).aload(1, 0, 1, 8, 100003).aredq(2, 1)
p.n("PRINT", 2)                                    # 33*36=1188
p.etiqueta("sin512")
p.salir()
ruta = compila_signos("bordes-disp", p.signos())
out = corre([ruta]).stdout.splitlines()
esperado_disp = [396, 792, 33 * 36]
assert out == [str(x) for x in esperado_disp], out
print("bordes disp EVEX exactos: disp8 comprimido 8128/-8192 "
      "y disp32 no multiplo 100003")

# Exactitud ambas rutas forzadas y despacho, suma/matriz/par.
for fuerza in (0, 1, 2):
    for n in (0, 1, 31, 63, 64, 65, 127, 1000, 1000003):
        prog = hace_todo.suma_ancha(n=n, reps=3, fuerza=fuerza)
        ruta = compila_signos(f"suma-{fuerza}-{n}", prog.signos())
        out = corre([ruta]).stdout.strip()
        assert out == str(3 * n * (n + 1) // 2), (fuerza, n, out)
print("suma-ancha exacta despacho/fallback/zmm en "
      "n=0,1,31,63,64,65,127,1000,1000003")


def esperado_matriz(m):
    a = [i % 97 + 1 for i in range(m * m)]
    b = [i % 89 + 1 for i in range(m * m)]
    c = [0] * (m * m)
    for i in range(m):
        for k in range(m):
            aik = a[i * m + k]
            for j in range(m):
                c[i * m + j] += aik * b[k * m + j]
    return "\n".join(str(v) for v in (
        sum(c), c[0], c[(m // 2) * m + m // 2], c[-1]))


for fuerza in (0, 1, 2):
    for m in (1, 3, 13, 32, 33, 63):
        prog = hace_todo.matriz_ancha(m=m, fuerza=fuerza)
        ruta = compila_signos(f"matriz-{fuerza}-{m}", prog.signos())
        out = corre([ruta]).stdout.strip()
        assert out == esperado_matriz(m), (fuerza, m, out)
print("matriz-ancha exacta despacho/fallback/zmm en "
      "m=1,3,13,32,33,63 (padding 32)")

for fuerza in (0, 1, 2):
    for n, hilos in ((0, 4), (100, 7), (100000, 4), (1000003, 3)):
        prog = hace_todo.suma_ancha_par(n=n, reps=3, hilos=hilos,
                                        fuerza=fuerza)
        ruta = compila_signos(f"par-{fuerza}-{n}-{hilos}",
                              prog.signos())
        out = corre([ruta]).stdout.strip()
        assert out == str(3 * n * (n + 1) // 2), (fuerza, n, out)
print("suma-ancha-par exacta despacho/fallback/zmm con hilos")

# Errores duros ancho: exit 9 y archivo intacto en voidc-auto,
# y la partera espejo rechaza los mismos grafos.
base = [n for n in voidc.de_signos(
    hace_todo.bordes_ancho().signos()) if n[0] != O["HUELLA"]]
casos = {
    "sin-detecta": [n for n in base
                    if not (n[0] == O["ANCHO"] and (n[2] & 31) == 16)],
}
primera = next(i for i, n in enumerate(base) if n[0] == O["ANCHO"])
# DETECTA despues del primer zmm: mueve el primer DETECTA tras
# el primer nodo zmm que le sigue.
sin_primero = list(base)
nodo_detecta = sin_primero.pop(primera)
idx_zmm = next(i for i, n in enumerate(sin_primero)
               if n[0] == O["ANCHO"] and (n[2] & 31) != 16)
sin_primero.insert(idx_zmm + 1, nodo_detecta)
casos["detecta-tarde"] = sin_primero


def muta(nombre, nodo):
    nodos = list(base); nodos[primera] = nodo
    casos[nombre] = nodos


muta("sub-imposible", (O["ANCHO"], 2, 17))
muta("a-imposible", (O["ANCHO"], 8, 16))
muta("detecta-basura", (O["ANCHO"], 2, 16 | 32))
# mutar nodos zmm concretos de bordes
idx_zero = next(i for i, n in enumerate(base)
                if n[0] == O["ANCHO"] and (n[2] & 31) == 0)
idx_load = next(i for i, n in enumerate(base)
                if n[0] == O["ANCHO"] and (n[2] & 31) == 1)
for nombre, idx, nodo in (
        ("zero-basura", idx_zero, (O["ANCHO"], 0, 32)),
        ("upper-basura", next(
            i for i, n in enumerate(base)
            if n[0] == O["ANCHO"] and (n[2] & 31) == 15),
         (O["ANCHO"], 0, 15 | 32)),
        ("reg-basura", next(
            i for i, n in enumerate(base)
            if n[0] == O["ANCHO"] and (n[2] & 31) == 3),
         (O["ANCHO"], 0, 3 | (1 << 5) | 256)),
        ("mem-indice-r12", idx_load,
         (O["ANCHO"], 1, voidc.pack_ancho_mem("LOAD", 0, 4, 8, 0))),
        ("mem-paquete-sobra", idx_load,
         (O["ANCHO"], 1,
          voidc.pack_ancho_mem("LOAD", 0, 1, 8, 0) | (1 << 45)))):
    nodos = list(base); nodos[idx] = nodo
    casos[nombre] = nodos
for nombre, nodos in casos.items():
    nodos = voidc.con_huella(nodos)
    ruta = f"/tmp/void-v14-err-{nombre}"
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
print(f"errores ancho: exit 9, archivo intacto en {len(casos)} casos")

# Regresion equivalente v10-v13 por el camino void.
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
}
for nombre, (args, esperado) in regresion.items():
    ruta = compila_disco(nombre)
    out = corre([ruta] + args).stdout.strip()
    assert out == esperado, (nombre, out)
ruta = compila_disco("revoca")
r = corre([ruta, os.path.join(EJ, "sesiones.vcol")], ok=False)
assert r.returncode == 7 and "ejecutadas=0" in r.stdout, r.stdout
print("regresion caza/datos/revoca/fib/primos/iam/suma-vec/"
      "contador/canal exacta")

# Rivales C mismo algoritmo: suma u64, matriz u32 i-k-j y suma
# pthread 4h, llenado incluido en ambos lados.
fuente = "/tmp/void-ancho.c"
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
 int modo=atoi(argv[1]);
 if(modo==2){int m=256;uint32_t*restrict x=malloc(m*m*4),
  *restrict b=malloc(m*m*4),*restrict c=calloc(m*m,4);
  for(int i=0;i<m*m;i++){x[i]=i%97+1;b[i]=i%89+1;}
  for(int i=0;i<m;i++)for(int k=0;k<m;k++){uint32_t aik=x[i*m+k];
   for(int j=0;j<m;j++)c[i*m+j]+=aik*b[k*m+j];}
  uint64_t s=0;for(int i=0;i<m*m;i++)s+=c[i];
  printf("%llu\n%u\n%u\n%u\n",(unsigned long long)s,c[0],
   c[(m/2)*m+m/2],c[m*m-1]);return 0;}
 hilos=modo?4:1; a=malloc((size_t)n*8);
 for(int i=0;i<n;i++) a[i]=i+1;
 if(!modo){uint64_t s=0;
  for(int r=0;r<reps;r++)for(int i=0;i<n;i++)s+=a[i];
  printf("%llu\n",(unsigned long long)s);return 0;}
 pthread_t th[64]; uint64_t total=0;
 for(long t=0;t<hilos;t++) pthread_create(&th[t],0,trabaja,(void*)t);
 for(int t=0;t<hilos;t++){void*res;pthread_join(th[t],&res);
  total+=(uintptr_t)res;}
 printf("%llu\n",(unsigned long long)total);
 return 0;
}
""")
corre(["gcc", "-O2", fuente, "-o", "/tmp/void-ancho-c", "-pthread"])
corre(["gcc", "-O2", "-march=native", fuente, "-o",
       "/tmp/void-ancho-cn", "-pthread"])

esperado_suma = str(50 * 2000000 * 2000001 // 2)
prog_fb = hace_todo.suma_ancha(fuerza=1)
ruta_fb = compila_signos("suma-ancha-fallback", prog_fb.signos())
ruta_vec = compila_disco("suma-vec")
resultados = mediana_grupo(
    [[binarios["suma-ancha"]], [ruta_fb], [ruta_vec],
     ["/tmp/void-ancho-c", "0"], ["/tmp/void-ancho-cn", "0"]])
nombres = ("void zmm despacho", "void fallback AVX2",
           "void v13 suma-vec", "C -O2", "C native")
ms = {}
for nombre, (out, mediana) in zip(nombres, resultados):
    assert out == esperado_suma, (nombre, out)
    ms[nombre] = mediana
    print(f"suma 2M u64 x50 {nombre}: {mediana:.1f} ms")
print(f"suma zmm contra fallback "
      f"{ms['void fallback AVX2'] / ms['void zmm despacho']:.2f}x, "
      f"contra C -O2 {ms['C -O2'] / ms['void zmm despacho']:.2f}x, "
      f"contra C native "
      f"{ms['C native'] / ms['void zmm despacho']:.2f}x")

esperado_m = esperado_matriz(256)
ruta_mvec = compila_disco("matriz-vec")
resultados = mediana_grupo(
    [[binarios["matriz-ancha"]], [ruta_mvec],
     ["/tmp/void-ancho-c", "2"], ["/tmp/void-ancho-cn", "2"]])
nombres = ("void zmm despacho", "void v12 matriz-vec",
           "C -O2", "C native")
ms = {}
for nombre, (out, mediana) in zip(nombres, resultados):
    assert out == esperado_m, (nombre, out)
    ms[nombre] = mediana
    print(f"matriz 256 u32 {nombre}: {mediana:.1f} ms")
print(f"matriz zmm contra matriz-vec "
      f"{ms['void v12 matriz-vec'] / ms['void zmm despacho']:.2f}x, "
      f"contra C -O2 {ms['C -O2'] / ms['void zmm despacho']:.2f}x, "
      f"contra C native "
      f"{ms['C native'] / ms['void zmm despacho']:.2f}x")

ruta_vecpar = compila_disco("suma-vec-par")
resultados = mediana_grupo(
    [[binarios["suma-ancha-par"]], [ruta_vecpar],
     ["/tmp/void-ancho-cn", "1"]])
nombres = ("void zmm+hilos 4h", "void v13 SIMD+hilos 4h",
           "C native pthread 4h")
ms = {}
for nombre, (out, mediana) in zip(nombres, resultados):
    assert out == esperado_suma, (nombre, out)
    ms[nombre] = mediana
    print(f"suma 2M u64 x50 {nombre}: {mediana:.1f} ms")
print(f"zmm+hilos contra v13 "
      f"{ms['void v13 SIMD+hilos 4h'] / ms['void zmm+hilos 4h']:.2f}x, "
      f"contra C native pthread "
      f"{ms['C native pthread 4h'] / ms['void zmm+hilos 4h']:.2f}x")
print("void v14 ancho AVX-512 verificado")
