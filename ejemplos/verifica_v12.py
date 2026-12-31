#!/usr/bin/env python3
# Verifica void v12 SIMD general AVX2 en signos: nodo VEC con
# sub-ops, validacion/vida/emision dentro de voidc-en-void, suma
# u64 y matriz u32 compiladas solo con signos+voidc-auto escritos
# EN void, medidos contra C -O2 y contra void escalar v11.
# Sin emojis en codigo.
import hashlib, os, shutil, statistics, struct, subprocess, sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc, hace_voidc, hace_signos, hace_todo
EJ = os.path.join(RAIZ, "ejemplos")
AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
O = voidc.OPS


def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def mediana(cmd, reps=9):
    ts, salida = [], None
    for _ in range(reps):
        t = time.perf_counter()
        salida = corre(cmd)
        ts.append((time.perf_counter() - t) * 1000)
    return salida.stdout.strip(), statistics.median(ts)


def mediana_grupo(cmds, reps=15):
    # Rondas intercaladas: la deriva de la maquina pega parejo.
    ts = {i: [] for i in range(len(cmds))}
    salidas = [None] * len(cmds)
    for _ in range(reps):
        for i, cmd in enumerate(cmds):
            t = time.perf_counter()
            salidas[i] = corre(cmd).stdout.strip()
            ts[i].append((time.perf_counter() - t) * 1000)
    return [(salidas[i], statistics.median(ts[i]))
            for i in range(len(cmds))]


# Autores calzan con los signos en disco.
for nombre, autor in (("voidc", hace_voidc.construye()),
                      ("signos", hace_signos.construye())):
    txt = open(os.path.join(EJ, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == autor.signos(), nombre
    print(f"{nombre}.signos: {len(autor.nodes) + 1} nodos, autor calza")

# Bootstrap y punto fijo doble con el compilador SIMD.
def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v12-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v12-{nombre}"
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


# Programas SIMD: signos en disco calzan con su autor y compilan
# solo por el camino void. Binarios quedan en ejemplos/.
binarios = {}
for nombre, hacer in hace_todo.PROGRAMAS_SIMD.items():
    prog = hacer()
    ruta_signos = os.path.join(EJ, nombre + ".signos")
    escribe(ruta_signos, (prog.signos() + "\n").encode("utf-8"))
    binarios[nombre] = compila_disco(
        nombre, os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{os.path.getsize(binarios[nombre])} B ELF")

# Bordes: todas las sub-ops, escalas, disp negativo, bases
# r12/r13, carga sin alinear +3 y vzeroupper exacto.
sin_alinear = sum(struct.unpack_from("<4Q", bytes(range(64)), 3))
sin_alinear &= (1 << 64) - 1
esperado_bordes = [100, sin_alinear, 100, 100, 100, 100, 100, 100,
                   200, 392, 280, 15360, 245760, 61440, 10]
out = corre([binarios["bordes-vec"]]).stdout.splitlines()
assert out == [str(x) for x in esperado_bordes], out
print("bordes SIMD exactos: 16 sub-ops, escalas 1/2/4/8, disp "
      "negativo, bases r12/r13, sin alinear, vzeroupper")

# Variantes nunca vistas: tamanos no multiplos y resto escalar.
for n in (0, 1, 3, 4, 5, 15, 16, 17, 31, 32, 33, 1000003):
    prog = hace_todo.suma_vec(n=n, reps=3)
    ruta = compila_signos(f"suma-vec-{n}", prog.signos())
    esperado = str(3 * n * (n + 1) // 2)
    out = corre([ruta]).stdout.strip()
    assert out == esperado, (n, out, esperado)
print("suma-vec exacta en n=0..33 y 1000003 (resto escalar)")


def esperado_matriz(m):
    try:
        import numpy as np
        celdas = m * m
        a = (np.arange(celdas, dtype=np.uint64) % 97 + 1).reshape(m, m)
        b = (np.arange(celdas, dtype=np.uint64) % 89 + 1).reshape(m, m)
        c = a @ b
        return "\n".join(str(int(v)) for v in (
            c.sum(), c[0, 0], c[m // 2, m // 2], c[m - 1, m - 1]))
    except ImportError:
        a = [i % 97 + 1 for i in range(m * m)]
        b = [i % 89 + 1 for i in range(m * m)]
        c = [0] * (m * m)
        for i in range(m):
            for k in range(m):
                for j in range(m):
                    c[i * m + j] += a[i * m + k] * b[k * m + j]
        return "\n".join(str(v) for v in (
            sum(c), c[0], c[(m // 2) * m + m // 2], c[-1]))


for m in (1, 3, 13, 16, 17, 63, 255):
    prog = hace_todo.matriz_vec(m=m)
    ruta = compila_signos(f"matriz-vec-{m}", prog.signos())
    out = corre([ruta]).stdout.strip()
    assert out == esperado_matriz(m), (m, out)
print("matriz-vec exacta en m=1,3,13,16,17,63,255 (padding)")

# Errores duros SIMD: exit 9 y archivo intacto en voidc-auto.
base = [n for n in voidc.de_signos(
    hace_todo.bordes_vec().signos()) if n[0] != O["HUELLA"]]
primera_vec = next(i for i, n in enumerate(base) if n[0] == O["VEC"])
casos = {}
def muta(nombre, fn):
    nodos = list(base)
    op, a, b = nodos[primera_vec]
    nodos[primera_vec] = fn(op, a, b)
    casos[nombre] = voidc.con_huella(nodos)
# primera VEC de bordes es ZERO vec0
muta("vec-reg-8", lambda op, a, b: (op, 8, b))
muta("zero-basura", lambda op, a, b: (op, a, 16))
muta("upper-basura", lambda op, a, b: (op, a, 15 | 16))
muta("src-basura", lambda op, a, b: (op, a, 3 | (1 << 4) | 128))
muta("mem-indice-r12", lambda op, a, b: (
    op, a, voidc.pack_vec_mem("LOAD", 0, 4, 8, 0)))
muta("mem-paquete-sobra", lambda op, a, b: (
    op, a, voidc.pack_vec_mem("LOAD", 0, 1, 8, 0) | (1 << 44)))
muta("bcast-basura", lambda op, a, b: (op, a, 8 | (3 << 4) | 128))
for nombre, nodos in casos.items():
    ruta = f"/tmp/void-v12-err-{nombre}"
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
print(f"errores SIMD: exit 9, archivo intacto en {len(casos)} casos")

# Regresion: formas viejas y general anterior por el camino void.
regresion = {
    "caza": ([], "void cuenta=660066 suma=3300335709573"),
    "datos": ([os.path.join(EJ, "datos.vcol")],
              "void cuenta=3987 suma=198431496"),
    "fib": ([], "75025"),
    "primos": ([], "664579"),
    "iam-general": ([], "1979259\n9898183943636"),
}
for nombre, (args, esperado) in regresion.items():
    ruta = compila_disco(nombre)
    out = corre([ruta] + args).stdout.strip()
    assert out == esperado, (nombre, out)
ruta = compila_disco("revoca")
r = corre([ruta, os.path.join(EJ, "sesiones.vcol")], ok=False)
assert r.returncode == 7 and "ejecutadas=0" in r.stdout, r.stdout
print("regresion caza/datos/revoca/fib/primos/iam exacta")

# Rival C mismo algoritmo: suma u64 y matriz u32 i-k-j restrict.
fuente = "/tmp/void-vec.c"
escribe(fuente, rb"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
int main(int argc,char**argv){
 int modo=atoi(argv[1]);
 if(modo==0){int n=2000000;uint64_t*restrict a=malloc(n*8),s=0;
  for(int i=0;i<n;i++)a[i]=i+1;
  for(int r=0;r<50;r++)for(int i=0;i<n;i++)s+=a[i];
  printf("%llu\n",(unsigned long long)s);}
 if(modo==1){int m=256;uint32_t*restrict a=malloc(m*m*4),
  *restrict b=malloc(m*m*4),*restrict c=calloc(m*m,4);
  for(int i=0;i<m*m;i++){a[i]=i%97+1;b[i]=i%89+1;}
  for(int i=0;i<m;i++)for(int k=0;k<m;k++){uint32_t aik=a[i*m+k];
   for(int j=0;j<m;j++)c[i*m+j]+=aik*b[k*m+j];}
  uint64_t s=0;for(int i=0;i<m*m;i++)s+=c[i];
  printf("%llu\n%u\n%u\n%u\n",(unsigned long long)s,c[0],
   c[(m/2)*m+m/2],c[m*m-1]);}
 return 0;
}
""")
corre(["gcc", "-O2", fuente, "-o", "/tmp/void-vec-c"])
corre(["gcc", "-O2", "-march=native", fuente, "-o", "/tmp/void-vec-cn"])

esperado_suma = str(50 * 2000000 * 2000001 // 2)
ruta_x = compila_disco("suma-x")
(out_vec, ms_vec), (out_x, ms_x), (out_c, ms_c), (out_cn, ms_cn) = \
    mediana_grupo([[binarios["suma-vec"]], [ruta_x],
                   ["/tmp/void-vec-c", "0"], ["/tmp/void-vec-cn", "0"]])
assert out_vec == out_x == out_c == out_cn == esperado_suma
print(f"suma 2M u64 x50: void SIMD {ms_vec:.1f} ms, void escalar "
      f"v11 {ms_x:.1f} ms ({ms_x / ms_vec:.2f}x), C -O2 {ms_c:.1f} ms "
      f"({ms_c / ms_vec:.2f}x), C native {ms_cn:.1f} ms "
      f"({ms_cn / ms_vec:.2f}x)")

esperado_m = esperado_matriz(256)
ruta_m = compila_disco("matriz")
(out_vec, ms_vec), (out_m, ms_m), (out_c, ms_c), (out_cn, ms_cn) = \
    mediana_grupo([[binarios["matriz-vec"]], [ruta_m],
                   ["/tmp/void-vec-c", "1"], ["/tmp/void-vec-cn", "1"]])
assert out_vec == out_c == out_cn == esperado_m, out_vec
print(f"matriz 256: void SIMD u32 {ms_vec:.1f} ms, void escalar "
      f"v11 u64 {ms_m:.1f} ms ({ms_m / ms_vec:.2f}x, otro ancho), "
      f"C -O2 u32 {ms_c:.1f} ms ({ms_c / ms_vec:.2f}x), "
      f"C native u32 {ms_cn:.1f} ms ({ms_cn / ms_vec:.2f}x)")
print("void v12 SIMD verificado")
