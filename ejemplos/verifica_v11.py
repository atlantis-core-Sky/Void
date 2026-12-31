#!/usr/bin/env python3
# Verifica void v11 todo: memoria indexada general en signos y
# programas fuera de IAM (suma, radix sort, hash, matriz), compilados
# solo con signos+voidc-auto escritos EN void. Sin emojis en codigo.
import hashlib, os, shutil, statistics, subprocess, sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc, hace_voidc, hace_signos, hace_todo
EJ = os.path.join(RAIZ, "ejemplos")
AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
O = voidc.OPS
MASCARA = (1 << 64) - 1


def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def mediana(cmd, reps=7):
    ts, salida = [], None
    for _ in range(reps):
        t = time.perf_counter()
        salida = corre(cmd)
        ts.append((time.perf_counter() - t) * 1000)
    return salida.stdout.strip(), statistics.median(ts)


# Autores calzan con los signos en disco.
for nombre, autor in (("voidc", hace_voidc.construye()),
                      ("signos", hace_signos.construye())):
    txt = open(os.path.join(EJ, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == autor.signos(), nombre
    print(f"{nombre}.signos: {len(autor.nodes) + 1} nodos, autor calza")

# Bootstrap y punto fijo doble: voidc se compila a si mismo y el
# conversor de signos se convierte/compila a si mismo, byte a byte.
def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v11-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v11-{nombre}"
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


# Programas todo: signos en disco calzan con su autor y compilan
# solo por el camino void. Binarios quedan en ejemplos/.
binarios = {}
for nombre, hacer in hace_todo.PROGRAMAS.items():
    prog = hacer()
    ruta_signos = os.path.join(EJ, nombre + ".signos")
    escribe(ruta_signos, (prog.signos() + "\n").encode("utf-8"))
    binarios[nombre] = compila_disco(
        nombre, os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{os.path.getsize(binarios[nombre])} B ELF")

esperado_bordes = [1000, 1017, 1034, 1051, 1068, 1085,
                   231, 123456789, 777, 800]
out = corre([binarios["bordes-x"]]).stdout.splitlines()
assert out == [str(x) for x in esperado_bordes], out
print("bordes indexados exactos: escalas 1/2/4/8, disp -4..1000, "
      "bases r12/r13, destino=base, ADD64X")

# Errores duros indexados: exit 9 y archivo intacto en voidc-auto.
base = [n for n in voidc.de_signos(
    hace_todo.bordes().signos()) if n[0] != O["HUELLA"]]
casos = {}
for nombre, cambio in (
        ("indice-r12", lambda op, a, b:
            (op, a, voidc.pack_x(0, 4, 8, 0))
            if op == O["LOAD64X"] else (op, a, b)),
        ("paquete-sobra", lambda op, a, b:
            (op, a, b | (1 << 40)) if op == O["LOAD64X"] else (op, a, b)),
        ("valor-imposible", lambda op, a, b:
            (op, 8, b) if op == O["LOAD64X"] else (op, a, b))):
    nodos = [cambio(op, a, b) for op, a, b in base]
    casos[nombre] = voidc.con_huella(nodos)
for nombre, nodos in casos.items():
    ruta = f"/tmp/void-v11-err-{nombre}"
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
print(f"errores indexados: exit 9, archivo intacto en {len(casos)} casos")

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

# Esperados independientes en Python.
n_suma, reps = 2000000, 50
esperado_suma = str(reps * n_suma * (n_suma + 1) // 2)

x, claves = 88172645463325252, []
for _ in range(1000000):
    x = (x * 6364136223846793005 + 1442695040888963407) & MASCARA
    claves.append(x >> 32)
ordenadas = sorted(claves)
esperado_ordena = "\n".join(str(v) for v in (
    sum((i + 1) * v for i, v in enumerate(ordenadas)) & MASCARA,
    __import__("functools").reduce(int.__xor__, ordenadas, 0),
    ordenadas[0], ordenadas[-1]))

cap, mascara = 2097152, 2097151
tabla = [0] * cap
valores = [0] * cap
x, sondas = 1442695040888963407, 0
for i in range(1000000):
    x = (x * 6364136223846793005 + 1442695040888963407) & MASCARA
    clave = (x >> 11) | 1
    idx = clave & mascara
    while tabla[idx] and tabla[idx] != clave:
        idx = (idx + 1) & mascara; sondas += 1
    tabla[idx], valores[idx] = clave, i
x, hallados = 1442695040888963407, 0
for i in range(1000000):
    x = (x * 6364136223846793005 + 1442695040888963407) & MASCARA
    clave = (x >> 11) | 1
    idx = clave & mascara
    while tabla[idx] != clave:
        idx = (idx + 1) & mascara
    if valores[idx] == i:
        hallados += 1
esperado_hash = f"{sondas}\n{hallados}"

try:
    import numpy as np
    m = 256; celdas = m * m
    a = (np.arange(celdas, dtype=np.uint64) % 97 + 1).reshape(m, m)
    b = (np.arange(celdas, dtype=np.uint64) % 89 + 1).reshape(m, m)
    c = a @ b
    esperado_matriz = "\n".join(str(int(v)) for v in (
        c.sum(), c.flat[0], c.flat[celdas // 2], c.flat[-1]))
except ImportError:
    m = 256; celdas = m * m
    a = [i % 97 + 1 for i in range(celdas)]
    b = [i % 89 + 1 for i in range(celdas)]
    c = [0] * celdas
    for i in range(m):
        for k in range(m):
            aik = a[i * m + k]
            for j in range(m):
                c[i * m + j] += aik * b[k * m + j]
    esperado_matriz = "\n".join(str(v) for v in (
        sum(c), c[0], c[celdas // 2], c[-1]))

# Rival C mismo algoritmo, gcc -O2.
fuente = "/tmp/void-todo.c"
escribe(fuente, rb"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static uint64_t xstate;
static uint64_t rnd(void){xstate=xstate*6364136223846793005ULL+1442695040888963407ULL;return xstate;}
int main(int argc,char**argv){
 int modo=atoi(argv[1]);
 if(modo==0){int n=2000000;uint64_t*a=malloc(n*8),s=0;for(int i=0;i<n;i++)a[i]=i+1;for(int r=0;r<50;r++)for(int i=0;i<n;i++)s+=a[i];printf("%llu\n",(unsigned long long)s);}
 if(modo==1){int n=1000000;uint64_t*a=malloc(n*8),*b=malloc(n*8),*c=calloc(65536,8);xstate=88172645463325252ULL;for(int i=0;i<n;i++)a[i]=rnd()>>32;
  for(int pass=0;pass<2;pass++){memset(c,0,65536*8);uint64_t*src=pass?b:a,*dst=pass?a:b;int sh=pass*16;
   for(int i=0;i<n;i++)c[(src[i]>>sh)&65535]++;
   uint64_t t=0;for(int i=0;i<65536;i++){uint64_t v=c[i];c[i]=t;t+=v;}
   for(int i=0;i<n;i++){uint64_t k=src[i];dst[c[(k>>sh)&65535]++]=k;}}
  uint64_t s=0,x=0;for(int i=0;i<n;i++){s+=(uint64_t)(i+1)*a[i];x^=a[i];}
  printf("%llu\n%llu\n%llu\n%llu\n",(unsigned long long)s,(unsigned long long)x,(unsigned long long)a[0],(unsigned long long)a[n-1]);}
 if(modo==2){int n=1000000,cap=2097152,mask=cap-1;uint64_t*k=calloc(cap,8),*v=malloc(cap*8),probes=0,found=0;xstate=1442695040888963407ULL;
  for(int i=0;i<n;i++){uint64_t key=(rnd()>>11)|1;int idx=key&mask;while(k[idx]&&k[idx]!=key){idx=(idx+1)&mask;probes++;}k[idx]=key;v[idx]=i;}
  printf("%llu\n",(unsigned long long)probes);xstate=1442695040888963407ULL;
  for(int i=0;i<n;i++){uint64_t key=(rnd()>>11)|1;int idx=key&mask;while(k[idx]!=key)idx=(idx+1)&mask;if(v[idx]==(uint64_t)i)found++;}
  printf("%llu\n",(unsigned long long)found);}
 if(modo==3){int m=256,c=m*m;uint64_t*a=malloc(c*8),*b=malloc(c*8),*d=calloc(c,8);
  for(int i=0;i<c;i++){a[i]=i%97+1;b[i]=i%89+1;}
  for(int i=0;i<m;i++)for(int kk=0;kk<m;kk++){uint64_t aik=a[i*m+kk];for(int j=0;j<m;j++)d[i*m+j]+=aik*b[kk*m+j];}
  uint64_t s=0;for(int i=0;i<c;i++)s+=d[i];
  printf("%llu\n%llu\n%llu\n%llu\n",(unsigned long long)s,(unsigned long long)d[0],(unsigned long long)d[c/2],(unsigned long long)d[c-1]);}
 return 0;
}
""")
corre(["gcc", "-O2", fuente, "-o", "/tmp/void-todo-c"])

tareas = (
    ("suma-x", 0, esperado_suma),
    ("ordena", 1, esperado_ordena),
    ("hash", 2, esperado_hash),
    ("matriz", 3, esperado_matriz),
)
for nombre, modo, esperado in tareas:
    out_void, ms_void = mediana([binarios[nombre]])
    out_c, ms_c = mediana(["/tmp/void-todo-c", str(modo)])
    assert out_void == esperado, (nombre, out_void, esperado)
    assert out_c == esperado, (nombre, out_c, esperado)
    print(f"{nombre}: exacto void {ms_void:.1f} ms, "
          f"C -O2 {ms_c:.1f} ms, void/C {ms_c / ms_void:.2f}x")

out_vieja, ms_vieja = mediana([binarios["suma-vieja"]])
out_nueva, ms_nueva = mediana([binarios["suma-x"]])
assert out_vieja == out_nueva == esperado_suma
print(f"suma direccion: vieja {ms_vieja:.1f} ms, indexada "
      f"{ms_nueva:.1f} ms, {ms_vieja / ms_nueva:.2f}x")
print("void v11 todo verificado")
