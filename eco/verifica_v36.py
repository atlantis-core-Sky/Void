#!/usr/bin/env python3
# Verifica void v36 biblioteca tipada: ordena-radix (radix
# u32 estable por descriptor) y suma-ancha (despacho
# AVX-512/AVX2 dentro del modulo) como modulos firmados,
# apps compuestas en el catalogo, variantes nunca vistas
# exactas contra Python, rechazos codigo 28, bench contra
# C mismo algoritmo y regresion v35. Sin emojis.
import functools, hashlib, os, shutil, statistics, subprocess
import sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_enlazador, modulos, voidc

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
ENLAZA = os.path.join(ECO, "enlaza")
DIRECTO = os.path.join(ECO, "enlaza-directo")
MASCARA = (1 << 64) - 1
SIG_ORDENA = "0p>3s6h!12457#0X8:c3=0-4294967295/1X8:c3/2X8:65536/3U0-*"
SIG_SUMA = "0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*"


def corre(cmd, ok=True, cwd=None, timeout=300):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=timeout, cwd=cwd)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout[-2000:],
                                   r.stderr[-2000:])
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v36-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    corre([AUTO, ruta])
    os.chmod(ruta, 0o755)
    if destino:
        shutil.copyfile(ruta, destino)
        os.chmod(destino, 0o755)
        return destino
    return ruta


entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")

for nombre, directo in (("enlaza", False),
                        ("enlaza-directo", True)):
    prog = hace_enlazador.construye(directo)
    txt = open(os.path.join(ECO, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == prog.signos(), nombre
    compila_signos(nombre, txt, os.path.join(ECO, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{len(prog.signos().encode())} B signos, "
          f"{os.path.getsize(os.path.join(ECO, nombre))} B ELF")


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v36-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta])
    os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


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
        escribe(destino, gen2)
        os.chmod(destino, 0o755)
    print(f"punto fijo doble {nombre}: {len(gen2)} B, "
          f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")


def enlaza(datos, nombre="paquete"):
    ruta = f"/tmp/void-v36-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


for nombre in ("audita", "resumen", "suma-vec", "matriz-vec",
               "hash-vec", "ordena-radix", "suma-ancha"):
    datos = hace_enlazador.paquete_desde_disco(nombre)
    r, salida = enlaza(datos, nombre)
    esperado, elegidos = modulos.compone(modulos.lee_app(nombre))
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    print(f"{nombre}: enlaza byte a byte vs oraculo")

for nombre in ("ordena-radix", "suma-ancha"):
    with tempfile.TemporaryDirectory() as td:
        shutil.copytree(modulos.MOD, os.path.join(td, "mod"))
        cfg = os.path.join(td, "directo.cfg")
        escribe(cfg, (
            "VOID-ENLACE-DIRECTO1\n"
            f"mod/{nombre}.app\n"
            f"mod/{nombre}.main.signos\n"
            "mod/manifiesto.eco\nmod/\ncompuesto.signos\n"
        ).encode())
        r = corre([DIRECTO, cfg], ok=False, cwd=td)
        assert r.returncode == 0, (nombre, r.stdout)
        assert open(os.path.join(td, "compuesto.signos"),
                    "rb").read() == open(
                        os.path.join(ECO, nombre + ".signos"),
                        "rb").read(), nombre
    print(f"enlaza-directo v36: {nombre} byte a byte")


def esperado_ordena(valores):
    ordenados = sorted(valores)
    salida = [str(len(valores)),
              str(sum((i + 1) * v for i, v in
                      enumerate(ordenados)) & MASCARA),
              str(functools.reduce(int.__xor__, ordenados, 0))]
    if ordenados:
        salida += [str(ordenados[0]), str(ordenados[-1])]
    return salida


def claves_app(n):
    estado = 88172645463325252
    claves = []
    for _ in range(n):
        estado = (estado * 6364136223846793005 +
                   1442695040888963407) & MASCARA
        claves.append(estado >> 32)
    return claves


app_ordena = compila_signos(
    "ordena-radix-app",
    open(os.path.join(ECO, "ordena-radix.signos"),
         encoding="utf-8").read())
esperado = esperado_ordena(claves_app(1000000))
salida = corre([app_ordena]).stdout.split()
assert salida == esperado, (salida, esperado)
print(f"ordena-radix app exacta n=1000000: {esperado}")

app_suma = compila_signos(
    "suma-ancha-app",
    open(os.path.join(ECO, "suma-ancha.signos"),
         encoding="utf-8").read())
esperado_suma = str(50 * 2000000 * 2000001 // 2)
salida = corre([app_suma]).stdout.split()
assert salida[0] == esperado_suma and salida[1] in ("0", "1"), salida
bandera = salida[1]
print(f"suma-ancha app exacta n=2000000 reps=50: "
      f"{esperado_suma} bandera={bandera}")


def paquete_custom(app_linea, main):
    mods = []
    for linea in open(os.path.join(modulos.MOD, "manifiesto.eco"),
                      encoding="utf-8").read().splitlines():
        if not linea or linea.startswith("#"):
            continue
        archivo = linea.split("|")[2]
        mods.append((linea, open(
            os.path.join(modulos.MOD, archivo), "rb").read()))
    return hace_enlazador.paquete(
        app_linea, (main.signos() + "\n").encode("utf-8"), mods)


def variante(nombre, app_linea, main, esperado):
    campos = app_linea.split("|")
    app = dict(nombre=campos[0], version=campos[1],
               llaves=campos[2], dependencias=campos[3],
               externos=campos[4], nodos_main=main.nodes)
    compuesto, elegidos = modulos.compone(app)
    r, salida = enlaza(paquete_custom(app_linea, main), nombre)
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (compuesto + "\n").encode(), nombre
    ruta = compila_signos(nombre, salida.decode("utf-8"))
    salida = corre([ruta]).stdout.split()
    assert salida == esperado, (nombre, salida, esperado)
    print(f"variante {nombre}: byte a byte y exacta {esperado}")


def main_ordena(n):
    a_off = 64
    b_off = a_off + n * 8
    c_off = b_off + n * 8
    p = modulos.F()
    p.n("ARENA", 0, 0)
    p.const(7, c_off + 65536 * 8 + 64).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, n)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    # Patron con duplicados y extremos u32: (n-i)*37 % 251,
    # con 0 y 4294967295 forzados en los dos primeros.
    p.n("MOV", 5, 2).n("SUB", 5, 1)
    p.const(7, 37).n("MUL", 5, 7)
    p.const(7, 251).n("MOD", 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JNE", "no_cero")
    p.const(5, 0)
    p.etiqueta("no_cero")
    p.const(7, 1).n("CMP", 1, 7).salto("JNE", "guarda")
    p.const(5, 4294967295)
    p.etiqueta("guarda")
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 8, a_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    modulos._campo_ptr(p, 0, a_off)
    modulos._campo_ptr(p, 8, b_off)
    modulos._campo_ptr(p, 16, c_off)
    modulos._campo_val(p, 24, n)
    p.llama_externo(0)
    p.const(7, 24).n("ADD", 7, 0).n("LOAD64", 1, 7)
    p.n("PRINT", 1).n("PRINT", 3).n("PRINT", 6)
    if n:
        p.const(7, 0).n("ADD", 7, 0).n("LOAD64", 2, 7)
        p.const(1, 0)
        p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0))
        p.n("PRINT", 5)
        p.const(1, n - 1)
        p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0))
        p.n("PRINT", 5)
    p.const(7, 0).n("EXIT", 7)
    return p


for n in (0, 1, 2, 17, 1000, 65537):
    valores = [((n - i) * 37) % 251 for i in range(n)]
    if n:
        valores[0] = 0
    if n > 1:
        valores[1] = 4294967295
    variante(
        f"ordena-{n}",
        "app1|1.0.0|-|ordena-radix>=1.0.0,<2.0.0|"
        f"ordena-radix.ordena@{SIG_ORDENA}",
        main_ordena(n), esperado_ordena(valores))


def main_suma(n, reps):
    datos_off = 64
    p = modulos.F()
    p.n("ARENA", 0, 0)
    p.const(7, datos_off + n * 8 + 64).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, n)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.n("MOV", 5, 1)
    p.const(7, 37).n("MUL", 5, 7)
    p.const(7, 11).n("ADD", 5, 7)
    p.const(7, 100003).n("MOD", 5, 7)
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 8, datos_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    modulos._campo_ptr(p, 0, datos_off)
    modulos._campo_val(p, 8, n)
    modulos._campo_val(p, 16, reps)
    p.llama_externo(0).n("PRINT", 3).n("PRINT", 6)
    p.const(7, 0).n("EXIT", 7)
    return p


for n, reps in ((0, 0), (0, 3), (1, 1), (31, 2), (32, 2),
                (63, 3), (64, 3), (65, 2), (100003, 3)):
    total = reps * sum((i * 37 + 11) % 100003
                       for i in range(n))
    variante(
        f"suma-ancha-{n}-{reps}",
        "app1|1.0.0|-|suma-ancha>=1.0.0,<2.0.0|"
        f"suma-ancha.suma@{SIG_SUMA}",
        main_suma(n, reps), [str(total), bandera])


def linea_modulo(nombre, frag, exporta):
    datos = (frag.signos() + "\n").encode("utf-8")
    contrato = ";".join(
        e.split("=", 1)[0] + "@" + e.split("@", 1)[1]
        for e in exporta.split(","))
    return "|".join([
        nombre, "1.0.0", f"{nombre}-1.0.0.mod.signos", str(
            len(frag.nodes)), str(len(datos)),
        f"{modulos.fnv1a64(datos):016x}", "-", "-",
        exporta, "-", contrato]), datos


def paquete_sintetico(mods, deps, externos, main):
    app = f"app1|1.0.0|-|{deps}|{externos}"
    return hace_enlazador.paquete(
        app, (main.signos() + "\n").encode("utf-8"), mods)


def main_llama():
    p = modulos.F()
    p.const(0, 0).llama_externo(0)
    p.n("PRINT", 3).const(7, 0).n("EXIT", 7)
    return p


casos = {}
# SIMD en el cuerpo sin parte vectorial en la firma.
casos["suma-sin-vector"] = paquete_sintetico(
    [linea_modulo("suma-ancha", modulos.mod_suma_ancha(),
                  "suma=1@0p>3s6c!12457")],
    "suma-ancha>=1.0.0,<2.0.0",
    "suma-ancha.suma@0p>3s6c!12457", main_llama())
# Importador espera pisa vectorial menor que la exportada.
casos["suma-firma-no-calza"] = paquete_sintetico(
    [linea_modulo("suma-ancha", modulos.mod_suma_ancha(),
                  f"suma=1@{SIG_SUMA}")],
    "suma-ancha>=1.0.0,<2.0.0",
    "suma-ancha.suma@0p>3s6c!12457~>!0123", main_llama())
# Importador espera xor huella y el modulo declara suma.
casos["ordena-tipo-no-calza"] = paquete_sintetico(
    [linea_modulo("ordena-radix", modulos.mod_ordena_radix(),
                  f"ordena=1@{SIG_ORDENA}")],
    "ordena-radix>=1.0.0,<2.0.0",
    "ordena-radix.ordena@0p>3s6s!12457", main_llama())
# Cuerpos que pisan el descriptor preservado r0.
for nombre, firma in (("ordena-pisa-descriptor", SIG_ORDENA),
                      ("suma-pisa-descriptor", SIG_SUMA)):
    p = modulos.F()
    etiqueta = "ordena" if nombre.startswith("ordena") else "suma"
    p.etiqueta(etiqueta).const(0, 1).const(3, 42).const(6, 0)
    p.n("RET")
    modulo = etiqueta + ("-radix" if etiqueta == "ordena"
                         else "-ancha")
    casos[nombre] = paquete_sintetico(
        [linea_modulo(modulo, p, f"{etiqueta}=1@{firma}")],
        f"{modulo}>=1.0.0,<2.0.0",
        f"{modulo}.{etiqueta}@{firma}", main_llama())

for nombre, datos in casos.items():
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split() == ["28"], (nombre, r.stdout)
    assert salida == datos, nombre
print(f"rechazos biblioteca v36 codigo 28 archivo intacto "
      f"en {len(casos)} casos")

# Bench contra C mismo algoritmo: radix 1M y suma 2M x50.
fuente = "/tmp/void-v36.c"
escribe(fuente, rb"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static uint64_t xstate;
static uint64_t rnd(void){xstate=xstate*6364136223846793005ULL+1442695040888963407ULL;return xstate;}
int main(int argc,char**argv){
 int modo=atoi(argv[1]);
 if(modo==0){int n=1000000;uint64_t*a=malloc(n*8),*b=malloc(n*8),*c=calloc(65536,8);xstate=88172645463325252ULL;for(int i=0;i<n;i++)a[i]=rnd()>>32;
  for(int pass=0;pass<2;pass++){memset(c,0,65536*8);uint64_t*src=pass?b:a,*dst=pass?a:b;int sh=pass*16;
   for(int i=0;i<n;i++)c[(src[i]>>sh)&65535]++;
   uint64_t t=0;for(int i=0;i<65536;i++){uint64_t v=c[i];c[i]=t;t+=v;}
   for(int i=0;i<n;i++){uint64_t k=src[i];dst[c[(k>>sh)&65535]++]=k;}}
  uint64_t s=0,x=0;for(int i=0;i<n;i++){s+=(uint64_t)(i+1)*a[i];x^=a[i];}
  printf("%d\n%llu\n%llu\n%llu\n%llu\n",n,(unsigned long long)s,(unsigned long long)x,(unsigned long long)a[0],(unsigned long long)a[n-1]);}
 if(modo==1){int n=2000000;uint64_t*a=malloc(n*8),s=0;for(int i=0;i<n;i++)a[i]=i+1;for(int r=0;r<50;r++)for(int i=0;i<n;i++)s+=a[i];printf("%llu\n",(unsigned long long)s);}
 return 0;
}
""")
corre(["gcc", "-O2", fuente, "-o", "/tmp/void-v36-c-o2"])
corre(["gcc", "-O3", "-march=native", fuente,
       "-o", "/tmp/void-v36-c-native"])


def bench(cmds, esperado_lista, reps=11):
    tiempos = [[] for _ in cmds]
    for _ in range(reps):
        for i, cmd in enumerate(cmds):
            t0 = time.perf_counter()
            salida = corre(cmd).stdout.split()
            tiempos[i].append((time.perf_counter() - t0) * 1000)
            assert salida == esperado_lista[i], (cmd, salida)
    return [statistics.median(t) for t in tiempos]


med = bench([[app_ordena], ["/tmp/void-v36-c-o2", "0"],
             ["/tmp/void-v36-c-native", "0"]],
            [esperado, esperado, esperado])
print(f"bench ordena-radix 1M app compuesta: void "
      f"{med[0]:.2f} ms, C -O2 {med[1]:.2f} ms "
      f"({med[1] / med[0]:.2f}x), C native {med[2]:.2f} ms "
      f"({med[2] / med[0]:.2f}x), proceso entero, "
      f"mediana intercalada de 11")

med = bench([[app_suma], ["/tmp/void-v36-c-o2", "1"],
             ["/tmp/void-v36-c-native", "1"]],
            [[esperado_suma, bandera], [esperado_suma],
             [esperado_suma]])
print(f"bench suma-ancha 2M x50 app compuesta: void "
      f"{med[0]:.2f} ms, C -O2 {med[1]:.2f} ms "
      f"({med[1] / med[0]:.2f}x), C native {med[2]:.2f} ms "
      f"({med[2] / med[0]:.2f}x), proceso entero, "
      f"mediana intercalada de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v35.py")], timeout=1800)
print("regresion verifica_v35 completa verde")
entradas, cuenta = hace_eco.escribe_todo()
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v36 biblioteca tipada orden/radix + suma ancha: "
      "todo verde")
