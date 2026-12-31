#!/usr/bin/env python3
# Verifica void v40 compactacion por qword en filtro-u8
# 2.0.0: bloques completos de 128, mascara SIMD de 4 ymm,
# bits altos de cada qword reunidos con multiplicacion
# magica, qword cero salta 8 ids y solo se copian los
# marcados en orden; resto <128 escalar sin leer fuera
# de n. Variantes nunca vistas exactas contra Python,
# rechazos de contrato, A/B contra filtro-u8 1.0.0 y C
# mismo trabajo, punto fijo doble y regresion v39.
# Sin emojis.
import hashlib, os, shutil, statistics, subprocess, sys
import tempfile, time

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
SIG_FILTRO = "0p>3c6s!12457~>!01234567#0R8:c5/1R1:c5=0-100/2R1:c5=0-1/3W8:c5/4X1:64/5U0-*/6U0-100"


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
    ruta = f"/tmp/void-v40-{nombre}"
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
    ruta = f"/tmp/void-v40-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v40-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


for nombre in ("audita", "resumen", "suma-vec", "matriz-vec",
               "hash-vec", "ordena-radix", "suma-ancha",
               "filtro-columna", "pool-lote", "filtro-u8",
               "pool-lote-ancho"):
    datos = hace_enlazador.paquete_desde_disco(nombre)
    r, salida = enlaza(datos, nombre)
    esperado, elegidos = modulos.compone(modulos.lee_app(nombre))
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    if nombre == "filtro-u8":
        assert elegidos["filtro-u8"]["version"] == "2.0.0"
    print(f"{nombre}: enlaza byte a byte vs oraculo")

with tempfile.TemporaryDirectory() as td:
    shutil.copytree(modulos.MOD, os.path.join(td, "mod"))
    cfg = os.path.join(td, "directo.cfg")
    escribe(cfg, (
        "VOID-ENLACE-DIRECTO1\n"
        "mod/filtro-u8.app\n"
        "mod/filtro-u8.main.signos\n"
        "mod/manifiesto.eco\nmod/\ncompuesto.signos\n"
    ).encode())
    r = corre([DIRECTO, cfg], ok=False, cwd=td)
    assert r.returncode == 0, r.stdout
    assert open(os.path.join(td, "compuesto.signos"),
                "rb").read() == open(
                    os.path.join(ECO, "filtro-u8.signos"),
                    "rb").read()
print("enlaza-directo v40: filtro-u8 2.0.0 byte a byte")


def esperado_filtro_app(n=1000000, umbral=80):
    ids = [5000000 + 3 * i for i in range(n)
           if i % 3 == 0 and (37 * i) % 101 > umbral]
    return [str(n), str(len(ids)), str(sum(ids)),
            str(ids[0]), str(ids[-1])]


app_filtro = compila_signos(
    "filtro-u8-app",
    open(os.path.join(ECO, "filtro-u8.signos"),
         encoding="utf-8").read())
esperado_filtro = esperado_filtro_app()
salida = corre([app_filtro]).stdout.split()
assert salida == esperado_filtro, (salida, esperado_filtro)
print(f"filtro-u8 2.0.0 app exacta n=1000000: "
      f"{esperado_filtro}")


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
    return ruta


def datos_filtro(n, umbral):
    filas = []
    for i in range(n):
        riesgo = (53 * i) % 101
        activo = 0 if i % 4 == 0 else 1
        if i == 0:
            riesgo, activo = umbral, 0
        elif i == 1:
            riesgo, activo = min(100, umbral + 1), 0
        elif i == 2:
            riesgo, activo = 100, 1
        elif i == 3:
            riesgo, activo = 0, 0
        filas.append((9000 + 7 * i, riesgo, activo))
    return filas


def main_filtro(n, umbral):
    ids_off = 64
    riesgo_off = ids_off + n * 8
    activo_off = riesgo_off + n
    salida_off = (activo_off + n + 63) & ~63
    mascara_off = salida_off + n * 8
    p = modulos.F()
    p.n("ARENA", 0, 0)
    p.const(7, mascara_off + 128).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, n)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.n("MOV", 5, 1)
    p.const(7, 7).n("MUL", 5, 7)
    p.const(7, 9000).n("ADD", 5, 7)
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 8, ids_off))
    p.n("MOV", 5, 1)
    p.const(7, 53).n("MUL", 5, 7)
    p.const(7, 101).n("MOD", 5, 7)
    p.n("MOV", 4, 1)
    p.const(7, 4).n("MOD", 4, 7)
    p.n("JZ", 4, p.lab("inactivo"))
    p.const(4, 1)
    p.salto("JMP", "activo_ok")
    p.etiqueta("inactivo").const(4, 0)
    p.etiqueta("activo_ok")
    for i, riesgo, activo in (
            (0, umbral, 0), (1, min(100, umbral + 1), 0),
            (2, 100, 1), (3, 0, 0)):
        p.const(7, i).n("CMP", 1, 7)
        p.salto("JNE", f"no_borde{i}")
        p.const(5, riesgo).const(4, activo)
        p.etiqueta(f"no_borde{i}")
    p.n("STORE8X", 5, voidc.pack_x(0, 1, 1, riesgo_off))
    p.n("STORE8X", 4, voidc.pack_x(0, 1, 1, activo_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    modulos._campo_ptr(p, 0, ids_off)
    modulos._campo_ptr(p, 8, riesgo_off)
    modulos._campo_ptr(p, 16, activo_off)
    modulos._campo_ptr(p, 24, salida_off)
    modulos._campo_ptr(p, 32, mascara_off)
    modulos._campo_val(p, 40, n)
    modulos._campo_val(p, 48, umbral)
    p.llama_externo(0)
    p.const(7, 40).n("ADD", 7, 0).n("LOAD64", 1, 7)
    p.n("PRINT", 1).n("PRINT", 3).n("PRINT", 6)
    p.n("JZ", 3, p.lab("fin"))
    p.const(7, 24).n("ADD", 7, 0).n("LOAD64", 2, 7)
    p.const(1, 0)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0)).n("PRINT", 5)
    p.n("MOV", 1, 3)
    p.const(7, 1).n("SUB", 1, 7)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0)).n("PRINT", 5)
    p.etiqueta("fin")
    p.const(7, 0).n("EXIT", 7)
    return p


for n, umbral in ((0, 80), (1, 80), (2, 80), (3, 100),
                  (4, 0), (127, 80), (128, 80), (129, 80),
                  (255, 50), (256, 50), (257, 99),
                  (1000, 0), (100003, 80)):
    ids = [id_ for id_, riesgo, activo in datos_filtro(n, umbral)
           if activo == 0 and riesgo > umbral]
    esperado = [str(n), str(len(ids)), str(sum(ids))]
    if ids:
        esperado += [str(ids[0]), str(ids[-1])]
    variante(
        f"filtro-u8-v2-{n}-{umbral}",
        "app1|1.0.0|-|filtro-u8>=2.0.0,<3.0.0|"
        f"filtro-u8.filtra@{SIG_FILTRO}",
        main_filtro(n, umbral), esperado)

# A/B: misma app 1M compuesta contra filtro-u8 1.0.0.
app_v1 = variante(
    "filtro-u8-v1-app",
    "app1|1.0.0|-|filtro-u8>=1.0.0,<2.0.0|"
    f"filtro-u8.filtra@{SIG_FILTRO}",
    modulos.app_filtro_u8(), esperado_filtro)


def linea_modulo(nombre, frag, exporta, capacidades="-"):
    datos = (frag.signos() + "\n").encode("utf-8")
    contrato = ";".join(
        e.split("=", 1)[0] + "@" + e.split("@", 1)[1]
        for e in exporta.split(","))
    return "|".join([
        nombre, "2.0.0", f"{nombre}-2.0.0.mod.signos", str(
            len(frag.nodes)), str(len(datos)),
        f"{modulos.fnv1a64(datos):016x}", capacidades, "-",
        exporta, "-", contrato]), datos


def paquete_sintetico(mods, deps, externos, main, llaves="-"):
    app = f"app1|1.0.0|{llaves}|{deps}|{externos}"
    return hace_enlazador.paquete(
        app, (main.signos() + "\n").encode("utf-8"), mods)


def main_llama():
    p = modulos.F()
    p.const(0, 0).llama_externo(0)
    p.n("PRINT", 3).const(7, 0).n("EXIT", 7)
    return p


casos = {}
casos["filtro-v2-sin-vector"] = (paquete_sintetico(
    [linea_modulo("filtro-u8", modulos.mod_filtro_u8_v2(),
                  "filtra=1@0p>3c6s!12457")],
    "filtro-u8>=2.0.0,<3.0.0",
    "filtro-u8.filtra@0p>3c6s!12457",
    main_llama()), 28)
casos["filtro-v2-firma-no-calza"] = (paquete_sintetico(
    [linea_modulo("filtro-u8", modulos.mod_filtro_u8_v2(),
                  f"filtra=1@{SIG_FILTRO}")],
    "filtro-u8>=2.0.0,<3.0.0",
    "filtro-u8.filtra@0p>3c6s!12457~>!0123",
    main_llama()), 28)
p = modulos.F()
p.etiqueta("filtra").const(0, 1).const(3, 42).const(6, 0)
p.n("RET")
casos["filtro-v2-pisa-descriptor"] = (paquete_sintetico(
    [linea_modulo("filtro-u8", p, f"filtra=1@{SIG_FILTRO}")],
    "filtro-u8>=2.0.0,<3.0.0",
    f"filtro-u8.filtra@{SIG_FILTRO}",
    main_llama()), 28)

for nombre, (datos, codigo) in casos.items():
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split()[-1:] == [str(codigo)], (nombre, r.stdout)
    assert salida == datos, nombre
print(f"rechazos filtro-u8 v2 exit 9 archivo intacto "
      f"en {len(casos)} casos")

fuente = "/tmp/void-v40.c"
escribe(fuente, rb"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
int main(void){int n=1000000;uint64_t*ids=malloc(n*8),*salida=malloc(n*8);uint8_t*riesgo=malloc(n),*activo=malloc(n);
 for(int i=0;i<n;i++){ids[i]=5000000+3ULL*i;riesgo[i]=(37ULL*i)%101;activo[i]=(i%3==0)?0:1;}
 unsigned long cuenta=0;uint64_t suma=0;
 for(int i=0;i<n;i++) if(activo[i]==0 && riesgo[i]>80){salida[cuenta++]=ids[i];suma+=ids[i];}
 printf("%d\n%lu\n%llu\n%llu\n%llu\n",n,cuenta,(unsigned long long)suma,(unsigned long long)salida[0],(unsigned long long)salida[cuenta-1]);
 return 0;}
""")
corre(["gcc", "-O2", fuente, "-o", "/tmp/void-v40-c-o2"])
corre(["gcc", "-O3", "-march=native", fuente,
       "-o", "/tmp/void-v40-c-native"])


def bench(cmds, esperado_lista, reps=15):
    tiempos = [[] for _ in cmds]
    for _ in range(reps):
        for i, cmd in enumerate(cmds):
            t0 = time.perf_counter()
            salida = corre(cmd).stdout.split()
            tiempos[i].append((time.perf_counter() - t0) * 1000)
            assert salida == esperado_lista[i], (cmd, salida)
    return [statistics.median(t) for t in tiempos]


med = bench([[app_v1], [app_filtro],
             ["/tmp/void-v40-c-o2"],
             ["/tmp/void-v40-c-native"]],
            [esperado_filtro] * 4)
print(f"bench filtro-u8 1M app compuesta: v1 {med[0]:.2f} ms, "
      f"v2 {med[1]:.2f} ms ({med[0] / med[1]:.2f}x contra v1), "
      f"C -O2 {med[2]:.2f} ms ({med[2] / med[1]:.2f}x), "
      f"C native {med[3]:.2f} ms ({med[3] / med[1]:.2f}x), "
      f"proceso entero, mediana intercalada de 15")

corre([sys.executable, os.path.join(ECO, "verifica_v39.py")], timeout=1800)
print("regresion verifica_v39 completa verde")
entradas, cuenta = hace_eco.escribe_todo()
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v40 compactacion por qword filtro-u8 2.0.0: "
      "todo verde")
