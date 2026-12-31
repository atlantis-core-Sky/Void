#!/usr/bin/env python3
# Verifica void v38 biblioteca tipada: filtro-u8
# (riesgo/activo u8, mascara SIMD por bloques de 32) y
# pool-lote-ancho (despacho AVX-512/AVX2 en el modulo pool)
# como modulos
# firmados, apps compuestas en el catalogo, variantes nunca
# vistas exactas contra Python, rechazos de contrato y
# capacidad, bench contra C mismo trabajo y regresion v36.
# Sin emojis.
import os, shutil, statistics, subprocess, sys, tempfile, time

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
SIG_POOL = "0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*/3U0-*/4U1-*/5U1-*/6W8:c4/7X8:5"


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
    ruta = f"/tmp/void-v38-{nombre}"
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
    ruta = f"/tmp/void-v38-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta])
    os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


import hashlib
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
    ruta = f"/tmp/void-v38-{nombre}"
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
    print(f"{nombre}: enlaza byte a byte vs oraculo")

for nombre in ("filtro-u8", "pool-lote-ancho"):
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
    print(f"enlaza-directo v38: {nombre} byte a byte")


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
print(f"filtro-u8 app exacta n=1000000: {esperado_filtro}")

app_pool = compila_signos(
    "pool-lote-ancho-app",
    open(os.path.join(ECO, "pool-lote-ancho.signos"),
         encoding="utf-8").read())
esperado_pool = [str(50 * 2000000 * 2000001 // 2), "512", "4", "1"]
salida = corre([app_pool]).stdout.split()
assert salida == esperado_pool, (salida, esperado_pool)
print(f"pool-lote-ancho app exacta n=2000000 reps=50: "
      f"{esperado_pool}")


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
    # Bordes forzados i=0..3, igual que datos_filtro.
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
                  (4, 0), (15, 80), (16, 80), (17, 80),
                  (31, 50), (32, 50), (33, 99),
                  (63, 80), (64, 80), (65, 80),
                  (100003, 80)):
    ids = [id_ for id_, riesgo, activo in datos_filtro(n, umbral)
           if activo == 0 and riesgo > umbral]
    esperado = [str(n), str(len(ids)), str(sum(ids))]
    if ids:
        esperado += [str(ids[0]), str(ids[-1])]
    variante(
        f"filtro-u8-{n}-{umbral}",
        "app1|1.0.0|-|filtro-u8>=1.0.0,<2.0.0|"
        f"filtro-u8.filtra@{SIG_FILTRO}",
        main_filtro(n, umbral), esperado)


def main_pool(n, reps, tareas, hilos, lote):
    asas_off = 64
    estado_off = asas_off + 64 * 8
    datos_off = estado_off + 64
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
    modulos._campo_val(p, 24, tareas)
    modulos._campo_val(p, 32, hilos)
    modulos._campo_val(p, 40, lote)
    modulos._campo_ptr(p, 48, asas_off)
    modulos._campo_ptr(p, 56, estado_off)
    p.llama_externo(0)
    p.n("PRINT", 3).n("PRINT", 6)
    p.const(7, 32).n("ADD", 7, 0).n("LOAD64", 1, 7)
    p.n("PRINT", 1)
    p.const(7, 56).n("ADD", 7, 0).n("LOAD64", 2, 7)
    p.const(7, 32).n("ADD", 7, 2).n("LOAD64", 1, 7)
    p.n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    return p


for n, reps, tareas, hilos, lote in (
        (0, 0, 0, 2, 1), (1, 1, 1, 1, 1),
        (37, 3, 7, 3, 2), (1000, 2, 128, 4, 16),
        (100003, 3, 37, 4, 64), (200000, 5, 512, 4, 4)):
    total = reps * sum((37 * i + 11) % 100003
                       for i in range(n))
    variante(
        f"pool-ancho-{n}-{reps}-{tareas}-{hilos}-{lote}",
        "app1|1.0.0|hilos|pool-lote-ancho>=1.0.0,<2.0.0|"
        f"pool-lote-ancho.suma_lote@{SIG_POOL}",
        main_pool(n, reps, tareas, hilos, lote),
        [str(total), str(tareas), str(hilos), "1"])


def linea_modulo(nombre, frag, exporta, capacidades="-"):
    datos = (frag.signos() + "\n").encode("utf-8")
    contrato = ";".join(
        e.split("=", 1)[0] + "@" + e.split("@", 1)[1]
        for e in exporta.split(","))
    return "|".join([
        nombre, "1.0.0", f"{nombre}-1.0.0.mod.signos", str(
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
casos["filtro-sin-vector"] = (paquete_sintetico(
    [linea_modulo("filtro-u8",
                  modulos.mod_filtro_u8(),
                  "filtra=1@0p>3c6s!12457")],
    "filtro-u8>=1.0.0,<2.0.0",
    "filtro-u8.filtra@0p>3c6s!12457",
    main_llama()), 28)
casos["pool-firma-no-calza"] = (paquete_sintetico(
    [linea_modulo("pool-lote-ancho",
                  modulos.mod_pool_lote(ancho=True),
                  f"suma_lote=1@{SIG_POOL}", "hilos")],
    "pool-lote-ancho>=1.0.0,<2.0.0",
    "pool-lote-ancho.suma_lote@0p>3s6c!12457~>!0123",
    main_llama(), "hilos"), 28)
casos["pool-sin-capacidad-hilos"] = (paquete_sintetico(
    [linea_modulo("pool-lote-ancho",
                  modulos.mod_pool_lote(ancho=True),
                  f"suma_lote=1@{SIG_POOL}", "hilos")],
    "pool-lote-ancho>=1.0.0,<2.0.0",
    f"pool-lote-ancho.suma_lote@{SIG_POOL}",
    main_llama()), 24)
for nombre, firma, etiqueta, modulo in (
        ("filtro-pisa-descriptor", SIG_FILTRO, "filtra",
         "filtro-u8"),
        ("pool-pisa-descriptor", SIG_POOL, "suma_lote",
         "pool-lote-ancho")):
    p = modulos.F()
    p.etiqueta(etiqueta).const(0, 1).const(3, 42).const(6, 0)
    p.n("RET")
    caps = "hilos" if modulo == "pool-lote-ancho" else "-"
    llaves = "hilos" if modulo == "pool-lote-ancho" else "-"
    casos[nombre] = (paquete_sintetico(
        [linea_modulo(modulo, p, f"{etiqueta}=1@{firma}",
                      caps)],
        f"{modulo}>=1.0.0,<2.0.0",
        f"{modulo}.{etiqueta}@{firma}",
        main_llama(), llaves), 28)

for nombre, (datos, codigo) in casos.items():
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split()[-1:] == [str(codigo)], (nombre, r.stdout)
    assert salida == datos, nombre
print(f"rechazos biblioteca v38 exit 9 archivo intacto "
      f"en {len(casos)} casos")

# Bench contra C mismo trabajo: filtro 1M y pool 2M x50.
fuente = "/tmp/void-v38.c"
escribe(fuente, rb"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <pthread.h>
#include <stdatomic.h>
static uint64_t *datos;
static atomic_ulong siguiente, hechas;
static void *obrero(void *arg){
 (void)arg; uint64_t total=0;
 for(;;){
  unsigned long ini=atomic_fetch_add(&siguiente,4);
  if(ini>=512) break;
  unsigned long fin=ini+4; if(fin>512) fin=512;
  unsigned long trozo=(2000000+511)/512;
  unsigned long a=ini*trozo, b=fin*trozo;
  if(b>2000000)b=2000000; if(a>2000000)a=2000000;
  for(int r=0;r<50;r++) for(unsigned long i=a;i<b;i++) total+=datos[i];
  atomic_fetch_add(&hechas,fin-ini);
 }
 return (void*)(uintptr_t)total;
}
int main(int argc,char**argv){
 int modo=atoi(argv[1]);
 if(modo==0){int n=1000000;uint64_t*ids=malloc(n*8),*salida=malloc(n*8);uint8_t*riesgo=malloc(n),*activo=malloc(n);
  for(int i=0;i<n;i++){ids[i]=5000000+3ULL*i;riesgo[i]=(37ULL*i)%101;activo[i]=(i%3==0)?0:1;}
  unsigned long cuenta=0;uint64_t suma=0;
  for(int i=0;i<n;i++) if(activo[i]==0 && riesgo[i]>80){salida[cuenta++]=ids[i];suma+=ids[i];}
  printf("%d\n%lu\n%llu\n%llu\n%llu\n",n,cuenta,(unsigned long long)suma,(unsigned long long)salida[0],(unsigned long long)salida[cuenta-1]);}
 if(modo==1){int n=2000000;datos=malloc(n*8);for(int i=0;i<n;i++)datos[i]=i+1;
  pthread_t th[4];uint64_t total=0;
  for(int i=0;i<4;i++)pthread_create(&th[i],0,obrero,0);
  for(int i=0;i<4;i++){void*r;pthread_join(th[i],&r);total+=(uint64_t)(uintptr_t)r;}
  printf("%llu\n%lu\n4\n1\n",(unsigned long long)total,atomic_load(&hechas));}
 return 0;
}
""")
corre(["gcc", "-O2", "-pthread", fuente,
       "-o", "/tmp/void-v38-c-o2"])
corre(["gcc", "-O3", "-march=native", "-pthread", fuente,
       "-o", "/tmp/void-v38-c-native"])


def bench(cmds, esperado_lista, reps=11):
    tiempos = [[] for _ in cmds]
    for _ in range(reps):
        for i, cmd in enumerate(cmds):
            t0 = time.perf_counter()
            salida = corre(cmd).stdout.split()
            tiempos[i].append((time.perf_counter() - t0) * 1000)
            assert salida == esperado_lista[i], (cmd, salida)
    return [statistics.median(t) for t in tiempos]


med = bench([[app_filtro], ["/tmp/void-v38-c-o2", "0"],
             ["/tmp/void-v38-c-native", "0"]],
            [esperado_filtro, esperado_filtro, esperado_filtro])
print(f"bench filtro-u8 1M app compuesta: void "
      f"{med[0]:.2f} ms, C -O2 {med[1]:.2f} ms "
      f"({med[1] / med[0]:.2f}x), C native {med[2]:.2f} ms "
      f"({med[2] / med[0]:.2f}x), proceso entero, "
      f"mediana intercalada de 11")

med = bench([[app_pool], ["/tmp/void-v38-c-o2", "1"],
             ["/tmp/void-v38-c-native", "1"]],
            [esperado_pool, esperado_pool, esperado_pool])
print(f"bench pool-lote-ancho 2M x50 app compuesta: void "
      f"{med[0]:.2f} ms, C -O2 {med[1]:.2f} ms "
      f"({med[1] / med[0]:.2f}x), C native {med[2]:.2f} ms "
      f"({med[2] / med[0]:.2f}x), proceso entero, "
      f"mediana intercalada de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v37.py")], timeout=1800)
print("regresion verifica_v37 completa verde")
entradas, cuenta = hace_eco.escribe_todo()
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v38 biblioteca tipada filtro-u8 + pool-lote-ancho: "
      "todo verde")
