#!/usr/bin/env python3
# Verifica void v45 guardas en corrida generadas desde el
# descriptor especificado: el enlazador en signos emite una
# envoltura por exporta que prueba r0, rangos/restricciones/
# relaciones U y punteros (largo sin desbordar, no nulo y
# alineado si largo > 0) antes del cuerpo; viola -> EXIT
# 29. Oraculo espejo byte a byte, punto fijo doble y
# regresion v44. Sin emojis.
import hashlib, os, shutil, statistics, subprocess, sys
import tempfile, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_enlazador, modulos

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
ENLAZA = os.path.join(ECO, "enlaza")
DIRECTO = os.path.join(ECO, "enlaza-directo")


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
    ruta = f"/tmp/void-v45-{nombre}"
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
    ruta = f"/tmp/void-v45-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v45-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


# Las 11 apps: guardas incluidas, byte a byte vs oraculo.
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

# Directo de disco con guardas byte a byte.
with tempfile.TemporaryDirectory() as td:
    shutil.copytree(modulos.MOD, os.path.join(td, "mod"))
    cfg = os.path.join(td, "directo.cfg")
    escribe(cfg, (
        "VOID-ENLACE-DIRECTO1\n"
        "mod/pool-lote-ancho.app\n"
        "mod/pool-lote-ancho.main.signos\n"
        "mod/manifiesto.eco\nmod/\ncompuesto.signos\n"
    ).encode())
    r = corre([DIRECTO, cfg], ok=False, cwd=td)
    assert r.returncode == 0, r.stdout
    assert open(os.path.join(td, "compuesto.signos"),
                "rb").read() == open(
                    os.path.join(ECO, "pool-lote-ancho.signos"),
                    "rb").read()
print("enlaza-directo v45: pool-lote-ancho byte a byte")

# App real con guarda corre exacta: filtro-u8 1M.
app_filtro = compila_signos(
    "filtro-u8-app",
    open(os.path.join(ECO, "filtro-u8.signos"),
         encoding="utf-8").read())
salida = corre([app_filtro]).stdout.split()
assert salida == ["1000000", "66006", "429040475253",
                  "5000081", "7999970"], salida
print("filtro-u8 con guarda corre exacto 1M")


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


# Descriptor rico: ptr u64 de c2, U1 rango+%10, U2 potencia
# de dos, U3 = c2-1. El cuerpo devuelve 42 sin tocar r1:
# imprimir 42 y 123 prueba que la guarda preserva registros.
SIG = ("0p>3u!12457#0R8:c2/1U0-100%10/2U16-*^2/"
       "3U0-*=c2-1")


def paquete_guardia(valores, r0_nulo=False, sig=SIG):
    p = modulos.F()
    p.etiqueta("f").const(3, 42).n("RET")
    main = modulos.F()
    if r0_nulo:
        main.const(0, 0)
    else:
        main.n("ARENA", 0, 0)
        main.const(7, 512).n("ALLOC", 0, 7)
        for idx, valor in enumerate(valores):
            if valor == "ptr":
                modulos._campo_ptr(main, 8 * idx, 128)
            elif valor == "ptr+1":
                modulos._campo_ptr(main, 8 * idx, 129)
            else:
                modulos._campo_val(main, 8 * idx, valor)
    main.const(1, 123).llama_externo(0)
    main.n("PRINT", 3).n("PRINT", 1)
    main.const(7, 0).n("EXIT", 7)
    app = f"app1|1.0.0|-|desc>=1.0.0,<2.0.0|desc.f@{sig}"
    return hace_enlazador.paquete(
        app, (main.signos() + "\n").encode("utf-8"),
        [linea_modulo("desc", p, f"f=1@{sig}")])


def corre_guardia(nombre, valores, esperado, **kw):
    r, salida = enlaza(paquete_guardia(valores, **kw), nombre)
    assert r.returncode == 0, (nombre, r.stdout)
    ruta = compila_signos(nombre + "-app",
                          salida.decode("utf-8"))
    r = corre([ruta], ok=False)
    if esperado == 29:
        assert r.returncode == 29 and not r.stdout.split(), (
            nombre, r.returncode, r.stdout)
    else:
        assert r.returncode == 0, (nombre, r.returncode)
        assert r.stdout.split() == ["42", "123"], (
            nombre, r.stdout)
    print(f"guardia {nombre}: exit {esperado}")


corre_guardia("ok", ["ptr", 50, 16, 15], 0)
corre_guardia("r0-nulo", [], 29, r0_nulo=True)
corre_guardia("rango", ["ptr", 110, 16, 15], 29)
corre_guardia("modulo", ["ptr", 55, 16, 15], 29)
corre_guardia("pot2", ["ptr", 50, 24, 23], 29)
corre_guardia("relacion", ["ptr", 50, 16, 14], 29)
corre_guardia("ptr-nulo", [0, 50, 16, 15], 29)
corre_guardia("ptr-desalineado", ["ptr+1", 50, 16, 15], 29)
# Largo que desborda bytes: c2=2^63 potencia de dos,
# relacion c3=c2-1, pero 2^63 u64 no cabe en bytes u64.
corre_guardia("largo-desborda",
              ["ptr", 50, 1 << 63, (1 << 63) - 1], 29)
# Largo cero con puntero nulo vale: firma aparte.
SIG0 = "0p>3u!12457#0R8:c1/1U0-*"
corre_guardia("largo-cero", [0, 0], 0, sig=SIG0)
# Legado pelado v42 no lleva guarda: r0 nulo entra igual.
corre_guardia("legado-sin-guarda", [], 0, r0_nulo=True,
              sig="0p>3u!12457#0R1U")

# Bench honesto: enlazar filtro-u8 con guardas en void
# proceso entero contra componer en el oraculo Python.
datos = hace_enlazador.paquete_desde_disco("filtro-u8")
tiempos_void, tiempos_py = [], []
for _ in range(15):
    t0 = time.perf_counter()
    r, salida = enlaza(datos, "bench-filtro")
    tiempos_void.append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0
    t0 = time.perf_counter()
    modulos.compone(modulos.lee_app("filtro-u8"))
    tiempos_py.append((time.perf_counter() - t0) * 1000)
med_void = statistics.median(tiempos_void)
med_py = statistics.median(tiempos_py)
print(f"bench enlaza filtro-u8: void {med_void:.2f} ms "
      f"proceso entero contra Python {med_py:.2f} ms en "
      f"proceso, mediana intercalada de 15")

corre([sys.executable, os.path.join(ECO, "verifica_v44.py")],
      timeout=1800)
print("regresion verifica_v44 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
