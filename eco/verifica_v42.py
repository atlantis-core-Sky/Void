#!/usr/bin/env python3
# Verifica void v42 tipos de memoria del descriptor:
# parte #campo+acceso contigua desde 0 en la firma
# (R lee, W escribe, X lee/escribe, U u64), exigiendo
# r0p. Matriz/hash/ordena/suma-ancha/filtros/pools
# declaran layout; enlazador en signos valida gramatica
# y calce exacto, cuerpo verificado sigue verde, punto
# fijo doble y regresion v41. Sin emojis.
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
    ruta = f"/tmp/void-v42-{nombre}"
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
    ruta = f"/tmp/void-v42-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v42-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


# Las 11 apps: 8 con descriptor declarado enlazan byte a
# byte contra el oraculo, cuerpo verificado incluido.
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

# Directo de disco con el descriptor mas ancho (pool, 8
# campos 0..7) byte a byte contra la app del catalogo.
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
print("enlaza-directo v42: pool-lote-ancho byte a byte")

# Oraculo Python: gramatica descriptor.
for firma in ("0p>3u!12457#0R1U",
              "0p>3u!12457~>!01234567#0X1W2R3U4U5U6U7U"):
    assert modulos.valida_firma(firma) == firma
for firma in ("0p>3u!12457#0R2U", "0p>3u!12457#0R1Z",
              "0p>3u!12457#0R", "0u>3u!12457#0R1U",
              "0p>3u!12457#1R2U", "0p>3u!12457#0R1",
              "0p>3u!12457#0R1U#0R1U"):
    try:
        modulos.valida_firma(firma)
    except modulos.ErrorModulo:
        pass
    else:
        raise AssertionError(f"oraculo acepto {firma}")
print("oraculo descriptor: 2 validas, 7 rechazadas")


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


def paquete_sintetico(exporta, externo):
    p = modulos.F()
    p.etiqueta("f").const(3, 42).n("RET")
    main = modulos.F()
    main.const(0, 0).llama_externo(0)
    main.n("PRINT", 3).const(7, 0).n("EXIT", 7)
    app = f"app1|1.0.0|-|desc>=1.0.0,<2.0.0|{externo}"
    return hace_enlazador.paquete(
        app, (main.signos() + "\n").encode("utf-8"),
        [linea_modulo("desc", p, exporta)])


SIG = "0p>3u!12457#0R1U"
r, salida = enlaza(paquete_sintetico(f"f=1@{SIG}",
                                     f"desc.f@{SIG}"), "desc-ok")
assert r.returncode == 0, r.stdout
ruta = compila_signos("desc-ok-app", salida.decode("utf-8"))
assert corre([ruta]).stdout.split() == ["42"]
print("sintetico descriptor valido enlaza y corre 42")

casos = {
    "hueco": ("f=1@0p>3u!12457#0R2U", "desc.f@0p>3u!12457#0R2U"),
    "acceso-malo": ("f=1@0p>3u!12457#0R1Z",
                    "desc.f@0p>3u!12457#0R1Z"),
    "un-campo": ("f=1@0p>3u!12457#0R", "desc.f@0p>3u!12457#0R"),
    "campo-8": ("f=1@0p>3u!12457#0R1U2U3U4U5U6U7U8U",
                "desc.f@0p>3u!12457#0R1U2U3U4U5U6U7U8U"),
    "sin-r0p": ("f=1@0u>3u!12457#0R1U",
                "desc.f@0u>3u!12457#0R1U"),
    "acceso-no-calza": (f"f=1@{SIG}",
                        "desc.f@0p>3u!12457#0W1U"),
    "contra-sin-desc": (f"f=1@{SIG}", "desc.f@0p>3u!12457"),
    "vector-vacio": ("f=1@0p>3u!12457~>!#0R1U",
                     "desc.f@0p>3u!12457~>!#0R1U"),
    "doble-hash": ("f=1@0p>3u!12457#0R1U#0R1U",
                   "desc.f@0p>3u!12457#0R1U#0R1U"),
}
for nombre, (exporta, externo) in casos.items():
    datos = paquete_sintetico(exporta, externo)
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split() == ["28"], (nombre, r.stdout)
    assert salida == datos, nombre
print(f"rechazos descriptor exit 9 codigo 28 archivo "
      f"intacto en {len(casos)} casos")

# Bench honesto: enlazar filtro-u8 en void proceso entero
# contra componer en el oraculo Python en proceso.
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

corre([sys.executable, os.path.join(ECO, "verifica_v41.py")], timeout=1800)
print("regresion verifica_v41 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
