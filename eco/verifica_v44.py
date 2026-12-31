#!/usr/bin/env python3
# Verifica void v44 largos/rangos del descriptor:
# puntero elem:largo[=min-max] con factores cN/constante,
# U rango [%k|^2] [relacion cN], todo especificado o
# legado pelado v42. Matriz/hash/ordena/suma-ancha/
# filtros/pools declaran largos y rangos reales;
# enlazador en signos (valida_desc) y oraculo espejo
# coinciden en validas y rechazos, punto fijo doble y
# regresion v43. Sin emojis.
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
    ruta = f"/tmp/void-v44-{nombre}"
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
    ruta = f"/tmp/void-v44-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v44-{nombre}"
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
print("enlaza-directo v44: pool-lote-ancho byte a byte")

# Oraculo Python: gramatica y semantica descriptor v44.
VALIDAS = (
    "0p>3u!12457#0R1U",
    "0p>3u!12457#0R8:c1/1U0-*",
    "0p>3u!12457#0R4:c2*c2/1W1:64=0-100/2U1-10",
    "0p>3u!12457#0R8:c1/1U0-100%10",
    "0p>3u!12457#0R8:c1/1U16-*^2",
    "0p>3u!12457#0R8:c2/1U0-*=c2-1/2U1-*",
    "0p>3s!12457~>!01234567#0R4:c3*c4/1R4:c3*c4/"
    "2W4:c3*c4/3U0-*/4U16-*%16>=c3",
)
for firma in VALIDAS:
    assert modulos.valida_firma(firma) == firma
RECHAZADAS = (
    "0p>3u!12457#0U1U", "0p>3u!12457#0R8:c0/1U0-*",
    "0p>3u!12457#0R8:c2/1U0-*",
    "0p>3u!12457#0R3:c1/1U0-*",
    "0p>3u!12457#0R8:0/1U0-*",
    "0p>3u!12457#0R8:c1*c1*c1*c1*c1/1U0-*",
    "0p>3u!12457#0R1:c1=0-256/1U0-*",
    "0p>3u!12457#0R1:c1=100-0/1U0-*",
    "0p>3u!12457#0R8:c1/1U100-0",
    "0p>3u!12457#0R8:c1/1U15-*%16",
    "0p>3u!12457#0R8:c1/1U24-*^2",
    "0p>3u!12457#0R8:c1/1U0-*%1",
    "0p>3u!12457#0R8:c2/1U0-*=c1-1/2U1-*",
    "0p>3u!12457#0R8:c1/1U01-*",
    "0p>3u!12457#0R8:c1/1U0-1234567890123456789",
    "0p>3u!12457#0R8:c1/1U", "0p>3u!12457#0R/1U0-*",
    "0p>3u!12457#0R8:c1/2U0-*",
    "0p>3u!12457#0R8:c1/1U0-*/",
    "0p>3u!12457#0R8:c1/1U0-*^3",
    "0p>3u!12457#0R8:c1/1U0-*==c1",
    "0p>3u!12457#0R8:c9/1U0-*",
    "0p>3u!12457#0R8:01/1U0-*",
)
for firma in RECHAZADAS:
    try:
        modulos.valida_firma(firma)
    except modulos.ErrorModulo:
        pass
    else:
        raise AssertionError(f"oraculo acepto {firma}")
print(f"oraculo descriptor v44: {len(VALIDAS)} validas, "
      f"{len(RECHAZADAS)} rechazadas")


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
    # v45: la guarda en corrida exige descriptor real:
    # campo0 -> arena+64, campo1=15, campo2=16 cumple SIG.
    main.n("ARENA", 0, 0)
    main.const(7, 256).n("ALLOC", 0, 7)
    modulos._campo_ptr(main, 0, 64)
    modulos._campo_val(main, 8, 15)
    modulos._campo_val(main, 16, 16)
    main.llama_externo(0)
    main.n("PRINT", 3).const(7, 0).n("EXIT", 7)
    app = f"app1|1.0.0|-|desc>=1.0.0,<2.0.0|{externo}"
    return hace_enlazador.paquete(
        app, (main.signos() + "\n").encode("utf-8"),
        [linea_modulo("desc", p, exporta)])


SIG = "0p>3u!12457#0R8:c2/1U0-*=c2-1/2U1-*"
r, salida = enlaza(paquete_sintetico(f"f=1@{SIG}",
                                     f"desc.f@{SIG}"), "desc-ok")
assert r.returncode == 0, r.stdout
ruta = compila_signos("desc-ok-app", salida.decode("utf-8"))
assert corre([ruta]).stdout.split() == ["42"]
print("sintetico descriptor v44 valido enlaza y corre 42")

# Cada rechazada del oraculo tambien rechaza en void con
# codigo 28 y archivo intacto; cada valida enlaza.
for firma in VALIDAS:
    datos = paquete_sintetico(f"f=1@{firma}",
                              f"desc.f@{firma}")
    r, salida = enlaza(datos, "desc-valida")
    assert r.returncode == 0, (firma, r.stdout)
for firma in RECHAZADAS:
    datos = paquete_sintetico(f"f=1@{firma}",
                              f"desc.f@{firma}")
    r, salida = enlaza(datos, "desc-mal")
    assert r.returncode == 9, (firma, r.returncode)
    assert r.stdout.split()[-1:] == ["28"], (firma, r.stdout)
    assert salida == datos, firma
print(f"void descriptor v44: {len(VALIDAS)} validas enlazan, "
      f"{len(RECHAZADAS)} rechazos exit 9 codigo 28 "
      f"archivo intacto")

# Calce exacto: mismo layout, otro largo/rango no enlaza.
for externo in (
        "desc.f@0p>3u!12457#0R8:c2/1U0-*=c2-2/2U1-*",
        "desc.f@0p>3u!12457#0R4:c2/1U0-*=c2-1/2U1-*",
        "desc.f@0p>3u!12457#0R1U2U"):
    datos = paquete_sintetico(f"f=1@{SIG}", externo)
    r, salida = enlaza(datos, "desc-no-calza")
    assert r.returncode == 9 and salida == datos, externo
print("largo/rango que no calza exacto no enlaza en 3 casos")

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

corre([sys.executable, os.path.join(ECO, "verifica_v43.py")], timeout=1800)
print("regresion verifica_v43 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
