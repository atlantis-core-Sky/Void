#!/usr/bin/env python3
# Verifica void v49 hash-vec 2.0.0 vpisa en inserta/busca:
# mismo cuerpo que 1.0.0, contrato mayor porque la guarda
# puede pisar todo ymm pa' escanear claves u32 AVX2.
# 1.0.0 queda pa' quien preserva vectoriales. Oraculo
# espejo, punto fijo doble y regresion v48. Sin emojis.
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
DESC = ("#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4"
        "/4U16-*^2/5U0-*=c4-1")
DESC_CUB = ("#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4"
            "/4U16-*^2/5U0-*=c4-1")
DESC_BUS = DESC.replace("/2X8:c4", "/2R8:c4")
SIG_VIEJA = {
    "cubetas": f"0p>3c!124567~>!01234567{DESC_CUB}",
    "inserta": f"0p>3c!124567{DESC}",
    "busca": f"0p>3c6c!12457{DESC_BUS}",
}
SIG_NUEVA = {
    "cubetas": SIG_VIEJA["cubetas"],
    "inserta": f"0p>3c!124567~>!01234567{DESC}",
    "busca": f"0p>3c6c!12457~>!01234567{DESC_BUS}",
}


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


def compila_signos(nombre, texto):
    ruta = f"/tmp/void-v49-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    corre([AUTO, ruta])
    os.chmod(ruta, 0o755)
    return ruta


entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")

versiones = [e["version"] for e in modulos.lee_manifiesto()
             if e["nombre"] == "hash-vec"]
assert versiones[:4] == ["1.0.0", "2.0.0", "2.1.0", "2.2.0"], versiones
print("registro firmado: hash-vec 1.0.0, 2.0.0, 2.1.0 y 2.2.0 conviven")

for nombre, directo in (("enlaza", False),
                        ("enlaza-directo", True)):
    prog = hace_enlazador.construye(directo)
    txt = open(os.path.join(ECO, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == prog.signos(), nombre
    ruta = compila_signos(nombre, txt)
    shutil.copyfile(ruta, os.path.join(ECO, nombre))
    os.chmod(os.path.join(ECO, nombre), 0o755)
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{len(prog.signos().encode())} B signos, "
          f"{os.path.getsize(os.path.join(ECO, nombre))} B ELF")


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v49-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v49-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


# Las 11 apps byte a byte contra el oraculo; hash elige 2.0.0.
for nombre in ("audita", "resumen", "suma-vec", "matriz-vec",
               "hash-vec", "ordena-radix", "suma-ancha",
               "filtro-columna", "pool-lote", "filtro-u8",
               "pool-lote-ancho"):
    datos = hace_enlazador.paquete_desde_disco(nombre)
    r, salida = enlaza(datos, nombre)
    esperado, elegidos = modulos.compone(modulos.lee_app(nombre))
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    if nombre == "hash-vec":
        assert elegidos["hash-vec"]["version"] >= "2.2.0"
    print(f"{nombre}: enlaza byte a byte vs oraculo")

# Directo de disco compone hash-vec 2.2.0 byte a byte.
with tempfile.TemporaryDirectory() as td:
    shutil.copytree(modulos.MOD, os.path.join(td, "mod"))
    cfg = os.path.join(td, "directo.cfg")
    escribe(cfg, (
        "VOID-ENLACE-DIRECTO1\n"
        "mod/hash-vec.app\n"
        "mod/hash-vec.main.signos\n"
        "mod/manifiesto.eco\nmod/\ncompuesto.signos\n"
    ).encode())
    r = corre([DIRECTO, cfg], ok=False, cwd=td)
    assert r.returncode == 0, r.stdout
    assert open(os.path.join(td, "compuesto.signos"),
                "rb").read() == open(
                    os.path.join(ECO, "hash-vec.signos"),
                    "rb").read()
print("enlaza-directo v49: hash-vec 2.2.0 byte a byte")


def app_hash(version, n=1000000, cap=2097152):
    sig = SIG_VIEJA if version == "1.0.0" else SIG_NUEVA
    frag = modulos.app_hash_vec(n, cap)
    return dict(
        nombre="hash-vec", version=version, llaves="-",
        dependencias=(f"hash-vec>={version},<"
                      + ("2.1.0" if version == "2.0.0"
                         else f"{int(version[0]) + 1}.0.0")),
        externos=",".join(
            f"hash-vec.{e}@{sig[e]}"
            for e in ("cubetas", "inserta", "busca")),
        nodos_main=modulos.voidc.de_signos(frag.signos()))


# Contrato viejo sigue vivo y da lo mismo que el nuevo.
for n, cap in ((0, 16), (1, 16), (7, 16), (8, 16),
               (9, 32), (1000, 2048), (100003, 262144)):
    salidas = []
    for version in ("1.0.0", "2.0.0"):
        signos, elegidos = modulos.compone(
            app_hash(version, n, cap))
        assert elegidos["hash-vec"]["version"] == version
        ruta = compila_signos(
            f"hash-{version}-{n}-{cap}", signos)
        salidas.append(corre([ruta]).stdout.split())
    assert salidas[0] == salidas[1], (n, cap, salidas)
    print(f"hash n={n} cap={cap}: 1.0.0 == 2.0.0 {salidas[1]}")

rutas_1m = {}
for version in ("1.0.0", "2.0.0"):
    signos, _ = modulos.compone(app_hash(version))
    rutas_1m[version] = compila_signos(
        f"hash-1m-{version}", signos)
    salida = corre([rutas_1m[version]]).stdout.split()
    assert salida == ["1000000", "452916", "999870",
                      "452916"], (version, salida)
print("hash-vec 1M exacto en 1.0.0 y 2.0.0")


def paquete_app(deps, externos):
    main = open(os.path.join(
        modulos.MOD, "hash-vec.main.signos"), "rb").read()
    mods = []
    for linea in open(os.path.join(
            modulos.MOD, "manifiesto.eco"),
            encoding="utf-8").read().splitlines():
        if not linea or linea.startswith("#"):
            continue
        frag = open(os.path.join(
            modulos.MOD, linea.split("|")[2]), "rb").read()
        mods.append((linea, frag))
    app = f"hash-vec|9.0.0|-|{deps}|{externos}"
    return hace_enlazador.paquete(app, main, mods)


# Cruzar contratos no enlaza: quien espera preservar ymm
# no puede caer en 2.0.0, ni quien declara vpisa en 1.0.0.
for nombre, deps, sig in (
        ("vieja-en-2", "hash-vec>=2.0.0,<3.0.0", SIG_VIEJA),
        ("nueva-en-1", "hash-vec>=1.0.0,<2.0.0", SIG_NUEVA)):
    externos = ",".join(
        f"hash-vec.{e}@{sig[e]}"
        for e in ("cubetas", "inserta", "busca"))
    datos = paquete_app(deps, externos)
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 9 and r.stdout.split() == ["28"], (
        nombre, r.returncode, r.stdout)
    assert salida == datos, nombre
    print(f"rechazo {nombre}: codigo 28 archivo intacto")


def main_solo(exporta, n, malos):
    # Descriptor con claves 1..n y ceros en malos; cubetas
    # y tabla en cero. Llama solo inserta o busca: su guarda
    # es la que debe cazar la clave cero, sin cubetas antes.
    claves_off, cubetas_off = 128, 128 + n * 4 + 64
    tabla_off = cubetas_off + n * 4 + 64
    cap = 262144 if n > 128 else 256
    p = modulos.F()
    p.n("ARENA", 0, 0)
    p.const(7, tabla_off + cap * 8 + 64).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, n)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.n("MOV", 5, 1).const(7, 1).n("ADD", 5, 7)
    p.n("STORE64X", 5,
        modulos.voidc.pack_x(0, 1, 4, claves_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    for i in malos:
        for k in range(4):
            p.const(6, claves_off + i * 4 + k).n("ADD", 6, 0)
            p.const(5, 0).n("STORE8", 6, 5)
    modulos._campo_ptr(p, 0, claves_off)
    modulos._campo_ptr(p, 8, cubetas_off)
    modulos._campo_ptr(p, 16, tabla_off)
    modulos._campo_val(p, 24, n)
    modulos._campo_val(p, 32, cap)
    modulos._campo_val(p, 40, cap - 1)
    p.llama_externo(0).n("PRINT", 3)
    p.const(7, 0).n("EXIT", 7)
    app = (f"app1|1.0.0|-|hash-vec>=2.0.0,<3.0.0|"
           f"hash-vec.{exporta}@{SIG_NUEVA[exporta]}")
    mods = []
    for linea in open(os.path.join(
            modulos.MOD, "manifiesto.eco"),
            encoding="utf-8").read().splitlines():
        if not linea or linea.startswith("#"):
            continue
        frag = open(os.path.join(
            modulos.MOD, linea.split("|")[2]), "rb").read()
        mods.append((linea, frag))
    return hace_enlazador.paquete(
        app, (p.signos() + "\n").encode("utf-8"), mods)


for exporta in ("inserta", "busca"):
    for nombre, n, malos, esperado in (
            ("ok", 100003, (), 0),
            ("cero0", 64, (0,), 29),
            ("par01", 64, (0, 1), 29),
            ("cuatro", 64, (0, 1, 2, 3), 29),
            ("resto", 100003, (100002,), 29),
            ("ultimo-bloque", 100003, (99999,), 29)):
        datos = main_solo(exporta, n, malos)
        r, salida = enlaza(datos, f"{exporta}-{nombre}")
        assert r.returncode == 0, (exporta, nombre, r.stdout)
        ruta = compila_signos(
            f"{exporta}-{nombre}-app", salida.decode("utf-8"))
        r = corre([ruta], ok=False)
        assert r.returncode == esperado, (
            exporta, nombre, r.returncode, r.stdout)
        if esperado == 29:
            assert not r.stdout.split(), (exporta, nombre)
        print(f"{exporta} guarda vectorial {nombre}: "
              f"exit {esperado}")

# Bench honesto A/B misma app 1M, mediana intercalada.
tiempos = {"1.0.0": [], "2.0.0": []}
for _ in range(11):
    for version in ("1.0.0", "2.0.0"):
        t0 = time.perf_counter()
        corre([rutas_1m[version]])
        tiempos[version].append(
            (time.perf_counter() - t0) * 1000)
med = {v: statistics.median(t) for v, t in tiempos.items()}
print(f"bench hash-vec 1M: 1.0.0 {med['1.0.0']:.2f} ms "
      f"contra 2.0.0 {med['2.0.0']:.2f} ms proceso entero, "
      f"mediana intercalada de 11 "
      f"({med['1.0.0'] / med['2.0.0']:.2f}x)")

corre([sys.executable, os.path.join(ECO, "verifica_v48.py")],
      timeout=1800)
print("regresion verifica_v48 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
