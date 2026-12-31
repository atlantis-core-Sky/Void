#!/usr/bin/env python3
# Verifica void v52 sondeo hash AVX-512 bloques de 8:
# hash-vec 2.2.0, mismo contrato que 2.0.0/2.1.0.
# DETECTA al entrar a inserta/busca; racha larga usa
# bloques de 8 entradas zmm si AVX-512 de verdad o el
# bloque AVX2 de 4 si no. Terminal exacto desenrollando
# el bloque. Oraculo espejo, punto fijo doble y
# regresion v51. Sin emojis.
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
DESC_CUB = DESC.replace("/1R4:c3", "/1W4:c3")
DESC_BUS = DESC.replace("/2X8:c4", "/2R8:c4")
SIG = {
    "cubetas": f"0p>3c!124567~>!01234567{DESC_CUB}",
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
    ruta = f"/tmp/void-v52-{nombre}"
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
print("registro firmado: hash-vec 1.0.0, 2.0.0, 2.1.0 y 2.2.0")


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v52-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v52-{nombre}"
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
    if nombre == "hash-vec":
        assert elegidos["hash-vec"]["version"] >= "2.2.0"
    print(f"{nombre}: enlaza byte a byte vs oraculo")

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
print("enlaza-directo: hash-vec 2.2.0 byte a byte")


def app_hash(version, n=1000000, cap=2097152):
    frag = modulos.app_hash_vec(n, cap)
    return dict(
        nombre="hash-vec", version=version, llaves="-",
        dependencias=(f"hash-vec>={version},<"
                      + {"2.0.0": "2.1.0",
                         "2.1.0": "2.2.0",
                         "2.2.0": "2.3.0"}[version]),
        externos=",".join(
            f"hash-vec.{e}@{SIG[e]}"
            for e in ("cubetas", "inserta", "busca")),
        nodos_main=modulos.voidc.de_signos(frag.signos()))


# 2.2.0 da salida identica a 2.1.0, incluidos casos
# densos donde el sondeo cruza bloques y envuelve.
for n, cap in ((0, 16), (1, 16), (7, 16), (8, 16),
               (9, 32), (15, 16), (31, 32), (63, 64),
               (127, 128), (1000, 1024), (1000, 2048),
               (100003, 131072), (100003, 262144)):
    salidas = []
    for version in ("2.1.0", "2.2.0"):
        signos, elegidos = modulos.compone(
            app_hash(version, n, cap))
        assert elegidos["hash-vec"]["version"] == version
        ruta = compila_signos(
            f"hash-{version}-{n}-{cap}", signos)
        salidas.append(corre([ruta]).stdout.split())
    assert salidas[0] == salidas[1], (n, cap, salidas)
    print(f"hash n={n} cap={cap}: 2.1.0 == 2.2.0 {salidas[1]}")

rutas_1m = {}
for version in ("2.1.0", "2.2.0"):
    signos, _ = modulos.compone(app_hash(version))
    rutas_1m[version] = compila_signos(
        f"hash-1m-{version}", signos)
    salida = corre([rutas_1m[version]]).stdout.split()
    assert salida == ["1000000", "452916", "999870",
                      "452916"], (version, salida)
print("hash-vec 1M exacto en 2.1.0 y 2.2.0")

tiempos = {"2.1.0": [], "2.2.0": []}
for _ in range(11):
    for version in ("2.1.0", "2.2.0"):
        t0 = time.perf_counter()
        corre([rutas_1m[version]])
        tiempos[version].append(
            (time.perf_counter() - t0) * 1000)
med = {v: statistics.median(t) for v, t in tiempos.items()}
print(f"bench hash-vec 1M: 2.1.0 {med['2.1.0']:.2f} ms "
      f"contra 2.2.0 {med['2.2.0']:.2f} ms proceso entero, "
      f"mediana intercalada de 11 "
      f"({med['2.1.0'] / med['2.2.0']:.2f}x)")

# Bench denso: rachas largas de sondeo.
rutas_denso = {}
for version in ("2.1.0", "2.2.0"):
    signos, _ = modulos.compone(app_hash(version, 100003, 131072))
    rutas_denso[version] = compila_signos(
        f"hash-denso-{version}", signos)
tiempos = {"2.1.0": [], "2.2.0": []}
for _ in range(11):
    for version in ("2.1.0", "2.2.0"):
        t0 = time.perf_counter()
        corre([rutas_denso[version]])
        tiempos[version].append(
            (time.perf_counter() - t0) * 1000)
med = {v: statistics.median(t) for v, t in tiempos.items()}
print(f"bench hash denso 100003/131072: 2.1.0 "
      f"{med['2.1.0']:.2f} ms contra 2.2.0 "
      f"{med['2.2.0']:.2f} ms proceso entero, mediana "
      f"intercalada de 11 ({med['2.1.0'] / med['2.2.0']:.2f}x)")

# Ruta tomada en esta maquina: suma-ancha imprime la
# bandera DETECTA; si es 1, las rachas largas de 2.2.0
# corrieron bloques zmm de 8, no el fallback.
signos_ancha, _ = modulos.compone(modulos.lee_app("suma-ancha"))
ruta_ancha = compila_signos("suma-ancha-bandera", signos_ancha)
salida_ancha = corre([ruta_ancha]).stdout.split()
assert salida_ancha == ["100000050000000", "1"], salida_ancha
print("DETECTA=1 en esta maquina: ruta zmm de 8 probada")

# Fallback forzado: insertar CONST r7,0 tras cada
# DETECTA del compuesto 2.2.0 denso deja la bandera en
# 0 y el mismo fragmento cae a bloques AVX2 de 4; la
# salida debe calzar con 2.1.0 y con 2.2.0 ancho.
signos22, _ = modulos.compone(app_hash("2.2.0", 100003, 131072))
nodos = [n for n in modulos.voidc.de_signos(signos22)
         if n[0] != modulos.O["HUELLA"]]
forzados = []
detectas = 0
for nodo in nodos:
    forzados.append(nodo)
    if nodo[0] == modulos.O["ANCHO"] and (nodo[2] & 31) == 16:
        forzados.append((modulos.O["CONST"], 7, 0))
        detectas += 1
assert detectas == 2, detectas
ruta_fb = compila_signos(
    "hash-2.2.0-fallback",
    modulos.voidc.a_signos(
        modulos.voidc.con_huella(forzados)))
salida_fb = corre([ruta_fb]).stdout.split()
assert salida_fb == corre([rutas_denso["2.1.0"]]).stdout.split()
assert salida_fb == corre([rutas_denso["2.2.0"]]).stdout.split()
print(f"fallback AVX2 forzado exacto: {salida_fb}")

corre([sys.executable, os.path.join(ECO, "verifica_v51.py")],
      timeout=1800)
print("regresion verifica_v51 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
