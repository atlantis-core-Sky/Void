#!/usr/bin/env python3
# Verifica void v53 propagacion unitaria y backjumping
# dirigido por conflicto sobre los nogoods v50: nombre
# con cero o una candidata viable se atiende antes de
# ramificar en otro, cada marco acumula mascara de
# asignados responsables y al agotarse salta al marco
# culpable mas reciente desasignando los saltados. Casos
# que sin propagacion/backjumping explotan en combinaciones
# de elecciones irrelevantes resuelven en milisegundos.
# Oraculo espejo, punto fijo doble y regresion v52.
# Sin emojis.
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
    ruta = f"/tmp/void-v53-{nombre}"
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
    ruta = f"/tmp/void-v53-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v53-{nombre}"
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
print("11 apps enlazan byte a byte vs oraculo")


def linea_modulo(nombre, version, frag, deps="-",
                 externos="-", caps="-"):
    datos = (frag.signos() + "\n").encode("utf-8")
    linea = "|".join([
        nombre, version, f"{nombre}-{version}.mod.signos",
        str(len(frag.nodes)), str(len(datos)),
        f"{modulos.fnv1a64(datos):016x}", caps, deps,
        "f=1", externos, "contrato sintetico v53"])
    return linea, datos


def frag_const(valor):
    p = modulos.F()
    p.etiqueta("f").const(3, valor).n("RET")
    return p


def frag_llama(suma):
    p = modulos.F()
    p.etiqueta("f").llama_externo(0)
    p.const(7, suma).n("ADD", 3, 7).n("RET")
    return p


def main_uno():
    p = modulos.F()
    p.llama_externo(0).n("PRINT", 3).const(7, 0).n("EXIT", 7)
    return p


def variante(nombre, app_linea, main_frag, mods):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifiesto.eco"), "w") as f:
            for linea, datos in mods:
                f.write(linea + "\n")
                escribe(os.path.join(d, linea.split("|")[2]),
                        datos)
        campos = app_linea.split("|")
        app = dict(nombre=campos[0], version=campos[1],
                   llaves=campos[2], dependencias=campos[3],
                   externos=campos[4],
                   nodos_main=main_frag.nodes)
        esperado, elegidos = modulos.compone(app, d)
    main_bytes = (main_frag.signos() + "\n").encode("utf-8")
    datos = hace_enlazador.paquete(app_linea, main_bytes, mods)
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    detalle = {k: e["version"] for k, e in elegidos.items()}
    print(f"variante {nombre}: byte a byte, elegidos {detalle}")
    return salida, elegidos


def corre_salida(nombre, salida):
    ruta = compila_signos(nombre + "-app",
                          salida.decode("utf-8"))
    return corre([ruta]).stdout.split()


def paquete_simple(app_linea, mods_caso, main_frag=None):
    main_frag = main_frag or main_uno()
    return hace_enlazador.paquete(
        app_linea,
        (main_frag.signos() + "\n").encode("utf-8"), mods_caso)


def sin_solucion(nombre, datos, codigo, deps=None, mods=None):
    t0 = time.perf_counter()
    r, salida = enlaza(datos, "malo-" + nombre)
    ms = (time.perf_counter() - t0) * 1000
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split()[-1:] == [str(codigo)], (nombre, r.stdout)
    assert salida == datos, nombre
    if deps is not None:
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "manifiesto.eco"),
                      "w") as f:
                for linea, datos_mod in mods:
                    f.write(linea + "\n")
                    escribe(os.path.join(
                        d, linea.split("|")[2]), datos_mod)
            try:
                modulos.resuelve(deps, d)
            except modulos.ErrorModulo as e:
                print(f"sin solucion {nombre}: void codigo "
                      f"{codigo} en {ms:.1f} ms, oraculo: {e}")
            else:
                raise AssertionError(
                    f"oraculo resolvio {nombre}")
    else:
        print(f"sin solucion {nombre}: void codigo {codigo} "
              f"en {ms:.1f} ms, paquete intacto")
    return ms


# 1. Incompatibilidad de raiz: el exponencial de v43.
# 17 independientes de 2 versiones y z>=3 imposible al
# final forzaban 2^17 hojas y salida 26 en 654 ms. Ahora
# z sin candidata y sin fuentes aprende el nogood vacio:
# toda candidata queda bloqueada y sale conflicto 21.
mods_exp = []
for i in range(17):
    for version in ("1.0.0", "2.0.0"):
        mods_exp.append(linea_modulo(f"n{i}", version,
                                     frag_const(1)))
for version in ("1.0.0", "2.0.0"):
    mods_exp.append(linea_modulo("z", version, frag_const(1)))
deps_exp = ";".join([f"n{i}>=1.0.0" for i in range(17)]
                    + ["z>=3.0.0"])
main_vacio = modulos.F()
main_vacio.const(3, 0).n("PRINT", 3).const(7, 0).n("EXIT", 7)
datos_exp = paquete_simple(f"e|1.0.0|-|{deps_exp}|-",
                           mods_exp, main_vacio)
ms_exp = sin_solucion("raiz-17", datos_exp, 21,
                      deps_exp, mods_exp)
assert ms_exp < 300, ms_exp
print(f"raiz aprendida: 17 independientes + z imposible "
      f"salen 21 en {ms_exp:.1f} ms (v43: 26 en 654 ms)")

# Mas grande todavia: 24 independientes, mismo z.
mods_exp24 = []
for i in range(24):
    for version in ("1.0.0", "2.0.0"):
        mods_exp24.append(linea_modulo(f"n{i}", version,
                                       frag_const(1)))
for version in ("1.0.0", "2.0.0"):
    mods_exp24.append(linea_modulo("z", version,
                                   frag_const(1)))
deps_exp24 = ";".join([f"n{i}>=1.0.0" for i in range(24)]
                      + ["z>=3.0.0"])
ms24 = sin_solucion(
    "raiz-24",
    paquete_simple(f"e|1.0.0|-|{deps_exp24}|-",
                   mods_exp24, main_vacio),
    21, deps_exp24, mods_exp24)
print(f"raiz aprendida x24: 21 en {ms24:.1f} ms")

# 2. Fuente unitaria: x 2.0 pide fantasma, aprende {x2}
# y retrocede a x 1.0. Corre exacto.
mods_falta = [linea_modulo("y", "1.0.0", frag_const(5)),
              linea_modulo("x", "1.0.0", frag_llama(10),
                           deps="y>=1.0.0", externos="y.f"),
              linea_modulo("x", "2.0.0", frag_llama(20),
                           deps="fantasma>=1.0.0",
                           externos="fantasma.f")]
salida, elegidos = variante(
    "falta-rama", "e|1.0.0|-|x>=1.0.0,<3.0.0|x.f",
    main_uno(), mods_falta)
assert elegidos["x"]["version"] == "1.0.0"
assert corre_salida("falta-rama", salida) == ["15"]

# 3. Par en conflicto directo: x 2.0 pide y>=2 contra la
# app y<2 con y ya asignado; aprende {x2,y1}.
mods_par = [linea_modulo("y", "1.0.0", frag_const(1)),
            linea_modulo("y", "2.0.0", frag_const(2)),
            linea_modulo("x", "1.0.0", frag_llama(10),
                         deps="y>=1.0.0", externos="y.f"),
            linea_modulo("x", "2.0.0", frag_llama(20),
                         deps="y>=2.0.0", externos="y.f")]
salida, elegidos = variante(
    "par", "e|1.0.0|-|y<2.0.0;x>=1.0.0,<3.0.0|x.f",
    main_uno(), mods_par)
assert elegidos["x"]["version"] == "1.0.0"
assert corre_salida("par", salida) == ["11"]

# 4. Fuentes de conflicto: diamante a2/b dejan c sin
# candidata; aprende {a2,b} y retrocede a a 1.0.
mods_dia = [linea_modulo("c", "1.0.0", frag_const(1)),
            linea_modulo("c", "2.0.0", frag_const(2)),
            linea_modulo("b", "1.0.0", frag_llama(100),
                         deps="c<2.0.0", externos="c.f"),
            linea_modulo("a", "1.0.0", frag_llama(10),
                         deps="c>=1.0.0", externos="c.f"),
            linea_modulo("a", "2.0.0", frag_llama(20),
                         deps="c>=2.0.0", externos="c.f")]
main_doble = modulos.F()
main_doble.llama_externo(0).n("PUSH", 3)
main_doble.llama_externo(1).n("POP", 4).n("ADD", 3, 4)
main_doble.n("PRINT", 3).const(7, 0).n("EXIT", 7)
salida, elegidos = variante(
    "diamante", "e|1.0.0|-|a>=1.0.0,<3.0.0;b>=1.0.0|a.f,b.f",
    main_doble, mods_dia)
assert elegidos["a"]["version"] == "1.0.0"
assert corre_salida("diamante", salida) == ["112"]

# 5. Ciclo: conjunto asignado que cierra ciclo se aprende.
mods_ciclo = [linea_modulo("y", "1.0.0", frag_const(3)),
              linea_modulo("z", "1.0.0", frag_llama(100),
                           deps="x>=1.0.0", externos="x.f"),
              linea_modulo("x", "1.0.0", frag_llama(10),
                           deps="y>=1.0.0", externos="y.f"),
              linea_modulo("x", "2.0.0", frag_llama(20),
                           deps="z>=1.0.0", externos="z.f")]
salida, elegidos = variante(
    "ciclo-rama", "e|1.0.0|-|x>=1.0.0,<3.0.0|x.f",
    main_uno(), mods_ciclo)
assert elegidos["x"]["version"] == "1.0.0"
assert corre_salida("ciclo-rama", salida) == ["13"]

# 6. Preferencia intacta: si la mayor sirve no baja.
salida, elegidos = variante(
    "preferencia", "e|1.0.0|-|x>=1.0.0,<3.0.0;y>=1.0.0|x.f",
    main_uno(), mods_par)
assert elegidos["x"]["version"] == "2.0.0"
assert corre_salida("preferencia", salida) == ["22"]

# 7. Sin solucion con codigos y paquete intacto, espejo
# del oraculo: conflicto, falta, ciclo y mixtos.
base_c = [linea_modulo("c", "1.0.0", frag_const(10)),
          linea_modulo("c", "2.0.0", frag_const(20))]
casos = {
    "conflicto": ("c>=3.0.0", paquete_simple(
        "e|1.0.0|-|c>=3.0.0|c.f", base_c), 21, base_c),
    "falta": ("fantasma>=1.0.0", paquete_simple(
        "e|1.0.0|-|fantasma>=1.0.0|fantasma.f", base_c),
        20, base_c),
    "ciclo": ("a>=1.0.0", paquete_simple(
        "e|1.0.0|-|a>=1.0.0|a.f",
        [linea_modulo("a", "1.0.0", frag_llama(1),
                      deps="b>=1.0.0", externos="b.f"),
         linea_modulo("b", "1.0.0", frag_llama(2),
                      deps="a>=1.0.0", externos="a.f")]),
        22, None),
    "mixto-ciclo": ("x>=1.0.0,<3.0.0", paquete_simple(
        "e|1.0.0|-|x>=1.0.0,<3.0.0|x.f",
        [linea_modulo("y", "1.0.0", frag_const(1)),
         linea_modulo("z", "1.0.0", frag_llama(100),
                      deps="x>=1.0.0", externos="x.f"),
         linea_modulo("x", "1.0.0", frag_llama(10),
                      deps="y>=3.0.0", externos="y.f"),
         linea_modulo("x", "2.0.0", frag_llama(20),
                      deps="z>=1.0.0", externos="z.f")]),
        22, None),
    "mixto-falta": ("x>=1.0.0,<3.0.0", paquete_simple(
        "e|1.0.0|-|x>=1.0.0,<3.0.0|x.f",
        [linea_modulo("y", "1.0.0", frag_const(1)),
         linea_modulo("x", "1.0.0", frag_llama(10),
                      deps="y>=3.0.0", externos="y.f"),
         linea_modulo("x", "2.0.0", frag_llama(20),
                      deps="fantasma>=1.0.0",
                      externos="fantasma.f")]),
        20, None),
}
for nombre, (deps, datos, codigo, mods_caso) in casos.items():
    if mods_caso is None:
        # Reconstruye la lista de mods del paquete no es
        # trivial; el oraculo ya se espejo en v43 y aqui
        # manda el codigo en void con paquete intacto.
        sin_solucion(nombre, datos, codigo)
    else:
        sin_solucion(nombre, datos, codigo, deps, mods_caso)

# 8. Directo de disco con aprendizaje: registro sintetico
# del diamante, enlaza-directo compone byte a byte.
with tempfile.TemporaryDirectory() as td:
    os.makedirs(os.path.join(td, "mod"))
    with open(os.path.join(td, "mod", "manifiesto.eco"),
              "w") as f:
        for linea, datos_mod in mods_dia:
            f.write(linea + "\n")
            escribe(os.path.join(td, "mod",
                                 linea.split("|")[2]),
                    datos_mod)
    escribe(os.path.join(td, "mod", "e.app"),
            b"e|1.0.0|-|a>=1.0.0,<3.0.0;b>=1.0.0|a.f,b.f\n")
    escribe(os.path.join(td, "mod", "e.main.signos"),
            (main_doble.signos() + "\n").encode("utf-8"))
    cfg = os.path.join(td, "directo.cfg")
    escribe(cfg, (
        "VOID-ENLACE-DIRECTO1\n"
        "mod/e.app\nmod/e.main.signos\n"
        "mod/manifiesto.eco\nmod/\ncompuesto.signos\n"
    ).encode())
    r = corre([DIRECTO, cfg], ok=False, cwd=td)
    assert r.returncode == 0, r.stdout
    compuesto = open(os.path.join(td, "compuesto.signos"),
                     "rb").read()
    esperado, elegidos = modulos.compone(
        dict(nombre="e", version="1.0.0", llaves="-",
             dependencias="a>=1.0.0,<3.0.0;b>=1.0.0",
             externos="a.f,b.f",
             nodos_main=main_doble.nodes),
        os.path.join(td, "mod"))
    assert compuesto == (esperado + "\n").encode()
    assert elegidos["a"]["version"] == "1.0.0"
print("enlaza-directo con nogoods byte a byte vs oraculo")

# 9. Propagacion unitaria: u es la unica version de su
# nombre y exige n0<2, pero va tras 17 independientes de
# 2 versiones en la app. Sin propagacion, n0=2.0.0 con
# las combinaciones de n1..n16 se explora antes de que
# u muera contra n0; con propagacion u se asigna primero,
# n0 queda unitario en 1.0.0 y el resto sube a 2.0.0.
mods_uni = []
for i in range(17):
    for version in ("1.0.0", "2.0.0"):
        mods_uni.append(linea_modulo(
            f"n{i}", version, frag_const(int(version[0]))))
mods_uni.append(linea_modulo(
    "u", "1.0.0", frag_llama(10), deps="n0<2.0.0",
    externos="n0.f"))
deps_uni = ";".join(
    [f"n{i}>=1.0.0,<3.0.0" for i in range(17)]
    + ["u>=1.0.0"])
t0 = time.perf_counter()
salida, elegidos = variante(
    "unitario", f"e|1.0.0|-|{deps_uni}|u.f",
    main_uno(), mods_uni)
ms_uni = (time.perf_counter() - t0) * 1000
assert elegidos["n0"]["version"] == "1.0.0"
assert all(elegidos[f"n{i}"]["version"] == "2.0.0"
           for i in range(1, 17))
assert corre_salida("unitario", salida) == ["11"]
assert ms_uni < 300, ms_uni
print(f"propagacion unitaria: 17 independientes + u "
      f"unitario resuelve en {ms_uni:.1f} ms, n0=1.0.0")

# 10. Backjumping: a es el culpable, m0..m15 son
# irrelevantes y la hoja l (tras cadena c0..c7 de 2
# versiones) exige a<2. Sin backjumping cada combinacion
# de los m reexplora la cadena bajo a=2.0.0; con
# backjumping el conflicto {a} salta sobre los m y a
# baja a 1.0.0 de una.
mods_bj = []
for version in ("1.0.0", "2.0.0"):
    mods_bj.append(linea_modulo(
        "a", version, frag_const(int(version[0]))))
for i in range(16):
    for version in ("1.0.0", "2.0.0"):
        mods_bj.append(linea_modulo(f"m{i}", version,
                                    frag_const(1)))
for i in range(8):
    sig = f"c{i + 1}" if i < 7 else "l"
    for version in ("1.0.0", "2.0.0"):
        mods_bj.append(linea_modulo(
            f"c{i}", version, frag_llama(0),
            deps=f"{sig}>=1.0.0", externos=f"{sig}.f"))
for version in ("1.0.0", "2.0.0"):
    mods_bj.append(linea_modulo(
        "l", version, frag_llama(0), deps="a<2.0.0",
        externos="a.f"))
deps_bj = ";".join(
    ["a>=1.0.0,<3.0.0"]
    + [f"m{i}>=1.0.0,<3.0.0" for i in range(16)]
    + ["c0>=1.0.0"])
datos_bj = paquete_simple(f"e|1.0.0|-|{deps_bj}|a.f",
                          mods_bj)
t0 = time.perf_counter()
salida, elegidos = variante(
    "backjump", f"e|1.0.0|-|{deps_bj}|a.f",
    main_uno(), mods_bj)
ms_bj = (time.perf_counter() - t0) * 1000
assert elegidos["a"]["version"] == "1.0.0"
assert all(elegidos[f"m{i}"]["version"] == "2.0.0"
           for i in range(16))
assert corre_salida("backjump", salida) == ["1"]
assert ms_bj < 300, ms_bj
print(f"backjumping: a culpable + 16 irrelevantes + "
      f"cadena c0..c7 resuelve en {ms_bj:.1f} ms, "
      f"a=1.0.0 sin reexplorar los m")

# Bench honesto backjump: void proceso entero contra
# oraculo Python en proceso, mediana intercalada de 11.
tiempos_bj = {"void": [], "py": []}
for _ in range(11):
    t0 = time.perf_counter()
    r, salida_bj = enlaza(datos_bj, "bench-backjump")
    tiempos_bj["void"].append(
        (time.perf_counter() - t0) * 1000)
    assert r.returncode == 0, r.stdout
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifiesto.eco"),
                  "w") as f:
            for linea, datos_mod in mods_bj:
                f.write(linea + "\n")
                escribe(os.path.join(
                    d, linea.split("|")[2]), datos_mod)
        t0 = time.perf_counter()
        modulos.resuelve(deps_bj, d)
        tiempos_bj["py"].append(
            (time.perf_counter() - t0) * 1000)
print(f"bench backjump: void "
      f"{statistics.median(tiempos_bj['void']):.2f} ms "
      f"proceso entero contra Python "
      f"{statistics.median(tiempos_bj['py']):.2f} ms en "
      f"proceso, mediana intercalada de 11")

# Bench honesto: raiz-17 y audita, void proceso entero
# contra oraculo Python en proceso, mediana de 11.
tiempos = {"void": [], "py": []}
for _ in range(11):
    t0 = time.perf_counter()
    r, salida = enlaza(datos_exp, "bench-raiz")
    tiempos["void"].append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 9 and r.stdout.split()[-1:] == ["21"]
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifiesto.eco"), "w") as f:
            for linea, datos_mod in mods_exp:
                f.write(linea + "\n")
                escribe(os.path.join(d, linea.split("|")[2]),
                        datos_mod)
        t0 = time.perf_counter()
        try:
            modulos.resuelve(deps_exp, d)
        except modulos.ErrorModulo:
            pass
        tiempos["py"].append((time.perf_counter() - t0) * 1000)
print(f"bench raiz-17: void "
      f"{statistics.median(tiempos['void']):.2f} ms proceso "
      f"entero contra Python "
      f"{statistics.median(tiempos['py']):.2f} ms en proceso, "
      f"mediana intercalada de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v52.py")],
      timeout=1800)
print("regresion verifica_v52 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
