#!/usr/bin/env python3
# Verifica void v58 derivacion de incompatibilidades con
# rangos tipo PubGrub: par en conflicto directo aprende
# {fuente en rango que impone el requisito, destino en
# rango que lo viola} y dependencia ausente aprende el
# rango de versiones fuente que la piden. Una candidata
# que complete una incompatibilidad de rangos ni se
# prueba. Oraculo espejo, punto fijo doble, directo de
# disco y regresion v57. Sin emojis.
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
    ruta = f"/tmp/void-v58-{nombre}"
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
    ruta = f"/tmp/void-v58-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v58-{nombre}"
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
        "f=1", externos, "contrato sintetico v58"])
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


def sin_solucion(nombre, datos, codigo, deps, mods):
    t0 = time.perf_counter()
    r, salida = enlaza(datos, "malo-" + nombre)
    ms = (time.perf_counter() - t0) * 1000
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split()[-1:] == [str(codigo)], \
        (nombre, r.stdout)
    assert salida == datos, nombre
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifiesto.eco"), "w") as f:
            for linea, datos_mod in mods:
                f.write(linea + "\n")
                escribe(os.path.join(d, linea.split("|")[2]),
                        datos_mod)
        try:
            modulos.resuelve(deps, d)
        except modulos.ErrorModulo as e:
            print(f"sin solucion {nombre}: void codigo "
                  f"{codigo} en {ms:.1f} ms, oraculo: {e}")
        else:
            raise AssertionError(f"oraculo resolvio {nombre}")
    return ms


# 1. Par con rango: x 2.0.0..9.0.0 piden y>=2.0.0 y la
# app fija y<2.0.0. El primer choque deriva
# {x en [2,9] imponiendo y>=2, y<2} y las demas
# versiones malas ni se prueban; x 1.0.0 resuelve.
mods_par = [linea_modulo("y", "1.0.0", frag_const(1)),
            linea_modulo("y", "2.0.0", frag_const(2)),
            linea_modulo("x", "1.0.0", frag_llama(10),
                         deps="y>=1.0.0", externos="y.f")]
for i in range(2, 10):
    mods_par.append(linea_modulo(
        "x", f"{i}.0.0", frag_llama(i * 10),
        deps="y>=2.0.0", externos="y.f"))
salida, elegidos = variante(
    "par-rango", "e|1.0.0|-|y<2.0.0;x>=1.0.0|x.f",
    main_uno(), mods_par)
assert elegidos["x"]["version"] == "1.0.0"
assert corre_salida("par-rango", salida) == ["11"]

# 2. Hueco sano: x 3.0.0 esta dentro de [2,4] pero no
# impone y>=2.0.0; el predicado del termino lo deja
# pasar y se elige, no se bloquea por rango ciego.
mods_hueco = [linea_modulo("y", "1.0.0", frag_const(1)),
              linea_modulo("y", "2.0.0", frag_const(2)),
              linea_modulo("x", "1.0.0", frag_llama(10),
                           deps="y>=1.0.0", externos="y.f"),
              linea_modulo("x", "2.0.0", frag_llama(20),
                           deps="y>=2.0.0", externos="y.f"),
              linea_modulo("x", "3.0.0", frag_llama(30),
                           deps="y>=1.0.0", externos="y.f"),
              linea_modulo("x", "4.0.0", frag_llama(40),
                           deps="y>=2.0.0", externos="y.f")]
salida, elegidos = variante(
    "hueco", "e|1.0.0|-|y<2.0.0;x>=1.0.0|x.f",
    main_uno(), mods_hueco)
assert elegidos["x"]["version"] == "3.0.0"
assert corre_salida("hueco", salida) == ["31"]

# 3. Ausente con rango: x 2.0.0..9.0.0 piden fantasma;
# el primer choque aprende el rango fuente completo.
mods_falta = [linea_modulo("y", "1.0.0", frag_const(5)),
              linea_modulo("x", "1.0.0", frag_llama(10),
                           deps="y>=1.0.0", externos="y.f")]
for i in range(2, 10):
    mods_falta.append(linea_modulo(
        "x", f"{i}.0.0", frag_llama(i * 10),
        deps="fantasma>=1.0.0", externos="fantasma.f"))
salida, elegidos = variante(
    "falta-rango", "e|1.0.0|-|x>=1.0.0|x.f",
    main_uno(), mods_falta)
assert elegidos["x"]["version"] == "1.0.0"
assert corre_salida("falta-rango", salida) == ["15"]

# 4. Operadores: <=, > y < derivan su rango violador.
for nombre, req, app_y, esperado in (
        ("le", "y<=1.0.0", "y>=2.0.0", "12"),
        ("gt", "y>1.0.0", "y<=1.0.0", "11"),
        ("lt", "y<2.0.0", "y>=2.0.0", "12")):
    mods_op = [linea_modulo("y", "1.0.0", frag_const(1)),
               linea_modulo("y", "2.0.0", frag_const(2)),
               linea_modulo("x", "1.0.0", frag_llama(10),
                            deps="y>=1.0.0", externos="y.f")]
    for i in range(2, 6):
        mods_op.append(linea_modulo(
            "x", f"{i}.0.0", frag_llama(i * 10),
            deps=req, externos="y.f"))
    salida, elegidos = variante(
        nombre, f"e|1.0.0|-|{app_y};x>=1.0.0|x.f",
        main_uno(), mods_op)
    assert elegidos["x"]["version"] == "1.0.0"
    assert corre_salida(nombre, salida) == [esperado]

# 5. == no es rango contiguo: queda el nogood exacto y
# aun asi resuelve bajando a x 1.0.0.
mods_eq = [linea_modulo("y", "1.0.0", frag_const(1)),
           linea_modulo("y", "2.0.0", frag_const(2)),
           linea_modulo("x", "1.0.0", frag_llama(10),
                        deps="y>=1.0.0", externos="y.f"),
           linea_modulo("x", "2.0.0", frag_llama(20),
                        deps="y==2.0.0", externos="y.f")]
salida, elegidos = variante(
    "eq", "e|1.0.0|-|y<2.0.0;x>=1.0.0|x.f",
    main_uno(), mods_eq)
assert elegidos["x"]["version"] == "1.0.0"
assert corre_salida("eq", salida) == ["11"]

# 6. Sin solucion con rangos: solo versiones malas.
mods_malos = [linea_modulo("y", "1.0.0", frag_const(1)),
              linea_modulo("y", "2.0.0", frag_const(2))]
for i in range(2, 10):
    mods_malos.append(linea_modulo(
        "x", f"{i}.0.0", frag_llama(i * 10),
        deps="y>=2.0.0", externos="y.f"))
sin_solucion(
    "par-rango", paquete_simple(
        "e|1.0.0|-|y<2.0.0;x>=2.0.0|x.f", mods_malos),
    21, "y<2.0.0;x>=2.0.0", mods_malos)
mods_malos_falta = []
for i in range(2, 10):
    mods_malos_falta.append(linea_modulo(
        "x", f"{i}.0.0", frag_llama(i * 10),
        deps="fantasma>=1.0.0", externos="fantasma.f"))
sin_solucion(
    "falta-rango", paquete_simple(
        "e|1.0.0|-|x>=2.0.0|x.f", mods_malos_falta),
    20, "x>=2.0.0", mods_malos_falta)

# 7. Directo de disco con rangos: registro sintetico del
# par, enlaza-directo compone byte a byte.
with tempfile.TemporaryDirectory() as td:
    os.makedirs(os.path.join(td, "mod"))
    with open(os.path.join(td, "mod", "manifiesto.eco"),
              "w") as f:
        for linea, datos_mod in mods_par:
            f.write(linea + "\n")
            escribe(os.path.join(td, "mod",
                                 linea.split("|")[2]),
                    datos_mod)
    escribe(os.path.join(td, "mod", "e.app"),
            b"e|1.0.0|-|y<2.0.0;x>=1.0.0|x.f\n")
    escribe(os.path.join(td, "mod", "e.main.signos"),
            (main_uno().signos() + "\n").encode("utf-8"))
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
             dependencias="y<2.0.0;x>=1.0.0",
             externos="x.f", nodos_main=main_uno().nodes),
        os.path.join(td, "mod"))
    assert compuesto == (esperado + "\n").encode()
    assert elegidos["x"]["version"] == "1.0.0"
print("enlaza-directo con rangos byte a byte vs oraculo")

# 8. Bench honesto: 12 nombres, cada uno con versiones
# 2..8 malas contra y<2 y 1.0.0 buena. Void proceso
# entero contra oraculo Python en proceso, mediana
# intercalada de 11. El golpe es derivar el rango una
# vez por nombre, no velocidad contra C.
mods_bench = [linea_modulo("y", "1.0.0", frag_const(1)),
              linea_modulo("y", "2.0.0", frag_const(2))]
for n in range(12):
    mods_bench.append(linea_modulo(
        f"n{n}", "1.0.0", frag_llama(0),
        deps="y>=1.0.0", externos="y.f"))
    for i in range(2, 9):
        mods_bench.append(linea_modulo(
            f"n{n}", f"{i}.0.0", frag_llama(0),
            deps="y>=2.0.0", externos="y.f"))
deps_bench = "y<2.0.0;" + ";".join(
    f"n{n}>=1.0.0" for n in range(12))
main_vacio = modulos.F()
main_vacio.const(3, 0).n("PRINT", 3).const(7, 0).n("EXIT", 7)
datos_bench = paquete_simple(
    f"e|1.0.0|-|{deps_bench}|-", mods_bench, main_vacio)
tiempos = {"void": [], "py": []}
for _ in range(11):
    t0 = time.perf_counter()
    r, salida_bench = enlaza(datos_bench, "bench-rangos")
    tiempos["void"].append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0, r.stdout
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifiesto.eco"), "w") as f:
            for linea, datos_mod in mods_bench:
                f.write(linea + "\n")
                escribe(os.path.join(d, linea.split("|")[2]),
                        datos_mod)
        t0 = time.perf_counter()
        elegidos_bench = modulos.resuelve(deps_bench, d)
        tiempos["py"].append((time.perf_counter() - t0) * 1000)
assert all(elegidos_bench[f"n{n}"]["version"] == "1.0.0"
           for n in range(12))
print(f"bench rangos 12 nombres x 7 malas: void "
      f"{statistics.median(tiempos['void']):.2f} ms proceso "
      f"entero contra Python "
      f"{statistics.median(tiempos['py']):.2f} ms en proceso, "
      f"mediana intercalada de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v57.py")],
      timeout=1800)
print("regresion verifica_v57 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
