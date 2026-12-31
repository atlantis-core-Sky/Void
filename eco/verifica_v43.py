#!/usr/bin/env python3
# Verifica void v43 resolucion con backtracking: el
# enlazador en signos ya no es voraz. Primer nombre sin
# asignar en orden de descubrimiento, candidatas de mayor
# a menor; conflicto, falta o ciclo en una rama retrocede
# a la eleccion mas reciente con snapshot de nombres y
# requisitos. Presupuesto duro de 100000 candidatas
# (codigo 26) contra la explosion combinatoria. Byte a
# byte contra el oraculo Python, punto fijo doble y
# regresion v42. Sin emojis.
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
    ruta = f"/tmp/void-v43-{nombre}"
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
    ruta = f"/tmp/void-v43-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v43-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


# Las 11 apps reales siguen enlazando byte a byte: el
# backtracking no cambia la eleccion cuando la mayor
# version ya sirve.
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
        "f=1", externos, "contrato sintetico v43"])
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
    """Compara void vs oraculo compone() en temp dir y
    devuelve (salida_signos, elegidos)."""
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifiesto.eco"), "w") as f:
            for linea, datos in mods:
                f.write(linea + "\n")
                # Duplicados nombre-version: el oraculo lee
                # el archivo por nombre, asi que el ultimo
                # gana en disco; el paquete lleva ambos.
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


# 1. El caso que el voraz rechazaba: x 2.0 arrastra y>=2,
# la app pide y<2; retrocede a x 1.0.0 + y 1.0.0.
mods = [linea_modulo("y", "1.0.0", frag_const(1)),
        linea_modulo("y", "2.0.0", frag_const(2)),
        linea_modulo("x", "1.0.0", frag_llama(10),
                     deps="y>=1.0.0", externos="y.f"),
        linea_modulo("x", "2.0.0", frag_llama(20),
                     deps="y>=2.0.0", externos="y.f")]
salida, elegidos = variante(
    "voraz", "e|1.0.0|-|x>=1.0.0,<3.0.0;y<2.0.0|x.f",
    main_uno(), mods)
assert elegidos["x"]["version"] == "1.0.0"
assert elegidos["y"]["version"] == "1.0.0"
assert corre_salida("voraz", salida) == ["11"]
print("voraz corre exacto: 11")

# 2. Preferencia: si la mayor sirve, no baja de mas.
salida, elegidos = variante(
    "preferencia", "e|1.0.0|-|x>=1.0.0,<3.0.0;y>=1.0.0|x.f",
    main_uno(), mods)
assert elegidos["x"]["version"] == "2.0.0"
assert elegidos["y"]["version"] == "2.0.0"
assert corre_salida("preferencia", salida) == ["22"]
print("preferencia corre exacto: 22 (x 2.0.0 + y 2.0.0)")

# 3. Falta en una rama: x 2.0 pide fantasma, x 1.0 sirve.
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
assert "fantasma" not in elegidos
assert corre_salida("falta-rama", salida) == ["15"]
print("falta-rama corre exacto: 15")

# 4. Ciclo en una rama: x 2.0 -> z -> x cierra ciclo;
# x 1.0 -> y sirve.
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
assert "z" not in elegidos
assert corre_salida("ciclo-rama", salida) == ["13"]
print("ciclo-rama corre exacto: 13")

# 5. Diamante con retroceso: a 2.0 pide c>=2, b pide c<2;
# c no tiene candidata y el retroceso llega hasta a.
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
assert elegidos["c"]["version"] == "1.0.0"
assert corre_salida("diamante", salida) == [str(11 + 101)]
print("diamante corre exacto: 112")

# 6. Profundo: cadena a0..a23, cada uno 2.0/1.0; el
# ultimo 2.0 pide y>=2 contra la app y<2. Solo voltea
# el ultimo; los 23 padres quedan en 2.0.0.
N = 24
mods_prof = [linea_modulo("y", "1.0.0", frag_const(1)),
             linea_modulo("y", "2.0.0", frag_const(2))]
for i in range(N):
    for version, suma in (("1.0.0", 10), ("2.0.0", 20)):
        if i < N - 1:
            deps = f"a{i + 1}>=1.0.0,<3.0.0"
            externos = f"a{i + 1}.f"
            frag = frag_llama(1)
        else:
            deps = "y>=2.0.0" if version == "2.0.0" \
                else "y>=1.0.0"
            externos = "y.f"
            frag = frag_llama(suma)
        mods_prof.append(linea_modulo(
            f"a{i}", version, frag, deps=deps,
            externos=externos))
app_prof = "e|1.0.0|-|a0>=1.0.0,<3.0.0;y<2.0.0|a0.f"
salida, elegidos = variante("profundo", app_prof,
                            main_uno(), mods_prof)
for i in range(N - 1):
    assert elegidos[f"a{i}"]["version"] == "2.0.0", i
assert elegidos[f"a{N - 1}"]["version"] == "1.0.0"
assert elegidos["y"]["version"] == "1.0.0"
esperado_prof = 1 + 10 + (N - 1)
assert corre_salida("profundo", salida) == [str(esperado_prof)]
print(f"profundo corre exacto: {esperado_prof} "
      f"(cadena {N}, solo voltea el ultimo)")

# 7. Empate de version: dos m 1.0.0, el primero pide
# fantasma; el segundo, en orden del paquete, sirve.
mods_empate = [
    linea_modulo("m", "1.0.0", frag_llama(100),
                 deps="fantasma>=1.0.0",
                 externos="fantasma.f"),
    linea_modulo("m", "1.0.0", frag_const(7))]
# El oraculo lee fragmentos por archivo: con duplicados
# el ultimo gana en disco, asi que aqui se compara solo
# contra el recibo de versiones y la corrida en void.
datos = hace_enlazador.paquete(
    "e|1.0.0|-|m>=1.0.0|m.f",
    (main_uno().signos() + "\n").encode("utf-8"), mods_empate)
r, salida = enlaza(datos, "empate")
assert r.returncode == 0, r.stdout
assert r.stdout.split()[:4] == ["1", "1", "0", "0"], r.stdout
assert corre_salida("empate", salida) == ["7"]
print("empate corre exacto: 7 (segundo m 1.0.0)")

# 8. Directo de disco con backtracking: registro sintetico
# en temp dir, enlaza-directo compone el caso voraz.
with tempfile.TemporaryDirectory() as td:
    os.makedirs(os.path.join(td, "mod"))
    with open(os.path.join(td, "mod", "manifiesto.eco"),
              "w") as f:
        for linea, datos_mod in mods:
            f.write(linea + "\n")
            escribe(os.path.join(td, "mod",
                                 linea.split("|")[2]),
                    datos_mod)
    escribe(os.path.join(td, "mod", "e.app"),
            b"e|1.0.0|-|x>=1.0.0,<3.0.0;y<2.0.0|x.f\n")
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
             dependencias="x>=1.0.0,<3.0.0;y<2.0.0",
             externos="x.f", nodos_main=main_uno().nodes),
        os.path.join(td, "mod"))
    assert compuesto == (esperado + "\n").encode()
    assert elegidos["x"]["version"] == "1.0.0"
print("enlaza-directo backtracking byte a byte vs oraculo")


# Sin solucion: exit 9, codigo y paquete intacto.
def paquete_simple(app_linea, mods_caso):
    return hace_enlazador.paquete(
        app_linea,
        (main_uno().signos() + "\n").encode("utf-8"), mods_caso)


base_c = [linea_modulo("c", "1.0.0", frag_const(10)),
          linea_modulo("c", "2.0.0", frag_const(20))]
casos = {
    "conflicto": (paquete_simple(
        "e|1.0.0|-|c>=3.0.0|c.f", base_c), 21),
    "falta": (paquete_simple(
        "e|1.0.0|-|fantasma>=1.0.0|fantasma.f", base_c), 20),
    "ciclo": (paquete_simple(
        "e|1.0.0|-|a>=1.0.0|a.f",
        [linea_modulo("a", "1.0.0", frag_llama(1),
                      deps="b>=1.0.0", externos="b.f"),
         linea_modulo("b", "1.0.0", frag_llama(2),
                      deps="a>=1.0.0", externos="a.f")]), 22),
    # Mixto: una rama cierra ciclo y la otra conflicto;
    # manda ciclo (22) en void y en el oraculo.
    "mixto-ciclo": (paquete_simple(
        "e|1.0.0|-|x>=1.0.0,<3.0.0|x.f",
        [linea_modulo("y", "1.0.0", frag_const(1)),
         linea_modulo("z", "1.0.0", frag_llama(100),
                      deps="x>=1.0.0", externos="x.f"),
         linea_modulo("x", "1.0.0", frag_llama(10),
                      deps="y>=3.0.0", externos="y.f"),
         linea_modulo("x", "2.0.0", frag_llama(20),
                      deps="z>=1.0.0", externos="z.f")]), 22),
    # Mixto: falta en una rama y conflicto en la otra;
    # manda falta (20).
    "mixto-falta": (paquete_simple(
        "e|1.0.0|-|x>=1.0.0,<3.0.0|x.f",
        [linea_modulo("y", "1.0.0", frag_const(1)),
         linea_modulo("x", "1.0.0", frag_llama(10),
                      deps="y>=3.0.0", externos="y.f"),
         linea_modulo("x", "2.0.0", frag_llama(20),
                      deps="fantasma>=1.0.0",
                      externos="fantasma.f")]), 20),
}
for nombre, (datos, codigo) in casos.items():
    r, salida = enlaza(datos, "malo-" + nombre)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split()[-1:] == [str(codigo)], (nombre, r.stdout)
    assert salida == datos, nombre
print(f"sin solucion exit 9 paquete intacto: {len(casos)} casos "
      f"({', '.join(casos)})")

# Presupuesto v43 / raiz v50: 17 nombres independientes
# de 2 versiones y un z imposible al final forzaban 2^17
# hojas y salida 26. Desde v50 el nogood de raiz lo
# resuelve como conflicto 21 sin explotar; el presupuesto
# de 100000 candidatas sigue como red de seguridad.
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
datos_exp = hace_enlazador.paquete(
    f"e|1.0.0|-|{deps_exp}|-",
    (main_vacio.signos() + "\n").encode("utf-8"), mods_exp)
t0 = time.perf_counter()
r, salida = enlaza(datos_exp, "presupuesto")
ms_exp = (time.perf_counter() - t0) * 1000
assert r.returncode == 9 and r.stdout.split()[-1:] == ["21"], r.stdout
assert salida == datos_exp
with tempfile.TemporaryDirectory() as d:
    with open(os.path.join(d, "manifiesto.eco"), "w") as f:
        for linea, datos_mod in mods_exp:
            f.write(linea + "\n")
            escribe(os.path.join(d, linea.split("|")[2]),
                    datos_mod)
    try:
        modulos.resuelve(deps_exp, d)
    except modulos.ErrorModulo as e:
        assert "conflicto" in str(e), e
    else:
        raise AssertionError("oraculo no dio conflicto")
print(f"raiz v50 sobre presupuesto v43: void sale 21 en "
      f"{ms_exp:.0f} ms, paquete intacto, oraculo conflicto igual")

# Bench honesto: enlazar el profundo (con retroceso) y
# audita (sin retroceso) en void proceso entero contra
# componer en el oraculo Python en proceso.
datos_prof = hace_enlazador.paquete(
    app_prof, (main_uno().signos() + "\n").encode("utf-8"),
    mods_prof)
with tempfile.TemporaryDirectory() as d:
    with open(os.path.join(d, "manifiesto.eco"), "w") as f:
        for linea, datos_mod in mods_prof:
            f.write(linea + "\n")
            escribe(os.path.join(d, linea.split("|")[2]),
                    datos_mod)
    app_dict = dict(
        nombre="e", version="1.0.0", llaves="-",
        dependencias="a0>=1.0.0,<3.0.0;y<2.0.0",
        externos="a0.f", nodos_main=main_uno().nodes)
    for etiqueta, datos_bench, compone_py in (
            ("profundo", datos_prof,
             lambda: modulos.compone(app_dict, d)),
            ("audita",
             hace_enlazador.paquete_desde_disco("audita"),
             lambda: modulos.compone(
                 modulos.lee_app("audita")))):
        tiempos_void, tiempos_py = [], []
        for _ in range(15):
            t0 = time.perf_counter()
            r, salida = enlaza(datos_bench, "bench-" + etiqueta)
            tiempos_void.append(
                (time.perf_counter() - t0) * 1000)
            assert r.returncode == 0
            t0 = time.perf_counter()
            compone_py()
            tiempos_py.append(
                (time.perf_counter() - t0) * 1000)
        med_void = statistics.median(tiempos_void)
        med_py = statistics.median(tiempos_py)
        print(f"bench {etiqueta}: void {med_void:.2f} ms "
              f"proceso entero contra Python {med_py:.2f} ms "
              f"en proceso, mediana intercalada de 15")

corre([sys.executable, os.path.join(ECO, "verifica_v42.py")], timeout=1800)
print("regresion verifica_v42 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
