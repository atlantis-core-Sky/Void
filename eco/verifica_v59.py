#!/usr/bin/env python3
# Verifica void v59 rangos pa fuentes multiples: cuando varias
# fuentes asignadas dejan un nombre sin candidata, el
# enlazador en signos aprende un termino de rango por
# requisito fuente distinto; mas de 8 terminos no se
# aprende, nunca un subconjunto. Oraculo espejo, punto
# fijo doble, directo de disco y regresion v58. Sin
# emojis.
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
    ruta = f"/tmp/void-v59-{nombre}"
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
    ruta = f"/tmp/void-v59-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v59-{nombre}"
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
        "f=1", externos, "contrato sintetico v59"])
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


# 1. Fuentes multiples: a 2..9 impone y>=2 y b 2..9
# impone y<=1; juntas dejan y sin candidata. El primer
# choque deriva {a en [2,9] imponiendo y>=2, b en [2,9]
# imponiendo y<=1} y las demas b malas ni se prueban.
def mods_multi(a_malas=range(2, 10), b_malas=range(2, 10),
               a_buena=True, b_buena=True):
    mods = [linea_modulo("y", "1.0.0", frag_const(1)),
            linea_modulo("y", "2.0.0", frag_const(2)),
            linea_modulo("y", "3.0.0", frag_const(3))]
    if a_buena:
        mods.append(linea_modulo(
            "a", "1.0.0", frag_llama(10), deps="y>=1.0.0",
            externos="y.f"))
    for i in a_malas:
        mods.append(linea_modulo(
            "a", f"{i}.0.0", frag_llama(i * 10),
            deps="y>=2.0.0", externos="y.f"))
    if b_buena:
        mods.append(linea_modulo(
            "b", "1.0.0", frag_llama(0), deps="y>=1.0.0",
            externos="y.f"))
    for i in b_malas:
        mods.append(linea_modulo(
            "b", f"{i}.0.0", frag_llama(0),
            deps="y<=1.0.0", externos="y.f"))
    return mods


mods1 = mods_multi()
salida, elegidos = variante(
    "multi", "e|1.0.0|-|a>=1.0.0;b>=1.0.0|a.f",
    main_uno(), mods1)
assert elegidos["a"]["version"] == "9.0.0"
assert elegidos["b"]["version"] == "1.0.0"
assert elegidos["y"]["version"] == "3.0.0"
assert corre_salida("multi", salida) == ["93"]

# 2. Hueco sano en una fuente: a 3.0.0 esta dentro del
# rango [2,4] pero impone y>=1, no y>=2. b no tiene
# version buena; tras aprender el rango multiple, b
# malas se bloquean, a retrocede al hueco y resuelve.
mods2 = [linea_modulo("y", "1.0.0", frag_const(1)),
         linea_modulo("y", "2.0.0", frag_const(2)),
         linea_modulo("a", "1.0.0", frag_llama(10),
                      deps="y>=1.0.0", externos="y.f"),
         linea_modulo("a", "2.0.0", frag_llama(20),
                      deps="y>=2.0.0", externos="y.f"),
         linea_modulo("a", "3.0.0", frag_llama(30),
                      deps="y>=1.0.0", externos="y.f"),
         linea_modulo("a", "4.0.0", frag_llama(40),
                      deps="y>=2.0.0", externos="y.f")]
for i in range(2, 5):
    mods2.append(linea_modulo(
        "b", f"{i}.0.0", frag_llama(0), deps="y<=1.0.0",
        externos="y.f"))
salida, elegidos = variante(
    "multi-hueco", "e|1.0.0|-|a>=1.0.0;b>=2.0.0|a.f",
    main_uno(), mods2)
assert elegidos["a"]["version"] == "3.0.0"
assert elegidos["b"]["version"] == "4.0.0"
assert elegidos["y"]["version"] == "1.0.0"
assert corre_salida("multi-hueco", salida) == ["31"]

# 3. App + una fuente: la app fija y<=1 y a 2..9 impone
# y>=2, pero y nunca se asigna antes del choque. Se
# aprende el termino unico de rango de a y las demas
# versiones malas quedan bloqueadas como candidatas.
mods3 = mods_multi(b_malas=range(0), b_buena=False)
salida, elegidos = variante(
    "app-fuente", "e|1.0.0|-|a>=1.0.0;y<=1.0.0|a.f",
    main_uno(), mods3)
assert elegidos["a"]["version"] == "1.0.0"
assert elegidos["y"]["version"] == "1.0.0"
assert corre_salida("app-fuente", salida) == ["11"]

# 4. Dos requisitos de la misma fuente: a impone
# y>=2 y y<=2, b impone y<=1. Tres terminos, dos del
# mismo nombre fuente, y la candidata a casa ambos.
mods4 = [linea_modulo("y", "1.0.0", frag_const(1)),
         linea_modulo("y", "2.0.0", frag_const(2)),
         linea_modulo("y", "3.0.0", frag_const(3)),
         linea_modulo("a", "1.0.0", frag_llama(10),
                      deps="y>=1.0.0", externos="y.f")]
for i in range(2, 5):
    mods4.append(linea_modulo(
        "a", f"{i}.0.0", frag_llama(i * 10),
        deps="y>=2.0.0;y<=2.0.0", externos="y.f"))
mods4.append(linea_modulo(
    "b", "1.0.0", frag_llama(0), deps="y>=1.0.0",
    externos="y.f"))
for i in range(2, 5):
    mods4.append(linea_modulo(
        "b", f"{i}.0.0", frag_llama(0), deps="y<=1.0.0",
        externos="y.f"))
salida, elegidos = variante(
    "dos-req", "e|1.0.0|-|a>=1.0.0;b>=1.0.0|a.f",
    main_uno(), mods4)
assert elegidos["a"]["version"] == "4.0.0"
assert elegidos["b"]["version"] == "1.0.0"
assert elegidos["y"]["version"] == "2.0.0"
assert corre_salida("dos-req", salida) == ["42"]

# 5. Requisito duplicado de la misma fuente cuenta una
# sola vez como termino.
mods5 = [linea_modulo("y", "1.0.0", frag_const(1)),
         linea_modulo("y", "2.0.0", frag_const(2)),
         linea_modulo("y", "3.0.0", frag_const(3)),
         linea_modulo("a", "1.0.0", frag_llama(10),
                      deps="y>=1.0.0", externos="y.f")]
for i in range(2, 5):
    mods5.append(linea_modulo(
        "a", f"{i}.0.0", frag_llama(i * 10),
        deps="y>=2.0.0;y>=2.0.0", externos="y.f"))
mods5.append(linea_modulo(
    "b", "1.0.0", frag_llama(0), deps="y>=1.0.0",
    externos="y.f"))
for i in range(2, 5):
    mods5.append(linea_modulo(
        "b", f"{i}.0.0", frag_llama(0), deps="y<=1.0.0",
        externos="y.f"))
salida, elegidos = variante(
    "duplicado", "e|1.0.0|-|a>=1.0.0;b>=1.0.0|a.f",
    main_uno(), mods5)
assert elegidos["a"]["version"] == "4.0.0"
assert elegidos["b"]["version"] == "1.0.0"
assert corre_salida("duplicado", salida) == ["43"]

# 6. Nueve fuentes: 9 terminos no caben y no se aprende
# ningun subconjunto. Si se aprendieran solo las ocho
# primeras (todas y>=2, subconjunto sano con y=3), esa
# combinacion buena quedaria bloqueada y los elegidos
# cambiarian. Resuelve a8 buena y las demas malas.
mods6 = [linea_modulo("y", "1.0.0", frag_const(1)),
         linea_modulo("y", "2.0.0", frag_const(2)),
         linea_modulo("y", "3.0.0", frag_const(3))]
for n in range(9):
    mods6.append(linea_modulo(
        f"a{n}", "1.0.0", frag_llama(10 if n == 0 else 0),
        deps="y>=1.0.0", externos="y.f"))
    mods6.append(linea_modulo(
        f"a{n}", "2.0.0", frag_llama(20 if n == 0 else 0),
        deps="y<=1.0.0" if n == 8 else "y>=2.0.0",
        externos="y.f"))
deps6 = ";".join(f"a{n}>=1.0.0" for n in range(9))
salida, elegidos = variante(
    "nueve", f"e|1.0.0|-|{deps6}|a0.f", main_uno(), mods6)
assert all(elegidos[f"a{n}"]["version"] == "2.0.0"
           for n in range(8))
assert elegidos["a8"]["version"] == "1.0.0"
assert elegidos["y"]["version"] == "3.0.0"
assert corre_salida("nueve", salida) == ["23"]

# 7. Sin solucion multi: solo versiones malas de a y b.
mods7 = mods_multi(a_buena=False, b_buena=False)
sin_solucion(
    "multi", paquete_simple(
        "e|1.0.0|-|a>=2.0.0;b>=2.0.0|a.f", mods7),
    21, "a>=2.0.0;b>=2.0.0", mods7)

# 8. Directo de disco con fuentes multiples.
with tempfile.TemporaryDirectory() as td:
    os.makedirs(os.path.join(td, "mod"))
    with open(os.path.join(td, "mod", "manifiesto.eco"),
              "w") as f:
        for linea, datos_mod in mods1:
            f.write(linea + "\n")
            escribe(os.path.join(td, "mod",
                                 linea.split("|")[2]),
                    datos_mod)
    escribe(os.path.join(td, "mod", "e.app"),
            b"e|1.0.0|-|a>=1.0.0;b>=1.0.0|a.f\n")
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
             dependencias="a>=1.0.0;b>=1.0.0",
             externos="a.f", nodos_main=main_uno().nodes),
        os.path.join(td, "mod"))
    assert compuesto == (esperado + "\n").encode()
    assert elegidos["a"]["version"] == "9.0.0"
    assert elegidos["b"]["version"] == "1.0.0"
print("enlaza-directo multi byte a byte vs oraculo")

# 9. Bench honesto sin solucion: a y b solo con
# versiones malas 2..60. Sin rango multiple cada par
# exacto se reexplora; con rango, derivar una vez por
# nombre corta la busqueda. Void proceso entero contra
# oraculo Python en proceso, mediana intercalada de 11.
mods_bench = mods_multi(a_malas=range(2, 61),
                        b_malas=range(2, 61),
                        a_buena=False, b_buena=False)
deps_bench = "a>=2.0.0;b>=2.0.0"
main_vacio = modulos.F()
main_vacio.const(3, 0).n("PRINT", 3).const(7, 0).n("EXIT", 7)
datos_bench = paquete_simple(
    f"e|1.0.0|-|{deps_bench}|-", mods_bench, main_vacio)
tiempos = {"void": [], "py": []}
for _ in range(11):
    t0 = time.perf_counter()
    r, salida_bench = enlaza(datos_bench, "bench-multi")
    tiempos["void"].append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 9, r.stdout
    assert salida_bench == datos_bench
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifiesto.eco"), "w") as f:
            for linea, datos_mod in mods_bench:
                f.write(linea + "\n")
                escribe(os.path.join(d, linea.split("|")[2]),
                        datos_mod)
        t0 = time.perf_counter()
        try:
            modulos.resuelve(deps_bench, d)
        except modulos.ErrorModulo:
            pass
        else:
            raise AssertionError("oraculo resolvio bench")
        tiempos["py"].append((time.perf_counter() - t0) * 1000)
print(f"bench multi sin solucion 59x59 malas: void "
      f"{statistics.median(tiempos['void']):.2f} ms proceso "
      f"entero contra Python "
      f"{statistics.median(tiempos['py']):.2f} ms en proceso, "
      f"mediana intercalada de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v58.py")],
      timeout=1800)
print("regresion verifica_v58 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
