#!/usr/bin/env python3
# Verifica void v63 arbol de derivacion: sin solucion
# el enlazador en signos imprime la explicacion v62 y
# tras ella el DAG completo 6300 de incompatibilidades
# aprendidas en orden, con causa, antecedentes y
# payload entero, antes del codigo, archivo intacto,
# espejo exacto del oraculo. Marco/hueco/marco9 siguen
# byte a byte; punto fijo doble, directo, bench y
# regresion v62.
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
    ruta = f"/tmp/void-v63-{nombre}"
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
    ruta = f"/tmp/void-v63-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v63-{nombre}"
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
        "f=1", externos, "contrato sintetico v63"])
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



def valida_dag(numeros, codigo):
    # Recorre 6200 + 6300 y valida estructura del DAG:
    # seq en orden, antecedentes con seq menor, causa
    # conocida, payload completo y conteo = exactas +
    # rangos de la cabecera v62.
    assert numeros[0] == 6200
    n_exactas, n_rangos = numeros[2], numeros[3]
    i = 5
    for _ in range(numeros[4]):
        tipo, indice, cuenta = numeros[i:i + 3]
        i += 3 + (cuenta if tipo == 0 else cuenta * 14)
    assert numeros[i:i + 2] == [6300, codigo], numeros[i:i + 3]
    n_nodos = numeros[i + 2]
    assert n_nodos == n_exactas + n_rangos, numeros[:5]
    i += 3
    nodos = []
    for seq in range(n_nodos):
        (s2, tipo, indice, causa, cuenta, n_ant,
         ant_over) = numeros[i:i + 7]
        i += 7
        assert s2 == seq and tipo in (0, 1)
        assert 0 <= causa <= 5 and n_ant <= 8
        antecedentes = numeros[i:i + n_ant]
        i += n_ant
        assert all(a < seq for a in antecedentes)
        payload = numeros[i:i + (cuenta if tipo == 0
                                 else cuenta * 14)]
        i += len(payload)
        nodos.append((seq, tipo, indice, causa, cuenta,
                      antecedentes, ant_over, payload))
    assert i == len(numeros) - 1, (i, len(numeros))
    # Rango con antecedente: deriva de una exacta de la
    # misma causa. Marco exacto: antecedentes previos.
    for seq, tipo, indice, causa, cuenta, ants, over, _ in nodos:
        if tipo == 1 and ants:
            padre = nodos[ants[0]]
            assert padre[1] == 0 and padre[3] == causa, nodos[seq]
    return nodos

def sin_solucion(nombre, datos, codigo, deps, mods):
    t0 = time.perf_counter()
    r, salida = enlaza(datos, "malo-" + nombre)
    ms = (time.perf_counter() - t0) * 1000
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    numeros = [int(x) for x in r.stdout.split()]
    assert numeros[-1:] == [codigo], (nombre, r.stdout)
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
            assert e.codigo == codigo, (nombre, e.codigo)
            assert numeros[:-1] == e.explicacion, \
                (nombre, numeros, e.explicacion)
            nodos = valida_dag(numeros, codigo)
            print(f"dag {nombre}: {len(nodos)} nodos, "
                  f"causas {sorted({n[3] for n in nodos})}, "
                  f"aristas {sum(len(n[5]) for n in nodos)}")
            print(f"sin solucion {nombre}: void codigo "
                  f"{codigo} en {ms:.1f} ms, explicacion "
                  f"{len(e.explicacion)} numeros espejo "
                  f"exacto, oraculo: {e}")
            return numeros
        else:
            raise AssertionError(f"oraculo resolvio {nombre}")
    return ms



# 1. Marco agotado con rangos: c fija y<=1, a 2..9
# depende de x y todo x depende de y>=2. El marco de x
# se agota con conflicto {a, y}; v61 aprende
# {a en [2,9] equivalente, y en [1,1] equivalente} y
# las demas a malas quedan bloqueadas sin reexplorar x.
# Resuelve a 1.0.0 buena.
def mods_marco(a_malas=range(2, 10), x_malas=range(2, 10),
               a_buena=True, hueco=None):
    mods = [linea_modulo("c", "1.0.0", frag_const(0),
                         deps="y<=1.0.0"),
            linea_modulo("y", "1.0.0", frag_const(1)),
            linea_modulo("y", "2.0.0", frag_const(2))]
    for i in x_malas:
        mods.append(linea_modulo(
            "x", f"{i}.0.0", frag_const(0),
            deps="y>=2.0.0"))
    if a_buena:
        mods.append(linea_modulo(
            "a", "1.0.0", frag_const(10), deps="y>=1.0.0"))
    for i in a_malas:
        if i == hueco:
            mods.append(linea_modulo(
                "a", f"{i}.0.0", frag_const(i * 10),
                deps="y>=1.0.0"))
        else:
            mods.append(linea_modulo(
                "a", f"{i}.0.0", frag_const(i * 10),
                deps="x>=1.0.0"))
    return mods


mods1 = mods_marco()
salida, elegidos = variante(
    "marco", "e|1.0.0|-|a>=1.0.0;c>=1.0.0|a.f",
    main_uno(), mods1)
assert elegidos["a"]["version"] == "1.0.0"
assert elegidos["y"]["version"] == "1.0.0"
assert corre_salida("marco", salida) == ["10"]

# 2. Hueco sano: a 5.0.0 esta dentro de [2,9] pero no
# depende de x, no es equivalente a las malas. El
# termino prueba dependencias/perfil, no bloquea ciego.
mods2 = mods_marco(hueco=5)
salida, elegidos = variante(
    "marco-hueco", "e|1.0.0|-|a>=1.0.0;c>=1.0.0|a.f",
    main_uno(), mods2)
assert elegidos["a"]["version"] == "5.0.0"
assert corre_salida("marco-hueco", salida) == ["50"]

# 3. Marco con mas de 8 miembros: nueve fuentes a0..a8
# exigen x y el conflicto suma y, diez miembros. Con
# a8 mala x>=2 y solo queda x mala; con a8 buena x<=1
# y x buena resuelve con a0..a7 malas. Un subconjunto
# aprendido de ocho bloquearia esa combinacion sana.
mods3 = [linea_modulo("c", "1.0.0", frag_const(0),
                      deps="y<=1.0.0"),
         linea_modulo("y", "1.0.0", frag_const(1)),
         linea_modulo("y", "2.0.0", frag_const(2)),
         linea_modulo("x", "1.0.0", frag_const(0),
                      deps="y>=1.0.0"),
         linea_modulo("x", "2.0.0", frag_const(0),
                      deps="y>=2.0.0")]
for n in range(9):
    mods3.append(linea_modulo(
        f"a{n}", "1.0.0",
        frag_const(10 if n == 0 else 0),
        deps="x<=1.0.0" if n == 8 else "y>=1.0.0"))
    mods3.append(linea_modulo(
        f"a{n}", "2.0.0",
        frag_const(20 if n == 0 else 0),
        deps="x>=2.0.0" if n == 8 else "x>=1.0.0"))
deps3 = ";".join([f"a{n}>=1.0.0" for n in range(9)]
                 + ["c>=1.0.0"])
salida, elegidos = variante(
    "marco9", f"e|1.0.0|-|{deps3}|a0.f",
    main_uno(), mods3)
assert all(elegidos[f"a{n}"]["version"] == "2.0.0"
           for n in range(8))
assert elegidos["a8"]["version"] == "1.0.0"
assert corre_salida("marco9", salida) == ["20"]

# 4. Sin solucion: solo versiones malas de a.
mods4 = mods_marco(a_buena=False)
nums_marco = sin_solucion(
    "marco", paquete_simple(
        "e|1.0.0|-|a>=2.0.0;c>=1.0.0|a.f", mods4),
    21, "a>=2.0.0;c>=1.0.0", mods4)

# 4b. Explicacion v62 por tipo de derivacion: cada
# sin solucion compara la secuencia numerica completa
# contra el oraculo en sin_solucion. Aqui se exige que
# la explicacion traiga el tipo de termino esperado.
def tipos_termino(numeros):
    # Recorre el formato v62 y devuelve tipos de termino
    # de rango impresos.
    assert numeros[0] == 6200
    i = 5
    tipos = []
    for _ in range(numeros[4]):
        tipo, indice, cuenta = numeros[i:i + 3]
        i += 3
        if tipo == 0:
            i += cuenta
        else:
            for _ in range(cuenta):
                tipos.append(numeros[i])
                i += 14
    # v63: tras la explicacion va el DAG 6300 y el codigo.
    assert numeros[i] == 6300, (i, numeros)
    return tipos


assert 3 in tipos_termino(nums_marco), nums_marco

# Fuentes en conflicto: a pide y>=2, c pide y<=1.
mods_fuentes = [
    linea_modulo("a", "2.0.0", frag_const(0), deps="y>=2.0.0"),
    linea_modulo("a", "3.0.0", frag_const(0), deps="y>=2.0.0"),
    linea_modulo("c", "1.0.0", frag_const(0), deps="y<=1.0.0"),
    linea_modulo("y", "1.0.0", frag_const(1)),
    linea_modulo("y", "2.0.0", frag_const(2))]
nums = sin_solucion(
    "fuentes", paquete_simple(
        "e|1.0.0|-|a>=2.0.0;c>=1.0.0|a.f", mods_fuentes),
    21, "a>=2.0.0;c>=1.0.0", mods_fuentes)
assert 0 in tipos_termino(nums), nums

# Falta: a pide un nombre que no existe.
mods_falta = [
    linea_modulo("a", "1.0.0", frag_const(0),
                 deps="fantasma>=1.0.0")]
nums = sin_solucion(
    "falta", paquete_simple(
        "e|1.0.0|-|a>=1.0.0|a.f", mods_falta),
    20, "a>=1.0.0", mods_falta)
assert 2 in tipos_termino(nums), nums
huella = modulos.fnv1a64(b"fantasma")
assert huella & 0xFFFFFFFF in nums and huella >> 32 in nums

# Ciclo: a y b se dependen mutuamente, sin salida.
mods_ciclo = [
    linea_modulo("a", "1.0.0", frag_const(0), deps="b>=1.0.0"),
    linea_modulo("a", "2.0.0", frag_const(0), deps="b>=1.0.0"),
    linea_modulo("b", "1.0.0", frag_const(0), deps="a>=1.0.0"),
    linea_modulo("b", "2.0.0", frag_const(0), deps="a>=1.0.0")]
nums = sin_solucion(
    "ciclo", paquete_simple(
        "e|1.0.0|-|a>=1.0.0|a.f", mods_ciclo),
    22, "a>=1.0.0", mods_ciclo)
assert tipos_termino(nums).count(2) >= 2, nums

# Raiz: la app misma pide y>=2 y y<=1; la explicacion
# trae la incompatibilidad exacta vacia.
mods_raiz = [
    linea_modulo("y", "1.0.0", frag_const(1)),
    linea_modulo("y", "2.0.0", frag_const(2))]
nums = sin_solucion(
    "raiz", paquete_simple(
        "e|1.0.0|-|y>=2.0.0;y<=1.0.0|-", mods_raiz),
    21, "y>=2.0.0;y<=1.0.0", mods_raiz)
assert nums[5:8] == [0, 0, 0], nums
print("explicacion v62 fuentes/falta/ciclo/raiz espejo exacto")

# 4c. DAG v63 por causa: el marco sin solucion trae
# nodos causa 5 con antecedentes (bloqueadores) y su
# rango derivado; falta/ciclo traen causa 1/4.
nodos_marco = valida_dag(nums_marco, 21)
assert any(n[1] == 0 and n[3] == 5 and n[5]
           for n in nodos_marco), nodos_marco
assert any(n[1] == 1 and n[3] == 5 and n[5]
           for n in nodos_marco), nodos_marco
print(f"dag marco: {len(nodos_marco)} nodos con "
      f"antecedentes de bloqueadores")

# 5. Directo de disco con marco de rangos.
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
            b"e|1.0.0|-|a>=1.0.0;c>=1.0.0|a.f\n")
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
             dependencias="a>=1.0.0;c>=1.0.0",
             externos="a.f", nodos_main=main_uno().nodes),
        os.path.join(td, "mod"))
    assert compuesto == (esperado + "\n").encode()
    assert elegidos["a"]["version"] == "1.0.0"
print("enlaza-directo marco byte a byte vs oraculo")

# 6. Bench honesto sin solucion: a y x solo malas
# 2..60. Con rangos de marco el primer marco agotado
# bloquea el resto de a; void proceso entero contra
# oraculo Python en proceso, mediana intercalada de 11.
mods_bench = mods_marco(a_malas=range(2, 61),
                        x_malas=range(2, 61),
                        a_buena=False)
deps_bench = "a>=2.0.0;c>=1.0.0"
main_vacio = modulos.F()
main_vacio.const(3, 0).n("PRINT", 3).const(7, 0).n("EXIT", 7)
datos_bench = paquete_simple(
    f"e|1.0.0|-|{deps_bench}|-", mods_bench, main_vacio)
tiempos = {"void": [], "py": []}
for _ in range(11):
    t0 = time.perf_counter()
    r, salida_bench = enlaza(datos_bench, "bench-marco")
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
print(f"bench marco sin solucion 59x59 malas: void "
      f"{statistics.median(tiempos['void']):.2f} ms proceso "
      f"entero contra Python "
      f"{statistics.median(tiempos['py']):.2f} ms en proceso, "
      f"mediana intercalada de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v62.py")],
      timeout=1800)
print("regresion verifica_v62 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
