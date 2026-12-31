#!/usr/bin/env python3
# Verifica void v66 re-derivacion del marco causa5:
# eco/verifica-dag-fuente en signos ya no acepta la
# exacta causa5 solo por indices; exige un destino no
# miembro cuyas candidatas que cumplen app+miembros
# estan bloqueadas por nodos anteriores del DAG.
# Casos reales exactos contra oraculo, mutaciones de
# marco (candidata buena, dep suave) y sinteticos
# falsos rechazados error 56, limites, sin llave no
# compila, punto fijo doble, bench y regresion v65.
# Sin emojis.
import hashlib, os, shutil, statistics, subprocess, sys
import time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_enlazador, hace_verifica_dag, modulos

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
ENLAZA = os.path.join(ECO, "enlaza")
VERIFICA = os.path.join(ECO, "verifica-dag-fuente")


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
    ruta = f"/tmp/void-v66-{nombre}"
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

prog = hace_verifica_dag.construye(fuente=True)
txt = open(os.path.join(ECO, "verifica-dag-fuente.signos"),
           encoding="utf-8").read()
assert txt.strip() == prog.signos()
compila_signos("verifica-dag-fuente", txt, VERIFICA)
print(f"eco/verifica-dag-fuente: {len(prog.nodes) + 1} "
      f"nodos, {len(prog.signos().encode())} B signos, "
      f"{os.path.getsize(VERIFICA)} B ELF")

# Sin llave disco.leer no compila: READFILE sin llave.
sin_llave = hace_verifica_dag.construye(llaves=[],
                                       fuente=True)
ruta = "/tmp/void-v66-sin-llave"
escribe(ruta, sin_llave.signos().encode("utf-8"))
corre([SIGNOS, ruta])
os.chmod(ruta, 0o755)
r = corre([AUTO, ruta], ok=False)
assert r.returncode == 9, (r.returncode, r.stdout)
print("sin llave disco.leer: no compila, exit 9")

# Enlazador recompilado desde signos pa' los casos.
txt_enlaza = open(os.path.join(ECO, "enlaza.signos"),
                  encoding="utf-8").read()
compila_signos("enlaza", txt_enlaza, ENLAZA)


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v66-{nombre}{sufijo}"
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


def linea_modulo(nombre, version, frag, deps="-",
                 externos="-", caps="-"):
    datos = (frag.signos() + "\n").encode("utf-8")
    linea = "|".join([
        nombre, version, f"{nombre}-{version}.mod.signos",
        str(len(frag.nodes)), str(len(datos)),
        f"{modulos.fnv1a64(datos):016x}", caps, deps,
        "f=1", externos, "contrato sintetico v66"])
    return linea, datos


def frag_const(valor):
    p = modulos.F()
    p.etiqueta("f").const(3, valor).n("RET")
    return p


def main_uno():
    p = modulos.F()
    p.llama_externo(0).n("PRINT", 3).const(7, 0).n("EXIT", 7)
    return p


def paquete_simple(app_linea, mods):
    return hace_enlazador.paquete(
        app_linea,
        (main_uno().signos() + "\n").encode("utf-8"), mods)


def mods_marco(a_malas=range(2, 10), x_malas=range(2, 10),
               a_buena=False):
    mods = [linea_modulo("c", "1.0.0", frag_const(0),
                         deps="y<=1.0.0"),
            linea_modulo("y", "1.0.0", frag_const(1)),
            linea_modulo("y", "2.0.0", frag_const(2))]
    for i in x_malas:
        mods.append(linea_modulo(
            "x", f"{i}.0.0", frag_const(0), deps="y>=2.0.0"))
    if a_buena:
        mods.append(linea_modulo(
            "a", "1.0.0", frag_const(10), deps="y>=1.0.0"))
    for i in a_malas:
        mods.append(linea_modulo(
            "a", f"{i}.0.0", frag_const(i * 10),
            deps="x>=1.0.0"))
    return mods


def salida_enlaza(nombre, app, mods):
    ruta = f"/tmp/void-v66-pkg-{nombre}"
    datos = paquete_simple(app, mods)
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert open(ruta, "rb").read() == datos, nombre
    return datos, [int(x) for x in r.stdout.split()]


def entrada_fuente(datos, nums):
    return datos + b"dag\n" + \
        (" ".join(map(str, nums)) + "\n").encode()


def verifica(datos, nums, nombre="caso", entrada=None):
    ruta = f"/tmp/void-v66-in-{nombre}"
    escribe(ruta, entrada if entrada is not None
            else entrada_fuente(datos, nums))
    return corre([VERIFICA, ruta], ok=False)


casos = {
    "marco": ("e|1.0.0|-|a>=2.0.0;c>=1.0.0|a.f",
              mods_marco()),
    "fuentes": ("e|1.0.0|-|a>=2.0.0;c>=1.0.0|a.f", [
        linea_modulo("a", "2.0.0", frag_const(0),
                     deps="y>=2.0.0"),
        linea_modulo("a", "3.0.0", frag_const(0),
                     deps="y>=2.0.0"),
        linea_modulo("c", "1.0.0", frag_const(0),
                     deps="y<=1.0.0"),
        linea_modulo("y", "1.0.0", frag_const(1)),
        linea_modulo("y", "2.0.0", frag_const(2))]),
    # fuentes2 dispara causa2 exacta+rango: a3/c dejan
    # y sin candidata y el rango trae lo/hi 2..3 de a.
    "fuentes2": ("e|1.0.0|-|a>=3.0.0;c>=1.0.0|a.f", [
        linea_modulo("a", "2.0.0", frag_const(0),
                     deps="y>=2.0.0"),
        linea_modulo("a", "3.0.0", frag_const(0),
                     deps="y>=2.0.0"),
        linea_modulo("c", "1.0.0", frag_const(0),
                     deps="y<=1.0.0"),
        linea_modulo("y", "1.0.0", frag_const(1)),
        linea_modulo("y", "2.0.0", frag_const(2))]),
    "falta": ("e|1.0.0|-|a>=1.0.0|a.f", [
        linea_modulo("a", "1.0.0", frag_const(0),
                     deps="fantasma>=1.0.0")]),
    "ciclo": ("e|1.0.0|-|a>=1.0.0|a.f", [
        linea_modulo("a", "1.0.0", frag_const(0),
                     deps="b>=1.0.0"),
        linea_modulo("a", "2.0.0", frag_const(0),
                     deps="b>=1.0.0"),
        linea_modulo("b", "1.0.0", frag_const(0),
                     deps="a>=1.0.0"),
        linea_modulo("b", "2.0.0", frag_const(0),
                     deps="a>=1.0.0")]),
    "raiz": ("e|1.0.0|-|y>=2.0.0;y<=1.0.0|-", [
        linea_modulo("y", "1.0.0", frag_const(1)),
        linea_modulo("y", "2.0.0", frag_const(2))]),
    "raiz-ausente": ("e|1.0.0|-|fantasma>=1.0.0|-", [
        linea_modulo("y", "1.0.0", frag_const(1))]),
}

salidas = {}
for nombre, (app, mods) in casos.items():
    datos, nums = salida_enlaza(nombre, app, mods)
    salidas[nombre] = (datos, nums, app, mods)
    r = verifica(datos, nums, nombre)
    esperado = hace_verifica_dag.valida_fuente_oraculo(
        datos, nums)
    assert r.returncode == 0, (nombre, r.stdout)
    assert tuple(int(x) for x in r.stdout.split()) == \
        esperado, (nombre, r.stdout, esperado)
    print(f"valido {nombre}: {len(mods)} mods, "
          f"{len(nums)} numeros, veredicto {esperado}")


def muta(nombre, datos, nums, entrada=None,
         datos_oraculo=None, oraculo=True):
    # El DAG solo pasaria v64; la fuente mutada no.
    hace_verifica_dag.valida_oraculo(nums)
    r = verifica(datos, nums, "mut-" + nombre,
                 entrada=entrada)
    assert r.returncode == 9, (nombre, r.returncode,
                               r.stdout)
    assert r.stdout.split()[:1] == ["6501"], \
        (nombre, r.stdout)
    if oraculo:
        try:
            hace_verifica_dag.valida_fuente_oraculo(
                datos_oraculo if datos_oraculo is not None
                else datos, nums)
        except hace_verifica_dag.ErrorDag:
            pass
        else:
            raise AssertionError(
                f"oraculo acepto mutacion {nombre}")
    print(f"mutacion {nombre}: rechazada "
          f"{r.stdout.split()}, DAG solo v64 ok")


datos_f2, nums_f2, app_f2, mods_f2 = salidas["fuentes2"]
# Dep cambiada: a ya no impone y>=2, y1 cumple todo.
mods_dep = [
    linea_modulo("a", "2.0.0", frag_const(0),
                 deps="y>=1.0.0"),
    linea_modulo("a", "3.0.0", frag_const(0),
                 deps="y>=1.0.0"),
    linea_modulo("c", "1.0.0", frag_const(0),
                 deps="y<=1.0.0"),
    linea_modulo("y", "1.0.0", frag_const(1)),
    linea_modulo("y", "2.0.0", frag_const(2))]
muta("dep-cambiada", paquete_simple(app_f2, mods_dep),
     nums_f2)

datos_falta, nums_falta, app_falta, mods_falta = \
    salidas["falta"]
# Version cambiada: lo/hi falta 1..1 ya no calza.
muta("version-lohi", paquete_simple(app_falta, [
    linea_modulo("a", "2.0.0", frag_const(0),
                 deps="fantasma>=1.0.0")]), nums_falta)
# Destino falta renombrado: hash/largo no calzan.
muta("destino-renombrado", paquete_simple(app_falta, [
    linea_modulo("a", "1.0.0", frag_const(0),
                 deps="fantasma2>=1.0.0")]), nums_falta)
# Candidata extra que deshace la hoja falta.
muta("candidata-extra", paquete_simple(app_falta, [
    linea_modulo("a", "1.0.0", frag_const(0),
                 deps="fantasma>=1.0.0"),
    linea_modulo("fantasma", "1.0.0", frag_const(0))]),
    nums_falta)

datos_marco, nums_marco, app_marco, mods_marco_caso = \
    salidas["marco"]
datos_fuentes, nums_fuentes, _, _ = salidas["fuentes"]
# DAG de otro paquete, indices validos en marco.
muta("dag-otro-paquete", datos_marco, nums_fuentes)
# Version x9->x10: lo/hi equivalentes 2..9 no calza.
mods_x10 = [linea_modulo("c", "1.0.0", frag_const(0),
                         deps="y<=1.0.0"),
            linea_modulo("y", "1.0.0", frag_const(1)),
            linea_modulo("y", "2.0.0", frag_const(2))]
for i in list(range(2, 9)) + [10]:
    mods_x10.append(linea_modulo(
        "x", f"{i}.0.0", frag_const(0), deps="y>=2.0.0"))
for i in range(2, 10):
    mods_x10.append(linea_modulo(
        "a", f"{i}.0.0", frag_const(i * 10),
        deps="x>=1.0.0"))
muta("version-equivalente", paquete_simple(app_marco,
                                           mods_x10),
     nums_marco)
# v66 marco causa5 re-derivado: candidata x buena al
# final (indices intactos) deshace el marco seq2,
# error 56 en signos y oraculo.
mods_x_buena = list(mods_marco_caso) + [
    linea_modulo("x", "1.0.0", frag_const(0),
                 deps="y<=1.0.0")]
datos_x_buena = paquete_simple(app_marco, mods_x_buena)
r = verifica(datos_x_buena, nums_marco, "marco-x-buena")
assert r.returncode == 9, r.stdout
assert r.stdout.split() == ["6501", "56", "2"], r.stdout
try:
    hace_verifica_dag.valida_fuente_oraculo(
        datos_x_buena, nums_marco)
except hace_verifica_dag.ErrorDag as e:
    assert (e.codigo, e.pos) == (56, 2), (e.codigo, e.pos)
else:
    raise AssertionError("oraculo acepto marco x buena")
print("mutacion marco-x-buena: rechazada 6501 56 2")
# Dep de c suave: el marco [c] seq6 ya no se deriva.
mods_c_suave = [linea_modulo("c", "1.0.0", frag_const(0),
                             deps="y<=2.0.0")] + \
    list(mods_marco_caso[1:])
datos_c_suave = paquete_simple(app_marco, mods_c_suave)
r = verifica(datos_c_suave, nums_marco, "marco-c-suave")
assert r.returncode == 9, r.stdout
assert r.stdout.split() == ["6501", "56", "6"], r.stdout
try:
    hace_verifica_dag.valida_fuente_oraculo(
        datos_c_suave, nums_marco)
except hace_verifica_dag.ErrorDag as e:
    assert (e.codigo, e.pos) == (56, 6), (e.codigo, e.pos)
else:
    raise AssertionError("oraculo acepto marco c suave")
print("mutacion marco-c-suave: rechazada 6501 56 6")

datos_ciclo, nums_ciclo, app_ciclo, _ = salidas["ciclo"]
muta("dep-ciclo", paquete_simple(app_ciclo, [
    linea_modulo("a", "1.0.0", frag_const(0),
                 deps="b>=1.0.0"),
    linea_modulo("a", "2.0.0", frag_const(0),
                 deps="b>=1.0.0"),
    linea_modulo("b", "1.0.0", frag_const(0),
                 deps="c>=1.0.0"),
    linea_modulo("b", "2.0.0", frag_const(0),
                 deps="c>=1.0.0")]), nums_ciclo)

datos_raiz, nums_raiz, _, mods_raiz = salidas["raiz"]
muta("app-raiz", paquete_simple(
    "e|1.0.0|-|y>=1.0.0|-", mods_raiz), nums_raiz)

# Paquete truncado y marcador malo.
entrada_completa = entrada_fuente(datos_marco, nums_marco)
muta("paquete-truncado", datos_marco, nums_marco,
     entrada=entrada_completa[:len(datos_marco) - 5],
     datos_oraculo=datos_marco[:-5])
muta("marcador-malo", datos_marco, nums_marco,
     entrada=datos_marco + b"dagx\n" +
     (" ".join(map(str, nums_marco)) + "\n").encode(),
     oraculo=False)
muta("fin-malo",
     datos_marco.replace(b"fin\n", b"finx\n"),
     nums_marco)

# Limites acotados claros, rechazo 44 en oraculo/signos.
limites = {
    "limite-mods": paquete_simple(
        "e|1.0.0|-|y>=1.0.0|-",
        [linea_modulo("y", "1.0.0", frag_const(0))]
        * (hace_verifica_dag.MAX_MODS + 1)),
    "limite-deps-mod": paquete_simple(app_falta, [
        linea_modulo(
            "a", "1.0.0", frag_const(0),
            deps=";".join(["y>=1.0.0"] * 33))]),
    "limite-reqs-app": paquete_simple(
        "e|1.0.0|-|" + ";".join(["y>=1.0.0"] * 65) + "|-",
        mods_raiz),
    "limite-nombre": paquete_simple(app_falta, [
        linea_modulo("a" * 129, "1.0.0", frag_const(0))]),
    "limite-version": paquete_simple(app_falta, [
        linea_modulo("a", "2097152.0.0", frag_const(0))]),
}
for nombre, datos in limites.items():
    muta(nombre, datos, nums_raiz)


def nums_sinteticos(nodos, codigo=21):
    # DAG de forma valida v64 con hojas elegidas a mano.
    def cuenta(nodo):
        return len(nodo[2]) // 14 if nodo[0] == 1 \
            else len(nodo[2])
    indices, nex, nrg = [], 0, 0
    for tipo, _, _, _ in nodos:
        if tipo == 0:
            indices.append(nex)
            nex += 1
        else:
            indices.append(nrg)
            nrg += 1
    orden = sorted(
        range(len(nodos)),
        key=lambda i: (cuenta(nodos[i]),
                       0 if nodos[i][0] == 1 else 1,
                       indices[i]))
    salida = [6200, codigo, nex, nrg, min(8, len(nodos))]
    for i in orden[:8]:
        salida += [nodos[i][0], indices[i],
                   cuenta(nodos[i])] + list(nodos[i][2])
    salida += [6300, codigo, len(nodos)]
    for seq, (tipo, causa, payload, ants) in \
            enumerate(nodos):
        salida += [seq, tipo, indices[seq], causa,
                   cuenta(nodos[seq]), len(ants), 0] + \
            list(ants) + list(payload)
    return salida + [codigo]


# Violador derivado pa' ops que el caso real no trae.
infinito = [2097152, 2097152, 2097152]
for nombre, dep, op, req, viol, yver in (
        ("par-menorig", "y<=1.0.0", 1, [1, 0, 0],
         ([1, 0, 1], infinito), "2.0.0"),
        ("par-mayor", "y>1.0.0", 2, [1, 0, 0],
         ([0, 0, 0], [1, 0, 0]), "1.0.0"),
        ("par-menor", "y<2.0.0", 3, [2, 0, 0],
         ([2, 0, 0], infinito), "2.0.0")):
    mods = [linea_modulo("a", "1.0.0", frag_const(0),
                         deps=dep),
            linea_modulo("a", "2.0.0", frag_const(0),
                         deps=dep),
            linea_modulo("y", yver, frag_const(0))]
    datos = paquete_simple("e|1.0.0|-|a>=1.0.0|a.f", mods)
    term0 = [0, 0, 1, 0, 0, 2, 0, 0, 2, 0, op] + req
    term1 = [1, 2] + list(viol[0]) + list(viol[1]) + \
        [0, 0, 0, 0, 0, 0]
    nums = nums_sinteticos(
        [(0, 3, [0, 2], []), (1, 3, term0 + term1, [0])])
    r = verifica(datos, nums, nombre)
    esperado = hace_verifica_dag.valida_fuente_oraculo(
        datos, nums)
    assert r.returncode == 0, (nombre, r.stdout)
    assert tuple(int(x) for x in r.stdout.split()) == \
        esperado, (nombre, r.stdout, esperado)
    print(f"sintetico {nombre}: valido {esperado}")

# v66 sinteticos de marco: valido con bloqueadores
# exacto+rango anteriores, falso sin rango y falso
# sin ningun bloqueador. Indices marco: c0 y1=1 y2=2
# x2..9=3..10 a2..9=11..18.
term_req = [0, 10, 2, 0, 0, 9, 0, 0, 1, 0, 0, 2, 0, 0]
term_viol = [1, 1, 0, 0, 0, 1, 2097151, 2097151,
             0, 0, 0, 0, 0, 0]
nums_marco_ok = nums_sinteticos([
    (0, 3, [1, 10], []),
    (1, 3, term_req + term_viol, [0]),
    (0, 5, [1, 18], [0, 1])])
r = verifica(datos_marco, nums_marco_ok, "marco-sint-ok")
esperado = hace_verifica_dag.valida_fuente_oraculo(
    datos_marco, nums_marco_ok)
assert r.returncode == 0, r.stdout
assert tuple(int(x) for x in r.stdout.split()) == esperado
print(f"sintetico marco-ok: valido {esperado}")
for nombre, nodos, pos in (
        ("marco-sin-rango",
         [(0, 3, [1, 10], []), (0, 5, [1, 18], [0])], 1),
        ("marco-sin-bloqueo", [(0, 5, [0], [])], 0),
        ("marco-vacio-falso", [(0, 5, [], [])], 0)):
    nums = nums_sinteticos(nodos)
    hace_verifica_dag.valida_oraculo(nums)
    r = verifica(datos_marco, nums, nombre)
    assert r.returncode == 9, (nombre, r.stdout)
    assert r.stdout.split() == ["6501", "56", str(pos)], \
        (nombre, r.stdout)
    try:
        hace_verifica_dag.valida_fuente_oraculo(
            datos_marco, nums)
    except hace_verifica_dag.ErrorDag as e:
        assert (e.codigo, e.pos) == (56, pos), \
            (nombre, e.codigo, e.pos)
    else:
        raise AssertionError(f"oraculo acepto {nombre}")
    print(f"sintetico {nombre}: rechazado 6501 56 {pos}")

# Bench honesto: marco 59x59, verificador fuente en
# signos proceso entero contra oraculo Python en
# proceso, mediana intercalada de 11.
mods_bench = mods_marco(a_malas=range(2, 61),
                        x_malas=range(2, 61))
datos_bench, nums_bench = salida_enlaza(
    "bench", "e|1.0.0|-|a>=2.0.0;c>=1.0.0|a.f", mods_bench)
esperado = hace_verifica_dag.valida_fuente_oraculo(
    datos_bench, nums_bench)
tiempos = {"void": [], "py": []}
for _ in range(11):
    t0 = time.perf_counter()
    r = verifica(datos_bench, nums_bench, "bench")
    tiempos["void"].append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0, r.stdout
    assert tuple(int(x) for x in r.stdout.split()) == \
        esperado
    t0 = time.perf_counter()
    hace_verifica_dag.valida_fuente_oraculo(
        datos_bench, nums_bench)
    tiempos["py"].append((time.perf_counter() - t0) * 1000)
print(f"bench verifica fuente {len(mods_bench)} mods, "
      f"{len(datos_bench)} B paquete, {len(nums_bench)} "
      f"numeros, {esperado[2]} nodos: void "
      f"{statistics.median(tiempos['void']):.2f} ms proceso "
      f"entero contra Python "
      f"{statistics.median(tiempos['py']):.2f} ms en proceso, "
      f"mediana intercalada de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v65.py")],
      timeout=1800)
print("regresion verifica_v65 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
