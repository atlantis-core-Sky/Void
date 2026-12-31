#!/usr/bin/env python3
# Verifica void v64 verificador independiente del DAG:
# eco/verifica-dag en signos lee la salida 6200+6300 del
# enlazador y la valida sin confiar en el: cabeceras,
# indices, causas, antecedentes, payloads, derivacion
# rango-exacta, duplicados y explicacion = mas chicas.
# Casos reales marco/fuentes/falta/ciclo/raiz exactos
# contra oraculo, mutaciones rechazadas exit 9, sin
# llave no compila, punto fijo doble, bench y regresion
# v63. Sin emojis.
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
VERIFICA = os.path.join(ECO, "verifica-dag")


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
    ruta = f"/tmp/void-v64-{nombre}"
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

prog = hace_verifica_dag.construye()
txt = open(os.path.join(ECO, "verifica-dag.signos"),
           encoding="utf-8").read()
assert txt.strip() == prog.signos()
compila_signos("verifica-dag", txt, VERIFICA)
print(f"eco/verifica-dag: {len(prog.nodes) + 1} nodos, "
      f"{len(prog.signos().encode())} B signos, "
      f"{os.path.getsize(VERIFICA)} B ELF")

# Sin llave disco.leer no compila: READFILE sin llave.
sin_llave = hace_verifica_dag.construye(llaves=[])
ruta = "/tmp/void-v64-sin-llave"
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
    ruta = f"/tmp/void-v64-{nombre}{sufijo}"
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
        "f=1", externos, "contrato sintetico v64"])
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
    ruta = f"/tmp/void-v64-pkg-{nombre}"
    datos = paquete_simple(app, mods)
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert open(ruta, "rb").read() == datos, nombre
    return [int(x) for x in r.stdout.split()]


def verifica(nums, nombre="caso"):
    ruta = f"/tmp/void-v64-dag-{nombre}"
    escribe(ruta, (" ".join(map(str, nums)) + "\n").encode())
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
}

salidas = {}
for nombre, (app, mods) in casos.items():
    nums = salida_enlaza(nombre, app, mods)
    salidas[nombre] = nums
    r = verifica(nums, nombre)
    esperado = hace_verifica_dag.valida_oraculo(nums)
    assert r.returncode == 0, (nombre, r.stdout)
    assert tuple(int(x) for x in r.stdout.split()) == esperado, \
        (nombre, r.stdout, esperado)
    print(f"valido {nombre}: {len(nums)} numeros, "
          f"veredicto {esperado}")


def posiciones(nums):
    # Offsets de explicacion y nodos pa' mutar con precision.
    ex, dag = [], []
    i = 5
    for _ in range(nums[4]):
        tipo, indice, cuenta = nums[i:i + 3]
        largo = cuenta if tipo == 0 else cuenta * 14
        ex.append(dict(pos=i, tipo=tipo, indice=indice,
                       cuenta=cuenta, payload=i + 3,
                       fin=i + 3 + largo))
        i += 3 + largo
    assert nums[i] == 6300
    i += 3
    for seq in range(nums[i - 1]):
        (s, tipo, indice, causa, cuenta, nant,
         over) = nums[i:i + 7]
        largo = cuenta if tipo == 0 else cuenta * 14
        dag.append(dict(pos=i, seq=s, tipo=tipo, indice=indice,
                        causa=causa, cuenta=cuenta, nant=nant,
                        over=over, ants=i + 7,
                        payload=i + 7 + nant,
                        fin=i + 7 + nant + largo))
        i += 7 + nant + largo
    return ex, dag


def muta(nombre, base, fn):
    nums = list(base)
    fn(nums)
    r = verifica(nums, "mut-" + nombre)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split()[:1] == ["6401"], (nombre, r.stdout)
    try:
        hace_verifica_dag.valida_oraculo(nums)
    except hace_verifica_dag.ErrorDag:
        pass
    else:
        raise AssertionError(f"oraculo acepto mutacion {nombre}")
    print(f"mutacion {nombre}: rechazada {r.stdout.split()}")


marco = salidas["marco"]
fuentes = salidas["fuentes"]
ex_m, dag_m = posiciones(marco)
ex_f, dag_f = posiciones(fuentes)

muta("cabecera", marco, lambda n: n.__setitem__(0, 6201))
muta("codigo", marco, lambda n: n.__setitem__(1, 20))
muta("conteo", marco, lambda n: n.__setitem__(2, n[2] + 1))
muta("explicacion-payload", marco,
     lambda n: n.__setitem__(ex_m[0]["payload"],
                             n[ex_m[0]["payload"]] + 1))


def swap_ex(n):
    a, b = ex_m[0], ex_m[1]
    bloque_a = n[a["pos"]:a["fin"]]
    bloque_b = n[b["pos"]:b["fin"]]
    n[a["pos"]:b["fin"]] = bloque_b + bloque_a


muta("explicacion-orden", marco, swap_ex)
muta("seq", marco,
     lambda n: n.__setitem__(dag_m[1]["pos"], 99))
rango = next(d for d in dag_m if d["tipo"] == 1)
muta("indice-rango", marco,
     lambda n: n.__setitem__(rango["pos"] + 2,
                             n[rango["pos"] + 2] + 1))
marco_rango = next(d for d in dag_m
                   if d["tipo"] == 1 and d["causa"] == 5)
muta("causa-rango", marco,
     lambda n: n.__setitem__(marco_rango["pos"] + 3, 4))
con_ant = next(d for d in dag_m if d["nant"] >= 1)
muta("antecedente-futuro", marco,
     lambda n: n.__setitem__(con_ant["ants"], con_ant["seq"]))
con_dos = next(d for d in dag_m if d["nant"] >= 2)
muta("antecedente-duplicado", marco,
     lambda n: n.__setitem__(con_dos["ants"] + 1,
                             n[con_dos["ants"]]))
exacta_marco = next(d for d in dag_m
                    if d["tipo"] == 0 and d["causa"] == 5
                    and d["nant"] < 8)
muta("ant-over", marco,
     lambda n: n.__setitem__(exacta_marco["pos"] + 6, 1))


def swap_payload(n):
    p = dag_f[0]["payload"]
    n[p], n[p + 1] = n[p + 1], n[p]


muta("exacta-no-ascendente", fuentes, swap_payload)
muta("termino-tipo", marco,
     lambda n: n.__setitem__(marco_rango["payload"], 0))
muta("lo-mayor-hi", marco,
     lambda n: n.__setitem__(marco_rango["payload"] + 2, 99))
muta("rep-derivado", marco,
     lambda n: n.__setitem__(marco_rango["payload"] + 1,
                             n[marco_rango["payload"] + 1] + 100))
muta("final", marco, lambda n: n.__setitem__(-1, 20))
muta("trailing", marco, lambda n: n.append(7))
muta("truncado", marco, lambda n: n.__delitem__(slice(-3, None)))

# Duplicado sintetico: dos exactas causa5 mismo payload.
dup = [6200, 21, 2, 0, 2,
       0, 0, 1, 5, 0, 1, 1, 5,
       6300, 21, 2,
       0, 0, 0, 5, 1, 0, 0, 5,
       1, 0, 1, 5, 1, 0, 0, 5,
       21]
muta("duplicado", dup, lambda n: None)

# Entrada no numerica / numero fuera de rango.
for nombre, texto in (("letra", "6200 x 21\n"),
                      ("enorme", "6200 4294967296\n")):
    ruta = f"/tmp/void-v64-dag-{nombre}"
    escribe(ruta, texto.encode())
    r = corre([VERIFICA, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.stdout)
    assert r.stdout.split()[:1] == ["6401"], (nombre, r.stdout)
    print(f"mutacion {nombre}: rechazada {r.stdout.split()}")

# Bench honesto: DAG sin solucion 59x59 malas, verificador
# en signos proceso entero contra oraculo Python en
# proceso, mediana intercalada de 11.
mods_bench = mods_marco(a_malas=range(2, 61),
                        x_malas=range(2, 61))
nums_bench = salida_enlaza(
    "bench", "e|1.0.0|-|a>=2.0.0;c>=1.0.0|a.f", mods_bench)
esperado = hace_verifica_dag.valida_oraculo(nums_bench)
tiempos = {"void": [], "py": []}
for _ in range(11):
    t0 = time.perf_counter()
    r = verifica(nums_bench, "bench")
    tiempos["void"].append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0, r.stdout
    assert tuple(int(x) for x in r.stdout.split()) == esperado
    t0 = time.perf_counter()
    hace_verifica_dag.valida_oraculo(nums_bench)
    tiempos["py"].append((time.perf_counter() - t0) * 1000)
print(f"bench verifica DAG {len(nums_bench)} numeros, "
      f"{esperado[2]} nodos: void "
      f"{statistics.median(tiempos['void']):.2f} ms proceso "
      f"entero contra Python "
      f"{statistics.median(tiempos['py']):.2f} ms en proceso, "
      f"mediana intercalada de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v63.py")],
      timeout=1800)
print("regresion verifica_v63 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
