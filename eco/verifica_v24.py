#!/usr/bin/env python3
# Verifica void v24 enlazador dentro de void: eco/enlaza.signos
# resuelve versiones (transitivas; desde v43 con
# backtracking determinista),
# verifica huella FNV-1a 64/nodos/bytes de cada modulo elegido,
# rechaza conflicto/falta/ciclo/capacidad no otorgada/externo
# imposible con exit 9 y archivo intacto, reetiqueta etiquetas
# y externos (JZ/JNZ en b, HILO LANZA en b>>4) y emite el
# programa compuesto en signos con huella, in-place sobre el
# paquete de enlace. Byte a byte contra el oraculo Python
# eco/modulos.py en apps reales y variantes nunca vistas.
# Sin emojis en codigo.
import hashlib, os, shutil, statistics, subprocess, sys, tempfile
import time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_enlazador, hace_signos, hace_voidc, modulos, voidc
O = voidc.OPS
AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
ENLAZA = os.path.join(ECO, "enlaza")


def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=180)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


# Punto fijo doble intacto: v24 no toca el compilador.
for nombre, autor in (("voidc", hace_voidc.construye()),
                      ("signos", hace_signos.construye())):
    txt = open(os.path.join(EJ, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == autor.signos(), nombre
    print(f"{nombre}.signos: {len(autor.nodes) + 1} nodos, "
          "autor calza")


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v24-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta])
    os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


gen1_ruta, gen1 = bootstrap("voidc", SIGNOS, AUTO)
_, gen2 = bootstrap("voidc", SIGNOS, gen1_ruta, "2")
assert gen1 == gen2, "voidc gen1 != gen2"
escribe(AUTO, gen2)
os.chmod(AUTO, 0o755)
escribe(os.path.join(EJ, "voidc"), gen2)
os.chmod(os.path.join(EJ, "voidc"), 0o755)
print(f"punto fijo voidc intacto: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")
gen1_ruta, gen1 = bootstrap("signos", SIGNOS, AUTO)
_, gen2 = bootstrap("signos", gen1_ruta, AUTO, "2")
assert gen1 == gen2, "signos gen1 != gen2"
escribe(SIGNOS, gen2)
os.chmod(SIGNOS, 0o755)
print(f"punto fijo signos intacto: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v24-{nombre}"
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


# enlaza compila por el camino void y queda en eco/enlaza.
prog = hace_enlazador.construye()
texto = open(os.path.join(ECO, "enlaza.signos"),
             encoding="utf-8").read()
assert texto.strip() == prog.signos(), "enlaza.signos no calza"
compila_signos("enlaza", texto, ENLAZA)
print(f"enlaza: {len(prog.nodes) + 1} nodos, "
      f"{len(prog.signos().encode())} B signos, "
      f"{os.path.getsize(ENLAZA)} B ELF")


def enlaza(datos, nombre="paquete"):
    ruta = f"/tmp/void-v24-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


def recibo(r):
    v = [int(x) for x in r.stdout.split()]
    n = v[0]
    versiones = [tuple(v[1 + 3 * i:4 + 3 * i]) for i in range(n)]
    return versiones, v[1 + 3 * n], v[2 + 3 * n]


# Apps reales: byte a byte contra el oraculo Python.
for nombre in ("audita", "resumen"):
    datos = hace_enlazador.paquete_desde_disco(nombre)
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 0, (nombre, r.stdout)
    esperado, elegidos = modulos.compone(modulos.lee_app(nombre))
    assert salida == (esperado + "\n").encode(), nombre
    versiones, nodos, nbytes = recibo(r)
    assert versiones == [tuple(int(x) for x in e["version"]
                               .split("."))
                         for e in elegidos.values()], nombre
    assert nbytes == len(salida), nombre
    print(f"{nombre}: enlazado en void byte a byte vs Python, "
          f"{nodos} nodos, {nbytes} B, versiones {versiones}")
    # El compuesto compila y corre igual que el de disco.
    ruta = compila_signos(nombre + "-compuesto",
                          salida.decode("utf-8"))
    entrada = os.path.join(EJ, "voidc.signos")
    salida_void = corre([ruta, entrada]).stdout
    salida_disco = corre([os.path.join(ECO, nombre),
                          entrada]).stdout
    assert salida_void == salida_disco, nombre
    print(f"{nombre} compuesto corre exacto: "
          f"{salida_void.split()}")


# Variantes sinteticas nunca vistas, con oraculo en disco.
def linea_modulo(nombre, version, frag, caps="-", deps="-",
                 exporta="f=1", externos="-"):
    datos = (frag.signos() + "\n").encode("utf-8")
    linea = "|".join([
        nombre, version, f"{nombre}-{version}.mod.signos",
        str(len(frag.nodes)), str(len(datos)),
        f"{modulos.fnv1a64(datos):016x}", caps, deps, exporta,
        externos, "contrato sintetico v24"])
    return linea, datos


def frag_const(valor):
    p = modulos.F()
    p.etiqueta("f").const(3, valor).n("RET")
    return p


def frag_llama(suma):
    # Llama al externo 0, suma constante, con JZ/JNZ locales.
    p = modulos.F()
    p.etiqueta("f").llama_externo(0)
    p.const(4, 0).n("JZ", 4, p.lab("salta"))
    p.const(3, 999999)
    p.etiqueta("salta").const(7, suma).n("ADD", 3, 7)
    p.const(4, 1).n("JNZ", 4, p.lab("fin"))
    p.const(3, 888888)
    p.etiqueta("fin").n("RET")
    return p


def variante(nombre, app_linea, main_frag, mods):
    """mods: lista de (linea, frag_bytes). Compara void vs
    oraculo Python compone() sobre manifiesto en temp dir."""
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifiesto.eco"), "w") as f:
            for linea, datos in mods:
                f.write(linea + "\n")
                escribe(os.path.join(d, linea.split("|")[2]), datos)
        campos = app_linea.split("|")
        app = dict(nombre=campos[0], version=campos[1],
                   llaves=campos[2], dependencias=campos[3],
                   externos=campos[4], nodos_main=main_frag.nodes)
        esperado, elegidos = modulos.compone(app, d)
    main_bytes = (main_frag.signos() + "\n").encode("utf-8")
    datos = hace_enlazador.paquete(app_linea, main_bytes, mods)
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    versiones, nodos, nbytes = recibo(r)
    detalle = {k: e["version"] for k, e in elegidos.items()}
    print(f"variante {nombre}: byte a byte, elegidos {detalle}, "
          f"{nodos} nodos")
    return salida


def main_doble():
    p = modulos.F()
    p.llama_externo(0).n("PUSH", 3)
    p.llama_externo(1).n("POP", 4).n("ADD", 3, 4)
    p.n("PRINT", 3).const(7, 0).n("EXIT", 7)
    return p


# Diamante: a y b arrastran c con rangos que se cruzan en 1.2.0.
mods = [linea_modulo("c", v, frag_const(n))
        for v, n in (("1.0.0", 10), ("1.1.0", 11),
                     ("1.2.0", 12), ("2.0.0", 20))]
mods.append(linea_modulo("a", "1.0.0", frag_llama(100),
                         deps="c>=1.1.0,<2.0.0", externos="c.f"))
mods.append(linea_modulo("b", "1.0.0", frag_llama(1000),
                         deps="c>=1.2.0,<3.0.0", externos="c.f"))
salida = variante(
    "diamante",
    "app1|1.0.0|-|a>=1.0.0,<2.0.0;b>=1.0.0,<2.0.0|a.f,b.f",
    main_doble(), mods)
ruta = compila_signos("diamante", salida.decode("utf-8"))
assert corre([ruta]).stdout.strip() == str((12 + 100) + (12 + 1000))
print("diamante corre exacto: 1124 (c 1.2.0 en ambas ramas)")

# Operadores > <= == eligen exacto.
mods = [linea_modulo("m", v, frag_const(n))
        for v, n in (("1.0.0", 1), ("1.1.0", 2),
                     ("1.2.0", 3), ("1.3.0", 4))]
mods += [linea_modulo("n", v, frag_const(n))
         for v, n in (("1.9.0", 9), ("2.0.0", 20), ("2.1.0", 21))]
salida = variante(
    "operadores",
    "app2|1.0.0|-|m>1.0.0,<=1.2.0;n==2.0.0|m.f,n.f",
    main_doble(), mods)
ruta = compila_signos("operadores", salida.decode("utf-8"))
assert corre([ruta]).stdout.strip() == str(3 + 20)
print("operadores corre exacto: 23 (m 1.2.0, n 2.0.0)")

def main_simple():
    p = modulos.F()
    p.llama_externo(0).n("PRINT", 3).const(7, 0).n("EXIT", 7)
    return p


# Capacidad otorgada: red+hilos declaradas, cabecera con llaves.
mods = [linea_modulo("seguro", "3.1.4", frag_const(7),
                     caps="red,hilos")]
salida = variante(
    "capacidad",
    "app3|1.0.0|disco.leer,red,hilos|seguro>=3.0.0,<4.0.0|"
    "seguro.f",
    main_simple(), mods)
ruta = compila_signos("capacidad", salida.decode("utf-8"))
assert corre([ruta]).stdout.strip() == "7"
print("capacidad otorgada corre exacto: 7")

# Hilo LANZA dentro de modulo: etiqueta local reetiquetada.
p = modulos.F()
p.etiqueta("f")
p.n("HILO", 3, 2 << 4)                  # LANZA etiqueta 2
p.n("HILO", 3, 1 | (3 << 4))            # ESPERA asa en r3
p.n("RET")
p.etiqueta("hijo").const(4, 42).n("HILO", 4, 2)   # SALIDA 42
assert p.lab("hijo") == 2
mods = [linea_modulo("hilo", "1.0.0", p)]
main_hilo = modulos.F()
main_hilo.llama_externo(0).n("PRINT", 3).const(7, 0).n("EXIT", 7)
salida = variante(
    "hilo",
    "app4|1.0.0|hilos|hilo>=1.0.0,<2.0.0|hilo.f",
    main_hilo, mods)
ruta = compila_signos("hilo", salida.decode("utf-8"))
assert corre([ruta]).stdout.strip() == "42"
print("hilo en modulo corre exacto: 42 (LANZA reetiquetado)")


# Errores duros: exit 9, codigo impreso, paquete intacto.
def paquete_simple(app_linea, main_frag, mods):
    main_bytes = (main_frag.signos() + "\n").encode("utf-8")
    return hace_enlazador.paquete(app_linea, main_bytes, mods)


base_mods = [linea_modulo("c", "1.0.0", frag_const(10)),
             linea_modulo("c", "2.0.0", frag_const(20))]
main_uno = main_simple()

casos = {}
datos = paquete_simple("e|1.0.0|-|c>=1.0.0|c.f", main_uno,
                       base_mods)
casos["magia"] = (b"VOID-ENLACE9\n" + datos.split(b"\n", 1)[1], 1)
casos["conflicto"] = (paquete_simple(
    "e|1.0.0|-|c>=3.0.0|c.f", main_uno, base_mods), 21)
casos["falta"] = (paquete_simple(
    "e|1.0.0|-|fantasma>=1.0.0|fantasma.f", main_uno,
    base_mods), 20)
ciclo = [linea_modulo("a", "1.0.0", frag_llama(1),
                      deps="b>=1.0.0", externos="b.f"),
         linea_modulo("b", "1.0.0", frag_llama(2),
                      deps="a>=1.0.0", externos="a.f")]
casos["ciclo"] = (paquete_simple(
    "e|1.0.0|-|a>=1.0.0|a.f", main_uno, ciclo), 22)
# Backtracking v43: x 2.0 arrastra y>=2 y la app pide
# y<2; el voraz de v24 rechazaba, ahora retrocede a
# x 1.0.0 + y 1.0.0 y enlaza byte a byte vs oraculo.
voraz = [linea_modulo("y", "1.0.0", frag_const(1)),
         linea_modulo("y", "2.0.0", frag_const(2)),
         linea_modulo("x", "1.0.0", frag_llama(10),
                      deps="y>=1.0.0", externos="y.f"),
         linea_modulo("x", "2.0.0", frag_llama(20),
                      deps="y>=2.0.0", externos="y.f")]
salida = variante(
    "backtracking",
    "e|1.0.0|-|x>=1.0.0,<3.0.0;y<2.0.0|x.f", main_uno, voraz)
ruta = compila_signos("backtracking", salida.decode("utf-8"))
assert corre([ruta]).stdout.strip() == "11"
print("backtracking corre exacto: 11 (x 1.0.0 + y 1.0.0)")
linea, frag = base_mods[0]
alterado = bytearray(frag)
alterado[3] ^= 1
casos["huella-alterada"] = (paquete_simple(
    "e|1.0.0|-|c>=1.0.0,<2.0.0|c.f", main_uno,
    [(linea, bytes(alterado))]), 23)
campos = linea.split("|")
campos[3] = "999"
casos["nodos-no-calzan"] = (paquete_simple(
    "e|1.0.0|-|c>=1.0.0,<2.0.0|c.f", main_uno,
    [("|".join(campos), frag)]), 23)
campos = linea.split("|")
campos[4] = "999"
casos["bytes-no-calzan"] = (paquete_simple(
    "e|1.0.0|-|c>=1.0.0,<2.0.0|c.f", main_uno,
    [("|".join(campos), frag)]), 23)
casos["capacidad-no-otorgada"] = (paquete_simple(
    "e|1.0.0|-|c>=1.0.0,<2.0.0|c.f", main_uno,
    [linea_modulo("c", "1.0.0", frag_const(10), caps="red")]), 24)
casos["llave-imposible"] = (paquete_simple(
    "e|1.0.0|superpoder|c>=1.0.0|c.f", main_uno, base_mods), 6)
casos["externo-sin-modulo"] = (paquete_simple(
    "e|1.0.0|-|c>=1.0.0|otro.f", main_uno, base_mods), 25)
casos["exporta-no-existe"] = (paquete_simple(
    "e|1.0.0|-|c>=1.0.0|c.g", main_uno, base_mods), 25)
main_malo = modulos.F()
main_malo.n("CALL", 905).const(7, 0).n("EXIT", 7)
casos["externo-imposible"] = (paquete_simple(
    "e|1.0.0|-|c>=1.0.0|c.f", main_malo, base_mods), 25)
casos["dependencia-imposible"] = (paquete_simple(
    "e|1.0.0|-|c~1.0.0|c.f", main_uno, base_mods), 7)
casos["version-imposible"] = (paquete_simple(
    "e|1.0.0|-|c>=1.0|c.f", main_uno, base_mods), 4)
casos["truncado"] = (datos[:len(datos) // 2], None)
casos["formato-mod"] = (datos.replace(b"mod|c|1.0.0|",
                                      b"mod|c|1.0.0"), 2)

for nombre, (datos_caso, codigo) in casos.items():
    r, salida = enlaza(datos_caso, "malo-" + nombre)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert salida == datos_caso, nombre
    if codigo is not None:
        assert r.stdout.split()[-1:] == [str(codigo)], \
            (nombre, r.stdout)
print(f"errores duros exit 9 paquete intacto: {len(casos)} casos "
      f"({', '.join(casos)})")

# Bench honesto: enlazar audita y una cadena de 40 modulos.
datos_audita = hace_enlazador.paquete_desde_disco("audita")
tiempos_void = []
for _ in range(21):
    ruta = "/tmp/void-v24-bench"
    escribe(ruta, datos_audita)
    t0 = time.perf_counter()
    corre([ENLAZA, ruta])
    tiempos_void.append((time.perf_counter() - t0) * 1000)
tiempos_py = []
for _ in range(21):
    t0 = time.perf_counter()
    modulos.compone(modulos.lee_app("audita"))
    tiempos_py.append((time.perf_counter() - t0) * 1000)
med_void = statistics.median(tiempos_void)
med_py = statistics.median(tiempos_py)
print(f"bench audita: void {med_void:.2f} ms mediana, "
      f"Python {med_py:.2f} ms, {med_py / med_void:.2f}x")

cadena = []
for i in range(40):
    for version, valor in (("1.0.0", i), ("1.1.0", i + 100)):
        if i < 39:
            frag = frag_llama(1)
            cadena.append(linea_modulo(
                f"m{i}", version, frag,
                deps=f"m{i + 1}>=1.0.0,<2.0.0",
                externos=f"m{i + 1}.f"))
        else:
            cadena.append(linea_modulo(f"m{i}", version,
                                       frag_const(valor)))
main_cadena = modulos.F()
main_cadena.llama_externo(0).n("PRINT", 3).const(7, 0) \
    .n("EXIT", 7)
app_cadena = "cadena|1.0.0|-|m0>=1.0.0,<2.0.0|m0.f"
salida = variante("cadena40", app_cadena, main_cadena, cadena)
ruta = compila_signos("cadena40", salida.decode("utf-8"))
esperado_cadena = 139 + 39
assert corre([ruta]).stdout.strip() == str(esperado_cadena)
print(f"cadena 40 corre exacto: {esperado_cadena}")
datos_cadena = paquete_simple(app_cadena, main_cadena, cadena)
tiempos_void = []
for _ in range(11):
    ruta = "/tmp/void-v24-bench-cadena"
    escribe(ruta, datos_cadena)
    t0 = time.perf_counter()
    corre([ENLAZA, ruta])
    tiempos_void.append((time.perf_counter() - t0) * 1000)
with tempfile.TemporaryDirectory() as d:
    with open(os.path.join(d, "manifiesto.eco"), "w") as f:
        for linea, frag in cadena:
            f.write(linea + "\n")
            escribe(os.path.join(d, linea.split("|")[2]), frag)
    app = dict(nombre="cadena", version="1.0.0", llaves="-",
               dependencias="m0>=1.0.0,<2.0.0", externos="m0.f",
               nodos_main=main_cadena.nodes)
    tiempos_py = []
    for _ in range(11):
        t0 = time.perf_counter()
        modulos.compone(app, d)
        tiempos_py.append((time.perf_counter() - t0) * 1000)
med_void = statistics.median(tiempos_void)
med_py = statistics.median(tiempos_py)
print(f"bench cadena40 (80 entradas): void {med_void:.2f} ms "
      f"mediana, Python {med_py:.2f} ms, "
      f"{med_py / med_void:.2f}x")

# Regresion ecosistema: v20 modulos + catalogo/paquete.
for script in ("verifica_v20.py", "verifica_eco.py"):
    r = corre([sys.executable, os.path.join(ECO, script)])
    print(f"regresion {script} verde")
print("verifica_v24 OK")
