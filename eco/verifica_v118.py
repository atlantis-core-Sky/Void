#!/usr/bin/env python3
# void v118: docs y herramientas pa' IA externa.
# Kit ia/ con especificacion ligera, objetivos sin
# soluciones, plantilla de entrega, ejemplos
# verificados y void_ia.py (tabla, valida sin
# ejecutar, huella, arregla-huella, compila con la
# cadena real signos -> voidc-auto, corre con
# recibo JSON). Sin op nuevo y sin programa de
# catalogo nuevo: el catalogo sigue en 130
# programas y 9205655 B de signos de v117; lo que
# sube es la superficie externa medible, no el
# nucleo. Verifica catalogo/cuenta v117 intactos,
# tabla de la herramienta contra voidc SIGNOS/OPS,
# ejemplos exactos, rechazos de validacion (huella,
# signo desconocido, efecto sin llave, etiqueta
# duplicada o no definida, registro fuera de
# 0..7, indice 4, prohibicion contra efecto),
# arregla-huella, cadena real y punto fijo x86
# 191268 B y ARM gen1==gen2==gen3 100512 B.
# Honesto: la herramienta revisa la superficie que
# escribe una IA externa; el compilador en void
# sigue siendo la autoridad final. Sin emojis.
import ast, hashlib, json, os, struct, subprocess
import sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
IA = os.path.join(RAIZ, "ia")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
sys.path.insert(0, IA)
import voidc, hace_eco, void_ia
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

# Catalogo v117 intacto: v118 no suma programas.
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 130, len(entradas)
assert cuenta["bytes_signos"] == 9205655, cuenta
assert cuenta["programas_signos"] == 130, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386
print(f"catalogo v117 intacto: {len(entradas)} "
      f"programas, signos {cuenta['bytes_signos']} B "
      f"+ 30 fragmentos (52386 B)")

# La tabla de la herramienta no se desincroniza.
assert void_ia.SIGNOS == voidc.SIGNOS
assert {void_ia.NOMBRES[op]: op
        for op in void_ia.NOMBRES} == voidc.OPS
print("tabla ia == voidc SIGNOS/OPS: 83 ops")

HERRAMIENTA = os.path.join(IA, "void_ia.py")


def corre_herramienta(*args):
    return subprocess.run(
        [sys.executable, HERRAMIENTA] + list(args),
        capture_output=True, text=True, timeout=300)


# Kit presente y ligero pa' pasar sin congelar.
kit = []
for ruta in ("README.md", "ESPECIFICACION.md",
             "OBJETIVOS.md", "PLANTILLA.md",
             "void_ia.py"):
    ruta = os.path.join(IA, ruta)
    assert os.path.exists(ruta), ruta
    kit.append(ruta)
objetivos = open(os.path.join(IA, "OBJETIVOS.md"),
                 encoding="utf-8").read()
assert "Sin soluciones" in objetivos
assert "2001000" in objetivos and "42925" in objetivos
espec = open(os.path.join(IA, "ESPECIFICACION.md"),
             encoding="utf-8").read()
assert "Herramientas (v118)" in espec
assert "glifos corruptos" in espec

# Ejemplos: valida y corre exacto por cadena real.
ESPERADO = {
    "fib": ([], "75025\n"),
    "suma": ([], "500500\n"),
    "arena": ([], "25502500\n"),
    "iam": ([], "9859\n49787569445\n"),
}
for nombre, (args, salida) in ESPERADO.items():
    ruta = os.path.join(IA, "ejemplos",
                        nombre + ".signos")
    kit.append(ruta)
    r = corre_herramienta("valida", ruta)
    assert r.returncode == 0, (nombre, r.stdout)
    r = corre_herramienta("corre", "--json", ruta,
                          *args)
    assert r.returncode == 0, (nombre, r.stdout)
    recibo = json.loads(r.stdout)
    assert recibo["salida"] == salida, recibo
    assert recibo["exit"] == 0, recibo
    print(f"ia/ejemplos/{nombre}: salida exacta "
          f"{salida.strip()!r}, nodos "
          f"{recibo['nodos']}, huella "
          f"{recibo['huella']}, {recibo['ms']} ms")
with tempfile.TemporaryDirectory() as tmp:
    datos = os.path.join(tmp, "bytes.bin")
    with open(datos, "wb") as f:
        f.write(bytes(range(256)))
    ruta = os.path.join(IA, "ejemplos",
                        "archivo.signos")
    kit.append(ruta)
    r = corre_herramienta("corre", "--json", ruta,
                          datos)
    assert r.returncode == 0, r.stdout
    recibo = json.loads(r.stdout)
    assert recibo["salida"] == "256\n32640\n0\n"
    print("ia/ejemplos/archivo: 256/32640/0 sobre "
          "bytes 0..255 con llave disco.leer")
ruta_caza = os.path.join(IA, "ejemplos",
                         "caza.signos")
kit.append(ruta_caza)
r = corre_herramienta("valida", ruta_caza)
assert r.returncode == 0 and "forma 1" in r.stdout
print("ia/ejemplos/caza: FORMA=1 valida")
bytes_kit = sum(os.path.getsize(r) for r in kit)
print(f"kit ia: {len(kit)} archivos, {bytes_kit} B")

# Rechazos de validacion, cada uno exit 9.
def texto_con_huella(signos):
    nodos, errores = void_ia.parsea(signos)
    assert not errores, errores
    nodos = [n for n in nodos if n[0] != 13]
    nodos.append((13, void_ia.huella_de(nodos), 0))
    return void_ia.a_signos(nodos) + "\n"


CASOS_MALOS = {
    "huella": "◈3·⧗·⎙·⏻·⍟0\n",
    "signo desconocido": "◈3·Θ·⏻·⍟0\n",
    "sin llave": texto_con_huella(
        "◈3·⧗·⇥0:1·⎙1·⏻·⍟0"),
    "etiqueta duplicada": texto_con_huella(
        "◈3·⚑1·⚑1·⏻·⍟0"),
    "etiqueta no definida": texto_con_huella(
        "◈3·↪9·⏻·⍟0"),
    "registro fuera": texto_con_huella(
        "◈3·◆8:1·⏻·⍟0"),
    "indice 4": texto_con_huella(
        "◈3·▦·◆6:8·▣0:6·[5:32·⏻·⍟0"),
    "prohibicion": texto_con_huella(
        "◈3·⊝·⚅·◆6:8·▣0:6·⚄0:70·⏻·⍟0"),
    "plantilla en forma3": texto_con_huella(
        "◈3·⟁·⏻·⍟0"),
}
with tempfile.TemporaryDirectory() as tmp:
    for nombre, texto in CASOS_MALOS.items():
        ruta = os.path.join(tmp, "malo.signos")
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(texto)
        r = corre_herramienta("valida", ruta)
        assert r.returncode == 9, (nombre, r.stdout)
        assert "error:" in r.stdout, (nombre,
                                      r.stdout)
    print(f"rechazos valida: {len(CASOS_MALOS)} "
          "casos exit 9 con error nombrado")
    # arregla-huella: marcador 0 -> huella real.
    ruta = os.path.join(tmp, "marcador.signos")
    salida = os.path.join(tmp, "arreglado.signos")
    with open(ruta, "w", encoding="utf-8") as f:
        f.write("◈3·⧗·◆0:7·⎙·◆0:0·⏻·⍟0\n")
    r = corre_herramienta("arregla-huella", ruta,
                          salida)
    assert r.returncode == 0, r.stdout
    r = corre_herramienta("corre", salida)
    assert r.returncode == 0 and "7\n" in r.stdout
    print("arregla-huella: marcador 0 corregido, "
          "corre e imprime 7 exit 0")
    # compila: ELF x86 real, archivo intacto.
    fib = os.path.join(IA, "ejemplos", "fib.signos")
    antes = open(fib, "rb").read()
    destino = os.path.join(tmp, "fib")
    r = corre_herramienta("compila", fib, destino)
    assert r.returncode == 0, r.stdout
    elf = open(destino, "rb").read()
    assert struct.unpack_from("<H", elf, 18)[0] == 62
    assert open(fib, "rb").read() == antes
    r = subprocess.run([destino], capture_output=True,
                       text=True, timeout=60)
    assert r.stdout == "75025\n" and r.returncode == 0
    print(f"compila fib: ELF x86 {len(elf)} B, "
          "signos intacto, corre 75025")

# Punto fijo x86: voidc-auto se recompila igual.
with tempfile.TemporaryDirectory() as tmp:
    grafo = voidc.encode(voidc.de_signos(open(
        os.path.join(EJ, "voidc.signos"),
        encoding="utf-8").read()))
    ruta = os.path.join(tmp, "fijo.grafo")
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run(
        [os.path.join(EJ, "voidc-auto"), ruta],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout
    elf = open(ruta, "rb").read()
    assert elf == open(os.path.join(EJ, "voidc-auto"),
                       "rb").read()
    assert len(elf) == 191268, len(elf)
    print("punto fijo x86 intacto: voidc-auto "
          "191268 B se recompila byte a byte")

# Punto fijo ARM gen1==gen2==gen3 en simulador.
fuente75 = open(os.path.join(ECO, "verifica_v75.py"),
                encoding="utf-8").read()
sim_c = None
for nodo in ast.parse(fuente75).body:
    if (isinstance(nodo, ast.Assign)
            and len(nodo.targets) == 1
            and isinstance(nodo.targets[0], ast.Name)
            and nodo.targets[0].id == "SIM_C"):
        sim_c = ast.literal_eval(nodo.value)
assert sim_c
with open("/tmp/sim_arm64_v118.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v118",
                "/tmp/sim_arm64_v118.c"], check=True)
SIM = "/tmp/sim_arm64_v118"
grafo_propio = hs.grafo()
r = subprocess.run([SIM, os.path.join(ECO,
                                      "voidc-arm64")],
                   input=grafo_propio,
                   capture_output=True, timeout=600)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 100512, len(gen1)
assert gen1 == open(os.path.join(ECO, "voidc-arm"),
                    "rb").read()
assert gen1 == open(os.path.join(TERMUX,
                                 "voidc-arm"),
                    "rb").read()
actual = gen1
for nombre in ("gen2", "gen3"):
    with tempfile.TemporaryDirectory() as tmp:
        compilador = os.path.join(tmp, "voidc-arm")
        with open(compilador, "wb") as f:
            f.write(actual)
        os.chmod(compilador, 0o755)
        ruta = os.path.join(tmp, "propio.grafo")
        with open(ruta, "wb") as f:
            f.write(grafo_propio)
        r = subprocess.run([SIM, compilador, ruta],
                           capture_output=True,
                           timeout=600)
        assert r.returncode == 0, r.stderr
        siguiente = open(ruta, "rb").read()
    assert siguiente == gen1, nombre
    actual = siguiente
print("punto fijo ARM gen1==gen2==gen3: 100512 B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()}")

# Bench honesto: validar el programa grande IAM.
t0 = time.time()
r = corre_herramienta(
    "valida", os.path.join(ECO, "iam-csv.signos"))
ms = round((time.time() - t0) * 1000, 2)
assert r.returncode == 0, r.stdout
print(f"bench valida iam-csv 1520 nodos: {ms} ms "
      "proceso entero, sin ventaja afirmada")
print("VERIFICACION v118 OK")
