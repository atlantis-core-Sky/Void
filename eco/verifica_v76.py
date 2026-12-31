#!/usr/bin/env python3
# Verifica void v76 autocompilacion ARM en signos:
# eco/voidc-arm.signos es un compilador FORMA=3
# escrito en void que corre en ARM64, lee el grafo
# de argv[1] con READFILE, valida magia, varints
# canonicos, huella FNV-1a 32 y llaves del
# subconjunto escalar 21..56, emite ELF ARM64
# determinista en buffer byte a byte contra el
# oraculo de hace_voidc_arm y solo al final lo
# escribe in-place con WRITEFILE. gen0 es
# voidc-arm64 v79 (33428 B, MAXN 131072) en el
# simulador AArch64 existente de verifica_v75;
# gen1 compila su propio grafo a gen2 == gen1 y
# gen2 a gen3 == gen1. Ademas gen1 compila fib,
# primos, iam-general, lector, memoria con llaves
# y el grafo entero de voidc, con salida exacta,
# y rechaza exit 9 sin stdout y sin tocar el
# archivo (alterado, sin llave, op fuera del
# subconjunto, limites). Bench honesto y regresion
# verifica_v75 completa (encadena v74..v57..).
# Sin emojis.
import ast, hashlib, os, statistics, subprocess, sys
import time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_arm, hace_eco
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113, len(entradas)
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")

# gen0: el compilador ARM v75 vigente, regenerado
# por su backend en signos y espejado por oraculo.
datos0 = hv.construye()
assert len(datos0) == 43564 and hv.MAXN == 131072
assert datos0 == hace_arm.elf_general(hv.registros())
copia = open(os.path.join(
    RAIZ, "prueba-termux", "voidc-arm64"), "rb").read()
assert copia == datos0
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")
print(f"gen0 eco/voidc-arm64: {len(datos0)} B, "
      f"MAXN {hv.MAXN}, sha256 "
      f"{hashlib.sha256(datos0).hexdigest()[:16]}")

# Simulador AArch64 existente: se extrae el SIM_C
# de verifica_v75.py (misma fuente, sin copiarlo)
# y se compila igual que alla.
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
with open("/tmp/sim_arm64_v76.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v76",
                "/tmp/sim_arm64_v76.c"], check=True)
SIM = "/tmp/sim_arm64_v76"


def grafo_de(nodos):
    return voidc.encode(voidc.con_huella(
        [(O["FORMA"], 3, 0)] + nodos))


def N(op, a=0, b=0):
    return (O[op], a, b)


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    # Interfaz in-place: el grafo vive en un archivo,
    # el compilador ARM lo transforma o lo deja
    # intacto si rechaza. Devuelve (proceso, bytes
    # finales del archivo).
    ruta = f"/tmp/void-v76-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def corre_emitido(elf, nombre, archivo="-"):
    ruta = f"/tmp/void-v76-{nombre}-arm64"
    with open(ruta, "wb") as f:
        f.write(elf)
    return subprocess.run([SIM, ruta, archivo],
                          capture_output=True, timeout=600)


# El grafo propio: solo ops del subconjunto, signos
# en disco identicos a la autoria.
prog = hs.construye()
ops_propias = {op for op, a, b in prog.nodes}
assert ops_propias <= set(hs.DECL) | {O["FORMA"]} | \
    set(range(21, 57)), ops_propias
signos_disco = open(os.path.join(ECO, "voidc-arm.signos"),
                    encoding="utf-8").read()
assert signos_disco == prog.signos() + "\n"
grafo_propio = hs.grafo()
assert voidc.encode(voidc.de_signos(signos_disco)) \
    == grafo_propio
print(f"voidc-arm.signos: {len(prog.nodes) + 1} nodos "
      f"con huella, {len(signos_disco.encode())} B "
      f"signos, grafo {len(grafo_propio)} B, "
      f"{len(prog.labels)} etiquetas")

# Punto fijo: gen0 -> gen1 -> gen2 -> gen3.
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v76-gen1-arm64"
with open(GEN1, "wb") as f:
    f.write(gen1)
# El gen1 queda en disco listo pa' Termux, como
# voidc-arm64: eco/voidc-arm y copia identica.
for destino in (os.path.join(ECO, "voidc-arm"),
                os.path.join(RAIZ, "prueba-termux",
                             "voidc-arm")):
    with open(destino, "wb") as f:
        f.write(gen1)
    os.chmod(destino, 0o755)
sha1 = hashlib.sha256(gen1).hexdigest()
print(f"gen1: {len(gen1)} B, sha256 {sha1}")
r, gen2 = compila_con(GEN1, grafo_propio, "self")
assert r.returncode == 0 and r.stdout == b"", \
    (r.returncode, r.stdout, r.stderr)
assert gen2 == gen1, "gen2 != gen1"
GEN2 = "/tmp/void-v76-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
r, gen3 = compila_con(GEN2, grafo_propio, "self3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM: gen2 == gen1 == gen3, "
      f"{len(gen2)} B, sha256 "
      f"{hashlib.sha256(gen2).hexdigest()}")

# Casos reales del subconjunto: gen1 compila byte
# a byte contra el oraculo y lo emitido corre
# exacto en el simulador.
casos = []
for nombre, esperado in (
        ("fib", b"75025\n"),
        ("primos", b"664579\n"),
        ("iam-general", b"1979259\n9898183943636\n")):
    nodos = voidc.de_signos(open(
        os.path.join(EJ, nombre + ".signos"),
        encoding="utf-8").read())
    casos.append((nombre, voidc.encode(nodos),
                  "-", esperado))
nodos = voidc.de_signos(open(
    os.path.join(EJ, "lector.signos"),
    encoding="utf-8").read())
datos_lector = "/tmp/void-v76-lector-datos"
with open(datos_lector, "wb") as f:
    f.write(bytes(range(256)) * 4)
casos.append(("lector", voidc.encode(nodos),
              datos_lector, b"1024\n130560\n"))

# Memoria con llaves: ALLOC con ARENA, guarda
# 1..1000 en arena, suma de vuelta, PRINT con
# REGISTRO. Suma exacta 500500.
memoria = [
    N("REGISTRO"), N("ARENA"),
    N("CONST", 1, 8000), N("ALLOC", 0, 1),
    N("CONST", 2, 0), N("CONST", 3, 0),
    N("LABEL", 1), N("CONST", 7, 1000),
    N("CMP", 2, 7), N("JAE", 2),
    N("MOV", 4, 0), N("MOV", 5, 2),
    N("CONST", 7, 8), N("MUL", 5, 7),
    N("ADD", 4, 5), N("MOV", 6, 2),
    N("CONST", 7, 1), N("ADD", 6, 7),
    N("STORE64", 4, 6), N("CONST", 7, 1),
    N("ADD", 2, 7), N("JMP", 1),
    N("LABEL", 2), N("CONST", 2, 0),
    N("LABEL", 3), N("CONST", 7, 1000),
    N("CMP", 2, 7), N("JAE", 4),
    N("MOV", 4, 0), N("MOV", 5, 2),
    N("CONST", 7, 8), N("MUL", 5, 7),
    N("ADD", 4, 5), N("LOAD64", 6, 4),
    N("ADD", 3, 6), N("CONST", 7, 1),
    N("ADD", 2, 7), N("JMP", 3),
    N("LABEL", 4), N("PRINT", 3),
    N("CONST", 7, 0), N("EXIT", 7)]
casos.append(("memoria-llaves", grafo_de(memoria),
              "-", b"500500\n"))

# DIV/MOD y byte en arena, que el compilador
# propio no usa pero el subconjunto emite.
aritmetica = [
    N("REGISTRO"), N("ARENA"),
    N("CONST", 1, 64), N("ALLOC", 0, 1),
    N("CONST", 1, 100), N("CONST", 2, 7),
    N("DIV", 1, 2), N("PRINT", 1),
    N("CONST", 1, 100), N("MOD", 1, 2),
    N("PRINT", 1), N("CONST", 3, 200),
    N("STORE8", 0, 3), N("LOAD8", 4, 0),
    N("PRINT", 4), N("CONST", 7, 0), N("EXIT", 7)]
casos.append(("div-mod-byte", grafo_de(aritmetica),
              "-", b"14\n2\n200\n"))

for nombre, grafo, archivo, esperado in casos:
    r, elf = compila_con(GEN1, grafo, nombre)
    assert r.returncode == 0 and r.stdout == b"", \
        (nombre, r.returncode, r.stderr)
    assert elf == hv.compila_oraculo(grafo), nombre
    r = corre_emitido(elf, nombre, archivo)
    assert r.returncode == 0, (nombre, r.stderr)
    assert r.stdout == esperado, (nombre, r.stdout)
    print(f"{nombre}: gen1 compila ELF {len(elf)} B "
          f"== oraculo, corre {esperado.split()}")

# El grafo entero de voidc (32779 nodos, solo ops
# del subconjunto) compila en gen1 byte a byte
# contra el oraculo, y ese voidc corriendo en ARM
# compila fib a x86 identico a voidc-auto.
nodos_voidc = voidc.de_signos(open(
    os.path.join(EJ, "voidc.signos"),
    encoding="utf-8").read())
grafo_voidc = voidc.encode(nodos_voidc)
t0 = time.perf_counter()
r, elf_voidc = compila_con(GEN1, grafo_voidc, "voidc")
t_voidc = time.perf_counter() - t0
assert r.returncode == 0 and r.stdout == b""
assert elf_voidc == hv.compila_oraculo(grafo_voidc)
print(f"voidc entero: {len(nodos_voidc)} nodos, "
      f"grafo {len(grafo_voidc)} B, gen1 emite "
      f"{len(elf_voidc)} B == oraculo en "
      f"{t_voidc:.2f} s simulado")
VOIDC_EN_ARM = "/tmp/void-v76-voidc-arm64"
with open(VOIDC_EN_ARM, "wb") as f:
    f.write(elf_voidc)
grafo_fib = casos[0][1]
r, elf_fib_x86 = compila_con(VOIDC_EN_ARM, grafo_fib,
                             "fib-x86")
assert r.returncode == 0, r.stderr
ruta_auto = "/tmp/void-v76-fib-auto"
with open(ruta_auto, "wb") as f:
    f.write(grafo_fib)
subprocess.run([os.path.join(EJ, "voidc-auto"),
                ruta_auto], check=True,
               capture_output=True)
assert elf_fib_x86 == open(ruta_auto, "rb").read()
ruta_fib = "/tmp/void-v76-fib-x86-bin"
with open(ruta_fib, "wb") as f:
    f.write(elf_fib_x86)
os.chmod(ruta_fib, 0o755)
r = subprocess.run([ruta_fib], capture_output=True)
assert r.returncode == 0 and r.stdout == b"75025\n"
print(f"voidc en ARM compila fib: ELF x86 "
      f"{len(elf_fib_x86)} B == voidc-auto, "
      f"corre 75025")

# Rechazos: exit 9, stdout vacio, archivo intacto.
fib_grafo = casos[0][1]
alterado = bytearray(fib_grafo)
alterado[len(alterado) // 2] ^= 1
sin_huella = voidc.encode(
    [(O["FORMA"], 3, 0), N("CONST", 7, 0),
     N("EXIT", 7)])
# Varint no canonico: FORMA codificado 0x81 0x00.
no_canonico = (b"\xa7\x02\x03\x81\x00\x03\x00"
               + voidc.varint(O["EXIT"])
               + b"\x07\x00"
               + voidc.varint(O["HUELLA"])
               + voidc.varint(0) + b"\x00")
rechazos = {
    "alterado-huella": bytes(alterado),
    "magia": b"\xa7\x03" + fib_grafo[2:],
    "varint-no-canonico": no_canonico,
    "truncado": fib_grafo[:-1],
    "bytes-sobrantes": fib_grafo + b"\x00",
    "forma-2": voidc.encode(voidc.con_huella(
        [(O["FORMA"], 2, 0), N("EXIT", 7)])),
    "sin-huella-final": sin_huella,
    "print-sin-registro": grafo_de(
        [N("CONST", 1, 1), N("PRINT", 1),
         N("EXIT", 1)]),
    "alloc-sin-arena": grafo_de(
        [N("CONST", 1, 8), N("ALLOC", 0, 1),
         N("EXIT", 1)]),
    "readfile-sin-llave": grafo_de(
        [N("READFILE", 1, 2), N("CONST", 7, 0),
         N("EXIT", 7)]),
    "writefile-sin-llave": grafo_de(
        [N("CONST", 1, 0), N("CONST", 2, 0),
         N("WRITEFILE", 1, 2), N("EXIT", 1)]),
    "sin-disco-con-readfile": grafo_de(
        [N("SIN_DISCO"), N("LLAVE_DISCO_LEER"),
         N("READFILE", 1, 2), N("CONST", 7, 0),
         N("EXIT", 7)]),
    "readfile-a-igual-b": grafo_de(
        [N("LLAVE_DISCO_LEER"), N("READFILE", 1, 1),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "etiqueta-duplicada": grafo_de(
        [N("LABEL", 1), N("LABEL", 1),
         N("CONST", 7, 0), N("EXIT", 7)]),
    "salto-inexistente": grafo_de(
        [N("JMP", 99), N("CONST", 7, 0),
         N("EXIT", 7)]),
    "registro-a-8": grafo_de(
        [N("CONST", 8, 1), N("EXIT", 7)]),
    "registro-b-8": grafo_de(
        [N("MOV", 1, 8), N("EXIT", 7)]),
    "sin-exit": grafo_de(
        [N("REGISTRO"), N("CONST", 1, 1)]),
    "nodo-ajeno": grafo_de(
        [N("FLUJO_CAZA"), N("EXIT", 7)]),
    "huella-en-cuerpo": grafo_de(
        [N("HUELLA", 0), N("EXIT", 7)]),
    "nodos-sobre-maxn": grafo_de(
        [N("CONST", 7, 0)] * (hs.MAXN - 2)
        + [N("EXIT", 7)]),
    "entrada-sobre-1mib": fib_grafo
        + b"\x00" * (hs.IN_CAP + 1 - len(fib_grafo)),
    # 15000 READFILE emiten mas de OUT_CAP palabras:
    # rechaza a media emision sin tocar el archivo.
    "salida-sobre-cap": grafo_de(
        [N("LLAVE_DISCO_LEER")]
        + [N("READFILE", 1, 2)] * 15000
        + [N("CONST", 7, 0), N("EXIT", 7)]),
}
for nombre, grafo in rechazos.items():
    r, final = compila_con(GEN1, grafo, "rechaza")
    assert r.returncode == 9, (nombre, r.returncode,
                               r.stderr)
    assert r.stdout == b"", nombre
    assert final == grafo, nombre
print(f"rechazos: {len(rechazos)} casos exit 9, "
      f"stdout vacio, archivo intacto")

# Desde v77 indexadas/RED/ARCHIVO compilan en el
# autocompilado y desde v79 tambien ANCHO con
# DETECTA: esos rechazos viven en v77/v79.
# Bench honesto compilar el grafo propio: gen1
# simulado proceso in-place contra gen0 simulado
# proceso stdin y oraculo Python en proceso,
# mediana intercalada de 7. El simulador no es
# Termux: ARM nativo en telefono queda por medir.
t_gen1, t_gen0, t_py = [], [], []
for _ in range(7):
    t0 = time.perf_counter()
    r, final = compila_con(GEN1, grafo_propio, "bench")
    t_gen1.append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0 and final == gen1
    t0 = time.perf_counter()
    r = compila_gen0(grafo_propio)
    t_gen0.append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0 and r.stdout == gen1
    t0 = time.perf_counter()
    assert hv.compila_oraculo(grafo_propio) == gen1
    t_py.append((time.perf_counter() - t0) * 1000)
print(f"bench compilar voidc-arm ({len(prog.nodes) + 1} "
      f"nodos): gen1 simulado "
      f"{statistics.median(t_gen1):.2f} ms proceso, "
      f"gen0 simulado {statistics.median(t_gen0):.2f} "
      f"ms proceso, oraculo Python "
      f"{statistics.median(t_py):.2f} ms en proceso, "
      f"mediana intercalada de 7")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v75.py")],
               check=True, timeout=3600)
print("regresion verifica_v75 completa verde "
      "(encadena v74..v57..)")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v76 OK")
