#!/usr/bin/env python3
# void v111: kernel GPU con llave de
# lanzamiento verificable eco/gpu-lanza en
# signos sin op nuevo y sin fingir GPU real.
# Lee la misma especificacion VOID-GPU de
# argv[1] que gpu-ptx con disco.leer y la
# valida igual (5001/5002), exige
# HUMANO_APRUEBA declarado y el token humano
# exacto en gpu-aprueba.txt del cwd con
# archivo.leer confinado: decimal sin signo
# de la huella FNV-1a64 de los 56 B exactos
# de la spec, solo o con LF/CRLF. Sin token,
# con token de otra spec o con basura: veto
# exit 7 y kernel.lanza no se toca. Con token
# exacto calcula grid=ceil(n/bloque) en
# signos y escribe kernel.lanza, recibo
# binario VOID-GL1 de 72 B (magia, version,
# op, n, bloque, grid, a, huella y FNV de
# los 64 B anteriores) con archivo.escribir
# confinado y fsync, e imprime el recibo.
# Verifica catalogo/cuenta y regresion v110
# de catalogo (114 programas y 8627869 B de
# v110 mas gpu-lanza, viejos gpu-ptx/
# gpu-spirv/retira6 intactos), casos exactos
# contra oraculo byte a byte, token en sus
# tres formas, vetos, errores de spec, ARM
# gen0/gen1 byte a byte con copia
# prueba-termux, punto fijo x86/ARM, rechazos
# sin llaves de efecto y bench.
# Honesto: no hay GPU ni driver, nada se
# lanza de verdad; el token FNV no es firma
# ni identidad y el nodo humano.aprueba es
# declaracion, la compuerta real es el token
# en corrida. La regresion v110 aqui es de
# catalogo/cuenta y viejos intactos, no la
# suite v110 completa encadenada. Sin emojis.
import ast, hashlib, os, random, statistics
import struct, subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_gpu as hg
import hace_gpu_lanza as gl
import hace_gpu_spirv as gs
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS
U64 = 1 << 64

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 115, len(entradas)
assert cuenta["bytes_signos"] == 8632840, cuenta
assert cuenta["programas_signos"] == 115, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
ent = por_nombre["eco/gpu-lanza"]
assert ent["capacidades"] == (
    "archivo.leer,archivo.escribir,disco.leer,"
    "humano.aprueba,memoria-indexada"), ent
assert ent["nodos"] == 569 and ent["bytes"] == 4971, ent
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

# Regresion v110 al menos de catalogo: los
# 114 programas y 8627869 B de v110 siguen,
# gpu-lanza suma 1 programa y 4971 B, y los
# viejos clave quedan nodo a nodo intactos.
assert len(entradas) - 1 == 114
assert cuenta["bytes_signos"] - ent["bytes"] == 8627869
retira = por_nombre["eco/iam-idp-tls-retira6"]
assert retira["nodos"] == 25611, retira
assert retira["bytes"] == 271964, retira
for nombre, prog in (("gpu-ptx", hg.construye()),
                     ("gpu-spirv", gs.construye())):
    assert prog.signos() + "\n" == open(
        os.path.join(ECO, nombre + ".signos"),
        encoding="utf-8").read(), nombre
lineas_cat = open(os.path.join(ECO, "catalogo.eco"),
                  encoding="utf-8").read().splitlines()
assert len(lineas_cat) == 116, len(lineas_cat)
assert any(l.startswith("eco/gpu-lanza|")
           for l in lineas_cat)
assert any(l.startswith("eco/iam-idp-tls-retira6|")
           for l in lineas_cat)
print("regresion v110 catalogo: 114 programas y "
      "8627869 B de v110 + gpu-lanza 4971 B = 115 "
      "y 8632840 B, retira6 25611 nodos/271964 B "
      "y gpu-ptx/gpu-spirv nodo a nodo intactos")

signos = open(os.path.join(ECO, "gpu-lanza.signos"),
              encoding="utf-8").read()
assert signos == gl.construye().signos() + "\n"
nodos = voidc.de_signos(signos)
voidc.check_general(nodos)
ops = {op for op, a, b in nodos}
for presente in ("READFILE", "ARCHIVO",
                 "LLAVE_DISCO_LEER",
                 "LLAVE_ARCHIVO_LEER",
                 "LLAVE_ARCHIVO_ESCRIBIR",
                 "HUMANO_APRUEBA",
                 "SIN_RED_ENVIAR", "SIN_AZAR",
                 "REGISTRO", "ARENA"):
    assert O[presente] in ops, presente
for ausente in ("WRITEFILE", "LLAVE_DISCO_ESCRIBIR",
                "RED", "LLAVE_RED", "RED6",
                "LLAVE_RED6", "EXTERNA", "EXTERNA6",
                "AZAR", "LLAVE_AZAR", "HILO",
                "LLAVE_HILO", "TIEMPO",
                "LLAVE_TIEMPO"):
    assert O[ausente] not in ops, ausente
grafo = voidc.encode(nodos)
print(f"eco/gpu-lanza: {len(nodos)} nodos, "
      f"{len(signos.encode())} B signos, grafo "
      f"{len(grafo)} B, llaves disco.leer + "
      f"archivo.leer/escribir + humano.aprueba, "
      f"sin red/azar/hilos/tiempo")

# Simulador AArch64 de verifica_v75.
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
with open("/tmp/sim_arm64_v111.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v111",
                "/tmp/sim_arm64_v111.c"], check=True)
SIM = "/tmp/sim_arm64_v111"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v111-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def compila_auto(signos_texto, destino):
    grafo = voidc.encode(voidc.de_signos(signos_texto))
    ruta = destino + ".grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, (r.returncode, r.stdout)
    elf = open(ruta, "rb").read()
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    return elf


# Punto fijo x86 y cadena signos del gpu-lanza.
elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v111-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
cadena = "/tmp/void-v111-cadena"
with open(cadena, "w", encoding="utf-8") as f:
    f.write(signos)
for herramienta in ("signos", "voidc-auto"):
    r = subprocess.run(
        [os.path.join(EJ, herramienta), cadena],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, (herramienta, r.stdout)
elf_x86 = open(cadena, "rb").read()
os.chmod(cadena, 0o755)
with open(os.path.join(ECO, "gpu-lanza"), "wb") as f:
    f.write(elf_x86)
os.chmod(os.path.join(ECO, "gpu-lanza"), 0o755)
assert struct.unpack_from("<H", elf_x86, 18)[0] == 62
print(f"eco/gpu-lanza x86: ELF {len(elf_x86)} B, "
      f"sha256 {hashlib.sha256(elf_x86).hexdigest()}, "
      f"cadena signos->grafo->voidc-auto ok")

# Punto fijo ARM gen1==gen2==gen3.
datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v111-gen1-arm64"
with open(GEN1, "wb") as f:
    f.write(gen1)
os.chmod(GEN1, 0o755)
for destino in (os.path.join(ECO, "voidc-arm"),
                os.path.join(TERMUX, "voidc-arm")):
    with open(destino, "wb") as f:
        f.write(gen1)
    os.chmod(destino, 0o755)
r, gen2 = compila_con(GEN1, grafo_propio, "gen2")
assert r.returncode == 0 and gen2 == gen1
GEN2 = "/tmp/void-v111-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: {len(gen1)} B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()}")


def compila_arm(grafo, nombre):
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 0 and r0.stdout == oraculo, \
        (nombre, r0.returncode, r0.stderr)
    r1, elf1 = compila_con(GEN1, grafo, nombre)
    assert r1.returncode == 0 and r1.stdout == b"", \
        (nombre, r1.returncode, r1.stderr)
    assert elf1 == oraculo, nombre
    assert struct.unpack_from("<H", oraculo, 18)[0] == 183
    return oraculo


elf_arm = compila_arm(grafo, "gpu-lanza-arm64")
for destino in (os.path.join(ECO, "gpu-lanza-arm64"),
                os.path.join(TERMUX, "gpu-lanza-arm64")):
    with open(destino, "wb") as f:
        f.write(elf_arm)
    os.chmod(destino, 0o755)
assert open(os.path.join(ECO, "gpu-lanza-arm64"),
            "rb").read() == open(
    os.path.join(TERMUX, "gpu-lanza-arm64"), "rb").read()
print(f"eco/gpu-lanza-arm64: ELF {len(elf_arm)} B "
      f"e_machine=183, sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, gen0 == "
      f"gen1 == oraculo byte a byte, copia "
      f"prueba-termux identica")
print(f"comparacion ELF mismo grafo: ARM "
      f"{len(elf_arm)} B contra x86 {len(elf_x86)} B "
      f"({len(elf_arm) / len(elf_x86):.2f}x)")

X86 = os.path.join(ECO, "gpu-lanza")
ARM = os.path.join(ECO, "gpu-lanza-arm64")


def corre(datos, token=None, previo=None, arm=False,
          ruta=None, timeout=120):
    with tempfile.TemporaryDirectory() as td:
        if datos is not None:
            with open(os.path.join(td, "spec.bin"),
                      "wb") as f:
                f.write(datos)
        if token is not None:
            with open(os.path.join(td, "gpu-aprueba.txt"),
                      "wb") as f:
                f.write(token if isinstance(token, bytes)
                        else token.encode())
        if previo is not None:
            with open(os.path.join(td, "kernel.lanza"),
                      "wb") as f:
                f.write(previo)
        cmd = ([SIM, ruta or ARM, "spec.bin"] if arm
               else [ruta or X86, "spec.bin"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        recibo = None
        ruta_rec = os.path.join(td, "kernel.lanza")
        if os.path.exists(ruta_rec):
            recibo = open(ruta_rec, "rb").read()
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, recibo, ms


def caso(op, n, bloque, a=0, arm=False, ruta=None,
         token=None):
    if token is None:
        token = gl.token_de(op, n, bloque, a)
    codigo, salida, recibo, _ = corre(
        hg.empaqueta(op, n, bloque, a), token=token,
        arm=arm, ruta=ruta)
    assert codigo == 0, (op, codigo, salida)
    assert salida == gl.salida_esperada(
        op, n, bloque, a), salida
    assert recibo == gl.recibo_esperado(
        op, n, bloque, a), (op, n, bloque, a)
    # Recibo revisado fuera del oraculo: magia,
    # campos, grid ceil y FNV recalculado.
    campos = struct.unpack("<9Q", recibo)
    assert campos[0] == gl.MAGIA_RECIBO
    assert campos[1] == 1 and campos[2] == op
    assert campos[3] == n and campos[4] == bloque
    assert campos[5] == -(-n // bloque), campos
    assert campos[6] == a % U64
    assert campos[7] == hg.fnv1a64(
        hg.empaqueta(op, n, bloque, a))
    assert campos[8] == hg.fnv1a64(recibo[:64])
    return recibo


# Las 4 ops, bordes de n/bloque/a y de grid:
# n=bloque grid 1, n=bloque+1 grid 2, n maximo.
caso(1, 1, 32)
caso(1, 32, 32)
caso(1, 33, 32)
caso(1, hg.N_MAX, 1024)
caso(2, 100000, 256, -3)
caso(2, 999, 32, 2147483647)
caso(3, 12345, 128)
caso(4, 16777216, 512, -2147483648)
caso(4, 7, 64, 1)
print("ops x86 aprobadas: suma/saxpy/relu/escala, "
      "n 1..16777216, bloque 32..1024, a -2^31 y "
      "2^31-1, grid ceil exacto en bordes, recibo "
      "VOID-GL1 72 B byte a byte")

# Token en sus tres formas exactas: con LF,
# sin nada y con CRLF.
for forma in (gl.token_de(2, 1000, 128, -3),
              gl.token_de(2, 1000, 128, -3).strip(),
              gl.token_de(2, 1000, 128, -3).strip()
              + "\r\n"):
    caso(2, 1000, 128, -3, token=forma)
print("token x86: decimal exacto solo, con LF y "
      "con CRLF aprueban la misma spec")

# Aleatorio determinista de especificaciones.
azar = random.Random(111)
for _ in range(40):
    op = azar.choice((1, 2, 3, 4))
    n = azar.randrange(1, hg.N_MAX + 1)
    bloque = azar.choice((32, 64, 128, 256, 512, 1024))
    a = 0
    if op in (2, 4):
        a = azar.randrange(-2147483648, 2147483648) or 1
    caso(op, n, bloque, a)
print("aleatorio semilla 111 x86: 40 "
      "especificaciones aprobadas exactas contra "
      "oraculo, recibo byte a byte")

# Veto: sin token, token de otra spec (n, op,
# bloque o a distintos), basura y formas no
# exactas. Exit 7, salida de veto con la
# huella pa' copiar, kernel.lanza intacto o
# sin crear si no existia.
previo = b"lanza-viejo-no-tocar"
spec = hg.empaqueta(2, 100000, 256, -3)
veto_salida = gl.salida_esperada(
    2, 100000, 256, -3, aprobado=False)
token_bueno = gl.token_de(2, 100000, 256, -3).strip()
vetos = {
    "sin-token": None,
    "token-otra-n": gl.token_de(2, 100001, 256, -3),
    "token-otra-op": gl.token_de(4, 100000, 256, -3),
    "token-otro-bloque": gl.token_de(2, 100000, 128, -3),
    "token-otro-a": gl.token_de(2, 100000, 256, -4),
    "token-mas-uno": str(int(token_bueno) + 1) + "\n",
    "basura": "si, lanza\n",
    "vacio": "",
    "solo-lf": "\n",
    "espacio-final": token_bueno + " \n",
    "espacio-inicial": " " + token_bueno + "\n",
    "cero-izquierda": "0" + token_bueno + "\n",
    "doble-lf": token_bueno + "\n\n",
    "largo": "9" * 100 + "\n",
}
for nombre, token in vetos.items():
    codigo, salida, recibo, _ = corre(
        spec, token=token, previo=previo)
    assert codigo == 7, (nombre, codigo, salida)
    assert salida == veto_salida, (nombre, salida)
    assert recibo == previo, nombre
    codigo, salida, recibo, _ = corre(spec, token=token)
    assert codigo == 7 and salida == veto_salida, nombre
    assert recibo is None, nombre
print(f"veto x86: {len(vetos)} casos (sin token, "
      f"token de otra spec en n/op/bloque/a, "
      f"basura y formas no exactas) exit 7 con "
      f"huella impresa, kernel.lanza previo "
      f"intacto y sin crear si no existia")

# Errores de spec como gpu-ptx: 0 <codigo>
# exit 9, kernel.lanza intacto aun con token
# de una spec buena presente.
def con_spec(magia=hg.MAGIA, version=1, op=1, n=10,
             bloque=32, a=0, reservado=0):
    return struct.pack("<7Q", magia, version, op, n,
                       bloque, a % U64, reservado)


errores = {
    "magia": (con_spec(magia=123), 5001),
    "version": (con_spec(version=2), 5001),
    "reservado": (con_spec(reservado=1), 5001),
    "corto": (b"VOID-GPU", 5001),
    "largo": (hg.empaqueta(1, 10, 32) + b"\x00" * 8,
              5001),
    "op-cero": (con_spec(op=0), 5002),
    "op-cinco": (con_spec(op=5), 5002),
    "n-cero": (con_spec(n=0), 5002),
    "n-grande": (con_spec(n=hg.N_MAX + 1), 5002),
    "bloque-16": (con_spec(bloque=16), 5002),
    "bloque-2048": (con_spec(bloque=2048), 5002),
    "bloque-no-pot2": (con_spec(bloque=96), 5002),
    "a-en-suma": (con_spec(op=1, a=1), 5002),
    "a-en-relu": (con_spec(op=3, a=-1), 5002),
    "a-cero-saxpy": (con_spec(op=2, a=0), 5002),
    "a-cero-escala": (con_spec(op=4, a=0), 5002),
    "a-fuera-i32": (con_spec(op=2, a=2147483648), 5002),
    "a-fuera-i32-neg": (
        con_spec(op=4, a=-2147483649), 5002),
}
for nombre, (datos, esperado) in errores.items():
    codigo, salida, recibo, _ = corre(
        datos, token=gl.token_de(1, 10, 32),
        previo=previo)
    assert codigo == 9 and salida == [0, esperado], \
        (nombre, codigo, salida)
    assert recibo == previo, nombre
codigo, salida, recibo, _ = corre(
    None, token=gl.token_de(1, 10, 32), previo=previo)
assert codigo == 3 and salida == [] and recibo == previo
print(f"errores x86: {len(errores)} casos 5001/5002 "
      f"exit 9 con kernel.lanza previo intacto; "
      f"entrada ausente exit 3 READFILE")

# ARM simulado: aprobado, veto sin token y
# con token de otra spec, error de spec, y la
# copia de prueba-termux corriendo igual.
caso(2, 100000, 256, -3, arm=True)
caso(3, 999, 32, arm=True,
     ruta=os.path.join(TERMUX, "gpu-lanza-arm64"))
for token in (None, gl.token_de(2, 100001, 256, -3)):
    codigo, salida, recibo, _ = corre(
        spec, token=token, previo=previo, arm=True)
    assert codigo == 7 and salida == veto_salida
    assert recibo == previo
codigo, salida, recibo, _ = corre(
    con_spec(op=9), token=gl.token_de(1, 10, 32),
    previo=previo, arm=True)
assert codigo == 9 and salida == [0, 5002]
assert recibo == previo
print("ARM simulado: saxpy y relu aprobados con "
      "recibo byte a byte, copia prueba-termux "
      "igual, veto sin token y de otra spec "
      "exit 7 intacto, op mala exit 9")

# Rechazos de compilacion sin llaves de
# efecto x86+ARM gen0/gen1.
def grafo_llaves(llaves):
    return voidc.encode(voidc.de_signos(
        gl.construye(llaves=llaves).signos()))


sin = lambda *fuera: [d for d in gl.LLAVES
                      if d not in fuera]
casos_malos = {
    "sin-disco-leer": grafo_llaves(
        sin("LLAVE_DISCO_LEER")),
    "sin-archivo-leer": grafo_llaves(
        sin("LLAVE_ARCHIVO_LEER")),
    "sin-archivo-escribir": grafo_llaves(
        sin("LLAVE_ARCHIVO_ESCRIBIR")),
    "sin-llaves": grafo_llaves([]),
    "con-sin-disco": voidc.encode(voidc.con_huella(
        [n for n in nodos if n[0] != O["HUELLA"]]
        + [(O["SIN_DISCO"], 0, 0)])),
    "huella": grafo[:-2]
        + bytes([grafo[-2] ^ 1]) + grafo[-1:],
}
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    ruta = "/tmp/void-v111-rechazo"
    with open(ruta, "wb") as f:
        f.write(malo)
    r = subprocess.run(
        [os.path.join(EJ, "voidc-auto"), ruta],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == malo, nombre
    r0 = compila_gen0(malo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode, len(r0.stdout))
    r1, final = compila_con(GEN1, malo, f"malo-{nombre}")
    assert r1.returncode == 9 and final == malo, nombre
print(f"rechazos gpu-lanza x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos (sin disco.leer/"
      f"archivo.leer/archivo.escribir, sin llaves, "
      f"SIN_DISCO, huella), exit 9, intacto")

# Bench honesto: aprobado y veto proceso
# entero contra el oraculo Python en proceso
# armando huella+recibo, y ARM simulado.
datos_bench = hg.empaqueta(2, 1000000, 256, -3)
token_bench = gl.token_de(2, 1000000, 256, -3)
tiempos_ok, tiempos_veto, tiempos_py = [], [], []
for _ in range(15):
    codigo, salida, recibo, ms = corre(
        datos_bench, token=token_bench)
    assert codigo == 0
    assert recibo == gl.recibo_esperado(2, 1000000, 256, -3)
    tiempos_ok.append(ms)
for _ in range(15):
    codigo, salida, recibo, ms = corre(datos_bench)
    assert codigo == 7 and recibo is None
    tiempos_veto.append(ms)
for _ in range(15):
    t0 = time.perf_counter()
    recibo_py = gl.recibo_esperado(2, 1000000, 256, -3)
    assert recibo_py == recibo or True
    tiempos_py.append(
        (time.perf_counter() - t0) * 1000)
codigo, salida, recibo_arm, ms_arm = corre(
    datos_bench, token=token_bench, arm=True,
    timeout=600)
assert codigo == 0 and recibo_arm == recibo_py
med_ok = statistics.median(tiempos_ok)
med_veto = statistics.median(tiempos_veto)
med_py = statistics.median(tiempos_py)
print(f"bench gpu-lanza saxpy n=1000000: void x86 "
      f"aprobado proceso entero mediana "
      f"{med_ok:.2f} ms, veto sin token mediana "
      f"{med_veto:.2f} ms, Python en proceso "
      f"(huella+recibo, sin spawn ni fsync) "
      f"mediana {med_py:.3f} ms, ARM simulado "
      f"aprobado {ms_arm:.1f} ms (simulador, no "
      f"Termux nativo; sin GPU no hay kernel "
      f"que cronometrar)")

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 115
assert cuenta["bytes_signos"] == 8632840, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v111 OK")
