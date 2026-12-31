#!/usr/bin/env python3
# void v92: producto IAM eco/iam-centinela en
# signos sin op nuevo. Usuarios binarios de
# argv[1] con disco.leer, propuestas por
# inactividad peligrosa/exceso de privilegio/
# sesiones con motivo, veto exit 7 sin token
# humano exacto ligado a la propuesta
# (iam-aprueba.txt en el cwd, archivo.leer) y
# ejecucion simulada con recibo FNV en
# iam-recibo.bin (archivo.escribir) solo con
# token exacto. Casos exactos contra oraculo
# Python, bordes de umbral, errores de formato,
# x86 por cadena signos y ARM gen0/gen1 byte a
# byte contra oraculo con copia prueba-termux,
# punto fijo x86/ARM, rechazos de compilacion
# sin llaves y regresion v91 completa. Sin
# emojis.
import ast, hashlib, os, random, statistics
import struct, subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_iam as hi
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS
U64 = 1 << 64

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
ent = [e for e in entradas
       if e["nombre"] == "eco/iam-centinela"]
assert ent and ent[0]["capacidades"] == \
    ("archivo.leer,archivo.escribir,disco.leer,"
     "humano.aprueba,memoria-indexada"), ent
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

signos = open(os.path.join(ECO, "iam-centinela.signos"),
              encoding="utf-8").read()
assert signos == hi.construye().signos() + "\n"
nodos = voidc.de_signos(signos)
voidc.check_general(nodos)
ops = {op for op, a, b in nodos}
for presente in ("READFILE", "ARCHIVO",
                 "LLAVE_DISCO_LEER",
                 "LLAVE_ARCHIVO_LEER",
                 "LLAVE_ARCHIVO_ESCRIBIR",
                 "HUMANO_APRUEBA", "SIN_RED_ENVIAR",
                 "SIN_AZAR", "REGISTRO", "ARENA"):
    assert O[presente] in ops, presente
for ausente in ("WRITEFILE", "LLAVE_DISCO_ESCRIBIR",
                "RED", "LLAVE_RED", "EXTERNA",
                "EXTERNA6", "AZAR", "LLAVE_AZAR",
                "HILO", "LLAVE_HILO", "TIEMPO"):
    assert O[ausente] not in ops, ausente
grafo = voidc.encode(nodos)
print(f"eco/iam-centinela: {len(nodos)} nodos, "
      f"{len(signos.encode())} B signos, grafo "
      f"{len(grafo)} B, llaves disco.leer + "
      f"archivo.leer/escribir + humano.aprueba, "
      f"sin red/azar/hilos/disco.escribir")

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
with open("/tmp/sim_arm64_v92.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v92",
                "/tmp/sim_arm64_v92.c"], check=True)
SIM = "/tmp/sim_arm64_v92"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v92-{nombre}.grafo"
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


# Punto fijo x86 y cadena signos del centinela.
elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v92-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
cadena = "/tmp/void-v92-cadena"
with open(cadena, "w", encoding="utf-8") as f:
    f.write(signos)
for herramienta in ("signos", "voidc-auto"):
    r = subprocess.run(
        [os.path.join(EJ, herramienta), cadena],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, (herramienta, r.stdout)
elf_x86 = open(cadena, "rb").read()
os.chmod(cadena, 0o755)
for destino in (os.path.join(ECO, "iam-centinela"),):
    with open(destino, "wb") as f:
        f.write(elf_x86)
    os.chmod(destino, 0o755)
assert struct.unpack_from("<H", elf_x86, 18)[0] == 62
print(f"eco/iam-centinela x86: ELF {len(elf_x86)} B, "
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
GEN1 = "/tmp/void-v92-gen1-arm64"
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
GEN2 = "/tmp/void-v92-gen2-arm64"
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


elf_arm = compila_arm(grafo, "iam-arm64")
for destino in (os.path.join(ECO, "iam-centinela-arm64"),
                os.path.join(TERMUX,
                             "iam-centinela-arm64")):
    with open(destino, "wb") as f:
        f.write(elf_arm)
    os.chmod(destino, 0o755)
print(f"eco/iam-centinela-arm64: ELF {len(elf_arm)} B "
      f"e_machine=183, sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, gen0 == "
      f"gen1 == oraculo byte a byte, copia "
      f"prueba-termux identica")
print(f"comparacion ELF mismo grafo: ARM "
      f"{len(elf_arm)} B contra x86 {len(elf_x86)} B "
      f"({len(elf_arm) / len(elf_x86):.2f}x)")

X86 = os.path.join(ECO, "iam-centinela")
ARM = os.path.join(ECO, "iam-centinela-arm64")


def corre(datos, aprueba=None, recibo_previo=None,
          arm=False, ruta=None, timeout=120):
    with tempfile.TemporaryDirectory() as td:
        if datos is not None:
            with open(os.path.join(td, "usuarios.bin"),
                      "wb") as f:
                f.write(datos)
        if aprueba is not None:
            with open(os.path.join(td, "iam-aprueba.txt"),
                      "wb") as f:
                f.write(aprueba)
        if recibo_previo is not None:
            with open(os.path.join(td, "iam-recibo.bin"),
                      "wb") as f:
                f.write(recibo_previo)
        cmd = ([SIM, ruta or ARM, "usuarios.bin"] if arm
               else [ruta or X86, "usuarios.bin"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        recibo = None
        ruta_rec = os.path.join(td, "iam-recibo.bin")
        if os.path.exists(ruta_rec):
            recibo = open(ruta_rec, "rb").read()
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, recibo, ms


def fnv(datos):
    h = 14695981039346656037
    for byte in datos:
        h = ((h ^ byte) * 1099511628211) % U64
    return h


def caso(registros, arm=False, ruta=None):
    datos = hi.empaqueta(registros)
    token = hi.analiza(registros)["token"]
    codigo, salida, recibo, _ = corre(
        datos, arm=arm, ruta=ruta)
    assert codigo == 7, (codigo, salida)
    assert salida == hi.salida_esperada(registros,
                                        False), salida
    assert recibo is None, recibo
    codigo, salida, recibo, _ = corre(
        datos, aprueba=f"{token}\n".encode(),
        arm=arm, ruta=ruta)
    assert codigo == 0, (codigo, salida)
    assert salida == hi.salida_esperada(registros,
                                        True), salida
    esperado = hi.recibo_de(registros)
    assert recibo == esperado, (len(recibo or b""),
                                len(esperado))
    # FNV del recibo recalculado fuera, sin oraculo.
    assert fnv(recibo[:-8]) == struct.unpack(
        "<Q", recibo[-8:])[0]
    return token


# Caso a mano: los 7 motivos y un usuario sano.
mano = [(1, 10, 1, 1, 0, 1), (2, 90, 1, 3, 120, 2),
        (3, 85, 1, 1, 95, 0), (4, 20, 1, 2, 200, 0),
        (5, 95, 1, 4, 0, 1), (6, 88, 1, 2, 3, 7),
        (7, 10, 0, 1, 30, 3), (8, 10, 0, 3, 30, 0),
        (9, 79, 1, 4, 89, 4)]
assert hi.analiza(mano)["propuestas"] == [
    (2, 3, 1), (3, 3, 2), (4, 3, 5), (5, 2, 3),
    (6, 1, 4), (7, 1, 6), (8, 2, 7)]
token_mano = caso(mano)
print(f"caso a mano x86: 7 propuestas motivos 1-7, "
      f"veto 7 sin token sin recibo, token "
      f"{token_mano} ejecuta simulado y recibo "
      f"{len(hi.recibo_de(mano))} B exacto con FNV")

# Bordes de umbral: justo abajo no, justo en si.
bordes = [(1, 100, 1, 3, 89, 0), (2, 100, 1, 3, 90, 0),
          (3, 79, 1, 1, 90, 0), (4, 80, 1, 1, 90, 0),
          (5, 10, 1, 1, 179, 0), (6, 10, 1, 1, 180, 0),
          (7, 80, 1, 3, 0, 0), (8, 80, 1, 4, 0, 0),
          (9, 80, 1, 1, 0, 4), (10, 80, 1, 1, 0, 5),
          (11, 0, 0, 2, 0, 0), (12, 0, 0, 3, 0, 0),
          (13, 0, 0, 4, 0, 1)]
assert hi.analiza(bordes)["propuestas"] == [
    (2, 3, 1), (4, 3, 2), (6, 3, 5), (8, 2, 3),
    (10, 1, 4), (12, 2, 7), (13, 1, 6)]
caso(bordes)
caso([])
caso([(1, 0, 1, 0, 0, 0), (2, 50, 1, 2, 10, 2)])
print("bordes x86: dias 89/90 y 179/180, riesgo "
      "79/80, privilegio 3/4, sesiones 4/5 exactos; "
      "vacio y sin propuestas veto/aprobado ok")

# Aleatorio determinista contra oraculo.
azar = random.Random(92)
regs = [(i + 1, azar.randrange(101),
         azar.randrange(2), azar.randrange(5),
         azar.randrange(400), azar.randrange(9))
        for i in range(1000)]
caso(regs)
print(f"aleatorio semilla 92 x86: 1000 usuarios, "
      f"{len(hi.analiza(regs)['propuestas'])} "
      f"propuestas exactas contra oraculo, recibo "
      f"byte a byte")

# Token: variantes que vetan y que aprueban.
datos_mano = hi.empaqueta(mano)
previo = b"recibo-viejo-no-tocar"
for nombre, aprueba in (
        ("basura", b"si dale\n"),
        ("token+1", f"{token_mano + 1}\n".encode()),
        ("con-espacio", f" {token_mano}\n".encode()),
        ("vacio", b""),
        ("largo", b"9" * 100),
        ("doble-linea",
         f"{token_mano}\n{token_mano}\n".encode())):
    codigo, salida, recibo, _ = corre(
        datos_mano, aprueba=aprueba,
        recibo_previo=previo)
    assert codigo == 7, (nombre, codigo, salida)
    assert salida == hi.salida_esperada(mano, False)
    assert recibo == previo, nombre
for nombre, aprueba in (
        ("sin-newline", str(token_mano).encode()),
        ("crlf", f"{token_mano}\r\n".encode())):
    codigo, salida, recibo, _ = corre(
        datos_mano, aprueba=aprueba,
        recibo_previo=previo)
    assert codigo == 0, (nombre, codigo, salida)
    assert recibo == hi.recibo_de(mano), nombre
print("token x86: basura/+1/espacio/vacio/largo/"
      "doble linea vetan sin tocar recibo previo; "
      "sin newline y CRLF aprueban exacto")

# Token ligado: cambia un registro y el token
# viejo ya no ejecuta.
cambiado = mano[:-1] + [(9, 80, 1, 4, 89, 5)]
assert hi.analiza(cambiado)["token"] != token_mano
codigo, salida, recibo, _ = corre(
    hi.empaqueta(cambiado),
    aprueba=f"{token_mano}\n".encode(),
    recibo_previo=previo)
assert codigo == 7 and recibo == previo
assert salida == hi.salida_esperada(cambiado, False)
print("token ligado a la propuesta: un registro "
      "cambiado invalida la aprobacion anterior, "
      "veto y recibo previo intacto")

# Errores de formato: 0 <codigo> exit 9, sin recibo.
def con_cabecera(magia=hi.MAGIA, version=1, n=1,
                 reservado=0, cuerpo=None):
    if cuerpo is None:
        cuerpo = struct.pack("<6Q", 1, 10, 1, 1, 0, 0)
    return struct.pack("<4Q", magia, version, n,
                       reservado) + cuerpo


errores = {
    "magia": (con_cabecera(magia=123), 4001),
    "version": (con_cabecera(version=2), 4001),
    "reservado": (con_cabecera(reservado=1), 4001),
    "corto": (b"VOID", 4001),
    "truncado": (datos_mano[:-8], 4002),
    "sobra": (datos_mano + b"\x00" * 8, 4002),
    "n-grande": (con_cabecera(n=hi.N_MAX + 1), 4002),
    "id-cero": (hi.empaqueta([(0, 10, 1, 1, 0, 0)]),
                4003),
    "id-duplicado": (hi.empaqueta(
        [(5, 10, 1, 1, 0, 0), (5, 10, 1, 1, 0, 0)]),
        4003),
    "id-desorden": (hi.empaqueta(
        [(5, 10, 1, 1, 0, 0), (4, 10, 1, 1, 0, 0)]),
        4003),
    "riesgo-101": (hi.empaqueta([(1, 101, 1, 1, 0, 0)]),
                   4003),
    "activo-2": (hi.empaqueta([(1, 10, 2, 1, 0, 0)]),
                 4003),
    "priv-5": (hi.empaqueta([(1, 10, 1, 5, 0, 0)]),
               4003),
    "dias-grande": (hi.empaqueta(
        [(1, 10, 1, 1, 36501, 0)]), 4003),
    "sesiones-grande": (hi.empaqueta(
        [(1, 10, 1, 1, 0, 10001)]), 4003),
}
for nombre, (datos, esperado) in errores.items():
    codigo, salida, recibo, _ = corre(datos)
    assert codigo == 9 and salida == [0, esperado], \
        (nombre, codigo, salida)
    assert recibo is None, nombre
codigo, salida, recibo, _ = corre(None)
assert codigo == 3 and salida == [] and recibo is None
print(f"errores x86: {len(errores)} casos 4001/4002/"
      f"4003 exit 9 sin recibo; entrada ausente "
      f"exit 3 de la plantilla READFILE")

# ARM simulado: mano veto/aprobado y copia Termux.
caso(mano, arm=True)
caso(mano, arm=True,
     ruta=os.path.join(TERMUX, "iam-centinela-arm64"))
codigo, salida, recibo, _ = corre(
    datos_mano, aprueba=b"basura\n", arm=True,
    recibo_previo=previo)
assert codigo == 7 and recibo == previo
print("ARM simulado: caso a mano veto/aprobado "
      "exacto con recibo, copia prueba-termux "
      "igual, token basura veta sin tocar recibo")

# Rechazos de compilacion sin llaves x86+ARM.
def grafo_llaves(llaves):
    return voidc.encode(voidc.de_signos(
        hi.construye(llaves=llaves).signos()))


sin = lambda *fuera: [d for d in hi.LLAVES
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
    ruta = "/tmp/void-v92-rechazo"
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
print(f"rechazos IAM x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos (sin disco.leer/"
      f"archivo.leer/archivo.escribir, sin llaves, "
      f"SIN_DISCO, huella), exit 9, intacto")
# Honesto: el nodo humano.aprueba es declaracion;
# sin el compila y la compuerta es el token.
assert hv.compila_oraculo(grafo_llaves(
    sin("HUMANO_APRUEBA"))) is not None
print("honesto: humano.aprueba es nodo declaracion "
      "(sin el compila); la compuerta real es el "
      "token exacto en corrida")

# Bench honesto: 100000 usuarios, 10 propuestas.
grandes = [(i + 1, 10, 1, 1, 0, 1)
           for i in range(hi.N_MAX)]
for k in range(10):
    grandes[k * 10000] = (k * 10000 + 1, 95, 1, 4,
                          200, 9)
datos_grandes = hi.empaqueta(grandes)
token_grande = hi.analiza(grandes)["token"]
tiempos_veto, tiempos_ok = [], []
for _ in range(15):
    codigo, salida, recibo, ms = corre(datos_grandes)
    assert codigo == 7 and recibo is None
    assert salida == hi.salida_esperada(grandes, False)
    tiempos_veto.append(ms)
for _ in range(15):
    codigo, salida, recibo, ms = corre(
        datos_grandes,
        aprueba=f"{token_grande}\n".encode())
    assert codigo == 0
    assert recibo == hi.recibo_de(grandes)
    tiempos_ok.append(ms)
tiempos_py = []
for _ in range(15):
    t0 = time.perf_counter()
    crudo = datos_grandes[32:]
    regs_py = [struct.unpack_from("<6Q", crudo, i * 48)
               for i in range(hi.N_MAX)]
    a_py = hi.analiza(regs_py)
    assert a_py["token"] == token_grande
    tiempos_py.append((time.perf_counter() - t0) * 1000)
codigo, salida, recibo, ms_arm = corre(
    datos_grandes, arm=True, timeout=600)
assert codigo == 7
assert salida == hi.salida_esperada(grandes, False)
print(f"bench 100000 usuarios/10 propuestas: void "
      f"x86 veto proceso entero mediana "
      f"{statistics.median(tiempos_veto):.2f} ms, "
      f"aprobado con recibo mediana "
      f"{statistics.median(tiempos_ok):.2f} ms, "
      f"Python en proceso (parseo+analiza, sin "
      f"spawn) mediana "
      f"{statistics.median(tiempos_py):.2f} ms, ARM "
      f"simulado veto {ms_arm:.1f} ms (simulador, "
      f"no Termux nativo)")

r = subprocess.run(
    [sys.executable, os.path.join(ECO,
                                  "verifica_v91.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v91 completa verde "
      "(encadena v90..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v92 OK")
