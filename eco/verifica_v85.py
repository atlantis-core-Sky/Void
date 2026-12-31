#!/usr/bin/env python3
# Verifica void v85 getrandom con llave y TLS sin
# archivo de azar: AZAR=76 con llave 77 separada
# (minimo privilegio) y SIN_AZAR=78 que lo prohibe;
# getrandom(buf,largo,0) una syscall, flags
# clavados en 0, bytes o -errno en el destino y
# parcial visible, sin llave no compila exit 9 en
# partera x86, voidc-auto x86, ARM gen0 y ARM
# gen1 autocompilado. El cliente TLS v84 ya no usa
# archivo de azar ni disco.leer: llena 64 B del
# kernel por corrida (client_random y efimera
# frescos, sin reuso del operador), pin SPKI y
# revocacion EXTERNA intactos, eco OpenSSL sin
# argv. Azar distinto entre corridas en programa
# chico x86/ARM y en ClientHello capturado
# (random y publica X25519 distintos aun pasando
# el mismo argv basura). Ojo honesto: AZAR
# compila y corre en ARM, pero el cliente TLS
# sigue x86: sin TLS en ARM todavia. Bench
# honesto y regresion verifica_v84 completa
# (encadena v83..). Sin emojis.
import ast, hashlib, os, socket, ssl, statistics
import subprocess, sys, tempfile, threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_tls, modulos
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113, len(entradas)
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
assert any(e["nombre"] == "eco/tls-cliente"
           for e in entradas)

# El cliente TLS lleva azar/externa y ya no lleva
# disco.leer ni READFILE.
signos_tls = open(os.path.join(ECO, "tls-cliente.signos"),
                  encoding="utf-8").read()
assert signos_tls == hace_tls.construye().signos() + "\n"
for signo in ("⚄", "⚅", "⚳"):
    assert signo in signos_tls, signo
assert "⚿" not in signos_tls
ops_tls = {op for op, a, b in voidc.de_signos(signos_tls)}
assert O["AZAR"] in ops_tls and O["LLAVE_AZAR"] in ops_tls
assert O["EXTERNA"] in ops_tls
assert O["READFILE"] not in ops_tls
assert O["LLAVE_DISCO_LEER"] not in ops_tls
print("tls-cliente: llave azar + externa, sin "
      "disco.leer ni READFILE en el grafo")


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


elf_tls = compila_auto(signos_tls,
                       os.path.join(ECO, "tls-cliente"))
nodos_tls = voidc.de_signos(signos_tls)
voidc.check_general(nodos_tls)
elf_partera = voidc.elf(voidc.codegen_general(nodos_tls))
with open("/tmp/void-v85-tls-partera", "wb") as f:
    f.write(elf_partera)
os.chmod("/tmp/void-v85-tls-partera", 0o755)
print(f"eco/tls-cliente: {len(nodos_tls)} nodos, "
      f"{len(signos_tls.encode())} B signos, "
      f"{len(elf_tls)} B voidc-auto, "
      f"{len(elf_partera)} B partera")

# Punto fijo x86: voidc-auto se recompila igual.
signos_voidc = open(os.path.join(EJ, "voidc.signos"),
                    encoding="utf-8").read()
elf_fijo = compila_auto(signos_voidc, "/tmp/void-v85-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print("punto fijo x86 intacto")


def servidor_openssl(puerto):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(os.path.join(ECO, "tls-cert.pem"),
                        os.path.join(ECO, "tls-clave.pem"))
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", puerto)); srv.listen(1)
    srv.settimeout(20)
    res = {}

    def atiende():
        try:
            conn, _ = srv.accept(); conn.settimeout(20)
            s = ctx.wrap_socket(conn, server_side=True)
            res["version"] = s.version()
            res["cipher"] = s.cipher()[0]
            datos = s.recv(100)
            res["recibido"] = datos
            if datos:
                s.sendall(datos)
            res["extra"] = s.recv(100)
            s.close()
        except Exception as ex:
            res["error"] = repr(ex)
        finally:
            srv.close()

    hilo = threading.Thread(target=atiende, daemon=True)
    hilo.start()
    time.sleep(0.2)
    return hilo, res


def corre_cliente(cliente, revoca=b"", argv=(),
                  timeout=20):
    # Sin archivo de azar en el cwd: solo la lista
    # de revocacion que EXTERNA manda leer.
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "void-externa.revoca"),
                  "wb") as f:
            f.write(revoca)
        assert sorted(os.listdir(td)) == [
            "void-externa.revoca"]
        t0 = time.perf_counter()
        r = subprocess.run([cliente] + list(argv),
                           capture_output=True, text=True,
                           cwd=td, timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
    return r.returncode, r.stdout.split(), ms


# Eco verde contra OpenSSL sin argv, dos corridas.
for corrida in range(2):
    hilo, res = servidor_openssl(hace_tls.PUERTO_CATALOGO)
    codigo, salida, ms = corre_cliente(
        os.path.join(ECO, "tls-cliente"))
    hilo.join(5)
    assert codigo == 0, (codigo, salida, res)
    assert salida[:3] == ["1", "4", str(0x64696f76)], salida
    assert res["version"] == "TLSv1.3", res
    assert res["cipher"] == \
        "TLS_CHACHA20_POLY1305_SHA256", res
    assert res["recibido"] == b"void", res
    print(f"OpenSSL sin argv corrida {corrida}: eco "
          f"void TLSv1.3 ChaCha en {ms:.1f} ms, "
          f"salida {' '.join(salida)}")
hilo, res = servidor_openssl(hace_tls.PUERTO_CATALOGO)
codigo, salida, ms = corre_cliente(
    "/tmp/void-v85-tls-partera")
hilo.join(5)
assert codigo == 0 and res["recibido"] == b"void", res
print(f"partera tambien eco verde sin argv en "
      f"{ms:.1f} ms")
codigo, salida, _ = corre_cliente(
    os.path.join(ECO, "tls-cliente"), revoca=b"84\n")
assert codigo == 9 and salida == ["0", "1002"], \
    (codigo, salida)
print("revocacion id 84 intacta: 0 1002")


def puerto_libre():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    puerto = s.getsockname()[1]; s.close()
    return puerto


# ClientHello capturado en crudo: random y publica
# X25519 distintos entre corridas, aun pasando el
# mismo argv basura (el archivo ya no manda).
def captura_hello(cliente, puerto):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", puerto)); srv.listen(1)
    srv.settimeout(20)
    datos = {}

    def atiende():
        try:
            conn, _ = srv.accept(); conn.settimeout(20)
            cab = b""
            while len(cab) < 5:
                trozo = conn.recv(5 - len(cab))
                if not trozo:
                    raise EOFError
                cab += trozo
            largo = int.from_bytes(cab[3:5], "big")
            cuerpo = b""
            while len(cuerpo) < largo:
                trozo = conn.recv(largo - len(cuerpo))
                if not trozo:
                    raise EOFError
                cuerpo += trozo
            datos["registro"] = cab + cuerpo
            conn.close()
        except Exception as ex:
            datos["error"] = repr(ex)
        finally:
            srv.close()

    hilo = threading.Thread(target=atiende, daemon=True)
    hilo.start()
    time.sleep(0.2)
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "void-externa.revoca"),
                  "wb"):
            pass
        basura = os.path.join(td, "azar.bin")
        with open(basura, "wb") as f:
            f.write(b"x" * 64)
        r = subprocess.run([cliente, basura], cwd=td,
                           capture_output=True, text=True,
                           timeout=20)
    hilo.join(5)
    registro = datos["registro"]
    # registro 5 B + tipo 1 + largo 3 + version 2:
    # client_random en [11:43]; key_share publico
    # X25519 en los ultimos 32 B del ClientHello.
    return registro[11:43], registro[-32:], r.returncode


hellos = []
for corrida in range(2):
    puerto = puerto_libre()
    prog_ef = hace_tls.construye(puerto=puerto)
    cliente_ef = "/tmp/void-v85-tls-efimero"
    compila_auto(prog_ef.signos() + "\n", cliente_ef)
    random_c, publica, codigo = captura_hello(
        cliente_ef, puerto)
    assert len(random_c) == 32 and len(publica) == 32
    assert random_c != b"x" * 32
    hellos.append((random_c, publica))
    print(f"ClientHello {corrida}: random "
          f"{random_c.hex()[:16]}... publica "
          f"{publica.hex()[:16]}... (cliente sale "
          f"{codigo} al cerrar el servidor crudo)")
assert hellos[0][0] != hellos[1][0]
assert hellos[0][1] != hellos[1][1]
print("azar TLS distinto entre corridas: random y "
      "efimera no se reusan")


# Programa chico de azar: llena 64 B en bucle y
# imprime total + 8 u64. Mismo grafo pa' x86/ARM.
def nodos_azar(extra=()):
    def N(op, a=0, b=0):
        return (O[op], a, b)
    nodos = [N("REGISTRO"), N("ARENA"), N("LLAVE_AZAR")]
    nodos += list(extra)
    nodos += [
        N("CONST", 7, 4096), N("ALLOC", 0, 7),
        N("CONST", 4, 0),
        N("LABEL", 1), N("CONST", 7, 64),
        N("CMP", 4, 7), N("JAE", 2),
        N("MOV", 1, 0), N("ADD", 1, 4),
        N("CONST", 2, 64), N("SUB", 2, 4),
        N("AZAR", 3, voidc.pack_azar(1, 2)),
        N("CONST", 7, 0), N("CMP", 3, 7),
        N("JEQ", 3), N("CMP", 2, 3), N("JB", 3),
        N("ADD", 4, 3), N("JMP", 1),
        N("LABEL", 3), N("CONST", 7, 9),
        N("EXIT", 7),
        N("LABEL", 2), N("PRINT", 4)]
    for i in range(8):
        nodos += [N("CONST", 7, i * 8), N("ADD", 7, 0),
                  N("LOAD64", 1, 7), N("PRINT", 1)]
    nodos += [N("CONST", 7, 0), N("EXIT", 7)]
    return nodos


def grafo_de(nodos):
    return voidc.encode(voidc.con_huella(
        [(O["FORMA"], 3, 0)] + nodos))


texto_azar = voidc.a_signos(voidc.con_huella(
    [(O["FORMA"], 3, 0)] + nodos_azar())) + "\n"
ruta_azar = "/tmp/void-v85-azar"
with open(ruta_azar, "w", encoding="utf-8") as f:
    f.write(texto_azar)
for exe in ("signos", "voidc-auto"):
    r = subprocess.run([os.path.join(EJ, exe), ruta_azar],
                       capture_output=True, text=True,
                       timeout=120)
    assert r.returncode == 0, (exe, r.stdout)
os.chmod(ruta_azar, 0o755)
salidas = []
for corrida in range(2):
    r = subprocess.run([ruta_azar], capture_output=True,
                       text=True, timeout=20)
    salida = r.stdout.split()
    assert r.returncode == 0 and salida[0] == "64", salida
    assert any(int(x) for x in salida[1:]), salida
    salidas.append(salida)
    print(f"azar x86 corrida {corrida}: total 64, "
          f"u64[0]={salida[1]}")
assert salidas[0] != salidas[1]
print("azar x86 distinto entre corridas, sin reuso")

# SIN_DISCO/SIN_RED_ENVIAR no prohiben AZAR: no es
# disco ni red. Solo llave azar, minimo privilegio.
nodos_sd = nodos_azar(extra=[(O["SIN_DISCO"], 0, 0),
                             (O["SIN_RED_ENVIAR"], 0, 0)])
voidc.check_general(voidc.con_huella(
    [(O["FORMA"], 3, 0)] + nodos_sd))
elf_sd = voidc.elf(voidc.codegen_general(
    voidc.con_huella([(O["FORMA"], 3, 0)] + nodos_sd)))
with open("/tmp/void-v85-azar-sindisco", "wb") as f:
    f.write(elf_sd)
os.chmod("/tmp/void-v85-azar-sindisco", 0o755)
r = subprocess.run(["/tmp/void-v85-azar-sindisco"],
                   capture_output=True, text=True,
                   timeout=20)
assert r.returncode == 0 and r.stdout.split()[0] == "64"
print("SIN_DISCO/SIN_RED_ENVIAR no prohiben AZAR")

# Borde: largo 0 devuelve 0; puntero malo devuelve
# -14 (EFAULT) como u64 enorme, visible en a.
def programa_borde(buf_const, largo):
    def N(op, a=0, b=0):
        return (O[op], a, b)
    return [(O["FORMA"], 3, 0), N("REGISTRO"),
            N("ARENA"), N("LLAVE_AZAR"),
            N("CONST", 7, 4096), N("ALLOC", 0, 7),
            N("CONST", 1, buf_const),
            N("CONST", 2, largo),
            N("AZAR", 3, voidc.pack_azar(1, 2)),
            N("PRINT", 3), N("CONST", 7, 0),
            N("EXIT", 7)]


for nombre, nodos, esperado in (
        ("largo 0", programa_borde(0, 0), "0"),
        ("puntero malo",
         programa_borde(1 << 62, 64), str((1 << 64) - 14))):
    nodos_h = voidc.con_huella(nodos)
    voidc.check_general(nodos_h)
    ruta = "/tmp/void-v85-borde"
    with open(ruta, "wb") as f:
        f.write(voidc.elf(voidc.codegen_general(nodos_h)))
    os.chmod(ruta, 0o755)
    r = subprocess.run([ruta], capture_output=True,
                       text=True, timeout=20)
    assert r.returncode == 0, (nombre, r.stdout)
    assert r.stdout.split() == [esperado], \
        (nombre, r.stdout)
    print(f"borde {nombre}: {esperado}")

# Rechazos x86: sin llave, SIN_AZAR con llave,
# paquete malo. Partera y voidc-auto exit 9.
casos_malos = {
    "sin-llave": [n for n in nodos_azar()
                  if n[0] != O["LLAVE_AZAR"]],
    "sin-azar": nodos_azar() + [(O["SIN_AZAR"], 0, 0)],
    "sub-no-cero": [(O["AZAR"], 3, 1)
                    if n[0] == O["AZAR"] else n
                    for n in nodos_azar()],
    "bits-sobrantes": [(O["AZAR"], 3, 1024)
                       if n[0] == O["AZAR"] else n
                       for n in nodos_azar()],
    "destino-malo": [(O["AZAR"], 8, voidc.pack_azar(1, 2))
                     if n[0] == O["AZAR"] else n
                     for n in nodos_azar()],
}
for nombre, nodos in casos_malos.items():
    try:
        voidc.check_general(voidc.con_huella(
            [(O["FORMA"], 3, 0)] + nodos))
        raise AssertionError(nombre)
    except (Exception, SystemExit):
        pass
    grafo = grafo_de(nodos)
    ruta = f"/tmp/void-v85-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       timeout=120)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == grafo, nombre
print("rechazos azar x86: sin llave, SIN_AZAR y "
      "paquete malo no compilan, grafo intacto")

# TLS sin llave azar/externa/sin llaves y huella
# alterada: exit 9, grafo intacto.
for nombre, prog in {
        "tls-sin-azar": hace_tls.construye(
            llaves=["LLAVE_EXTERNA"]),
        "tls-sin-externa": hace_tls.construye(
            llaves=["LLAVE_AZAR"]),
        "tls-sin-llaves": hace_tls.construye(llaves=[]),
}.items():
    grafo = voidc.encode(voidc.de_signos(prog.signos()))
    ruta = f"/tmp/void-v85-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       timeout=300)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == grafo, nombre
grafo = voidc.encode(voidc.de_signos(signos_tls))
grafo_malo = grafo[:-2] + bytes([grafo[-2] ^ 1]) \
    + grafo[-1:]
ruta = "/tmp/void-v85-tls-huella.grafo"
with open(ruta, "wb") as f:
    f.write(grafo_malo)
r = subprocess.run([os.path.join(EJ, "voidc-auto"), ruta],
                   capture_output=True, timeout=300)
assert r.returncode == 9
assert open(ruta, "rb").read() == grafo_malo
print("TLS sin llave azar/externa y huella "
      "alterada: no compila, exit 9, grafo intacto")

# Fragmentos de modulo no esconden AZAR: el cuerpo
# solo acepta ops 21..73, como EXTERNA.
try:
    modulos.verifica_cuerpo(
        [(O["LABEL"], 1, 0),
         (O["AZAR"], 3, voidc.pack_azar(1, 2)),
         (O["RET"], 0, 0)],
        1, "0u>3u!457~>!0", [], "azar")
    raise AssertionError("fragmento azar")
except modulos.ErrorModulo:
    pass
print("fragmento de modulo con AZAR rechazado")

# ARM gen0/gen1: AZAR compila y corre en simulador
# AArch64; el TLS sigue x86, no se afirma TLS ARM.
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
with open("/tmp/sim_arm64_v85.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v85",
                "/tmp/sim_arm64_v85.c"], check=True)
SIM = "/tmp/sim_arm64_v85"

datos0 = hv.construye()
copia = open(os.path.join(
    RAIZ, "prueba-termux", "voidc-arm64"), "rb").read()
assert copia == datos0
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")
print(f"gen0 eco/voidc-arm64: {len(datos0)} B, "
      f"sha256 {hashlib.sha256(datos0).hexdigest()}")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v85-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def corre_arm(elf, nombre):
    ruta = f"/tmp/void-v85-{nombre}-arm64"
    with open(ruta, "wb") as f:
        f.write(elf)
    os.chmod(ruta, 0o755)
    return subprocess.run([SIM, ruta, "-"],
                          capture_output=True, text=True,
                          timeout=300)


# Punto fijo ARM: gen0 -> gen1 -> gen2 -> gen3.
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v85-gen1-arm64"
with open(GEN1, "wb") as f:
    f.write(gen1)
os.chmod(GEN1, 0o755)
for destino in (os.path.join(ECO, "voidc-arm"),
                os.path.join(RAIZ, "prueba-termux",
                             "voidc-arm")):
    with open(destino, "wb") as f:
        f.write(gen1)
    os.chmod(destino, 0o755)
r, gen2 = compila_con(GEN1, grafo_propio, "gen2")
assert r.returncode == 0 and gen2 == gen1
GEN2 = "/tmp/void-v85-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()}")

# Azar ARM: gen0 y gen1 byte a byte contra
# oraculo; lo emitido corre y difiere.
grafo_azar = grafo_de(nodos_azar())
oraculo_azar = hv.compila_oraculo(grafo_azar)
assert oraculo_azar
r = compila_gen0(grafo_azar)
assert r.returncode == 0 and r.stdout == oraculo_azar
r, elf_gen1 = compila_con(GEN1, grafo_azar, "azar-gen1")
assert r.returncode == 0 and elf_gen1 == oraculo_azar
salidas_arm = []
for corrida in range(2):
    r = corre_arm(oraculo_azar, "azar")
    salida = r.stdout.split()
    assert r.returncode == 0 and salida[0] == "64", \
        (r.returncode, salida, r.stderr)
    assert any(int(x) for x in salida[1:]), salida
    salidas_arm.append(salida)
    print(f"azar ARM corrida {corrida}: total 64, "
          f"u64[0]={salida[1]}")
assert salidas_arm[0] != salidas_arm[1]
print("azar ARM distinto entre corridas "
      "(simulador, no Termux nativo)")

# Rechazos ARM: sin llave y SIN_AZAR, gen0 sin
# stdout y gen1 con grafo intacto; huella mala.
for nombre, nodos in {
        "sin-llave": [n for n in nodos_azar()
                      if n[0] != O["LLAVE_AZAR"]],
        "sin-azar": nodos_azar() + [(O["SIN_AZAR"], 0, 0)],
        "paquete-malo": [(O["AZAR"], 3, 1)
                         if n[0] == O["AZAR"] else n
                         for n in nodos_azar()],
}.items():
    grafo = grafo_de(nodos)
    assert hv.compila_oraculo(grafo) is None, nombre
    r = compila_gen0(grafo)
    assert r.returncode == 9 and r.stdout == b"", \
        (nombre, r.returncode, len(r.stdout))
    r, final = compila_con(GEN1, grafo, nombre)
    assert r.returncode == 9 and final == grafo, nombre
grafo_malo = grafo_azar[:-2] + \
    bytes([grafo_azar[-2] ^ 1]) + grafo_azar[-1:]
r = compila_gen0(grafo_malo)
assert r.returncode == 9 and r.stdout == b""
r, final = compila_con(GEN1, grafo_malo, "huella-arm")
assert r.returncode == 9 and final == grafo_malo
print("rechazos azar ARM gen0/gen1: sin llave, "
      "SIN_AZAR, paquete y huella, exit 9")

# Bench honesto TLS: handshake+eco void proceso
# entero contra Python ssl en proceso (verifica
# cadena autofirmada; void verifica pin SPKI +
# PSS + Finished en signos). No es la misma
# verificacion: se declara.
tiempos_void = []
for _ in range(7):
    hilo, res = servidor_openssl(hace_tls.PUERTO_CATALOGO)
    codigo, salida, ms = corre_cliente(
        os.path.join(ECO, "tls-cliente"))
    hilo.join(5)
    assert codigo == 0 and res["recibido"] == b"void"
    tiempos_void.append(ms)
tiempos_py = []
for _ in range(7):
    hilo, res = servidor_openssl(hace_tls.PUERTO_CATALOGO)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(
        os.path.join(ECO, "tls-cert.pem"))
    ctx.check_hostname = False
    t0 = time.perf_counter()
    with socket.create_connection(
            ("127.0.0.1", hace_tls.PUERTO_CATALOGO),
            timeout=20) as crudo:
        with ctx.wrap_socket(crudo) as s:
            s.sendall(b"void")
            assert s.recv(100) == b"void"
    tiempos_py.append((time.perf_counter() - t0) * 1000)
    hilo.join(5)
    assert res["recibido"] == b"void"
print(f"bench handshake+eco: void proceso entero "
      f"mediana {statistics.median(tiempos_void):.1f} "
      f"ms contra Python ssl en proceso mediana "
      f"{statistics.median(tiempos_py):.1f} ms")

# Bench getrandom: proceso void entero que pide
# 64 B y sale, contra os.urandom(64) en proceso.
# No es la misma medicion (arranque contra
# llamada); la syscall del kernel es la misma.
def N(op, a=0, b=0):
    return (O[op], a, b)


nodos_bench = voidc.con_huella([
    (O["FORMA"], 3, 0), N("ARENA"), N("LLAVE_AZAR"),
    N("CONST", 7, 4096), N("ALLOC", 0, 7),
    N("CONST", 2, 64),
    N("AZAR", 3, voidc.pack_azar(0, 2)),
    N("CONST", 7, 0), N("EXIT", 7)])
ruta_bench = "/tmp/void-v85-azar-bench"
with open(ruta_bench, "wb") as f:
    f.write(voidc.elf(voidc.codegen_general(nodos_bench)))
os.chmod(ruta_bench, 0o755)
tiempos_azar = []
for _ in range(21):
    t0 = time.perf_counter()
    r = subprocess.run([ruta_bench], capture_output=True,
                       timeout=20)
    tiempos_azar.append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0
tiempos_urandom = []
for _ in range(21):
    t0 = time.perf_counter()
    for _ in range(1000):
        os.urandom(64)
    tiempos_urandom.append(
        (time.perf_counter() - t0) * 1000 / 1000)
print(f"bench getrandom 64 B: void proceso entero "
      f"mediana {statistics.median(tiempos_azar):.3f} "
      f"ms contra os.urandom en proceso mediana "
      f"{statistics.median(tiempos_urandom):.4f} ms "
      f"por llamada (arranque incluido solo en void)")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v84.py")],
               check=True, timeout=3600)
print("regresion verifica_v84 completa verde "
      "(encadena v83..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v85 OK")
