#!/usr/bin/env python3
# Verifica void v86 TLS 1.3 en ARM: los mismos
# signos de eco/tls-cliente v85 (sin signos
# nuevos, sin programa nuevo en el catalogo)
# compilan a ELF AArch64 en gen0 (voidc-arm64,
# stdin -> stdout) y en gen1 autocompilado en
# signos (voidc-arm, in-place), byte a byte
# contra el oraculo hace_voidc_arm.compila_oraculo
# y entre si. El ELF ARM corre en el simulador
# AArch64 de verifica_v75 (socket/connect/
# sendto/read/close/clock_gettime/openat2/
# getrandom reales del host) contra OpenSSL
# local TLS 1.3: eco "void" cifrado, pin SPKI,
# CertificateVerify PSS y Finished en signos,
# azar fresco del kernel por corrida (ClientHello
# capturado: random y publica X25519 distintos
# aun pasando el mismo argv basura). Revocacion
# id 84 sale 0 1002 y sin lista 0 1003, antes de
# conectar; certificado distinto al pin sale
# 0 2001 sin datos de aplicacion. Sin llave azar,
# sin llave externa, sin llaves, con SIN_AZAR,
# con SIN_DISCO y huella alterada no compila en
# gen0 (exit 9, stdout vacio) ni en gen1 (exit 9,
# grafo intacto), y el oraculo tambien rechaza.
# Punto fijo ARM gen1 == gen2 == gen3 y x86
# voidc-auto recompilandose byte a byte; copias
# identicas en eco/ y prueba-termux/ de
# tls-cliente-arm64, voidc-arm y voidc-arm64.
# Bench honesto: ARM es simulador, no Termux
# nativo, su tiempo no mide el telefono.
# Regresion verifica_v85 completa (encadena
# v84..). Sin emojis.
import ast, hashlib, os, socket, ssl, statistics
import struct, subprocess, sys, tempfile
import threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_tls
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B), "
      f"sin signos nuevos en v86")

signos_tls = open(os.path.join(ECO, "tls-cliente.signos"),
                  encoding="utf-8").read()
assert signos_tls == hace_tls.construye().signos() + "\n"
nodos_tls = voidc.de_signos(signos_tls)
voidc.check_general(nodos_tls)
ops_tls = {op for op, a, b in nodos_tls}
assert O["AZAR"] in ops_tls and O["LLAVE_AZAR"] in ops_tls
assert O["EXTERNA"] in ops_tls
assert O["LLAVE_EXTERNA"] in ops_tls
assert O["READFILE"] not in ops_tls
assert O["LLAVE_DISCO_LEER"] not in ops_tls
grafo_tls = voidc.encode(nodos_tls)
print(f"eco/tls-cliente: {len(nodos_tls)} nodos, "
      f"{len(signos_tls.encode())} B signos, grafo "
      f"{len(grafo_tls)} B, llaves azar + externa")

# Simulador AArch64 de verifica_v75, mismo que
# v81/v83/v85: syscalls reales del host.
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
with open("/tmp/sim_arm64_v86.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v86",
                "/tmp/sim_arm64_v86.c"], check=True)
SIM = "/tmp/sim_arm64_v86"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v86-{nombre}.grafo"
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


# Punto fijo x86 y ELF x86 del mismo grafo.
signos_voidc = open(os.path.join(EJ, "voidc.signos"),
                    encoding="utf-8").read()
elf_fijo = compila_auto(signos_voidc, "/tmp/void-v86-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
elf_x86 = compila_auto(signos_tls, "/tmp/void-v86-tls-x86")
assert elf_x86 == open(os.path.join(ECO, "tls-cliente"),
                       "rb").read()
assert struct.unpack_from("<H", elf_x86, 18)[0] == 62
print(f"eco/tls-cliente x86: ELF {len(elf_x86)} B, "
      f"sha256 {hashlib.sha256(elf_x86).hexdigest()}")

# Punto fijo ARM: gen0 -> gen1 -> gen2 -> gen3.
datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
print(f"gen0 eco/voidc-arm64: {len(datos0)} B, sha256 "
      f"{hashlib.sha256(datos0).hexdigest()}, copia "
      f"prueba-termux identica")
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v86-gen1-arm64"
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
GEN2 = "/tmp/void-v86-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: {len(gen1)} B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()}, "
      f"copias eco/voidc-arm y prueba-termux")


def compila_arm(grafo, nombre):
    # Oraculo, gen0 y gen1 byte a byte entre si.
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 0 and r0.stdout == oraculo, \
        (nombre, r0.returncode, r0.stderr)
    r1, elf1 = compila_con(GEN1, grafo, nombre)
    assert r1.returncode == 0 and r1.stdout == b"", \
        (nombre, r1.returncode, r1.stderr)
    assert elf1 == oraculo, nombre
    assert oraculo[:4] == b"\x7fELF" and oraculo[4] == 2
    assert struct.unpack_from("<H", oraculo, 18)[0] == 183
    return oraculo


# El golpe v86: mismos signos TLS a ELF ARM64.
elf_arm = compila_arm(grafo_tls, "tls-arm64")
for destino in (os.path.join(ECO, "tls-cliente-arm64"),
                os.path.join(TERMUX, "tls-cliente-arm64")):
    with open(destino, "wb") as f:
        f.write(elf_arm)
    os.chmod(destino, 0o755)
print(f"eco/tls-cliente-arm64: ELF {len(elf_arm)} B "
      f"e_machine=183, sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, gen0 == "
      f"gen1 == oraculo byte a byte, copia "
      f"prueba-termux identica")
print(f"comparacion ELF mismo grafo: ARM "
      f"{len(elf_arm)} B contra x86 {len(elf_x86)} B "
      f"({len(elf_arm) / len(elf_x86):.2f}x, instruccion "
      f"fija de 4 B y plantillas EXTERNA/AZAR ARM)")


def servidor_openssl(puerto, cert_ruta=None,
                     clave_ruta=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(
        cert_ruta or os.path.join(ECO, "tls-cert.pem"),
        clave_ruta or os.path.join(ECO, "tls-clave.pem"))
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", puerto)); srv.listen(1)
    srv.settimeout(30)
    res = {}

    def atiende():
        try:
            conn, _ = srv.accept(); conn.settimeout(30)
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


def corre_arm(elf_ruta, revoca=b"", argv="-", timeout=120):
    # cwd temporal: solo la lista de revocacion
    # (revoca=None = sin lista, fail-closed). Sin
    # archivo de azar: el kernel manda.
    with tempfile.TemporaryDirectory() as td:
        if revoca is not None:
            with open(os.path.join(td, "void-externa.revoca"),
                      "wb") as f:
                f.write(revoca)
        t0 = time.perf_counter()
        r = subprocess.run([SIM, elf_ruta, argv],
                           capture_output=True, text=True,
                           cwd=td, timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
    return r.returncode, r.stdout.split(), ms, r.stderr


def corre_x86(cliente, revoca=b"", timeout=30):
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "void-externa.revoca"),
                  "wb") as f:
            f.write(revoca)
        t0 = time.perf_counter()
        r = subprocess.run([cliente], capture_output=True,
                           text=True, cwd=td, timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
    return r.returncode, r.stdout.split(), ms


# Eco verde ARM contra OpenSSL, dos corridas.
tiempos_arm = []
for corrida in range(2):
    hilo, res = servidor_openssl(hace_tls.PUERTO_CATALOGO)
    codigo, salida, ms, err = corre_arm(
        os.path.join(ECO, "tls-cliente-arm64"))
    hilo.join(10)
    assert codigo == 0, (codigo, salida, res, err)
    assert salida[:3] == ["1", "4", str(0x64696f76)], salida
    assert res["version"] == "TLSv1.3", res
    assert res["cipher"] == \
        "TLS_CHACHA20_POLY1305_SHA256", res
    assert res["recibido"] == b"void", res
    assert res["extra"] == b"", res
    tiempos_arm.append(ms)
    print(f"OpenSSL ARM simulado corrida {corrida}: eco "
          f"void TLSv1.3 ChaCha en {ms:.1f} ms de "
          f"simulador, salida {' '.join(salida)}")

# La copia de prueba-termux es el mismo ELF y
# tambien hace eco (en simulador; nativo Termux
# por medir en el telefono).
assert open(os.path.join(TERMUX, "tls-cliente-arm64"),
            "rb").read() == elf_arm
hilo, res = servidor_openssl(hace_tls.PUERTO_CATALOGO)
codigo, salida, ms, err = corre_arm(
    os.path.join(TERMUX, "tls-cliente-arm64"))
hilo.join(10)
assert codigo == 0 and res["recibido"] == b"void", \
    (codigo, salida, res, err)
print(f"copia prueba-termux/tls-cliente-arm64: eco "
      f"verde en simulador en {ms:.1f} ms")

# Revocacion y sin lista: fail-closed antes de
# conectar, sin servidor escuchando.
codigo, salida, _, _ = corre_arm(
    os.path.join(ECO, "tls-cliente-arm64"), revoca=b"84\n")
assert codigo == 9 and salida == ["0", "1002"], \
    (codigo, salida)
print("revocacion id 84 en ARM: 0 1002, exit 9")
codigo, salida, _, _ = corre_arm(
    os.path.join(ECO, "tls-cliente-arm64"), revoca=None)
assert codigo == 9 and salida == ["0", "1003"], \
    (codigo, salida)
print("sin lista de revocacion en ARM: 0 1003, "
      "exit 9, fail-closed")


def puerto_libre():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    puerto = s.getsockname()[1]; s.close()
    return puerto


# ClientHello ARM capturado en crudo: random y
# publica X25519 distintos entre corridas, aun
# pasando el mismo argv basura.
def captura_hello_arm(cliente, puerto):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", puerto)); srv.listen(1)
    srv.settimeout(30)
    datos = {}

    def atiende():
        try:
            conn, _ = srv.accept(); conn.settimeout(30)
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
        r = subprocess.run([SIM, cliente, basura], cwd=td,
                           capture_output=True, text=True,
                           timeout=120)
    hilo.join(10)
    registro = datos["registro"]
    return registro[11:43], registro[-32:], r.returncode


hellos = []
for corrida in range(2):
    puerto = puerto_libre()
    prog_ef = hace_tls.construye(puerto=puerto)
    grafo_ef = voidc.encode(voidc.de_signos(prog_ef.signos()))
    elf_ef = compila_arm(grafo_ef, f"tls-efimero-{corrida}")
    ruta_ef = "/tmp/void-v86-tls-efimero-arm64"
    with open(ruta_ef, "wb") as f:
        f.write(elf_ef)
    os.chmod(ruta_ef, 0o755)
    random_c, publica, codigo = captura_hello_arm(
        ruta_ef, puerto)
    assert len(random_c) == 32 and len(publica) == 32
    assert random_c != b"x" * 32
    hellos.append((random_c, publica))
    print(f"ClientHello ARM {corrida}: random "
          f"{random_c.hex()[:16]}... publica "
          f"{publica.hex()[:16]}... (cliente sale "
          f"{codigo} al cerrar el servidor crudo)")
assert hellos[0][0] != hellos[1][0]
assert hellos[0][1] != hellos[1][1]
print("azar TLS ARM distinto entre corridas: random "
      "y efimera no se reusan, argv ignorado")

# Certificado distinto: el pin SPKI rechaza en
# ARM con 2001 y el servidor no recibe aplicacion.
with tempfile.TemporaryDirectory() as td:
    cert_otro = os.path.join(td, "cert.pem")
    clave_otra = os.path.join(td, "clave.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", clave_otra, "-out", cert_otro,
         "-days", "3650", "-nodes", "-subj", "/CN=otro",
         "-addext", "subjectAltName=IP:127.0.0.1"],
        check=True, capture_output=True)
    puerto = puerto_libre()
    prog_otro = hace_tls.construye(puerto=puerto)
    grafo_otro = voidc.encode(
        voidc.de_signos(prog_otro.signos()))
    elf_otro = compila_arm(grafo_otro, "tls-otro")
    ruta_otro = "/tmp/void-v86-tls-otro-arm64"
    with open(ruta_otro, "wb") as f:
        f.write(elf_otro)
    os.chmod(ruta_otro, 0o755)
    hilo, res = servidor_openssl(puerto, cert_otro,
                                 clave_otra)
    codigo, salida, _, _ = corre_arm(ruta_otro)
    hilo.join(10)
    assert codigo == 9 and salida == ["0", "2001"], \
        (codigo, salida)
    assert res.get("recibido") in (None, b""), res
print("certificado distinto en ARM rechazado por "
      "pin SPKI: 0 2001, sin datos de aplicacion")

# Rechazos de compilacion ARM: sin llaves, con
# prohibiciones y huella alterada. Oraculo None,
# gen0 exit 9 sin stdout, gen1 exit 9 intacto.
def grafo_con(extra):
    base = [n for n in nodos_tls if n[0] != O["HUELLA"]]
    return voidc.encode(voidc.con_huella(base + extra))


casos_malos = {
    "sin-azar": voidc.encode(voidc.de_signos(
        hace_tls.construye(
            llaves=["LLAVE_EXTERNA"]).signos())),
    "sin-externa": voidc.encode(voidc.de_signos(
        hace_tls.construye(
            llaves=["LLAVE_AZAR"]).signos())),
    "sin-llaves": voidc.encode(voidc.de_signos(
        hace_tls.construye(llaves=[]).signos())),
    "con-sin-azar": grafo_con([(O["SIN_AZAR"], 0, 0)]),
    "con-sin-disco": grafo_con([(O["SIN_DISCO"], 0, 0)]),
    "huella": grafo_tls[:-2]
        + bytes([grafo_tls[-2] ^ 1]) + grafo_tls[-1:],
}
for nombre, grafo in casos_malos.items():
    assert hv.compila_oraculo(grafo) is None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode, len(r0.stdout))
    r1, final = compila_con(GEN1, grafo, f"malo-{nombre}")
    assert r1.returncode == 9 and final == grafo, nombre
print("rechazos TLS ARM gen0/gen1: sin llave azar, "
      "sin llave externa, sin llaves, SIN_AZAR, "
      "SIN_DISCO y huella alterada, exit 9")

# Bench honesto: handshake+eco ARM en simulador
# (pasos interpretados, no es el telefono) contra
# x86 nativo proceso entero y Python ssl en
# proceso. La verificacion no es la misma: void
# verifica pin SPKI + PSS + Finished en signos,
# Python ssl verifica cadena autofirmada.
for _ in range(5):
    hilo, res = servidor_openssl(hace_tls.PUERTO_CATALOGO)
    codigo, salida, ms, _ = corre_arm(
        os.path.join(ECO, "tls-cliente-arm64"))
    hilo.join(10)
    assert codigo == 0 and res["recibido"] == b"void"
    tiempos_arm.append(ms)
tiempos_x86 = []
for _ in range(7):
    hilo, res = servidor_openssl(hace_tls.PUERTO_CATALOGO)
    codigo, salida, ms = corre_x86(
        os.path.join(ECO, "tls-cliente"))
    hilo.join(10)
    assert codigo == 0 and res["recibido"] == b"void"
    tiempos_x86.append(ms)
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
            timeout=30) as crudo:
        with ctx.wrap_socket(crudo) as s:
            s.sendall(b"void")
            assert s.recv(100) == b"void"
    tiempos_py.append((time.perf_counter() - t0) * 1000)
    hilo.join(10)
    assert res["recibido"] == b"void"
print(f"bench handshake+eco: ARM simulado mediana "
      f"{statistics.median(tiempos_arm):.1f} ms "
      f"(simulador, no Termux nativo) contra x86 "
      f"nativo proceso entero mediana "
      f"{statistics.median(tiempos_x86):.1f} ms y "
      f"Python ssl en proceso mediana "
      f"{statistics.median(tiempos_py):.1f} ms")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v85.py")],
               check=True, timeout=3600)
print("regresion verifica_v85 completa verde "
      "(encadena v84..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v86 OK")
