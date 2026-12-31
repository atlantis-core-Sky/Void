#!/usr/bin/env python3
# void v104: rotacion de certificado sin
# recompilar, sin op nuevo. eco/tls-servidor-rota
# lee tls-cert-rota.pem/tls-clave-rota.pem del cwd
# con archivo.leer confinado, extrae el modulo del
# SPKI en signos y solo escucha 127.0.0.1:18451
# con llave red si la clave calza con el cert
# (no calza 2011 sin escuchar, cert malo/ausente
# 2013); eco/tls-cliente-rota lee pin SPKI/modulo
# de tls-pin-rota.txt VOID-PIN1 exacto del cwd con
# archivo.leer y valida antes de conectar al
# destino 127.0.0.1:18451 id 104 clavado en la
# llave EXTERNA con revocacion fail-closed (pin
# malo/ausente 2012 sin conectar, pin viejo contra
# cert rotado 2001, pin nuevo acepta, mismo ELF).
# Verifica catalogo/cuenta, viejos intactos,
# privadas fuera de signos/catalogo, punto fijo
# x86/ARM, cadena signos->grafo->voidc-auto, ARM
# gen0/gen1 byte a byte, rotacion A->B con hash de
# ELF intacto, mismatch, interop OpenSSL en ambas
# direcciones, ARM simulado, rechazos sin llaves,
# bench honesto y regresion v103. Honesto: rotar
# exige reiniciar el proceso, sin recarga en
# caliente ni doble pin de transicion, un cert
# RSA-2048 sin cadena, limites TLS v84/v89, ARM
# en simulador no Termux nativo. Sin emojis.
import ast, base64, hashlib, os, select, shutil
import socket, ssl, statistics, struct, subprocess
import sys, tempfile, threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_iam_idp as hi
import hace_tls as ht
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
assert por_nombre["eco/tls-cliente-rota"][
    "capacidades"] == \
    "azar,red-externa,archivo.leer,memoria-indexada"
assert por_nombre["eco/tls-servidor-rota"][
    "capacidades"] == \
    "azar,red,archivo.leer,memoria-indexada"
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

# Certificado B de rotacion, generado en temp:
# nunca entra al repo ni al grafo.
TD = tempfile.TemporaryDirectory()
CERT_B = os.path.join(TD.name, "certB.pem")
CLAVE_B = os.path.join(TD.name, "claveB.pem")
t0 = time.perf_counter()
subprocess.run(
    ["openssl", "req", "-x509", "-newkey", "rsa:2048",
     "-keyout", CLAVE_B, "-out", CERT_B, "-days",
     "3650", "-nodes", "-subj", "/CN=void-tls-rota",
     "-addext", "subjectAltName=IP:127.0.0.1"],
    check=True, capture_output=True)
ms_genera_b = (time.perf_counter() - t0) * 1000
os.chmod(CLAVE_B, 0o600)
cert_a, _, pin_a, n_a = ht.lee_cert()
cert_b, _, pin_b, n_b = ht.lee_cert_archivo(CERT_B)
assert pin_a != pin_b and n_a != n_b
_, _, d_a = ht.lee_clave_privada()
_, _, d_b = ht.lee_clave_privada(CLAVE_B)
print(f"cert A {len(cert_a)} B pin {pin_a.hex()[:16]}.. "
      f"cert B {len(cert_b)} B pin {pin_b.hex()[:16]}.. "
      f"generar B con OpenSSL {ms_genera_b:.0f} ms")

prog_cli = ht.construye_rota()
texto_cli = open(os.path.join(
    ECO, "tls-cliente-rota.signos"),
    encoding="utf-8").read()
assert texto_cli == prog_cli.signos() + "\n"
nodos_cli = voidc.de_signos(texto_cli)
voidc.check_general(nodos_cli)
grafo_cli = voidc.encode(nodos_cli)
print(f"eco/tls-cliente-rota: {len(nodos_cli)} nodos, "
      f"{len(texto_cli.encode())} B signos, grafo "
      f"{len(grafo_cli)} B")
prog_srv = ht.construye_servidor_rota()
texto_srv = open(os.path.join(
    ECO, "tls-servidor-rota.signos"),
    encoding="utf-8").read()
assert texto_srv == prog_srv.signos() + "\n"
nodos_srv = voidc.de_signos(texto_srv)
voidc.check_general(nodos_srv)
grafo_srv = voidc.encode(nodos_srv)
print(f"eco/tls-servidor-rota: {len(nodos_srv)} nodos, "
      f"{len(texto_srv.encode())} B signos, grafo "
      f"{len(grafo_srv)} B")
# Los fijos y el IdP v103 quedan nodo a nodo.
for nombre, prog in (
        ("tls-cliente", ht.construye()),
        ("tls-servidor", ht.construye_servidor()),
        ("tls-cliente6", ht.construye6()),
        ("tls-servidor6", ht.construye_servidor6()),
        ("idp-tls-par6", hi.construye_servidor(ipv6=True)),
        ("iam-idp-tls6", hi.construye_cliente(ipv6=True))):
    assert open(os.path.join(
        ECO, nombre + ".signos"),
        encoding="utf-8").read() == prog.signos() + "\n", \
        nombre
catalogo_eco = open(os.path.join(ECO, "catalogo.eco"),
                    encoding="utf-8").read()
for datos in (texto_cli, texto_srv, catalogo_eco):
    assert f"{d_a:0512x}" not in datos
    assert f"{d_b:0512x}" not in datos
    assert "tls-clave-rota" not in datos
    assert "tls-clave.pem" not in datos
for datos in (texto_cli, texto_srv):
    assert pin_a.hex() not in datos
    assert pin_b.hex() not in datos
    assert f"{n_a:0512x}" not in datos
    assert f"{n_b:0512x}" not in datos
    assert base64.b64encode(cert_b).decode() not in datos
print("privadas/pin/modulo/cert fuera de signos rota "
      "y catalogo; fijos v84/v89/v91/v95 e IdP v103 "
      "intactos")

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
sim_c = sim_c.replace("mem[64*1024*1024]",
                      "mem[256*1024*1024]")
sim_c = sim_c.replace("cap=4000000000LL",
                      "cap=60000000000LL")
with open("/tmp/sim_arm64_v104.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v104",
                "/tmp/sim_arm64_v104.c"], check=True)
SIM = "/tmp/sim_arm64_v104"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(g):
    return subprocess.run([SIM, VOIDC_ARM], input=g,
                          capture_output=True,
                          timeout=300)


def compila_con(compilador, g, nombre):
    ruta = f"/tmp/void-v104-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(g)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def compila_auto(signos_texto, destino):
    g = voidc.encode(voidc.de_signos(signos_texto))
    ruta = destino + ".grafo"
    with open(ruta, "wb") as f:
        f.write(g)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, (r.returncode, r.stdout)
    elf = open(ruta, "rb").read()
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    return elf


auto = open(os.path.join(EJ, "voidc-auto"), "rb").read()
for gen in (2, 3):
    elf = compila_auto(
        open(os.path.join(EJ, "voidc.signos"),
             encoding="utf-8").read(),
        f"/tmp/void-v104-fijo{gen}")
    assert elf == auto, gen
print(f"punto fijo x86: voidc-auto {len(auto)} B "
      f"sha256 {hashlib.sha256(auto).hexdigest()} "
      f"gen2 y gen3 byte a byte")


def compila_cadena(signos_texto, nombre, destino):
    cadena = f"/tmp/void-v104-{nombre}-cadena"
    with open(cadena, "w", encoding="utf-8") as f:
        f.write(signos_texto)
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), cadena],
            capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, (herramienta, r.stdout)
    elf = open(cadena, "rb").read()
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    assert struct.unpack_from("<H", elf, 18)[0] == 62
    print(f"eco/{nombre} x86: ELF {len(elf)} B, "
          f"sha256 {hashlib.sha256(elf).hexdigest()}, "
          f"cadena signos->grafo->voidc-auto ok")
    return elf


SERVIDOR = os.path.join(ECO, "tls-servidor-rota")
elf_srv = compila_cadena(texto_srv, "tls-servidor-rota",
                         SERVIDOR)
CLIENTE = os.path.join(ECO, "tls-cliente-rota")
elf_cli = compila_cadena(texto_cli, "tls-cliente-rota",
                         CLIENTE)
hash_srv = hashlib.sha256(elf_srv).hexdigest()
hash_cli = hashlib.sha256(elf_cli).hexdigest()

datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v104-gen1-arm64"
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
GEN2 = "/tmp/void-v104-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()}")


def compila_arm(g, nombre, destino):
    oraculo = hv.compila_oraculo(g)
    assert oraculo is not None, nombre
    r0 = compila_gen0(g)
    assert r0.returncode == 0 and \
        r0.stdout == oraculo, nombre
    r1, elf = compila_con(GEN1, g, nombre)
    assert r1.returncode == 0 and r1.stdout == b"", \
        nombre
    assert elf == oraculo, nombre
    assert struct.unpack_from("<H", elf, 18)[0] == 183
    for dest in (destino, os.path.join(
            TERMUX, os.path.basename(destino))):
        with open(dest, "wb") as f:
            f.write(elf)
        os.chmod(dest, 0o755)
    print(f"eco/{nombre}-arm64: ELF {len(elf)} B, "
          f"sha256 {hashlib.sha256(elf).hexdigest()}, "
          f"gen0 == gen1 == oraculo byte a byte, "
          f"copia prueba-termux identica")
    return elf


SERVIDOR_ARM = os.path.join(
    ECO, "tls-servidor-rota-arm64")
elf_srv_arm = compila_arm(grafo_srv, "tls-servidor-rota",
                          SERVIDOR_ARM)
CLIENTE_ARM = os.path.join(ECO, "tls-cliente-rota-arm64")
elf_cli_arm = compila_arm(grafo_cli, "tls-cliente-rota",
                          CLIENTE_ARM)
print(f"comparacion ELF tls-servidor-rota: ARM "
      f"{len(elf_srv_arm)} B contra x86 {len(elf_srv)} B "
      f"({len(elf_srv_arm) / len(elf_srv):.2f}x); "
      f"tls-cliente-rota: ARM {len(elf_cli_arm)} B "
      f"contra x86 {len(elf_cli)} B "
      f"({len(elf_cli_arm) / len(elf_cli):.2f}x)")

# --- corrida x86: rotacion A -> B mismo ELF -------
SRV = os.path.join(TD.name, "srv")
CLI = os.path.join(TD.name, "cli")
os.makedirs(SRV)
os.makedirs(CLI)
CERT_A = os.path.join(ECO, "tls-cert.pem")
CLAVE_A = os.path.join(ECO, "tls-clave.pem")


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def pon_srv(cert_ruta, clave_ruta):
    shutil.copy(cert_ruta,
                os.path.join(SRV, "tls-cert-rota.pem"))
    destino = os.path.join(SRV, "tls-clave-rota.pem")
    shutil.copy(clave_ruta, destino)
    os.chmod(destino, 0o600)


def pon_pin(pin, n, revoca=b""):
    escribe(os.path.join(CLI, "tls-pin-rota.txt"),
            ht.pin_archivo(pin, n))
    escribe(os.path.join(CLI, "void-externa.revoca"),
            revoca)


def lee_linea(proc, timeout=120):
    # Sin buffer de Python: no perder lineas del
    # servidor entre readline y communicate.
    datos = b""
    fin = time.time() + timeout
    while not datos.endswith(b"\n"):
        queda = fin - time.time()
        assert queda > 0, "timeout esperando servidor"
        listo, _, _ = select.select(
            [proc.stdout], [], [], queda)
        assert listo, "timeout esperando servidor"
        trozo = os.read(proc.stdout.fileno(), 1)
        assert trozo, "servidor cerro sin linea"
        datos += trozo
    return datos.decode().strip()


def lanza_srv(arm=False):
    cmd = [SIM, SERVIDOR_ARM] if arm else [SERVIDOR]
    proc = subprocess.Popen(
        cmd, cwd=SRV, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE)
    linea = lee_linea(proc, timeout=300 if arm else 60)
    assert linea == str(ht.PUERTO_ROTA), linea
    return proc


def cierra_srv(proc, timeout=120):
    out, err = proc.communicate(timeout=timeout)
    return proc.returncode, \
        [int(x) for x in out.decode().split()], err


def corre_cli(arm=False, timeout=120):
    cmd = [SIM, CLIENTE_ARM] if arm else [CLIENTE]
    t0 = time.perf_counter()
    r = subprocess.run(cmd, capture_output=True,
                       text=True, cwd=CLI,
                       timeout=timeout)
    ms = (time.perf_counter() - t0) * 1000
    return r.returncode, \
        [int(x) for x in r.stdout.split()], ms


def eco_ok(etiqueta):
    proc = lanza_srv()
    codigo, salida, ms = corre_cli()
    assert codigo == 0, (etiqueta, codigo, salida)
    assert salida[:3] == [1, 4, 1684631414], salida
    assert len(salida) == 5, salida
    codigo_srv, salida_srv, _ = cierra_srv(proc)
    assert codigo_srv == 0, (etiqueta, salida_srv)
    assert salida_srv == [1, 4], salida_srv
    return ms


pon_srv(CERT_A, CLAVE_A)
pon_pin(pin_a, n_a)
ms_a = eco_ok("A")
print(f"antes de rotar: cert A + pin A eco void "
      f"exacto en {ms_a:.0f} ms, ELF srv "
      f"{hash_srv[:16]}.. cli {hash_cli[:16]}..")

# Rotacion: solo cambian archivos del cwd.
pon_srv(CERT_B, CLAVE_B)
proc = lanza_srv()
codigo, salida, _ = corre_cli()   # pin A viejo
assert codigo == 9 and salida == [0, 2001], salida
codigo_srv, salida_srv, _ = cierra_srv(proc)
assert codigo_srv == 9, salida_srv
assert salida_srv == [0, 2009], salida_srv
print("tras rotar a cert B: pin viejo A rechazado "
      "2001 sin aplicacion, servidor cuenta EOF 2009")

# Mismo servidor B: pin archivo malo y revocacion
# no consumen la conexion; pin nuevo acepta.
proc = lanza_srv()
escribe(os.path.join(CLI, "tls-pin-rota.txt"),
        b"VOID-PIN1\n" + pin_b.hex().upper().encode()
        + b"\n" + f"{n_b:0512x}".encode() + b"\n")
codigo, salida, _ = corre_cli()
assert codigo == 9 and salida == [0, 2012], salida
pon_pin(pin_b, n_b, revoca=b"104\n")
codigo, salida, _ = corre_cli()
assert codigo == 9 and salida == [0, 1002], salida
os.remove(os.path.join(CLI, "void-externa.revoca"))
codigo, salida, _ = corre_cli()
assert codigo == 9 and salida == [0, 1003], salida
pon_pin(pin_b, n_b)
codigo, salida, ms_b = corre_cli()
assert codigo == 0, (codigo, salida)
assert salida[:3] == [1, 4, 1684631414], salida
codigo_srv, salida_srv, _ = cierra_srv(proc)
assert codigo_srv == 0 and salida_srv == [1, 4]
assert hashlib.sha256(open(
    SERVIDOR, "rb").read()).hexdigest() == hash_srv
assert hashlib.sha256(open(
    CLIENTE, "rb").read()).hexdigest() == hash_cli
print(f"pin nuevo B aceptado eco exacto en "
      f"{ms_b:.0f} ms con el mismo ELF (hash srv/cli "
      f"intactos); pin malo 2012 y revocacion "
      f"1002/1003 no consumieron la conexion")

# Cert/clave que no coinciden: sin escuchar.
for etiqueta, cert_ruta, clave_ruta in (
        ("cert B + clave A", CERT_B, CLAVE_A),
        ("cert A + clave B", CERT_A, CLAVE_B)):
    pon_srv(cert_ruta, clave_ruta)
    r = subprocess.run([SERVIDOR], capture_output=True,
                       text=True, cwd=SRV, timeout=60)
    assert r.returncode == 9, (etiqueta, r.stdout)
    assert [int(x) for x in r.stdout.split()] == \
        [0, 2011], (etiqueta, r.stdout)
    try:
        socket.create_connection(
            ("127.0.0.1", ht.PUERTO_ROTA),
            timeout=3).close()
        raise AssertionError("escuchando tras mismatch")
    except ConnectionRefusedError:
        pass
print("cert/clave que no coinciden (ambos sentidos): "
      "0 2011 exit 9 sin escuchar")

# Cert ausente/malo y clave ausente: sin escuchar.
pon_srv(CERT_B, CLAVE_B)
os.remove(os.path.join(SRV, "tls-cert-rota.pem"))
r = subprocess.run([SERVIDOR], capture_output=True,
                   text=True, cwd=SRV, timeout=60)
assert r.returncode == 9
assert [int(x) for x in r.stdout.split()] == [0, 2013]
escribe(os.path.join(SRV, "tls-cert-rota.pem"),
        b"-----BEGIN CERTIFICATE-----\nAAAA\n"
        b"-----END CERTIFICATE-----\n")
r = subprocess.run([SERVIDOR], capture_output=True,
                   text=True, cwd=SRV, timeout=60)
assert r.returncode == 9
assert [int(x) for x in r.stdout.split()] == [0, 2013]
pon_srv(CERT_B, CLAVE_B)
os.remove(os.path.join(SRV, "tls-clave-rota.pem"))
r = subprocess.run([SERVIDOR], capture_output=True,
                   text=True, cwd=SRV, timeout=60)
assert r.returncode == 9
assert [int(x) for x in r.stdout.split()] == [0, 2011]
print("cert ausente/malo 0 2013 y clave ausente "
      "0 2011, exit 9 sin escuchar")

# Pin ausente/malo sin servidor: 2012 antes de
# conectar (si conectara saldria 111).
pon_pin(pin_b, n_b)
os.remove(os.path.join(CLI, "tls-pin-rota.txt"))
codigo, salida, _ = corre_cli()
assert codigo == 9 and salida == [0, 2012], salida
variantes = {
    "magia": b"VOID-PIN2\n" + pin_b.hex().encode()
             + b"\n" + f"{n_b:0512x}".encode() + b"\n",
    "corto": ht.pin_archivo(pin_b, n_b)[:-1],
    "pin-cero": ht.pin_archivo(bytes(32), n_b),
    "modulo-par": b"VOID-PIN1\n" + pin_b.hex().encode()
                  + b"\n" + f"{n_b - 1:0512x}".encode()
                  + b"\n",
    "modulo-chico": b"VOID-PIN1\n"
                    + pin_b.hex().encode() + b"\n"
                    + f"{n_b >> 1:0512x}".encode()
                    + b"\n",
}
# pin-cero lo rechaza el programa, no el formato:
# pin_archivo lo emite igual pa' la prueba.
for nombre, datos in variantes.items():
    escribe(os.path.join(CLI, "tls-pin-rota.txt"), datos)
    escribe(os.path.join(CLI, "void-externa.revoca"),
            b"")
    codigo, salida, _ = corre_cli()
    assert codigo == 9 and salida == [0, 2012], \
        (nombre, salida)
print(f"pin ausente y {len(variantes)} variantes "
      f"malas (magia/corto/pin cero/modulo par/"
      f"chico): 0 2012 sin conectar")

# Interop OpenSSL con el cert rotado B.
pon_srv(CERT_B, CLAVE_B)
proc = lanza_srv()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.load_verify_locations(CERT_B)
with socket.create_connection(
        ("127.0.0.1", ht.PUERTO_ROTA), timeout=30) as crudo:
    with ctx.wrap_socket(
            crudo, server_hostname="127.0.0.1") as s:
        assert s.version() == "TLSv1.3", s.version()
        assert "CHACHA20" in s.cipher()[0], s.cipher()
        s.sendall(b"void")
        assert s.recv(100) == b"void"
        try:
            s.unwrap()
        except (ssl.SSLError, OSError):
            pass
codigo_srv, salida_srv, _ = cierra_srv(proc)
assert codigo_srv == 0 and salida_srv == [1, 4], \
    (codigo_srv, salida_srv)
print("interop: servidor-rota cert B contra Python "
      "ssl verificando cadena/nombre, eco exacto")

pon_pin(pin_b, n_b)
ctx_srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx_srv.minimum_version = ssl.TLSVersion.TLSv1_3
ctx_srv.maximum_version = ssl.TLSVersion.TLSv1_3
ctx_srv.load_cert_chain(CERT_B, CLAVE_B)
srv_py = socket.socket()
srv_py.setsockopt(socket.SOL_SOCKET,
                  socket.SO_REUSEADDR, 1)
srv_py.bind(("127.0.0.1", ht.PUERTO_ROTA))
srv_py.listen(1)
srv_py.settimeout(30)
res_py = {}


def atiende_py():
    try:
        conn, _ = srv_py.accept()
        conn.settimeout(30)
        s = ctx_srv.wrap_socket(conn, server_side=True)
        res_py["version"] = s.version()
        res_py["cipher"] = s.cipher()[0]
        datos = s.recv(100)
        res_py["recibido"] = datos
        if datos:
            s.sendall(datos)
        s.close()
    except Exception as ex:
        res_py["error"] = repr(ex)
    finally:
        srv_py.close()


hilo = threading.Thread(target=atiende_py, daemon=True)
hilo.start()
time.sleep(0.2)
codigo, salida, _ = corre_cli()
hilo.join(10)
assert codigo == 0, (codigo, salida)
assert res_py.get("version") == "TLSv1.3", res_py
assert "CHACHA20" in res_py.get("cipher", ""), res_py
assert res_py.get("recibido") == b"void", res_py
print("interop: cliente-rota pin B contra servidor "
      "OpenSSL cert B, eco exacto")

# ARM simulado: flujo B completo, mismatch y pin
# malo fail-closed.
pon_srv(CERT_B, CLAVE_B)
pon_pin(pin_b, n_b)
proc = lanza_srv(arm=True)
codigo, salida, ms_arm = corre_cli(arm=True,
                                   timeout=900)
assert codigo == 0, (codigo, salida)
assert salida[:3] == [1, 4, 1684631414], salida
codigo_srv, salida_srv, _ = cierra_srv(proc,
                                       timeout=900)
assert codigo_srv == 0 and salida_srv == [1, 4]
print(f"ARM simulado cert B + pin B eco exacto, "
      f"cliente {ms_arm:.0f} ms en simulador")
pon_srv(CERT_B, CLAVE_A)
r = subprocess.run([SIM, SERVIDOR_ARM],
                   capture_output=True, text=True,
                   cwd=SRV, timeout=300)
assert r.returncode == 9, r.stdout
assert [int(x) for x in r.stdout.split()] == [0, 2011]
escribe(os.path.join(CLI, "tls-pin-rota.txt"),
        b"basura")
codigo, salida, _ = corre_cli(arm=True, timeout=300)
assert codigo == 9 and salida == [0, 2012], salida
print("ARM simulado mismatch cert/clave 0 2011 sin "
      "escuchar y pin malo 0 2012 sin conectar")

# Rechazos de compilacion sin llaves/prohibiciones.
def sin_llave(fuera, base):
    nodos_m = [x for x in base.nodes
               if x[0] != O[fuera]]
    return voidc.encode(voidc.con_huella(nodos_m))


def con_prohibicion(prohibicion, texto_base):
    nodos_m = voidc.de_signos(texto_base)
    return voidc.encode(voidc.con_huella(
        [x for x in nodos_m if x[0] != O["HUELLA"]]
        + [(O[prohibicion], 0, 0)]))


casos_malos = {}
for fuera in ("LLAVE_RED", "LLAVE_AZAR",
              "LLAVE_ARCHIVO_LEER"):
    casos_malos[f"srv-sin-{fuera}"] = \
        sin_llave(fuera, prog_srv)
for prohibicion in ("SIN_DISCO", "SIN_RED_ENVIAR",
                    "SIN_AZAR"):
    casos_malos[f"srv-{prohibicion}"] = \
        con_prohibicion(prohibicion, texto_srv)
casos_malos["srv-huella"] = grafo_srv[:-2] + \
    bytes([grafo_srv[-2] ^ 1]) + grafo_srv[-1:]
for fuera in ("LLAVE_EXTERNA", "LLAVE_AZAR",
              "LLAVE_ARCHIVO_LEER"):
    casos_malos[f"cli-sin-{fuera}"] = \
        sin_llave(fuera, prog_cli)
for prohibicion in ("SIN_DISCO", "SIN_RED_ENVIAR",
                    "SIN_AZAR"):
    casos_malos[f"cli-{prohibicion}"] = \
        con_prohibicion(prohibicion, texto_cli)
casos_malos["cli-huella"] = grafo_cli[:-2] + \
    bytes([grafo_cli[-2] ^ 1]) + grafo_cli[-1:]
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    ruta = "/tmp/void-v104-rechazo"
    escribe(ruta, malo)
    r = subprocess.run(
        [os.path.join(EJ, "voidc-auto"), ruta],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == malo, nombre
    r0 = compila_gen0(malo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode)
    r1, final = compila_con(GEN1, malo,
                            f"malo-{nombre}")
    assert r1.returncode == 9 and final == malo, nombre
print(f"rechazos compilacion x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos sin llaves de "
      f"efecto/SIN_DISCO/SIN_RED_ENVIAR/SIN_AZAR/"
      f"huella, exit 9, intacto")

# Bench honesto: eco void-void A contra B, mediana
# de 5; rotar no acelera nada, manda el handshake.
tiempos_a = []
pon_srv(CERT_A, CLAVE_A)
pon_pin(pin_a, n_a)
for _ in range(5):
    tiempos_a.append(eco_ok("bench A"))
tiempos_b = []
pon_srv(CERT_B, CLAVE_B)
pon_pin(pin_b, n_b)
for _ in range(5):
    tiempos_b.append(eco_ok("bench B"))
med_a = statistics.median(tiempos_a)
med_b = statistics.median(tiempos_b)
print(f"bench eco void-void proceso cliente: cert A "
      f"mediana {med_a:.0f} ms, cert B rotado "
      f"mediana {med_b:.0f} ms "
      f"({med_a / med_b:.2f}x; sin ventaja afirmada, "
      f"generar cert B costo {ms_genera_b:.0f} ms "
      f"una vez y recompilar cero)")

TD.cleanup()
r = subprocess.run(
    [sys.executable, os.path.join(
        ECO, "verifica_v103.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v103 completa verde "
      "(encadena v102..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v104 OK")
