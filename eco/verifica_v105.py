#!/usr/bin/env python3
# void v105: doble pin de transicion, sin op
# nuevo. eco/tls-cliente-doble lee dos pares pin
# SPKI/modulo de tls-pin-doble.txt VOID-PIN2
# exacto de 1166 B en el cwd con archivo.leer y
# valida ambos antes de conectar al destino
# 127.0.0.1:18452 id 105 clavado en la llave
# EXTERNA con revocacion fail-closed (pin no
# cero, modulo 2048 impar, pares distintos;
# archivo malo/ausente/duplicado/mayusculas sale
# 0 2012 sin conectar, revocacion 1002/1003 sin
# conectar). En el handshake acepta el cert
# cuyo pin+modulo calce con cualquiera de los
# dos pares copiando el modulo elegido a N_B;
# un tercer cert y el par cruzado rechazan
# 0 2001 sin aplicacion. eco/tls-servidor-doble
# es el servidor-rota v104 en puerto 18452 con
# los mismos tls-cert-rota.pem/tls-clave-rota.pem
# del cwd. Verifica catalogo/cuenta, viejos
# intactos, privadas/pines/modulos fuera de
# signos/catalogo, punto fijo x86/ARM, cadena
# signos->grafo->voidc-auto, ARM gen0/gen1 byte
# a byte, rotacion A->B con el mismo ELF y el
# mismo archivo doble pin (sin corte de
# cliente), orden de pares invertido, tercer
# cert, interop OpenSSL, ARM simulado, rechazos
# sin llaves x86+ARM, bench honesto y regresion
# v104. Honesto: reiniciar pa' leer archivos,
# sin recarga en caliente, ventana de confianza
# doble hasta retirar el pin viejo, un cert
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
assert por_nombre["eco/tls-cliente-doble"][
    "capacidades"] == \
    "azar,red-externa,archivo.leer,memoria-indexada"
assert por_nombre["eco/tls-servidor-doble"][
    "capacidades"] == \
    "azar,red,archivo.leer,memoria-indexada"
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

# Cert B de rotacion y cert C tercero, generados
# en temp: nunca entran al repo ni al grafo.
TD = tempfile.TemporaryDirectory()


def genera_cert(nombre):
    cert = os.path.join(TD.name, nombre + ".pem")
    clave = os.path.join(TD.name, nombre + "-clave.pem")
    t0 = time.perf_counter()
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", clave, "-out", cert, "-days",
         "3650", "-nodes", "-subj", "/CN=void-tls-doble",
         "-addext", "subjectAltName=IP:127.0.0.1"],
        check=True, capture_output=True)
    ms = (time.perf_counter() - t0) * 1000
    os.chmod(clave, 0o600)
    return cert, clave, ms


CERT_B, CLAVE_B, ms_genera_b = genera_cert("certB")
CERT_C, CLAVE_C, _ = genera_cert("certC")
cert_a, _, pin_a, n_a = ht.lee_cert()
cert_b, _, pin_b, n_b = ht.lee_cert_archivo(CERT_B)
cert_c, _, pin_c, n_c = ht.lee_cert_archivo(CERT_C)
assert len({pin_a, pin_b, pin_c}) == 3
assert len({n_a, n_b, n_c}) == 3
_, _, d_a = ht.lee_clave_privada()
_, _, d_b = ht.lee_clave_privada(CLAVE_B)
_, _, d_c = ht.lee_clave_privada(CLAVE_C)
doble_ab = ht.pin_doble_archivo(pin_a, n_a, pin_b, n_b)
assert len(doble_ab) == 1166
print(f"cert A {len(cert_a)} B pin {pin_a.hex()[:16]}.. "
      f"cert B {len(cert_b)} B pin {pin_b.hex()[:16]}.. "
      f"cert C {len(cert_c)} B pin {pin_c.hex()[:16]}.. "
      f"generar B con OpenSSL {ms_genera_b:.0f} ms")

prog_cli = ht.construye_doble()
texto_cli = open(os.path.join(
    ECO, "tls-cliente-doble.signos"),
    encoding="utf-8").read()
assert texto_cli == prog_cli.signos() + "\n"
nodos_cli = voidc.de_signos(texto_cli)
voidc.check_general(nodos_cli)
grafo_cli = voidc.encode(nodos_cli)
print(f"eco/tls-cliente-doble: {len(nodos_cli)} nodos, "
      f"{len(texto_cli.encode())} B signos, grafo "
      f"{len(grafo_cli)} B")
prog_srv = ht.construye_servidor_doble()
texto_srv = open(os.path.join(
    ECO, "tls-servidor-doble.signos"),
    encoding="utf-8").read()
assert texto_srv == prog_srv.signos() + "\n"
nodos_srv = voidc.de_signos(texto_srv)
voidc.check_general(nodos_srv)
grafo_srv = voidc.encode(nodos_srv)
print(f"eco/tls-servidor-doble: {len(nodos_srv)} nodos, "
      f"{len(texto_srv.encode())} B signos, grafo "
      f"{len(grafo_srv)} B")
# Los fijos, los rota v104 y el IdP v103 quedan
# nodo a nodo: las ramas doble solo emiten con
# doble=True.
for nombre, prog in (
        ("tls-cliente", ht.construye()),
        ("tls-servidor", ht.construye_servidor()),
        ("tls-cliente6", ht.construye6()),
        ("tls-servidor6", ht.construye_servidor6()),
        ("tls-cliente-rota", ht.construye_rota()),
        ("tls-servidor-rota",
         ht.construye_servidor_rota()),
        ("idp-tls-par6", hi.construye_servidor(ipv6=True)),
        ("iam-idp-tls6", hi.construye_cliente(ipv6=True))):
    assert open(os.path.join(
        ECO, nombre + ".signos"),
        encoding="utf-8").read() == prog.signos() + "\n", \
        nombre
catalogo_eco = open(os.path.join(ECO, "catalogo.eco"),
                    encoding="utf-8").read()
for datos in (texto_cli, texto_srv, catalogo_eco):
    for d in (d_a, d_b, d_c):
        assert f"{d:0512x}" not in datos
    assert "tls-clave-rota" not in datos
    assert "tls-clave.pem" not in datos
for datos in (texto_cli, texto_srv):
    for pin, n in ((pin_a, n_a), (pin_b, n_b),
                   (pin_c, n_c)):
        assert pin.hex() not in datos
        assert f"{n:0512x}" not in datos
    assert base64.b64encode(cert_b).decode() not in datos
    assert base64.b64encode(cert_c).decode() not in datos
print("privadas/pines/modulos/certs fuera de signos "
      "doble y catalogo; fijos v84/v89/v91/v95, rota "
      "v104 e IdP v103 intactos")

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
with open("/tmp/sim_arm64_v105.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v105",
                "/tmp/sim_arm64_v105.c"], check=True)
SIM = "/tmp/sim_arm64_v105"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(g):
    return subprocess.run([SIM, VOIDC_ARM], input=g,
                          capture_output=True,
                          timeout=300)


def compila_con(compilador, g, nombre):
    ruta = f"/tmp/void-v105-{nombre}.grafo"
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
        f"/tmp/void-v105-fijo{gen}")
    assert elf == auto, gen
print(f"punto fijo x86: voidc-auto {len(auto)} B "
      f"sha256 {hashlib.sha256(auto).hexdigest()} "
      f"gen2 y gen3 byte a byte")


def compila_cadena(signos_texto, nombre, destino):
    cadena = f"/tmp/void-v105-{nombre}-cadena"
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


SERVIDOR = os.path.join(ECO, "tls-servidor-doble")
elf_srv = compila_cadena(texto_srv, "tls-servidor-doble",
                         SERVIDOR)
CLIENTE = os.path.join(ECO, "tls-cliente-doble")
elf_cli = compila_cadena(texto_cli, "tls-cliente-doble",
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
GEN1 = "/tmp/void-v105-gen1-arm64"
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
GEN2 = "/tmp/void-v105-gen2-arm64"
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
    ECO, "tls-servidor-doble-arm64")
elf_srv_arm = compila_arm(grafo_srv, "tls-servidor-doble",
                          SERVIDOR_ARM)
CLIENTE_ARM = os.path.join(ECO, "tls-cliente-doble-arm64")
elf_cli_arm = compila_arm(grafo_cli, "tls-cliente-doble",
                          CLIENTE_ARM)
print(f"comparacion ELF tls-servidor-doble: ARM "
      f"{len(elf_srv_arm)} B contra x86 {len(elf_srv)} B "
      f"({len(elf_srv_arm) / len(elf_srv):.2f}x); "
      f"tls-cliente-doble: ARM {len(elf_cli_arm)} B "
      f"contra x86 {len(elf_cli)} B "
      f"({len(elf_cli_arm) / len(elf_cli):.2f}x)")

# --- corrida x86: doble pin A+B, rotacion sin corte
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


def pon_pin(datos, revoca=b""):
    escribe(os.path.join(CLI, "tls-pin-doble.txt"), datos)
    escribe(os.path.join(CLI, "void-externa.revoca"),
            revoca)


def lee_linea(proc, timeout=120):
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
    assert linea == str(ht.PUERTO_DOBLE), linea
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


# Mismo ELF cliente y mismo archivo doble pin:
# primero cert A (par 1), despues el servidor
# rota a cert B (par 2) sin tocar al cliente.
pon_pin(doble_ab)
pon_srv(CERT_A, CLAVE_A)
ms_a = eco_ok("A par1")
pon_srv(CERT_B, CLAVE_B)
ms_b = eco_ok("B par2")
assert hashlib.sha256(open(
    CLIENTE, "rb").read()).hexdigest() == hash_cli
assert hashlib.sha256(open(
    SERVIDOR, "rb").read()).hexdigest() == hash_srv
print(f"doble pin A+B mismo ELF: cert A (par 1) eco "
      f"exacto en {ms_a:.0f} ms, servidor rota a "
      f"cert B (par 2) eco exacto en {ms_b:.0f} ms "
      f"sin tocar cliente ni su archivo, hash "
      f"srv/cli intactos")

# Orden invertido B+A: tambien acepta ambos.
pon_pin(ht.pin_doble_archivo(pin_b, n_b, pin_a, n_a))
pon_srv(CERT_B, CLAVE_B)
eco_ok("B par1 invertido")
pon_srv(CERT_A, CLAVE_A)
eco_ok("A par2 invertido")
print("doble pin B+A invertido: cert B y cert A "
      "aceptan eco exacto")

# Tercer cert C: rechaza 2001 sin aplicacion.
pon_pin(doble_ab)
pon_srv(CERT_C, CLAVE_C)
proc = lanza_srv()
codigo, salida, _ = corre_cli()
assert codigo == 9 and salida == [0, 2001], salida
codigo_srv, salida_srv, _ = cierra_srv(proc)
assert codigo_srv == 9 and salida_srv == [0, 2009], \
    salida_srv
print("tercer cert C: rechazado 0 2001 sin "
      "aplicacion, servidor cuenta EOF 2009")

# Par cruzado pinA/modB + pinB/modA contra cert
# A: el pin calza pero el modulo elegido no es
# el del SPKI, rechaza 2001 (par ligado).
pon_pin(ht.pin_doble_archivo(pin_a, n_b, pin_b, n_a))
pon_srv(CERT_A, CLAVE_A)
proc = lanza_srv()
codigo, salida, _ = corre_cli()
assert codigo == 9 and salida == [0, 2001], salida
codigo_srv, salida_srv, _ = cierra_srv(proc)
assert codigo_srv == 9 and salida_srv == [0, 2009], \
    salida_srv
print("par cruzado pinA/modB contra cert A: "
      "rechazado 0 2001 sin aplicacion")

# Archivo malo/ausente/duplicado/mayusculas y
# revocacion con el servidor B vivo: nada
# consume la conexion y al final el bueno entra.
pon_srv(CERT_B, CLAVE_B)
proc = lanza_srv()
mayus = doble_ab.replace(
    pin_b.hex().encode(),
    pin_b.hex().upper().encode()).replace(
    f"{n_b:0512x}".encode(),
    f"{n_b:0512X}".encode())
assert mayus != doble_ab
variantes = {
    "mayusculas": mayus,
    "duplicado": ht.pin_doble_archivo(
        pin_a, n_a, pin_a, n_a),
    "pin-repetido": ht.pin_doble_archivo(
        pin_a, n_a, pin_a, n_b),
    "modulo-repetido": ht.pin_doble_archivo(
        pin_a, n_a, pin_b, n_a),
    "pin-cero": ht.pin_doble_archivo(
        pin_a, n_a, bytes(32), n_b),
    "magia-pin1": b"VOID-PIN1\n" + doble_ab[10:],
    "corto": doble_ab[:-1],
    "modulo-par": b"VOID-PIN2\n"
                  + pin_a.hex().encode() + b"\n"
                  + f"{n_a:0512x}".encode() + b"\n"
                  + pin_b.hex().encode() + b"\n"
                  + f"{n_b - 1:0512x}".encode() + b"\n",
    "modulo-chico": b"VOID-PIN2\n"
                    + pin_a.hex().encode() + b"\n"
                    + f"{n_a:0512x}".encode() + b"\n"
                    + pin_b.hex().encode() + b"\n"
                    + f"{n_b >> 1:0512x}".encode()
                    + b"\n",
}
for nombre, datos in variantes.items():
    pon_pin(datos)
    codigo, salida, _ = corre_cli()
    assert codigo == 9 and salida == [0, 2012], \
        (nombre, salida)
pon_pin(doble_ab)
os.remove(os.path.join(CLI, "tls-pin-doble.txt"))
codigo, salida, _ = corre_cli()
assert codigo == 9 and salida == [0, 2012], salida
pon_pin(doble_ab, revoca=b"105\n")
codigo, salida, _ = corre_cli()
assert codigo == 9 and salida == [0, 1002], salida
os.remove(os.path.join(CLI, "void-externa.revoca"))
codigo, salida, _ = corre_cli()
assert codigo == 9 and salida == [0, 1003], salida
pon_pin(doble_ab)
codigo, salida, _ = corre_cli()
assert codigo == 0, (codigo, salida)
assert salida[:3] == [1, 4, 1684631414], salida
codigo_srv, salida_srv, _ = cierra_srv(proc)
assert codigo_srv == 0 and salida_srv == [1, 4]
print(f"archivo malo ({len(variantes)} variantes: "
      f"mayusculas/duplicado/pin y modulo "
      f"repetidos/pin cero/magia/corto/modulo "
      f"par/chico), ausente 2012 y revocacion "
      f"id 105 1002/1003 no consumieron la "
      f"conexion del servidor B; el bueno acepto")

# Interop OpenSSL con el cert rotado B.
pon_pin(doble_ab)
pon_srv(CERT_B, CLAVE_B)
proc = lanza_srv()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.load_verify_locations(CERT_B)
with socket.create_connection(
        ("127.0.0.1", ht.PUERTO_DOBLE), timeout=30) as crudo:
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
print("interop: servidor-doble cert B contra Python "
      "ssl verificando cadena/nombre, eco exacto")

ctx_srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx_srv.minimum_version = ssl.TLSVersion.TLSv1_3
ctx_srv.maximum_version = ssl.TLSVersion.TLSv1_3
ctx_srv.load_cert_chain(CERT_B, CLAVE_B)
srv_py = socket.socket()
srv_py.setsockopt(socket.SOL_SOCKET,
                  socket.SO_REUSEADDR, 1)
srv_py.bind(("127.0.0.1", ht.PUERTO_DOBLE))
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
print("interop: cliente-doble par B contra servidor "
      "OpenSSL cert B, eco exacto")

# ARM simulado: flujo B (par 2) completo y
# duplicado fail-closed sin conectar.
pon_srv(CERT_B, CLAVE_B)
pon_pin(doble_ab)
proc = lanza_srv(arm=True)
codigo, salida, ms_arm = corre_cli(arm=True,
                                   timeout=900)
assert codigo == 0, (codigo, salida)
assert salida[:3] == [1, 4, 1684631414], salida
codigo_srv, salida_srv, _ = cierra_srv(proc,
                                       timeout=900)
assert codigo_srv == 0 and salida_srv == [1, 4]
print(f"ARM simulado cert B (par 2) doble pin eco "
      f"exacto, cliente {ms_arm:.0f} ms en simulador")
pon_pin(ht.pin_doble_archivo(pin_a, n_a, pin_a, n_a))
codigo, salida, _ = corre_cli(arm=True, timeout=300)
assert codigo == 9 and salida == [0, 2012], salida
print("ARM simulado pin duplicado 0 2012 sin conectar")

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
    ruta = "/tmp/void-v105-rechazo"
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

# Bench honesto: eco void-void cert A contra B
# con el mismo doble pin y el mismo ELF, mediana
# de 5; el doble pin no acelera ni frena nada
# medible, manda el handshake.
pon_pin(doble_ab)
tiempos_a = []
pon_srv(CERT_A, CLAVE_A)
for _ in range(5):
    tiempos_a.append(eco_ok("bench A"))
tiempos_b = []
pon_srv(CERT_B, CLAVE_B)
for _ in range(5):
    tiempos_b.append(eco_ok("bench B"))
med_a = statistics.median(tiempos_a)
med_b = statistics.median(tiempos_b)
print(f"bench eco void-void proceso cliente doble "
      f"pin: cert A mediana {med_a:.0f} ms, cert B "
      f"mediana {med_b:.0f} ms "
      f"({med_a / med_b:.2f}x; sin ventaja afirmada, "
      f"generar cert B costo {ms_genera_b:.0f} ms "
      f"una vez y recompilar cero)")

TD.cleanup()
r = subprocess.run(
    [sys.executable, os.path.join(
        ECO, "verifica_v104.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v104 completa verde "
      "(encadena v103..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v105 OK")
