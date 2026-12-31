#!/usr/bin/env python3
# void v91: cliente TLS 1.3 sobre EXTERNA6 IPv6.
# eco/tls-cliente6 usa los mismos signos TLS de
# v84/v85 con transporte EXTERNA6: destino
# ::1:18446/caducidad/id 91 clavados en llave en
# dos nodos, pin SPKI, azar del kernel, recibo
# VOIDEXT2 impreso y FNV recalculado fuera. Eco
# cifrado contra OpenSSL en ::1 x86 y ARM
# gen0/gen1 byte a byte contra oraculo, copia
# prueba-termux. Revocacion/sin lista/pin y
# rechazos de compilacion. Cliente IPv4 intacto.
# Punto fijo x86/ARM y regresion v90. Sin emojis.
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
U64 = 1 << 64

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
ent = [e for e in entradas
       if e["nombre"] == "eco/tls-cliente6"]
assert ent and ent[0]["capacidades"] == \
    "azar,red-externa6,memoria-indexada", ent
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

signos4 = open(os.path.join(ECO, "tls-cliente.signos"),
               encoding="utf-8").read()
assert signos4 == hace_tls.construye().signos() + "\n"
signos6 = open(os.path.join(ECO, "tls-cliente6.signos"),
               encoding="utf-8").read()
assert signos6 == hace_tls.construye6().signos() + "\n"
nodos6 = voidc.de_signos(signos6)
voidc.check_general(nodos6)
ops6 = {op for op, a, b in nodos6}
assert O["EXTERNA6"] in ops6
assert O["LLAVE_EXTERNA6"] in ops6
assert O["LLAVE_EXTERNA6B"] in ops6
assert O["EXTERNA"] not in ops6
assert O["LLAVE_EXTERNA"] not in ops6
assert O["AZAR"] in ops6 and O["LLAVE_AZAR"] in ops6
assert O["READFILE"] not in ops6
assert O["LLAVE_DISCO_LEER"] not in ops6
huella6 = nodos6[-1][1]
grafo6 = voidc.encode(nodos6)
print(f"eco/tls-cliente6: {len(nodos6)} nodos, "
      f"{len(signos6.encode())} B signos, grafo "
      f"{len(grafo6)} B, llaves azar + externa6; "
      f"cliente IPv4 byte a byte intacto")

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
with open("/tmp/sim_arm64_v91.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v91",
                "/tmp/sim_arm64_v91.c"], check=True)
SIM = "/tmp/sim_arm64_v91"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v91-{nombre}.grafo"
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


# Punto fijo x86 y cadena signos del cliente6.
elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v91-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
cadena = "/tmp/void-v91-cadena"
with open(cadena, "w", encoding="utf-8") as f:
    f.write(signos6)
for herramienta in ("signos", "voidc-auto"):
    r = subprocess.run(
        [os.path.join(EJ, herramienta), cadena],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, (herramienta, r.stdout)
elf_x86 = open(cadena, "rb").read()
os.chmod(cadena, 0o755)
assert elf_x86 == open(os.path.join(ECO, "tls-cliente6"),
                       "rb").read()
assert struct.unpack_from("<H", elf_x86, 18)[0] == 62
print(f"eco/tls-cliente6 x86: ELF {len(elf_x86)} B, "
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
GEN1 = "/tmp/void-v91-gen1-arm64"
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
GEN2 = "/tmp/void-v91-gen2-arm64"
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


elf_arm = compila_arm(grafo6, "tls6-arm64")
for destino in (os.path.join(ECO, "tls-cliente6-arm64"),
                os.path.join(TERMUX,
                             "tls-cliente6-arm64")):
    with open(destino, "wb") as f:
        f.write(elf_arm)
    os.chmod(destino, 0o755)
print(f"eco/tls-cliente6-arm64: ELF {len(elf_arm)} B "
      f"e_machine=183, sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, gen0 == "
      f"gen1 == oraculo byte a byte, copia "
      f"prueba-termux identica")
print(f"comparacion ELF mismo grafo: ARM "
      f"{len(elf_arm)} B contra x86 {len(elf_x86)} B "
      f"({len(elf_arm) / len(elf_x86):.2f}x)")


def fnv(datos):
    h = 14695981039346656037
    for byte in datos:
        h = ((h ^ byte) * 1099511628211) % U64
    return h


def chequea_salida(salida, puerto, huella):
    vals = [int(x) for x in salida]
    assert vals[:3] == [1, 4, 0x64696f76], vals
    hi, lo, ma, mb, h, resultado, instante, f = vals[3:]
    assert (hi, lo) == (0, 1), vals
    assert ma == puerto | (hace_tls.CADUCIDAD << 16), vals
    assert mb == hace_tls.ID_LLAVE6, vals
    assert h == huella, vals
    assert resultado >= 0, vals
    assert abs(instante - int(time.time())) < 120, vals
    previo = b"VOIDEXT2" + struct.pack(
        "<11Q", hi, lo, ma, mb, h, resultado % U64,
        instante, 1, 10, 0, 0)[:80]
    assert len(previo) == 88
    assert fnv(previo) == f, vals


def servidor_openssl6(puerto, cert_ruta=None,
                      clave_ruta=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(
        cert_ruta or os.path.join(ECO, "tls-cert.pem"),
        clave_ruta or os.path.join(ECO, "tls-clave.pem"))
    srv = socket.socket(socket.AF_INET6)
    srv.setsockopt(socket.SOL_SOCKET,
                   socket.SO_REUSEADDR, 1)
    srv.bind(("::1", puerto)); srv.listen(1)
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


def corre(ruta, revoca=b"", arm=False, timeout=120):
    with tempfile.TemporaryDirectory() as td:
        if revoca is not None:
            with open(os.path.join(
                    td, "void-externa.revoca"), "wb") as f:
                f.write(revoca)
        cmd = [SIM, ruta, "-"] if arm else [ruta]
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
    return r.returncode, r.stdout.split(), ms, r.stderr


# Eco verde x86 catalogo ::1:18446 contra OpenSSL.
tiempos_x86 = []
for corrida in range(3):
    hilo, res = servidor_openssl6(
        hace_tls.PUERTO_CATALOGO6)
    codigo, salida, ms, err = corre(
        os.path.join(ECO, "tls-cliente6"), timeout=30)
    hilo.join(10)
    assert codigo == 0, (codigo, salida, res, err)
    chequea_salida(salida, hace_tls.PUERTO_CATALOGO6,
                   huella6)
    assert res["version"] == "TLSv1.3", res
    assert res["cipher"] == \
        "TLS_CHACHA20_POLY1305_SHA256", res
    assert res["recibido"] == b"void", res
    assert res["extra"] == b"", res
    tiempos_x86.append(ms)
    print(f"OpenSSL ::1 x86 corrida {corrida}: eco "
          f"void TLSv1.3 ChaCha en {ms:.1f} ms, "
          f"recibo VOIDEXT2 FNV ok")

# Eco verde ARM simulado y copia Termux.
tiempos_arm = []
for ruta in (os.path.join(ECO, "tls-cliente6-arm64"),
             os.path.join(TERMUX, "tls-cliente6-arm64")):
    hilo, res = servidor_openssl6(
        hace_tls.PUERTO_CATALOGO6)
    codigo, salida, ms, err = corre(ruta, arm=True)
    hilo.join(10)
    assert codigo == 0, (codigo, salida, res, err)
    chequea_salida(salida, hace_tls.PUERTO_CATALOGO6,
                   huella6)
    assert res["recibido"] == b"void", res
    assert res["extra"] == b"", res
    tiempos_arm.append(ms)
    print(f"OpenSSL ::1 ARM simulado {os.path.basename(ruta)}: "
          f"eco void en {ms:.1f} ms de simulador, "
          f"recibo VOIDEXT2 FNV ok")

# Revocacion id 91 y sin lista: fail-closed.
for arm, ruta in ((False, os.path.join(
        ECO, "tls-cliente6")),
        (True, os.path.join(ECO,
                            "tls-cliente6-arm64"))):
    codigo, salida, _, _ = corre(
        ruta, revoca=b"91\n", arm=arm, timeout=30)
    assert codigo == 9 and salida == ["0", "1002"], \
        (arm, codigo, salida)
    codigo, salida, _, _ = corre(
        ruta, revoca=None, arm=arm, timeout=30)
    assert codigo == 9 and salida == ["0", "1003"], \
        (arm, codigo, salida)
print("revocacion id 91 y sin lista x86+ARM: "
      "0 1002 / 0 1003, exit 9, fail-closed")

# Certificado distinto: pin SPKI rechaza en x86
# efimero sin datos de aplicacion.
def puerto_libre6():
    s = socket.socket(socket.AF_INET6)
    s.bind(("::1", 0))
    puerto = s.getsockname()[1]; s.close()
    return puerto


with tempfile.TemporaryDirectory() as td:
    cert_otro = os.path.join(td, "cert.pem")
    clave_otra = os.path.join(td, "clave.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", clave_otra, "-out", cert_otro,
         "-days", "3650", "-nodes", "-subj", "/CN=otro",
         "-addext", "subjectAltName=IP:::1"],
        check=True, capture_output=True)
    puerto = puerto_libre6()
    prog_otro = hace_tls.construye6(puerto=puerto)
    ruta_otro = "/tmp/void-v91-tls6-otro"
    compila_auto(prog_otro.signos(), ruta_otro)
    hilo, res = servidor_openssl6(
        puerto, cert_otro, clave_otra)
    codigo, salida, _, _ = corre(ruta_otro, timeout=30)
    hilo.join(10)
    assert codigo == 9 and salida == ["0", "2001"], \
        (codigo, salida)
    assert res.get("recibido") in (None, b""), res
print("certificado distinto ::1 rechazado por pin "
      "SPKI: 0 2001, sin datos de aplicacion")

# Rechazos de compilacion x86+ARM/oraculo.
def grafo_con(extra):
    base = [n for n in nodos6 if n[0] != O["HUELLA"]]
    return voidc.encode(voidc.con_huella(base + extra))


def grafo_llaves(llaves):
    return voidc.encode(voidc.de_signos(
        hace_tls.construye6(llaves=llaves).signos()))


casos_malos = {
    "sin-azar": grafo_llaves(
        ["LLAVE_EXTERNA6", "LLAVE_EXTERNA6B"]),
    "media-llave": grafo_llaves(
        ["LLAVE_AZAR", "LLAVE_EXTERNA6"]),
    "media-meta": grafo_llaves(
        ["LLAVE_AZAR", "LLAVE_EXTERNA6B"]),
    "sin-llaves": grafo_llaves([]),
    "con-sin-azar": grafo_con([(O["SIN_AZAR"], 0, 0)]),
    "con-sin-disco": grafo_con([(O["SIN_DISCO"], 0, 0)]),
    "con-sin-red": grafo_con(
        [(O["SIN_RED_ENVIAR"], 0, 0)]),
    "huella": grafo6[:-2]
        + bytes([grafo6[-2] ^ 1]) + grafo6[-1:],
}
for nombre, grafo in casos_malos.items():
    assert hv.compila_oraculo(grafo) is None, nombre
    ruta = "/tmp/void-v91-rechazo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run(
        [os.path.join(EJ, "voidc-auto"), ruta],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == grafo, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode, len(r0.stdout))
    r1, final = compila_con(GEN1, grafo,
                            f"malo-{nombre}")
    assert r1.returncode == 9 and final == grafo, nombre
print(f"rechazos TLS6 x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos, exit 9, intacto")

# Bench honesto contra Python ssl IPv6 en proceso.
tiempos_py = []
for _ in range(7):
    hilo, res = servidor_openssl6(
        hace_tls.PUERTO_CATALOGO6)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(
        os.path.join(ECO, "tls-cert.pem"))
    ctx.check_hostname = False
    t0 = time.perf_counter()
    with socket.create_connection(
            ("::1", hace_tls.PUERTO_CATALOGO6),
            timeout=30) as crudo:
        with ctx.wrap_socket(crudo) as s:
            s.sendall(b"void")
            assert s.recv(100) == b"void"
    tiempos_py.append((time.perf_counter() - t0) * 1000)
    hilo.join(10)
    assert res["recibido"] == b"void"
print(f"bench handshake+eco ::1: x86 nativo proceso "
      f"entero mediana "
      f"{statistics.median(tiempos_x86):.1f} ms, ARM "
      f"simulado mediana "
      f"{statistics.median(tiempos_arm):.1f} ms "
      f"(simulador, no Termux nativo), Python ssl "
      f"en proceso mediana "
      f"{statistics.median(tiempos_py):.1f} ms; void "
      f"verifica pin SPKI + PSS + Finished en signos")

r = subprocess.run(
    [sys.executable, os.path.join(ECO,
                                  "verifica_v90.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v90 completa verde "
      "(encadena v89..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v91 OK")
