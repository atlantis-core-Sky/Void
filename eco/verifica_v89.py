#!/usr/bin/env python3
# Verifica void v89 servidor TLS 1.3 en signos,
# sin op nuevo: eco/tls-servidor escucha solo
# 127.0.0.1 en puerto efimero con llave RED,
# imprime el puerto y acepta UN cliente con el
# mismo alcance minimo del cliente v84 (un suite
# ChaCha20-Poly1305, X25519, firma
# rsa_pss_rsae_sha256). ClientHello se parsea
# entero en signos con largos acotados (legacy,
# session id devuelto, cipher, compresion y
# extensiones supported_versions/key_share/
# signature_algorithms, duplicadas clave fuera),
# certificado unico RSA-2048 en el grafo y clave
# privada leida en corrida de tls-clave.pem en el
# cwd con llave archivo.leer: PEM PKCS#8/PKCS#1
# decodificado en signos, modulo contra el
# fijado, firma PSS con sal fresca de AZAR
# autoverificada con e=65537 antes del vuelo.
# Clave ausente/mala/otra o con d alterado sale
# 0 2011; Finished malo 2003, tag 2004,
# ClientHello no aceptable 2005. Exito x86 por
# signos+voidc-auto de ejemplos/ contra Python
# ssl/OpenSSL verificando el certificado (eco
# void y 5000 B), contra el cliente void y
# contra oraculo crudo en Python que verifica
# certificado exacto, PSS y Finished del
# servidor y muta Finished/tag/ClientHello.
# Exito ARM gen0/gen1 byte a byte contra el
# oraculo y corrida en el simulador de
# verifica_v75, copias tls-servidor-arm64
# identicas en eco/ y prueba-termux/. Sin llave
# red/azar/archivo.leer, sin llaves, con
# SIN_AZAR, SIN_DISCO, SIN_RED_ENVIAR y huella
# alterada no compila exit 9 en x86 ni en ARM
# gen0/gen1, y el oraculo tambien rechaza. La
# clave privada no vive en signos/grafo/
# catalogo. Punto fijo x86 y ARM gen1 == gen2
# == gen3. Bench honesto mediana proceso entero
# void contra servidor Python ssl en proceso y
# ARM simulado. Regresion verifica_v88 completa
# (encadena v87..). Sin emojis.
import ast, base64, hashlib, hmac, os, shutil
import socket, ssl, statistics, struct
import subprocess, sys, tempfile, threading, time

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
      f"({cuenta['bytes_modulos_signos']} B)")

signos_srv = open(os.path.join(ECO, "tls-servidor.signos"),
                  encoding="utf-8").read()
assert signos_srv == \
    hace_tls.construye_servidor().signos() + "\n"
# v84-v88 intactos: cliente y DNS no cambiaron.
assert open(os.path.join(ECO, "tls-cliente.signos"),
            encoding="utf-8").read() == \
    hace_tls.construye().signos() + "\n"
nodos_srv = voidc.de_signos(signos_srv)
voidc.check_general(nodos_srv)
ops_srv = {op for op, a, b in nodos_srv}
for presente in ("RED", "LLAVE_RED", "AZAR",
                 "LLAVE_AZAR", "ARCHIVO",
                 "LLAVE_ARCHIVO_LEER"):
    assert O[presente] in ops_srv, presente
for prohibido in ("EXTERNA", "LLAVE_EXTERNA",
                  "READFILE", "WRITEFILE",
                  "LLAVE_DISCO_LEER",
                  "LLAVE_DISCO_ESCRIBIR",
                  "LLAVE_ARCHIVO_ESCRIBIR"):
    assert O[prohibido] not in ops_srv, prohibido
grafo_srv = voidc.encode(nodos_srv)
print(f"eco/tls-servidor: {len(nodos_srv)} nodos, "
      f"{len(signos_srv.encode())} B signos, grafo "
      f"{len(grafo_srv)} B, llaves red + azar + "
      f"archivo.leer, sin externa ni disco")

# La clave privada no vive en signos/grafo/
# catalogo: ni d entero en hex/decimal ni
# trozos de 32 B de d en big-endian.
n_clave, e_clave, d_clave = hace_tls.lee_clave_privada()
d_bytes = d_clave.to_bytes(256, "big")
catalogo_txt = open(os.path.join(ECO, "CATALOGO.md"),
                    encoding="utf-8").read()
catalogo_eco = open(os.path.join(ECO, "catalogo.eco"),
                    "rb").read()
for texto in (signos_srv, catalogo_txt):
    assert format(d_clave, "x") not in texto
    assert str(d_clave) not in texto
for i in range(0, 256, 32):
    trozo = d_bytes[i:i + 32]
    assert trozo not in grafo_srv
    assert trozo not in catalogo_eco
    assert trozo.hex() not in signos_srv
print("clave privada fuera del grafo: d no aparece "
      "en signos, grafo ni catalogo (solo el "
      "certificado publico y el modulo fijado)")

# Simulador AArch64 de verifica_v75, mismo que
# v81/v83/v85/v86/v88: syscalls reales del host.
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
with open("/tmp/sim_arm64_v89.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v89",
                "/tmp/sim_arm64_v89.c"], check=True)
SIM = "/tmp/sim_arm64_v89"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v89-{nombre}.grafo"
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


# Punto fijo x86 y ELF x86 por signos+voidc-auto
# de ejemplos/, el camino sin Python.
signos_voidc = open(os.path.join(EJ, "voidc.signos"),
                    encoding="utf-8").read()
elf_fijo = compila_auto(signos_voidc, "/tmp/void-v89-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
ruta_x86 = "/tmp/void-v89-tls-servidor-x86"
with open(ruta_x86, "w", encoding="utf-8") as f:
    f.write(signos_srv)
r = subprocess.run([os.path.join(EJ, "signos"), ruta_x86],
                   capture_output=True, text=True,
                   timeout=300)
assert r.returncode == 0, (r.returncode, r.stdout)
assert open(ruta_x86, "rb").read() == grafo_srv
r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                    ruta_x86], capture_output=True,
                   text=True, timeout=300)
assert r.returncode == 0, (r.returncode, r.stdout)
elf_x86 = open(ruta_x86, "rb").read()
os.chmod(ruta_x86, 0o755)
assert elf_x86 == compila_auto(
    signos_srv, "/tmp/void-v89-tls-servidor-auto")
assert struct.unpack_from("<H", elf_x86, 18)[0] == 62
with open(os.path.join(ECO, "tls-servidor"), "wb") as f:
    f.write(elf_x86)
os.chmod(os.path.join(ECO, "tls-servidor"), 0o755)
SRV_X86 = os.path.join(ECO, "tls-servidor")
print(f"eco/tls-servidor x86: ELF {len(elf_x86)} B, "
      f"sha256 {hashlib.sha256(elf_x86).hexdigest()}, "
      f"signos+voidc-auto de ejemplos/")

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
GEN1 = "/tmp/void-v89-gen1-arm64"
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
GEN2 = "/tmp/void-v89-gen2-arm64"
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


elf_arm = compila_arm(grafo_srv, "tls-servidor-arm64")
for destino in (os.path.join(ECO, "tls-servidor-arm64"),
                os.path.join(TERMUX,
                             "tls-servidor-arm64")):
    with open(destino, "wb") as f:
        f.write(elf_arm)
    os.chmod(destino, 0o755)
SRV_ARM = os.path.join(ECO, "tls-servidor-arm64")
print(f"eco/tls-servidor-arm64: ELF {len(elf_arm)} B "
      f"e_machine=183, sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, gen0 == "
      f"gen1 == oraculo byte a byte, copia "
      f"prueba-termux identica")
print(f"comparacion ELF mismo grafo: ARM "
      f"{len(elf_arm)} B contra x86 {len(elf_x86)} B "
      f"({len(elf_arm) / len(elf_x86):.2f}x, instruccion "
      f"fija de 4 B y plantillas RED/AZAR/ARCHIVO ARM)")


def ctx_cliente():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(
        os.path.join(ECO, "tls-cert.pem"))
    return ctx


def lanza_servidor(comando, clave=None):
    # clave: bytes de tls-clave.pem, None = la buena,
    # b"" = sin archivo. Devuelve (proc, td, puerto).
    td = tempfile.mkdtemp()
    if clave is None:
        clave = open(os.path.join(ECO, "tls-clave.pem"),
                     "rb").read()
    if clave:
        ruta = os.path.join(td, "tls-clave.pem")
        with open(ruta, "wb") as f:
            f.write(clave)
        os.chmod(ruta, 0o600)
    proc = subprocess.Popen(comando, cwd=td,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True)
    linea = proc.stdout.readline()
    assert linea.strip().isdigit(), linea
    return proc, td, int(linea)


def cierra_servidor(proc, td):
    # wait + read, no communicate: readline ya
    # pudo bufferizar la segunda linea del error.
    proc.wait(timeout=60)
    out = proc.stdout.read()
    err = proc.stderr.read()
    shutil.rmtree(td, ignore_errors=True)
    return proc.returncode, out.strip().splitlines(), err


def eco_python_ssl(puerto, cargas, timeout=10,
                   exigir_chacha=True):
    ctx = ctx_cliente()
    with socket.create_connection(("127.0.0.1", puerto),
                                  timeout=timeout) as raw:
        with ctx.wrap_socket(
                raw, server_hostname="127.0.0.1") as s:
            assert s.version() == "TLSv1.3", s.version()
            if exigir_chacha:
                assert s.cipher()[0] == \
                    "TLS_CHACHA20_POLY1305_SHA256", \
                    s.cipher()
            for datos in cargas:
                s.sendall(datos)
                rec = b""
                while len(rec) < len(datos):
                    trozo = s.recv(len(datos) - len(rec))
                    assert trozo
                    rec += trozo
                assert rec == datos
            s.unwrap()

# Exito x86 contra Python ssl/OpenSSL verificando
# el certificado contra eco/tls-cert.pem y el
# nombre 127.0.0.1 por SAN: eco void y 5000 B,
# close_notify limpio, salida puerto/1/5004.
t0 = time.perf_counter()
proc, td, puerto = lanza_servidor([SRV_X86])
eco_python_ssl(puerto, [b"void",
                        bytes(i % 251
                              for i in range(5000))])
codigo, salida, err = cierra_servidor(proc, td)
ms = (time.perf_counter() - t0) * 1000
assert codigo == 0 and salida == ["1", "5004"], \
    (codigo, salida, err)
print(f"servidor x86 contra Python ssl: TLSv1.3 "
      f"ChaCha20-Poly1305 verificado, eco void y "
      f"5000 B exactos, salida {puerto}/1/5004 en "
      f"{ms:.1f} ms proceso entero")

# Clave PKCS#1 (RSA PRIVATE KEY) tambien sirve:
# el parseo DER en signos acepta las dos formas.
with tempfile.TemporaryDirectory() as td0:
    trad = os.path.join(td0, "trad.pem")
    subprocess.run(
        ["openssl", "rsa", "-in",
         os.path.join(ECO, "tls-clave.pem"),
         "-traditional", "-out", trad],
        check=True, capture_output=True)
    clave_trad = open(trad, "rb").read()
assert clave_trad.startswith(
    b"-----BEGIN RSA PRIVATE KEY-----")
proc, td, puerto = lanza_servidor([SRV_X86],
                                  clave=clave_trad)
eco_python_ssl(puerto, [b"void"])
codigo, salida, err = cierra_servidor(proc, td)
assert codigo == 0 and salida == ["1", "4"], \
    (codigo, salida, err)
print("clave PKCS#1 en el cwd: eco void verde, "
      "salida puerto/1/4")

# Interop void-void: cliente v84 con el puerto
# efimero del servidor v89, revocacion vacia.
proc, td, puerto = lanza_servidor([SRV_X86])
cliente_vv = "/tmp/void-v89-tls-cliente"
compila_auto(hace_tls.construye(puerto=puerto).signos()
             + "\n", cliente_vv)
with tempfile.TemporaryDirectory() as td_cli:
    open(os.path.join(td_cli, "void-externa.revoca"),
         "w").close()
    t0 = time.perf_counter()
    r = subprocess.run([cliente_vv], cwd=td_cli,
                       capture_output=True, text=True,
                       timeout=30)
    ms_vv = (time.perf_counter() - t0) * 1000
codigo, salida, err = cierra_servidor(proc, td)
assert r.returncode == 0, (r.returncode, r.stdout)
assert r.stdout.strip().splitlines()[:2] == ["1", "4"], \
    r.stdout
assert codigo == 0 and salida == ["1", "4"], \
    (codigo, salida, err)
print(f"interop void-void: cliente v84 y servidor "
      f"v89 eco void verde en {ms_vv:.1f} ms, "
      f"servidor puerto/1/4")

# Exito ARM en simulador contra Python ssl: la
# firma RSA en signos corre interpretada, por
# eso tarda; nativo Termux queda por medir.
t0 = time.perf_counter()
proc, td, puerto = lanza_servidor([SIM, SRV_ARM])
eco_python_ssl(puerto, [b"void"], timeout=60)
codigo, salida, err = cierra_servidor(proc, td)
ms_arm = (time.perf_counter() - t0) * 1000
assert codigo == 0 and salida == ["1", "4"], \
    (codigo, salida, err)
print(f"servidor ARM simulado contra Python ssl: "
      f"eco void verde, salida puerto/1/4 en "
      f"{ms_arm:.1f} ms ({err.strip()})")

# Rechazos de clave: ausente, basura y otra
# clave valida salen 0 2011 sin imprimir puerto
# (la primera linea ya es el 0 del error).
for nombre, clave in (("sin-clave", b""),
                      ("basura", b"no es pem\n")):
    proc, td, primera = lanza_servidor([SRV_X86],
                                       clave=clave)
    codigo, salida, err = cierra_servidor(proc, td)
    assert primera == 0 and codigo == 9, \
        (nombre, primera, codigo)
    assert salida == ["2011"], (nombre, salida)
with tempfile.TemporaryDirectory() as td0:
    otra = os.path.join(td0, "otra.pem")
    subprocess.run(["openssl", "genrsa", "-out", otra,
                    "2048"], check=True,
                   capture_output=True)
    clave_otra = open(otra, "rb").read()
proc, td, primera = lanza_servidor([SRV_X86],
                                   clave=clave_otra)
codigo, salida, err = cierra_servidor(proc, td)
assert primera == 0 and codigo == 9
assert salida == ["2011"], salida
print("clave ausente, basura u otra RSA valida: "
      "0 2011 sin escuchar, exit 9")


def _der_tlv(datos, pos):
    tag = datos[pos]
    largo = datos[pos + 1]
    ini = pos + 2
    if largo & 0x80:
        n = largo & 0x7f
        largo = int.from_bytes(datos[ini:ini + n],
                               "big")
        ini += n
    return tag, ini, largo, ini + largo


def _enc_len(largo):
    if largo < 128:
        return bytes([largo])
    b = largo.to_bytes((largo.bit_length() + 7) // 8,
                       "big")
    return bytes([128 | len(b)]) + b


def _enc(tag, cuerpo):
    return bytes([tag]) + _enc_len(len(cuerpo)) + cuerpo


def _enc_int(v):
    b = v.to_bytes(max(1, (v.bit_length() + 7) // 8),
                   "big")
    if b[0] & 128:
        b = b"\x00" + b
    return _enc(2, b)


# Misma n, d alterado: pasa el modulo fijado
# pero la autoverificacion PSS con e=65537 lo
# caza antes de mandar el vuelo: puerto impreso
# y despues 0 2011, el cliente ve EOF.
texto_clave = open(os.path.join(ECO, "tls-clave.pem"),
                   encoding="utf-8").read()
der_clave = base64.b64decode("".join(
    l for l in texto_clave.splitlines()
    if l and not l.startswith("-----")))
_, c0, _, _ = _der_tlv(der_clave, 0)
_, _, _, i0 = _der_tlv(der_clave, c0)
_, _, _, i0 = _der_tlv(der_clave, i0)
_, c0, _, _ = _der_tlv(der_clave, i0)
_, c0, _, _ = _der_tlv(der_clave, c0)
vals = []
p0 = c0
for _ in range(9):
    _, c2, _, p2 = _der_tlv(der_clave, p0)
    vals.append(int.from_bytes(der_clave[c2:p2],
                               "big"))
    p0 = p2
vals[3] += 2
rsa_mala = _enc(0x30, b"".join(_enc_int(v)
                               for v in vals))
alg_der = bytes.fromhex("300d06092a864886f70d0101010500")
pkcs8_malo = _enc(0x30, _enc_int(0) + alg_der
                  + _enc(4, rsa_mala))
clave_d_mala = (b"-----BEGIN PRIVATE KEY-----\n"
                + base64.encodebytes(pkcs8_malo)
                + b"-----END PRIVATE KEY-----\n")
proc, td, puerto = lanza_servidor([SRV_X86],
                                  clave=clave_d_mala)
assert puerto > 0
ctx = ctx_cliente()
try:
    with socket.create_connection(("127.0.0.1", puerto),
                                  timeout=10) as raw:
        with ctx.wrap_socket(
                raw, server_hostname="127.0.0.1") as s:
            s.sendall(b"void")
            raise AssertionError("handshake debio fallar")
except (ssl.SSLError, ConnectionError, EOFError):
    pass
codigo, salida, err = cierra_servidor(proc, td)
assert codigo == 9 and salida == ["0", "2011"], \
    (codigo, salida, err)
print("misma n con d alterado: autoverificacion "
      "PSS caza la firma antes del vuelo, "
      "puerto y despues 0 2011, exit 9")

# Oraculo TLS puro en Python como cliente crudo:
# verifica ServerHello, certificado exacto,
# CertificateVerify PSS independiente y Finished
# del servidor; muta Finished/tag/ClientHello.
def sha(d):
    return hashlib.sha256(d).digest()


def hmac256(k, d):
    return hmac.new(k, d, hashlib.sha256).digest()


def hkdf_expand(prk, info, largo):
    out = b""
    t = b""
    i = 1
    while len(out) < largo:
        t = hmac256(prk, t + info + bytes([i]))
        out += t
        i += 1
    return out[:largo]


def el(secret, label, ctx, largo):
    info = (largo.to_bytes(2, "big")
            + bytes([6 + len(label)]) + b"tls13 "
            + label + bytes([len(ctx)]) + ctx)
    return hkdf_expand(secret, info, largo)


def derive(secret, label, th):
    return el(secret, label, th, 32)


P255 = 2 ** 255 - 19


def x25519(priv, u_bytes):
    k = bytearray(priv)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1 = int.from_bytes(u_bytes, "little") \
        & (2 ** 255 - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    a24 = 121665
    for t in range(254, -1, -1):
        kt = (n >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        A = (x2 + z2) % P255
        AA = A * A % P255
        B = (x2 - z2) % P255
        BB = B * B % P255
        E = (AA - BB) % P255
        C = (x3 + z3) % P255
        D = (x3 - z3) % P255
        DA = D * A % P255
        CB = C * B % P255
        x3 = (DA + CB) ** 2 % P255
        z3 = x1 * (DA - CB) ** 2 % P255
        x2 = AA * BB % P255
        z2 = E * (AA + a24 * E) % P255
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    res = x2 * pow(z2, P255 - 2, P255) % P255
    return res.to_bytes(32, "little")


def rotl(v, c):
    return ((v << c) | (v >> (32 - c))) & 0xffffffff


def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xffffffff
    s[d] ^= s[a]
    s[d] = rotl(s[d], 16)
    s[c] = (s[c] + s[d]) & 0xffffffff
    s[b] ^= s[c]
    s[b] = rotl(s[b], 12)
    s[a] = (s[a] + s[b]) & 0xffffffff
    s[d] ^= s[a]
    s[d] = rotl(s[d], 8)
    s[c] = (s[c] + s[d]) & 0xffffffff
    s[b] ^= s[c]
    s[b] = rotl(s[b], 7)


def chacha_bloque(key, nonce, contador):
    const = b"expand 32-byte k"
    st = list(struct.unpack("<4I", const)
              + struct.unpack("<8I", key)
              + (contador,)
              + struct.unpack("<3I", nonce))
    trabajo = st[:]
    for _ in range(10):
        qr(trabajo, 0, 4, 8, 12)
        qr(trabajo, 1, 5, 9, 13)
        qr(trabajo, 2, 6, 10, 14)
        qr(trabajo, 3, 7, 11, 15)
        qr(trabajo, 0, 5, 10, 15)
        qr(trabajo, 1, 6, 11, 12)
        qr(trabajo, 2, 7, 8, 13)
        qr(trabajo, 3, 4, 9, 14)
    return struct.pack(
        "<16I",
        *[(a + b) & 0xffffffff
          for a, b in zip(trabajo, st)])


def chacha_xor(key, nonce, contador, datos):
    out = bytearray()
    for i in range(0, len(datos), 64):
        ks = chacha_bloque(key, nonce,
                           contador + i // 64)
        out += bytes(a ^ b for a, b in
                     zip(datos[i:i + 64], ks))
    return bytes(out)


def poly1305(msg, key):
    r = int.from_bytes(key[:16], "little") \
        & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], "little")
    acc = 0
    p = (1 << 130) - 5
    for i in range(0, len(msg), 16):
        bloque = msg[i:i + 16]
        n = int.from_bytes(bloque, "little") \
            + (1 << (8 * len(bloque)))
        acc = ((acc + n) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16,
                                             "little")


def aead_cifra(key, iv, seq, aad, plain):
    nonce = bytes(a ^ b for a, b in
                  zip(iv, seq.to_bytes(12, "big")))
    polykey = chacha_bloque(key, nonce, 0)[:32]
    ct = chacha_xor(key, nonce, 1, plain)
    mac_datos = (aad + bytes(-len(aad) % 16) + ct
                 + bytes(-len(ct) % 16)
                 + len(aad).to_bytes(8, "little")
                 + len(ct).to_bytes(8, "little"))
    return ct + poly1305(mac_datos, polykey)


def aead_descifra(key, iv, seq, aad, ct_tag):
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    nonce = bytes(a ^ b for a, b in
                  zip(iv, seq.to_bytes(12, "big")))
    polykey = chacha_bloque(key, nonce, 0)[:32]
    mac_datos = (aad + bytes(-len(aad) % 16) + ct
                 + bytes(-len(ct) % 16)
                 + len(aad).to_bytes(8, "little")
                 + len(ct).to_bytes(8, "little"))
    assert poly1305(mac_datos, polykey) == tag, "tag"
    return chacha_xor(key, nonce, 1, ct)


def mgf1(semilla, largo):
    out = b""
    c = 0
    while len(out) < largo:
        out += sha(semilla + c.to_bytes(4, "big"))
        c += 1
    return out[:largo]


def lee_record(conn):
    cab = b""
    while len(cab) < 5:
        trozo = conn.recv(5 - len(cab))
        assert trozo, "EOF en cabecera"
        cab += trozo
    largo = int.from_bytes(cab[3:5], "big")
    datos = b""
    while len(datos) < largo:
        trozo = conn.recv(largo - len(datos))
        assert trozo, "EOF en registro"
        datos += trozo
    return cab, datos


def construye_ch(variante):
    priv = bytes(range(1, 33))
    pub = x25519(priv, bytes([9]) + bytes(31))
    sid = bytes(range(32))
    ciphers = b"\x13\x03" if variante != "sin_chacha" \
        else b"\x13\x01"
    exts = b""
    if variante != "sin_version":
        exts += b"\x00\x2b\x00\x03\x02\x03\x04"
    grupo = 0x001d if variante != "sin_x25519" \
        else 0x0017
    ks = (grupo.to_bytes(2, "big")
          + (32).to_bytes(2, "big") + pub)
    exts += (b"\x00\x33"
             + (2 + len(ks)).to_bytes(2, "big")
             + len(ks).to_bytes(2, "big") + ks)
    sigalg = 0x0804 if variante != "sin_pss" else 0x0401
    exts += (b"\x00\x0d\x00\x04\x00\x02"
             + sigalg.to_bytes(2, "big"))
    cuerpo = (b"\x03\x03" + bytes(range(32))
              + bytes([len(sid)]) + sid
              + len(ciphers).to_bytes(2, "big")
              + ciphers + b"\x01\x00"
              + len(exts).to_bytes(2, "big") + exts)
    ch = b"\x01" + len(cuerpo).to_bytes(3, "big") \
        + cuerpo
    if variante == "truncado":
        ch = ch[:-10]
    return priv, sid, ch


def corre_oraculo(variante):
    proc, td, puerto = lanza_servidor([SRV_X86])
    assert puerto > 0
    priv, sid, ch = construye_ch(
        variante if variante.startswith(
            ("sin_", "truncado")) else "bueno")
    conn = socket.create_connection(("127.0.0.1", puerto),
                                    timeout=10)
    conn.sendall(b"\x16\x03\x01"
                 + len(ch).to_bytes(2, "big") + ch)
    if variante.startswith(("sin_", "truncado")):
        conn.close()
        codigo, salida, err = cierra_servidor(proc, td)
        return codigo, salida
    cab, sh = lee_record(conn)
    assert cab == b"\x16\x03\x03" \
        + len(sh).to_bytes(2, "big"), cab
    assert sh[0] == 2 and sh[4:6] == b"\x03\x03"
    sid_len = sh[38]
    assert sh[39:39 + sid_len] == sid, "sid eco"
    i = 39 + sid_len
    assert sh[i:i + 2] == b"\x13\x03"
    assert sh[i + 2] == 0
    ext_len = int.from_bytes(sh[i + 3:i + 5], "big")
    ext = sh[i + 5:i + 5 + ext_len]
    assert ext[:6] == b"\x00\x2b\x00\x02\x03\x04"
    assert ext[6:14] == \
        b"\x00\x33\x00\x24\x00\x1d\x00\x20"
    pub_srv = ext[14:46]
    assert len(sh) == i + 5 + ext_len
    cab, datos = lee_record(conn)
    assert cab[0] == 20 and datos == b"\x01", (cab, datos)
    transcript = ch + sh
    compartido = x25519(priv, pub_srv)
    th1 = sha(transcript)
    early = hmac256(bytes(32), bytes(32))
    derived = derive(early, b"derived", sha(b""))
    hs = hmac256(derived, compartido)
    c_hs = derive(hs, b"c hs traffic", th1)
    s_hs = derive(hs, b"s hs traffic", th1)
    s_key = el(s_hs, b"key", b"", 32)
    s_iv = el(s_hs, b"iv", b"", 12)
    c_key = el(c_hs, b"key", b"", 32)
    c_iv = el(c_hs, b"iv", b"", 12)
    s_fin_key = el(s_hs, b"finished", b"", 32)
    c_fin_key = el(c_hs, b"finished", b"", 32)
    cab, datos = lee_record(conn)
    assert cab[0] == 23
    plain = aead_descifra(s_key, s_iv, 0, cab, datos)
    assert plain[-1] == 22
    vuelo = plain[:-1]
    assert vuelo[:6] == b"\x08\x00\x00\x02\x00\x00"
    assert vuelo[6] == 0x0b
    cert_len_msg = int.from_bytes(vuelo[7:10], "big")
    cert_msg = vuelo[6:10 + cert_len_msg]
    cert_der, _, _, _ = hace_tls.lee_cert()
    esperado = (
        b"\x0b"
        + (1 + 3 + 3 + len(cert_der) + 2).to_bytes(
            3, "big")
        + b"\x00"
        + (3 + len(cert_der) + 2).to_bytes(3, "big")
        + len(cert_der).to_bytes(3, "big") + cert_der
        + b"\x00\x00")
    assert cert_msg == esperado, "cert exacto"
    resto = vuelo[10 + cert_len_msg:]
    assert resto[0] == 0x0f
    cv_len = int.from_bytes(resto[1:4], "big")
    cv = resto[:4 + cv_len]
    assert cv[4:6] == b"\x08\x04"
    assert int.from_bytes(cv[6:8], "big") == 256
    firma = cv[8:264]
    fin = resto[4 + cv_len:]
    assert fin[0] == 20 and len(fin) == 36
    th2 = sha(transcript + vuelo[:10 + cert_len_msg])
    contenido = (b" " * 64
                 + b"TLS 1.3, server CertificateVerify"
                 + b"\x00" + th2)
    mhash = sha(contenido)
    em = pow(int.from_bytes(firma, "big"), e_clave,
             n_clave).to_bytes(256, "big")
    assert em[-1] == 0xbc
    H = em[223:255]
    mascara = mgf1(H, 223)
    db = bytes(a ^ b for a, b in zip(em[:223], mascara))
    db = bytes([db[0] & 0x7f]) + db[1:]
    assert db[:190] == bytes(190) and db[190] == 1
    sal = db[191:223]
    assert len(sal) == 32
    assert sha(bytes(8) + mhash + sal) == H, "H PSS"
    th3 = sha(transcript + vuelo[:10 + cert_len_msg]
              + cv)
    assert fin[4:] == hmac256(s_fin_key, th3), \
        "Finished servidor"
    th4 = sha(transcript + vuelo)
    conn.sendall(b"\x14\x03\x03\x00\x01\x01")
    fin_cli = b"\x14\x00\x00\x20" \
        + hmac256(c_fin_key, th4)
    if variante == "finished_malo":
        fin_cli = fin_cli[:-1] \
            + bytes([fin_cli[-1] ^ 1])
    plain_fin = fin_cli + b"\x16"
    cabecera = b"\x17\x03\x03" \
        + (len(plain_fin) + 16).to_bytes(2, "big")
    conn.sendall(cabecera + aead_cifra(
        c_key, c_iv, 0, cabecera, plain_fin))
    if variante == "finished_malo":
        conn.close()
        codigo, salida, err = cierra_servidor(proc, td)
        return codigo, salida
    derived2 = derive(hs, b"derived", sha(b""))
    master = hmac256(derived2, bytes(32))
    c_ap = derive(master, b"c ap traffic", th4)
    s_ap = derive(master, b"s ap traffic", th4)
    c_app_key = el(c_ap, b"key", b"", 32)
    c_app_iv = el(c_ap, b"iv", b"", 12)
    s_app_key = el(s_ap, b"key", b"", 32)
    s_app_iv = el(s_ap, b"iv", b"", 12)
    plain_app = b"void" + b"\x17"
    cabecera = b"\x17\x03\x03" \
        + (len(plain_app) + 16).to_bytes(2, "big")
    ct = aead_cifra(c_app_key, c_app_iv, 0, cabecera,
                    plain_app)
    if variante == "tag_malo":
        ct = ct[:-1] + bytes([ct[-1] ^ 1])
        conn.sendall(cabecera + ct)
        conn.close()
        codigo, salida, err = cierra_servidor(proc, td)
        return codigo, salida
    conn.sendall(cabecera + ct)
    cab, datos = lee_record(conn)
    eco = aead_descifra(s_app_key, s_app_iv, 0, cab,
                        datos)
    assert eco == b"void\x17", eco
    plain_cierre = b"\x01\x00\x15"
    cabecera = b"\x17\x03\x03" \
        + (len(plain_cierre) + 16).to_bytes(2, "big")
    conn.sendall(cabecera + aead_cifra(
        c_app_key, c_app_iv, 1, cabecera, plain_cierre))
    cab, datos = lee_record(conn)
    cierre = aead_descifra(s_app_key, s_app_iv, 1, cab,
                           datos)
    assert cierre == b"\x01\x00\x15", cierre
    conn.close()
    codigo, salida, err = cierra_servidor(proc, td)
    return codigo, salida


for variante, esperado in (
        ("bueno", (0, ["1", "4"])),
        ("finished_malo", (9, ["0", "2003"])),
        ("tag_malo", (9, ["0", "2004"])),
        ("sin_chacha", (9, ["0", "2005"])),
        ("sin_x25519", (9, ["0", "2005"])),
        ("sin_pss", (9, ["0", "2005"])),
        ("sin_version", (9, ["0", "2005"])),
        ("truncado", (9, ["0", "2005"]))):
    codigo, salida = corre_oraculo(variante)
    assert (codigo, salida) == esperado, \
        (variante, codigo, salida)
    print(f"oraculo {variante}: "
          f"{codigo} {' '.join(salida)}")
print("oraculo crudo: certificado exacto, PSS y "
      "Finished del servidor verificados en Python; "
      "Finished malo 2003, tag 2004, ClientHello "
      "sin suite/grupo/firma/version o truncado 2005")

# Bench honesto: servidor void x86 proceso entero
# (spawn, lee clave del cwd, escucha, handshake
# con firma PSS en signos, eco void, cierre)
# contra servidor Python ssl en proceso (hilo,
# contexto precargado, sin spawn ni lectura de
# clave) con el mismo cliente Python ssl, y ARM
# en simulador. La verificacion del cliente es
# la misma en los tres: cadena autofirmada.
tiempos_void = []
for _ in range(7):
    t0 = time.perf_counter()
    proc, td, puerto = lanza_servidor([SRV_X86])
    eco_python_ssl(puerto, [b"void"])
    codigo, salida, err = cierra_servidor(proc, td)
    assert codigo == 0 and salida == ["1", "4"]
    tiempos_void.append((time.perf_counter() - t0)
                        * 1000)

ctx_srv_py = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx_srv_py.minimum_version = ssl.TLSVersion.TLSv1_3
ctx_srv_py.maximum_version = ssl.TLSVersion.TLSv1_3
ctx_srv_py.load_cert_chain(
    os.path.join(ECO, "tls-cert.pem"),
    os.path.join(ECO, "tls-clave.pem"))
tiempos_py = []
for _ in range(7):
    escucha = socket.socket()
    escucha.setsockopt(socket.SOL_SOCKET,
                       socket.SO_REUSEADDR, 1)
    escucha.bind(("127.0.0.1", 0))
    escucha.listen(1)
    puerto_py = escucha.getsockname()[1]

    def sirve_py():
        conn, _ = escucha.accept()
        with ctx_srv_py.wrap_socket(
                conn, server_side=True) as s:
            datos = s.recv(100)
            s.sendall(datos)
            try:
                s.unwrap()
            except (ssl.SSLError, ConnectionError):
                pass
        escucha.close()

    hilo = threading.Thread(target=sirve_py,
                            daemon=True)
    hilo.start()
    t0 = time.perf_counter()
    eco_python_ssl(puerto_py, [b"void"],
                   exigir_chacha=False)
    tiempos_py.append((time.perf_counter() - t0)
                      * 1000)
    hilo.join(10)

tiempos_arm = []
for _ in range(3):
    t0 = time.perf_counter()
    proc, td, puerto = lanza_servidor([SIM, SRV_ARM])
    eco_python_ssl(puerto, [b"void"], timeout=60)
    codigo, salida, err = cierra_servidor(proc, td)
    assert codigo == 0 and salida == ["1", "4"]
    tiempos_arm.append((time.perf_counter() - t0)
                       * 1000)
print(f"bench handshake+eco void: servidor void x86 "
      f"proceso entero mediana "
      f"{statistics.median(tiempos_void):.1f} ms "
      f"contra servidor Python ssl en proceso "
      f"mediana {statistics.median(tiempos_py):.1f} ms "
      f"(sin spawn, suite AES-256-GCM que Python "
      f"ssl no deja bajar a ChaCha en 3.12) y ARM "
      f"simulado mediana "
      f"{statistics.median(tiempos_arm):.1f} ms "
      f"(simulador, no Termux nativo); la firma "
      f"RSA-PSS en signos domina el costo void")

# Rechazos de compilacion: x86 voidc-auto y ARM
# gen0/gen1 exit 9 sin tocar el grafo, oraculo
# tambien rechaza.
def grafo_con(extra):
    base = [n for n in nodos_srv
            if n[0] != O["HUELLA"]]
    return voidc.encode(voidc.con_huella(base + extra))


casos_malos = {
    "sin-red": voidc.encode(voidc.de_signos(
        hace_tls.construye_servidor(
            llaves=["LLAVE_AZAR",
                    "LLAVE_ARCHIVO_LEER"]).signos())),
    "sin-azar": voidc.encode(voidc.de_signos(
        hace_tls.construye_servidor(
            llaves=["LLAVE_RED",
                    "LLAVE_ARCHIVO_LEER"]).signos())),
    "sin-archivo": voidc.encode(voidc.de_signos(
        hace_tls.construye_servidor(
            llaves=["LLAVE_RED",
                    "LLAVE_AZAR"]).signos())),
    "sin-llaves": voidc.encode(voidc.de_signos(
        hace_tls.construye_servidor(
            llaves=[]).signos())),
    "con-sin-azar": grafo_con([(O["SIN_AZAR"], 0, 0)]),
    "con-sin-disco": grafo_con([(O["SIN_DISCO"], 0, 0)]),
    "con-sin-red-enviar": grafo_con(
        [(O["SIN_RED_ENVIAR"], 0, 0)]),
    "huella": grafo_srv[:-2]
        + bytes([grafo_srv[-2] ^ 1]) + grafo_srv[-1:],
}
for nombre, grafo in casos_malos.items():
    assert hv.compila_oraculo(grafo) is None, nombre
    ruta = f"/tmp/void-v89-malo-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == grafo, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode, len(r0.stdout))
    r1, final = compila_con(GEN1, grafo,
                            f"malo-{nombre}")
    assert r1.returncode == 9 and final == grafo, nombre
print("rechazos TLS servidor x86 voidc-auto y ARM "
      "gen0/gen1: sin llave red, sin llave azar, "
      "sin llave archivo.leer, sin llaves, "
      "SIN_AZAR, SIN_DISCO, SIN_RED_ENVIAR y "
      "huella alterada, exit 9 sin tocar el grafo")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v88.py")],
               check=True, timeout=3600)
print("regresion verifica_v88 completa verde "
      "(encadena v87..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v89 OK")
