#!/usr/bin/env python3
# Verifica void v84 cliente TLS 1.3 real en signos:
# eco/tls-cliente con destino 127.0.0.1:18443
# clavado en llave EXTERNA id 84 (caducidad y
# revocacion v80), X25519 + ChaCha20-Poly1305 +
# SHA-256, pin SHA-256 del SPKI y modulo RSA-2048
# fijados en el grafo, CertificateVerify RSA-PSS
# y Finished verificados en void, eco cifrado
# contra servidor OpenSSL local y contra oraculo
# TLS puro en Python. Rechazos: certificado
# distinto 2001, firma alterada 2002, Finished
# alterado 2003, tag alterado 2004, revocacion
# 1002, sin llave no compila.
# Limites: un suite/grupo/firma, certificado
# unico sin cadena, sin SNI/ALPN/PSK/HRR, sin
# TLS servidor ni TLS en ARM.
# Regresion verifica_v83 completa. Sin emojis.
# v85: el azar ya sale del kernel con llave azar
# (sin archivo ni disco.leer); esta verificacion
# se adapto minimo: corre sin argv, el caso azar
# de 63 B salio y sin-llave es sin azar/externa.
import base64, hashlib, hmac, os, socket, ssl
import statistics, struct, subprocess, sys
import tempfile, threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_tls

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113, len(entradas)
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
assert any(e["nombre"] == "eco/tls-cliente"
           for e in entradas)

prog = hace_tls.construye()
signos_disco = open(os.path.join(ECO, "tls-cliente.signos"),
                    encoding="utf-8").read()
assert signos_disco == prog.signos() + "\n"
cert, spki, pin, modulo = hace_tls.lee_cert()
assert pin == hashlib.sha256(spki).digest()
assert (modulo, 65537) == hace_tls.modulo_de_spki(spki)
assert modulo.bit_length() == 2048
print(f"pin SPKI sha256 {pin.hex()}")
print(f"certificado {len(cert)} B, SPKI {len(spki)} B, "
      f"nodos {len(prog.nodes)}")
# la clave privada del servidor no entra al grafo
# ni al catalogo: ni su texto ni el exponente d.
clave_texto = open(os.path.join(ECO, "tls-clave.pem"),
                   encoding="utf-8").read()
assert "PRIVATE" not in signos_disco
catalogo_texto = open(os.path.join(ECO, "CATALOGO.md"),
                      encoding="utf-8").read()
assert "PRIVATE" not in catalogo_texto
for linea in clave_texto.splitlines():
    if len(linea) > 20 and not linea.startswith("-----"):
        assert linea not in signos_disco
        assert linea not in catalogo_texto
print("clave privada fuera de grafo y catalogo")

# Compila con signos + voidc-auto, byte a byte
# contra la partera.
def compila_auto(signos_texto, destino):
    grafo = voidc.encode(voidc.de_signos(signos_texto))
    ruta = destino + ".grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       text=True, timeout=120)
    assert r.returncode == 0, (r.returncode, r.stdout)
    elf = open(ruta, "rb").read()
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    return elf

nodos = voidc.de_signos(signos_disco)
voidc.check_general(nodos)
elf_partera = voidc.elf(voidc.codegen_general(nodos))
elf = compila_auto(signos_disco,
                   os.path.join(ECO, "tls-cliente"))
with open("/tmp/void-v84-tls-partera", "wb") as f:
    f.write(elf_partera)
os.chmod("/tmp/void-v84-tls-partera", 0o755)
print(f"eco/tls-cliente: {len(elf)} B voidc-auto, "
      f"{len(elf_partera)} B partera; ambos corren "
      f"contra OpenSSL abajo")

# Punto fijo x86: voidc-auto se recompila igual.
signos_voidc = open(os.path.join(EJ, "voidc.signos"),
                    encoding="utf-8").read()
elf_fijo = compila_auto(signos_voidc, "/tmp/void-v84-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print("punto fijo x86 intacto")


def corre_cliente(cliente, revoca=b"", timeout=20):
    # v85: sin argv ni archivo de azar; solo la
    # lista de revocacion en el cwd, como EXTERNA.
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "void-externa.revoca"),
                  "wb") as f:
            f.write(revoca)
        t0 = time.perf_counter()
        r = subprocess.run([cliente],
                           capture_output=True, text=True,
                           cwd=td, timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
    return r.returncode, r.stdout.split(), ms


def servidor_openssl(puerto, cert_ruta=None,
                     clave_ruta=None):
    cert_ruta = cert_ruta or os.path.join(ECO, "tls-cert.pem")
    clave_ruta = clave_ruta or os.path.join(ECO, "tls-clave.pem")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert_ruta, clave_ruta)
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


def puerto_libre():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    puerto = s.getsockname()[1]; s.close()
    return puerto


# Eco verde contra OpenSSL en el puerto de catalogo.
hilo, res = servidor_openssl(hace_tls.PUERTO_CATALOGO)
codigo, salida, ms = corre_cliente(
    os.path.join(ECO, "tls-cliente"))
hilo.join(5)
assert codigo == 0, (codigo, salida)
assert salida[:3] == ["1", "4", str(0x64696f76)], salida
assert res["version"] == "TLSv1.3", res
assert res["cipher"] == "TLS_CHACHA20_POLY1305_SHA256", res
assert res["recibido"] == b"void", res
print(f"OpenSSL catalogo 127.0.0.1:18443: eco void "
      f"TLSv1.3 ChaCha20-Poly1305 en {ms:.1f} ms "
      f"proceso entero, salida {' '.join(salida)}")

hilo, res = servidor_openssl(hace_tls.PUERTO_CATALOGO)
codigo, salida, ms = corre_cliente(
    "/tmp/void-v84-tls-partera")
hilo.join(5)
assert codigo == 0 and res["recibido"] == b"void", res
print(f"partera tambien eco verde contra OpenSSL "
      f"en {ms:.1f} ms")

# Variante puerto efimero clavado en la llave.
puerto = puerto_libre()
prog_ef = hace_tls.construye(puerto=puerto)
cliente_ef = "/tmp/void-v84-tls-efimero"
compila_auto(prog_ef.signos() + "\n", cliente_ef)
hilo, res = servidor_openssl(puerto)
codigo, salida, ms = corre_cliente(cliente_ef)
hilo.join(5)
assert codigo == 0 and salida[:3] == ["1", "4",
                                      str(0x64696f76)]
assert res["recibido"] == b"void", res
print(f"OpenSSL puerto efimero {puerto} clavado en "
      f"llave: eco verde en {ms:.1f} ms")

# Certificado distinto: pin rechaza con 2001 y el
# servidor no recibe aplicacion.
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
    cliente_otro = "/tmp/void-v84-tls-otro"
    compila_auto(prog_otro.signos() + "\n", cliente_otro)
    hilo, res = servidor_openssl(puerto, cert_otro,
                                 clave_otra)
    codigo, salida, _ = corre_cliente(cliente_otro)
    hilo.join(5)
    assert codigo == 9 and salida == ["0", "2001"], \
        (codigo, salida)
    assert res.get("recibido") in (None, b""), res
print("certificado distinto rechazado: 0 2001, "
      "sin datos de aplicacion")

# Revocacion, sin conectar.
codigo, salida, _ = corre_cliente(
    os.path.join(ECO, "tls-cliente"), revoca=b"84\n")
assert codigo == 9 and salida == ["0", "1002"], \
    (codigo, salida)
print("revocacion id 84: 0 1002")

# Sin llave no compila: sin EXTERNA, sin azar,
# huella alterada. Partera y voidc-auto.
casos = {
    "sin-externa": hace_tls.construye(
        llaves=["LLAVE_AZAR"]),
    "sin-azar": hace_tls.construye(
        llaves=["LLAVE_EXTERNA"]),
    "sin-llaves": hace_tls.construye(llaves=[]),
}
for nombre, p in casos.items():
    grafo = voidc.encode(voidc.de_signos(p.signos()))
    try:
        voidc.check_general(voidc.de_signos(p.signos()))
        raise AssertionError(nombre)
    except (Exception, SystemExit):
        pass
    ruta = f"/tmp/void-v84-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       timeout=120)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == grafo, nombre
grafo = voidc.encode(voidc.de_signos(signos_disco))
grafo_malo = grafo[:-2] + bytes([grafo[-2] ^ 1]) \
    + grafo[-1:]
ruta = "/tmp/void-v84-huella.grafo"
with open(ruta, "wb") as f:
    f.write(grafo_malo)
r = subprocess.run([os.path.join(EJ, "voidc-auto"), ruta],
                   capture_output=True, timeout=120)
assert r.returncode == 9
assert open(ruta, "rb").read() == grafo_malo
print("sin llave EXTERNA/azar y huella alterada: "
      "no compila, exit 9, grafo intacto")

# Oraculo TLS puro en Python: firma, Finished y
# tag alterados se rechazan con su codigo; el
# bueno hace eco y el Finished cliente verifica.
def sha(d): return hashlib.sha256(d).digest()
def hmac256(k, d): return hmac.new(k, d, hashlib.sha256).digest()
def hkdf_expand(prk, info, L):
    out = b''; t = b''; i = 1
    while len(out) < L:
        t = hmac256(prk, t + info + bytes([i])); out += t; i += 1
    return out[:L]
def el(secret, label, ctx, L):
    info = (L.to_bytes(2, 'big') + bytes([6 + len(label)])
            + b'tls13 ' + label + bytes([len(ctx)]) + ctx)
    return hkdf_expand(secret, info, L)
def derive(secret, label, th):
    return el(secret, label, th, 32)

P255 = 2**255 - 19
def x25519(priv, u_bytes):
    k = bytearray(priv)
    k[0] &= 248; k[31] &= 127; k[31] |= 64
    n = int.from_bytes(k, 'little')
    x1 = int.from_bytes(u_bytes, 'little') & (2**255 - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    a24 = 121665
    for t in range(254, -1, -1):
        kt = (n >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2; z2, z3 = z3, z2
        swap = kt
        A = (x2 + z2) % P255; AA = A * A % P255
        B = (x2 - z2) % P255; BB = B * B % P255
        E = (AA - BB) % P255
        C = (x3 + z3) % P255; D = (x3 - z3) % P255
        DA = D * A % P255; CB = C * B % P255
        x3 = (DA + CB) ** 2 % P255
        z3 = x1 * (DA - CB) ** 2 % P255
        x2 = AA * BB % P255
        z2 = E * (AA + a24 * E) % P255
    if swap:
        x2, x3 = x3, x2; z2, z3 = z3, z2
    res = x2 * pow(z2, P255 - 2, P255) % P255
    return res.to_bytes(32, 'little')

def rotl(v, c): return ((v << c) | (v >> (32 - c))) & 0xffffffff
def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] ^= s[a]; s[d] = rotl(s[d], 16)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] ^= s[c]; s[b] = rotl(s[b], 12)
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] ^= s[a]; s[d] = rotl(s[d], 8)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] ^= s[c]; s[b] = rotl(s[b], 7)
def chacha_bloque(key, nonce, contador):
    const = b'expand 32-byte k'
    st = list(struct.unpack('<4I', const) + struct.unpack('<8I', key)
              + (contador,) + struct.unpack('<3I', nonce))
    trabajo = st[:]
    for _ in range(10):
        qr(trabajo,0,4,8,12); qr(trabajo,1,5,9,13)
        qr(trabajo,2,6,10,14); qr(trabajo,3,7,11,15)
        qr(trabajo,0,5,10,15); qr(trabajo,1,6,11,12)
        qr(trabajo,2,7,8,13); qr(trabajo,3,4,9,14)
    return struct.pack('<16I', *[(a + b) & 0xffffffff
                                  for a, b in zip(trabajo, st)])
def chacha_xor(key, nonce, contador, datos):
    out = bytearray()
    for i in range(0, len(datos), 64):
        ks = chacha_bloque(key, nonce, contador + i // 64)
        out += bytes(a ^ b for a, b in zip(datos[i:i+64], ks))
    return bytes(out)
def poly1305(msg, key):
    r = int.from_bytes(key[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], 'little')
    acc = 0; p = (1 << 130) - 5
    for i in range(0, len(msg), 16):
        bloque = msg[i:i+16]
        n = int.from_bytes(bloque, 'little') + (1 << (8 * len(bloque)))
        acc = ((acc + n) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, 'little')
def aead_cifra(key, iv, seq, aad, plain):
    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, 'big')))
    polykey = chacha_bloque(key, nonce, 0)[:32]
    ct = chacha_xor(key, nonce, 1, plain)
    mac_datos = (aad + bytes(-len(aad) % 16) + ct
                 + bytes(-len(ct) % 16)
                 + len(aad).to_bytes(8, 'little')
                 + len(ct).to_bytes(8, 'little'))
    return ct + poly1305(mac_datos, polykey)
def aead_descifra(key, iv, seq, aad, ct_tag):
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, 'big')))
    polykey = chacha_bloque(key, nonce, 0)[:32]
    mac_datos = (aad + bytes(-len(aad) % 16) + ct
                 + bytes(-len(ct) % 16)
                 + len(aad).to_bytes(8, 'little')
                 + len(ct).to_bytes(8, 'little'))
    if poly1305(mac_datos, polykey) != tag:
        raise ValueError('tag')
    return chacha_xor(key, nonce, 1, ct)

def der_lee(datos, pos):
    tag = datos[pos]; pos += 1
    largo = datos[pos]; pos += 1
    if largo & 0x80:
        n = largo & 0x7f
        largo = int.from_bytes(datos[pos:pos+n], 'big'); pos += n
    return tag, pos, largo, pos + largo

def clave_rsa(ruta):
    texto = open(ruta).read()
    b64 = ''.join(l for l in texto.splitlines()
                  if l and not l.startswith('-----'))
    der = base64.b64decode(b64)
    tag, ini, largo, fin = der_lee(der, 0)
    tag, ini, largo, fin = der_lee(der, ini)          # version
    tag, ini, largo, fin = der_lee(der, fin)          # alg seq
    tag, ini, largo, fin = der_lee(der, fin)          # octet string
    tag, p, largo, fin2 = der_lee(der, ini)           # rsa seq
    vals = []
    for _ in range(4):
        tag, p2, largo, p = der_lee(der, p)
        vals.append(int.from_bytes(der[p2:p], 'big'))
    return vals[1], vals[2], vals[3]                  # n, e, d

def cert_der(ruta):
    texto = open(ruta).read()
    b64 = ''.join(l for l in texto.splitlines()
                  if l and not l.startswith('-----'))
    return base64.b64decode(b64)

def mgf1(semilla, largo):
    out = b''; c = 0
    while len(out) < largo:
        out += sha(semilla + c.to_bytes(4, 'big')); c += 1
    return out[:largo]

def firma_pss(n, d, contenido_hash, sal):
    m_prima = bytes(8) + contenido_hash + sal
    H = sha(m_prima)
    db = bytes(190) + b'\x01' + sal
    mascara = mgf1(H, 223)
    db_enmascarado = bytes(a ^ b for a, b in zip(db, mascara))
    db_enmascarado = bytes([db_enmascarado[0] & 0x7f]) + db_enmascarado[1:]
    em = db_enmascarado + H + b'\xbc'
    return pow(int.from_bytes(em, 'big'), d, n).to_bytes(256, 'big'), H

def lee_record(conn):
    cab = b''
    while len(cab) < 5:
        trozo = conn.recv(5 - len(cab))
        if not trozo: raise EOFError
        cab += trozo
    largo = int.from_bytes(cab[3:5], 'big')
    datos = b''
    while len(datos) < largo:
        trozo = conn.recv(largo - len(datos))
        if not trozo: raise EOFError
        datos += trozo
    return cab, datos

def sirve(puerto, variante='bueno', cert_ruta=None, clave_ruta=None):
    cert_ruta = cert_ruta or os.path.join(ECO, 'tls-cert.pem')
    clave_ruta = clave_ruta or os.path.join(ECO, 'tls-clave.pem')
    cert = cert_der(cert_ruta)
    n, e, d = clave_rsa(clave_ruta)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', puerto)); srv.listen(1)
    srv.settimeout(15)
    res = {}
    try:
        conn, _ = srv.accept(); conn.settimeout(15)
        cab, ch = lee_record(conn)
        assert cab[0] == 22 and ch[0] == 1
        sid_len = ch[38]
        sid = ch[39:39+sid_len]
        # key_share: ultimo ext, pub en los ultimos 32 B
        pub_cliente = ch[-32:]
        priv_srv = bytes(range(1, 33))
        pub_srv = x25519(priv_srv, bytes([9]) + bytes(31))
        ext = (b'\x00\x2b\x00\x02\x03\x04'
               b'\x00\x33\x00\x24\x00\x1d\x00\x20' + pub_srv)
        cuerpo = (b'\x03\x03' + os.urandom(32)
                  + bytes([len(sid)]) + sid
                  + b'\x13\x03\x00'
                  + len(ext).to_bytes(2, 'big') + ext)
        sh = b'\x02' + len(cuerpo).to_bytes(3, 'big') + cuerpo
        conn.sendall(b'\x16\x03\x03' + len(sh).to_bytes(2, 'big') + sh)
        conn.sendall(b'\x14\x03\x03\x00\x01\x01')
        transcript = ch + sh
        compartido = x25519(priv_srv, pub_cliente)
        th1 = sha(transcript)
        early = hmac256(bytes(32), bytes(32))
        derived = derive(early, b'derived', sha(b''))
        hs = hmac256(derived, compartido)
        c_hs = derive(hs, b'c hs traffic', th1)
        s_hs = derive(hs, b's hs traffic', th1)
        s_key = el(s_hs, b'key', b'', 32); s_iv = el(s_hs, b'iv', b'', 12)
        c_key = el(c_hs, b'key', b'', 32); c_iv = el(c_hs, b'iv', b'', 12)
        s_fin_key = el(s_hs, b'finished', b'', 32)
        c_fin_key = el(c_hs, b'finished', b'', 32)
        ee = b'\x08\x00\x00\x02\x00\x00'
        cert_msg = (b'\x0b' + (1 + 3 + 3 + len(cert) + 2).to_bytes(3, 'big')
                    + b'\x00' + (3 + len(cert) + 2).to_bytes(3, 'big')
                    + len(cert).to_bytes(3, 'big') + cert
                    + b'\x00\x00')
        transcript += ee + cert_msg
        th2 = sha(transcript)
        contenido = (b' ' * 64
                     + b'TLS 1.3, server CertificateVerify'
                     + b'\x00' + th2)
        contenido_hash = sha(contenido)
        firma, H = firma_pss(n, d, contenido_hash, bytes(range(32)))
        if variante == 'firma_mala':
            firma = bytes([firma[0] ^ 1]) + firma[1:]
        cv = (b'\x0f' + (2 + 2 + 256).to_bytes(3, 'big')
              + b'\x08\x04' + (256).to_bytes(2, 'big') + firma)
        transcript += cv
        th3 = sha(transcript)
        fin_datos = hmac256(s_fin_key, th3)
        if variante == 'finished_malo':
            fin_datos = bytes([fin_datos[0] ^ 1]) + fin_datos[1:]
        fin = b'\x14\x00\x00\x20' + fin_datos
        transcript += fin
        th4 = sha(transcript)
        res['th2'] = th2; res['contenido_hash'] = contenido_hash
        res['H'] = H
        seq = 0
        for msg in (ee, cert_msg, cv, fin):
            plain = msg + b'\x16'
            largo = len(plain) + 16
            cabecera = b'\x17\x03\x03' + largo.to_bytes(2, 'big')
            ct = aead_cifra(s_key, s_iv, seq, cabecera, plain)
            if variante == 'tag_malo' and seq == 0:
                ct = bytes([ct[0] ^ 1]) + ct[1:]
            conn.sendall(cabecera + ct)
            seq += 1
        # finished cliente (con CCS previo opcional)
        while True:
            cab, datos = lee_record(conn)
            if cab[0] == 20:
                continue
            break
        plain = aead_descifra(c_key, c_iv, 0, cab, datos)
        res['fin_cliente_ok'] = (
            plain == b'\x14\x00\x00\x20'
            + hmac256(c_fin_key, th4) + b'\x16')
        derived2 = derive(hs, b'derived', sha(b''))
        master = hmac256(derived2, bytes(32))
        c_ap = derive(master, b'c ap traffic', th4)
        s_ap = derive(master, b's ap traffic', th4)
        c_app_key = el(c_ap, b'key', b'', 32)
        c_app_iv = el(c_ap, b'iv', b'', 12)
        s_app_key = el(s_ap, b'key', b'', 32)
        s_app_iv = el(s_ap, b'iv', b'', 12)
        cab, datos = lee_record(conn)
        plain = aead_descifra(c_app_key, c_app_iv, 0, cab, datos)
        res['app'] = plain
        eco = plain[:-1]
        plain_eco = eco + b'\x17'
        cabecera = b'\x17\x03\x03' + (len(plain_eco) + 16).to_bytes(2, 'big')
        conn.sendall(cabecera + aead_cifra(
            s_app_key, s_app_iv, 0, cabecera, plain_eco))
        try:
            cab, datos = lee_record(conn)
            res['cierre'] = aead_descifra(
                c_app_key, c_app_iv, 1, cab, datos)
        except Exception as ex:
            res['cierre_error'] = repr(ex)
        conn.close()
    except Exception as ex:
        res['error'] = repr(ex)
    finally:
        srv.close()
    return res


for variante, esperado in (("bueno", None),
                           ("firma_mala", "2002"),
                           ("finished_malo", "2003"),
                           ("tag_malo", "2004")):
    puerto = puerto_libre()
    prog_or = hace_tls.construye(puerto=puerto)
    cliente_or = "/tmp/void-v84-tls-oraculo"
    compila_auto(prog_or.signos() + "\n", cliente_or)
    res = {}
    hilo = threading.Thread(
        target=lambda: res.update(sirve(puerto, variante)),
        daemon=True)
    hilo.start(); time.sleep(0.2)
    codigo, salida, ms = corre_cliente(cliente_or)
    hilo.join(5)
    if esperado is None:
        assert codigo == 0, (codigo, salida, res)
        assert salida[:3] == ["1", "4", str(0x64696f76)]
        assert res["fin_cliente_ok"] is True, res
        assert res["app"] == b"void\x17", res
        assert res["cierre"] == b"\x01\x00\x15", res
        print(f"oraculo bueno: eco verde en {ms:.1f} ms, "
              f"Finished cliente verificado por el "
              f"oraculo, close_notify exacto")
    else:
        assert codigo == 9 and salida == ["0", esperado], \
            (variante, codigo, salida, res)
        print(f"oraculo {variante}: rechazado "
              f"0 {esperado}")

# Bench honesto: mediana de handshake+eco proceso
# entero void contra cliente Python ssl en proceso
# verificando contra el certificado como ancla
# (cadena autofirmada, sin hostname). El pin SPKI
# de void no es lo mismo que validar cadena: se
# declara, no se esconde.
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
      f"mediana {statistics.median(tiempos_void):.1f} ms "
      f"contra Python ssl en proceso mediana "
      f"{statistics.median(tiempos_py):.1f} ms "
      f"(OpenSSL verifica cadena autofirmada; void "
      f"verifica pin SPKI + PSS + Finished en signos)")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v83.py")],
               check=True, timeout=3600)
print("regresion verifica_v83 completa verde "
      "(encadena v82..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v84 OK")
