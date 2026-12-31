#!/usr/bin/env python3
# Verifica void v82 firma de recibos EXTERNA con
# autenticidad real: eco/firma-externa firma en signos
# un recibo VOIDEXT1 exacto de 64 B (magia,
# intencion=1, FNV-1a64 de forma) con SHA-256 +
# RSA-2048 PKCS#1 v1.5, clave privada leida de archivo
# confinado al cwd en corrida (nunca en grafo ni
# catalogo), salida recibo 64 B + firma 256 B = 320 B
# sin modulo en el archivo. eco/verifica-externa fija
# la clave publica en el grafo y rechaza recibo
# alterado (aun con FNV rehecho), firma alterada, otra
# llave, truncado y sobrante. Recibo real generado por
# el programa externa x86 contra servidor eco local
# 127.0.0.1 puerto efimero clavado en la llave, mas
# recibo sintetico exacto documentado. Byte a byte
# contra referencia hashlib + pow (cryptography no
# esta instalado) y contra OpenSSL si existe. Sin
# llaves no compila. Firmar es posterior al recibo:
# NO es TLS ni autentica el par TCP; la custodia de
# la clave privada es del operador. Regresion
# verifica_v81 completa. Sin emojis.
import hashlib, os, shutil, socket, statistics
import struct, subprocess, sys, tempfile
import threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_firma, hace_todo

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
FIRMANTE = os.path.join(ECO, "firma-externa")
VERIFICADOR = os.path.join(ECO, "verifica-externa")


def corre(cmd, ok=True, cwd=None, timeout=300):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=timeout, cwd=cwd)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout[-2000:],
                                   r.stderr[-2000:])
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v82-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    corre([AUTO, ruta])
    os.chmod(ruta, 0o755)
    if destino:
        shutil.copyfile(ruta, destino)
        os.chmod(destino, 0o755)
        return destino
    return ruta


def fnv(datos):
    h = hace_firma.FNV_BASE
    for byte in datos:
        h = ((h ^ byte) * hace_firma.FNV_PRIMO) \
            & (1 << 64) - 1
    return h


def arma_recibo(destino, llave_b, huella, resultado,
                instante):
    cuerpo = struct.pack(
        "<7Q", voidc.EXTERNA_MAGIA, destino, llave_b,
        huella, resultado & (1 << 64) - 1, instante, 1)
    return cuerpo + struct.pack("<Q", fnv(cuerpo))


entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113, len(entradas)
por_nombre = {e["nombre"]: e for e in entradas}
for nombre in ("eco/firma-externa",
               "eco/verifica-externa"):
    assert nombre in por_nombre, nombre
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B, firma-externa "
      f"{por_nombre['eco/firma-externa']['nodos']} nodos "
      f"{por_nombre['eco/firma-externa']['bytes']} B, "
      f"verifica-externa "
      f"{por_nombre['eco/verifica-externa']['nodos']} "
      f"nodos "
      f"{por_nombre['eco/verifica-externa']['bytes']} B")

n, e, d = hace_firma.lee_llave()
clave_txt = open(hace_firma.RUTA_PRIVADA, "rb").read()
prog_f = hace_firma.construye_firmante_externa()
prog_v = hace_firma.construye_verifica_externa()
txt_f = open(os.path.join(ECO, "firma-externa.signos"),
             encoding="utf-8").read()
txt_v = open(os.path.join(ECO, "verifica-externa.signos"),
             encoding="utf-8").read()
assert txt_f.strip() == prog_f.signos()
assert txt_v.strip() == prog_v.signos()
# La clave privada nunca entra a signos ni catalogo.
catalogo = open(os.path.join(ECO, "catalogo.eco"),
                encoding="utf-8").read()
for texto in (txt_f, txt_v, catalogo):
    assert f"{d:0512x}" not in texto
    assert "clave-privada" not in texto
compila_signos("firma-externa", txt_f, FIRMANTE)
compila_signos("verifica-externa", txt_v, VERIFICADOR)
print(f"firma-externa.signos: {len(prog_f.nodes) + 1} "
      f"nodos, {len(txt_f.encode())} B, "
      f"{os.path.getsize(FIRMANTE)} B ELF; "
      f"verifica-externa.signos: {len(prog_v.nodes) + 1} "
      f"nodos, {len(txt_v.encode())} B, "
      f"{os.path.getsize(VERIFICADOR)} B ELF; "
      f"privada fuera de signos/catalogo")


def firma_en_void(recibo, clave=clave_txt, centinela=None,
                  ruta_recibo="recibo.bin",
                  ruta_clave="clave.txt"):
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "recibo.bin"), recibo)
        ruta = os.path.join(td, "clave.txt")
        escribe(ruta, clave)
        os.chmod(ruta, 0o600)
        if centinela is not None:
            escribe(os.path.join(td, "recibo.firmado"),
                    centinela)
        cfg = os.path.join(td, "firma.cfg")
        escribe(cfg, b"VOID-FIRMA-EXTERNA1\n"
                + ruta_recibo.encode() + b"\n"
                + ruta_clave.encode()
                + b"\nrecibo.firmado\n")
        r = corre([FIRMANTE, cfg], ok=False, cwd=td)
        salida = os.path.join(td, "recibo.firmado")
        datos = (open(salida, "rb").read()
                 if os.path.exists(salida) else None)
        return r.returncode, r.stdout, datos


def verifica_en_void(datos):
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, "recibo.firmado")
        escribe(ruta, datos)
        r = corre([VERIFICADOR, ruta], ok=False)
        return r.returncode, r.stdout.split()


class Eco:
    def __init__(self):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.srv.settimeout(15)
        self.puerto = self.srv.getsockname()[1]
        self.recibido = []
        self.hilo = threading.Thread(target=self._corre,
                                     daemon=True)
        self.hilo.start()

    def _corre(self):
        try:
            c, _ = self.srv.accept()
        except OSError:
            return
        c.settimeout(15)
        datos = b""
        try:
            while True:
                trozo = c.recv(4096)
                if not trozo:
                    break
                datos += trozo
                c.sendall(trozo)
        except OSError:
            pass
        self.recibido.append(datos)
        c.close()
        self.srv.close()

    def espera(self):
        self.hilo.join(20)
        assert not self.hilo.is_alive()
        return self.recibido


# Recibo REAL: programa externa x86 contra servidor
# eco local efimero, destino clavado en la llave.
eco = Eco()
nodes = voidc.con_huella(
    hace_todo.externa(puerto=eco.puerto).nodes)
prog_ext = compila_signos(
    "externa-real",
    voidc.a_signos(nodes) + "\n")
with tempfile.TemporaryDirectory() as td:
    escribe(os.path.join(td, voidc.EXTERNA_LISTA), b"")
    r = corre([prog_ext], ok=False, cwd=td)
assert r.returncode == 0, r.stdout
vals = [int(x) for x in r.stdout.split()]
assert len(vals) == 11, vals
fd = vals[0]
assert 0 <= fd < 1024 and vals[1:5] == [
    4, 4, 0x64696f76, 0], vals
assert eco.espera() == [b"void"]
destino, llave_b = voidc.pack_llave_externa(
    "127.0.0.1", eco.puerto, 4102444800, 80)
assert vals[5] == destino and vals[6] == llave_b
assert vals[7] == nodes[-1][1] and vals[8] == fd
assert abs(vals[9] - int(time.time())) <= 120, vals
recibo_real = arma_recibo(destino, llave_b, vals[7],
                          fd, vals[9])
assert struct.unpack("<Q", recibo_real[56:])[0] \
    == vals[10]
assert hace_firma.recibo_ext_valido(recibo_real)
print(f"recibo real externa: fd {fd}, destino "
      f"127.0.0.1:{eco.puerto}, huella {vals[7]}, "
      f"instante {vals[9]}, FNV {vals[10]}, 64 B")

codigo, salida, firmado = firma_en_void(recibo_real)
assert codigo == 0 and salida.split() == ["1", "64",
                                          "320"], salida
esperado = hace_firma.firma_recibo_ext(recibo_real, n, d)
assert firmado == esperado and len(firmado) == 320
assert firmado[:64] == recibo_real
assert hace_firma.verifica_recibo_ext(firmado, n)
codigo_v, salida_v = verifica_en_void(firmado)
assert codigo_v == 0 and salida_v == ["1", "64"]
print(f"firma recibo real en void: 320 B byte a byte "
      f"contra hashlib+pow, sha256 "
      f"{hashlib.sha256(firmado).hexdigest()}, "
      f"verifica-externa 1 64 exit 0")

# Referencia externa OpenSSL si existe: SPKI DER armado
# a mano, dgst -sha256 -verify sobre recibo y firma.
openssl = shutil.which("openssl")
if openssl:
    def der_len(x):
        if x < 128:
            return bytes([x])
        b = x.to_bytes((x.bit_length() + 7) // 8, "big")
        return bytes([128 | len(b)]) + b

    def der(tag, cuerpo):
        return bytes([tag]) + der_len(len(cuerpo)) + cuerpo

    def der_int(x):
        b = x.to_bytes((x.bit_length() + 7) // 8 or 1,
                       "big")
        if b[0] & 128:
            b = b"\0" + b
        return der(2, b)

    oid = bytes.fromhex("06092a864886f70d0101010500")
    spki = der(0x30, der(0x30, oid) + der(
        3, b"\0" + der(0x30, der_int(n) + der_int(e))))
    import base64
    pem = (b"-----BEGIN PUBLIC KEY-----\n"
           + base64.encodebytes(spki)
           + b"-----END PUBLIC KEY-----\n")
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "pub.pem"), pem)
        escribe(os.path.join(td, "recibo.bin"), recibo_real)
        escribe(os.path.join(td, "firma.bin"), firmado[64:])
        r = subprocess.run(
            [openssl, "dgst", "-sha256", "-verify",
             os.path.join(td, "pub.pem"), "-signature",
             os.path.join(td, "firma.bin"),
             os.path.join(td, "recibo.bin")],
            capture_output=True, text=True)
    assert r.returncode == 0 and "Verified OK" in r.stdout, \
        (r.returncode, r.stdout, r.stderr)
    print("OpenSSL dgst -sha256 -verify: Verified OK "
          "sobre la firma hecha en void")
else:
    print("OpenSSL no disponible: referencia hashlib+pow")

# Recibo sintetico exacto documentado: destino de
# catalogo 127.0.0.1:18080, caducidad 4102444800,
# id 80, huella del externa de catalogo, resultado 3,
# instante fijo 1798761600. Determinista.
destino_cat, llave_cat = voidc.pack_llave_externa(
    "127.0.0.1", 18080, 4102444800, 80)
huella_cat = voidc.de_signos(open(
    os.path.join(EJ, "externa.signos"),
    encoding="utf-8").read())[-1][1]
recibo_sint = arma_recibo(destino_cat, llave_cat,
                          huella_cat, 3, 1798761600)
codigo, salida, firmado_sint = firma_en_void(recibo_sint)
assert codigo == 0 and salida.split() == ["1", "64",
                                          "320"]
assert firmado_sint == hace_firma.firma_recibo_ext(
    recibo_sint, n, d)
codigo_v, salida_v = verifica_en_void(firmado_sint)
assert codigo_v == 0 and salida_v == ["1", "64"]
print(f"recibo sintetico exacto: huella {huella_cat}, "
      f"firmado sha256 "
      f"{hashlib.sha256(firmado_sint).hexdigest()}, "
      f"verifica 1 64")

# Mutaciones del verificador: todas exit 1.
def con_fnv_rehecho(recibo):
    return recibo[:56] + struct.pack(
        "<Q", fnv(recibo[:56]))


mut_recibo = bytearray(firmado_sint)
mut_recibo[40] ^= 1            # instante alterado
mut_recibo = con_fnv_rehecho(bytes(mut_recibo[:64])) \
    + firmado_sint[64:]
mut_intencion = bytearray(firmado_sint)
mut_intencion[48] = 2
mut_intencion = con_fnv_rehecho(
    bytes(mut_intencion[:64])) + firmado_sint[64:]
casos_v = {
    "recibo-alterado-fnv-rehecho": mut_recibo,
    "intencion-2-fnv-rehecho": mut_intencion,
    "magia-alterada": b"X" + firmado_sint[1:],
    "fnv-alterado": firmado_sint[:56]
        + bytes([firmado_sint[56] ^ 1])
        + firmado_sint[57:],
    "firma-alterada": firmado_sint[:-1]
        + bytes([firmado_sint[-1] ^ 1]),
    "firma-cero": firmado_sint[:64] + bytes(256),
    "firma-sobre-n": firmado_sint[:64] + b"\xff" * 256,
    "truncado-319": firmado_sint[:319],
    "truncado-64": firmado_sint[:64],
    "sobrante-321": firmado_sint + b"x",
}
for nombre, datos in casos_v.items():
    codigo_v, salida_v = verifica_en_void(datos)
    assert codigo_v == 1, (nombre, codigo_v, salida_v)
    assert salida_v[0] == "0", (nombre, salida_v)
    assert not hace_firma.verifica_recibo_ext(datos, n), \
        nombre
# Vacio: READFILE no mapea y sale 3 sin salida, como
# todo programa disco.leer de void.
codigo_v, salida_v = verifica_en_void(b"")
assert codigo_v == 3 and salida_v == [], (codigo_v,
                                          salida_v)
print(f"mutaciones verificador rechazadas exit 1: "
      f"{len(casos_v)} casos (recibo con FNV rehecho, "
      f"firma, truncado, sobrante, magia, intencion)")

# Clave distinta: firma bien con otra RSA-2048 en void
# y el verificador con la publica fijada la rechaza.
while True:
    p_, q_ = hace_firma._primo(1024), hace_firma._primo(1024)
    if p_ != q_ and (p_ * q_).bit_length() == 2048:
        try:
            n2 = p_ * q_
            d2 = pow(65537, -1, (p_ - 1) * (q_ - 1))
            break
        except ValueError:
            pass
clave2 = (f"# llave de prueba v82\nn={n2:0512x}\n"
          f"e=65537\nd={d2:0512x}\n").encode()
codigo, salida, firmado2 = firma_en_void(recibo_sint,
                                         clave2)
assert codigo == 0, salida
assert firmado2 == hace_firma.firma_recibo_ext(
    recibo_sint, n2, d2)
assert hace_firma.verifica_recibo_ext(firmado2, n2)
assert not hace_firma.verifica_recibo_ext(firmado2, n)
codigo_v, salida_v = verifica_en_void(firmado2)
assert codigo_v == 1 and salida_v == ["0", "64"]
print("clave distinta: firma en void exacta contra su "
      "oraculo, verificador fijado rechaza 0 64 exit 1")

# Rechazos del firmante exit 9, salida intacta.
centinela = b"CENTINELA-V82"
texto_clave = clave_txt.decode()
casos_f = [
    ("recibo-63", recibo_sint[:63], clave_txt, {}),
    ("recibo-65", recibo_sint + b"x", clave_txt, {}),
    ("magia-mala", b"X" + recibo_sint[1:], clave_txt, {}),
    ("fnv-malo", recibo_sint[:56]
     + bytes([recibo_sint[56] ^ 1]) + recibo_sint[57:],
     clave_txt, {}),
    ("intencion-2", con_fnv_rehecho(
        recibo_sint[:48] + struct.pack("<Q", 2)
        + recibo_sint[56:]), clave_txt, {}),
    ("clave-hex-invalido", recibo_sint,
     texto_clave.replace("n=", "n=z", 1).encode(), {}),
    ("clave-sin-d", recibo_sint, "\n".join(
        l for l in texto_clave.splitlines()
        if not l.startswith("d=")).encode() + b"\n", {}),
    ("recibo-fuera-cwd", recibo_sint, clave_txt,
     {"ruta_recibo": "../recibo.bin"}),
    ("clave-fuera-cwd", recibo_sint, clave_txt,
     {"ruta_clave": "../clave.txt"}),
]
for nombre, recibo, clave, extra in casos_f:
    codigo, salida, datos = firma_en_void(
        recibo, clave, centinela, **extra)
    assert codigo == 9, (nombre, codigo, salida)
    assert datos == centinela, nombre
print(f"rechazos firmante exit 9 salida intacta: "
      f"{len(casos_f)} casos")

# Sin llaves o huella alterada no compila, exit 9 y
# grafo intacto. Minimo privilegio: firmante sin red,
# verificador solo disco.leer.
casos_c = {
    "firmante-sin-disco":
        hace_firma.construye_firmante_externa(
            ["LLAVE_ARCHIVO_LEER",
             "LLAVE_ARCHIVO_ESCRIBIR"]).signos(),
    "firmante-sin-archivo-leer":
        hace_firma.construye_firmante_externa(
            ["LLAVE_DISCO_LEER",
             "LLAVE_ARCHIVO_ESCRIBIR"]).signos(),
    "firmante-sin-archivo-escribir":
        hace_firma.construye_firmante_externa(
            ["LLAVE_DISCO_LEER",
             "LLAVE_ARCHIVO_LEER"]).signos(),
    "verificador-sin-disco":
        hace_firma.construye_verifica_externa(
            ["LLAVE_ARCHIVO_LEER"]).signos(),
    "firmante-huella": txt_f.strip()[:-1] + str(
        (int(txt_f.strip()[-1]) + 1) % 10),
    "verificador-huella": txt_v.strip()[:-1] + str(
        (int(txt_v.strip()[-1]) + 1) % 10),
}
for nombre, texto in casos_c.items():
    ruta = f"/tmp/void-v82-{nombre}"
    escribe(ruta, (texto + "\n").encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    grafo = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode,
                               r.stdout)
    assert open(ruta, "rb").read() == grafo, nombre
print(f"sin llaves y huella alterada: exit 9 grafo "
      f"intacto en {len(casos_c)} casos")

# Bench honesto intercalado de 11: void proceso entero
# contra Python en proceso (hashlib + pow).
t_f_void, t_f_py, t_v_void, t_v_py = [], [], [], []
for _ in range(11):
    t0 = time.perf_counter()
    codigo, salida, datos = firma_en_void(recibo_sint)
    t_f_void.append((time.perf_counter() - t0) * 1000)
    assert codigo == 0 and datos == firmado_sint
    t0 = time.perf_counter()
    assert hace_firma.firma_recibo_ext(
        recibo_sint, n, d) == firmado_sint
    t_f_py.append((time.perf_counter() - t0) * 1000)
    t0 = time.perf_counter()
    codigo_v, salida_v = verifica_en_void(firmado_sint)
    t_v_void.append((time.perf_counter() - t0) * 1000)
    assert codigo_v == 0
    t0 = time.perf_counter()
    assert hace_firma.verifica_recibo_ext(firmado_sint, n)
    t_v_py.append((time.perf_counter() - t0) * 1000)
print(f"bench firmar recibo 64 B: void "
      f"{statistics.median(t_f_void):.1f} ms proceso "
      f"entero contra Python "
      f"{statistics.median(t_f_py):.2f} ms en proceso; "
      f"verificar: void "
      f"{statistics.median(t_v_void):.1f} ms proceso "
      f"contra Python "
      f"{statistics.median(t_v_py):.2f} ms, mediana "
      f"intercalada de 11")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v81.py")],
               check=True, timeout=3600)
print("regresion verifica_v81 completa verde "
      "(encadena v80..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v82 OK")
