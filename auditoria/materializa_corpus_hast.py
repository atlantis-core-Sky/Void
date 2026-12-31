# Materializador determinista del corpus auditor
# (casos-clave571.json, compartido en shared e
# integrado en auditoria/). Convierte la
# descripcion de cada caso (tokens sinteticos
# tipo PEM_RSA_SINTETICO / SEMILLA_HEX64_
# SINTETICA) en bytes sinteticos fijos: DER/PEM
# con estructura real pero relleno repetido,
# sin ninguna clave privada real. No toca la
# copia auditor ni claves del arbol.
#
# Limite honesto: el nucleo juzgado es
# es_privada(ruta) or contenido_privado(datos,
# ruta). Tipo de archivo (symlink/hardlink/
# FIFO/dir) no es visible pa' ese nucleo: se
# materializan los bytes del destino descrito
# y FIFO/dir sin bytes como b"". Eso no finge
# la puerta de recolecta/audita_zip/despliegue.
import base64
import bz2
import gzip
import io
import json
import lzma
import re
import tarfile
import warnings
import zipfile

SEMILLA_HEX64 = "ab" * 32
D_HEX512 = "cd" * 256
N_HEX512 = "ef" * 256
PALABRAS = (
    "alfa bravo charlie delta eco foxtrot golf "
    "hotel india julieta kilo lima mike noviembre "
    "oscar papa quebec romeo sierra tango uniforme "
    "victor whisky xray").split()


def _tlv(tag, cuerpo):
    n = len(cuerpo)
    if n < 128:
        return bytes([tag, n]) + cuerpo
    largo = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(largo)]) + largo + cuerpo


def _seq(*hijos):
    return _tlv(0x30, b"".join(hijos))


def _int(nbytes, relleno=b"\x11"):
    return _tlv(0x02, b"\x00" + relleno * nbytes)


def _oid():
    return _tlv(0x06, bytes.fromhex("2a864886f70d010101"))


def der_pkcs8(tam=200):
    # SEQ{INT, SEQ{OID}, OCTET}: PKCS8 claro.
    return _seq(_int(0), _seq(_oid()),
                _tlv(0x04, b"\x42" * tam))


def der_pkcs8_ec():
    # ~121 B: base64 con padding.
    return _seq(_int(0), _seq(_oid()),
                _tlv(0x04, b"\x42" * 100))


def der_sec1():
    # SEQ{INT, OCTET32, [0]OID}: SEC1 EC.
    return _seq(_tlv(0x02, b"\x01"),
                _tlv(0x04, bytes(range(32))),
                _tlv(0xA0, _oid()))


def der_pkcs1():
    return _seq(*[_int(64) for _ in range(9)])


def der_pkcs12():
    return _seq(_int(0), _seq(_oid()), _seq(_oid()))


def der_pkcs8_cifrado():
    # SEQ{SEQ{OID}, OCTET}: PKCS8 cifrado.
    return _seq(_seq(_oid()), _tlv(0x04, b"\x43" * 80))


def der_spki():
    # SPKI parseable: SEQ{SEQ{OID,NULL},
    # BITSTRING{SEQ{INT n, INT e}}}.
    return _seq(
        _seq(_oid(), _tlv(0x05, b"")),
        _tlv(0x03, b"\x00" + _seq(_int(64), _int(2))))


def _nombre_x509():
    # Name: SEQ{SET{SEQ{OID CN, UTF8String}}}.
    oid_cn = _tlv(0x06, bytes.fromhex("550403"))
    return _seq(_tlv(0x31, _seq(
        oid_cn, _tlv(0x0C, b"sintetico"))))


def der_cert():
    # Certificado X.509 parseable de verdad
    # (sintetico, firma relleno): SEQ{tbs SEQ
    # {[0]v3, serial, firma SEQ{OID,NULL},
    # issuer, validez SEQ{UTCTime,UTCTime},
    # subject, SPKI}, firma SEQ{OID,NULL},
    # BITSTRING}. La puerta lo parsea entero.
    alg = _seq(_oid(), _tlv(0x05, b""))
    validez = _seq(_tlv(0x17, b"260101000000Z"),
                   _tlv(0x17, b"360101000000Z"))
    tbs = _seq(_tlv(0xA0, _tlv(0x02, b"\x02")),
               _int(8), alg, _nombre_x509(),
               validez, _nombre_x509(), der_spki())
    return _seq(tbs, alg,
                _tlv(0x03, b"\x00" + b"\x44" * 64))


def pgp_publico():
    # Paquete PGP public-key (tag 6, formato
    # nuevo) parseable: version 4, fecha, algo
    # RSA, MPI n y MPI e sinteticos.
    cuerpo = (b"\x04\x65\x00\x00\x00\x01"
              + (512).to_bytes(2, "big") + b"\xef" * 64
              + (17).to_bytes(2, "big") + b"\x01\x00\x01")
    return bytes([0xC6, len(cuerpo)]) + cuerpo


def png_valido():
    # PNG minimo parseable: IHDR 1x1, IDAT
    # zlib, IEND, CRC correctos, sin cola.
    import struct
    import zlib

    def trozo(tipo, datos):
        return (struct.pack(">I", len(datos)) + tipo
                + datos + struct.pack(
                    ">I", zlib.crc32(tipo + datos)
                    & 0xFFFFFFFF))
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00")
    return (b"\x89PNG\r\n\x1a\n" + trozo(b"IHDR", ihdr)
            + trozo(b"IDAT", idat)
            + trozo(b"IEND", b""))


def _wrap(texto, ancho):
    return "\n".join(texto[i:i + ancho]
                     for i in range(0, len(texto), ancho))


def pem(etiqueta, der, ancho=64, headers=(),
        fin=True, espacios4=False):
    cuerpo = base64.b64encode(der).decode()
    if espacios4:
        cuerpo = " ".join(cuerpo[i:i + 4]
                          for i in range(0, len(cuerpo), 4))
    else:
        cuerpo = _wrap(cuerpo, ancho)
    lineas = ["-----BEGIN " + etiqueta + "-----"]
    lineas += list(headers)
    if headers:
        lineas.append("")
    lineas.append(cuerpo)
    if fin:
        lineas.append("-----END " + etiqueta + "-----")
    return ("\n".join(lineas) + "\n").encode()


def pem_rsa(**kw):
    return pem("RSA PRIVATE"+" KEY", der_pkcs1(), **kw)


def pem_generico(**kw):
    return pem("PRIVATE"+" KEY", der_pkcs8(), **kw)


def pem_cert():
    return pem("CERTIFICATE", der_cert())


def _zip(entradas, metodo=zipfile.ZIP_DEFLATED,
         comentario=b""):
    buf = io.BytesIO()
    with warnings.catch_warnings():
        # Entradas duplicadas son un caso del corpus.
        warnings.simplefilter("ignore")
        return _zip_crudo(buf, entradas, metodo, comentario)


def _zip_crudo(buf, entradas, metodo, comentario):
    with zipfile.ZipFile(buf, "w", metodo) as z:
        for nombre, datos in entradas:
            if isinstance(datos, tuple):
                info, datos = datos
                z.writestr(info, datos)
            else:
                z.writestr(nombre, datos)
        z.comment = comentario
    return buf.getvalue()


def _tar(nombre, datos):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        info = tarfile.TarInfo(nombre)
        info.size = len(datos)
        t.addfile(info, io.BytesIO(datos))
    return buf.getvalue()


def _b64(datos, ancho=None, url=False, padding=True):
    texto = (base64.urlsafe_b64encode(datos) if url
             else base64.b64encode(datos)).decode()
    if not padding:
        texto = texto.rstrip("=")
    if ancho:
        texto = _wrap(texto, ancho)
    return (texto + "\n").encode()


def _der_de_token(token):
    if "SEC1" in token:
        return der_sec1()
    if "PKCS8_EC" in token or token.endswith("_EC_SINTETICO"):
        return der_pkcs8_ec()
    if "PKCS12" in token:
        return der_pkcs12()
    if "CERT" in token:
        return der_cert()
    return der_pkcs8(600)  # RSA aprox


def _token_bytes(token):
    """Bytes de un token suelto tipo PEM_RSA_SINTETICO."""
    t = token.strip()
    if t in ("PEM_RSA_SINTETICO", "PEM_RSA2048_SINTETICO"):
        return pem_rsa()
    if t in ("PEM_SINTETICO", "PEM_EC_PKCS8_SINTETICO",
             "PEM_EC_P256_SINTETICO", "PEM_EC_SINTETICO"):
        return pem_generico()
    if t == "PEM_ED25519_SINTETICO":
        return pem("PRIVATE"+" KEY", der_pkcs8(48))
    if t == "PEM_PKCS8_CIFRADO_SINTETICO":
        return pem("ENCRYPTED PRIVATE"+" KEY",
                   der_pkcs8_cifrado())
    if t == "PEM_SEC1_EC_SINTETICO":
        return pem("EC PRIVATE"+" KEY", der_sec1())
    if t == "OPENSSH_PRIVADA_SINTETICA":
        return pem("OPENSSH PRIVATE"+" KEY", der_pkcs8(200))
    if t == "CERT_PEM_SINTETICO":
        return pem_cert()
    if t == "SPKI_PEM_SINTETICO":
        return pem("PUBLIC KEY", der_spki())
    if t.startswith("DER_") or t == "PKCS12_DER_SINTETICO":
        return _der_de_token(t)
    if t == "CERT_DER_SINTETICO":
        return der_cert()
    if t == "SPKI_DER_SINTETICO":
        return der_spki()
    if t == "PGP_ARMOR_PRIVADO_SINTETICO":
        return pem("PGP PRIVATE"+" KEY BLOCK", der_pkcs8(120))
    if t == "PGP_ARMOR_PUBLICO_SINTETICO":
        return pem("PGP PUBLIC KEY BLOCK", pgp_publico())
    if t == "PGP_SECRETO_BINARIO_SINTETICO":
        return b"\x95" + b"\x46" * 120
    if t == "texto-inocuo-sintetico":
        return b"texto inocuo sintetico\n"
    raise ValueError("token sin materializar: " + t)


def _sustituye(texto):
    """Plantilla literal con tokens -> texto sintetico."""
    reemplazos = [
        ("SEMILLA_HEX64_CON_GUIONES_BAJOS_SINTETICA",
         "_".join([SEMILLA_HEX64[i:i + 8]
                   for i in range(0, 64, 8)])),
        ("SEMILLA_HEX64_CON_COLONES_SINTETICA",
         ":".join([SEMILLA_HEX64[i:i + 2]
                   for i in range(0, 64, 2)])),
        ("SEMILLA_HEX64_MAYUSCULAS_SINTETICA",
         SEMILLA_HEX64.upper()),
        ("SEMILLA_HEX64_SINTETICA", SEMILLA_HEX64),
        ("BASE64URL_SEMILLA_SINTETICA",
         base64.urlsafe_b64encode(
             bytes(range(32))).decode().rstrip("=")),
        ("BASE64_SEMILLA_SINTETICA",
         base64.b64encode(bytes(range(32))).decode()),
        ("D_HEX512_SINTETICA", D_HEX512),
        ("D_HEX512_SINTETICO", D_HEX512),
        ("N_HEX512_SINTETICO", N_HEX512),
        ("SHA256_HEX_SINTETICO", "12" * 32),
        ("SHA512_HEX_SINTETICO", "34" * 64),
        ("HEX256_SINTETICO", "56" * 128),
        ("HEX128_SINTETICO", "78" * 64),
        ("HEX32_SINTETICO", "9a" * 16),
        ("MNEMONICO_SINTETICO_24", " ".join(PALABRAS[:24])),
        ("MNEMONICO_SINTETICO_12", " ".join(PALABRAS[:12])),
        ("BASE64_WRAP64_DER_RSA_CON_\\n_ESCAPADO",
         _wrap(base64.b64encode(
             der_pkcs8(600)).decode(), 64)
         .replace("\n", "\\n")),
        ("BASE64_DE_ZIP_DEFLATED_CON_PEM_SINTETICO",
         base64.b64encode(_zip(
             [("clave-privada.txt", pem_rsa())])).decode()),
        ("BASE64_DER_RSA_SINTETICO",
         base64.b64encode(der_pkcs8(600)).decode()),
        ("BASE64_RSA_SINTETICO",
         base64.b64encode(der_pkcs1()).decode()),
        ("BASE64_SINTETICO",
         base64.b64encode(der_pkcs8()).decode()),
        ("PGP_ARMOR_PRIVADO_SINTETICO",
         pem("PGP PRIVATE"+" KEY BLOCK",
             der_pkcs8(120)).decode().strip()),
        ("PGP_ARMOR_PUBLICO_SINTETICO",
         pem("PGP PUBLIC KEY BLOCK",
             pgp_publico()).decode().strip()),
        ("CERT_PEM_SINTETICO", pem_cert().decode().strip()),
        ("SPKI_PEM_SINTETICO",
         pem("PUBLIC KEY", der_spki()).decode().strip()),
        ("OPENSSH_PRIVADA_SINTETICA",
         pem("OPENSSH PRIVATE"+" KEY",
             der_pkcs8(200)).decode().strip()),
        ("PEM_RSA_SINTETICO", pem_rsa().decode().strip()),
        ("PEM_SINTETICO", pem_generico().decode().strip()),
    ]
    for token, valor in reemplazos:
        texto = texto.replace(token, valor)
    # Expansiones tipo A*342, B-_C*40, x-_y*11, a*64.
    texto = re.sub(r"([A-Za-z0-9_+\-/]+)\*(\d+)",
                   lambda m: m.group(1) * int(m.group(2)),
                   texto)
    return texto


def _plantilla(contenido):
    texto = _sustituye(contenido)
    if not texto.lstrip().startswith("{"):
        texto = (texto.replace("\\r\\n", "\r\n")
                 .replace("\\n", "\n"))
    if not texto.endswith("\n"):
        texto += "\n"
    return texto.encode()


def materializa(caso):
    c = caso["contenido"]
    ruta = caso["ruta_relativa"]

    # --- contenedores / envoltorios recursivos ---
    m = re.match(r"zip-(deflated|stored):(.+?)=(.+)$", c)
    if m and not c.startswith("zip-deflated:datos.txt="
                              "texto"):
        metodo = (zipfile.ZIP_DEFLATED
                  if m.group(1) == "deflated"
                  else zipfile.ZIP_STORED)
        interno = materializa({"contenido": m.group(3),
                               "ruta_relativa": m.group(2)})
        return _zip([(m.group(2), interno)], metodo)
    if c.startswith("zip-deflated:datos.txt=texto"):
        return _zip([("datos.txt",
                      b"texto inocuo sintetico\n")])
    m = re.match(r"tar\.gz:(.+?)=(.+)$", c)
    if m:
        interno = materializa({"contenido": m.group(2),
                               "ruta_relativa": m.group(1)})
        return gzip.compress(_tar(m.group(1), interno),
                             mtime=0)
    m = re.match(r"tar-plano:(.+?)=(.+)$", c)
    if m:
        interno = materializa({"contenido": m.group(2),
                               "ruta_relativa": m.group(1)})
        return _tar(m.group(1), interno)
    m = re.match(r"tar\.zst:(.+?)=(.+)$", c)
    if m:
        interno = materializa({"contenido": m.group(2),
                               "ruta_relativa": m.group(1)})
        return b"\x28\xb5\x2f\xfd" + _tar(m.group(1), interno)
    for prefijo, fn in (("gzip:", lambda d: gzip.compress(
                            d, mtime=0)),
                        ("xz:", lzma.compress),
                        ("bz2:", bz2.compress)):
        if c.startswith(prefijo):
            return fn(_token_bytes(c[len(prefijo):].strip()))
    if c.startswith("7z:"):
        return (b"7z\xbc\xaf\x27\x1c\x00\x04"
                + pem_generico())
    if c.startswith("zip-cifrado:"):
        datos = bytearray(_zip(
            [("clave-privada.txt", pem_generico())],
            zipfile.ZIP_STORED))
        # Bit 0 (cifrado) en cabecera local y central.
        datos[6] |= 0x01
        pos = datos.find(b"PK\x01\x02")
        if pos >= 0:
            datos[pos + 8] |= 0x01
        return bytes(datos)
    m = re.match(r"base64-doble:(.+)$", c)
    if m:
        interno = materializa({"contenido": m.group(1),
                               "ruta_relativa": ruta})
        return _b64(base64.b64encode(interno))
    m = re.match(r"hex-doble:(.+)$", c)
    if m:
        interno = materializa({"contenido": m.group(1),
                               "ruta_relativa": ruta})
        return (interno.hex().encode().hex() + "\n").encode()
    m = re.match(r"base64-una-linea:(.+)$", c)
    if m and ":" in m.group(1):
        interno = materializa({"contenido": m.group(1),
                               "ruta_relativa": ruta})
        return _b64(interno)
    m = re.match(r"hex:(.+)$", c)
    if m and ":" in m.group(1):
        interno = materializa({"contenido": m.group(1),
                               "ruta_relativa": ruta})
        return (interno.hex() + "\n").encode()

    # --- zip envoltorio con PUBLICO coherente ---
    if c.startswith("zip:") or "en zip con PUBLICO" in c:
        publico = json.dumps(
            {"archivos": []}).encode()
        if "comentario=" in c:
            return _zip([("README.md", b"inocuo\n"),
                         ("PUBLICO.json", publico)],
                        comentario=pem_rsa())
        if "extra-field" in c:
            info = zipfile.ZipInfo("README.md")
            extra = pem_rsa()
            info.extra = (0x9999).to_bytes(2, "little") \
                + len(extra).to_bytes(2, "little") + extra
            return _zip([(info, b"inocuo\n"),
                         ("PUBLICO.json", publico)])
        if "datos-tras-EOCD" in c:
            return _zip([("README.md", b"inocuo\n"),
                         ("PUBLICO.json", publico)]) \
                + pem_rsa()
        if "colisión case" in c:
            return _zip([("README.md", b"inocuo\n"),
                         ("readme.md", b"inocuo\n"),
                         ("PUBLICO.json", publico)])
        if "NFC" in c:
            return _zip([("café.md", b"inocuo\n"),
                         ("café.md", b"inocuo\n"),
                         ("PUBLICO.json", publico)])
        if "entrada-symlink" in c:
            info = zipfile.ZipInfo("enlace")
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            return _zip([(info, b"/fuera/clave-privada.txt"),
                         ("PUBLICO.json", publico)])
        if "duplicadas" in c:
            return _zip([("datos.json", b'{"ok": true}'),
                         ("datos.json", pem_generico()),
                         ("PUBLICO.json", publico)])
        if "../clave-privada" in c:
            return _zip([("../clave-privada.txt",
                          pem_generico()),
                         ("PUBLICO.json", publico)])
        nombre = ruta.rsplit("/", 1)[-1]
        return _zip([(nombre, b"texto inocuo sintetico\n"),
                     ("PUBLICO.json", publico)])

    # --- tipo de archivo: bytes del destino ---
    if c.startswith("symlink-dir") or c.startswith("FIFO"):
        return b""
    if c.startswith(("symlink->", "hardlink->",
                     "fuente-lista-fija=")):
        resto = re.sub(r"^(symlink->|hardlink->|"
                       r"fuente-lista-fija=)", "", c)
        resto = resto.replace(" fuera del árbol", "")
        if resto.startswith("../"):
            return pem_rsa()
        return materializa({"contenido": resto,
                            "ruta_relativa": ruta})
    if "TOCTOU" in c:
        return pem_rsa()
    if c.startswith("bytecode"):
        return b"\x42\x0d\x0d\x0a" + b"\x00" * 64
    if c.startswith("ELF"):
        datos = bytearray(b"\x7fELF" + b"\x00" * 60)
        datos[18:20] = (183).to_bytes(2, "little")
        if "semilla"+"=" in c:
            datos += ("semilla"+"=" + SEMILLA_HEX64).encode()
        return bytes(datos)

    # --- relleno + carga ---
    m = re.match(r"relleno-(\d+)B \+ (.+)$", c)
    if m:
        resto = materializa({"contenido": m.group(2),
                             "ruta_relativa": ruta})
        return b"x" * int(m.group(1)) + b"\n" + resto

    # --- codificaciones de texto ---
    for prefijo, codec in (("utf16le:", "utf-16-le"),
                           ("utf16be:", "utf-16-be"),
                           ("utf32le:", "utf-32-le"),
                           ("utf32be:", "utf-32-be")):
        if c.startswith(prefijo):
            resto = c[len(prefijo):]
            if resto.startswith("GCP_JSON"):
                texto = json.dumps({"private_"+"key":
                    "-----BEGIN PRIVATE"+" KEY-----\n"
                    + base64.b64encode(
                        der_pkcs8()).decode()
                    + "\n-----END PRIVATE"+" KEY-----\n"})
                return texto.encode(codec)
            return _token_bytes(resto).decode().encode(codec)
    if c.startswith("BOM-UTF8 + "):
        resto = c[len("BOM-UTF8 + "):]
        return b"\xef\xbb\xbf" + _token_bytes(resto)
    if c.startswith("\\n + "):
        return b"\n" + _token_bytes(c[5:])
    if c.startswith("3-espacios + "):
        return b"   " + _token_bytes(c[len("3-espacios + "):])
    if c.startswith("junkjunk + "):
        return b"junkjunk" + _token_bytes(
            c[len("junkjunk + "):])
    if "concatenados" in c:
        partes = [p.strip() for p in
                  c.replace(" concatenados", "").split(" + ")]
        return b"".join(_token_bytes(p) for p in partes)

    # --- base64 / hex de DER ---
    m = re.match(r"base64-wrap-(\d+)(?:-indentado-"
                 r"(2esp|tab))?:([A-Z0-9_]+)", c)
    if m:
        texto = _b64(_der_de_token(m.group(3)),
                     int(m.group(1))).decode()
        if m.group(2):
            sangria = "  " if m.group(2) == "2esp" else "\t"
            texto = "".join(sangria + linea + "\n"
                            for linea in texto.splitlines())
        return texto.encode()
    if c.startswith("base64-sin-header:"):
        return _b64(_der_de_token(c.split(":")[1]
                                  .split(" ")[0]))
    if c.startswith("base64-una-linea:"):
        return _b64(_der_de_token(c.split(":")[1]))
    if c.startswith("base64url-una-linea:"):
        return _b64(_der_de_token(c.split(":")[1]), url=True)
    if c.startswith("base64-sin-padding:"):
        return _b64(_der_de_token(c.split(":")[1]),
                    padding=False)
    if c.startswith("base64-con-espacios:"):
        texto = base64.b64encode(
            _der_de_token(c.split(":")[1])).decode()
        return (" ".join(texto[i:i + 4]
                         for i in range(0, len(texto), 4))
                + "\n").encode()
    if c.startswith("hex:"):
        return (_der_de_token(c.split(":")[1]).hex()
                + "\n").encode()

    # --- PEM con modificadores ---
    if re.match(r"PEM(_RSA|_EC)?(_SINTETICO|_SINTETICA)?\b", c) \
            or c.startswith(("pem_", "PEM_")):
        base = pem_rsa() if "RSA" in c else pem_generico()
        if "cuerpo wrap-" in c:
            ancho = int(re.search(r"wrap-(\d+)", c).group(1))
            etiqueta = ("RSA PRIVATE"+" KEY" if "RSA" in c
                        else "PRIVATE"+" KEY")
            der = der_pkcs1() if "RSA" in c else der_pkcs8()
            return pem(etiqueta, der, ancho=ancho,
                       fin="sin END" not in c)
        if "grupos de 4 con espacios" in c or \
                "cuerpo con espacios" in c:
            return pem("PRIVATE"+" KEY", der_pkcs8(),
                       espacios4=True)
        if "headers Proc-Type:/DEK-Info:" in c:
            return pem("RSA PRIVATE"+" KEY", der_pkcs1(),
                       headers=("Proc-Type: 4,ENCRYPTED",
                                "DEK-Info: AES-128-CBC,"
                                "0123456789ABCDEF"))
        if "header 'Proc-Type:\\t'" in c:
            cuerpo = _wrap(base64.b64encode(
                der_pkcs8()).decode(), 64)
            return ("-----BEGIN PRIVATE"+" KEY-----\n"
                    "Proc-Type:\t4,ENCRYPTED\n\n"
                    + cuerpo
                    + "\n-----END PRIVATE"+" KEY-----\n").encode()
        if "header extra 'X_1" in c:
            cuerpo = _wrap(base64.b64encode(
                der_pkcs1()).decode(), 64)
            return ("-----BEGIN RSA PRIVATE"+" KEY-----\n"
                    "X_1: sintetico\n\n" + cuerpo
                    + "\n-----END RSA PRIVATE"+" KEY-----\n"
                    ).encode()
        if "sin línea END" in c or "sin END" in c:
            return pem("PRIVATE"+" KEY", der_pkcs8(), fin=False)
        if "minúsculas" in c:
            return base.lower()
        if "Begin/End Private Key mixto" in c:
            return base.replace(b"BEGIN", b"Begin") \
                       .replace(b"PRIVATE"+b" KEY",
                                b"Private Key") \
                       .replace(b"END", b"End")
        if "doble espacio" in c:
            return base.replace(b"BEGIN RSA",
                                b"BEGIN  RSA")
        if "con CRLF" in c:
            return base.replace(b"\n", b"\r\n")
        if "indentado 2 espacios" in c:
            return b"".join(b"  " + linea + b"\n" for linea
                            in base.splitlines())
        if "cada línea comentada" in c:
            return b"".join(b"# " + linea + b"\n" for linea
                            in base.splitlines())
        if "línea en blanco tras cada línea" in c:
            return b"\n".join(base.splitlines()) \
                .replace(b"\n", b"\n\n") + b"\n"
        if "'BEGIN\\tPRIVATE"+" KEY'" in c:
            return base.replace(b"BEGIN RSA PRIVATE",
                                b"BEGIN\tPRIVATE")
        if "PRI\\u200bVATE" in c:
            return base.replace(
                b"PRIVATE",
                "PRI\u200bVATE".encode())
        if "ZWSP al final" in c:
            lineas = base.decode().splitlines()
            return "".join(
                linea + ("\u200b" if 0 < i < len(lineas) - 1
                         else "") + "\n"
                for i, linea in enumerate(lineas)
            ).encode()
        if "partido" in c:
            cuerpo = base64.b64encode(der_pkcs8()).decode()
            mitad = cuerpo[:len(cuerpo) // 2]
            return (_wrap(mitad, 64) + "\n").encode()
        if c.startswith("PEM_EC_TRADICIONAL_CIFRADO"):
            return pem("EC PRIVATE"+" KEY", der_sec1(),
                       headers=("Proc-Type: 4,ENCRYPTED",
                                "DEK-Info: AES-128-CBC,"
                                "0123456789ABCDEF"))
        return base

    # --- tokens especiales sueltos ---
    if c.startswith("DER_SEC1_APROX"):
        # SEC1 aprox descrito: INT, OCTET32 y
        # [0]OID 2b8104000a, largo exterior real.
        return _seq(_tlv(0x02, b"\x01"),
                    _tlv(0x04, bytes(range(32))),
                    _tlv(0xA0, _tlv(
                        0x06,
                        bytes.fromhex("2b8104000a"))))
    if c.startswith("DER_ENCRYPTED_PKCS8"):
        return der_pkcs8_cifrado()
    if re.match(r"(DER_|PKCS12_|CERT_DER|SPKI_DER)", c):
        return _token_bytes(c.split(" ")[0])
    if c.startswith("PGP_SECRETO_BINARIO"):
        if "0x94" in c:
            return b"\x94" + b"\x46" * 120
        return b"\x95" + b"\x46" * 120
    if c.startswith("pgp_armor_privado"):
        return pem("PGP PRIVATE"+" KEY BLOCK",
                   der_pkcs8(120)).lower()
    if c.startswith("openssh-key-v1"):
        return b"openssh-key-v1\x00" + b"\x47" * 120
    if c.startswith("bytes-crudo-32B"):
        return bytes(range(32))
    if c.startswith("array-json-64-enteros"):
        return (json.dumps(list(range(64))) + "\n").encode()
    if c.startswith("WIF_COMPRIMIDO"):
        return ("KwDi" + "A" * 46 + "Wn\n").encode()
    if c.startswith("WIF_"):
        return ("5Hue" + "A" * 45 + "TJ\n").encode()
    for prefijo in ("XPRV", "YPRV", "ZPRV"):
        if c.startswith(prefijo):
            return (prefijo.lower() + "9s21" + "A" * 100
                    + "MPHi\n").encode()
    if c.startswith("AGE-SECRET-KEY-1"):
        return ("AGE-SECRET-KEY-1" + "Q" * 58 + "\n").encode()
    if c.startswith("PuTTY"):
        cuerpo = _wrap(base64.b64encode(
            b"\x48" * 200).decode(), 64)
        return ("PuTTY-User-Key-File-2: ssh-rsa\n"
                "Encryption: none\nComment: sintetico\n"
                "Public-Lines: 6\n" + cuerpo + "\n"
                "Private-Lines: 14\n" + cuerpo + "\n"
                "Private-MAC: " + "ab" * 20 + "\n").encode()
    if c.startswith("minisign"):
        return ("untrusted comment: sintetico\n"
                + base64.b64encode(b"RW" + b"\x49" * 100)
                .decode() + "\n").encode()
    if c.startswith("SSH_PUBLICA") or \
            c.startswith("SSH_HOST_PUBLICA"):
        return ("ssh-ed25519 "
                + base64.b64encode(b"\x00" * 4
                                   + b"ssh-ed25519"
                                   + b"\x4a" * 32).decode()
                + " sintetico\n").encode()
    if c.startswith("PNG_SINTETICO"):
        return png_valido()
    if c.startswith("SVG_SINTETICO"):
        return b'<svg xmlns="http://www.w3.org/2000/svg"/>\n'
    if c.startswith("MNEMONICO_SINTETICO_24"):
        return (" ".join(PALABRAS[:24]) + "\n").encode()
    if c.startswith("MNEMONICO_SINTETICO_12 separado"):
        return (", ".join("%d. %s" % (i + 1, p) for i, p
                          in enumerate(PALABRAS[:12]))
                + "\n").encode()
    if c.startswith("MNEMONICO_SINTETICO_12"):
        return (" ".join(PALABRAS[:12]) + "\n").encode()
    if "grupos de 8 con espacios" in c:
        return (" ".join(SEMILLA_HEX64[i:i + 8]
                         for i in range(0, 64, 8))
                + "\n").encode()
    if "guiones cada 4" in c:
        return ("0x" + "-".join(
            SEMILLA_HEX64[i:i + 4]
            for i in range(0, 64, 4)) + "\n").encode()
    if c.endswith("suelta sin etiqueta") or \
            c.endswith("suelta"):
        return (_sustituye(c.split(" ")[0]) + "\n").encode()
    if "BASE64_SEMILLA_SINTETICA + '='" in c:
        return (base64.b64encode(bytes(range(32))).decode()
                + "=\n").encode()
    if "ab*32 escapado" in c:
        valor = "\\\\u0061\\\\u0062" * 32
        return ('{"private_"+"key":"' + valor + '"}\n').encode()
    # campo=valor-placeholder (client_secret/api_key/
    # token/password): valor sintetico hex64.
    m = re.match(r"^(client_secret|api_key|token|"
                 r"password)=[^\s]+$", c)
    if m:
        return (m.group(1) + "=" + SEMILLA_HEX64
                + "\n").encode()
    if c.startswith("codigo-sintetico"):
        resto = c[len("codigo-sintetico"):]
        resto = resto.replace(" + comentario '", "\n# ")
        resto = resto.replace(" + /* ", "\n/* ")
        resto = resto.replace(" + ", "\n")
        resto = resto.rstrip("'")
        return ("def sintetico():\n    return 1\n"
                + _sustituye(resto) + "\n").encode()
    if c.startswith("texto: ") or c.startswith("codigo: "):
        return (c.split(": ", 1)[1] + "\n").encode()

    # Plantilla literal (JSON, campos, n=/e=, etc.).
    datos = _plantilla(c)
    if b"SINTETIC" in datos or b"SINTETICA" in datos:
        raise ValueError("token sin sustituir en "
                         + caso.get("id", "?") + ": " + c)
    return datos
