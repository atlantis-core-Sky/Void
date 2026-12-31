#!/usr/bin/env python3
# Ecosistema void v27 registro firmado + v28 Montgomery
# + v30 servidor de registro paralelo + v31 firma del
# compuesto al enlazar en signos + v39 ventana Montgomery
# de 4 bits al firmar + v41 cuadrado Montgomery
# especializado por simetria i<j + v82 firma de
# recibos EXTERNA VOIDEXT1 con autenticidad real
# + v94 firma de recibos IAM VOID-IAC (iam-csv v93)
# con la misma RSA-2048 y clave publica fijada
# + v96 aprobacion IAM firmada: eco/aprueba-iam
# valida la propuesta canonica VOID-AIP exacta y
# la firma con la privada del aprobador; la
# verificacion vive dentro de eco/iam-csv-firmado
# (eco/hace_iam_firmado.py) con la publica fijada.
# + v112 aprobacion GPU firmada: eco/aprueba-gpu
# valida la propuesta VOID-GL1 exacta y la firma
# con la privada del aprobador; la verificacion
# vive en eco/gpu-lanza-firmado con publica fijada.
# + v113 aprobacion GPU efimera anti-replay:
# eco/aprueba-gpu-efimero valida la propuesta
# VOID-GL2 (nonce 128 bits, ventana monotonica
# exacta 300000 ms) y no firma vencida ni futura
# (llave tiempo); eco/revoca-gpu-efimero firma el
# registro VOID-GLR ligado a nonce/ventana/huella
# de la spec y huella de la propuesta. El ejecutor
# vive en eco/hace_gpu_efimero.py.
# + v115 compuerta de aprobacion pa' la spec GPU
# v2 f32 (op 5..11 de v114), sin op nuevo:
# eco/aprueba-gpu2-efimero valida la propuesta
# VOID-G2P de 120 B (spec v2 entera: op, d0,
# bloque, grid, a bits f32, d1, d2, huella de los
# 72 B, nonce 128 bits, ventana monotonica exacta
# 300000 ms) y no firma vencida ni futura (llave
# tiempo); eco/revoca-gpu2-efimero firma el
# registro VOID-G2R ligado a nonce/ventana/huella
# de la spec v2 y huella de la propuesta. La
# compuerta vive en eco/hace_gpu2_efimero.py y
# escribe el recibo VOID-G2L en kernel2.lanza.
# + compuerta de aprobacion pa' la spec GPU v3
# tiling f16/bf16 (op 12/13, bloque 256, a=0):
# eco/aprueba-gpu3-efimero valida la propuesta
# VOID-G3P de 120 B (spec v3 entera: op, M,
# bloque, grid de tiles, a=0, N, K, huella de
# los 72 B, nonce 128 bits, ventana monotonica
# exacta 300000 ms) y no firma vencida ni
# futura (llave tiempo); eco/revoca-gpu3-
# efimero firma el registro VOID-G3R ligado a
# nonce/ventana/huella de la spec v3 y huella
# de la propuesta. La compuerta vive en
# eco/hace_gpu3_efimero.py y escribe el recibo
# VOID-G3L en kernel3.lanza. Magias G3P/G3R/
# G3E/G3L separadas de G2 y de GL: una
# aprobacion v1/v2 nunca calza en la v3.
# + v97 aprobacion efimera anti-replay:
# eco/aprueba-efimero valida la propuesta v2
# VOID-AI2 (nonce 128 bits, emitida/expira
# monotonicos, ventana exacta 300000 ms) y no
# firma vencida (llave tiempo); eco/revoca-
# efimero firma el registro VOID-AIR ligado a
# nonce/token/huella de la propuesta. El
# ejecutor vive en eco/hace_iam_efimero.py.
#
# El manifiesto de modulos se firma con RSA-2048
# PKCS#1 v1.5 + SHA-256 y la verificacion corre ENTERA en
# void: `eco/firma` es un programa en signos que lee un
# paquete firmado (argv[1], llave disco.leer), recalcula
# SHA-256 del manifiesto en signos, eleva la firma a
# e=65537 modulo n y compara el bloque PKCS completo byte
# a byte. Imprime valido (1/0) y bytes del manifiesto;
# sale 0 si la firma calza y 1 si no. Sin llave
# disco.leer no compila, como todo efecto en void.
#
# v29: el mismo verificador compone el cliente del registro
# remoto local: descarga el paquete firmado por TCP solo
# 127.0.0.1 con llave red, fija el modulo RSA esperado en
# el grafo (un paquete firmado por otra llave se rechaza
# aunque sea autoconsistente), verifica SHA-256/Montgomery
# en signos y solo tras valido escribe paquete y manifiesto
# por nombre confinado al cwd. Invalido no abre salidas.
#
# v28: el mulmod doble-y-suma bit a bit de v27 (129
# miembros base 2^16, 2048 pasos por multiplicacion) se
# reemplaza por multiplicacion de Montgomery por escuela
# base 2^32: 64 miembros, producto 64x64 y reduccion
# 64x64 con n' = -n^-1 mod 2^32 calculado en signos por
# Newton, R = 2^2048 y R^2 mod n por 4096 dobles con
# resta condicional, todo en signos. El bucle interno
# vive en registros con punteros que avanzan (sin slots
# ni indice por miembro): t = T + a*b + acarreo cabe en
# u64 exacto porque a, b, T y acarreo son < 2^32.
# Entrar a forma Montgomery es mulmont(sig, R^2), salir
# es mulmont(res, 1); entre medio, 16 cuadrados y una
# multiplicacion, igual que v27 pero sin division ni
# pasos por bit.
#
# Paquete firmado (binario):
#   magia "VOIDFIR1" | len manifiesto u64 LE |
#   manifiesto | firma 256 B BE | modulo n 256 B BE
# e es fijo 65537 y vive en el grafo, no en el paquete:
# un paquete no puede cambiar el exponente.
#
# Firmar es autoria (como hace_todo.py): la llave privada
# vive en eco/clave-privada.txt con permisos 0600 y nunca
# entra al catalogo ni al paquete; la publica queda en
# eco/clave-publica.txt y dentro de cada paquete firmado.
# Si la privada se pierde, se genera otra y se re-firma:
# los paquetes viejos dejan de calzar, que es el punto.
# Sin emojis en codigo.
import hashlib, os, secrets, sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
MOD = os.path.join(ECO, "mod")
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc
O = voidc.OPS

MAGIA = b"VOIDFIR1"
MAGIA_EXT = b"VOIDEXT1"   # recibo EXTERNA v80/v81
RECIBO_EXT = 64
FIRMADO_EXT = RECIBO_EXT + 256
MAGIA_IAM = b"VOID-IAC"  # recibo iam-csv v93
MAX_PROP_IAM = 100000
MAX_RECIBO_IAM = 40 + 40 * MAX_PROP_IAM
MAGIA_PROP_IAM = b"VOID-AIP"  # propuesta v96
MAGIA_TOKEN_IAM = b"IAM-PCSV"  # token v93 dentro
MAX_PROPUESTA_IAM = 64 + 32 * MAX_PROP_IAM
MAGIA_PROP2_IAM = b"VOID-AI2"  # propuesta v97
MAGIA_REVOCA_IAM = b"VOID-AIR"  # revocacion v97
MAGIA_ESTADO_IAM = b"VOID-AIE"  # estado v97
MAGIA_GPU = b"VOID-GL1"  # propuesta/recibo GPU v111
RECIBO_GPU = 72
MAGIA_PROP2_GPU = b"VOID-GL2"  # propuesta efimera v113
PROPUESTA2_GPU = 104
MAGIA_REVOCA_GPU = b"VOID-GLR"  # revocacion v113
REVOCA_GPU = 72
MAGIA_ESTADO_GPU = b"VOID-GLE"  # estado v113
ESTADO_GPU = 64
MAGIA_PROP_GPU2 = b"VOID-G2P"   # propuesta v2 v115
PROPUESTA_GPU2 = 120
MAGIA_REVOCA_GPU2 = b"VOID-G2R"  # revocacion v115
REVOCA_GPU2 = 72
MAGIA_ESTADO_GPU2 = b"VOID-G2E"  # estado v115
ESTADO_GPU2 = 64
MAGIA_RECIBO_GPU2 = b"VOID-G2L"  # recibo v115
RECIBO_GPU2 = 88
MAGIA_PROP_GPU3 = b"VOID-G3P"   # propuesta v3
PROPUESTA_GPU3 = 120
MAGIA_REVOCA_GPU3 = b"VOID-G3R"  # revocacion v3
REVOCA_GPU3 = 72
MAGIA_ESTADO_GPU3 = b"VOID-G3E"  # estado v3
ESTADO_GPU3 = 64
MAGIA_RECIBO_GPU3 = b"VOID-G3L"  # recibo v3
RECIBO_GPU3 = 88
MAX_PROPUESTA2_IAM = 96 + 32 * MAX_PROP_IAM
VENTANA_IAM_MS = 300000        # 5 min exactos
FNV_BASE = 14695981039346656037
FNV_PRIMO = 1099511628211
EXPONENTE = 65537
BYTES_RSA = 256
MIEMBROS = 64             # 64 x 32 bits = 2048
MAX_MANIFIESTO = 1048576
# DigestInfo SHA-256 (RFC 8017): prefijo antes del hash.
PREFIJO_SHA256 = bytes.fromhex(
    "3031300d060960864801650304020105000420")

K_SHA256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]
H_SHA256 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

# --- autoria: llave, firma, paquete ---------------------

RUTA_PRIVADA = os.path.join(ECO, "clave-privada.txt")
RUTA_PUBLICA = os.path.join(ECO, "clave-publica.txt")
RUTA_FIRMADO = os.path.join(MOD, "manifiesto.firmado")


def _es_primo(n, rondas=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rondas):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _primo(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _es_primo(c):
            return c


def genera_llave(forzar=False):
    # RSA-2048, e=65537. La privada queda solo en disco
    # local con 0600; nunca en el paquete ni el catalogo.
    while True:
        p, q = _primo(1024), _primo(1024)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != 2048:
            continue
        phi = (p - 1) * (q - 1)
        try:
            d = pow(EXPONENTE, -1, phi)
        except ValueError:
            continue
        break
    if os.path.lexists(RUTA_PRIVADA) \
            or os.path.lexists(RUTA_PUBLICA):
        if not forzar:
            raise FileExistsError(
                "ya existe llave del aprobador: no rota en silencio; forzar=True solo en copia fresca")
        for ruta in (RUTA_PRIVADA, RUTA_PUBLICA):
            if os.path.islink(ruta):
                raise ValueError(
                    "llave symlink no se pisa: " + ruta)
            if os.path.exists(ruta):
                os.remove(ruta)
    fd = os.open(RUTA_PRIVADA,
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(f"# void llave privada RSA-2048 v27: no compartir\n"
                f"n={n:0512x}\ne={EXPONENTE}\nd={d:0512x}\n")
    with open(RUTA_PUBLICA, "w", encoding="utf-8") as f:
        f.write(f"# void llave publica RSA-2048 v27\n"
                f"n={n:0512x}\ne={EXPONENTE}\n")
    return n, EXPONENTE, d


def lee_llave():
    # Fail-closed (mina v178): sin privada no
    # se genera clave nueva ni se rota la
    # publica fijada en silencio. Generar es
    # acto explicito del operador/despliegue
    # via genera_llave().
    if not os.path.exists(RUTA_PRIVADA):
        raise SystemExit(
            "falta la privada del aprobador: "
            "no se genera ni se rota la publica "
            "en silencio")
    datos = {}
    for linea in open(RUTA_PRIVADA, encoding="utf-8"):
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.strip().split("=", 1)
            datos[k] = v
    n, e, d = (int(datos["n"], 16), int(datos["e"]),
               int(datos["d"], 16))
    if os.path.exists(RUTA_PUBLICA):
        if (n, e) != lee_publica():
            raise ValueError("privada aprobador no calza publica")
    return n, e, d


def lee_publica():
    datos = {}
    for linea in open(RUTA_PUBLICA, encoding="utf-8"):
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.strip().split("=", 1)
            datos[k] = v
    return int(datos["n"], 16), int(datos["e"])


def bloque_pkcs(manifiesto):
    t = PREFIJO_SHA256 + hashlib.sha256(manifiesto).digest()
    ps = b"\xff" * (BYTES_RSA - len(t) - 3)
    return b"\x00\x01" + ps + b"\x00" + t


def firma_manifiesto(manifiesto=None):
    if manifiesto is None:
        manifiesto = open(os.path.join(MOD, "manifiesto.eco"),
                          "rb").read()
    assert 0 < len(manifiesto) <= MAX_MANIFIESTO
    n, e, d = lee_llave()
    if not os.path.exists(RUTA_PUBLICA):
        with open(RUTA_PUBLICA, "w", encoding="utf-8") as f:
            f.write(f"# void llave publica RSA-2048 v27\n"
                    f"n={n:0512x}\ne={e}\n")
    em = int.from_bytes(bloque_pkcs(manifiesto), "big")
    firma = pow(em, d, n).to_bytes(BYTES_RSA, "big")
    paquete = (MAGIA + len(manifiesto).to_bytes(8, "little")
               + manifiesto + firma
               + n.to_bytes(BYTES_RSA, "big"))
    with open(RUTA_FIRMADO, "wb") as f:
        f.write(paquete)
    return paquete


def verifica_python(paquete):
    # Oraculo de referencia pa' las pruebas.
    if len(paquete) < 16 + 1 + 2 * BYTES_RSA:
        return False
    if paquete[:8] != MAGIA:
        return False
    mlen = int.from_bytes(paquete[8:16], "little")
    if len(paquete) != 16 + mlen + 2 * BYTES_RSA:
        return False
    manifiesto = paquete[16:16 + mlen]
    firma = int.from_bytes(
        paquete[16 + mlen:16 + mlen + BYTES_RSA], "big")
    n = int.from_bytes(paquete[16 + mlen + BYTES_RSA:], "big")
    if firma >= n or n % 2 == 0:
        return False
    em = pow(firma, EXPONENTE, n).to_bytes(BYTES_RSA, "big")
    return em == bloque_pkcs(manifiesto)


def recibo_ext_valido(recibo):
    # Recibo EXTERNA v80/v81 exacto: 64 B, magia
    # VOIDEXT1, intencion=1 en offset 48 y FNV-1a64 de
    # los 56 B previos en offset 56 (u64 LE). El FNV no
    # es firma: solo prueba forma antes de firmar.
    if len(recibo) != RECIBO_EXT or recibo[:8] != MAGIA_EXT:
        return False
    if int.from_bytes(recibo[48:56], "little") != 1:
        return False
    h = FNV_BASE
    for byte in recibo[:56]:
        h = ((h ^ byte) * FNV_PRIMO) & (1 << 64) - 1
    return h == int.from_bytes(recibo[56:], "little")


def firma_recibo_ext(recibo, n, d):
    # Oraculo: recibo 64 B + firma RSA-2048 PKCS#1 v1.5
    # SHA-256 de 256 B. Determinista, byte a byte.
    assert recibo_ext_valido(recibo)
    em = int.from_bytes(bloque_pkcs(recibo), "big")
    return recibo + pow(em, d, n).to_bytes(BYTES_RSA, "big")


def verifica_recibo_ext(datos, n):
    # Oraculo con clave publica fijada: sin n en el
    # archivo, otra llave no calza aunque firme bien.
    if len(datos) != FIRMADO_EXT:
        return False
    recibo, firma = datos[:RECIBO_EXT], datos[RECIBO_EXT:]
    if not recibo_ext_valido(recibo):
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    em = pow(sig, EXPONENTE, n).to_bytes(BYTES_RSA, "big")
    return em == bloque_pkcs(recibo)


def recibo_iam_valido(recibo):
    # Recibo iam-csv v93 exacto (u64 LE): cabecera
    # [VOID-IAC, 1, propuestas, token], registros
    # [id, accion, motivo, fnv_nombre, 1] con id
    # estrictamente creciente, accion 1..3, motivo
    # 1..7, y FNV-1a64 de todo lo anterior al final.
    # El FNV prueba forma; la firma da autenticidad.
    if len(recibo) < 40 or recibo[:8] != MAGIA_IAM:
        return False
    palabras = [int.from_bytes(recibo[i:i + 8], "little")
                for i in range(0, len(recibo), 8)]
    if len(recibo) % 8 or palabras[1] != 1:
        return False
    propuestas = palabras[2]
    if propuestas > MAX_PROP_IAM:
        return False
    if len(recibo) != 40 + 40 * propuestas:
        return False
    previo = 0
    for k in range(propuestas):
        id_, accion, motivo, _fnv, simulado = \
            palabras[4 + 5 * k:9 + 5 * k]
        if id_ <= previo or not 1 <= accion <= 3:
            return False
        if not 1 <= motivo <= 7 or simulado != 1:
            return False
        previo = id_
    h = FNV_BASE
    for byte in recibo[:-8]:
        h = ((h ^ byte) * FNV_PRIMO) & (1 << 64) - 1
    return h == palabras[-1]


def firma_recibo_iam(recibo, n, d):
    assert recibo_iam_valido(recibo)
    em = int.from_bytes(bloque_pkcs(recibo), "big")
    return recibo + pow(em, d, n).to_bytes(BYTES_RSA, "big")


def verifica_recibo_iam(datos, n):
    if len(datos) < 40 + BYTES_RSA:
        return False
    recibo, firma = datos[:-BYTES_RSA], datos[-BYTES_RSA:]
    if not recibo_iam_valido(recibo):
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    em = pow(sig, EXPONENTE, n).to_bytes(BYTES_RSA, "big")
    return em == bloque_pkcs(recibo)


def propuesta_iam_valida(propuesta):
    # Propuesta canonica v96 exacta (u64 LE):
    # cabecera [VOID-AIP, 1, n, propuestas, accion1,
    # accion2, accion3, token] y registros [id,
    # accion, motivo, fnv_nombre]. n y propuestas
    # <=100000, propuestas<=n, largo 64+32*p, conteos
    # por accion calzan con los registros, ids
    # estrictamente crecientes, accion 1..3, motivo
    # 1..7 y token = FNV-1a64 v93 de [IAM-PCSV, 1, n,
    # propuestas, accion1..3, registros]. El token
    # solo prueba consistencia interna: la aprobacion
    # es la firma RSA sobre estos bytes exactos.
    if len(propuesta) < 64 or \
            propuesta[:8] != MAGIA_PROP_IAM:
        return False
    if len(propuesta) % 8:
        return False
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(0, len(propuesta), 8)]
    if palabras[1] != 1:
        return False
    n, propuestas = palabras[2], palabras[3]
    acc = palabras[4:7]
    if n > MAX_PROP_IAM or propuestas > MAX_PROP_IAM:
        return False
    if propuestas > n:
        return False
    if len(propuesta) != 64 + 32 * propuestas:
        return False
    if any(a > propuestas for a in acc):
        return False
    if sum(acc) != propuestas:
        return False
    conteo = [0, 0, 0]
    previo = 0
    for k in range(propuestas):
        id_, accion, motivo, _fnv = \
            palabras[8 + 4 * k:12 + 4 * k]
        if id_ <= previo or not 1 <= accion <= 3:
            return False
        if not 1 <= motivo <= 7:
            return False
        conteo[accion - 1] += 1
        previo = id_
    if conteo != acc:
        return False
    token_palabras = [int.from_bytes(MAGIA_TOKEN_IAM,
                                     "little"),
                      1, n, propuestas] + acc
    for k in range(propuestas):
        token_palabras += palabras[8 + 4 * k:12 + 4 * k]
    cuerpo = b"".join(x.to_bytes(8, "little")
                      for x in token_palabras)
    h = FNV_BASE
    for byte in cuerpo:
        h = ((h ^ byte) * FNV_PRIMO) & (1 << 64) - 1
    return h == palabras[7]


def firma_propuesta_iam(propuesta, n, d):
    assert propuesta_iam_valida(propuesta)
    em = int.from_bytes(bloque_pkcs(propuesta), "big")
    return propuesta + pow(em, d, n).to_bytes(
        BYTES_RSA, "big")


def verifica_aprobacion_iam(datos, n):
    # Aprobacion v96: propuesta exacta + firma 256 B,
    # clave publica fijada fuera del archivo.
    if len(datos) < 64 + BYTES_RSA:
        return False
    propuesta, firma = datos[:-BYTES_RSA], datos[-BYTES_RSA:]
    if not propuesta_iam_valida(propuesta):
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    em = pow(sig, EXPONENTE, n).to_bytes(BYTES_RSA, "big")
    return em == bloque_pkcs(propuesta)


def propuesta_gpu_valida(propuesta):
    # Oraculo de la propuesta VOID-GL1 v111: 72 B,
    # magia, version 1, op 1..4, n 1..16777216,
    # bloque potencia de dos 32..1024, grid ceil,
    # a i32 extendido con regla por op y FNV final.
    import struct as _st
    if len(propuesta) != RECIBO_GPU:
        return False
    c = _st.unpack("<9Q", propuesta)
    if c[0] != int.from_bytes(MAGIA_GPU, "little"):
        return False
    if c[1] != 1 or not 1 <= c[2] <= 4:
        return False
    if not 1 <= c[3] <= 16777216:
        return False
    if not 32 <= c[4] <= 1024 or c[4] & (c[4] - 1):
        return False
    if c[5] != -(-c[3] // c[4]):
        return False
    a = c[6]
    if not (a <= 0x7FFFFFFF or a >= 0xFFFFFFFF80000000):
        return False
    if c[2] in (2, 4):
        if a == 0:
            return False
    elif a != 0:
        return False
    return c[8] == _fnv_bytes(propuesta[:64])


def firma_propuesta_gpu(propuesta, n, d):
    assert propuesta_gpu_valida(propuesta)
    bloque = bloque_pkcs(propuesta)
    return propuesta + pow(
        int.from_bytes(bloque, "big"), d, n).to_bytes(
            BYTES_RSA, "big")


def verifica_aprobacion_gpu(datos, n):
    if len(datos) != RECIBO_GPU + BYTES_RSA:
        return False
    propuesta, firma = datos[:RECIBO_GPU], datos[RECIBO_GPU:]
    if not propuesta_gpu_valida(propuesta):
        return False
    recuperado = pow(int.from_bytes(firma, "big"),
                     EXPONENTE, n).to_bytes(BYTES_RSA, "big")
    return recuperado == bloque_pkcs(propuesta)


def _fnv_bytes(datos):
    h = FNV_BASE
    for byte in datos:
        h = ((h ^ byte) * FNV_PRIMO) & (1 << 64) - 1
    return h


def propuesta2_gpu_valida(propuesta):
    # Oraculo de la propuesta efimera VOID-GL2 v113
    # (104 B, u64 LE): [magia, 2, op, n, bloque,
    # grid, a, huella_spec, nonce_lo, nonce_hi,
    # emitida_ms, expira_ms, fnv1a64(96 B previos)].
    # Mismas reglas op/n/bloque/grid/a que VOID-GL1,
    # nonce 128 bits no cero, emitida>=1 y ventana
    # monotonica exacta VENTANA_IAM_MS (300000 ms).
    import struct as _st
    if len(propuesta) != PROPUESTA2_GPU:
        return False
    c = _st.unpack("<13Q", propuesta)
    if c[0] != int.from_bytes(MAGIA_PROP2_GPU, "little"):
        return False
    if c[1] != 2 or not 1 <= c[2] <= 4:
        return False
    if not 1 <= c[3] <= 16777216:
        return False
    if not 32 <= c[4] <= 1024 or c[4] & (c[4] - 1):
        return False
    if c[5] != -(-c[3] // c[4]):
        return False
    a = c[6]
    if not (a <= 0x7FFFFFFF or a >= 0xFFFFFFFF80000000):
        return False
    if c[2] in (2, 4):
        if a == 0:
            return False
    elif a != 0:
        return False
    if c[8] == 0 and c[9] == 0:
        return False
    if c[10] < 1 or c[11] - c[10] != VENTANA_IAM_MS:
        return False
    return c[12] == _fnv_bytes(propuesta[:96])


def firma_propuesta2_gpu(propuesta, n, d):
    assert propuesta2_gpu_valida(propuesta)
    bloque = bloque_pkcs(propuesta)
    return propuesta + pow(
        int.from_bytes(bloque, "big"), d, n).to_bytes(
            BYTES_RSA, "big")


def verifica_aprobacion2_gpu(datos, n):
    if len(datos) != PROPUESTA2_GPU + BYTES_RSA:
        return False
    propuesta = datos[:PROPUESTA2_GPU]
    firma = datos[PROPUESTA2_GPU:]
    if not propuesta2_gpu_valida(propuesta):
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    recuperado = pow(sig, EXPONENTE, n).to_bytes(
        BYTES_RSA, "big")
    return recuperado == bloque_pkcs(propuesta)


def revocacion_gpu_de(propuesta):
    # Registro de revocacion v113 (72 B, u64 LE):
    # [VOID-GLR, 2, nonce_lo, nonce_hi, emitida,
    # expira, huella_spec, fnv1a64(propuesta entera),
    # fnv1a64(64 B previos)]. Ligado a esa propuesta
    # efimera exacta: otro nonce, otra ventana, otra
    # spec u otra propuesta no calza.
    assert propuesta2_gpu_valida(propuesta)
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(0, PROPUESTA2_GPU, 8)]
    registro = [int.from_bytes(MAGIA_REVOCA_GPU,
                               "little"), 2,
                palabras[8], palabras[9],
                palabras[10], palabras[11],
                palabras[7], _fnv_bytes(propuesta)]
    cuerpo = b"".join(x.to_bytes(8, "little")
                      for x in registro)
    return cuerpo + _fnv_bytes(cuerpo).to_bytes(
        8, "little")


def firma_revocacion_gpu(propuesta, n, d):
    registro = revocacion_gpu_de(propuesta)
    em = int.from_bytes(bloque_pkcs(registro), "big")
    return registro + pow(em, d, n).to_bytes(
        BYTES_RSA, "big")


def verifica_revocacion_gpu(datos, propuesta, n):
    if len(datos) != REVOCA_GPU + BYTES_RSA:
        return False
    registro, firma = datos[:REVOCA_GPU], datos[REVOCA_GPU:]
    if registro != revocacion_gpu_de(propuesta):
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    em = pow(sig, EXPONENTE, n).to_bytes(BYTES_RSA, "big")
    return em == bloque_pkcs(registro)


def estado_gpu_de(propuesta, estado):
    # Estado anti-replay v113 (64 B, u64 LE):
    # [VOID-GLE, 2, nonce_lo, nonce_hi, expira,
    # huella_spec, estado, fnv1a64(56 B previos)]
    # con estado 0 pendiente, 1 consumida, 2 revocada.
    assert estado in (0, 1, 2)
    assert propuesta2_gpu_valida(propuesta)
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(0, PROPUESTA2_GPU, 8)]
    registro = [int.from_bytes(MAGIA_ESTADO_GPU,
                               "little"), 2,
                palabras[8], palabras[9],
                palabras[11], palabras[7], estado]
    cuerpo = b"".join(x.to_bytes(8, "little")
                      for x in registro)
    return cuerpo + _fnv_bytes(cuerpo).to_bytes(
        8, "little")


def grid_gpu2_de(op, d0, bloque, d1=0):
    # Grid de lanzamiento de la spec v2: elementwise
    # ceil(n/bloque) grid-stride, matmul
    # ceil(M*N/bloque) un hilo por elemento de C,
    # reduccion 1 (solo el bloque 0 trabaja).
    if op in (10, 11):
        return 1
    total = d0 * d1 if op == 9 else d0
    return -(-total // bloque)


def _spec_gpu2_valida(op, d0, bloque, a, d1, d2):
    # Reglas enteras de la spec VOID-GPU v2 v114,
    # espejo del oraculo pa' propuesta/recibo v115.
    if not 5 <= op <= 11:
        return False
    if not 32 <= bloque <= 1024 or bloque & (bloque - 1):
        return False
    if op == 9:
        if not (1 <= d0 <= 4096 and 1 <= d1 <= 4096
                and 1 <= d2 <= 4096):
            return False
        if d0 * d1 * d2 > 2147483647 or a != 0:
            return False
        return True
    if not 1 <= d0 <= 16777216 or d1 != 0 or d2 != 0:
        return False
    if op in (6, 8):
        # a bits f32 bajos, altos cero, finito y no
        # cero ni -0.
        if a >= 1 << 32 or a & 0x7FFFFFFF == 0:
            return False
        return ((a >> 23) & 0xFF) != 0xFF
    return a == 0


def propuesta_gpu2_valida(propuesta):
    # Oraculo de la propuesta efimera VOID-G2P v115
    # (120 B, u64 LE): [magia, 2, op, d0, bloque,
    # grid, a, d1, d2, huella_spec, nonce_lo,
    # nonce_hi, emitida_ms, expira_ms, fnv1a64(112 B
    # previos)]. La version 2 es la de la spec GPU
    # que amarra; las magias G2P/G2R/G2E/G2L separan
    # este formato del v1 VOID-GL2/GLR/GLE/GL1, asi
    # una aprobacion v1 nunca calza aqui ni al reves.
    # Reglas op/d0/bloque/a/d1/d2 de la spec v2,
    # grid exacto, nonce 128 bits no cero,
    # emitida>=1 y ventana exacta VENTANA_IAM_MS.
    import struct as _st
    if len(propuesta) != PROPUESTA_GPU2:
        return False
    c = _st.unpack("<15Q", propuesta)
    if c[0] != int.from_bytes(MAGIA_PROP_GPU2, "little"):
        return False
    if c[1] != 2:
        return False
    if not _spec_gpu2_valida(c[2], c[3], c[4], c[6],
                             c[7], c[8]):
        return False
    if c[5] != grid_gpu2_de(c[2], c[3], c[4], c[7]):
        return False
    if c[10] == 0 and c[11] == 0:
        return False
    if c[12] < 1 or c[13] - c[12] != VENTANA_IAM_MS:
        return False
    return c[14] == _fnv_bytes(propuesta[:112])


def firma_propuesta_gpu2(propuesta, n, d):
    assert propuesta_gpu2_valida(propuesta)
    bloque = bloque_pkcs(propuesta)
    return propuesta + pow(
        int.from_bytes(bloque, "big"), d, n).to_bytes(
            BYTES_RSA, "big")


def verifica_aprobacion_gpu2(datos, n):
    if len(datos) != PROPUESTA_GPU2 + BYTES_RSA:
        return False
    propuesta = datos[:PROPUESTA_GPU2]
    firma = datos[PROPUESTA_GPU2:]
    if not propuesta_gpu2_valida(propuesta):
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    recuperado = pow(sig, EXPONENTE, n).to_bytes(
        BYTES_RSA, "big")
    return recuperado == bloque_pkcs(propuesta)


def revocacion_gpu2_de(propuesta):
    # Registro de revocacion v115 (72 B, u64 LE):
    # [VOID-G2R, 2, nonce_lo, nonce_hi, emitida,
    # expira, huella_spec, fnv1a64(propuesta entera),
    # fnv1a64(64 B previos)]. Ligado a esa propuesta
    # efimera v2 exacta.
    assert propuesta_gpu2_valida(propuesta)
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(0, PROPUESTA_GPU2, 8)]
    registro = [int.from_bytes(MAGIA_REVOCA_GPU2,
                               "little"), 2,
                palabras[10], palabras[11],
                palabras[12], palabras[13],
                palabras[9], _fnv_bytes(propuesta)]
    cuerpo = b"".join(x.to_bytes(8, "little")
                      for x in registro)
    return cuerpo + _fnv_bytes(cuerpo).to_bytes(
        8, "little")


def firma_revocacion_gpu2(propuesta, n, d):
    registro = revocacion_gpu2_de(propuesta)
    em = int.from_bytes(bloque_pkcs(registro), "big")
    return registro + pow(em, d, n).to_bytes(
        BYTES_RSA, "big")


def verifica_revocacion_gpu2(datos, propuesta, n):
    if len(datos) != REVOCA_GPU2 + BYTES_RSA:
        return False
    registro, firma = datos[:REVOCA_GPU2], datos[REVOCA_GPU2:]
    if registro != revocacion_gpu2_de(propuesta):
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    em = pow(sig, EXPONENTE, n).to_bytes(BYTES_RSA, "big")
    return em == bloque_pkcs(registro)


def estado_gpu2_de(propuesta, estado):
    # Estado anti-replay v115 (64 B, u64 LE):
    # [VOID-G2E, 2, nonce_lo, nonce_hi, expira,
    # huella_spec, estado, fnv1a64(56 B previos)]
    # con estado 0 pendiente, 1 consumida, 2 revocada.
    assert estado in (0, 1, 2)
    assert propuesta_gpu2_valida(propuesta)
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(0, PROPUESTA_GPU2, 8)]
    registro = [int.from_bytes(MAGIA_ESTADO_GPU2,
                               "little"), 2,
                palabras[10], palabras[11],
                palabras[13], palabras[9], estado]
    cuerpo = b"".join(x.to_bytes(8, "little")
                      for x in registro)
    return cuerpo + _fnv_bytes(cuerpo).to_bytes(
        8, "little")


def recibo_gpu2_valido(recibo):
    # Recibo de lanzamiento VOID-G2L v115 (88 B,
    # u64 LE): [magia, 2, op, d0, bloque, grid, a,
    # d1, d2, huella_spec, fnv1a64(80 B previos)].
    # Es el permiso que un lanzador real consumiria
    # junto a kernel.ptx/kernel.spv verificando la
    # huella de la spec antes de lanzar.
    import struct as _st
    if len(recibo) != RECIBO_GPU2:
        return False
    c = _st.unpack("<11Q", recibo)
    if c[0] != int.from_bytes(MAGIA_RECIBO_GPU2,
                              "little"):
        return False
    if c[1] != 2:
        return False
    if not _spec_gpu2_valida(c[2], c[3], c[4], c[6],
                             c[7], c[8]):
        return False
    if c[5] != grid_gpu2_de(c[2], c[3], c[4], c[7]):
        return False
    return c[10] == _fnv_bytes(recibo[:80])


def grid_xy_gpu3_de(m, n):
    # Contrato de lanzamiento v3 tiling 16x16
    # (hace_gpu3): bloque 16x16 = 256 hilos,
    # grid.x = ceil(N/16) cubre columnas y
    # grid.y = ceil(M/16) cubre filas.
    return (-(-n // 16), -(-m // 16))


def grid_gpu3_de(m, n):
    # Grid que viaja en propuesta/recibo G3: el
    # total de bloques del tiling, grid.x*grid.y
    # = ceil(N/16)*ceil(M/16). El lanzador real
    # reparte con grid_xy_gpu3_de; el total solo
    # no fija el reparto, por eso M y N tambien
    # viajan enteros en el formato.
    gx, gy = grid_xy_gpu3_de(m, n)
    return gx * gy


def _spec_gpu3_valida(op, d0, bloque, a, d1, d2):
    # Reglas enteras de la spec VOID-GPU v3
    # (hace_gpu3): op 12 matmul f16 u op 13
    # matmul bf16, d0=M, d1=N, d2=K 1..4096,
    # trabajo M*N*K <= 2147483647, bloque 256
    # exacto (16x16) y a=0 exacto.
    if op not in (12, 13):
        return False
    if bloque != 256 or a != 0:
        return False
    if not (1 <= d0 <= 4096 and 1 <= d1 <= 4096
            and 1 <= d2 <= 4096):
        return False
    return d0 * d1 * d2 <= 2147483647


def propuesta_gpu3_valida(propuesta):
    # Oraculo de la propuesta efimera VOID-G3P
    # (120 B, u64 LE): [magia, 3, op, M, bloque,
    # grid, a, N, K, huella_spec, nonce_lo,
    # nonce_hi, emitida_ms, expira_ms,
    # fnv1a64(112 B previos)]. La version 3 es la
    # de la spec GPU que amarra; las magias
    # G3P/G3R/G3E/G3L separan este formato del v2
    # VOID-G2P y del v1 VOID-GL2, asi una
    # aprobacion v1/v2 nunca calza aqui ni al
    # reves. Reglas op/M/bloque/a/N/K de la spec
    # v3, grid de tiles exacto, nonce 128 bits
    # no cero, emitida>=1 y ventana exacta
    # VENTANA_IAM_MS.
    import struct as _st
    if len(propuesta) != PROPUESTA_GPU3:
        return False
    c = _st.unpack("<15Q", propuesta)
    if c[0] != int.from_bytes(MAGIA_PROP_GPU3,
                              "little"):
        return False
    if c[1] != 3:
        return False
    if not _spec_gpu3_valida(c[2], c[3], c[4], c[6],
                             c[7], c[8]):
        return False
    if c[5] != grid_gpu3_de(c[3], c[7]):
        return False
    if c[10] == 0 and c[11] == 0:
        return False
    if c[12] < 1 or c[13] - c[12] != VENTANA_IAM_MS:
        return False
    return c[14] == _fnv_bytes(propuesta[:112])


def firma_propuesta_gpu3(propuesta, n, d):
    assert propuesta_gpu3_valida(propuesta)
    bloque = bloque_pkcs(propuesta)
    return propuesta + pow(
        int.from_bytes(bloque, "big"), d, n).to_bytes(
            BYTES_RSA, "big")


def verifica_aprobacion_gpu3(datos, n):
    if len(datos) != PROPUESTA_GPU3 + BYTES_RSA:
        return False
    propuesta = datos[:PROPUESTA_GPU3]
    firma = datos[PROPUESTA_GPU3:]
    if not propuesta_gpu3_valida(propuesta):
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    recuperado = pow(sig, EXPONENTE, n).to_bytes(
        BYTES_RSA, "big")
    return recuperado == bloque_pkcs(propuesta)


def revocacion_gpu3_de(propuesta):
    # Registro de revocacion v3 (72 B, u64 LE):
    # [VOID-G3R, 3, nonce_lo, nonce_hi, emitida,
    # expira, huella_spec, fnv1a64(propuesta
    # entera), fnv1a64(64 B previos)]. Ligado a
    # esa propuesta efimera v3 exacta.
    assert propuesta_gpu3_valida(propuesta)
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(0, PROPUESTA_GPU3, 8)]
    registro = [int.from_bytes(MAGIA_REVOCA_GPU3,
                               "little"), 3,
                palabras[10], palabras[11],
                palabras[12], palabras[13],
                palabras[9], _fnv_bytes(propuesta)]
    cuerpo = b"".join(x.to_bytes(8, "little")
                      for x in registro)
    return cuerpo + _fnv_bytes(cuerpo).to_bytes(
        8, "little")


def firma_revocacion_gpu3(propuesta, n, d):
    registro = revocacion_gpu3_de(propuesta)
    em = int.from_bytes(bloque_pkcs(registro), "big")
    return registro + pow(em, d, n).to_bytes(
        BYTES_RSA, "big")


def verifica_revocacion_gpu3(datos, propuesta, n):
    if len(datos) != REVOCA_GPU3 + BYTES_RSA:
        return False
    registro, firma = datos[:REVOCA_GPU3], datos[REVOCA_GPU3:]
    if registro != revocacion_gpu3_de(propuesta):
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    em = pow(sig, EXPONENTE, n).to_bytes(BYTES_RSA, "big")
    return em == bloque_pkcs(registro)


def estado_gpu3_de(propuesta, estado):
    # Estado anti-replay v3 (64 B, u64 LE):
    # [VOID-G3E, 3, nonce_lo, nonce_hi, expira,
    # huella_spec, estado, fnv1a64(56 B previos)]
    # con estado 0 pendiente, 1 consumida,
    # 2 revocada.
    assert estado in (0, 1, 2)
    assert propuesta_gpu3_valida(propuesta)
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(0, PROPUESTA_GPU3, 8)]
    registro = [int.from_bytes(MAGIA_ESTADO_GPU3,
                               "little"), 3,
                palabras[10], palabras[11],
                palabras[13], palabras[9], estado]
    cuerpo = b"".join(x.to_bytes(8, "little")
                      for x in registro)
    return cuerpo + _fnv_bytes(cuerpo).to_bytes(
        8, "little")


def recibo_gpu3_valido(recibo):
    # Recibo de lanzamiento VOID-G3L (88 B, u64
    # LE): [magia, 3, op, M, bloque, grid, a, N,
    # K, huella_spec, fnv1a64(80 B previos)], con
    # grid = ceil(N/16)*ceil(M/16) tiles. Es el
    # permiso que un lanzador real consumiria
    # junto a kernel.ptx verificando la huella
    # de la spec antes de lanzar con grid.x =
    # ceil(N/16) y grid.y = ceil(M/16).
    import struct as _st
    if len(recibo) != RECIBO_GPU3:
        return False
    c = _st.unpack("<11Q", recibo)
    if c[0] != int.from_bytes(MAGIA_RECIBO_GPU3,
                              "little"):
        return False
    if c[1] != 3:
        return False
    if not _spec_gpu3_valida(c[2], c[3], c[4], c[6],
                             c[7], c[8]):
        return False
    if c[5] != grid_gpu3_de(c[3], c[7]):
        return False
    return c[10] == _fnv_bytes(recibo[:80])


def propuesta2_iam_valida(propuesta):
    # Propuesta efimera v97 exacta (u64 LE):
    # cabecera [VOID-AI2, 2, n, propuestas,
    # accion1, accion2, accion3, token, nonce_lo,
    # nonce_hi, emitida_ms, expira_ms] y registros
    # [id, accion, motivo, fnv_nombre]; largo
    # 96+32*p. Nonce 128 bits no cero, emitida>=1
    # y expira-emitida == VENTANA_IAM_MS exacto
    # (reloj monotonico ms, TIEMPO AHORA). Token
    # FNV v93 de contenido, como v96: consistencia,
    # la aprobacion es la firma sobre estos bytes.
    if len(propuesta) < 96 or \
            propuesta[:8] != MAGIA_PROP2_IAM:
        return False
    if len(propuesta) % 8:
        return False
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(0, len(propuesta), 8)]
    if palabras[1] != 2:
        return False
    n, propuestas = palabras[2], palabras[3]
    acc = palabras[4:7]
    if n > MAX_PROP_IAM or propuestas > MAX_PROP_IAM:
        return False
    if propuestas > n:
        return False
    if len(propuesta) != 96 + 32 * propuestas:
        return False
    if any(a > propuestas for a in acc):
        return False
    if sum(acc) != propuestas:
        return False
    if palabras[8] == 0 and palabras[9] == 0:
        return False
    if palabras[10] < 1:
        return False
    if palabras[11] - palabras[10] != VENTANA_IAM_MS:
        return False
    conteo = [0, 0, 0]
    previo = 0
    for k in range(propuestas):
        id_, accion, motivo, _fnv = \
            palabras[12 + 4 * k:16 + 4 * k]
        if id_ <= previo or not 1 <= accion <= 3:
            return False
        if not 1 <= motivo <= 7:
            return False
        conteo[accion - 1] += 1
        previo = id_
    if conteo != acc:
        return False
    token_palabras = [int.from_bytes(MAGIA_TOKEN_IAM,
                                     "little"),
                      1, n, propuestas] + acc
    for k in range(propuestas):
        token_palabras += palabras[12 + 4 * k:16 + 4 * k]
    cuerpo = b"".join(x.to_bytes(8, "little")
                      for x in token_palabras)
    return _fnv_bytes(cuerpo) == palabras[7]


def firma_propuesta2_iam(propuesta, n, d):
    assert propuesta2_iam_valida(propuesta)
    em = int.from_bytes(bloque_pkcs(propuesta), "big")
    return propuesta + pow(em, d, n).to_bytes(
        BYTES_RSA, "big")


def verifica_aprobacion2_iam(datos, n):
    if len(datos) < 96 + BYTES_RSA:
        return False
    propuesta, firma = datos[:-BYTES_RSA], datos[-BYTES_RSA:]
    if not propuesta2_iam_valida(propuesta):
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    em = pow(sig, EXPONENTE, n).to_bytes(BYTES_RSA, "big")
    return em == bloque_pkcs(propuesta)


def revocacion_iam_de(propuesta):
    # Registro de revocacion v97 (64 B, u64 LE):
    # [VOID-AIR, 2, nonce_lo, nonce_hi, emitida,
    # expira, token, fnv1a64(propuesta entera)].
    # Ligado a esa propuesta efimera exacta: otra
    # propuesta, otro nonce u otro contenido no
    # calza aunque la firma sea de la misma llave.
    assert propuesta2_iam_valida(propuesta)
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(0, 96, 8)]
    registro = [int.from_bytes(MAGIA_REVOCA_IAM,
                               "little"), 2,
                palabras[8], palabras[9],
                palabras[10], palabras[11],
                palabras[7], _fnv_bytes(propuesta)]
    return b"".join(x.to_bytes(8, "little")
                    for x in registro)


def firma_revocacion_iam(propuesta, n, d):
    registro = revocacion_iam_de(propuesta)
    em = int.from_bytes(bloque_pkcs(registro), "big")
    return registro + pow(em, d, n).to_bytes(
        BYTES_RSA, "big")


def verifica_revocacion_iam(datos, propuesta, n):
    if len(datos) != 64 + BYTES_RSA:
        return False
    registro, firma = datos[:64], datos[64:]
    if registro != revocacion_iam_de(propuesta):
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    em = pow(sig, EXPONENTE, n).to_bytes(BYTES_RSA, "big")
    return em == bloque_pkcs(registro)


def estado_iam_de(propuesta, estado):
    # Estado anti-replay v97 (64 B, u64 LE):
    # [VOID-AIE, 2, nonce_lo, nonce_hi, expira,
    # token, estado, fnv1a64(56 B previos)] con
    # estado 0 pendiente, 1 consumida, 2 revocada.
    assert estado in (0, 1, 2)
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(0, 96, 8)]
    registro = [int.from_bytes(MAGIA_ESTADO_IAM,
                               "little"), 2,
                palabras[8], palabras[9],
                palabras[11], palabras[7], estado]
    cuerpo = b"".join(x.to_bytes(8, "little")
                      for x in registro)
    return cuerpo + _fnv_bytes(cuerpo).to_bytes(
        8, "little")



# --- programa void: verificador en signos ----------------
# Registros: r0 = arena de trabajo, r6 = 0 siempre,
# r1..r5 y r7 scratch. Todo el estado vive en la arena:
# variables u64 por slot, arreglos de miembros u64.

# Slots de variables.
(BASE, TOTAL, MLEN, MSG, SIGP, NP, VALIDO, BLOQUE, NBLOQUES,
 I, J, BIT, POS, BYTEV, OFF_A, OFF_B, CMP_RES, ACARREO,
 T1, T2, T3, T4, T5, T6, PASO, ESPERA, NINV,
 CONT) = range(28)
H0 = 32          # H[0..7] slots 32..39
W0 = 64          # W[0..63] slots 64..127
A_, B_, C_, D_, E_, F_, G_, H_ = range(128, 136)
K0 = 160         # K[0..63] slots 160..223
# Desplazamientos en bytes dentro de la arena.
BLOQUE_B = 2048          # bloque SHA de 64 B
DIGEST_B = 2112          # hash de 32 B
# Arreglos de 65 miembros base 2^32: el 65 es guardian,
# porque el resultado Montgomery antes de ajustar es
# < 2n y puede pasar de 2048 bits. Sin guardian ese bit
# se pierde y la resta final miente. ARR_T guarda el
# producto completo de 128 miembros mas relleno pa' la
# propagacion de acarreo de la reduccion.
MIEMBROS_ARR = MIEMBROS + 1
ARR_N = 4096
ARR_SIG = 5120
ARR_RES = 6144
ARR_ACC = 7168
ARR_OPER = 8192
ARR_MULA = 9216
ARR_MULB = 10240
ARR_T = 11264
EM_B = 13312             # bloque recuperado, 256 B
ARENA_TAM = 32768
M32 = 0xFFFFFFFF
# v29 remoto: variables extra en slots altos de la arena
# (offset 20000+, sin chocar arreglos ni EM) y paquete
# descargado en un buffer tras la arena de trabajo.
(CFG, CFGLEN, PUERTO, SAL_PQ, SAL_MAN, FD_REM, RECIBIDO,
 ESPERADO, ESCRITO, PTR_REM, RESTAN_REM) = range(2500, 2511)
BUF_REM_B = 65536
ARENA_REM_TAM = BUF_REM_B + MAX_MANIFIESTO + 16 + 2 * BYTES_RSA + 4096


class P:
    def __init__(self, con_llave=True, declaraciones=None):
        self.nodes = [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0),
                      (O["ARENA"], 0, 0)]
        if declaraciones is None:
            declaraciones = (["LLAVE_DISCO_LEER"]
                             if con_llave else [])
        for d in declaraciones:
            self.nodes.append((O[d], 0, 0))
        self.labels = {}
        self.contador = 0

    def lab(self, nombre):
        return self.labels.setdefault(nombre, len(self.labels) + 1)

    def nueva(self, base):
        self.contador += 1
        return f"{base}_{self.contador}"

    def n(self, op, a=0, b=0):
        self.nodes.append((O[op], a, b))
        return self

    def const(self, r, v):
        return self.n("CONST", r, v & 0xFFFFFFFFFFFFFFFF)

    def etiqueta(self, nombre):
        return self.n("LABEL", self.lab(nombre))

    def salto(self, op, nombre):
        return self.n(op, self.lab(nombre))

    def jmp(self, nombre):
        return self.salto("JMP", nombre)

    def signos(self):
        return voidc.a_signos(voidc.con_huella(self.nodes))

    # Efectos v29 con llave: red solo 127.0.0.1 y archivo
    # por nombre confinado al cwd, como manda void.
    def red_escucha(self, dst, puerto):
        return self.n("RED", dst,
                      voidc.pack_red_reg("ESCUCHA", puerto))

    def red_acepta(self, dst, fd):
        return self.n("RED", dst,
                      voidc.pack_red_reg("ACEPTA", fd))

    def red_conecta(self, dst, puerto):
        return self.n("RED", dst,
                      voidc.pack_red_reg("CONECTA", puerto))

    def red_lee(self, dst, fd, buf, largo):
        return self.n("RED", dst,
                      voidc.pack_red_io("LEE", fd, buf, largo))

    def red_escribe(self, dst, fd, buf, largo):
        return self.n("RED", dst,
                      voidc.pack_red_io("ESCRIBE", fd, buf, largo))

    def red_cierra(self, dst, fd):
        return self.n("RED", dst,
                      voidc.pack_red_reg("CIERRA", fd))

    # RED6 v95: servidor ::1 con llave red6, solo
    # escucha/acepta/lee/escribe/cierra/puerto/
    # apaga/suelta (sin conecta ni epoll).
    def red6_escucha(self, dst, puerto):
        return self.n("RED6", dst,
                      voidc.pack_red6_reg("ESCUCHA", puerto))

    def red6_acepta(self, dst, fd):
        return self.n("RED6", dst,
                      voidc.pack_red6_reg("ACEPTA", fd))

    def red6_lee(self, dst, fd, buf, largo):
        return self.n("RED6", dst,
                      voidc.pack_red6_io("LEE", fd, buf, largo))

    def red6_escribe(self, dst, fd, buf, largo):
        return self.n("RED6", dst, voidc.pack_red6_io(
            "ESCRIBE", fd, buf, largo))

    def red6_cierra(self, dst, fd):
        return self.n("RED6", dst,
                      voidc.pack_red6_reg("CIERRA", fd))

    def red6_puerto(self, dst, fd):
        return self.n("RED6", dst,
                      voidc.pack_red6_reg("PUERTO", fd))

    def red6_apaga(self, dst, fd, como):
        return self.n("RED6", dst,
                      voidc.pack_red6_apaga(fd, como))

    def red6_suelta(self, dst, fd):
        return self.n("RED6", dst,
                      voidc.pack_red6_reg("SUELTA", fd))

    def red_puerto(self, dst, fd):
        return self.n("RED", dst,
                      voidc.pack_red_reg("PUERTO", fd))

    def archivo_abre_leer(self, dst, ruta):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_reg("ABRE_LEER", ruta))

    def archivo_abre_escribir(self, dst, ruta):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_reg("ABRE_ESCRIBIR", ruta))

    def archivo_lee(self, dst, fd, buf, largo):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_io("LEE", fd, buf, largo))

    def archivo_escribe(self, dst, fd, buf, largo):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_io("ESCRIBE", fd, buf, largo))

    def archivo_cierra(self, dst, fd):
        return self.n("ARCHIVO", dst,
                          voidc.pack_archivo_reg("CIERRA", fd))

    def archivo_tamano(self, dst, fd):
        return self.n("ARCHIVO", dst,
                          voidc.pack_archivo_reg("TAMANO", fd))

    def archivo_sincroniza(self, dst, fd):
        return self.n("ARCHIVO", dst,
                          voidc.pack_archivo_reg("SINCRONIZA", fd))

    def archivo_abre_agregar(self, dst, ruta):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_reg("ABRE_AGREGAR", ruta))

    def archivo_candado(self, dst, fd):
        # v129: flock LOCK_EX bloqueante sobre fd;
        # se suelta al cerrar/salir (kill -9 incluido).
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_reg("CANDADO", fd))

    # Tiempo/azar con llave (v97 efimero): AHORA
    # monotonico ms y getrandom, sin sub-op nuevo.
    def tiempo_ahora(self, dst):
        return self.n("TIEMPO", dst,
                      voidc.TIEMPO_SUB["AHORA"])

    def azar(self, dst, buf, largo):
        return self.n("AZAR", dst,
                      voidc.pack_azar(buf, largo))

    # Hilos v30 con llave: pool del registro paralelo.
    def lanza(self, dst, nombre):
        return self.n("HILO", dst,
                      voidc.pack_hilo_lanza(self.lab(nombre)))

    def espera(self, dst, src):
        return self.n("HILO", dst,
                      voidc.pack_hilo_reg("ESPERA", src))

    def salida(self, src):
        return self.n("HILO", src, voidc.HILO_SUB["SALIDA"])

    def atom_suma(self, dst, addr, val):
        return self.n("HILO", dst,
                      voidc.pack_hilo_atom("ATOM_SUMA", addr, val))

    def atom_cas(self, dst, addr, val):
        return self.n("HILO", dst,
                      voidc.pack_hilo_atom("ATOM_CAS", addr, val))

    # Estado en arena: r0 base, r6 cero.
    def ld(self, r, slot):
        return self.n("LOAD64X", r,
                      voidc.pack_x(0, 6, 1, slot * 8))

    def st(self, r, slot):
        return self.n("STORE64X", r,
                      voidc.pack_x(0, 6, 1, slot * 8))

    def pon(self, slot, v):
        return self.const(7, v).st(7, slot)

    def copia_slot(self, dst, src):
        return self.ld(1, src).st(1, dst)

    def inc(self, slot):
        self.ld(1, slot).const(7, 1).n("ADD", 1, 7)
        return self.st(1, slot)

    def dec(self, slot):
        self.ld(1, slot).const(7, 1).n("SUB", 1, 7)
        return self.st(1, slot)

    def ld_arr(self, r, off, idx_slot):
        # r = arreglo en desplazamiento fijo off, indice slot.
        self.ld(7, idx_slot)
        return self.n("LOAD64X", r, voidc.pack_x(0, 7, 8, off))

    def st_arr(self, r, off, idx_slot):
        self.ld(7, idx_slot)
        return self.n("STORE64X", r, voidc.pack_x(0, 7, 8, off))

    def ld_arr_var(self, r, off_slot, idx_slot):
        # r = arreglo cuyo desplazamiento vive en off_slot.
        self.ld(7, off_slot).n("ADD", 7, 0)
        self.ld(5, idx_slot).const(4, 3).n("SHL", 5, 4)
        self.n("ADD", 7, 5)
        return self.n("LOAD64", r, 7)

    def st_arr_var(self, r, off_slot, idx_slot):
        self.ld(7, off_slot).n("ADD", 7, 0)
        self.ld(5, idx_slot).const(4, 3).n("SHL", 5, 4)
        self.n("ADD", 7, 5)
        return self.n("STORE64", 7, r)

    def ld_byte_ptr(self, r, ptr_slot, idx_slot):
        self.ld(7, ptr_slot).ld(5, idx_slot).n("ADD", 7, 5)
        return self.n("LOAD8", r, 7)

    def ld_byte_arena(self, r, off, idx_slot):
        self.ld(7, idx_slot)
        return self.n("LOAD8X", r, voidc.pack_x(0, 7, 1, off))

    def st_byte_arena(self, r, off, idx_slot):
        self.ld(7, idx_slot)
        return self.n("STORE8X", r, voidc.pack_x(0, 7, 1, off))

    # Operaciones de 32 bits entre slots.
    def mascara32(self, r):
        return self.const(7, M32).n("AND", r, 7)

    def rotr(self, dst, src, n):
        self.ld(1, src).const(7, n).n("SHR", 1, 7)
        self.ld(2, src).const(7, 32 - n).n("SHL", 2, 7)
        self.n("OR", 1, 2).mascara32(1)
        return self.st(1, dst)

    def shr32(self, dst, src, n):
        self.ld(1, src).const(7, n).n("SHR", 1, 7)
        return self.st(1, dst)

    def xor_slots(self, dst, slots):
        self.ld(1, slots[0])
        for s in slots[1:]:
            self.ld(2, s).n("XOR", 1, 2)
        return self.st(1, dst)

    def suma32(self, dst, slots):
        self.ld(1, slots[0])
        for s in slots[1:]:
            self.ld(2, s).n("ADD", 1, 2)
        self.mascara32(1)
        return self.st(1, dst)

    def y_slots(self, dst, a, b):
        self.ld(1, a).ld(2, b).n("AND", 1, 2)
        return self.st(1, dst)

    def no_slot(self, dst, a):
        self.ld(1, a).const(7, M32).n("XOR", 1, 7)
        return self.st(1, dst)


def _sha256(p, sufijo=""):
    # SHA-256 completo en signos sobre MSG[0..MLEN).
    # Deja el hash en DIGEST_B. Pisa I,J,POS,T1..T6,a..h,W.
    # sufijo distingue una segunda emision en el
    # mismo programa (v97: aprobar y revocar); con
    # sufijo vacio los nodos son los de siempre.
    for i, h in enumerate(H_SHA256):
        p.pon(H0 + i, h)
    for i, k in enumerate(K_SHA256):
        p.pon(K0 + i, k)
    # NBLOQUES = (MLEN + 9 + 63) // 64
    p.ld(1, MLEN).const(7, 72).n("ADD", 1, 7)
    p.const(7, 64).n("DIV", 1, 7).st(1, NBLOQUES)
    p.pon(BLOQUE, 0)
    p.etiqueta("sha_bloque" + sufijo)
    p.ld(1, BLOQUE).ld(2, NBLOQUES).n("CMP", 1, 2)
    p.salto("JAE", "sha_fin" + sufijo)
    # Construye el bloque de 64 B con relleno PKCS SHA.
    p.pon(I, 0)
    p.etiqueta("sha_byte" + sufijo)
    p.ld(1, I).const(7, 64).n("CMP", 1, 7)
    p.salto("JAE", "sha_w" + sufijo)
    p.ld(1, BLOQUE).const(7, 64).n("MUL", 1, 7)
    p.ld(2, I).n("ADD", 1, 2).st(1, POS)
    p.ld(1, POS).ld(2, MLEN).n("CMP", 1, 2)
    p.salto("JB", "sha_byte_msg" + sufijo)
    p.salto("JEQ", "sha_byte_80" + sufijo)
    # POS > MLEN: cero salvo los ultimos 8 B (largo en bits).
    p.ld(1, NBLOQUES).const(7, 64).n("MUL", 1, 7).st(1, T1)
    p.ld(1, T1).const(7, 8).n("SUB", 1, 7).st(1, T2)
    p.ld(1, POS).ld(2, T2).n("CMP", 1, 2)
    p.salto("JB", "sha_byte_cero" + sufijo)
    p.ld(1, T1).const(7, 1).n("SUB", 1, 7)
    p.ld(2, POS).n("SUB", 1, 2)
    p.const(7, 8).n("MUL", 1, 7).st(1, T3)      # corrimiento
    p.ld(1, MLEN).const(7, 8).n("MUL", 1, 7)
    p.ld(2, T3).n("SHR", 1, 2)
    p.const(7, 255).n("AND", 1, 7).st(1, BYTEV)
    p.jmp("sha_byte_guarda" + sufijo)
    p.etiqueta("sha_byte_msg" + sufijo)
    p.ld_byte_ptr(1, MSG, POS).st(1, BYTEV)
    p.jmp("sha_byte_guarda" + sufijo)
    p.etiqueta("sha_byte_80" + sufijo)
    p.pon(BYTEV, 0x80)
    p.jmp("sha_byte_guarda" + sufijo)
    p.etiqueta("sha_byte_cero" + sufijo)
    p.pon(BYTEV, 0)
    p.etiqueta("sha_byte_guarda" + sufijo)
    p.ld(1, BYTEV).st_byte_arena(1, BLOQUE_B, I)
    p.inc(I).jmp("sha_byte" + sufijo)
    # W[0..15] palabras big-endian del bloque.
    p.etiqueta("sha_w" + sufijo)
    p.pon(I, 0)
    p.etiqueta("sha_w16" + sufijo)
    p.ld(1, I).const(7, 16).n("CMP", 1, 7)
    p.salto("JAE", "sha_w64_ini" + sufijo)
    p.pon(T1, 0).pon(J, 0)
    p.etiqueta("sha_w16_byte" + sufijo)
    p.ld(1, J).const(7, 4).n("CMP", 1, 7)
    p.salto("JAE", "sha_w16_fin" + sufijo)
    p.ld(1, I).const(7, 4).n("MUL", 1, 7)
    p.ld(2, J).n("ADD", 1, 2).st(1, POS)
    p.ld_byte_arena(1, BLOQUE_B, POS).st(1, BYTEV)
    p.ld(1, T1).const(7, 8).n("SHL", 1, 7)
    p.ld(2, BYTEV).n("OR", 1, 2).st(1, T1)
    p.inc(J).jmp("sha_w16_byte" + sufijo)
    p.etiqueta("sha_w16_fin" + sufijo)
    p.ld(1, T1).st_arr(1, W0 * 8, I)
    p.inc(I).jmp("sha_w16" + sufijo)
    # W[16..63] expansion.
    p.etiqueta("sha_w64_ini" + sufijo)
    p.pon(I, 16)
    p.etiqueta("sha_w64" + sufijo)
    p.ld(1, I).const(7, 64).n("CMP", 1, 7)
    p.salto("JAE", "sha_rondas_ini" + sufijo)
    for resta, destino in ((15, T4), (2, T5)):
        p.ld(1, I).const(7, resta).n("SUB", 1, 7).st(1, J)
        p.ld_arr(1, W0 * 8, J).st(1, destino)
    p.rotr(T1, T4, 7).rotr(T2, T4, 18).shr32(T3, T4, 3)
    p.xor_slots(T1, [T1, T2, T3])               # s0
    p.rotr(T2, T5, 17).rotr(T3, T5, 19).shr32(T6, T5, 10)
    p.xor_slots(T2, [T2, T3, T6])               # s1
    p.ld(1, I).const(7, 16).n("SUB", 1, 7).st(1, J)
    p.ld_arr(1, W0 * 8, J).st(1, T3)
    p.ld(1, I).const(7, 7).n("SUB", 1, 7).st(1, J)
    p.ld_arr(1, W0 * 8, J).st(1, T4)
    p.suma32(T1, [T3, T1, T4, T2])
    p.ld(1, T1).st_arr(1, W0 * 8, I)
    p.inc(I).jmp("sha_w64" + sufijo)
    # Rondas.
    p.etiqueta("sha_rondas_ini" + sufijo)
    for i in range(8):
        p.copia_slot(A_ + i, H0 + i)
    p.pon(I, 0)
    p.etiqueta("sha_ronda" + sufijo)
    p.ld(1, I).const(7, 64).n("CMP", 1, 7)
    p.salto("JAE", "sha_suma_h" + sufijo)
    p.rotr(T1, E_, 6).rotr(T2, E_, 11).rotr(T3, E_, 25)
    p.xor_slots(T1, [T1, T2, T3])               # S1
    p.y_slots(T2, E_, F_)
    p.no_slot(T3, E_).y_slots(T3, T3, G_)
    p.xor_slots(T2, [T2, T3])                   # ch
    p.ld_arr(1, K0 * 8, I).st(1, T3)
    p.ld_arr(1, W0 * 8, I).st(1, T4)
    p.suma32(T1, [H_, T1, T2, T3, T4])          # temp1
    p.rotr(T2, A_, 2).rotr(T3, A_, 13).rotr(T4, A_, 22)
    p.xor_slots(T2, [T2, T3, T4])               # S0
    p.y_slots(T3, A_, B_).y_slots(T4, A_, C_)
    p.y_slots(T5, B_, C_)
    p.xor_slots(T3, [T3, T4, T5])               # maj
    p.suma32(T2, [T2, T3])                      # temp2
    p.copia_slot(H_, G_).copia_slot(G_, F_)
    p.copia_slot(F_, E_)
    p.suma32(E_, [D_, T1])
    p.copia_slot(D_, C_).copia_slot(C_, B_)
    p.copia_slot(B_, A_)
    p.suma32(A_, [T1, T2])
    p.inc(I).jmp("sha_ronda" + sufijo)
    p.etiqueta("sha_suma_h" + sufijo)
    for i in range(8):
        p.suma32(H0 + i, [H0 + i, A_ + i])
    p.inc(BLOQUE).jmp("sha_bloque" + sufijo)
    # Digest big-endian.
    p.etiqueta("sha_fin" + sufijo)
    p.pon(I, 0)
    p.etiqueta("sha_digest" + sufijo)
    p.ld(1, I).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", "sha_listo" + sufijo)
    p.pon(J, 0)
    p.etiqueta("sha_digest_byte" + sufijo)
    p.ld(1, J).const(7, 4).n("CMP", 1, 7)
    p.salto("JAE", "sha_digest_fin" + sufijo)
    p.ld(1, I).const(7, 4).n("MUL", 1, 7)
    p.ld(2, J).n("ADD", 1, 2).st(1, POS)
    p.ld_arr(1, H0 * 8, I)
    p.const(7, 24).ld(2, J).const(4, 8).n("MUL", 2, 4)
    p.n("SUB", 7, 2).n("SHR", 1, 7)
    p.const(7, 255).n("AND", 1, 7)
    p.st_byte_arena(1, DIGEST_B, POS)
    p.inc(J).jmp("sha_digest_byte" + sufijo)
    p.etiqueta("sha_digest_fin" + sufijo)
    p.inc(I).jmp("sha_digest" + sufijo)
    p.etiqueta("sha_listo" + sufijo)
    return p


def _llama(p, nombre):
    return p.n("CALL", p.lab(nombre))


def _copia_llamada(p, src_off, dst_off):
    p.pon(OFF_A, src_off).pon(OFF_B, dst_off)
    return _llama(p, "copia_arr")


def _cmp_llamada(p, a_off, b_off):
    p.pon(OFF_A, a_off).pon(OFF_B, b_off)
    return _llama(p, "cmp_arr")


def _sel_arr_llamada(p, dst_off, cand_off, mask_slot):
    # dst ^= mascara & (dst ^ cand), 65
    # miembros, sin salto por el secreto.
    # Pisa I/T1/T2; la mascara no va ahi.
    p.pon(I, 0)
    ini = p.nueva("sel_arr")
    fin = p.nueva("sel_arr_fin")
    p.etiqueta(ini)
    p.ld(1, I).const(7, MIEMBROS_ARR).n("CMP", 1, 7)
    p.salto("JAE", fin)
    p.pon(OFF_A, dst_off).pon(OFF_B, cand_off)
    p.ld_arr_var(1, OFF_A, I).ld_arr_var(2, OFF_B, I)
    p.n("XOR", 1, 2).ld(2, mask_slot).n("AND", 1, 2)
    p.ld_arr_var(2, OFF_A, I).n("XOR", 2, 1)
    p.st_arr_var(2, OFF_A, I)
    p.inc(I).jmp(ini)
    p.etiqueta(fin)
    return p


def _subrutinas(p):
    # copia_arr: OFF_A -> OFF_B, 65 miembros.
    p.etiqueta("copia_arr").pon(I, 0)
    p.etiqueta("copia_bucle")
    p.ld(1, I).const(7, MIEMBROS_ARR).n("CMP", 1, 7)
    p.salto("JAE", "copia_fin")
    p.ld_arr_var(1, OFF_A, I).st_arr_var(1, OFF_B, I)
    p.inc(I).jmp("copia_bucle")
    p.etiqueta("copia_fin").n("RET")
    # cmp_arr: CMP_RES = -1/0/1 segun OFF_A vs
    # OFF_B. v175 sin salida temprana: resta
    # completa de 65 miembros, borrow y OR.
    p.etiqueta("cmp_arr").pon(ACARREO, 0)
    p.pon(T2, 0).pon(I, 0)
    p.etiqueta("cmp_bucle")
    p.ld(1, I).const(7, MIEMBROS_ARR).n("CMP", 1, 7)
    p.salto("JAE", "cmp_fin")
    p.ld_arr_var(1, OFF_A, I).ld_arr_var(2, OFF_B, I)
    p.n("SUB", 1, 2).ld(3, ACARREO).n("SUB", 1, 3)
    p.st(1, T1)
    p.ld(1, T1).const(7, 63).n("SHR", 1, 7)
    p.st(1, ACARREO)
    p.ld(1, T1).const(7, M32).n("AND", 1, 7)
    p.ld(2, T2).n("OR", 1, 2).st(1, T2)
    p.inc(I).jmp("cmp_bucle")
    p.etiqueta("cmp_fin")
    p.ld(1, T2).const(2, 0).n("SUB", 2, 1)
    p.ld(1, T2).n("OR", 1, 2)
    p.const(7, 63).n("SHR", 1, 7).st(1, T1)
    p.const(1, 1).ld(2, ACARREO).n("SUB", 1, 2)
    p.ld(2, T1).n("AND", 1, 2).st(1, T1)
    p.ld(1, T1).ld(2, ACARREO).n("SUB", 1, 2)
    p.st(1, CMP_RES).n("RET")
    # sub_arr: OFF_A -= OFF_B (se asume OFF_A >= OFF_B).
    p.etiqueta("sub_arr").pon(ACARREO, 0).pon(I, 0)
    p.etiqueta("sub_bucle")
    p.ld(1, I).const(7, MIEMBROS_ARR).n("CMP", 1, 7)
    p.salto("JAE", "sub_fin")
    p.ld_arr_var(1, OFF_A, I).ld_arr_var(2, OFF_B, I)
    p.n("SUB", 1, 2).ld(3, ACARREO).n("SUB", 1, 3).st(1, T1)
    p.ld(1, T1).const(7, 63).n("SHR", 1, 7).st(1, ACARREO)
    p.ld(1, T1).const(7, M32).n("AND", 1, 7)
    p.st_arr_var(1, OFF_A, I)
    p.inc(I).jmp("sub_bucle")
    p.etiqueta("sub_fin").n("RET")
    # Bucle interno Montgomery en registros, sin slots:
    # r1 = &T[i+j] y r2 = &B[j] avanzan de a 8, r3 = a o m,
    # r4 = acarreo, r5 = fin de B, r6 = mascara 2^32-1
    # (r6 deja de ser cero solo dentro del bucle y se
    # restaura antes de tocar slots), r7 = t. t cabe en
    # u64 exacto: T, a*b y acarreo son < 2^32, < 2^64 y
    # < 2^32 con suma maxima 2^64-1.
    def bucle_interno(etiqueta):
        p.etiqueta(etiqueta)
        p.n("LOAD64", 7, 2).n("MUL", 7, 3).n("ADD", 7, 4)
        p.n("LOAD64", 4, 1).n("ADD", 7, 4)
        p.n("MOV", 4, 7).n("AND", 4, 6).n("STORE64", 1, 4)
        p.const(4, 32).n("SHR", 7, 4).n("MOV", 4, 7)
        p.const(7, 8).n("ADD", 1, 7).n("ADD", 2, 7)
        p.n("CMP", 2, 5).salto("JB", etiqueta)

    def punteros(i_off, b_off):
        # r1 = &T[I], r2 = &B[0], r5 = &B[64], r4 = 0,
        # r6 = mascara. r3 ya trae a o m.
        p.const(1, ARR_T).n("ADD", 1, 0)
        p.ld(2, I).const(7, 3).n("SHL", 2, 7).n("ADD", 1, 2)
        p.const(2, b_off).n("ADD", 2, 0)
        p.const(5, b_off + MIEMBROS * 8).n("ADD", 5, 0)
        p.const(4, 0).const(6, M32)

    # mont_prepara: NINV = -n^-1 mod 2^32 por Newton en
    # signos (5 vueltas duplican bits: 1->32) y OPER =
    # R^2 mod N con R = 2^2048, por 4096 dobles con resta
    # condicional. Doble, compara y resta corren por
    # punteros en registros, sin slots por miembro.
    p.etiqueta("mont_prepara")
    p.pon(ESPERA, 0).ld_arr(1, ARR_N, ESPERA).st(1, T1)
    p.pon(T2, 1)
    for _ in range(5):
        p.ld(1, T1).ld(2, T2).n("MUL", 1, 2)
        p.const(7, M32).n("AND", 1, 7).st(1, T3)
        p.const(1, 2).ld(2, T3).n("SUB", 1, 2)
        p.const(7, M32).n("AND", 1, 7).st(1, T3)
        p.ld(1, T2).ld(2, T3).n("MUL", 1, 2)
        p.const(7, M32).n("AND", 1, 7).st(1, T2)
    p.const(1, 0).ld(2, T2).n("SUB", 1, 2)
    p.const(7, M32).n("AND", 1, 7).st(1, NINV)
    # OPER = 1, resto cero.
    p.pon(I, 0)
    p.etiqueta("mont_r2_cero")
    p.ld(1, I).const(7, MIEMBROS_ARR).n("CMP", 1, 7)
    p.salto("JAE", "mont_r2_uno")
    p.const(1, 0).st_arr(1, ARR_OPER, I)
    p.inc(I).jmp("mont_r2_cero")
    p.etiqueta("mont_r2_uno")
    p.pon(ESPERA, 0).const(1, 1).st_arr(1, ARR_OPER, ESPERA)
    p.pon(CONT, 4096)
    p.etiqueta("mont_doble")
    # OPER <<= 1 por punteros: r4 acarreo, r6 mascara.
    p.const(1, ARR_OPER).n("ADD", 1, 0)
    p.const(5, ARR_OPER + MIEMBROS_ARR * 8).n("ADD", 5, 0)
    p.const(4, 0).const(6, M32)
    p.etiqueta("mont_doble_miembro")
    p.n("LOAD64", 7, 1)
    p.n("MOV", 2, 7).const(3, 31).n("SHR", 2, 3)
    p.const(3, 1).n("SHL", 7, 3).n("AND", 7, 6)
    p.n("OR", 7, 4).n("STORE64", 1, 7).n("MOV", 4, 2)
    p.const(7, 8).n("ADD", 1, 7)
    p.n("CMP", 1, 5).salto("JB", "mont_doble_miembro")
    p.const(6, 0)
    # Si OPER >= N, OPER -= N (una vez basta: era < 2n).
    # Compara desde el miembro alto por punteros: casi
    # siempre decide en el primer o segundo miembro.
    p.const(1, ARR_OPER + (MIEMBROS_ARR - 1) * 8).n("ADD", 1, 0)
    p.const(2, ARR_N + (MIEMBROS_ARR - 1) * 8).n("ADD", 2, 0)
    p.const(5, MIEMBROS_ARR)
    p.etiqueta("mont_cmp")
    p.n("LOAD64", 3, 1).n("LOAD64", 4, 2).n("CMP", 3, 4)
    p.salto("JB", "mont_doble_siguiente")
    p.salto("JNE", "mont_resta_ini")
    p.const(7, 8).n("SUB", 1, 7).n("SUB", 2, 7)
    p.const(7, 1).n("SUB", 5, 7)
    p.n("JNZ", 5, p.lab("mont_cmp"))
    # Iguales: resta y queda cero.
    p.etiqueta("mont_resta_ini")
    p.const(1, ARR_OPER).n("ADD", 1, 0)
    p.const(2, ARR_N).n("ADD", 2, 0)
    p.const(5, ARR_OPER + MIEMBROS_ARR * 8).n("ADD", 5, 0)
    p.const(4, 0).const(6, M32)
    p.etiqueta("mont_resta")
    p.n("LOAD64", 7, 1).n("LOAD64", 3, 2)
    p.n("SUB", 7, 3).n("SUB", 7, 4)
    p.n("MOV", 4, 7).const(3, 63).n("SHR", 4, 3)
    p.n("AND", 7, 6).n("STORE64", 1, 7)
    p.const(7, 8).n("ADD", 1, 7).n("ADD", 2, 7)
    p.n("CMP", 1, 5).salto("JB", "mont_resta")
    p.const(6, 0)
    p.etiqueta("mont_doble_siguiente")
    p.dec(CONT)
    p.ld(1, CONT).n("JZ", 1, p.lab("mont_prepara_fin"))
    p.jmp("mont_doble")
    p.etiqueta("mont_prepara_fin").n("RET")
    # mulmont: ACC = MULA * MULB * R^-1 mod N, Montgomery
    # por escuela base 2^32. MULA y MULB < N siempre en el
    # uso (SIG/RES en forma Montgomery, R^2 o 1). Producto
    # 64x64 en T, reduccion 64x64 sumando m*N con
    # m = T[i]*NINV mod 2^32 pa' anular T[i] en cada paso,
    # resultado T[64..128] < 2n y resta final si calza.
    p.etiqueta("mulmont")
    p.pon(I, 0)
    p.etiqueta("mulmont_cero")
    p.ld(1, I).const(7, 140).n("CMP", 1, 7)
    p.salto("JAE", "mulmont_prod")
    p.const(1, 0).st_arr(1, ARR_T, I)
    p.inc(I).jmp("mulmont_cero")
    p.etiqueta("mulmont_prod").pon(I, 0)
    p.etiqueta("mulmont_prod_i")
    p.ld(1, I).const(7, MIEMBROS).n("CMP", 1, 7)
    p.salto("JAE", "mont_red")
    p.ld_arr(3, ARR_MULA, I)
    # v175: fila siempre, aunque el miembro
    # secreto sea cero.
    punteros(ARR_T, ARR_MULB)
    bucle_interno("mulmont_prod_j")
    # r1 = &T[I+64], aun cero: ahi queda el acarreo.
    p.n("STORE64", 1, 4).const(6, 0)
    p.etiqueta("mulmont_prod_siguiente")
    p.inc(I).jmp("mulmont_prod_i")
    # cuadmont v41: ACC = MULA^2 * R^-1 mod N. El producto
    # usa la simetria i<j: diagonal a_i^2 sin doblar en
    # T[2i] y fuera de diagonal 2*a_i*a_j en T[i+j], 2016
    # terminos doblados + 64 diagonales contra 4096 de
    # mulmont. Doblar sin desbordar u64: con p = a_i*a_j,
    # 2p = ((p>>31) << 32) + ((p<<1) & M32); el bucle suma
    # la parte baja a T con el acarreo y suma p>>31 al
    # acarreo saliente. p viaja por la pila (PUSH/POP)
    # porque r6 guarda la mascara y r0 es la arena. El
    # acarreo de fila puede pasar de 2^32 y queda guardado
    # en T[i+64] aun en cero; la fila siguiente lo lee y
    # normaliza, y la cola T[127] se normaliza a mano
    # antes de la reduccion compartida con mulmont.
    p.etiqueta("cuadmont")
    p.pon(I, 0)
    p.etiqueta("cuadmont_cero")
    p.ld(1, I).const(7, 140).n("CMP", 1, 7)
    p.salto("JAE", "cuadmont_prod")
    p.const(1, 0).st_arr(1, ARR_T, I)
    p.inc(I).jmp("cuadmont_cero")
    p.etiqueta("cuadmont_prod").pon(I, 0)
    p.etiqueta("cuadmont_prod_i")
    p.ld(1, I).const(7, MIEMBROS).n("CMP", 1, 7)
    p.salto("JAE", "cuadmont_cola")
    p.ld_arr(3, ARR_MULA, I)
    # v175: fila siempre, aunque sea cero.
    # Punteros fuera de diagonal antes de tocar r6 (ld usa
    # r6 como indice cero): r2 = &MULA[I+1], r5 = &MULA[64].
    p.ld(2, I).const(7, 1).n("ADD", 2, 7)
    p.const(7, 3).n("SHL", 2, 7)
    p.const(7, ARR_MULA).n("ADD", 2, 7).n("ADD", 2, 0)
    p.const(5, ARR_MULA + MIEMBROS * 8).n("ADD", 5, 0)
    # Diagonal: r1 = &T[2I], t bajo = T[2I] + (a_i^2 & M32),
    # acarreo = (t bajo >> 32) + (a_i^2 >> 32). Partir p
    # evita desbordar si T[2I] trae un acarreo de fila
    # anterior aun sin normalizar (filas en cero saltadas).
    p.ld(1, I).const(7, 4).n("SHL", 1, 7)
    p.const(7, ARR_T).n("ADD", 1, 7).n("ADD", 1, 0)
    p.n("MOV", 7, 3).n("MUL", 7, 3).n("PUSH", 7)
    p.const(6, M32).n("AND", 7, 6)
    p.n("LOAD64", 4, 1).n("ADD", 7, 4)
    p.n("MOV", 4, 7).n("AND", 4, 6).n("STORE64", 1, 4)
    p.const(4, 32).n("SHR", 7, 4).n("MOV", 4, 7)
    p.n("POP", 7).const(6, 32).n("SHR", 7, 6).n("ADD", 4, 7)
    p.const(6, M32)
    # Fuera de diagonal: r1 = &T[2I+1]. Si I = 63 no hay
    # bucle y r1 ya apunta a T[127], donde queda el
    # acarreo.
    p.const(7, 8).n("ADD", 1, 7)
    p.n("CMP", 2, 5).salto("JAE", "cuadmont_carry")
    p.etiqueta("cuadmont_prod_j")
    p.n("LOAD64", 7, 2).n("MUL", 7, 3).n("PUSH", 7)
    p.n("ADD", 7, 7).n("AND", 7, 6).n("ADD", 7, 4)
    p.n("LOAD64", 4, 1).n("ADD", 7, 4)
    p.n("MOV", 4, 7).n("AND", 4, 6).n("STORE64", 1, 4)
    p.const(4, 32).n("SHR", 7, 4).n("MOV", 4, 7)
    p.n("POP", 7).const(6, 31).n("SHR", 7, 6).n("ADD", 4, 7)
    p.const(6, M32)
    p.const(7, 8).n("ADD", 1, 7).n("ADD", 2, 7)
    p.n("CMP", 2, 5).salto("JB", "cuadmont_prod_j")
    # r1 = &T[I+64], aun cero: ahi queda el acarreo de
    # fila, aunque pase de 2^32.
    p.etiqueta("cuadmont_carry")
    p.n("STORE64", 1, 4).const(6, 0)
    p.etiqueta("cuadmont_prod_siguiente")
    p.inc(I).jmp("cuadmont_prod_i")
    # Cola: T[127] puede traer el acarreo de la fila 63
    # sin normalizar y la reduccion no siempre lo toca;
    # se parte a T[127] & M32 y el resto a T[128] (cero).
    p.etiqueta("cuadmont_cola")
    p.const(1, ARR_T + 127 * 8).n("ADD", 1, 0)
    p.n("LOAD64", 7, 1).n("MOV", 4, 7)
    p.const(6, M32).n("AND", 4, 6).n("STORE64", 1, 4)
    p.const(4, 32).n("SHR", 7, 4)
    p.const(4, 8).n("ADD", 1, 4).n("STORE64", 1, 7)
    p.const(6, 0).jmp("mont_red")
    # Reduccion Montgomery compartida mulmont/cuadmont.
    p.etiqueta("mont_red").pon(I, 0)
    p.etiqueta("mulmont_red_i")
    p.ld(1, I).const(7, MIEMBROS).n("CMP", 1, 7)
    p.salto("JAE", "mulmont_ajusta_ini")
    p.ld_arr(1, ARR_T, I).ld(2, NINV).n("MUL", 1, 2)
    p.const(7, M32).n("AND", 1, 7).n("MOV", 3, 1)
    # v175: reduccion siempre, aunque m = 0.
    punteros(ARR_T, ARR_N)
    bucle_interno("mulmont_red_j")
    # v175: propaga el acarreo en 65 pasos
    # fijos desde &T[I+64], puntero topado
    # en &T[128] (tope publico); tras morir
    # el acarreo los pasos suman cero.
    p.const(5, ARR_T + 128 * 8).n("ADD", 5, 0)
    p.const(3, 65)
    p.etiqueta("mulmont_red_acarreo")
    p.n("LOAD64", 7, 1).n("ADD", 7, 4)
    p.n("MOV", 4, 7).n("AND", 4, 6).n("STORE64", 1, 4)
    p.const(4, 32).n("SHR", 7, 4).n("MOV", 4, 7)
    p.n("CMP", 1, 5).salto("JAE", "mulmont_red_tope")
    p.const(7, 8).n("ADD", 1, 7)
    p.etiqueta("mulmont_red_tope")
    p.const(7, 1).n("SUB", 3, 7)
    p.n("JNZ", 3, p.lab("mulmont_red_acarreo"))
    p.const(6, 0)
    p.etiqueta("mulmont_red_siguiente")
    p.inc(I).jmp("mulmont_red_i")
    p.etiqueta("mulmont_ajusta_ini")
    _copia_llamada(p, ARR_T + MIEMBROS * 8, ARR_ACC)
    # v175: siempre resta N a candidato en
    # ARR_T[0..64] y elige ACC por mascara
    # si ACC >= N (cmp 0/1; resultado < 2n).
    _copia_llamada(p, ARR_ACC, ARR_T)
    p.pon(OFF_A, ARR_T).pon(OFF_B, ARR_N)
    _llama(p, "sub_arr")
    _cmp_llamada(p, ARR_ACC, ARR_N)
    p.ld(1, CMP_RES).const(7, 1).n("ADD", 1, 7)
    p.const(7, 1).n("SHR", 1, 7)
    p.const(2, 0).n("SUB", 2, 1).st(2, T3)
    _sel_arr_llamada(p, ARR_ACC, ARR_T, T3)
    p.n("RET")
    return p


def _parsea_be(p, ptr_slot, arr_off, sufijo):
    # 256 B big-endian en ptr_slot -> 64 miembros base
    # 2^32 (el guardian 65 queda cero de la arena).
    p.pon(I, 0)
    p.etiqueta(f"parsea_{sufijo}")
    p.ld(1, I).const(7, MIEMBROS).n("CMP", 1, 7)
    p.salto("JAE", f"parsea_{sufijo}_fin")
    p.const(1, 252).ld(2, I).const(7, 4).n("MUL", 2, 7)
    p.n("SUB", 1, 2).st(1, POS)
    p.pon(T1, 0).pon(J, 0)
    p.etiqueta(f"parsea_{sufijo}_byte")
    p.ld(1, J).const(7, 4).n("CMP", 1, 7)
    p.salto("JAE", f"parsea_{sufijo}_guarda")
    p.ld(1, T1).const(7, 8).n("SHL", 1, 7).st(1, T1)
    p.ld_byte_ptr(1, ptr_slot, POS)
    p.ld(2, T1).n("OR", 1, 2).st(1, T1)
    p.inc(POS).inc(J).jmp(f"parsea_{sufijo}_byte")
    p.etiqueta(f"parsea_{sufijo}_guarda")
    p.ld(1, T1).st_arr(1, arr_off, I)
    p.inc(I).jmp(f"parsea_{sufijo}")
    p.etiqueta(f"parsea_{sufijo}_fin")
    return p


# --- v29 registro remoto local firmado -------------------
# Config del cliente (argv[1], READFILE con llave disco.leer):
#   VOID-REGISTRO-CLIENTE1 / puerto / salida-paquete /
#   salida-manifiesto, una linea por campo. Las rutas de
#   salida las abre ARCHIVO confinado al cwd y solo tras
#   verificar la firma: invalido no toca ninguna salida.

def _cfg_byte(p):
    # r1 = config[POS]
    p.ld(7, CFG).ld(5, POS).n("ADD", 7, 5)
    return p.n("LOAD8", 1, 7)


def _cfg_copia(p):
    # READFILE mapea la config solo lectura: se copia a la
    # arena (offset 32768) pa' poder volver NUL los saltos
    # de linea de las rutas sin segfault.
    p.ld(1, CFGLEN).const(7, 8193).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.pon(I, 0).etiqueta("cfg_copia")
    p.ld(1, I).ld(2, CFGLEN).n("CMP", 1, 2)
    p.salto("JAE", "cfg_copia_fin")
    p.ld_byte_ptr(1, CFG, I)
    p.st_byte_arena(1, 32768, I)
    p.inc(I).jmp("cfg_copia")
    p.etiqueta("cfg_copia_fin")
    p.n("MOV", 1, 0).const(7, 32768).n("ADD", 1, 7).st(1, CFG)
    return p


def _cfg_salta_linea(p):
    ini, fin = p.nueva("cfg_salta"), p.nueva("cfg_salta_fin")
    p.etiqueta(ini)
    p.ld(1, POS).ld(2, CFGLEN).n("CMP", 1, 2)
    p.salto("JAE", "invalido")
    _cfg_byte(p).const(7, 10).n("CMP", 1, 7)
    p.salto("JEQ", fin).inc(POS).jmp(ini)
    p.etiqueta(fin).inc(POS)
    return p


def _cfg_decimal(p, dst, maximo):
    ini, fin = p.nueva("cfg_num"), p.nueva("cfg_num_fin")
    p.pon(T1, 0).pon(T2, 0).etiqueta(ini)
    p.ld(1, POS).ld(2, CFGLEN).n("CMP", 1, 2)
    p.salto("JAE", "invalido")
    _cfg_byte(p).st(1, BYTEV)
    p.ld(1, BYTEV).const(7, 10).n("CMP", 1, 7)
    p.salto("JEQ", fin)
    p.ld(1, BYTEV).const(7, 48).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, BYTEV).const(7, 58).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, T1).const(7, 10).n("MUL", 1, 7)
    p.ld(2, BYTEV).n("ADD", 1, 2)
    p.const(7, 48).n("SUB", 1, 7).st(1, T1)
    p.ld(1, T1).const(7, maximo + 1).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.inc(T2).inc(POS).jmp(ini)
    p.etiqueta(fin)
    p.ld(1, T2).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "invalido")
    p.ld(1, T1).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "invalido")
    p.inc(POS).ld(1, T1).st(1, dst)
    return p


def _cfg_ruta(p, dst):
    ini, fin = p.nueva("cfg_ruta"), p.nueva("cfg_ruta_fin")
    p.ld(1, CFG).ld(2, POS).n("ADD", 1, 2).st(1, dst)
    p.copia_slot(T1, POS).etiqueta(ini)
    p.ld(1, POS).ld(2, CFGLEN).n("CMP", 1, 2)
    p.salto("JAE", "invalido")
    _cfg_byte(p).const(7, 10).n("CMP", 1, 7)
    p.salto("JEQ", fin).inc(POS).jmp(ini)
    p.etiqueta(fin)
    p.ld(1, POS).ld(2, T1).n("CMP", 1, 2)
    p.salto("JEQ", "invalido")
    # El salto de linea se vuelve NUL: la ruta queda texto
    # listo pa' ARCHIVO dentro del buffer de config.
    p.ld(7, CFG).ld(5, POS).n("ADD", 7, 5)
    p.const(1, 0).n("STORE8", 7, 1)
    p.inc(POS)
    return p


def _descarga_hasta(p):
    ini, fin = p.nueva("descarga"), p.nueva("descarga_fin")
    p.etiqueta(ini)
    p.ld(1, RECIBIDO).ld(2, ESPERADO).n("CMP", 1, 2)
    p.salto("JAE", fin)
    p.ld(1, ESPERADO).ld(2, RECIBIDO).n("SUB", 1, 2).st(1, T1)
    p.ld(1, T1).const(7, 65537).n("CMP", 1, 7)
    p.salto("JB", ini + "_chunk")
    p.pon(T1, 65536).etiqueta(ini + "_chunk")
    p.ld(4, FD_REM)
    p.ld(5, BASE).ld(2, RECIBIDO).n("ADD", 5, 2)
    p.ld(7, T1).red_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JEQ", "invalido")
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JGE", ini + "_suma")
    p.n("MOV", 4, 1).jmp("remoto_error")
    p.etiqueta(ini + "_suma")
    p.ld(2, RECIBIDO).n("ADD", 2, 1).st(2, RECIBIDO)
    p.jmp(ini).etiqueta(fin)
    return p


def _remoto_descarga(p):
    p.n("READFILE", 1, 2).st(1, CFG).st(2, CFGLEN)
    _cfg_copia(p)
    p.pon(POS, 0)
    _cfg_salta_linea(p)
    _cfg_decimal(p, PUERTO, 65535)
    _cfg_ruta(p, SAL_PQ)
    _cfg_ruta(p, SAL_MAN)
    p.ld(4, PUERTO).red_conecta(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JGE", "remoto_conectado")
    p.n("MOV", 4, 1).jmp("remoto_error")
    p.etiqueta("remoto_conectado").st(1, FD_REM)
    p.n("MOV", 1, 0).const(7, BUF_REM_B).n("ADD", 1, 7).st(1, BASE)
    p.pon(RECIBIDO, 0).pon(ESPERADO, 16)
    _descarga_hasta(p)
    # Largo del manifiesto desde la cabecera VOIDFIR1: el
    # cliente sabe cuanto esperar sin confiar en el servidor
    # pa' cerrar; sobrante tras el paquete tambien rechaza.
    p.ld(1, BASE).const(7, 8).n("ADD", 1, 7)
    p.n("LOAD64", 2, 1).st(2, MLEN)
    p.ld(1, MLEN).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "invalido")
    p.ld(1, MLEN).const(7, MAX_MANIFIESTO + 1).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, MLEN).const(7, 16 + 2 * BYTES_RSA).n("ADD", 1, 7)
    p.st(1, ESPERADO)
    _descarga_hasta(p)
    p.ld(4, FD_REM)
    p.n("MOV", 5, 0).const(7, 30000).n("ADD", 5, 7)
    p.const(7, 1).red_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JNE", "invalido")
    p.ld(4, FD_REM).red_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JGE", "remoto_descargado")
    p.n("MOV", 4, 1).jmp("remoto_error")
    p.etiqueta("remoto_descargado")
    p.ld(1, ESPERADO).st(1, TOTAL)
    return p


def _pin_modulo(p):
    # El modulo esperado vive en el grafo, en 32 trozos u64:
    # un registro remoto firmado por otra llave no calza,
    # aunque su paquete sea autoconsistente. Rotar la llave
    # del proyecto regenera el cliente, que es el punto.
    n, e = lee_publica()
    assert e == EXPONENTE
    datos = n.to_bytes(BYTES_RSA, "big")
    for i in range(32):
        trozo = int.from_bytes(datos[i * 8:(i + 1) * 8],
                               "little")
        p.ld(1, NP).const(7, i * 8).n("ADD", 1, 7)
        p.n("LOAD64", 2, 1).const(7, trozo).n("CMP", 2, 7)
        p.salto("JNE", "invalido")
    return p


def _remoto_escribe_uno(p, ruta_slot, ptr_slot, len_slot):
    ini, fin = p.nueva("escribe"), p.nueva("escribe_fin")
    p.ld(4, ruta_slot).archivo_abre_escribir(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JGE", ini + "_abierto")
    p.n("MOV", 4, 1).jmp("remoto_error")
    p.etiqueta(ini + "_abierto").st(1, FD_REM)
    p.pon(ESCRITO, 0).etiqueta(ini)
    p.ld(1, ESCRITO).ld(2, len_slot).n("CMP", 1, 2)
    p.salto("JAE", fin)
    p.ld(1, len_slot).ld(2, ESCRITO).n("SUB", 1, 2).st(1, T1)
    p.ld(1, T1).const(7, 65537).n("CMP", 1, 7)
    p.salto("JB", ini + "_chunk")
    p.pon(T1, 65536).etiqueta(ini + "_chunk")
    p.ld(4, FD_REM)
    p.ld(5, ptr_slot).ld(2, ESCRITO).n("ADD", 5, 2)
    p.ld(7, T1).archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JGE", ini + "_positivo")
    p.n("MOV", 4, 1).jmp("remoto_error")
    p.etiqueta(ini + "_positivo")
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", ini + "_suma")
    p.const(4, 0).jmp("remoto_error")
    p.etiqueta(ini + "_suma")
    p.ld(2, ESCRITO).n("ADD", 2, 1).st(2, ESCRITO)
    p.jmp(ini).etiqueta(fin)
    p.ld(4, FD_REM).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JGE", ini + "_sync")
    p.n("MOV", 4, 1).jmp("remoto_error")
    p.etiqueta(ini + "_sync")
    p.ld(4, FD_REM).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JGE", ini + "_cerrado")
    p.n("MOV", 4, 1).jmp("remoto_error")
    p.etiqueta(ini + "_cerrado")
    return p


def _remoto_escribe(p):
    # Solo tras firma valida: paquete completo y manifiesto
    # extraido, pa' que enlaza-directo componga desde lo que
    # el registro remoto sirvio y void verifico.
    _remoto_escribe_uno(p, SAL_PQ, BASE, TOTAL)
    _remoto_escribe_uno(p, SAL_MAN, MSG, MLEN)
    return p



def _modoexp_e_y_compara(p, sufijo="",
                         valido="valido",
                         invalido="invalido"):
    # RES = SIG^65537 mod N (Montgomery v28/v41) y
    # comparacion PKCS completa byte a byte contra el
    # SHA-256 ya en DIGEST_B. Salta a valido/invalido
    # (nombres parametrizables y sufijo de etiquetas
    # internas pa' verificar dos firmas en un mismo
    # programa, v97; por defecto nodos de siempre).
    # RES = SIG^65537 mod N en forma Montgomery v28:
    # prepara NINV y R^2, entra con mulmont(SIG, R^2),
    # 16 cuadrados y una multiplicacion por SIG en forma
    # Montgomery, y sale con mulmont(RES, 1).
    _llama(p, "mont_prepara")
    _copia_llamada(p, ARR_SIG, ARR_MULA)
    _copia_llamada(p, ARR_OPER, ARR_MULB)
    _llama(p, "mulmont")
    _copia_llamada(p, ARR_ACC, ARR_SIG)
    _copia_llamada(p, ARR_ACC, ARR_RES)
    p.pon(PASO, 0)
    p.etiqueta("modoexp" + sufijo)
    p.ld(1, PASO).const(7, 16).n("CMP", 1, 7)
    p.salto("JAE", "modoexp_sale" + sufijo)
    _copia_llamada(p, ARR_RES, ARR_MULA)
    _llama(p, "cuadmont")
    _copia_llamada(p, ARR_ACC, ARR_RES)
    p.ld(1, PASO).const(7, 15).n("CMP", 1, 7)
    p.salto("JNE", "modoexp_siguiente" + sufijo)
    _copia_llamada(p, ARR_RES, ARR_MULA)
    _copia_llamada(p, ARR_SIG, ARR_MULB)
    _llama(p, "mulmont")
    _copia_llamada(p, ARR_ACC, ARR_RES)
    p.etiqueta("modoexp_siguiente" + sufijo)
    p.inc(PASO).jmp("modoexp" + sufijo)
    p.etiqueta("modoexp_sale" + sufijo)
    # OPER = 1 pa' salir de la forma Montgomery.
    p.pon(I, 0)
    p.etiqueta("modoexp_uno_cero" + sufijo)
    p.ld(1, I).const(7, MIEMBROS_ARR).n("CMP", 1, 7)
    p.salto("JAE", "modoexp_uno" + sufijo)
    p.const(1, 0).st_arr(1, ARR_OPER, I)
    p.inc(I).jmp("modoexp_uno_cero" + sufijo)
    p.etiqueta("modoexp_uno" + sufijo)
    p.pon(ESPERA, 0).const(1, 1).st_arr(1, ARR_OPER, ESPERA)
    _copia_llamada(p, ARR_RES, ARR_MULA)
    _copia_llamada(p, ARR_OPER, ARR_MULB)
    _llama(p, "mulmont")
    _copia_llamada(p, ARR_ACC, ARR_RES)
    # RES -> EM_B big-endian, 4 B por miembro.
    p.etiqueta("modoexp_fin" + sufijo).pon(I, 0)
    p.etiqueta("em_bytes" + sufijo)
    p.ld(1, I).const(7, MIEMBROS).n("CMP", 1, 7)
    p.salto("JAE", "compara_ini" + sufijo)
    p.ld_arr(1, ARR_RES, I).st(1, T1)
    p.const(1, 252).ld(2, I).const(7, 4).n("MUL", 2, 7)
    p.n("SUB", 1, 2).st(1, POS)
    p.pon(J, 0)
    p.etiqueta("em_byte" + sufijo)
    p.ld(1, J).const(7, 4).n("CMP", 1, 7)
    p.salto("JAE", "em_siguiente" + sufijo)
    p.const(1, 24).ld(2, J).const(7, 8).n("MUL", 2, 7)
    p.n("SUB", 1, 2).st(1, T2)
    p.ld(1, T1).ld(2, T2).n("SHR", 1, 2)
    p.const(7, 255).n("AND", 1, 7)
    p.st_byte_arena(1, EM_B, POS)
    p.inc(POS).inc(J).jmp("em_byte" + sufijo)
    p.etiqueta("em_siguiente" + sufijo)
    p.inc(I).jmp("em_bytes" + sufijo)
    # Comparacion PKCS completa, byte a byte.
    p.etiqueta("compara_ini" + sufijo).pon(I, 0)
    p.etiqueta("compara" + sufijo)
    p.ld(1, I).const(7, BYTES_RSA).n("CMP", 1, 7)
    p.salto("JAE", valido)
    p.ld(1, I).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "espera_cero" + sufijo)
    p.ld(1, I).const(7, 1).n("CMP", 1, 7)
    p.salto("JEQ", "espera_uno" + sufijo)
    p.ld(1, I).const(7, 204).n("CMP", 1, 7)
    p.salto("JB", "espera_ff" + sufijo)
    p.salto("JEQ", "espera_cero" + sufijo)
    p.ld(1, I).const(7, 224).n("CMP", 1, 7)
    p.salto("JB", "espera_prefijo" + sufijo)
    p.ld(1, I).const(7, 224).n("SUB", 1, 7).st(1, J)
    p.ld_byte_arena(1, DIGEST_B, J).st(1, ESPERA)
    p.jmp("compara_byte" + sufijo)
    p.etiqueta("espera_cero" + sufijo).pon(ESPERA, 0)
    p.jmp("compara_byte" + sufijo)
    p.etiqueta("espera_uno" + sufijo).pon(ESPERA, 1)
    p.jmp("compara_byte" + sufijo)
    p.etiqueta("espera_ff" + sufijo).pon(ESPERA, 255)
    p.jmp("compara_byte" + sufijo)
    p.etiqueta("espera_prefijo" + sufijo)
    p.ld(1, I).const(7, 205).n("SUB", 1, 7).st(1, J)
    p.ld_byte_arena(1, DIGEST_B + 64, J).st(1, ESPERA)
    p.etiqueta("compara_byte" + sufijo)
    p.ld_byte_arena(1, EM_B, I)
    p.ld(2, ESPERA).n("CMP", 1, 2)
    p.salto("JNE", invalido)
    p.inc(I).jmp("compara" + sufijo)
    return p


def construye(con_llave=True, remoto=False,
              llaves_remoto=None):
    if remoto:
        decl = llaves_remoto or ["LLAVE_DISCO_LEER", "LLAVE_RED",
                                 "LLAVE_ARCHIVO_ESCRIBIR"]
        p = P(declaraciones=decl)
        p.const(7, ARENA_REM_TAM).n("ALLOC", 0, 7)
        p.const(6, 0)
        p.pon(MLEN, 0).pon(VALIDO, 0)
        _remoto_descarga(p)
    else:
        p = P(con_llave)
        p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
        p.const(6, 0)
        p.n("READFILE", 1, 2).st(1, BASE).st(2, TOTAL)
        p.pon(MLEN, 0).pon(VALIDO, 0)
    # Largo minimo y magia.
    p.ld(1, TOTAL).const(7, 16 + 1 + 2 * BYTES_RSA)
    p.n("CMP", 1, 7).salto("JB", "invalido")
    for i, b in enumerate(MAGIA):
        p.ld(1, BASE).const(7, i).n("ADD", 1, 7)
        p.n("LOAD8", 2, 1).const(7, b).n("CMP", 2, 7)
        p.salto("JNE", "invalido")
    p.ld(1, BASE).const(7, 8).n("ADD", 1, 7)
    p.n("LOAD64", 2, 1).st(2, MLEN)
    p.ld(1, MLEN).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "invalido")
    p.ld(1, MLEN).const(7, MAX_MANIFIESTO + 1).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, MLEN).const(7, 16 + 2 * BYTES_RSA).n("ADD", 1, 7)
    p.ld(2, TOTAL).n("CMP", 1, 2).salto("JNE", "invalido")
    p.ld(1, BASE).const(7, 16).n("ADD", 1, 7).st(1, MSG)
    p.ld(1, MSG).ld(2, MLEN).n("ADD", 1, 2).st(1, SIGP)
    p.ld(1, SIGP).const(7, BYTES_RSA).n("ADD", 1, 7).st(1, NP)
    if remoto:
        _pin_modulo(p)
    # Prefijo DigestInfo a la arena pa' comparar despues.
    for i, b in enumerate(PREFIJO_SHA256):
        p.pon(I, i).const(1, b)
        p.st_byte_arena(1, DIGEST_B + 64, I)
    _sha256(p)
    _parsea_be(p, NP, ARR_N, "n")
    _parsea_be(p, SIGP, ARR_SIG, "sig")
    # n impar, de 2048 bits de verdad, firma < n.
    p.pon(ESPERA, 0)
    p.ld_arr(1, ARR_N, ESPERA)
    p.const(7, 1).n("AND", 1, 7)
    p.n("JZ", 1, p.lab("invalido"))
    p.pon(I, MIEMBROS - 1)
    p.ld_arr(1, ARR_N, I)
    p.const(7, 31).n("SHR", 1, 7)
    p.n("JZ", 1, p.lab("invalido"))
    _cmp_llamada(p, ARR_SIG, ARR_N)
    p.ld(1, CMP_RES).const(7, -1).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    _modoexp_e_y_compara(p)
    p.etiqueta("valido")
    if remoto:
        _remoto_escribe(p)
    p.const(1, 1).n("PRINT", 1)
    p.ld(1, MLEN).n("PRINT", 1)
    if remoto:
        p.ld(1, TOTAL).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("invalido")
    p.const(1, 0).n("PRINT", 1)
    p.ld(1, MLEN).n("PRINT", 1)
    p.const(7, 1).n("EXIT", 7)
    if remoto:
        # Error de red/archivo: -errno visible, salida 9.
        p.etiqueta("remoto_error").n("PRINT", 4)
        p.const(7, 9).n("EXIT", 7)
    _subrutinas(p)
    return p

# --- v31 firma del compuesto al enlazar ------------------
# eco/firma-compuesto: firma en signos el programa compuesto
# que emite enlaza-directo, pa' que lo enlazado viaje con
# procedencia verificable igual que el manifiesto. Config
# (argv[1], READFILE con llave disco.leer):
#   VOID-FIRMA-COMPUESTO1 / ruta-compuesto / ruta-llave /
#   ruta-salida-paquete, una linea por campo. Compuesto y
# llave privada se abren por nombre confinado al cwd con
# llave archivo.leer; la privada (formato clave-privada.txt,
# n=/d= en hex) nunca entra al grafo, al catalogo ni al
# paquete: solo n viaja en el paquete VOIDFIR1, como v27.
# SHA-256 del compuesto, bloque PKCS y EM^d mod n con
# Montgomery por escuela corren en signos; la salida se
# abre con llave archivo.escribir solo tras firmar, error
# sale 9 con la salida intacta. v175: el exponente se
# recorre en ventana fija de 4 bits siempre
# cuadrado + multiplicacion con seleccion constante
# de la tabla, sin indexarla por d;
# Montgomery sin filas cero saltadas ni resta final
# condicional. Es herramienta local de firma, no HSM.
# Sin llaves no compila.

(RUTA_COMP, RUTA_LLAVE, LLAVE_LEN, HEX_POS,
 VENT_I, VENT_NIB) = range(2530, 2536)
ARR_D = 14000            # exponente privado, 65 miembros
TABLA_VENT = BUF_REM_B + MAX_MANIFIESTO  # 64 x 65 u64
PASO_VENT = MIEMBROS_ARR * 8
CAB_B = 15000            # cabecera VOIDFIR1, 16 B
N_B = 15100              # modulo n big-endian, 256 B
LLAVE_B = 40960          # archivo de llave privada leido
ARENA_FIRMA_TAM = TABLA_VENT + 64 * PASO_VENT + 4096


def _firma_error_si_neg(p, etiqueta_ok):
    p.const(7, 0).n("CMP", 1, 7).salto("JGE", etiqueta_ok)
    return p.n("MOV", 4, 1).jmp("firma_error")


def _buf_ptr(p, slot, off):
    p.n("MOV", 1, 0).const(7, off).n("ADD", 1, 7)
    return p.st(1, slot)


def _lee_archivo_firma(p, ruta_slot, buf_off, maximo,
                       len_slot, sufijo):
    # Abre por nombre confinado, valida 0 < tamano <= maximo
    # y carga entero en arena. Error: firma_error, sin
    # tocar la salida (aun no se abre).
    p.ld(4, ruta_slot).archivo_abre_leer(1, 4)
    _firma_error_si_neg(p, f"lee_{sufijo}_abierto")
    p.etiqueta(f"lee_{sufijo}_abierto").st(1, FD_REM)
    p.ld(4, FD_REM).archivo_tamano(1, 4)
    _firma_error_si_neg(p, f"lee_{sufijo}_tamano")
    p.etiqueta(f"lee_{sufijo}_tamano").st(1, len_slot)
    p.ld(1, len_slot).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "invalido")
    p.ld(1, len_slot).const(7, maximo + 1).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    _buf_ptr(p, BASE, buf_off)
    p.pon(RECIBIDO, 0).etiqueta(f"lee_{sufijo}")
    p.ld(1, RECIBIDO).ld(2, len_slot).n("CMP", 1, 2)
    p.salto("JAE", f"lee_{sufijo}_fin")
    p.ld(1, len_slot).ld(2, RECIBIDO).n("SUB", 1, 2)
    p.st(1, T1)
    p.ld(1, T1).const(7, 65537).n("CMP", 1, 7)
    p.salto("JB", f"lee_{sufijo}_chunk")
    p.pon(T1, 65536).etiqueta(f"lee_{sufijo}_chunk")
    p.ld(4, FD_REM)
    p.ld(5, BASE).ld(2, RECIBIDO).n("ADD", 5, 2)
    p.ld(7, T1).archivo_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JEQ", "invalido")
    _firma_error_si_neg(p, f"lee_{sufijo}_suma")
    p.etiqueta(f"lee_{sufijo}_suma")
    p.ld(2, RECIBIDO).n("ADD", 2, 1).st(2, RECIBIDO)
    p.jmp(f"lee_{sufijo}").etiqueta(f"lee_{sufijo}_fin")
    p.ld(4, FD_REM).archivo_cierra(1, 4)
    _firma_error_si_neg(p, f"lee_{sufijo}_cerrado")
    p.etiqueta(f"lee_{sufijo}_cerrado")
    return p


def _parsea_hex(p, marca, arr_off, sufijo):
    # Busca "\n<marca>=<512 hex>" en el archivo de llave y
    # lo deja en 64 miembros base 2^32, guardian cero. La
    # marca tras salto de linea evita falsos en comentarios.
    _buf_ptr(p, PTR_REM, LLAVE_B)
    p.pon(POS, 0).etiqueta(f"hex_{sufijo}_busca")
    p.ld(1, POS).const(7, 2).n("ADD", 1, 7)
    p.ld(2, LLAVE_LEN).n("CMP", 1, 2)
    p.salto("JAE", "invalido")
    p.ld_byte_ptr(1, PTR_REM, POS).st(1, BYTEV)
    p.ld(1, POS).const(7, 1).n("ADD", 1, 7).st(1, T3)
    p.ld_byte_ptr(1, PTR_REM, T3).st(1, T4)
    p.ld(1, POS).const(7, 2).n("ADD", 1, 7).st(1, T3)
    p.ld_byte_ptr(1, PTR_REM, T3).st(1, T5)
    p.ld(1, BYTEV).const(7, 10).n("CMP", 1, 7)
    p.salto("JNE", f"hex_{sufijo}_siguiente")
    p.ld(1, T4).const(7, marca).n("CMP", 1, 7)
    p.salto("JNE", f"hex_{sufijo}_siguiente")
    p.ld(1, T5).const(7, 61).n("CMP", 1, 7)
    p.salto("JEQ", f"hex_{sufijo}_hallado")
    p.etiqueta(f"hex_{sufijo}_siguiente")
    p.inc(POS).jmp(f"hex_{sufijo}_busca")
    p.etiqueta(f"hex_{sufijo}_hallado")
    p.ld(1, POS).const(7, 3).n("ADD", 1, 7).st(1, HEX_POS)
    p.ld(1, HEX_POS).const(7, 512).n("ADD", 1, 7)
    p.ld(2, LLAVE_LEN).n("CMP", 1, 2)
    p.salto("JB", f"hex_{sufijo}_largo_ok")
    p.salto("JNE", "invalido")
    p.etiqueta(f"hex_{sufijo}_largo_ok")
    p.pon(I, 0).etiqueta(f"hex_{sufijo}_miembro")
    p.ld(1, I).const(7, MIEMBROS).n("CMP", 1, 7)
    p.salto("JAE", f"hex_{sufijo}_guardian")
    p.pon(T1, 0).pon(J, 0).etiqueta(f"hex_{sufijo}_digito")
    p.ld(1, J).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", f"hex_{sufijo}_guarda")
    # Posicion: HEX_POS + (63 - I) * 8 + J.
    p.const(1, 63).ld(2, I).n("SUB", 1, 2)
    p.const(7, 8).n("MUL", 1, 7)
    p.ld(2, HEX_POS).n("ADD", 1, 2)
    p.ld(2, J).n("ADD", 1, 2).st(1, POS)
    p.ld_byte_ptr(1, PTR_REM, POS).st(1, BYTEV)
    # Digito hex a valor en T2, o invalido.
    p.ld(1, BYTEV).const(7, 48).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, BYTEV).const(7, 58).n("CMP", 1, 7)
    p.salto("JB", f"hex_{sufijo}_num")
    p.ld(1, BYTEV).const(7, 97).n("CMP", 1, 7)
    p.salto("JB", f"hex_{sufijo}_mayus")
    p.ld(1, BYTEV).const(7, 103).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, BYTEV).const(7, 87).n("SUB", 1, 7).st(1, T2)
    p.jmp(f"hex_{sufijo}_suma")
    p.etiqueta(f"hex_{sufijo}_mayus")
    p.ld(1, BYTEV).const(7, 65).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, BYTEV).const(7, 71).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, BYTEV).const(7, 55).n("SUB", 1, 7).st(1, T2)
    p.jmp(f"hex_{sufijo}_suma")
    p.etiqueta(f"hex_{sufijo}_num")
    p.ld(1, BYTEV).const(7, 48).n("SUB", 1, 7).st(1, T2)
    p.etiqueta(f"hex_{sufijo}_suma")
    p.ld(1, T1).const(7, 4).n("SHL", 1, 7)
    p.ld(2, T2).n("OR", 1, 2).st(1, T1)
    p.inc(J).jmp(f"hex_{sufijo}_digito")
    p.etiqueta(f"hex_{sufijo}_guarda")
    p.ld(1, T1).st_arr(1, arr_off, I)
    p.inc(I).jmp(f"hex_{sufijo}_miembro")
    p.etiqueta(f"hex_{sufijo}_guardian")
    p.pon(I, MIEMBROS).const(1, 0).st_arr(1, arr_off, I)
    return p


def _arr_a_be(p, arr_off, buf_off, sufijo):
    # 64 miembros base 2^32 -> 256 B big-endian en arena.
    p.pon(I, 0).etiqueta(f"be_{sufijo}")
    p.ld(1, I).const(7, MIEMBROS).n("CMP", 1, 7)
    p.salto("JAE", f"be_{sufijo}_fin")
    p.ld_arr(1, arr_off, I).st(1, T1)
    p.const(1, 252).ld(2, I).const(7, 4).n("MUL", 2, 7)
    p.n("SUB", 1, 2).st(1, POS)
    p.pon(J, 0).etiqueta(f"be_{sufijo}_byte")
    p.ld(1, J).const(7, 4).n("CMP", 1, 7)
    p.salto("JAE", f"be_{sufijo}_siguiente")
    p.const(1, 24).ld(2, J).const(7, 8).n("MUL", 2, 7)
    p.n("SUB", 1, 2).st(1, T2)
    p.ld(1, T1).ld(2, T2).n("SHR", 1, 2)
    p.const(7, 255).n("AND", 1, 7)
    p.st_byte_arena(1, buf_off, POS)
    p.inc(POS).inc(J).jmp(f"be_{sufijo}_byte")
    p.etiqueta(f"be_{sufijo}_siguiente")
    p.inc(I).jmp(f"be_{sufijo}")
    p.etiqueta(f"be_{sufijo}_fin")
    return p


def _escribe_trozo(p, ptr_slot, len_slot, sufijo):
    # Escribe entero en el fd ya abierto (FD_REM), parciales
    # en bucle. Error a firma_error.
    p.pon(ESCRITO, 0).etiqueta(f"esc_{sufijo}")
    p.ld(1, ESCRITO).ld(2, len_slot).n("CMP", 1, 2)
    p.salto("JAE", f"esc_{sufijo}_fin")
    p.ld(1, len_slot).ld(2, ESCRITO).n("SUB", 1, 2)
    p.st(1, T1)
    p.ld(1, T1).const(7, 65537).n("CMP", 1, 7)
    p.salto("JB", f"esc_{sufijo}_chunk")
    p.pon(T1, 65536).etiqueta(f"esc_{sufijo}_chunk")
    p.ld(4, FD_REM)
    p.ld(5, ptr_slot).ld(2, ESCRITO).n("ADD", 5, 2)
    p.ld(7, T1).archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JEQ", "invalido")
    _firma_error_si_neg(p, f"esc_{sufijo}_suma")
    p.etiqueta(f"esc_{sufijo}_suma")
    p.ld(2, ESCRITO).n("ADD", 2, 1).st(2, ESCRITO)
    p.jmp(f"esc_{sufijo}").etiqueta(f"esc_{sufijo}_fin")
    return p


def _mulmont_copia(p, a_off, b_off, dst_off):
    _copia_llamada(p, a_off, ARR_MULA)
    _copia_llamada(p, b_off, ARR_MULB)
    _llama(p, "mulmont")
    return _copia_llamada(p, ARR_ACC, dst_off)


def _cuadmont_copia(p, a_off, dst_off):
    # v41: cuadrado Montgomery especializado por simetria.
    _copia_llamada(p, a_off, ARR_MULA)
    _llama(p, "cuadmont")
    return _copia_llamada(p, ARR_ACC, dst_off)



def _exp_mont_ventana_ct(p, tabla_off, prefijo):
    # v175: exponente privado con ventana
    # fija de 4 bits y seleccion constante:
    # cuadrado y multiplica siempre, sin
    # tabla indexada por d. Precalcula
    # base^0..15 en tabla_off (16 x 65 u64);
    # por ventana 511..0 siempre 4 cuadrados,
    # elige la entrada recorriendo las 16
    # con mascara = -((nibble^k)==0) y
    # siempre multiplica. Entrada: ARR_RES
    # = 1*R, ARR_SIG = base*R, ARR_D = d.
    # Salida: ARR_RES = base^d en Montgomery.
    _copia_llamada(p, ARR_RES, tabla_off)
    _copia_llamada(p, ARR_SIG, tabla_off + PASO_VENT)
    for k in range(2, 16):
        _mulmont_copia(p, tabla_off + (k - 1) * PASO_VENT,
                       ARR_SIG,
                       tabla_off + k * PASO_VENT)
    p.pon(BIT, 511).etiqueta(prefijo + "_ventana")
    for _ in range(4):
        _cuadmont_copia(p, ARR_RES, ARR_RES)
    # nibble = (d >> (4*BIT)) & 15, en ESPERA.
    p.ld(1, BIT).const(7, 3).n("SHR", 1, 7).st(1, T3)
    p.ld_arr(1, ARR_D, T3).st(1, T4)
    p.ld(1, BIT).const(7, 7).n("AND", 1, 7)
    p.const(7, 4).n("MUL", 1, 7).st(1, T5)
    p.ld(1, T4).ld(2, T5).n("SHR", 1, 2)
    p.const(7, 15).n("AND", 1, 7).st(1, ESPERA)
    # OPER = 0; OPER ^= mascara_k & tabla[k].
    p.pon(I, 0).etiqueta(prefijo + "_oper_cero")
    p.ld(1, I).const(7, MIEMBROS_ARR).n("CMP", 1, 7)
    p.salto("JAE", prefijo + "_sel_k_ini")
    p.const(1, 0).st_arr(1, ARR_OPER, I)
    p.inc(I).jmp(prefijo + "_oper_cero")
    p.etiqueta(prefijo + "_sel_k_ini").pon(T4, 0)
    p.etiqueta(prefijo + "_sel_k")
    p.ld(1, T4).const(7, 16).n("CMP", 1, 7)
    p.salto("JAE", prefijo + "_sel_fin")
    p.ld(1, ESPERA).ld(2, T4).n("XOR", 1, 2)
    p.const(7, 1).n("SUB", 1, 7)
    p.const(7, 63).n("SHR", 1, 7)
    p.const(7, 1).n("AND", 1, 7)
    p.const(2, 0).n("SUB", 2, 1).st(2, T5)
    p.ld(1, T4).const(7, PASO_VENT).n("MUL", 1, 7)
    p.const(7, tabla_off).n("ADD", 1, 7).st(1, OFF_B)
    p.pon(OFF_A, ARR_OPER).pon(I, 0)
    p.etiqueta(prefijo + "_sel_i")
    p.ld(1, I).const(7, MIEMBROS_ARR).n("CMP", 1, 7)
    p.salto("JAE", prefijo + "_sel_i_fin")
    p.ld_arr_var(1, OFF_B, I).ld(2, T5).n("AND", 1, 2)
    p.ld_arr_var(2, OFF_A, I).n("XOR", 2, 1)
    p.st_arr_var(2, OFF_A, I)
    p.inc(I).jmp(prefijo + "_sel_i")
    p.etiqueta(prefijo + "_sel_i_fin")
    p.inc(T4).jmp(prefijo + "_sel_k")
    p.etiqueta(prefijo + "_sel_fin")
    _mulmont_copia(p, ARR_RES, ARR_OPER, ARR_RES)
    p.ld(1, BIT).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", prefijo + "_ventanas_fin")
    p.dec(BIT).jmp(prefijo + "_ventana")
    p.etiqueta(prefijo + "_ventanas_fin")
    return p

def _valida_recibo_ext(p, ptr_slot):
    # Forma exacta del recibo en signos: magia VOIDEXT1,
    # intencion=1 y FNV-1a64 de los 56 B previos igual
    # al u64 LE guardado. Falla salta a invalido.
    for i, b in enumerate(MAGIA_EXT):
        p.pon(POS, i).ld_byte_ptr(1, ptr_slot, POS)
        p.const(7, b).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    p.ld(1, ptr_slot).const(7, 48).n("ADD", 1, 7)
    p.n("LOAD64", 1, 1).const(7, 1).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    p.pon(T1, FNV_BASE).pon(I, 0)
    p.etiqueta("ext_fnv")
    p.ld(1, I).const(7, 56).n("CMP", 1, 7)
    p.salto("JAE", "ext_fnv_fin")
    p.ld_byte_ptr(1, ptr_slot, I)
    p.ld(2, T1).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, T1)
    p.inc(I).jmp("ext_fnv")
    p.etiqueta("ext_fnv_fin")
    p.ld(1, ptr_slot).const(7, 56).n("ADD", 1, 7)
    p.n("LOAD64", 1, 1).ld(2, T1).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    return p


IAM_PROP, IAM_PREV = 2600, 2601
(IAM_N, IAM_ACC1, IAM_ACC2, IAM_ACC3, IAM_CNT1,
 IAM_CNT2, IAM_CNT3, IAM_TOKEN, IAM_HASH,
 IAM_OFF) = range(2602, 2612)
(IAM_NONCE_LO, IAM_NONCE_HI, IAM_EMITIDA,
 IAM_EXPIRA, IAM_AHORA) = range(2612, 2617)


def _valida_recibo_iam(p, ptr_slot, len_slot):
    # Forma exacta del recibo iam-csv v93 en signos:
    # magia VOID-IAC, version 1, propuestas <= 100000,
    # largo 40 + 40*propuestas, ids crecientes,
    # accion 1..3, motivo 1..7, simulado=1 y FNV-1a64
    # de todo lo anterior. Falla salta a invalido.
    def carga64(desplazamiento):
        p.ld(1, ptr_slot).const(7, desplazamiento)
        p.n("ADD", 1, 7)
        return p.n("LOAD64", 1, 1)

    def carga64_slot(slot):
        p.ld(1, ptr_slot).ld(7, slot)
        p.n("ADD", 1, 7)
        return p.n("LOAD64", 1, 1)

    p.ld(1, len_slot).const(7, 40).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    for i, b in enumerate(MAGIA_IAM):
        p.pon(POS, i).ld_byte_ptr(1, ptr_slot, POS)
        p.const(7, b).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    carga64(8).const(7, 1).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    carga64(16).st(1, IAM_PROP)
    p.ld(1, IAM_PROP).const(7, MAX_PROP_IAM + 1)
    p.n("CMP", 1, 7).salto("JAE", "invalido")
    p.ld(1, IAM_PROP).const(7, 40).n("MUL", 1, 7)
    p.const(7, 40).n("ADD", 1, 7)
    p.ld(2, len_slot).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    p.pon(IAM_PREV, 0).pon(J, 0)
    p.etiqueta("iam_registro")
    p.ld(1, J).ld(2, IAM_PROP).n("CMP", 1, 2)
    p.salto("JAE", "iam_fnv_ini")
    p.ld(1, J).const(7, 40).n("MUL", 1, 7)
    p.const(7, 32).n("ADD", 1, 7).st(1, POS)
    carga64_slot(POS).st(1, T2)
    p.ld(1, T2).ld(2, IAM_PREV).n("CMP", 1, 2)
    p.salto("JB", "invalido").salto("JEQ", "invalido")
    p.copia_slot(IAM_PREV, T2)
    for desplazamiento, minimo, maximo in (
            (8, 1, 3), (16, 1, 7)):
        p.ld(1, POS).const(7, desplazamiento)
        p.n("ADD", 1, 7).st(1, T4)
        carga64_slot(T4).st(1, T2)
        p.ld(1, T2).const(7, minimo).n("CMP", 1, 7)
        p.salto("JB", "invalido")
        p.ld(1, T2).const(7, maximo + 1).n("CMP", 1, 7)
        p.salto("JAE", "invalido")
    p.ld(1, POS).const(7, 32).n("ADD", 1, 7).st(1, T4)
    carga64_slot(T4).const(7, 1).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    p.inc(J).jmp("iam_registro")
    p.etiqueta("iam_fnv_ini")
    p.pon(T1, FNV_BASE).pon(I, 0)
    p.ld(1, len_slot).const(7, 8).n("SUB", 1, 7).st(1, T3)
    p.etiqueta("iam_fnv")
    p.ld(1, I).ld(2, T3).n("CMP", 1, 2)
    p.salto("JAE", "iam_fnv_fin")
    p.ld_byte_ptr(1, ptr_slot, I)
    p.ld(2, T1).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, T1)
    p.inc(I).jmp("iam_fnv")
    p.etiqueta("iam_fnv_fin")
    carga64_slot(T3).ld(2, T1).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    return p


def _valida_propuesta_iam(p, ptr_slot, len_slot):
    # Forma exacta de la propuesta v96 en signos:
    # magia VOID-AIP, version 1, n y propuestas
    # <=100000 con propuestas<=n, largo 64+32*p,
    # conteos por accion que calzan, ids crecientes,
    # accion 1..3, motivo 1..7 y token FNV v93
    # recalculado. Falla salta a invalido: aprueba-iam
    # no firma bytes arbitrarios ni propuesta torcida.
    def carga64(desplazamiento):
        p.ld(1, ptr_slot).const(7, desplazamiento)
        p.n("ADD", 1, 7)
        return p.n("LOAD64", 1, 1)

    def carga64_slot(slot):
        p.ld(1, ptr_slot).ld(7, slot)
        p.n("ADD", 1, 7)
        return p.n("LOAD64", 1, 1)

    p.ld(1, len_slot).const(7, 64).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    for i, b in enumerate(MAGIA_PROP_IAM):
        p.pon(POS, i).ld_byte_ptr(1, ptr_slot, POS)
        p.const(7, b).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    carga64(8).const(7, 1).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    carga64(16).st(1, IAM_N)
    carga64(24).st(1, IAM_PROP)
    for slot in (IAM_N, IAM_PROP):
        p.ld(1, slot).const(7, MAX_PROP_IAM + 1)
        p.n("CMP", 1, 7).salto("JAE", "invalido")
    p.ld(1, IAM_N).ld(2, IAM_PROP).n("CMP", 1, 2)
    p.salto("JB", "invalido")
    p.ld(1, IAM_PROP).const(7, 32).n("MUL", 1, 7)
    p.const(7, 64).n("ADD", 1, 7)
    p.ld(2, len_slot).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    for desplazamiento, slot in (
            (32, IAM_ACC1), (40, IAM_ACC2),
            (48, IAM_ACC3), (56, IAM_TOKEN)):
        carga64(desplazamiento).st(1, slot)
    for slot in (IAM_ACC1, IAM_ACC2, IAM_ACC3):
        p.ld(1, IAM_PROP).ld(2, slot).n("CMP", 1, 2)
        p.salto("JB", "invalido")
    p.ld(1, IAM_ACC1).ld(2, IAM_ACC2).n("ADD", 1, 2)
    p.ld(2, IAM_ACC3).n("ADD", 1, 2)
    p.ld(2, IAM_PROP).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    p.pon(IAM_PREV, 0).pon(J, 0)
    p.pon(IAM_CNT1, 0).pon(IAM_CNT2, 0).pon(IAM_CNT3, 0)
    p.etiqueta("aip_registro")
    p.ld(1, J).ld(2, IAM_PROP).n("CMP", 1, 2)
    p.salto("JAE", "aip_conteos")
    p.ld(1, J).const(7, 32).n("MUL", 1, 7)
    p.const(7, 64).n("ADD", 1, 7).st(1, POS)
    carga64_slot(POS).st(1, T2)
    p.ld(1, T2).ld(2, IAM_PREV).n("CMP", 1, 2)
    p.salto("JB", "invalido").salto("JEQ", "invalido")
    p.copia_slot(IAM_PREV, T2)
    for desplazamiento, minimo, maximo in (
            (8, 1, 3), (16, 1, 7)):
        p.ld(1, POS).const(7, desplazamiento)
        p.n("ADD", 1, 7).st(1, T4)
        carga64_slot(T4).st(1, T2)
        p.ld(1, T2).const(7, minimo).n("CMP", 1, 7)
        p.salto("JB", "invalido")
        p.ld(1, T2).const(7, maximo + 1).n("CMP", 1, 7)
        p.salto("JAE", "invalido")
        if desplazamiento == 8:
            p.copia_slot(T3, T2)
    p.ld(1, T3).const(7, 1).n("CMP", 1, 7)
    p.salto("JEQ", "aip_cnt1")
    p.ld(1, T3).const(7, 2).n("CMP", 1, 7)
    p.salto("JEQ", "aip_cnt2")
    p.inc(IAM_CNT3).jmp("aip_registro_sig")
    p.etiqueta("aip_cnt1").inc(IAM_CNT1)
    p.jmp("aip_registro_sig")
    p.etiqueta("aip_cnt2").inc(IAM_CNT2)
    p.etiqueta("aip_registro_sig")
    p.inc(J).jmp("aip_registro")
    p.etiqueta("aip_conteos")
    for cnt, acc in ((IAM_CNT1, IAM_ACC1),
                     (IAM_CNT2, IAM_ACC2),
                     (IAM_CNT3, IAM_ACC3)):
        p.ld(1, cnt).ld(2, acc).n("CMP", 1, 2)
        p.salto("JNE", "invalido")
    # Token: FNV sobre "IAM-PCSV" + palabras
    # [1, n, propuestas, accion1..3] (bytes 8..56 de
    # la propuesta) + registros (64..fin). La palabra
    # token en 56..64 queda fuera, como en v93.
    p.pon(IAM_HASH, FNV_BASE).pon(I, 0)
    p.etiqueta("aip_fnv_magia")
    p.ld(1, I).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", "aip_fnv_cab_ini")
    # Byte I de la magia, elegido en el grafo.
    for i, b in enumerate(MAGIA_TOKEN_IAM):
        p.ld(1, I).const(7, i).n("CMP", 1, 7)
        p.salto("JNE", f"aip_fnv_magia_{i}")
        p.pon(BYTEV, b).jmp("aip_fnv_magia_suma")
        p.etiqueta(f"aip_fnv_magia_{i}")
    p.jmp("invalido")
    p.etiqueta("aip_fnv_magia_suma")
    p.ld(1, BYTEV).ld(2, IAM_HASH).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7)
    p.st(2, IAM_HASH)
    p.inc(I).jmp("aip_fnv_magia")
    p.etiqueta("aip_fnv_cab_ini").pon(IAM_OFF, 8)
    p.etiqueta("aip_fnv_cab")
    p.ld(1, IAM_OFF).const(7, 56).n("CMP", 1, 7)
    p.salto("JAE", "aip_fnv_reg_ini")
    p.ld_byte_ptr(1, ptr_slot, IAM_OFF)
    p.ld(2, IAM_HASH).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7)
    p.st(2, IAM_HASH)
    p.inc(IAM_OFF).jmp("aip_fnv_cab")
    p.etiqueta("aip_fnv_reg_ini").pon(IAM_OFF, 64)
    p.etiqueta("aip_fnv_reg")
    p.ld(1, IAM_OFF).ld(2, len_slot).n("CMP", 1, 2)
    p.salto("JAE", "aip_fnv_fin")
    p.ld_byte_ptr(1, ptr_slot, IAM_OFF)
    p.ld(2, IAM_HASH).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7)
    p.st(2, IAM_HASH)
    p.inc(IAM_OFF).jmp("aip_fnv_reg")
    p.etiqueta("aip_fnv_fin")
    p.ld(1, IAM_HASH).ld(2, IAM_TOKEN).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    return p


def _valida_propuesta2_iam(p, ptr_slot, len_slot,
                           con_tiempo=False):
    # Forma exacta de la propuesta efimera v97 en
    # signos: magia VOID-AI2, version 2, n y
    # propuestas <=100000 con propuestas<=n, largo
    # 96+32*p, conteos que calzan, ids crecientes,
    # accion 1..3, motivo 1..7, nonce 128 bits no
    # cero, emitida>=1, expira-emitida==300000 ms
    # exacto y token FNV v93 recalculado. Con
    # con_tiempo (aprueba-efimero, llave tiempo)
    # ademas emitida<=ahora monotonico<=expira:
    # no se firma una propuesta vencida ni futura.
    # Falla salta a invalido, salida intacta.
    def carga64(desplazamiento):
        p.ld(1, ptr_slot).const(7, desplazamiento)
        p.n("ADD", 1, 7)
        return p.n("LOAD64", 1, 1)

    def carga64_slot(slot):
        p.ld(1, ptr_slot).ld(7, slot)
        p.n("ADD", 1, 7)
        return p.n("LOAD64", 1, 1)

    p.ld(1, len_slot).const(7, 96).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    for i, b in enumerate(MAGIA_PROP2_IAM):
        p.pon(POS, i).ld_byte_ptr(1, ptr_slot, POS)
        p.const(7, b).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    carga64(8).const(7, 2).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    carga64(16).st(1, IAM_N)
    carga64(24).st(1, IAM_PROP)
    for slot in (IAM_N, IAM_PROP):
        p.ld(1, slot).const(7, MAX_PROP_IAM + 1)
        p.n("CMP", 1, 7).salto("JAE", "invalido")
    p.ld(1, IAM_N).ld(2, IAM_PROP).n("CMP", 1, 2)
    p.salto("JB", "invalido")
    p.ld(1, IAM_PROP).const(7, 32).n("MUL", 1, 7)
    p.const(7, 96).n("ADD", 1, 7)
    p.ld(2, len_slot).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    for desplazamiento, slot in (
            (32, IAM_ACC1), (40, IAM_ACC2),
            (48, IAM_ACC3), (56, IAM_TOKEN),
            (64, IAM_NONCE_LO), (72, IAM_NONCE_HI),
            (80, IAM_EMITIDA), (88, IAM_EXPIRA)):
        carga64(desplazamiento).st(1, slot)
    for slot in (IAM_ACC1, IAM_ACC2, IAM_ACC3):
        p.ld(1, IAM_PROP).ld(2, slot).n("CMP", 1, 2)
        p.salto("JB", "invalido")
    p.ld(1, IAM_ACC1).ld(2, IAM_ACC2).n("ADD", 1, 2)
    p.ld(2, IAM_ACC3).n("ADD", 1, 2)
    p.ld(2, IAM_PROP).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    # Nonce no cero y ventana exacta.
    p.ld(1, IAM_NONCE_LO).ld(2, IAM_NONCE_HI)
    p.n("OR", 1, 2)
    p.n("JZ", 1, p.lab("invalido"))
    p.ld(1, IAM_EMITIDA).const(7, 1).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, IAM_EMITIDA).ld(2, IAM_EXPIRA)
    p.n("CMP", 1, 2).salto("JAE", "invalido")
    p.ld(1, IAM_EXPIRA).ld(2, IAM_EMITIDA)
    p.n("SUB", 1, 2).const(7, VENTANA_IAM_MS)
    p.n("CMP", 1, 7).salto("JNE", "invalido")
    if con_tiempo:
        p.tiempo_ahora(1).st(1, IAM_AHORA)
        p.ld(1, IAM_AHORA).const(7, 1).n("CMP", 1, 7)
        p.salto("JB", "invalido")
        p.ld(1, IAM_AHORA).ld(2, IAM_EMITIDA)
        p.n("CMP", 1, 2).salto("JB", "invalido")
        p.ld(1, IAM_EXPIRA).ld(2, IAM_AHORA)
        p.n("CMP", 1, 2).salto("JB", "invalido")
    p.pon(IAM_PREV, 0).pon(J, 0)
    p.pon(IAM_CNT1, 0).pon(IAM_CNT2, 0).pon(IAM_CNT3, 0)
    p.etiqueta("ai2_registro")
    p.ld(1, J).ld(2, IAM_PROP).n("CMP", 1, 2)
    p.salto("JAE", "ai2_conteos")
    p.ld(1, J).const(7, 32).n("MUL", 1, 7)
    p.const(7, 96).n("ADD", 1, 7).st(1, POS)
    carga64_slot(POS).st(1, T2)
    p.ld(1, T2).ld(2, IAM_PREV).n("CMP", 1, 2)
    p.salto("JB", "invalido").salto("JEQ", "invalido")
    p.copia_slot(IAM_PREV, T2)
    for desplazamiento, minimo, maximo in (
            (8, 1, 3), (16, 1, 7)):
        p.ld(1, POS).const(7, desplazamiento)
        p.n("ADD", 1, 7).st(1, T4)
        carga64_slot(T4).st(1, T2)
        p.ld(1, T2).const(7, minimo).n("CMP", 1, 7)
        p.salto("JB", "invalido")
        p.ld(1, T2).const(7, maximo + 1).n("CMP", 1, 7)
        p.salto("JAE", "invalido")
        if desplazamiento == 8:
            p.copia_slot(T3, T2)
    p.ld(1, T3).const(7, 1).n("CMP", 1, 7)
    p.salto("JEQ", "ai2_cnt1")
    p.ld(1, T3).const(7, 2).n("CMP", 1, 7)
    p.salto("JEQ", "ai2_cnt2")
    p.inc(IAM_CNT3).jmp("ai2_registro_sig")
    p.etiqueta("ai2_cnt1").inc(IAM_CNT1)
    p.jmp("ai2_registro_sig")
    p.etiqueta("ai2_cnt2").inc(IAM_CNT2)
    p.etiqueta("ai2_registro_sig")
    p.inc(J).jmp("ai2_registro")
    p.etiqueta("ai2_conteos")
    for cnt, acc in ((IAM_CNT1, IAM_ACC1),
                     (IAM_CNT2, IAM_ACC2),
                     (IAM_CNT3, IAM_ACC3)):
        p.ld(1, cnt).ld(2, acc).n("CMP", 1, 2)
        p.salto("JNE", "invalido")
    # Token: FNV sobre "IAM-PCSV" + version 1 del
    # token v93 (la propuesta lleva version 2 en
    # bytes 8..16, fuera del token) + bytes 16..56
    # de la cabecera + registros 96..fin.
    p.pon(IAM_HASH, FNV_BASE).pon(I, 0)
    p.etiqueta("ai2_fnv_magia")
    p.ld(1, I).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", "ai2_fnv_ver_ini")
    for i, b in enumerate(MAGIA_TOKEN_IAM):
        p.ld(1, I).const(7, i).n("CMP", 1, 7)
        p.salto("JNE", f"ai2_fnv_magia_{i}")
        p.pon(BYTEV, b).jmp("ai2_fnv_magia_suma")
        p.etiqueta(f"ai2_fnv_magia_{i}")
    p.jmp("invalido")
    p.etiqueta("ai2_fnv_magia_suma")
    p.ld(1, BYTEV).ld(2, IAM_HASH).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7)
    p.st(2, IAM_HASH)
    p.inc(I).jmp("ai2_fnv_magia")
    # Palabra version 1 del token, byte a byte.
    p.etiqueta("ai2_fnv_ver_ini").pon(I, 0)
    p.etiqueta("ai2_fnv_ver")
    p.ld(1, I).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", "ai2_fnv_cab_ini")
    p.pon(BYTEV, 0)
    p.ld(1, I).const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", "ai2_fnv_ver_suma")
    p.pon(BYTEV, 1)
    p.etiqueta("ai2_fnv_ver_suma")
    p.ld(1, BYTEV).ld(2, IAM_HASH).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7)
    p.st(2, IAM_HASH)
    p.inc(I).jmp("ai2_fnv_ver")
    p.etiqueta("ai2_fnv_cab_ini").pon(IAM_OFF, 16)
    p.etiqueta("ai2_fnv_cab")
    p.ld(1, IAM_OFF).const(7, 56).n("CMP", 1, 7)
    p.salto("JAE", "ai2_fnv_reg_ini")
    p.ld_byte_ptr(1, ptr_slot, IAM_OFF)
    p.ld(2, IAM_HASH).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7)
    p.st(2, IAM_HASH)
    p.inc(IAM_OFF).jmp("ai2_fnv_cab")
    p.etiqueta("ai2_fnv_reg_ini").pon(IAM_OFF, 96)
    p.etiqueta("ai2_fnv_reg")
    p.ld(1, IAM_OFF).ld(2, len_slot).n("CMP", 1, 2)
    p.salto("JAE", "ai2_fnv_fin")
    p.ld_byte_ptr(1, ptr_slot, IAM_OFF)
    p.ld(2, IAM_HASH).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7)
    p.st(2, IAM_HASH)
    p.inc(IAM_OFF).jmp("ai2_fnv_reg")
    p.etiqueta("ai2_fnv_fin")
    p.ld(1, IAM_HASH).ld(2, IAM_TOKEN).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    return p



REVOCA_B = 16000   # registro VOID-AIR 64 B v97


def _valida_recibo_gpu(p, ptr_slot, len_slot):
    # Forma exacta VOID-GL1 en signos: 72 B, magia,
    # version 1, op 1..4, n acotado, bloque potencia
    # de dos, grid=ceil(n/bloque), a i32 extendido
    # con regla por op y FNV-1a64 de los 64 B previos.
    # Falla salta a invalido: aprueba-gpu no firma
    # bytes arbitrarios ni propuesta torcida.
    def carga64(desplazamiento):
        p.ld(1, ptr_slot).const(7, desplazamiento)
        p.n("ADD", 1, 7)
        return p.n("LOAD64", 1, 1)

    p.ld(1, len_slot).const(7, RECIBO_GPU)
    p.n("CMP", 1, 7).salto("JNE", "invalido")
    for i, b in enumerate(MAGIA_GPU):
        p.pon(POS, i).ld_byte_ptr(1, ptr_slot, POS)
        p.const(7, b).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    carga64(8).const(7, 1).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    carga64(16).st(1, T2)   # op
    carga64(24).st(1, T3)   # n
    carga64(32).st(1, T4)   # bloque
    carga64(40).st(1, T5)   # grid
    carga64(48).st(1, T6)   # a
    p.ld(1, T2).const(7, 1).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, T2).const(7, 5).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, T3).const(7, 1).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, T3).const(7, 16777217).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, T4).const(7, 32).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, T4).const(7, 1025).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, T4).const(7, 1).n("SUB", 1, 7)
    p.ld(2, T4).n("AND", 1, 2)
    p.const(7, 0).n("CMP", 1, 7).salto("JNE", "invalido")
    # grid = ceil(n/bloque)
    p.ld(1, T3).ld(2, T4).n("ADD", 1, 2)
    p.const(7, 1).n("SUB", 1, 7)
    p.ld(2, T4).n("DIV", 1, 2)
    p.ld(2, T5).n("CMP", 1, 2).salto("JNE", "invalido")
    # a i32 con signo extendido y regla por op.
    p.ld(1, T6).const(7, 0x80000000).n("CMP", 1, 7)
    p.salto("JB", "gpu_a_ok")
    p.ld(1, T6).const(7, 0xFFFFFFFF80000000)
    p.n("CMP", 1, 7).salto("JB", "invalido")
    p.etiqueta("gpu_a_ok")
    p.ld(1, T2).const(7, 2).n("CMP", 1, 7)
    p.salto("JEQ", "gpu_a_exige")
    p.ld(1, T2).const(7, 4).n("CMP", 1, 7)
    p.salto("JEQ", "gpu_a_exige")
    p.ld(1, T6).const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", "invalido").jmp("gpu_fnv_ini")
    p.etiqueta("gpu_a_exige")
    p.ld(1, T6).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "invalido")
    p.etiqueta("gpu_fnv_ini")
    p.pon(T1, FNV_BASE).pon(I, 0)
    p.etiqueta("gpu_fnv")
    p.ld(1, I).const(7, 64).n("CMP", 1, 7)
    p.salto("JAE", "gpu_fnv_fin")
    p.ld_byte_ptr(1, ptr_slot, I)
    p.ld(2, T1).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, T1)
    p.inc(I).jmp("gpu_fnv")
    p.etiqueta("gpu_fnv_fin")
    carga64(64).ld(2, T1).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    return p


def _valida_propuesta_gpu2(p, ptr_slot, len_slot,
                           con_tiempo=False):
    # Forma exacta VOID-GL2 en signos: 104 B, magia,
    # version 2, op 1..4, n acotado, bloque potencia
    # de dos, grid=ceil(n/bloque), a i32 extendido
    # con regla por op, huella de la spec en
    # IAM_TOKEN, nonce 128 bits no cero en
    # IAM_NONCE_LO/HI, emitida>=1 y ventana exacta
    # 300000 ms en IAM_EMITIDA/IAM_EXPIRA, FNV-1a64
    # de los 96 B previos. Con con_tiempo
    # (aprueba-gpu-efimero, llave tiempo) ademas
    # emitida<=ahora monotonico<=expira: no se firma
    # una propuesta vencida ni futura. Falla salta
    # a invalido: no se firma bytes arbitrarios.
    def carga64(desplazamiento):
        p.ld(1, ptr_slot).const(7, desplazamiento)
        p.n("ADD", 1, 7)
        return p.n("LOAD64", 1, 1)

    p.ld(1, len_slot).const(7, PROPUESTA2_GPU)
    p.n("CMP", 1, 7).salto("JNE", "invalido")
    for i, b in enumerate(MAGIA_PROP2_GPU):
        p.pon(POS, i).ld_byte_ptr(1, ptr_slot, POS)
        p.const(7, b).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    carga64(8).const(7, 2).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    carga64(16).st(1, T2)   # op
    carga64(24).st(1, T3)   # n
    carga64(32).st(1, T4)   # bloque
    carga64(40).st(1, T5)   # grid
    carga64(48).st(1, T6)   # a
    carga64(56).st(1, IAM_TOKEN)      # huella spec
    carga64(64).st(1, IAM_NONCE_LO)
    carga64(72).st(1, IAM_NONCE_HI)
    carga64(80).st(1, IAM_EMITIDA)
    carga64(88).st(1, IAM_EXPIRA)
    p.ld(1, T2).const(7, 1).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, T2).const(7, 5).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, T3).const(7, 1).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, T3).const(7, 16777217).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, T4).const(7, 32).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, T4).const(7, 1025).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, T4).const(7, 1).n("SUB", 1, 7)
    p.ld(2, T4).n("AND", 1, 2)
    p.const(7, 0).n("CMP", 1, 7).salto("JNE", "invalido")
    p.ld(1, T3).ld(2, T4).n("ADD", 1, 2)
    p.const(7, 1).n("SUB", 1, 7)
    p.ld(2, T4).n("DIV", 1, 2)
    p.ld(2, T5).n("CMP", 1, 2).salto("JNE", "invalido")
    p.ld(1, T6).const(7, 0x80000000).n("CMP", 1, 7)
    p.salto("JB", "gpu2_a_ok")
    p.ld(1, T6).const(7, 0xFFFFFFFF80000000)
    p.n("CMP", 1, 7).salto("JB", "invalido")
    p.etiqueta("gpu2_a_ok")
    p.ld(1, T2).const(7, 2).n("CMP", 1, 7)
    p.salto("JEQ", "gpu2_a_exige")
    p.ld(1, T2).const(7, 4).n("CMP", 1, 7)
    p.salto("JEQ", "gpu2_a_exige")
    p.ld(1, T6).const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", "invalido").jmp("gpu2_nonce")
    p.etiqueta("gpu2_a_exige")
    p.ld(1, T6).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "invalido")
    p.etiqueta("gpu2_nonce")
    p.ld(1, IAM_NONCE_LO).ld(2, IAM_NONCE_HI)
    p.n("OR", 1, 2)
    p.n("JZ", 1, p.lab("invalido"))
    p.ld(1, IAM_EMITIDA).const(7, 1).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, IAM_EMITIDA).ld(2, IAM_EXPIRA)
    p.n("CMP", 1, 2).salto("JAE", "invalido")
    p.ld(1, IAM_EXPIRA).ld(2, IAM_EMITIDA)
    p.n("SUB", 1, 2).const(7, VENTANA_IAM_MS)
    p.n("CMP", 1, 7).salto("JNE", "invalido")
    if con_tiempo:
        p.tiempo_ahora(1).st(1, IAM_AHORA)
        p.ld(1, IAM_AHORA).const(7, 1).n("CMP", 1, 7)
        p.salto("JB", "invalido")
        p.ld(1, IAM_AHORA).ld(2, IAM_EMITIDA)
        p.n("CMP", 1, 2).salto("JB", "invalido")
        p.ld(1, IAM_EXPIRA).ld(2, IAM_AHORA)
        p.n("CMP", 1, 2).salto("JB", "invalido")
    p.pon(T1, FNV_BASE).pon(I, 0)
    p.etiqueta("gpu2_fnv")
    p.ld(1, I).const(7, 96).n("CMP", 1, 7)
    p.salto("JAE", "gpu2_fnv_fin")
    p.ld_byte_ptr(1, ptr_slot, I)
    p.ld(2, T1).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, T1)
    p.inc(I).jmp("gpu2_fnv")
    p.etiqueta("gpu2_fnv_fin")
    carga64(96).ld(2, T1).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    return p


GPU2_D1, GPU2_D2 = 2620, 2621


def _valida_propuesta_gpu2spec(p, ptr_slot, len_slot,
                               con_tiempo=False):
    # Forma exacta VOID-G2P en signos v115: 120 B,
    # magia, version 2, op 5..11 f32, d0/bloque/a/
    # d1/d2 con las reglas de la spec VOID-GPU v2
    # (matmul M/N/K 1..4096 y trabajo acotado,
    # elementwise/reduccion d0=n y d1=d2=0, a bits
    # f32 finito no cero en saxpy/escala y cero en
    # el resto), grid exacto (ceil(n/bloque),
    # ceil(M*N/bloque) en matmul, 1 en reduccion),
    # huella de la spec en IAM_TOKEN, nonce 128
    # bits no cero, emitida>=1 y ventana exacta
    # 300000 ms, FNV-1a64 de los 112 B previos. Con
    # con_tiempo (aprueba-gpu2-efimero) ademas
    # emitida<=ahora monotonico<=expira. Falla salta
    # a invalido: no se firma bytes arbitrarios ni
    # una propuesta v1 VOID-GL2.
    def carga64(desplazamiento):
        p.ld(1, ptr_slot).const(7, desplazamiento)
        p.n("ADD", 1, 7)
        return p.n("LOAD64", 1, 1)

    def cmp_const(slot, v):
        return p.ld(1, slot).const(7, v).n("CMP", 1, 7)

    p.ld(1, len_slot).const(7, PROPUESTA_GPU2)
    p.n("CMP", 1, 7).salto("JNE", "invalido")
    for i, b in enumerate(MAGIA_PROP_GPU2):
        p.pon(POS, i).ld_byte_ptr(1, ptr_slot, POS)
        p.const(7, b).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    carga64(8).const(7, 2).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    carga64(16).st(1, T2)   # op
    carga64(24).st(1, T3)   # d0
    carga64(32).st(1, T4)   # bloque
    carga64(40).st(1, T5)   # grid
    carga64(48).st(1, T6)   # a
    carga64(56).st(1, GPU2_D1)
    carga64(64).st(1, GPU2_D2)
    carga64(72).st(1, IAM_TOKEN)      # huella spec
    carga64(80).st(1, IAM_NONCE_LO)
    carga64(88).st(1, IAM_NONCE_HI)
    carga64(96).st(1, IAM_EMITIDA)
    carga64(104).st(1, IAM_EXPIRA)
    cmp_const(T2, 5).salto("JB", "invalido")
    cmp_const(T2, 12).salto("JAE", "invalido")
    cmp_const(T4, 32).salto("JB", "invalido")
    cmp_const(T4, 1025).salto("JAE", "invalido")
    p.ld(1, T4).const(7, 1).n("SUB", 1, 7)
    p.ld(2, T4).n("AND", 1, 2)
    p.const(7, 0).n("CMP", 1, 7).salto("JNE", "invalido")
    cmp_const(T2, 9).salto("JEQ", "gpu2s_matmul")
    # Elementwise/reduccion: d0=n, d1=d2=0.
    cmp_const(T3, 1).salto("JB", "invalido")
    cmp_const(T3, 16777217).salto("JAE", "invalido")
    cmp_const(GPU2_D1, 0).salto("JNE", "invalido")
    cmp_const(GPU2_D2, 0).salto("JNE", "invalido")
    cmp_const(T2, 6).salto("JEQ", "gpu2s_a_exige")
    cmp_const(T2, 8).salto("JEQ", "gpu2s_a_exige")
    cmp_const(T6, 0).salto("JNE", "invalido")
    p.jmp("gpu2s_grid")
    p.etiqueta("gpu2s_a_exige")
    # a bits f32: altos cero, magnitud no cero,
    # exponente != 255 (finito, sin inf ni NaN).
    cmp_const(T6, 1 << 32).salto("JAE", "invalido")
    p.ld(1, T6).const(7, 0x7FFFFFFF).n("AND", 1, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JEQ", "invalido")
    p.ld(1, T6).const(7, 23).n("SHR", 1, 7)
    p.const(7, 255).n("AND", 1, 7)
    p.const(7, 255).n("CMP", 1, 7).salto("JEQ", "invalido")
    p.etiqueta("gpu2s_grid")
    cmp_const(T2, 10).salto("JAE", "gpu2s_grid_uno")
    # grid = ceil(d0/bloque)
    p.ld(1, T3).ld(2, T4).n("ADD", 1, 2)
    p.const(7, 1).n("SUB", 1, 7)
    p.ld(2, T4).n("DIV", 1, 2)
    p.ld(2, T5).n("CMP", 1, 2).salto("JNE", "invalido")
    p.jmp("gpu2s_nonce")
    p.etiqueta("gpu2s_grid_uno")
    cmp_const(T5, 1).salto("JNE", "invalido")
    p.jmp("gpu2s_nonce")
    p.etiqueta("gpu2s_matmul")
    for slot in (T3, GPU2_D1, GPU2_D2):
        cmp_const(slot, 1).salto("JB", "invalido")
        cmp_const(slot, 4097).salto("JAE", "invalido")
    cmp_const(T6, 0).salto("JNE", "invalido")
    # total = M*N en IAM_HASH, trabajo M*N*K acotado.
    p.ld(1, T3).ld(2, GPU2_D1).n("MUL", 1, 2)
    p.st(1, IAM_HASH)
    p.ld(1, IAM_HASH).ld(2, GPU2_D2).n("MUL", 1, 2)
    p.const(7, 2147483648).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    # grid = ceil(M*N/bloque)
    p.ld(1, IAM_HASH).ld(2, T4).n("ADD", 1, 2)
    p.const(7, 1).n("SUB", 1, 7)
    p.ld(2, T4).n("DIV", 1, 2)
    p.ld(2, T5).n("CMP", 1, 2).salto("JNE", "invalido")
    p.etiqueta("gpu2s_nonce")
    p.ld(1, IAM_NONCE_LO).ld(2, IAM_NONCE_HI)
    p.n("OR", 1, 2)
    p.n("JZ", 1, p.lab("invalido"))
    cmp_const(IAM_EMITIDA, 1).salto("JB", "invalido")
    p.ld(1, IAM_EMITIDA).ld(2, IAM_EXPIRA)
    p.n("CMP", 1, 2).salto("JAE", "invalido")
    p.ld(1, IAM_EXPIRA).ld(2, IAM_EMITIDA)
    p.n("SUB", 1, 2).const(7, VENTANA_IAM_MS)
    p.n("CMP", 1, 7).salto("JNE", "invalido")
    if con_tiempo:
        p.tiempo_ahora(1).st(1, IAM_AHORA)
        cmp_const(IAM_AHORA, 1).salto("JB", "invalido")
        p.ld(1, IAM_AHORA).ld(2, IAM_EMITIDA)
        p.n("CMP", 1, 2).salto("JB", "invalido")
        p.ld(1, IAM_EXPIRA).ld(2, IAM_AHORA)
        p.n("CMP", 1, 2).salto("JB", "invalido")
    p.pon(T1, FNV_BASE).pon(I, 0)
    p.etiqueta("gpu2s_fnv")
    cmp_const(I, 112).salto("JAE", "gpu2s_fnv_fin")
    p.ld_byte_ptr(1, ptr_slot, I)
    p.ld(2, T1).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, T1)
    p.inc(I).jmp("gpu2s_fnv")
    p.etiqueta("gpu2s_fnv_fin")
    carga64(112).ld(2, T1).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    return p


def _valida_propuesta_gpu3spec(p, ptr_slot, len_slot,
                               con_tiempo=False):
    # Forma exacta VOID-G3P en signos: 120 B,
    # magia, version 3, op 12/13 f16/bf16,
    # M/bloque/a/N/K con las reglas de la spec
    # VOID-GPU v3 (M/N/K 1..4096, trabajo
    # M*N*K <= 2147483647, bloque 256 exacto,
    # a=0 exacto), grid de tiles exacto
    # ceil(N/16)*ceil(M/16) (grid.x=ceil(N/16),
    # grid.y=ceil(M/16)), huella de la spec en
    # IAM_TOKEN, nonce 128 bits no cero,
    # emitida>=1 y ventana exacta 300000 ms,
    # FNV-1a64 de los 112 B previos. Con
    # con_tiempo (aprueba-gpu3-efimero) ademas
    # emitida<=ahora monotonico<=expira. Falla
    # salta a invalido: no se firma bytes
    # arbitrarios ni una propuesta v1/v2.
    def carga64(desplazamiento):
        p.ld(1, ptr_slot).const(7, desplazamiento)
        p.n("ADD", 1, 7)
        return p.n("LOAD64", 1, 1)

    def cmp_const(slot, v):
        return p.ld(1, slot).const(7, v).n("CMP", 1, 7)

    p.ld(1, len_slot).const(7, PROPUESTA_GPU3)
    p.n("CMP", 1, 7).salto("JNE", "invalido")
    for i, b in enumerate(MAGIA_PROP_GPU3):
        p.pon(POS, i).ld_byte_ptr(1, ptr_slot, POS)
        p.const(7, b).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    carga64(8).const(7, 3).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    carga64(16).st(1, T2)   # op
    carga64(24).st(1, T3)   # M
    carga64(32).st(1, T4)   # bloque
    carga64(40).st(1, T5)   # grid de tiles
    carga64(48).st(1, T6)   # a
    carga64(56).st(1, GPU2_D1)   # N
    carga64(64).st(1, GPU2_D2)   # K
    carga64(72).st(1, IAM_TOKEN)      # huella spec
    carga64(80).st(1, IAM_NONCE_LO)
    carga64(88).st(1, IAM_NONCE_HI)
    carga64(96).st(1, IAM_EMITIDA)
    carga64(104).st(1, IAM_EXPIRA)
    cmp_const(T2, 12).salto("JB", "invalido")
    cmp_const(T2, 14).salto("JAE", "invalido")
    cmp_const(T4, 256).salto("JNE", "invalido")
    cmp_const(T6, 0).salto("JNE", "invalido")
    for slot in (T3, GPU2_D1, GPU2_D2):
        cmp_const(slot, 1).salto("JB", "invalido")
        cmp_const(slot, 4097).salto("JAE", "invalido")
    # trabajo M*N*K acotado en 64 bits sin
    # envoltura (4096^3 cabe en u64).
    p.ld(1, T3).ld(2, GPU2_D1).n("MUL", 1, 2)
    p.st(1, IAM_HASH)
    p.ld(1, IAM_HASH).ld(2, GPU2_D2).n("MUL", 1, 2)
    p.const(7, 2147483648).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    # grid = ceil(N/16)*ceil(M/16): gx en
    # IAM_HASH, gy calculado y multiplicado.
    p.ld(1, GPU2_D1).const(7, 15).n("ADD", 1, 7)
    p.const(7, 16).n("DIV", 1, 7).st(1, IAM_HASH)
    p.ld(1, T3).const(7, 15).n("ADD", 1, 7)
    p.const(7, 16).n("DIV", 1, 7)
    p.ld(2, IAM_HASH).n("MUL", 1, 2)
    p.ld(2, T5).n("CMP", 1, 2).salto("JNE", "invalido")
    p.ld(1, IAM_NONCE_LO).ld(2, IAM_NONCE_HI)
    p.n("OR", 1, 2)
    p.n("JZ", 1, p.lab("invalido"))
    cmp_const(IAM_EMITIDA, 1).salto("JB", "invalido")
    p.ld(1, IAM_EMITIDA).ld(2, IAM_EXPIRA)
    p.n("CMP", 1, 2).salto("JAE", "invalido")
    p.ld(1, IAM_EXPIRA).ld(2, IAM_EMITIDA)
    p.n("SUB", 1, 2).const(7, VENTANA_IAM_MS)
    p.n("CMP", 1, 7).salto("JNE", "invalido")
    if con_tiempo:
        p.tiempo_ahora(1).st(1, IAM_AHORA)
        cmp_const(IAM_AHORA, 1).salto("JB", "invalido")
        p.ld(1, IAM_AHORA).ld(2, IAM_EMITIDA)
        p.n("CMP", 1, 2).salto("JB", "invalido")
        p.ld(1, IAM_EXPIRA).ld(2, IAM_AHORA)
        p.n("CMP", 1, 2).salto("JB", "invalido")
    p.pon(T1, FNV_BASE).pon(I, 0)
    p.etiqueta("gpu3s_fnv")
    cmp_const(I, 112).salto("JAE", "gpu3s_fnv_fin")
    p.ld_byte_ptr(1, ptr_slot, I)
    p.ld(2, T1).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, T1)
    p.inc(I).jmp("gpu3s_fnv")
    p.etiqueta("gpu3s_fnv_fin")
    carga64(112).ld(2, T1).n("CMP", 1, 2)
    p.salto("JNE", "invalido")
    return p


def construye_firmante(llaves=None, externa=False,
                       iam=False, aprueba=False,
                       efimero=False, revoca=False,
                       gpu=False, gpu_efimero=False,
                       gpu_revoca=False,
                       gpu2_efimero=False,
                       gpu2_revoca=False,
                       gpu3_efimero=False,
                       gpu3_revoca=False):
    decl = llaves or (["LLAVE_DISCO_LEER",
                       "LLAVE_ARCHIVO_LEER",
                       "LLAVE_ARCHIVO_ESCRIBIR"]
                      + (["LLAVE_TIEMPO"]
                         if efimero or gpu_efimero
                         or gpu2_efimero
                         or gpu3_efimero
                         else []))
    p = P(declaraciones=decl)
    p.const(7, ARENA_FIRMA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    p.pon(MLEN, 0)
    p.n("READFILE", 1, 2).st(1, CFG).st(2, CFGLEN)
    _cfg_copia(p)
    p.pon(POS, 0)
    _cfg_salta_linea(p)
    _cfg_ruta(p, RUTA_COMP)
    _cfg_ruta(p, RUTA_LLAVE)
    _cfg_ruta(p, SAL_PQ)
    # Compuesto y llave privada por nombre confinado.
    _lee_archivo_firma(
        p, RUTA_COMP, BUF_REM_B,
        RECIBO_GPU if gpu else
        PROPUESTA_GPU3 if gpu3_efimero or gpu3_revoca else
        PROPUESTA_GPU2 if gpu2_efimero or gpu2_revoca else
        PROPUESTA2_GPU if gpu_efimero or gpu_revoca else
        MAX_PROPUESTA2_IAM if efimero or revoca else
        MAX_PROPUESTA_IAM if aprueba else
        MAX_RECIBO_IAM if iam else MAX_MANIFIESTO,
        MLEN, "comp")
    _buf_ptr(p, MSG, BUF_REM_B)
    if externa:
        # v82: solo un recibo VOIDEXT1 exacto de 64 B
        # se firma; cualquier otro largo o forma sale
        # 9 sin abrir la salida.
        p.ld(1, MLEN).const(7, RECIBO_EXT)
        p.n("CMP", 1, 7).salto("JNE", "invalido")
        _valida_recibo_ext(p, MSG)
    if iam:
        # v94: solo un recibo IAM VOID-IAC exacto se
        # firma; forma mala sale 9 sin abrir salida.
        _valida_recibo_iam(p, MSG, MLEN)
    if aprueba:
        # v96: solo una propuesta VOID-AIP exacta se
        # firma; forma mala sale 9 sin abrir salida.
        _valida_propuesta_iam(p, MSG, MLEN)
    if efimero:
        # v97: solo una propuesta VOID-AI2 exacta y
        # vigente (ahora monotonico dentro de la
        # ventana) se firma; vencida sale 9.
        _valida_propuesta2_iam(p, MSG, MLEN,
                               con_tiempo=True)
    if gpu:
        # v112: solo una propuesta VOID-GL1 exacta
        # se firma; forma mala sale 9 sin abrir salida.
        _valida_recibo_gpu(p, MSG, MLEN)
    if gpu_efimero:
        # v113: solo una propuesta VOID-GL2 exacta y
        # vigente (ahora monotonico dentro de la
        # ventana) se firma; vencida sale 9.
        _valida_propuesta_gpu2(p, MSG, MLEN,
                               con_tiempo=True)
    if gpu_revoca:
        # v113: valida la propuesta VOID-GL2 exacta
        # (sin exigir vigencia: revocar tarde no
        # dana) y arma el registro VOID-GLR de 72 B
        # en la arena; eso es lo que se firma y lo
        # que sale, no la propuesta entera.
        _valida_propuesta_gpu2(p, MSG, MLEN)
        p.pon(IAM_HASH, FNV_BASE).pon(I, 0)
        p.etiqueta("glr_fnv")
        p.ld(1, I).ld(2, MLEN).n("CMP", 1, 2)
        p.salto("JAE", "glr_fnv_fin")
        p.ld_byte_ptr(1, MSG, I)
        p.ld(2, IAM_HASH).n("XOR", 2, 1)
        p.const(7, FNV_PRIMO).n("MUL", 2, 7)
        p.st(2, IAM_HASH)
        p.inc(I).jmp("glr_fnv")
        p.etiqueta("glr_fnv_fin")
        for k, valor in enumerate((
                int.from_bytes(MAGIA_REVOCA_GPU,
                               "little"), 2)):
            p.const(1, valor)
            p.n("STORE64X", 1, voidc.pack_x(
                0, 6, 1, REVOCA_B + 8 * k))
        for k, slot in enumerate((
                IAM_NONCE_LO, IAM_NONCE_HI,
                IAM_EMITIDA, IAM_EXPIRA, IAM_TOKEN,
                IAM_HASH)):
            p.ld(1, slot)
            p.n("STORE64X", 1, voidc.pack_x(
                0, 6, 1, REVOCA_B + 16 + 8 * k))
        # FNV propio del registro (64 B previos).
        p.pon(T1, FNV_BASE).pon(I, 0)
        p.etiqueta("glr_fnv2")
        p.ld(1, I).const(7, 64).n("CMP", 1, 7)
        p.salto("JAE", "glr_fnv2_fin")
        p.ld_byte_arena(1, REVOCA_B, I)
        p.ld(2, T1).n("XOR", 2, 1)
        p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, T1)
        p.inc(I).jmp("glr_fnv2")
        p.etiqueta("glr_fnv2_fin")
        p.ld(1, T1)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, REVOCA_B + 64))
        _buf_ptr(p, MSG, REVOCA_B)
        p.pon(MLEN, REVOCA_GPU)
    if gpu2_efimero:
        # v115: solo una propuesta VOID-G2P exacta y
        # vigente (ahora monotonico dentro de la
        # ventana) se firma; vencida sale 9.
        _valida_propuesta_gpu2spec(p, MSG, MLEN,
                                   con_tiempo=True)
    if gpu2_revoca:
        # v115: valida la propuesta VOID-G2P exacta
        # (sin exigir vigencia) y arma el registro
        # VOID-G2R de 72 B en la arena; eso es lo que
        # se firma y lo que sale.
        _valida_propuesta_gpu2spec(p, MSG, MLEN)
        p.pon(IAM_HASH, FNV_BASE).pon(I, 0)
        p.etiqueta("g2r_fnv")
        p.ld(1, I).ld(2, MLEN).n("CMP", 1, 2)
        p.salto("JAE", "g2r_fnv_fin")
        p.ld_byte_ptr(1, MSG, I)
        p.ld(2, IAM_HASH).n("XOR", 2, 1)
        p.const(7, FNV_PRIMO).n("MUL", 2, 7)
        p.st(2, IAM_HASH)
        p.inc(I).jmp("g2r_fnv")
        p.etiqueta("g2r_fnv_fin")
        for k, valor in enumerate((
                int.from_bytes(MAGIA_REVOCA_GPU2,
                               "little"), 2)):
            p.const(1, valor)
            p.n("STORE64X", 1, voidc.pack_x(
                0, 6, 1, REVOCA_B + 8 * k))
        for k, slot in enumerate((
                IAM_NONCE_LO, IAM_NONCE_HI,
                IAM_EMITIDA, IAM_EXPIRA, IAM_TOKEN,
                IAM_HASH)):
            p.ld(1, slot)
            p.n("STORE64X", 1, voidc.pack_x(
                0, 6, 1, REVOCA_B + 16 + 8 * k))
        p.pon(T1, FNV_BASE).pon(I, 0)
        p.etiqueta("g2r_fnv2")
        p.ld(1, I).const(7, 64).n("CMP", 1, 7)
        p.salto("JAE", "g2r_fnv2_fin")
        p.ld_byte_arena(1, REVOCA_B, I)
        p.ld(2, T1).n("XOR", 2, 1)
        p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, T1)
        p.inc(I).jmp("g2r_fnv2")
        p.etiqueta("g2r_fnv2_fin")
        p.ld(1, T1)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, REVOCA_B + 64))
        _buf_ptr(p, MSG, REVOCA_B)
        p.pon(MLEN, REVOCA_GPU2)
    if gpu3_efimero:
        # Solo una propuesta VOID-G3P exacta y
        # vigente (ahora monotonico dentro de la
        # ventana) se firma; vencida sale 9.
        _valida_propuesta_gpu3spec(p, MSG, MLEN,
                                   con_tiempo=True)
    if gpu3_revoca:
        # Valida la propuesta VOID-G3P exacta
        # (sin exigir vigencia) y arma el registro
        # VOID-G3R de 72 B en la arena; eso es lo
        # que se firma y lo que sale.
        _valida_propuesta_gpu3spec(p, MSG, MLEN)
        p.pon(IAM_HASH, FNV_BASE).pon(I, 0)
        p.etiqueta("g3r_fnv")
        p.ld(1, I).ld(2, MLEN).n("CMP", 1, 2)
        p.salto("JAE", "g3r_fnv_fin")
        p.ld_byte_ptr(1, MSG, I)
        p.ld(2, IAM_HASH).n("XOR", 2, 1)
        p.const(7, FNV_PRIMO).n("MUL", 2, 7)
        p.st(2, IAM_HASH)
        p.inc(I).jmp("g3r_fnv")
        p.etiqueta("g3r_fnv_fin")
        for k, valor in enumerate((
                int.from_bytes(MAGIA_REVOCA_GPU3,
                               "little"), 3)):
            p.const(1, valor)
            p.n("STORE64X", 1, voidc.pack_x(
                0, 6, 1, REVOCA_B + 8 * k))
        for k, slot in enumerate((
                IAM_NONCE_LO, IAM_NONCE_HI,
                IAM_EMITIDA, IAM_EXPIRA, IAM_TOKEN,
                IAM_HASH)):
            p.ld(1, slot)
            p.n("STORE64X", 1, voidc.pack_x(
                0, 6, 1, REVOCA_B + 16 + 8 * k))
        p.pon(T1, FNV_BASE).pon(I, 0)
        p.etiqueta("g3r_fnv2")
        p.ld(1, I).const(7, 64).n("CMP", 1, 7)
        p.salto("JAE", "g3r_fnv2_fin")
        p.ld_byte_arena(1, REVOCA_B, I)
        p.ld(2, T1).n("XOR", 2, 1)
        p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, T1)
        p.inc(I).jmp("g3r_fnv2")
        p.etiqueta("g3r_fnv2_fin")
        p.ld(1, T1)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, REVOCA_B + 64))
        _buf_ptr(p, MSG, REVOCA_B)
        p.pon(MLEN, REVOCA_GPU3)
    if revoca:
        # v97: valida la propuesta VOID-AI2 exacta
        # (sin exigir vigencia: revocar tarde no
        # dana) y arma el registro VOID-AIR de 64 B
        # en la arena; eso es lo que se firma y lo
        # que sale, no la propuesta entera.
        _valida_propuesta2_iam(p, MSG, MLEN)
        p.pon(IAM_HASH, FNV_BASE).pon(I, 0)
        p.etiqueta("air_fnv")
        p.ld(1, I).ld(2, MLEN).n("CMP", 1, 2)
        p.salto("JAE", "air_fnv_fin")
        p.ld_byte_ptr(1, MSG, I)
        p.ld(2, IAM_HASH).n("XOR", 2, 1)
        p.const(7, FNV_PRIMO).n("MUL", 2, 7)
        p.st(2, IAM_HASH)
        p.inc(I).jmp("air_fnv")
        p.etiqueta("air_fnv_fin")
        for k, valor in enumerate((
                int.from_bytes(MAGIA_REVOCA_IAM,
                               "little"), 2)):
            p.const(1, valor)
            p.n("STORE64X", 1, voidc.pack_x(
                0, 6, 1, REVOCA_B + 8 * k))
        for k, slot in enumerate((
                IAM_NONCE_LO, IAM_NONCE_HI,
                IAM_EMITIDA, IAM_EXPIRA, IAM_TOKEN,
                IAM_HASH)):
            p.ld(1, slot)
            p.n("STORE64X", 1, voidc.pack_x(
                0, 6, 1, REVOCA_B + 16 + 8 * k))
        _buf_ptr(p, MSG, REVOCA_B)
        p.pon(MLEN, 64)
    _lee_archivo_firma(p, RUTA_LLAVE, LLAVE_B, 8192,
                       LLAVE_LEN, "llave")
    # SHA-256 del compuesto y bloque PKCS en EM_B.
    for i, b in enumerate(PREFIJO_SHA256):
        p.pon(I, i).const(1, b)
        p.st_byte_arena(1, DIGEST_B + 64, I)
    _sha256(p)
    p.pon(I, 0).etiqueta("firma_em")
    p.ld(1, I).const(7, BYTES_RSA).n("CMP", 1, 7)
    p.salto("JAE", "firma_em_fin")
    p.ld(1, I).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "firma_em_cero")
    p.ld(1, I).const(7, 1).n("CMP", 1, 7)
    p.salto("JEQ", "firma_em_uno")
    p.ld(1, I).const(7, 204).n("CMP", 1, 7)
    p.salto("JB", "firma_em_ff")
    p.salto("JEQ", "firma_em_cero")
    p.ld(1, I).const(7, 224).n("CMP", 1, 7)
    p.salto("JB", "firma_em_prefijo")
    p.ld(1, I).const(7, 224).n("SUB", 1, 7).st(1, J)
    p.ld_byte_arena(1, DIGEST_B, J).st(1, ESPERA)
    p.jmp("firma_em_guarda")
    p.etiqueta("firma_em_cero").pon(ESPERA, 0)
    p.jmp("firma_em_guarda")
    p.etiqueta("firma_em_uno").pon(ESPERA, 1)
    p.jmp("firma_em_guarda")
    p.etiqueta("firma_em_ff").pon(ESPERA, 255)
    p.jmp("firma_em_guarda")
    p.etiqueta("firma_em_prefijo")
    p.ld(1, I).const(7, 205).n("SUB", 1, 7).st(1, J)
    p.ld_byte_arena(1, DIGEST_B + 64, J).st(1, ESPERA)
    p.etiqueta("firma_em_guarda")
    p.ld(1, ESPERA).st_byte_arena(1, EM_B, I)
    p.inc(I).jmp("firma_em")
    p.etiqueta("firma_em_fin")
    _buf_ptr(p, SIGP, EM_B)
    _parsea_be(p, SIGP, ARR_SIG, "em")
    p.pon(I, MIEMBROS).const(1, 0).st_arr(1, ARR_SIG, I)
    _parsea_hex(p, ord("n"), ARR_N, "n")
    _parsea_hex(p, ord("d"), ARR_D, "d")
    # n impar de 2048 bits, d impar menor que n, EM < n.
    p.pon(ESPERA, 0).ld_arr(1, ARR_N, ESPERA)
    p.const(7, 1).n("AND", 1, 7)
    p.n("JZ", 1, p.lab("invalido"))
    p.pon(I, MIEMBROS - 1).ld_arr(1, ARR_N, I)
    p.const(7, 31).n("SHR", 1, 7)
    p.n("JZ", 1, p.lab("invalido"))
    p.pon(ESPERA, 0).ld_arr(1, ARR_D, ESPERA)
    p.const(7, 1).n("AND", 1, 7)
    p.n("JZ", 1, p.lab("invalido"))
    _cmp_llamada(p, ARR_D, ARR_N)
    p.ld(1, CMP_RES).const(7, -1).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    _cmp_llamada(p, ARR_SIG, ARR_N)
    p.ld(1, CMP_RES).const(7, -1).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    # EM^d mod n en forma Montgomery: RES = 1*R, base =
    # EM*R, y ventana fija de 6 bits sobre d (v41).
    _llama(p, "mont_prepara")
    p.pon(I, 0).etiqueta("firma_uno_cero")
    p.ld(1, I).const(7, MIEMBROS_ARR).n("CMP", 1, 7)
    p.salto("JAE", "firma_uno")
    p.const(1, 0).st_arr(1, ARR_MULA, I)
    p.inc(I).jmp("firma_uno_cero")
    p.etiqueta("firma_uno")
    p.pon(ESPERA, 0).const(1, 1).st_arr(1, ARR_MULA, ESPERA)
    _copia_llamada(p, ARR_OPER, ARR_MULB)
    _llama(p, "mulmont")
    _copia_llamada(p, ARR_ACC, ARR_RES)
    _mulmont_copia(p, ARR_SIG, ARR_OPER, ARR_SIG)
    # v175: cuadrado y multiplica siempre
    # con ventana fija de 4 bits y seleccion
    # constante de la tabla, sin indexar
    # por d ni saltar por ventana cero.
    _exp_mont_ventana_ct(p, TABLA_VENT, "firma")
    # Salir de Montgomery: OPER = 1, RES = mulmont(RES, 1).
    p.pon(I, 0).etiqueta("firma_sale_cero")
    p.ld(1, I).const(7, MIEMBROS_ARR).n("CMP", 1, 7)
    p.salto("JAE", "firma_sale_uno")
    p.const(1, 0).st_arr(1, ARR_OPER, I)
    p.inc(I).jmp("firma_sale_cero")
    p.etiqueta("firma_sale_uno")
    p.pon(ESPERA, 0).const(1, 1).st_arr(1, ARR_OPER, ESPERA)
    _mulmont_copia(p, ARR_RES, ARR_OPER, ARR_RES)
    _arr_a_be(p, ARR_RES, EM_B, "firma")
    _arr_a_be(p, ARR_N, N_B, "n")
    if externa or iam or aprueba or efimero or revoca \
            or gpu or gpu_efimero or gpu_revoca \
            or gpu2_efimero or gpu2_revoca \
            or gpu3_efimero or gpu3_revoca:
        # v82/v94/v96/v97 salida: recibo 64 B + firma 256 B, sin
        # modulo en el archivo (la publica va fijada en
        # el verificador). Solo tras firmar se abre.
        p.ld(4, SAL_PQ).archivo_abre_escribir(1, 4)
        _firma_error_si_neg(p, "ext_salida_abierta")
        p.etiqueta("ext_salida_abierta").st(1, FD_REM)
        _escribe_trozo(p, MSG, MLEN, "ext_rec")
        _buf_ptr(p, PTR_REM, EM_B).pon(ESPERADO, BYTES_RSA)
        _escribe_trozo(p, PTR_REM, ESPERADO, "ext_firma")
        p.ld(4, FD_REM).archivo_sincroniza(1, 4)
        _firma_error_si_neg(p, "ext_sync")
        p.etiqueta("ext_sync")
        p.ld(4, FD_REM).archivo_cierra(1, 4)
        _firma_error_si_neg(p, "ext_cerrado")
        p.etiqueta("ext_cerrado")
        p.const(1, 1).n("PRINT", 1)
        p.ld(1, MLEN).n("PRINT", 1)
        if iam or aprueba or efimero or revoca or gpu \
                or gpu_efimero or gpu_revoca \
                or gpu2_efimero or gpu2_revoca \
                or gpu3_efimero or gpu3_revoca:
            p.ld(1, MLEN).const(7, BYTES_RSA)
            p.n("ADD", 1, 7).n("PRINT", 1)
        else:
            p.const(1, FIRMADO_EXT).n("PRINT", 1)
        p.const(7, 0).n("EXIT", 7)
    else:
        # Cabecera VOIDFIR1 + largo u64 LE.
        for i, b in enumerate(MAGIA):
            p.pon(I, i).const(1, b).st_byte_arena(1, CAB_B, I)
        p.ld(1, MLEN)
        p.n("STORE64X", 1, voidc.pack_x(0, 6, 1, CAB_B + 8))
        # Solo tras firmar se abre la salida.
        p.ld(4, SAL_PQ).archivo_abre_escribir(1, 4)
        _firma_error_si_neg(p, "firma_salida_abierta")
        p.etiqueta("firma_salida_abierta").st(1, FD_REM)
        _buf_ptr(p, PTR_REM, CAB_B).pon(ESPERADO, 16)
        _escribe_trozo(p, PTR_REM, ESPERADO, "cab")
        _escribe_trozo(p, MSG, MLEN, "comp")
        _buf_ptr(p, PTR_REM, EM_B).pon(ESPERADO, BYTES_RSA)
        _escribe_trozo(p, PTR_REM, ESPERADO, "firma")
        _buf_ptr(p, PTR_REM, N_B).pon(ESPERADO, BYTES_RSA)
        _escribe_trozo(p, PTR_REM, ESPERADO, "n")
        p.ld(4, FD_REM).archivo_sincroniza(1, 4)
        _firma_error_si_neg(p, "firma_sync")
        p.etiqueta("firma_sync")
        p.ld(4, FD_REM).archivo_cierra(1, 4)
        _firma_error_si_neg(p, "firma_cerrado")
        p.etiqueta("firma_cerrado")
        p.const(1, 1).n("PRINT", 1)
        p.ld(1, MLEN).n("PRINT", 1)
        p.ld(1, MLEN).const(7, 16 + 2 * BYTES_RSA).n("ADD", 1, 7)
        p.n("PRINT", 1)
        p.const(7, 0).n("EXIT", 7)
    p.etiqueta("invalido").const(4, -22).jmp("firma_error")
    p.etiqueta("firma_error").n("PRINT", 4)
    p.const(7, 9).n("EXIT", 7)
    _subrutinas(p)
    return p



def construye_firmante_externa(llaves=None):
    # v82 eco/firma-externa: config VOID-FIRMA-EXTERNA1
    # / ruta-recibo / ruta-llave / ruta-salida. Llaves:
    # disco.leer (config), archivo.leer (recibo y clave
    # privada confinados al cwd), archivo.escribir
    # (salida). Sin red ni llave externa: firmar es
    # posterior al recibo, no autentica el par TCP.
    return construye_firmante(llaves, externa=True)


def construye_firmante_iam(llaves=None):
    # v94 eco/firma-iam: config VOID-FIRMA-IAM1 /
    # ruta-recibo / ruta-llave / ruta-salida. Recibo
    # iam-csv de hasta 100000 propuestas (4000040 B):
    # la tabla de ventana se mueve tras ese buffer
    # solo en este programa, sin tocar los demas.
    global TABLA_VENT, ARENA_FIRMA_TAM
    tabla_vieja, arena_vieja = TABLA_VENT, ARENA_FIRMA_TAM
    TABLA_VENT = BUF_REM_B + MAX_RECIBO_IAM + 4096
    ARENA_FIRMA_TAM = TABLA_VENT + 64 * PASO_VENT + 4096
    try:
        return construye_firmante(llaves, iam=True)
    finally:
        TABLA_VENT, ARENA_FIRMA_TAM = tabla_vieja, arena_vieja


def construye_aprueba_iam(llaves=None):
    # v96 eco/aprueba-iam: config VOID-APRUEBA-IAM1 /
    # ruta-propuesta / ruta-llave / ruta-salida.
    # Valida la propuesta VOID-AIP exacta y firma
    # SHA-256 RSA-2048 con la privada del aprobador
    # leida de archivo confinado al cwd (nunca en
    # grafo ni catalogo); salida propuesta + firma
    # 256 B solo tras firmar, forma mala exit 9 sin
    # tocar salida previa. La tabla de ventana se
    # mueve tras el buffer de propuesta maxima
    # (3200064 B) solo en este programa.
    global TABLA_VENT, ARENA_FIRMA_TAM
    tabla_vieja, arena_vieja = TABLA_VENT, ARENA_FIRMA_TAM
    TABLA_VENT = BUF_REM_B + MAX_PROPUESTA_IAM + 4096
    ARENA_FIRMA_TAM = TABLA_VENT + 64 * PASO_VENT + 4096
    try:
        return construye_firmante(llaves, aprueba=True)
    finally:
        TABLA_VENT, ARENA_FIRMA_TAM = tabla_vieja, arena_vieja


def construye_aprueba_efimero(llaves=None):
    # v97 eco/aprueba-efimero: config
    # VOID-APRUEBA-EFIMERO1 / ruta-propuesta /
    # ruta-llave / ruta-salida. Valida la propuesta
    # VOID-AI2 exacta y vigente con llave tiempo
    # (nonce no cero, ventana 300000 ms, ahora
    # monotonico dentro) y firma SHA-256 RSA-2048
    # con la privada del aprobador del cwd; salida
    # propuesta + firma 256 B solo tras firmar,
    # forma mala o vencida exit 9 sin tocar salida.
    global TABLA_VENT, ARENA_FIRMA_TAM
    tabla_vieja, arena_vieja = TABLA_VENT, ARENA_FIRMA_TAM
    TABLA_VENT = BUF_REM_B + MAX_PROPUESTA2_IAM + 4096
    ARENA_FIRMA_TAM = TABLA_VENT + 64 * PASO_VENT + 4096
    try:
        return construye_firmante(llaves, efimero=True)
    finally:
        TABLA_VENT, ARENA_FIRMA_TAM = tabla_vieja, arena_vieja


def construye_revoca_efimero(llaves=None):
    # v97 eco/revoca-efimero: config
    # VOID-REVOCA-EFIMERO1 / ruta-propuesta /
    # ruta-llave / ruta-salida. Valida la propuesta
    # VOID-AI2 exacta y firma el registro VOID-AIR
    # de 64 B ligado a nonce/ventana/token/huella
    # de la propuesta; salida registro + firma
    # 256 B = 320 B solo tras firmar, forma mala
    # exit 9 sin tocar salida previa. Sin llave
    # tiempo: revocar una vencida no dana.
    global TABLA_VENT, ARENA_FIRMA_TAM
    tabla_vieja, arena_vieja = TABLA_VENT, ARENA_FIRMA_TAM
    TABLA_VENT = BUF_REM_B + MAX_PROPUESTA2_IAM + 4096
    ARENA_FIRMA_TAM = TABLA_VENT + 64 * PASO_VENT + 4096
    try:
        return construye_firmante(llaves, revoca=True)
    finally:
        TABLA_VENT, ARENA_FIRMA_TAM = tabla_vieja, arena_vieja


def construye_aprueba_gpu(llaves=None):
    # v112 eco/aprueba-gpu: config VOID-APRUEBA-GPU1 /
    # ruta-propuesta / ruta-llave / ruta-salida.
    # Valida la propuesta VOID-GL1 exacta de 72 B y
    # firma SHA-256 RSA-2048 con la privada del
    # aprobador leida de archivo confinado al cwd
    # (nunca en grafo ni catalogo); salida propuesta
    # + firma 256 B = 328 B solo tras firmar, forma
    # mala exit 9 sin tocar salida previa.
    return construye_firmante(llaves, gpu=True)


def construye_aprueba_gpu_efimero(llaves=None):
    # v113 eco/aprueba-gpu-efimero: config
    # VOID-APRUEBA-GPU-EFIMERO1 / ruta-propuesta /
    # ruta-llave / ruta-salida. Valida la propuesta
    # VOID-GL2 exacta y vigente con llave tiempo
    # (nonce no cero, ventana 300000 ms, ahora
    # monotonico dentro) y firma SHA-256 RSA-2048
    # con la privada del aprobador del cwd; salida
    # propuesta 104 B + firma 256 B = 360 B solo
    # tras firmar, forma mala o vencida exit 9 sin
    # tocar salida previa.
    return construye_firmante(llaves, gpu_efimero=True)


def construye_revoca_gpu_efimero(llaves=None):
    # v113 eco/revoca-gpu-efimero: config
    # VOID-REVOCA-GPU-EFIMERO1 / ruta-propuesta /
    # ruta-llave / ruta-salida. Valida la propuesta
    # VOID-GL2 exacta y firma el registro VOID-GLR
    # de 72 B ligado a nonce/ventana/huella de la
    # spec y huella de la propuesta; salida
    # registro + firma 256 B = 328 B solo tras
    # firmar, forma mala exit 9 sin tocar salida
    # previa. Sin llave tiempo: revocar una
    # vencida no dana.
    return construye_firmante(llaves, gpu_revoca=True)


def construye_aprueba_gpu2_efimero(llaves=None):
    # v115 eco/aprueba-gpu2-efimero: config
    # VOID-APRUEBA-GPU2-EFIMERO1 / ruta-propuesta /
    # ruta-llave / ruta-salida. Valida la propuesta
    # VOID-G2P exacta y vigente con llave tiempo
    # (spec v2 op 5..11, grid exacto, nonce no
    # cero, ventana 300000 ms, ahora monotonico
    # dentro) y firma SHA-256 RSA-2048 con la
    # privada del aprobador del cwd; salida
    # propuesta 120 B + firma 256 B = 376 B solo
    # tras firmar, forma mala o vencida exit 9 sin
    # tocar salida previa.
    return construye_firmante(llaves, gpu2_efimero=True)


def construye_revoca_gpu2_efimero(llaves=None):
    # v115 eco/revoca-gpu2-efimero: config
    # VOID-REVOCA-GPU2-EFIMERO1 / ruta-propuesta /
    # ruta-llave / ruta-salida. Valida la propuesta
    # VOID-G2P exacta y firma el registro VOID-G2R
    # de 72 B ligado a nonce/ventana/huella de la
    # spec v2 y huella de la propuesta; salida
    # registro + firma 256 B = 328 B solo tras
    # firmar, forma mala exit 9 sin tocar salida
    # previa. Sin llave tiempo: revocar una
    # vencida no dana.
    return construye_firmante(llaves, gpu2_revoca=True)


def construye_aprueba_gpu3_efimero(llaves=None):
    # eco/aprueba-gpu3-efimero: config
    # VOID-APRUEBA-GPU3-EFIMERO1 / ruta-propuesta /
    # ruta-llave / ruta-salida. Valida la propuesta
    # VOID-G3P exacta y vigente con llave tiempo
    # (spec v3 op 12/13, bloque 256, a=0, grid de
    # tiles exacto, nonce no cero, ventana
    # 300000 ms, ahora monotonico dentro) y firma
    # SHA-256 RSA-2048 con la privada del
    # aprobador del cwd; salida propuesta 120 B +
    # firma 256 B = 376 B solo tras firmar, forma
    # mala o vencida exit 9 sin tocar salida
    # previa.
    return construye_firmante(llaves, gpu3_efimero=True)


def construye_revoca_gpu3_efimero(llaves=None):
    # eco/revoca-gpu3-efimero: config
    # VOID-REVOCA-GPU3-EFIMERO1 / ruta-propuesta /
    # ruta-llave / ruta-salida. Valida la propuesta
    # VOID-G3P exacta y firma el registro VOID-G3R
    # de 72 B ligado a nonce/ventana/huella de la
    # spec v3 y huella de la propuesta; salida
    # registro + firma 256 B = 328 B solo tras
    # firmar, forma mala exit 9 sin tocar salida
    # previa. Sin llave tiempo: revocar una
    # vencida no dana.
    return construye_firmante(llaves, gpu3_revoca=True)


def construye_verifica_externa(llaves=None, iam=False):
    # v82 eco/verifica-externa: lee argv[1] solo con
    # llave disco.leer, exige 320 B exactos (recibo
    # VOIDEXT1 64 B + firma 256 B), forma/FNV del
    # recibo, SHA-256 en signos y SIG^65537 mod n con
    # el modulo publico FIJADO en el grafo (32 trozos
    # u64 de clave-publica.txt al autorar): recibo o
    # firma alterados, otra llave y truncado rechazan.
    # Imprime 1 64 y sale 0 si calza; 0 <mlen> sale 1.
    decl = llaves or ["LLAVE_DISCO_LEER"]
    p = P(declaraciones=decl)
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    p.n("READFILE", 1, 2).st(1, BASE).st(2, TOTAL)
    p.pon(MLEN, 0)
    if iam:
        # v94: recibo VOID-IAC variable + firma 256 B.
        p.ld(1, TOTAL).const(7, 40 + BYTES_RSA)
        p.n("CMP", 1, 7).salto("JB", "invalido")
        p.ld(1, TOTAL).const(7, BYTES_RSA)
        p.n("SUB", 1, 7).st(1, MLEN)
    else:
        p.ld(1, TOTAL).const(7, FIRMADO_EXT)
        p.n("CMP", 1, 7).salto("JNE", "invalido")
        p.pon(MLEN, RECIBO_EXT)
    p.copia_slot(MSG, BASE)
    if iam:
        p.ld(1, BASE).ld(2, MLEN).n("ADD", 1, 2)
    else:
        p.ld(1, BASE).const(7, RECIBO_EXT).n("ADD", 1, 7)
    p.st(1, SIGP)
    if iam:
        _valida_recibo_iam(p, MSG, MLEN)
    else:
        _valida_recibo_ext(p, MSG)
    for i, b in enumerate(PREFIJO_SHA256):
        p.pon(I, i).const(1, b)
        p.st_byte_arena(1, DIGEST_B + 64, I)
    _sha256(p)
    # Modulo fijado: n big-endian a N_B en 32 trozos.
    n, e = lee_publica()
    assert e == EXPONENTE
    datos = n.to_bytes(BYTES_RSA, "big")
    for i in range(32):
        trozo = int.from_bytes(datos[i * 8:(i + 1) * 8],
                               "little")
        p.const(1, trozo)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 6, 1, N_B + i * 8))
    _buf_ptr(p, NP, N_B)
    _parsea_be(p, NP, ARR_N, "n")
    _parsea_be(p, SIGP, ARR_SIG, "sig")
    p.pon(ESPERA, 0)
    p.ld_arr(1, ARR_N, ESPERA)
    p.const(7, 1).n("AND", 1, 7)
    p.n("JZ", 1, p.lab("invalido"))
    p.pon(I, MIEMBROS - 1)
    p.ld_arr(1, ARR_N, I)
    p.const(7, 31).n("SHR", 1, 7)
    p.n("JZ", 1, p.lab("invalido"))
    _cmp_llamada(p, ARR_SIG, ARR_N)
    p.ld(1, CMP_RES).const(7, -1).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    _modoexp_e_y_compara(p)
    p.etiqueta("valido")
    p.const(1, 1).n("PRINT", 1)
    p.ld(1, MLEN).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("invalido")
    p.const(1, 0).n("PRINT", 1)
    p.ld(1, MLEN).n("PRINT", 1)
    p.const(7, 1).n("EXIT", 7)
    _subrutinas(p)
    return p


def construye_verifica_iam(llaves=None):
    # v94 eco/verifica-iam: argv[1] con disco.leer,
    # recibo VOID-IAC exacto + firma 256 B, clave
    # publica fijada en el grafo. Imprime 1 <recibo>
    # y sale 0; 0 <recibo> sale 1 si no calza.
    return construye_verifica_externa(llaves, iam=True)

if __name__ == "__main__":
    paquete = firma_manifiesto()
    prog = construye()
    with open(os.path.join(ECO, "firma.signos"), "w",
              encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"firma.signos: {len(prog.nodes) + 1} nodos")
    print(f"manifiesto.firmado: {len(paquete)} B, "
          f"oraculo {verifica_python(paquete)}")
