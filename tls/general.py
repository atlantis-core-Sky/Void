#!/usr/bin/env python3
# void v159: negociacion TLS 1.3 general
# verificable (RFC 8446 4.1 y 4.2, RFC 6066
# SNI, RFC 7301 ALPN, RFC 8701 GREASE).
# Solo biblioteca estandar, fail-closed,
# sin red propia y sin emojis: parsea y
# valida ClientHello, ServerHello,
# HelloRetryRequest (HRR) y, si se da, el
# EncryptedExtensions ya descifrado, desde
# bytes de un registro handshake unico,
# handshake crudo o hex. Valida el perfil
# declarado de abajo y la consistencia
# cliente-servidor: version, suite elegida
# ofrecida, grupo elegido ofrecido y con
# key_share en el segundo ClientHello si
# hubo HRR, ALPN elegido ofrecido, cookie
# de HRR repetida byte a byte y eco de
# legacy_session_id. Todo descalce sale 9
# con un JSON, nunca un ok parcial.
#
# Perfil declarado (politica por defecto,
# estricta): suites TLS_AES_128_GCM_SHA256
# (1301), TLS_AES_256_GCM_SHA384 (1302) y
# TLS_CHACHA20_POLY1305_SHA256 (1303);
# grupos x25519 (001d), secp256r1 (0017) y
# secp384r1 (0018); firmas
# ecdsa_secp256r1_sha256 (0403),
# rsa_pss_rsae_sha256 (0804) y ed25519
# (0807). En estricta, ofrecer otra suite,
# grupo, key_share o firma fuera del
# perfil sale 9. Con permite_extras se
# acepta ofrecer extras (un cliente real
# ofrece TLS 1.2, x448, mas firmas) pero
# exige al menos uno del perfil en cada
# lista y lo elegido sigue siendo del
# perfil. GREASE (RFC 8701) siempre se
# ignora y se reporta, nunca cuenta como
# ofrecido. supported_versions del cliente
# debe traer 0304; 0303 se tolera ofrecido
# pero negociar menos que TLS 1.3 sale 9.
#
# Extensiones: duplicadas salen 9 siempre
# (lector de tls/stapling.py). Una
# extension conocida en el mensaje que no
# le toca (ALPN o cookie en ServerHello,
# supported_groups en ServerHello,
# pre_shared_key en HRR y demas) sale 9
# siempre: en TLS no hay bit critico, la
# colocacion y el conocimiento mandan.
# Una extension desconocida sale 9 en
# estricta; con permite_desconocidas se
# reporta en desconocidas/advertencias y
# no se interpreta, declarado: quien la
# permite acepta no saber que significa.
# Las criticas del perfil (supported_
# versions 43, key_share 51, cookie 44,
# psk_key_exchange_modes 45,
# pre_shared_key 41, early_data 42) se
# parsean estrictas siempre, sin excepcion
# por politica. status_request(5) y
# status_request_v2(17) en el ClientHello
# se validan con tls/stapling.py y
# tls/status_v2.py; ambos a la vez sale 9.
#
# HRR: random magico exacto, extension
# supported_versions 0304, key_share solo
# con el grupo elegido (sin clave) y/o
# cookie opaca; sin ninguna de las dos
# sale 9. El grupo elegido debe estar en
# supported_groups del primer ClientHello
# y no haber traido ya key_share ahi (si
# lo traia, pedirlo de nuevo sale 9 en
# este perfil). El segundo ClientHello
# repite la cookie byte a byte, trae
# key_share del grupo elegido y conserva
# suites, versiones, grupos, firmas, SNI,
# ALPN y modos PSK del primero. Un solo
# HRR: el servidor final no puede ser
# otro HRR.
#
# Limites honestos: valida negociacion en
# claro (ClientHello/ServerHello/HRR) y
# un EncryptedExtensions que el llamante
# ya descifro; no descifra el cable, no
# deriva claves, no verifica
# Certificate/CertificateVerify/Finished,
# no hace el handshake TLS general en
# signos ni en Python y no cierra C13.
# ALPN y SNI del servidor viven en
# EncryptedExtensions (RFC 8446 4.3.1), no
# en ServerHello: sin ese mensaje o sin
# alpn_elegido explicito no se afirma que
# ALPN se negocio. Fragmentacion entre
# registros y varios mensajes en un
# registro salen 9, declarado. Los
# constructores sinteticos usan random y
# claves fijos de prueba (puntos
# generadores EC): sirven pa' medir el
# validador sin OpenSSL, jamas pa' un
# handshake real. El punto EC se verifica
# en la curva y x25519 de orden chico sale 9
# (lista canonica enmascarando el bit alto,
# que X25519 ignora); no se hace el
# intercambio. Sin emojis.
#
# API importable (pa' confianza/valida.py):
#   parse_client_hello(datos, **politica)
#   parse_server_hello(datos, **politica)
#   parse_encrypted_extensions(datos, ...)
#   valida_negociacion(ch, sh, ee=None,
#                      alpn_elegido=None, ...)
#   valida_hrr(ch1, hrr, ch2=None, sh=None,
#              ee=None, alpn_elegido=None)
#   construye_client_hello(...) /
#   construye_server_hello(...) /
#   construye_hello_retry_request(...) /
#   construye_encrypted_extensions(...)
#   corre_casos_sinteticos() -> dict con
#     casos positivos y vetos, sin OpenSSL
#   politica = permite_desconocidas=False,
#     permite_extras=False, exige_sni=False,
#     exige_alpn=False, sni_esperado=None
#   Todo veto levanta Falla; los dicts
#   devueltos son JSON-ables.
#
# Uso:
#   python3 tls/general.py politica
#   python3 tls/general.py sinteticos
#   python3 tls/general.py client-hello
#     [--salida ch.bin] [--sni NOMBRE]
#     [--alpn h2,http/1.1] [--grupo x25519]
#   python3 tls/general.py server-hello
#     [--salida sh.bin] [--hrr]
#     [--suite TLS_AES_128_GCM_SHA256]
#     [--grupo secp256r1] [--cookie-hex HEX]
#   python3 tls/general.py valida-cliente
#     (--hex HEX | --archivo ch.bin)
#     [--archivo-es-hex] [--exige-sni]
#     [--sni-esperado NOMBRE] [--exige-alpn]
#     [--permite-desconocidas]
#     [--permite-extras]
#   python3 tls/general.py valida-servidor
#     (--hex HEX | --archivo sh.bin)
#     [--espera-hrr | --prohibe-hrr] [...]
#   python3 tls/general.py valida-negociacion
#     --cliente-hex HEX --servidor-hex HEX
#     [--ee-hex HEX | --alpn-elegido h2] [...]
#     (o --cliente-archivo/--servidor-archivo/
#      --ee-archivo, con --*-archivo-es-hex)
#   python3 tls/general.py valida-hrr
#     --cliente1-hex HEX --hrr-hex HEX
#     [--cliente2-hex HEX]
#     [--servidor-hex HEX] [--ee-hex HEX]
# Salida: un JSON. Exit 0 si calza, 9 si
# algo no calza, 2 de uso.
import hashlib, json, os, sys

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
import stapling
import status_v2

Falla = stapling.Falla
exige = stapling.exige
Lector = stapling.Lector
extensiones_tls = stapling.extensiones_tls

TLS13 = 0x0304
SUITES = {0x1301: "TLS_AES_128_GCM_SHA256",
          0x1302: "TLS_AES_256_GCM_SHA384",
          0x1303: "TLS_CHACHA20_POLY1305_SHA256"}
GRUPOS = {0x001D: "x25519",
          0x0017: "secp256r1",
          0x0018: "secp384r1"}
FIRMAS = {0x0403: "ecdsa_secp256r1_sha256",
          0x0804: "rsa_pss_rsae_sha256",
          0x0807: "ed25519"}
EXT_NOMBRES = {
    0: "server_name", 1: "max_fragment_length",
    5: "status_request", 10: "supported_groups",
    11: "ec_point_formats",
    13: "signature_algorithms",
    14: "use_srtp", 15: "heartbeat",
    16: "application_layer_protocol_negotiation",
    17: "status_request_v2",
    18: "signed_certificate_timestamp",
    19: "client_certificate_type",
    20: "server_certificate_type",
    21: "padding", 22: "encrypt_then_mac",
    23: "extended_master_secret",
    27: "compress_certificate",
    28: "record_size_limit",
    34: "delegated_credential",
    35: "session_ticket", 41: "pre_shared_key",
    42: "early_data", 43: "supported_versions",
    44: "cookie", 45: "psk_key_exchange_modes",
    46: "certificate_authorities",
    47: "oid_filters", 48: "post_handshake_auth",
    49: "signature_algorithms_cert",
    51: "key_share",
    65281: "renegotiation_info"}
# Colocacion por mensaje (RFC 8446 4.2 y
# 4.3.1). Lo conocido fuera de su mensaje
# veta siempre; lo desconocido depende de
# la politica.
EXT_CLIENTE = {0, 1, 5, 10, 11, 13, 14, 15, 16,
               17, 18, 19, 20, 21, 22, 23, 27,
               28, 34, 35, 41, 42, 43, 44, 45,
               46, 47, 48, 49, 51, 65281}
EXT_SERVIDOR = {43, 51, 41}
EXT_HRR = {43, 51, 44}
EXT_EE = {0, 1, 10, 14, 15, 16, 19, 20, 27, 28,
          42}
EXT_CRITICAS = {41, 42, 43, 44, 45, 51}
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891"
    "c2a211167abb8c5e079e09e2c8a8339c")
# Centinela de degradacion RFC 8446 4.1.3:
# random termina en DOWNGRD\x01 (TLS 1.2)
# o DOWNGRD\x00 (TLS 1.1 o menos).
CENTINELAS = (bytes.fromhex("444f574e47524401"),
              bytes.fromhex("444f574e47524400"))
# Curvas del perfil: (p, b, largo de
# coordenada); a = p - 3 en ambas.
CURVAS = {
    0x0017: (2**256 - 2**224 + 2**192
             + 2**96 - 1,
             int("5ac635d8aa3a93e7b3ebbd55"
                 "769886bc651d06b0cc53b0f6"
                 "3bce3c3e27d2604b", 16),
             32),
    0x0018: (2**384 - 2**128 - 2**96
             + 2**32 - 1,
             int("b3312fa7e23ee7e4988e056b"
                 "e3f82d19181d9c6efe814112"
                 "0314088f5013875ac656398d"
                 "8a2ed19d2a85c8edd3ec2aef",
                 16),
             48)}


def _es_grease(valor):
    return (valor & 0x0F0F) == 0x0A0A \
        and (valor >> 8) == (valor & 0xFF)


def _hex16(valor):
    return f"{valor:04x}"


def _lista_u16(datos, que, minimo=2):
    lector = Lector(datos, que)
    crudo = lector.vector(2, que, minimo=minimo)
    lector.fin()
    exige(len(crudo) % 2 == 0, f"{que} impar")
    valores = [int.from_bytes(crudo[i:i + 2],
                              "big")
               for i in range(0, len(crudo), 2)]
    vistos = set()
    for v in valores:
        exige(v not in vistos,
              f"{que}: valor duplicado "
              f"{_hex16(v)}")
        vistos.add(v)
    return valores


def _perfil(valores, permitidos, que,
            permite_extras, nombres):
    # Devuelve (del_perfil, extras, grease).
    del_perfil, extras, grease = [], [], []
    for v in valores:
        if _es_grease(v):
            grease.append(v)
        elif v in permitidos:
            del_perfil.append(v)
        else:
            extras.append(v)
    exige(del_perfil,
          f"{que}: ninguno del perfil "
          f"({', '.join(nombres.values())})")
    if extras and not permite_extras:
        exige(False,
              f"{que}: fuera del perfil "
              + ", ".join(_hex16(v)
                          for v in extras)
              + " (politica estricta; "
              "--permite-extras lo declara)")
    return del_perfil, extras, grease


def _nombres(valores, nombres):
    return [{"numero": _hex16(v),
             "nombre": nombres.get(v)}
            for v in valores]


def _extensiones(datos, que, permitidas,
                 permite_desconocidas):
    ext, orden = extensiones_tls(datos, que)
    desconocidas, grease = [], []
    for tipo in orden:
        if _es_grease(tipo):
            grease.append(tipo)
        elif tipo in EXT_NOMBRES:
            exige(tipo in permitidas,
                  f"{que}: extension "
                  f"{EXT_NOMBRES[tipo]}({tipo}) "
                  "en el mensaje que no le toca")
        else:
            desconocidas.append(tipo)
    if desconocidas and not permite_desconocidas:
        exige(False,
              f"{que}: extension desconocida "
              + ", ".join(str(t)
                          for t in desconocidas)
              + " (politica estricta; "
              "--permite-desconocidas lo "
              "declara y no se interpreta)")
    info = [{"tipo": t,
             "nombre": EXT_NOMBRES.get(t)}
            for t in orden]
    return ext, orden, info, desconocidas, grease


def _cuerpo_handshake(datos, tipo_esperado, que):
    exige(isinstance(datos, (bytes, bytearray)),
          f"{que}: se esperaban bytes")
    handshake = stapling._handshake_de(
        bytes(datos), que)
    lector = Lector(handshake, que)
    tipo = lector.u8("handshake type")
    exige(tipo == tipo_esperado,
          f"{que}: handshake type {tipo}, no "
          f"{tipo_esperado}")
    largo = lector.u24("handshake largo")
    cuerpo = lector.lee(largo, que + " body")
    lector.fin()
    return cuerpo


def desde_hex(texto):
    exige(isinstance(texto, str),
          "hex: se esperaba texto")
    limpio = "".join(texto.split())
    if limpio[:2].lower() == "0x":
        limpio = limpio[2:]
    exige(limpio and len(limpio) % 2 == 0,
          "hex vacio o impar")
    try:
        return bytes.fromhex(limpio)
    except ValueError:
        raise Falla("hex invalido")


# Coordenadas u x25519 de orden chico
# (RFC 7748 / lista libsodium), con el bit
# alto enmascarado porque X25519 lo ignora
# al decodificar: sin mascara, la variante
# con bit 255 puesto pasaba como otra clave.
X25519_ORDEN_CHICO = {
    bytes.fromhex(h) for h in (
        "00" * 32,
        "01" + "00" * 31,
        "e0eb7a7c3b41b8ae1656e3faf19fc46a"
        "da98c0d1d38a3d2c2f2c2c2c2c2c2c2c",
        "5f9c95bca3508c24b1d0b1559c83ef5b"
        "04445cc4581c8e86d8224eddd09f1157",
        "ec" + "ff" * 30 + "7f",
        "ed" + "ff" * 30 + "7f",
        "ee" + "ff" * 30 + "7f",
    )}


def _valida_clave(grupo, clave, que,
                  permite_extras):
    if grupo == 0x001D:
        exige(len(clave) == 32,
              f"{que}: key_share x25519 de "
              f"{len(clave)} B, no 32")
        enmascarada = clave[:31] + bytes(
            [clave[31] & 0x7F])
        exige(enmascarada
              not in X25519_ORDEN_CHICO,
              f"{que}: key_share x25519 de "
              "orden chico")
        return
    if grupo in CURVAS:
        p, b, n = CURVAS[grupo]
        exige(len(clave) == 2 * n + 1
              and clave[0] == 4,
              f"{que}: key_share "
              f"{GRUPOS[grupo]} no es punto "
              f"sin comprimir de {2 * n + 1} B")
        x = int.from_bytes(clave[1:1 + n], "big")
        y = int.from_bytes(clave[1 + n:], "big")
        exige(x < p and y < p,
              f"{que}: coordenada EC fuera "
              "del campo")
        exige((y * y - (x * x * x
                        + (p - 3) * x + b)) % p
              == 0,
              f"{que}: punto "
              f"{GRUPOS[grupo]} fuera de la "
              "curva")
        return
    exige(permite_extras,
          f"{que}: key_share de grupo fuera "
          f"del perfil {_hex16(grupo)}")
    exige(1 <= len(clave) <= 8192,
          f"{que}: key_share extra de largo "
          "absurdo")


def _parse_sni(datos, que):
    lector = Lector(datos, que)
    lista = lector.vector(2, "ServerNameList",
                          minimo=1)
    lector.fin()
    nombres = Lector(lista, "ServerNameList")
    sni = None
    while nombres.resto():
        tipo = nombres.u8("name_type")
        nombre = nombres.vector(2, "host_name",
                                minimo=1)
        exige(tipo == 0,
              f"{que}: name_type {tipo} no es "
              "host_name(0)")
        exige(sni is None,
              f"{que}: host_name duplicado")
        try:
            sni = nombre.decode("ascii", "strict")
        except UnicodeDecodeError:
            raise Falla(f"{que}: SNI no ASCII")
    nombres.fin()
    exige(sni and len(sni) <= 253
          and not sni.endswith("."),
          f"{que}: SNI de largo invalido")
    partes = sni.split(".")
    exige(all(1 <= len(p) <= 63 for p in partes),
          f"{que}: etiqueta SNI vacia o enorme")
    exige(all(all(c.isascii()
                  and (c.isalnum() or c == "-")
                  for c in p)
              and not p.startswith("-")
              and not p.endswith("-")
              for p in partes),
          f"{que}: SNI no es nombre DNS LDH: "
          f"{sni}")
    exige(not all(p.isdigit() for p in partes),
          f"{que}: SNI es IP literal, no "
          f"nombre: {sni}")
    return sni.lower()


def _parse_alpn(datos, que, servidor=False):
    lector = Lector(datos, que)
    lista = lector.vector(2, "ProtocolNameList",
                          minimo=2)
    lector.fin()
    sub = Lector(lista, "ProtocolNameList")
    protocolos = []
    while sub.resto():
        nombre = sub.vector(1, "ProtocolName",
                            minimo=1)
        exige(all(0x21 <= c <= 0x7E and c != 0x2C
                  for c in nombre),
              f"{que}: ALPN no visible ASCII "
              "o con coma")
        texto = nombre.decode("ascii")
        exige(texto not in protocolos,
              f"{que}: ALPN duplicado {texto}")
        protocolos.append(texto)
    sub.fin()
    exige(protocolos, f"{que}: ALPN vacio")
    if servidor:
        exige(len(protocolos) == 1,
              f"{que}: el servidor elige un "
              f"solo ALPN, no {len(protocolos)}")
    return protocolos


def _parse_psk_cliente(datos):
    lector = Lector(datos, "pre_shared_key")
    identidades_datos = lector.vector(
        2, "identities", minimo=1)
    binders_datos = lector.vector(
        2, "binders", minimo=1)
    lector.fin()
    sub = Lector(identidades_datos, "identities")
    identidades = []
    while sub.resto():
        identidad = sub.vector(2, "identity",
                               minimo=1)
        edad = sub.lee(4, "obfuscated_ticket_age")
        identidades.append({
            "identidad_bytes": len(identidad),
            "identidad_sha256":
                hashlib.sha256(
                    identidad).hexdigest(),
            "obfuscated_ticket_age":
                int.from_bytes(edad, "big")})
    sub.fin()
    sub = Lector(binders_datos, "binders")
    binders = []
    while sub.resto():
        binder = sub.vector(1, "binder",
                            minimo=32)
        exige(len(binder) <= 64,
              "binder PSK mayor de 64 B")
        binders.append(len(binder))
    sub.fin()
    exige(len(binders) == len(identidades),
          "pre_shared_key: binders e "
          "identidades no calzan en numero")
    return {"identidades": identidades,
            "binders_bytes": binders}


# --- ClientHello ---
def parse_client_hello(datos,
                       permite_desconocidas=False,
                       permite_extras=False,
                       exige_sni=False,
                       exige_alpn=False,
                       sni_esperado=None,
                       es_reintento=False):
    cuerpo = _cuerpo_handshake(datos, 1,
                               "ClientHello")
    ch = Lector(cuerpo, "ClientHello")
    exige(ch.lee(2, "legacy_version")
          == b"\x03\x03",
          "ClientHello legacy_version no es "
          "0303")
    random = ch.lee(32, "random")
    sesion = ch.vector(1, "legacy_session_id")
    exige(len(sesion) <= 32,
          "legacy_session_id mayor de 32 B")
    suites_crudo = ch.vector(2, "cipher_suites",
                             minimo=2)
    exige(len(suites_crudo) % 2 == 0,
          "cipher_suites impar")
    suites = [int.from_bytes(
        suites_crudo[i:i + 2], "big")
        for i in range(0, len(suites_crudo), 2)]
    exige(len(set(suites)) == len(suites),
          "cipher_suites duplicada")
    suites_ok, suites_extra, suites_grease = \
        _perfil(suites, SUITES, "cipher_suites",
                permite_extras, SUITES)
    compresion = ch.vector(
        1, "legacy_compression_methods",
        minimo=1)
    exige(compresion == b"\x00",
          "legacy_compression_methods no es "
          "solo null(0) en TLS 1.3")
    ext_datos = ch.vector(2, "extensions",
                          minimo=1)
    ch.fin()
    ext, orden, info, desconocidas, grease = \
        _extensiones(ext_datos, "ClientHello",
                     EXT_CLIENTE,
                     permite_desconocidas)
    for requerida in (43, 10, 13, 51):
        exige(requerida in ext,
              "ClientHello sin "
              + EXT_NOMBRES[requerida]
              + f"({requerida}): no negocia "
              "el perfil TLS 1.3")
    # supported_versions
    sv = Lector(ext[43], "supported_versions")
    versiones_crudo = sv.vector(1, "versiones",
                                minimo=2)
    sv.fin()
    exige(len(versiones_crudo) % 2 == 0,
          "supported_versions impar")
    versiones = [int.from_bytes(
        versiones_crudo[i:i + 2], "big")
        for i in range(0, len(versiones_crudo),
                       2)]
    exige(len(set(versiones)) == len(versiones),
          "supported_versions duplicada")
    versiones_reales = [v for v in versiones
                        if not _es_grease(v)]
    exige(TLS13 in versiones_reales,
          "supported_versions sin TLS 1.3 "
          "(0304)")
    for v in versiones_reales:
        exige(v in (TLS13, 0x0303),
              "supported_versions ofrece "
              + _hex16(v)
              + ": fuera del perfil (solo "
              "0304 y 0303 ofrecido)")
    # supported_groups y key_share
    grupos = _lista_u16(ext[10],
                        "supported_groups")
    grupos_ok, grupos_extra, grupos_grease = \
        _perfil(grupos, GRUPOS,
                "supported_groups",
                permite_extras, GRUPOS)
    ks = Lector(ext[51], "key_share")
    shares_crudo = ks.vector(2, "client_shares",
                             minimo=1)
    ks.fin()
    sub = Lector(shares_crudo, "client_shares")
    shares = []
    while sub.resto():
        grupo = sub.u16("key_share grupo")
        clave = sub.vector(2, "key_exchange",
                           minimo=1)
        exige(grupo not in
              [s["grupo_numero"] for s in shares],
              "key_share duplicado pa' "
              + _hex16(grupo))
        exige(_es_grease(grupo)
              or grupo in grupos,
              "key_share de grupo no ofrecido "
              "en supported_groups: "
              + _hex16(grupo))
        if not _es_grease(grupo):
            _valida_clave(grupo, clave,
                          "ClientHello",
                          permite_extras)
        shares.append({
            "grupo": _hex16(grupo),
            "grupo_numero": grupo,
            "nombre": GRUPOS.get(grupo),
            "clave_bytes": len(clave),
            "grease": _es_grease(grupo)})
    sub.fin()
    exige(any(s["grupo_numero"] in GRUPOS
              for s in shares),
          "key_share sin ningun grupo del "
          "perfil")
    # signature_algorithms (+ _cert)
    firmas = _lista_u16(ext[13],
                        "signature_algorithms")
    firmas_ok, firmas_extra, firmas_grease = \
        _perfil(firmas, FIRMAS,
                "signature_algorithms",
                permite_extras, FIRMAS)
    firmas_cert = None
    if 49 in ext:
        firmas_cert = _lista_u16(
            ext[49], "signature_algorithms_cert")
        _perfil(firmas_cert, FIRMAS,
                "signature_algorithms_cert",
                permite_extras, FIRMAS)
    # SNI / ALPN
    sni = _parse_sni(ext[0], "server_name") \
        if 0 in ext else None
    if exige_sni:
        exige(sni, "se exigio SNI y el "
                   "ClientHello no trae")
    if sni_esperado is not None:
        exige(sni == sni_esperado.lower(),
              f"SNI {sni} no es el esperado "
              f"{sni_esperado}")
    alpn = _parse_alpn(ext[16], "ALPN") \
        if 16 in ext else []
    if exige_alpn:
        exige(alpn, "se exigio ALPN y el "
                    "ClientHello no trae")
    # PSK: modos, identidades, early_data
    modos = None
    if 45 in ext:
        lector = Lector(ext[45],
                        "psk_key_exchange_modes")
        crudo = lector.vector(1, "modos",
                              minimo=1)
        lector.fin()
        modos = list(crudo)
        exige(len(set(modos)) == len(modos),
              "psk_key_exchange_modes "
              "duplicado")
        for m in modos:
            exige(m in (0, 1),
                  "psk_key_exchange_mode "
                  f"desconocido: {m}")
    psk = None
    if 41 in ext:
        exige(orden[-1] == 41,
              "pre_shared_key no es la ultima "
              "extension del ClientHello")
        exige(modos is not None,
              "pre_shared_key sin "
              "psk_key_exchange_modes")
        psk = _parse_psk_cliente(ext[41])
    if 42 in ext:
        exige(ext[42] == b"",
              "early_data del ClientHello no "
              "viene vacia")
        exige(psk is not None,
              "early_data sin pre_shared_key")
    cookie = None
    if 44 in ext:
        exige(es_reintento,
              "cookie en el ClientHello inicial: "
              "solo vale en el segundo tras HRR")
        lector = Lector(ext[44], "cookie")
        cookie = lector.vector(2, "cookie",
                               minimo=1)
        lector.fin()
    # Resto de conocidas: forma estricta
    # donde el perfil la conoce.
    if 1 in ext:
        exige(len(ext[1]) == 1
              and 1 <= ext[1][0] <= 4,
              "max_fragment_length invalida")
    if 11 in ext:
        lector = Lector(ext[11],
                        "ec_point_formats")
        formatos = lector.vector(1, "formatos",
                                 minimo=1)
        lector.fin()
        exige(0 in formatos
              and all(f in (0, 1, 2)
                      for f in formatos),
              "ec_point_formats sin "
              "uncompressed(0) o con formato "
              "desconocido")
    if 5 in ext and 17 in ext:
        exige(False, "status_request(5) y "
                     "status_request_v2(17) a "
                     "la vez en el ClientHello")
    if 5 in ext:
        stapling.valida_extension_cliente(ext[5])
    if 17 in ext:
        status_v2.valida_extension_cliente(
            ext[17])
    if 18 in ext:
        exige(ext[18] == b"",
              "signed_certificate_timestamp "
              "del cliente no viene vacia")
    if 21 in ext:
        exige(all(c == 0 for c in ext[21]),
              "padding no viene en ceros")
    if 27 in ext:
        algoritmos = _lista_u16(
            ext[27], "compress_certificate")
        exige(all(a in (1, 2, 3)
                  for a in algoritmos),
              "compress_certificate con "
              "algoritmo desconocido")
    if 28 in ext:
        exige(len(ext[28]) == 2
              and 64 <= int.from_bytes(
                  ext[28], "big") <= 16385,
              "record_size_limit fuera de "
              "64..16385")
    if 46 in ext:
        lector = Lector(ext[46],
                        "certificate_authorities")
        lista = lector.vector(2, "authorities",
                              minimo=1)
        lector.fin()
        sub = Lector(lista, "authorities")
        while sub.resto():
            sub.vector(2, "distinguished_name",
                       minimo=1)
        sub.fin()
    if 48 in ext:
        exige(ext[48] == b"",
              "post_handshake_auth no viene "
              "vacia")
    for tipo in (22, 23):
        if tipo in ext:
            exige(ext[tipo] == b"",
                  EXT_NOMBRES[tipo]
                  + " no viene vacia")
    if 34 in ext:
        delegadas = _lista_u16(
            ext[34], "delegated_credential")
        _perfil(delegadas, FIRMAS,
                "delegated_credential",
                permite_extras, FIRMAS)
    if 65281 in ext:
        lector = Lector(ext[65281],
                        "renegotiation_info")
        previo = lector.vector(
            1, "renegotiated_connection")
        lector.fin()
        exige(previo == b"",
              "renegotiation_info no vacia en "
              "el ClientHello inicial")
    if 14 in ext:
        lector = Lector(ext[14], "use_srtp")
        perfiles = lector.vector(
            2, "SRTPProtectionProfiles", minimo=2)
        lector.vector(1, "srtp_mki")
        lector.fin()
        exige(len(perfiles) % 2 == 0,
              "use_srtp con perfiles impares")
    if 15 in ext:
        exige(len(ext[15]) == 1
              and ext[15][0] in (1, 2),
              "heartbeat invalida")
    for tipo in (19, 20):
        if tipo in ext:
            lector = Lector(
                ext[tipo], EXT_NOMBRES[tipo])
            tipos = lector.vector(
                1, "certificate_types", minimo=1)
            lector.fin()
            exige(all(t in (0, 1, 2) for t in tipos)
                  and len(set(tipos)) == len(tipos),
                  EXT_NOMBRES[tipo]
                  + " con tipo desconocido o "
                  "duplicado")
    if 47 in ext:
        lector = Lector(ext[47], "oid_filters")
        lista = lector.vector(2, "oid_filters",
                              minimo=1)
        lector.fin()
        sub = Lector(lista, "oid_filters")
        while sub.resto():
            oid = sub.vector(1, "oid_filter oid",
                             minimo=1)
            sub.vector(2, "oid_filter values")
            exige(not oid[-1] & 0x80
                  and all(b != 0x80 for b in oid),
                  "oid_filters con OID mal formado")
        sub.fin()
    advertencias = []
    if desconocidas:
        advertencias.append(
            "extensiones desconocidas no "
            "interpretadas: "
            + ", ".join(str(t)
                        for t in desconocidas))
    return {
        "ok": True, "tipo": "client_hello",
        "tls_ofrecido": [_hex16(v)
                         for v in versiones],
        "legacy_session_id_hex": sesion.hex(),
        "random_sha256":
            hashlib.sha256(random).hexdigest(),
        "cipher_suites": _nombres(suites, SUITES),
        "cipher_suites_perfil":
            [_hex16(v) for v in suites_ok],
        "supported_groups":
            _nombres(grupos, GRUPOS),
        "supported_groups_perfil":
            [_hex16(v) for v in grupos_ok],
        "key_share": shares,
        "signature_algorithms":
            _nombres(firmas, FIRMAS),
        "signature_algorithms_perfil":
            [_hex16(v) for v in firmas_ok],
        "signature_algorithms_cert":
            _nombres(firmas_cert, FIRMAS)
            if firmas_cert else None,
        "sni": sni, "alpn": alpn,
        "psk_key_exchange_modes": modos,
        "pre_shared_key": psk,
        "early_data": 42 in ext,
        "cookie_hex":
            cookie.hex() if cookie else None,
        "extensiones": info,
        "extensiones_sha256": {
            str(t): hashlib.sha256(
                ext[t]).hexdigest()
            for t in orden},
        "desconocidas": desconocidas,
        "grease": {
            "extensiones": grease,
            "suites": [_hex16(v)
                       for v in suites_grease],
            "grupos": [_hex16(v)
                       for v in grupos_grease],
            "firmas": [_hex16(v)
                       for v in firmas_grease]},
        "extras": {
            "suites": [_hex16(v)
                       for v in suites_extra],
            "grupos": [_hex16(v)
                       for v in grupos_extra],
            "firmas": [_hex16(v)
                       for v in firmas_extra]},
        "advertencias": advertencias,
        "alcance": "ClientHello TLS 1.3 del "
                   "perfil validado en claro; "
                   "no es un handshake completo"}


valida_client_hello = parse_client_hello


# --- ServerHello / HelloRetryRequest ---
def parse_server_hello(datos,
                       permite_desconocidas=False,
                       permite_extras=False,
                       espera_hrr=None):
    cuerpo = _cuerpo_handshake(datos, 2,
                               "ServerHello")
    sh = Lector(cuerpo, "ServerHello")
    exige(sh.lee(2, "legacy_version")
          == b"\x03\x03",
          "ServerHello legacy_version no es "
          "0303")
    random = sh.lee(32, "random")
    es_hrr = random == HRR_RANDOM
    if espera_hrr is True:
        exige(es_hrr, "se esperaba "
                      "HelloRetryRequest y el "
                      "random no es el magico")
    if espera_hrr is False:
        exige(not es_hrr, "es HelloRetryRequest "
                          "y se esperaba "
                          "ServerHello final")
    if not es_hrr:
        exige(random[-8:] not in CENTINELAS,
              "random con centinela de "
              "degradacion DOWNGRD: no es "
              "TLS 1.3 limpio")
    sesion = sh.vector(1,
                       "legacy_session_id_echo")
    exige(len(sesion) <= 32,
          "legacy_session_id_echo mayor de "
          "32 B")
    suite = sh.u16("cipher_suite")
    exige(suite in SUITES,
          "cipher_suite elegida fuera del "
          "perfil: " + _hex16(suite))
    exige(sh.u8("legacy_compression_method")
          == 0,
          "legacy_compression_method no es "
          "null(0)")
    ext_datos = sh.vector(2, "extensions",
                          minimo=1)
    sh.fin()
    ext, orden, info, desconocidas, grease = \
        _extensiones(
            ext_datos,
            "HelloRetryRequest" if es_hrr
            else "ServerHello",
            EXT_HRR if es_hrr else EXT_SERVIDOR,
            permite_desconocidas)
    exige(43 in ext,
          "sin supported_versions: no se "
          "prueba TLS 1.3")
    exige(ext[43] == TLS13.to_bytes(2, "big"),
          "supported_versions del servidor "
          "no es exactamente 0304: "
          + ext[43].hex())
    grupo = None
    clave_bytes = None
    cookie = None
    psk_elegido = None
    if es_hrr:
        exige(51 in ext or 44 in ext,
              "HelloRetryRequest sin key_share "
              "ni cookie: no pide nada")
        if 51 in ext:
            exige(len(ext[51]) == 2,
                  "key_share de HRR no es solo "
                  "el grupo elegido (2 B)")
            grupo = int.from_bytes(ext[51],
                                   "big")
            exige(grupo in GRUPOS,
                  "grupo de HRR fuera del "
                  "perfil: " + _hex16(grupo))
        if 44 in ext:
            lector = Lector(ext[44], "cookie")
            cookie = lector.vector(2, "cookie",
                                   minimo=1)
            lector.fin()
    else:
        if 41 in ext:
            exige(len(ext[41]) == 2,
                  "pre_shared_key del servidor "
                  "no es selected_identity u16")
            psk_elegido = int.from_bytes(
                ext[41], "big")
        if 51 in ext:
            lector = Lector(ext[51], "key_share")
            grupo = lector.u16("key_share grupo")
            clave = lector.vector(
                2, "key_exchange", minimo=1)
            lector.fin()
            exige(grupo in GRUPOS,
                  "grupo elegido fuera del "
                  "perfil: " + _hex16(grupo))
            _valida_clave(grupo, clave,
                          "ServerHello", False)
            clave_bytes = len(clave)
        else:
            exige(psk_elegido is not None,
                  "ServerHello sin key_share y "
                  "sin PSK elegido: no hay "
                  "intercambio")
    return {
        "ok": True,
        "tipo": "hello_retry_request" if es_hrr
                else "server_hello",
        "es_hrr": es_hrr, "tls": "1.3",
        "version": "0304",
        "legacy_session_id_echo_hex":
            sesion.hex(),
        "cipher_suite": {
            "numero": _hex16(suite),
            "nombre": SUITES[suite]},
        "grupo_elegido":
            {"numero": _hex16(grupo),
             "nombre": GRUPOS[grupo]}
            if grupo is not None else None,
        "key_share_bytes": clave_bytes,
        "cookie_hex":
            cookie.hex() if cookie else None,
        "pre_shared_key_elegido": psk_elegido,
        "extensiones": info,
        "desconocidas": desconocidas,
        "grease_extensiones": grease,
        "alcance": "ServerHello/HRR TLS 1.3 "
                   "del perfil validado en "
                   "claro; ALPN/SNI del "
                   "servidor viven en "
                   "EncryptedExtensions"}


valida_server_hello = parse_server_hello


# --- EncryptedExtensions (ya descifrado) ---
def parse_encrypted_extensions(
        datos, permite_desconocidas=False,
        permite_extras=False):
    cuerpo = _cuerpo_handshake(
        datos, 8, "EncryptedExtensions")
    lector = Lector(cuerpo,
                    "EncryptedExtensions")
    ext_datos = lector.vector(2, "extensions")
    lector.fin()
    ext, orden, info, desconocidas, grease = \
        _extensiones(ext_datos,
                     "EncryptedExtensions",
                     EXT_EE,
                     permite_desconocidas)
    alpn = _parse_alpn(ext[16], "ALPN servidor",
                       servidor=True) \
        if 16 in ext else []
    if 0 in ext:
        exige(ext[0] == b"",
              "server_name en "
              "EncryptedExtensions no viene "
              "vacia (es solo el acuse)")
    if 42 in ext:
        exige(ext[42] == b"",
              "early_data en "
              "EncryptedExtensions no viene "
              "vacia")
    if 1 in ext:
        exige(len(ext[1]) == 1
              and 1 <= ext[1][0] <= 4,
              "max_fragment_length invalida")
    if 28 in ext:
        exige(len(ext[28]) == 2
              and 64 <= int.from_bytes(
                  ext[28], "big") <= 16385,
              "record_size_limit fuera de "
              "64..16385")
    grupos = None
    if 10 in ext:
        grupos = _lista_u16(ext[10],
                            "supported_groups EE")
        _perfil(grupos, GRUPOS,
                "supported_groups EE",
                permite_extras, GRUPOS)
    return {"ok": True,
            "tipo": "encrypted_extensions",
            "alpn": alpn,
            "sni_acuse": 0 in ext,
            "early_data_aceptado": 42 in ext,
            "supported_groups":
                _nombres(grupos, GRUPOS)
                if grupos else None,
            "extensiones": info,
            "desconocidas": desconocidas,
            "alcance": "EncryptedExtensions ya "
                       "descifrado por el "
                       "llamante; aqui no se "
                       "descifra el cable"}


# --- consistencia cliente-servidor ---
def _politica(kwargs):
    permitidas = {"permite_desconocidas",
                  "permite_extras", "exige_sni",
                  "exige_alpn", "sni_esperado"}
    exige(set(kwargs) <= permitidas,
          "politica desconocida: "
          + ", ".join(sorted(
              set(kwargs) - permitidas)))
    return kwargs


def _consistencia(cliente, servidor, ee,
                  alpn_elegido):
    exige(servidor["cipher_suite"]["numero"]
          in [s["numero"]
              for s in cliente["cipher_suites"]],
          "suite elegida no ofrecida por el "
          "cliente: "
          + servidor["cipher_suite"]["numero"])
    exige(servidor["legacy_session_id_echo_hex"]
          == cliente["legacy_session_id_hex"],
          "legacy_session_id_echo no calza "
          "con el legacy_session_id del "
          "cliente")
    grupo = servidor["grupo_elegido"]
    if grupo is not None:
        exige(grupo["numero"] in
              [g["numero"] for g in
               cliente["supported_groups"]],
              "grupo elegido no ofrecido en "
              "supported_groups: "
              + grupo["numero"])
        # Sin HRR el servidor solo puede elegir
        # un grupo con key_share ya mandado;
        # elegir otro exige HRR o abortar.
        exige(grupo["numero"] in
              [s["grupo"] for s in
               cliente["key_share"]
               if not s["grease"]],
              "grupo elegido sin key_share del "
              "cliente y sin HRR: "
              + grupo["numero"])
    if servidor["pre_shared_key_elegido"] \
            is not None:
        psk = cliente["pre_shared_key"]
        exige(psk is not None,
              "servidor eligio PSK y el "
              "cliente no ofrecio ninguno")
        elegido = servidor[
            "pre_shared_key_elegido"]
        exige(elegido < len(psk["identidades"]),
              "selected_identity PSK fuera "
              "de las identidades ofrecidas")
        modos = cliente[
            "psk_key_exchange_modes"] or []
        if grupo is None:
            exige(0 in modos,
                  "ServerHello PSK sin "
                  "key_share y el cliente no "
                  "ofrecio psk_ke(0)")
        else:
            exige(1 in modos,
                  "ServerHello PSK con "
                  "key_share (DHE) y el cliente "
                  "no ofrecio psk_dhe_ke(1)")
        esperado = 48 if servidor[
            "cipher_suite"]["numero"] == "1302" \
            else 32
        exige(psk["binders_bytes"][elegido]
              == esperado,
              "binder PSK no mide el hash de "
              "la suite elegida")
    alpn_final = None
    if ee is not None:
        ofrecidas = {e["tipo"] for e in
                     cliente["extensiones"]}
        for e in ee["extensiones"]:
            exige(_es_grease(e["tipo"])
                  or e["tipo"] in ofrecidas,
                  "extension en "
                  "EncryptedExtensions no "
                  "ofrecida en el ClientHello: "
                  + str(e["tipo"]))
        if ee["alpn"]:
            alpn_final = ee["alpn"][0]
        if ee["sni_acuse"]:
            exige(cliente["sni"],
                  "acuse SNI en "
                  "EncryptedExtensions sin SNI "
                  "en el ClientHello")
        if ee["early_data_aceptado"]:
            exige(cliente["early_data"],
                  "early_data aceptado sin "
                  "haberse ofrecido")
            exige(servidor[
                      "pre_shared_key_elegido"]
                  is not None,
                  "early_data aceptado sin PSK "
                  "elegido")
        if ee["supported_groups"]:
            ofrecidos = {g["numero"] for g in
                         cliente[
                             "supported_groups"]}
            for g in ee["supported_groups"]:
                exige(g["numero"] in ofrecidos,
                      "supported_groups en EE "
                      "no ofrecido: "
                      + g["numero"])
    if alpn_elegido is not None:
        exige(ee is None or not ee["alpn"]
              or ee["alpn"][0] == alpn_elegido,
              "alpn_elegido no calza con el "
              "ALPN de EncryptedExtensions")
        alpn_final = alpn_elegido
    if alpn_final is not None:
        exige(alpn_final in cliente["alpn"],
              f"ALPN elegido {alpn_final} no "
              "ofrecido por el cliente")
    return alpn_final


def valida_negociacion(cliente_datos,
                       servidor_datos,
                       encrypted_extensions=None,
                       alpn_elegido=None,
                       **kwargs):
    pol = _politica(kwargs)
    cliente = parse_client_hello(
        cliente_datos,
        permite_desconocidas=pol.get(
            "permite_desconocidas", False),
        permite_extras=pol.get(
            "permite_extras", False),
        exige_sni=pol.get("exige_sni", False),
        exige_alpn=pol.get("exige_alpn", False),
        sni_esperado=pol.get("sni_esperado"))
    servidor = parse_server_hello(
        servidor_datos,
        permite_desconocidas=pol.get(
            "permite_desconocidas", False),
        permite_extras=pol.get(
            "permite_extras", False))
    ee = parse_encrypted_extensions(
        encrypted_extensions,
        permite_desconocidas=pol.get(
            "permite_desconocidas", False),
        permite_extras=pol.get(
            "permite_extras", False)) \
        if encrypted_extensions is not None \
        else None
    if servidor["es_hrr"]:
        _consistencia_hrr(cliente, servidor)
        return {"ok": True,
                "estado": "hello_retry_request",
                "negociada": False,
                "tls": "1.3",
                "cliente": cliente,
                "servidor": servidor,
                "alcance": "HRR consistente con "
                           "el primer "
                           "ClientHello; falta el "
                           "segundo ClientHello y "
                           "el ServerHello final, "
                           "no se afirma "
                           "negociacion completa"}
    alpn_final = _consistencia(
        cliente, servidor, ee, alpn_elegido)
    return {"ok": True, "estado": "negociada",
            "negociada": True, "tls": "1.3",
            "version": "0304",
            "cipher_suite":
                servidor["cipher_suite"],
            "grupo_elegido":
                servidor["grupo_elegido"],
            "alpn_elegido": alpn_final,
            "alpn_probado": alpn_final is not None,
            "sni": cliente["sni"],
            "cliente": cliente,
            "servidor": servidor,
            "encrypted_extensions": ee,
            "alcance": "negociacion TLS 1.3 "
                       "del perfil consistente "
                       "en claro"
                       + (" con ALPN probado en "
                          "EncryptedExtensions"
                          if ee and ee["alpn"]
                          else "; ALPN no probado "
                          "sin "
                          "EncryptedExtensions ni "
                          "alpn_elegido")
                       + "; no descifra ni "
                       "verifica certificado/"
                       "Finished, no es el "
                       "handshake de signos"}


def _consistencia_hrr(cliente, hrr):
    exige(hrr["cipher_suite"]["numero"] in
          [s["numero"]
           for s in cliente["cipher_suites"]],
          "suite del HRR no ofrecida por el "
          "cliente")
    exige(hrr["legacy_session_id_echo_hex"]
          == cliente["legacy_session_id_hex"],
          "legacy_session_id_echo del HRR "
          "no calza con el cliente")
    grupo = hrr["grupo_elegido"]
    if grupo is not None:
        exige(grupo["numero"] in
              [g["numero"] for g in
               cliente["supported_groups"]],
              "grupo del HRR no ofrecido en "
              "supported_groups: "
              + grupo["numero"])
        ya = [s["grupo"] for s in
              cliente["key_share"]
              if not s["grease"]]
        exige(grupo["numero"] not in ya,
              "HRR pide key_share de un grupo "
              "que el cliente ya mando: "
              + grupo["numero"])


def valida_hrr(cliente1_datos, hrr_datos,
               cliente2_datos=None,
               servidor_datos=None,
               encrypted_extensions=None,
               alpn_elegido=None, **kwargs):
    pol = _politica(kwargs)
    comun = {
        "permite_desconocidas": pol.get(
            "permite_desconocidas", False),
        "permite_extras": pol.get(
            "permite_extras", False)}
    cliente1 = parse_client_hello(
        cliente1_datos,
        exige_sni=pol.get("exige_sni", False),
        exige_alpn=pol.get("exige_alpn", False),
        sni_esperado=pol.get("sni_esperado"),
        **comun)
    hrr = parse_server_hello(hrr_datos,
                             espera_hrr=True,
                             **comun)
    _consistencia_hrr(cliente1, hrr)
    resultado = {"ok": True,
                 "estado": "hello_retry_request",
                 "negociada": False, "tls": "1.3",
                 "cliente1": cliente1,
                 "hello_retry_request": hrr}
    if cliente2_datos is None:
        exige(servidor_datos is None,
              "ServerHello final sin segundo "
              "ClientHello tras HRR")
        resultado["alcance"] = (
            "HRR consistente; falta el segundo "
            "ClientHello")
        return resultado
    cliente2 = parse_client_hello(
        cliente2_datos, es_reintento=True,
        **comun)
    resultado["cliente2"] = cliente2
    if hrr["cookie_hex"] is not None:
        exige(cliente2["cookie_hex"]
              == hrr["cookie_hex"],
              "el segundo ClientHello no "
              "repite la cookie del HRR byte "
              "a byte")
    grupo = hrr["grupo_elegido"]
    if grupo is not None:
        exige(grupo["numero"] in
              [s["grupo"] for s in
               cliente2["key_share"]],
              "el segundo ClientHello no trae "
              "key_share del grupo pedido en "
              "el HRR: " + grupo["numero"])
    for campo in ("cipher_suites",
                  "supported_groups",
                  "signature_algorithms",
                  "tls_ofrecido", "sni", "alpn",
                  "psk_key_exchange_modes",
                  "legacy_session_id_hex"):
        exige(cliente2[campo]
              == cliente1[campo],
              f"el segundo ClientHello cambia "
              f"{campo} tras el HRR")
    exige(not cliente2["early_data"],
          "el segundo ClientHello repite "
          "early_data tras el HRR")
    # CH2 = CH1 salvo lo permitido: cookie
    # pedida, key_share pedido, fuera
    # early_data, binders PSK recalculados y
    # padding. Random nuevo, extension nueva
    # o cambiada y shares extra vetan.
    exige(cliente2["random_sha256"]
          == cliente1["random_sha256"],
          "el segundo ClientHello cambia el "
          "random tras el HRR")
    if hrr["cookie_hex"] is None:
        exige(cliente2["cookie_hex"] is None,
              "el segundo ClientHello agrega "
              "cookie que el HRR no pidio")
    def orden_filtrado(cliente):
        return [e["tipo"] for e in
                cliente["extensiones"]
                if e["tipo"] not in (21, 42, 44)]
    exige(orden_filtrado(cliente2)
          == orden_filtrado(cliente1),
          "el segundo ClientHello cambia las "
          "extensiones tras el HRR")
    for tipo, huella in cliente1[
            "extensiones_sha256"].items():
        if int(tipo) in (21, 41, 42, 44, 51):
            continue
        exige(cliente2["extensiones_sha256"].get(
                  tipo) == huella,
              "el segundo ClientHello cambia "
              "la extension " + tipo
              + " tras el HRR")
    psk1 = cliente1["pre_shared_key"]
    psk2 = cliente2["pre_shared_key"]
    exige((psk1 is None) == (psk2 is None),
          "el segundo ClientHello cambia el "
          "pre_shared_key tras el HRR")
    if psk1 is not None:
        exige(psk2["identidades"]
              == psk1["identidades"]
              and psk2["binders_bytes"]
              == psk1["binders_bytes"],
              "el segundo ClientHello cambia "
              "identidades PSK tras el HRR")
    shares2 = [s["grupo"] for s in
               cliente2["key_share"]
               if not s["grease"]]
    if grupo is not None:
        exige(shares2 == [grupo["numero"]],
              "el segundo ClientHello no trae "
              "solo el key_share pedido en el "
              "HRR")
    else:
        shares1 = [s["grupo"] for s in
                   cliente1["key_share"]
                   if not s["grease"]]
        exige(shares2 == shares1,
              "el segundo ClientHello cambia "
              "key_share sin que el HRR lo "
              "pidiera")
    resultado["estado"] = "reintento_listo"
    if servidor_datos is None:
        resultado["alcance"] = (
            "HRR y segundo ClientHello "
            "consistentes; falta el "
            "ServerHello final")
        return resultado
    servidor = parse_server_hello(
        servidor_datos, espera_hrr=False,
        **comun)
    exige(servidor["cipher_suite"]
          == hrr["cipher_suite"],
          "la suite final no es la del HRR")
    if grupo is not None:
        exige(servidor["grupo_elegido"]
              == grupo,
              "el grupo final no es el "
              "pedido en el HRR")
    ee = parse_encrypted_extensions(
        encrypted_extensions, **comun) \
        if encrypted_extensions is not None \
        else None
    alpn_final = _consistencia(
        cliente2, servidor, ee, alpn_elegido)
    resultado.update({
        "estado": "negociada",
        "negociada": True, "version": "0304",
        "cipher_suite": servidor["cipher_suite"],
        "grupo_elegido":
            servidor["grupo_elegido"],
        "alpn_elegido": alpn_final,
        "alpn_probado": alpn_final is not None,
        "servidor": servidor,
        "encrypted_extensions": ee,
        "alcance": "flujo HRR completo "
                   "consistente en claro; no "
                   "descifra ni verifica "
                   "certificado/Finished"})
    return resultado


# --- constructores sinteticos ---
# Random y claves fijos de prueba: miden
# el validador sin OpenSSL, jamas sirven
# pa' un handshake real.
def _ext(tipo, datos):
    exige(0 <= tipo <= 0xFFFF
          and len(datos) <= 0xFFFF,
          "extension sintetica invalida")
    return (tipo.to_bytes(2, "big")
            + len(datos).to_bytes(2, "big")
            + datos)


def _vec2(datos):
    return len(datos).to_bytes(2, "big") + datos


def _clave_sintetica(grupo):
    if grupo == 0x001D:
        return bytes(range(1, 33))
    if grupo == 0x0017:
        return b"\x04" + bytes.fromhex(
            "6b17d1f2e12c4247f8bce6e563a440f2"
            "77037d812deb33a0f4a13945d898c296"
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e16"
            "2bce33576b315ececbb6406837bf51f5")
    if grupo == 0x0018:
        return b"\x04" + bytes.fromhex(
            "aa87ca22be8b05378eb1c71ef320ad74"
            "6e1d3b628ba79b9859f741e082542a38"
            "5502f25dbf55296c3a545e3872760ab7"
            "3617de4a96262c6f5d9e98bf9292dc29"
            "f8f41dbd289a147ce9da3113b5f0b8c0"
            "0a60b1ce1d7e819d7a431d7c90ea0e5f")
    return bytes(range(1, 33))


def _registro(handshake, registro):
    if not registro:
        return handshake
    return (b"\x16\x03\x01"
            + len(handshake).to_bytes(2, "big")
            + handshake)


def construye_client_hello(
        sni="void.local", alpn=("h2", "http/1.1"),
        suites=(0x1301, 0x1302, 0x1303),
        grupos=(0x001D, 0x0017, 0x0018),
        shares=(0x001D,),
        firmas=(0x0403, 0x0804, 0x0807),
        versiones=(0x0304, 0x0303),
        psk_modes=(1, 0), cookie=None,
        session_id=b"", random=None,
        psk_identidades=(), early_data=False,
        extensiones_extra=(), omitir=(),
        compresion=b"\x00", registro=True):
    omitir = set(omitir)
    ext = b""
    if sni is not None and 0 not in omitir:
        nombre = sni.encode("ascii")
        ext += _ext(0, _vec2(
            b"\x00" + _vec2(nombre)))
    if 10 not in omitir:
        ext += _ext(10, _vec2(b"".join(
            g.to_bytes(2, "big") for g in grupos)))
    if 13 not in omitir:
        ext += _ext(13, _vec2(b"".join(
            f.to_bytes(2, "big") for f in firmas)))
    if alpn and 16 not in omitir:
        lista = b"".join(
            bytes([len(p)]) + p.encode("ascii")
            for p in alpn)
        ext += _ext(16, _vec2(lista))
    if psk_modes is not None and 45 not in omitir:
        ext += _ext(45, bytes([len(psk_modes)])
                    + bytes(psk_modes))
    if 43 not in omitir:
        crudo = b"".join(
            v.to_bytes(2, "big")
            for v in versiones)
        ext += _ext(43, bytes([len(crudo)])
                    + crudo)
    if 51 not in omitir:
        lista = b""
        for grupo in shares:
            clave = _clave_sintetica(grupo)
            lista += (grupo.to_bytes(2, "big")
                      + _vec2(clave))
        ext += _ext(51, _vec2(lista))
    if cookie is not None and 44 not in omitir:
        ext += _ext(44, _vec2(cookie))
    for tipo, datos in extensiones_extra:
        ext += _ext(tipo, datos)
    if early_data and 42 not in omitir:
        ext += _ext(42, b"")
    if psk_identidades and 41 not in omitir:
        identidades = b""
        for identidad in psk_identidades:
            identidades += (_vec2(identidad)
                            + (0).to_bytes(4,
                                           "big"))
        binders = b"".join(
            bytes([32]) + b"\x07" * 32
            for _ in psk_identidades)
        ext += _ext(41, _vec2(identidades)
                    + _vec2(binders))
    suites_crudo = b"".join(
        s.to_bytes(2, "big") for s in suites)
    cuerpo = (b"\x03\x03"
              + (random if random is not None
                 else bytes(range(32)))
              + bytes([len(session_id)])
              + session_id
              + _vec2(suites_crudo)
              + bytes([len(compresion)])
              + compresion
              + _vec2(ext))
    handshake = (b"\x01"
                 + len(cuerpo).to_bytes(3, "big")
                 + cuerpo)
    return _registro(handshake, registro)


def construye_server_hello(
        suite=0x1301, grupo=0x001D,
        session_id=b"", random=None,
        version=0x0304, cookie=None, hrr=False,
        psk_elegido=None, extensiones_extra=(),
        omitir=(), clave=None, registro=True):
    omitir = set(omitir)
    ext = b""
    if 43 not in omitir:
        ext += _ext(43, version.to_bytes(2,
                                         "big"))
    if grupo is not None and 51 not in omitir:
        if hrr:
            ext += _ext(51, grupo.to_bytes(2,
                                           "big"))
        else:
            ext += _ext(51, grupo.to_bytes(2,
                                           "big")
                        + _vec2(
                            clave if clave
                            is not None else
                            _clave_sintetica(
                                grupo)))
    if cookie is not None and 44 not in omitir:
        ext += _ext(44, _vec2(cookie))
    if psk_elegido is not None \
            and 41 not in omitir:
        ext += _ext(41, psk_elegido.to_bytes(
            2, "big"))
    for tipo, datos in extensiones_extra:
        ext += _ext(tipo, datos)
    if random is None:
        random = HRR_RANDOM if hrr \
            else bytes(range(32, 64))
    cuerpo = (b"\x03\x03" + random
              + bytes([len(session_id)])
              + session_id
              + suite.to_bytes(2, "big")
              + b"\x00" + _vec2(ext))
    handshake = (b"\x02"
                 + len(cuerpo).to_bytes(3, "big")
                 + cuerpo)
    return _registro(handshake, registro)


def construye_hello_retry_request(
        suite=0x1301, grupo=0x0017,
        cookie=b"cookie-void-sintetica",
        session_id=b"", **kwargs):
    return construye_server_hello(
        suite=suite, grupo=grupo,
        cookie=cookie, session_id=session_id,
        hrr=True, **kwargs)


def construye_encrypted_extensions(
        alpn="h2", sni_acuse=True,
        extensiones_extra=(), registro=False):
    ext = b""
    if sni_acuse:
        ext += _ext(0, b"")
    if alpn is not None:
        nombre = alpn.encode("ascii")
        ext += _ext(16, _vec2(
            bytes([len(nombre)]) + nombre))
    for tipo, datos in extensiones_extra:
        ext += _ext(tipo, datos)
    cuerpo = _vec2(ext)
    handshake = (b"\x08"
                 + len(cuerpo).to_bytes(3, "big")
                 + cuerpo)
    return _registro(handshake, registro)


# --- casos sinteticos puros, sin OpenSSL ---
def corre_casos_sinteticos():
    ch = construye_client_hello()
    sh = construye_server_hello()
    ee = construye_encrypted_extensions()
    hrr = construye_hello_retry_request()
    ch2 = construye_client_hello(
        shares=(0x0017,),
        cookie=b"cookie-void-sintetica")
    sh2 = construye_server_hello(grupo=0x0017)
    casos = []

    def corre(nombre, esperado, funcion):
        try:
            funcion()
            obtenido, error = "acepta", None
        except Falla as e:
            obtenido, error = "veto", str(e)
        except Exception as e:  # caso roto
            obtenido = "error"
            error = f"{type(e).__name__}: {e}"
        casos.append({
            "nombre": nombre,
            "esperado": esperado,
            "obtenido": obtenido,
            "ok": obtenido == esperado,
            "error": error})

    corre("client_hello_valido", "acepta",
          lambda: parse_client_hello(ch))
    corre("client_hello_crudo", "acepta",
          lambda: parse_client_hello(
              construye_client_hello(
                  registro=False)))
    corre("server_hello_valido", "acepta",
          lambda: parse_server_hello(sh))
    corre("negociacion_con_ee_alpn", "acepta",
          lambda: valida_negociacion(ch, sh, ee))
    corre("negociacion_sin_ee", "acepta",
          lambda: valida_negociacion(ch, sh))
    corre("hrr_solo", "acepta",
          lambda: valida_hrr(ch, hrr))
    corre("hrr_flujo_completo", "acepta",
          lambda: valida_hrr(ch, hrr, ch2, sh2,
                             ee))
    corre("extras_declarados", "acepta",
          lambda: parse_client_hello(
              construye_client_hello(
                  suites=(0x1301, 0xC02F),
                  grupos=(0x001D, 0x001E),
                  firmas=(0x0403, 0x0805)),
              permite_extras=True))
    corre("desconocida_declarada", "acepta",
          lambda: parse_client_hello(
              construye_client_hello(
                  extensiones_extra=(
                      (0x1234, b"\x00"),)),
              permite_desconocidas=True))
    corre("grease_ignorado", "acepta",
          lambda: parse_client_hello(
              construye_client_hello(
                  suites=(0x0A0A, 0x1301),
                  extensiones_extra=(
                      (0x1A1A, b""),))))
    corre("psk_con_modos", "acepta",
          lambda: parse_client_hello(
              construye_client_hello(
                  psk_identidades=(b"ticket",))))
    corre("sin_tls13", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  versiones=(0x0303,))))
    corre("suite_fuera_de_perfil", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  suites=(0x1301, 0xC02F))))
    corre("grupo_fuera_de_perfil", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  grupos=(0x001D, 0x001E))))
    corre("firma_fuera_de_perfil", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  firmas=(0x0403, 0x0805))))
    corre("sin_supported_groups", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  omitir=(10,))))
    corre("key_share_grupo_no_ofrecido", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  grupos=(0x0017,),
                  shares=(0x001D,))))
    corre("key_share_x25519_corto", "veto",
          lambda: valida_negociacion(
              ch, construye_server_hello(
                  clave=b"\x01" * 31)))
    corre("punto_ec_fuera_de_curva", "veto",
          lambda: valida_negociacion(
              construye_client_hello(
                  shares=(0x0017,)),
              construye_server_hello(
                  grupo=0x0017,
                  clave=b"\x04" + b"\x01" * 64)))
    corre("extension_duplicada", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  extensiones_extra=(
                      (0, _vec2(
                          b"\x00"
                          + _vec2(b"otro.local"))),
                  ))))
    corre("extension_desconocida_estricta",
          "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  extensiones_extra=(
                      (0x1234, b"\x00"),))))
    corre("sni_ip_literal", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  sni="127.0.0.1")))
    corre("sni_no_esperado", "veto",
          lambda: parse_client_hello(
              ch, sni_esperado="otro.local"))
    corre("alpn_duplicado", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  alpn=("h2", "h2"))))
    corre("alpn_elegido_no_ofrecido", "veto",
          lambda: valida_negociacion(
              ch, sh,
              construye_encrypted_extensions(
                  alpn="h3")))
    corre("suite_elegida_no_ofrecida", "veto",
          lambda: valida_negociacion(
              construye_client_hello(
                  suites=(0x1302,)),
              sh))
    corre("grupo_elegido_no_ofrecido", "veto",
          lambda: valida_negociacion(
              construye_client_hello(
                  grupos=(0x001D,)),
              construye_server_hello(
                  grupo=0x0017)))
    corre("version_servidor_0303", "veto",
          lambda: parse_server_hello(
              construye_server_hello(
                  version=0x0303)))
    corre("alpn_en_server_hello", "veto",
          lambda: parse_server_hello(
              construye_server_hello(
                  extensiones_extra=(
                      (16, _vec2(b"\x02h2")),))))
    corre("cookie_en_server_hello", "veto",
          lambda: parse_server_hello(
              construye_server_hello(
                  cookie=b"cookie")))
    corre("centinela_degradacion", "veto",
          lambda: parse_server_hello(
              construye_server_hello(
                  random=b"\x01" * 24
                  + CENTINELAS[0])))
    corre("eco_sesion_distinto", "veto",
          lambda: valida_negociacion(
              construye_client_hello(
                  session_id=b"\x01" * 32),
              sh))
    corre("compresion_no_nula", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  compresion=b"\x01\x00")))
    corre("psk_modos_invalidos", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  psk_modes=(1, 1))))
    corre("psk_sin_modos", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  psk_modes=None,
                  psk_identidades=(b"ticket",))))
    corre("psk_no_ultima", "veto",
          lambda: parse_client_hello(
              _psk_no_ultima()))
    corre("early_data_sin_psk", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  early_data=True)))
    corre("hrr_sin_grupo_ni_cookie", "veto",
          lambda: parse_server_hello(
              construye_hello_retry_request(
                  grupo=None, cookie=None)))
    corre("hrr_grupo_ya_compartido", "veto",
          lambda: valida_hrr(
              ch, construye_hello_retry_request(
                  grupo=0x001D)))
    corre("hrr_cookie_no_repetida", "veto",
          lambda: valida_hrr(
              ch, hrr,
              construye_client_hello(
                  shares=(0x0017,),
                  cookie=b"otra-cookie")))
    corre("hrr_sin_key_share_pedido", "veto",
          lambda: valida_hrr(
              ch, hrr,
              construye_client_hello(
                  cookie=b"cookie-void-"
                         b"sintetica")))
    corre("hrr_doble", "veto",
          lambda: valida_hrr(ch, hrr, ch2, hrr))
    corre("truncado", "veto",
          lambda: parse_client_hello(ch[:-1]))
    corre("basura_al_final", "veto",
          lambda: parse_client_hello(ch + b"\x00"))
    corre("basura_handshake_crudo", "veto",
          lambda: parse_client_hello(
              construye_client_hello(
                  registro=False) + b"\x00"))
    ok = all(c["ok"] for c in casos)
    return {"ok": ok,
            "total": len(casos),
            "aceptados": sum(
                1 for c in casos
                if c["esperado"] == "acepta"),
            "vetados": sum(
                1 for c in casos
                if c["esperado"] == "veto"),
            "casos": casos,
            "alcance": "casos sinteticos "
                       "puros sin OpenSSL; "
                       "random/claves fijos de "
                       "prueba, no un handshake "
                       "real ni el de signos"}


def _psk_no_ultima():
    # Construye a mano: PSK y despues
    # padding, pa' probar el veto de orden.
    datos = construye_client_hello(
        psk_identidades=(b"ticket",),
        registro=False)
    # Inserta padding al final de las
    # extensiones rearmando largos.
    cuerpo = datos[4:]
    # El largo de extensiones se localiza
    # parseando los campos anteriores.
    lector = Lector(cuerpo, "ClientHello")
    lector.lee(2, "legacy_version")
    lector.lee(32, "random")
    lector.vector(1, "legacy_session_id")
    lector.vector(2, "cipher_suites")
    lector.vector(1, "compresion")
    pos_ext = lector.pos
    ext = lector.vector(2, "extensions")
    lector.fin()
    ext = ext + _ext(21, b"\x00\x00")
    cuerpo = (cuerpo[:pos_ext] + _vec2(ext))
    return (b"\x01"
            + len(cuerpo).to_bytes(3, "big")
            + cuerpo)


valida_sinteticos = corre_casos_sinteticos


# --- CLI ---
def _opciones(argv, con_valor, banderas):
    opciones, activas = {}, set()
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in banderas:
            activas.add(a)
            i += 1
        elif a in con_valor and i + 1 < len(argv):
            opciones.setdefault(a, []).append(
                argv[i + 1])
            i += 2
        else:
            raise ValueError(
                f"opcion no valida: {a}")
    return opciones, activas


def _una(opciones, nombre, requerida=True):
    valores = opciones.get(nombre, [])
    if requerida:
        exige(len(valores) == 1, f"falta {nombre}")
    return valores[0] if valores else None


_POLITICA_VALOR = ("--sni-esperado",
                   "--alpn-elegido")
_POLITICA_BANDERAS = ("--permite-desconocidas",
                      "--permite-extras",
                      "--exige-sni",
                      "--exige-alpn")


def _politica_cli(op, banderas):
    return {
        "permite_desconocidas":
            "--permite-desconocidas" in banderas,
        "permite_extras":
            "--permite-extras" in banderas,
        "exige_sni": "--exige-sni" in banderas,
        "exige_alpn": "--exige-alpn" in banderas,
        "sni_esperado": _una(op, "--sni-esperado",
                             False)}


def _entrada(op, banderas, prefijo=""):
    # --hex/--archivo o --cliente-hex etc.
    nombre_hex = f"--{prefijo}hex" if prefijo \
        else "--hex"
    nombre_archivo = f"--{prefijo}archivo" \
        if prefijo else "--archivo"
    nombre_es_hex = nombre_archivo + "-es-hex"
    tiene_hex = nombre_hex in op
    tiene_archivo = nombre_archivo in op
    exige(tiene_hex != tiene_archivo,
          f"falta exactamente uno de "
          f"{nombre_hex} o {nombre_archivo}")
    if tiene_hex:
        return desde_hex(_una(op, nombre_hex))
    datos = open(_una(op, nombre_archivo),
                 "rb").read()
    if nombre_es_hex in banderas:
        return desde_hex(datos.decode("ascii"))
    exige(datos, f"{nombre_archivo} vacio")
    return datos


def _opciones_entrada(prefijos):
    valor, banderas = [], []
    for prefijo in prefijos:
        if prefijo:
            valor += [f"--{prefijo}hex",
                      f"--{prefijo}archivo"]
            banderas.append(
                f"--{prefijo}archivo-es-hex")
        else:
            valor += ["--hex", "--archivo"]
            banderas.append("--archivo-es-hex")
    return tuple(valor), tuple(banderas)


def _valor_nombrado(texto, nombres, que):
    inverso = {v: k for k, v in nombres.items()}
    if texto in inverso:
        return inverso[texto]
    try:
        valor = int(texto, 16)
    except ValueError:
        raise Falla(f"{que} desconocido: {texto}")
    exige(0 <= valor <= 0xFFFF,
          f"{que} fuera de u16: {texto}")
    return valor


def _guarda(op, datos, resultado):
    salida = _una(op, "--salida", False)
    if salida:
        with open(salida, "wb") as f:
            f.write(datos)
        resultado["archivo"] = salida
    resultado["bytes"] = len(datos)
    resultado["sha256"] = hashlib.sha256(
        datos).hexdigest()
    resultado["hex"] = datos.hex()
    return resultado


def _politica_info():
    return {
        "ok": True, "tls": "1.3",
        "cipher_suites": _nombres(
            sorted(SUITES), SUITES),
        "supported_groups": _nombres(
            sorted(GRUPOS), GRUPOS),
        "signature_algorithms": _nombres(
            sorted(FIRMAS), FIRMAS),
        "extensiones_criticas": [
            {"tipo": t, "nombre": EXT_NOMBRES[t]}
            for t in sorted(EXT_CRITICAS)],
        "politica_defecto": "estricta: extras "
                            "y desconocidas "
                            "vetan; GREASE se "
                            "ignora y reporta",
        "alcance": "negociacion en claro y "
                   "EncryptedExtensions ya "
                   "descifrado; no descifra, "
                   "no verifica certificado/"
                   "Finished, no es el "
                   "handshake general en "
                   "signos, C13 sigue "
                   "no_cumple"}


def main(argv):
    uso = ("uso: general.py politica | "
           "sinteticos | client-hello "
           "[--salida CH] | server-hello "
           "[--salida SH] [--hrr] | "
           "valida-cliente (--hex HEX | "
           "--archivo CH) | valida-servidor "
           "(--hex HEX | --archivo SH) | "
           "valida-negociacion "
           "--cliente-hex HEX "
           "--servidor-hex HEX | valida-hrr "
           "--cliente1-hex HEX --hrr-hex HEX")
    if not argv:
        print(json.dumps({"ok": False,
                          "error": uso},
                         ensure_ascii=False))
        return 2
    comando, resto = argv[0], argv[1:]
    try:
        if comando == "politica":
            exige(not resto,
                  "politica no lleva opciones")
            print(json.dumps(_politica_info(),
                             ensure_ascii=False,
                             indent=2))
            return 0
        if comando == "sinteticos":
            exige(not resto,
                  "sinteticos no lleva opciones")
            resultado = corre_casos_sinteticos()
            print(json.dumps(resultado,
                             ensure_ascii=False,
                             indent=2))
            return 0 if resultado["ok"] else 9
        if comando == "client-hello":
            op, banderas = _opciones(
                resto,
                ("--salida", "--sni", "--alpn",
                 "--grupo", "--suite",
                 "--cookie-hex",
                 "--session-id-hex"),
                ("--sin-sni", "--sin-alpn",
                 "--crudo"))
            grupo = _valor_nombrado(
                _una(op, "--grupo", False)
                or "x25519", GRUPOS, "grupo")
            suite = _valor_nombrado(
                _una(op, "--suite", False)
                or "TLS_AES_128_GCM_SHA256",
                SUITES, "suite")
            suites = (suite,) + tuple(
                s for s in sorted(SUITES)
                if s != suite)
            alpn_texto = _una(op, "--alpn", False)
            datos = construye_client_hello(
                sni=None if "--sin-sni" in banderas
                else _una(op, "--sni", False)
                or "void.local",
                alpn=() if "--sin-alpn" in banderas
                else tuple(alpn_texto.split(","))
                if alpn_texto
                else ("h2", "http/1.1"),
                suites=suites, shares=(grupo,),
                cookie=desde_hex(_una(
                    op, "--cookie-hex"))
                if "--cookie-hex" in op else None,
                session_id=desde_hex(_una(
                    op, "--session-id-hex"))
                if "--session-id-hex" in op
                else b"",
                registro="--crudo" not in banderas)
            resultado = parse_client_hello(datos)
            print(json.dumps(
                _guarda(op, datos, resultado),
                ensure_ascii=False, indent=2))
            return 0
        if comando == "server-hello":
            op, banderas = _opciones(
                resto,
                ("--salida", "--suite", "--grupo",
                 "--cookie-hex",
                 "--session-id-hex"),
                ("--hrr", "--crudo"))
            es_hrr = "--hrr" in banderas
            grupo = _valor_nombrado(
                _una(op, "--grupo", False)
                or ("secp256r1" if es_hrr
                    else "x25519"),
                GRUPOS, "grupo")
            suite = _valor_nombrado(
                _una(op, "--suite", False)
                or "TLS_AES_128_GCM_SHA256",
                SUITES, "suite")
            cookie = desde_hex(_una(
                op, "--cookie-hex")) \
                if "--cookie-hex" in op else (
                    b"cookie-void-sintetica"
                    if es_hrr else None)
            datos = construye_server_hello(
                suite=suite, grupo=grupo,
                cookie=cookie, hrr=es_hrr,
                session_id=desde_hex(_una(
                    op, "--session-id-hex"))
                if "--session-id-hex" in op
                else b"",
                registro="--crudo" not in banderas)
            resultado = parse_server_hello(datos)
            print(json.dumps(
                _guarda(op, datos, resultado),
                ensure_ascii=False, indent=2))
            return 0
        if comando == "valida-cliente":
            valor, band = _opciones_entrada(("",))
            op, banderas = _opciones(
                resto, valor + _POLITICA_VALOR,
                band + _POLITICA_BANDERAS)
            resultado = parse_client_hello(
                _entrada(op, banderas),
                **_politica_cli(op, banderas))
            print(json.dumps(resultado,
                             ensure_ascii=False,
                             indent=2))
            return 0
        if comando == "valida-servidor":
            valor, band = _opciones_entrada(("",))
            op, banderas = _opciones(
                resto, valor + _POLITICA_VALOR,
                band + _POLITICA_BANDERAS
                + ("--espera-hrr",
                   "--prohibe-hrr"))
            exige(not ("--espera-hrr" in banderas
                       and "--prohibe-hrr"
                       in banderas),
                  "--espera-hrr y "
                  "--prohibe-hrr a la vez")
            pol = _politica_cli(op, banderas)
            resultado = parse_server_hello(
                _entrada(op, banderas),
                permite_desconocidas=pol[
                    "permite_desconocidas"],
                permite_extras=pol[
                    "permite_extras"],
                espera_hrr=True
                if "--espera-hrr" in banderas
                else False
                if "--prohibe-hrr" in banderas
                else None)
            print(json.dumps(resultado,
                             ensure_ascii=False,
                             indent=2))
            return 0
        if comando == "valida-negociacion":
            valor, band = _opciones_entrada(
                ("cliente-", "servidor-", "ee-"))
            op, banderas = _opciones(
                resto, valor + _POLITICA_VALOR,
                band + _POLITICA_BANDERAS)
            ee = _entrada(op, banderas, "ee-") \
                if "--ee-hex" in op \
                or "--ee-archivo" in op else None
            resultado = valida_negociacion(
                _entrada(op, banderas, "cliente-"),
                _entrada(op, banderas,
                         "servidor-"),
                ee,
                alpn_elegido=_una(
                    op, "--alpn-elegido", False),
                **_politica_cli(op, banderas))
            print(json.dumps(resultado,
                             ensure_ascii=False,
                             indent=2))
            return 0
        if comando == "valida-hrr":
            valor, band = _opciones_entrada(
                ("cliente1-", "hrr-",
                 "cliente2-", "servidor-",
                 "ee-"))
            op, banderas = _opciones(
                resto, valor + _POLITICA_VALOR,
                band + _POLITICA_BANDERAS)

            def opcional(prefijo):
                if f"--{prefijo}hex" in op or \
                        f"--{prefijo}archivo" in op:
                    return _entrada(op, banderas,
                                    prefijo)
                return None

            resultado = valida_hrr(
                _entrada(op, banderas,
                         "cliente1-"),
                _entrada(op, banderas, "hrr-"),
                opcional("cliente2-"),
                opcional("servidor-"),
                opcional("ee-"),
                alpn_elegido=_una(
                    op, "--alpn-elegido", False),
                **_politica_cli(op, banderas))
            print(json.dumps(resultado,
                             ensure_ascii=False,
                             indent=2))
            return 0
        print(json.dumps({"ok": False,
                          "error": uso},
                         ensure_ascii=False))
        return 2
    except (Falla, OSError, ValueError,
            UnicodeDecodeError) as e:
        print(json.dumps({"ok": False,
                          "error": str(e)},
                         ensure_ascii=False))
        return 9


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
