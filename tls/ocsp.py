#!/usr/bin/env python3
# void v152: validador OCSP (RFC 6960)
# con responder delegado; base v151 OCSP
# local verificable.
# DER estricto, solo biblioteca estandar,
# fail-closed. Valida una respuesta OCSP
# ya obtenida (archivo DER local) contra
# la hoja y su emisora: estado successful,
# BasicOCSPResponse firmado directamente
# por la emisora o por un responder
# delegado unico cuyo certificado firmo
# la emisora con EKU id-kp-OCSPSigning
# (RFC 6960 4.2.2.2), RSA-2048/SHA-256 o
# ECDSA P-256/SHA-256 consistente con la
# clave firmante, CertID exacto
# (issuerNameHash, issuerKeyHash y serial
# contra hoja+emisora), certStatus
# good/revoked/unknown, thisUpdate,
# nextUpdate y producedAt contra el reloj
# de pared, algoritmo de firma consistente
# con la clave emisora, extensiones
# criticas desconocidas rechazadas y
# nonce exacto si se exige.
#
# Limites honestos: esto es validacion DER
# local; OCSP por red vive en
# tls/ocsp_red.py (v154, reusa este
# validador) y el handshake de signos
# grapa en v153, y nada de eso cierra
# C13; el
# stapling TLS 1.3 medido vive en
# tls/stapling.py, que reusa este
# validador. Delegado: un solo certificado
# en certs, emitido y firmado por la
# emisora, vigente, EKU OCSPSigning
# presente, keyUsage con digitalSignature
# si viene, basicConstraints no CA, y
# responderID contra el delegado; sin EKU,
# de otra CA, vencido o cadena de mas de
# un certificado sale 9. OCSP NoCheck se
# reporta, no se exige (SHOULD en RFC
# 6960). Una sola
# SingleResponse por respuesta. La hoja
# tiene que estar firmada por la emisora
# (RSA/ECDSA SHA-256) y ambas vigentes al
# instante de validacion. Verificar ECDSA
# en Python no es tiempo constante; firmar
# tampoco se hace aqui. Sin emojis.
#
# Uso:
#   python3 tls/ocsp.py verifica \
#     --respuesta resp.der --hoja hoja.pem \
#     --emisora ca.pem [--exige-good] \
#     [--nonce-hex HEX] [--ahora EPOCH] \
#     [--desfase-seg 300] \
#     [--max-edad-dias 7]
# Salida: un JSON. Exit 0 si la respuesta
# es autentica y vigente (el estado va en
# "estado"; con --exige-good, revoked y
# unknown tambien salen 9), 9 si algo no
# calza, 2 de uso.
import base64, datetime, hashlib, json, math
import os, re, sys, time

OID_RSA = "1.2.840.113549.1.1.1"
OID_SHA256_RSA = "1.2.840.113549.1.1.11"
OID_EC = "1.2.840.10045.2.1"
OID_P256 = "1.2.840.10045.3.1.7"
OID_SHA256_ECDSA = "1.2.840.10045.4.3.2"
OID_BASIC_OCSP = "1.3.6.1.5.5.7.48.1.1"
OID_NONCE = "1.3.6.1.5.5.7.48.1.2"
OID_OCSP_SIGNING = "1.3.6.1.5.5.7.3.9"
OID_OCSP_NOCHECK = "1.3.6.1.5.5.7.48.1.5"
HASHES_CERTID = {
    "1.3.14.3.2.26": ("sha1", hashlib.sha1),
    "2.16.840.1.101.3.4.2.1":
        ("sha256", hashlib.sha256),
    "2.16.840.1.101.3.4.2.2":
        ("sha384", hashlib.sha384),
    "2.16.840.1.101.3.4.2.3":
        ("sha512", hashlib.sha512),
}
# Extensiones OCSP conocidas no criticas
# que se toleran y se reportan; cualquier
# otra critica se rechaza (la nonce es la
# unica critica que este validador entiende
# y exige cuando se le pide).
EXT_OCSP_CONOCIDAS = {
    OID_NONCE,
    "1.3.6.1.5.5.7.48.1.3",   # CRL references
    "1.3.6.1.5.5.7.48.1.4",   # acceptable resp.
    "1.3.6.1.5.5.7.48.1.6",   # archive cutoff
    "1.3.6.1.5.5.7.48.1.7",   # service locator
    "1.3.6.1.5.5.7.48.1.8",   # preferred sig algs
}
# Extensiones X.509 conocidas en certs; una
# critica fuera de esta lista se rechaza.
EXT_CERT_CONOCIDAS = {
    "2.5.29.9", "2.5.29.14", "2.5.29.15",
    "2.5.29.16", "2.5.29.17", "2.5.29.18",
    "2.5.29.19", "2.5.29.20", "2.5.29.21",
    "2.5.29.28", "2.5.29.29", "2.5.29.30",
    "2.5.29.31", "2.5.29.32", "2.5.29.33",
    "2.5.29.35", "2.5.29.36", "2.5.29.37",
    "2.5.29.46", "2.5.29.54",
    "1.3.6.1.5.5.7.1.1", "1.3.6.1.5.5.7.1.11",
    "1.3.6.1.5.5.7.48.1.5",  # OCSP NoCheck
    "2.16.840.1.113730.1.1",
}
P256_P = int("ffffffff000000010000000000000000"
             "00000000ffffffffffffffffffffffff", 16)
P256_A = P256_P - 3
P256_B = int("5ac635d8aa3a93e7b3ebbd55769886bc"
             "651d06b0cc53b0f63bce3c3e27d2604b", 16)
P256_GX = int("6b17d1f2e12c4247f8bce6e563a440f2"
              "77037d812deb33a0f4a13945d898c296", 16)
P256_GY = int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e16"
              "2bce33576b315ececbb6406837bf51f5", 16)
P256_N = int("ffffffff00000000ffffffffffffffff"
             "bce6faada7179e84f3b9cac2fc632551", 16)


class Falla(Exception):
    pass


def exige(cond, msg):
    if not cond:
        raise Falla(msg)


# --- DER estricto ---
MAX_PROFUNDIDAD_DER = 32
# Ningun entero del perfil (serial, razon,
# cRLNumber, modulo RSA-2048, r/s P-256)
# pasa de 512 B; sin cota, un entero de
# 20001 bits rompia el contrato JSON con
# ValueError en vez de vetar con Falla.
MAX_ENTERO_BYTES = 512


class Nodo:
    __slots__ = ("clase", "construido", "numero",
                 "contenido", "crudo", "_hijos",
                 "profundidad")

    def __init__(self, clase, construido, numero,
                 contenido, crudo, profundidad=0):
        self.clase = clase
        self.construido = construido
        self.numero = numero
        self.contenido = contenido
        self.crudo = crudo
        self._hijos = None
        self.profundidad = profundidad

    def hijos(self):
        exige(self.construido,
              "se esperaban hijos de un primitivo")
        if self._hijos is None:
            self._hijos = parse_todo(
                self.contenido, self.profundidad + 1)
        return self._hijos

    def es(self, clase, construido, numero):
        return (self.clase == clase
                and self.construido == construido
                and self.numero == numero)

    def desc(self):
        return (f"clase{self.clase}/"
                f"{'cons' if self.construido else 'prim'}"
                f"/{self.numero}")


def _valida_primitivo(nodo):
    c, n = nodo.contenido, nodo.numero
    if nodo.clase != 0:
        return
    if n == 1:  # BOOLEAN
        exige(len(c) == 1 and c[0] in (0, 0xFF),
              "BOOLEAN DER no canonico")
    elif n in (2, 10):  # INTEGER, ENUMERATED
        exige(len(c) >= 1, "INTEGER vacio")
        exige(len(c) == 1 or not (
            (c[0] == 0 and not c[1] & 0x80)
            or (c[0] == 0xFF and c[1] & 0x80)),
            "INTEGER DER no minimal")
    elif n == 3:  # BIT STRING
        exige(len(c) >= 1 and c[0] <= 7,
              "BIT STRING sin byte de bits libres")
        exige(len(c) > 1 or c[0] == 0,
              "BIT STRING vacio con bits libres")
        if c[0] and len(c) > 1:
            exige(c[-1] & ((1 << c[0]) - 1) == 0,
                  "BIT STRING: bits libres no cero")
    elif n == 5:  # NULL
        exige(len(c) == 0, "NULL con contenido")
    elif n == 6:  # OID
        exige(len(c) >= 1, "OID vacio")
        exige(not c[-1] & 0x80, "OID truncado")
        i = 1
        while i < len(c):
            exige(c[i] != 0x80, "OID no minimal")
            while c[i] & 0x80:
                i += 1
                exige(i < len(c), "OID truncado")
            i += 1
    elif n == 19:  # PrintableString
        exige(all(chr(b) in
                  "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                  "abcdefghijklmnopqrstuvwxyz"
                  "0123456789 '()+,-./:=?"
                  for b in c),
              "PrintableString fuera de alfabeto")
    elif n == 22:  # IA5String
        exige(all(b < 128 for b in c),
              "IA5String no ASCII")
    elif n == 12:  # UTF8String
        try:
            c.decode("utf-8")
        except UnicodeDecodeError:
            raise Falla("UTF8String invalido")


def parse_uno(datos, pos, profundidad=0):
    exige(profundidad < MAX_PROFUNDIDAD_DER,
          "DER demasiado anidado")
    exige(pos < len(datos), "DER truncado: sin tag")
    inicio = pos
    b0 = datos[pos]
    pos += 1
    clase = b0 >> 6
    construido = bool(b0 & 0x20)
    numero = b0 & 0x1F
    if numero == 0x1F:
        numero = 0
        primero = True
        while True:
            exige(pos < len(datos),
                  "DER truncado: tag largo")
            b = datos[pos]
            pos += 1
            exige(not (primero and b == 0x80),
                  "tag DER no minimal")
            primero = False
            numero = (numero << 7) | (b & 0x7F)
            exige(numero < 1 << 31, "tag enorme")
            if not b & 0x80:
                break
        exige(numero >= 31, "tag largo innecesario")
    exige(not (clase == 0 and numero == 0),
          "EOC no es DER")
    exige(pos < len(datos), "DER truncado: sin largo")
    lb = datos[pos]
    pos += 1
    if lb & 0x80:
        n = lb & 0x7F
        exige(n != 0, "largo indefinido no es DER")
        exige(n <= 4, "largo DER enorme")
        exige(pos + n <= len(datos),
              "DER truncado: largo")
        exige(datos[pos] != 0,
              "largo DER no minimal")
        largo = int.from_bytes(
            datos[pos:pos + n], "big")
        exige(largo >= 128,
              "largo largo innecesario en DER")
        pos += n
    else:
        largo = lb
    exige(pos + largo <= len(datos),
          "DER truncado: contenido")
    contenido = datos[pos:pos + largo]
    crudo = datos[inicio:pos + largo]
    nodo = Nodo(clase, construido, numero,
                contenido, crudo, profundidad)
    if construido:
        hijos = nodo.hijos()
        if clase == 0 and numero == 17:  # SET
            crudos = [h.crudo for h in hijos]
            exige(crudos == sorted(crudos),
                  "SET DER sin ordenar")
    else:
        _valida_primitivo(nodo)
    return nodo, pos + largo


def parse_todo(datos, profundidad=0):
    nodos, pos = [], 0
    while pos < len(datos):
        nodo, pos = parse_uno(datos, pos,
                              profundidad)
        nodos.append(nodo)
    return nodos


def parse_exacto(datos, que):
    exige(datos, f"{que}: vacio")
    nodo, pos = parse_uno(datos, 0)
    exige(pos == len(datos),
          f"{que}: basura tras el DER")
    return nodo


def espera(nodo, clase, construido, numero, que):
    exige(nodo.es(clase, construido, numero),
          f"{que}: se esperaba clase{clase}/"
          f"{numero}, llego {nodo.desc()}")
    return nodo


def seq(nodo, que):
    return espera(nodo, 0, True, 16, que).hijos()


def oid_de(nodo, que):
    espera(nodo, 0, False, 6, que)
    c = nodo.contenido
    exige(c, f"{que}: OID vacio")
    exige(len(c) <= 128, f"{que}: OID enorme")
    sub = []
    valor = 0
    largo = 0
    for b in c:
        if largo == 0:
            exige(b != 0x80,
                  f"{que}: arco OID no minimal")
        largo += 1
        exige(largo <= 19,
              f"{que}: arco OID enorme")
        valor = (valor << 7) | (b & 0x7F)
        exige(valor.bit_length() <= 128,
              f"{que}: arco OID enorme")
        if not b & 0x80:
            sub.append(valor)
            valor = 0
            largo = 0
    exige(largo == 0, f"{que}: OID truncado")
    exige(len(sub) <= 32,
          f"{que}: OID con demasiados arcos")
    primero = sub[0]
    if primero < 40:
        partes = [0, primero]
    elif primero < 80:
        partes = [1, primero - 40]
    else:
        partes = [2, primero - 80]
    partes.extend(sub[1:])
    return ".".join(str(p) for p in partes)


def entero(nodo, que):
    espera(nodo, 0, False, 2, que)
    exige(len(nodo.contenido) <= MAX_ENTERO_BYTES,
          f"{que}: entero enorme")
    return int.from_bytes(nodo.contenido, "big",
                          signed=True)


def enumerado(nodo, que):
    espera(nodo, 0, False, 10, que)
    exige(len(nodo.contenido) <= MAX_ENTERO_BYTES,
          f"{que}: enumerado enorme")
    return int.from_bytes(nodo.contenido, "big",
                          signed=True)


def octetos(nodo, que):
    espera(nodo, 0, False, 4, que)
    return nodo.contenido


def bits(nodo, que):
    espera(nodo, 0, False, 3, que)
    exige(nodo.contenido[0] == 0,
          f"{que}: BIT STRING con bits libres")
    return nodo.contenido[1:]


def tiempo(nodo, que, perfil=None):
    # UTCTime (23) o GeneralizedTime (24), DER:
    # con Z o desplazamiento, fraccion solo en
    # GeneralizedTime y sin cero final.
    exige(nodo.clase == 0 and not nodo.construido
          and nodo.numero in (23, 24),
          f"{que}: no es tiempo DER")
    try:
        texto = nodo.contenido.decode("ascii")
    except UnicodeDecodeError:
        raise Falla(f"{que}: tiempo no ASCII")
    if nodo.numero == 23:
        m = re.fullmatch(
            r"(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})"
            r"(\d{2})?(Z|[+-]\d{4})", texto)
        exige(m, f"{que}: UTCTime mal formado")
        anio = int(m.group(1))
        anio += 2000 if anio < 50 else 1900
        resto = m.groups()[1:]
    else:
        m = re.fullmatch(
            r"(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})"
            r"(\d{2})(\.\d+)?(Z|[+-]\d{4})", texto)
        exige(m, f"{que}: GeneralizedTime mal "
                 "formado")
        anio = int(m.group(1))
        resto = m.groups()[1:]
        if resto[5]:
            exige(not resto[5].endswith("0"),
                  f"{que}: fraccion DER con cero "
                  "final")
    mes, dia, hora, minuto = (int(resto[i])
                              for i in range(4))
    segundo = int(resto[4]) if resto[4] else 0
    zona = resto[-1]
    if perfil == "x509":
        # RFC 5280 4.1.2.5: Z, segundos siempre,
        # UTCTime hasta 2049 y GeneralizedTime
        # desde 2050, sin fraccion.
        exige(zona == "Z",
              f"{que}: tiempo X.509 sin Z")
        exige(resto[4] is not None,
              f"{que}: tiempo X.509 sin segundos")
        exige((nodo.numero == 23 and anio < 2050)
              or (nodo.numero == 24
                  and anio >= 2050),
              f"{que}: UTCTime/GeneralizedTime "
              "fuera de su rango X.509")
        exige(nodo.numero == 23 or not resto[5],
              f"{que}: fraccion en tiempo X.509")
    try:
        base = datetime.datetime(
            anio, mes, dia, hora, minuto, segundo,
            tzinfo=datetime.timezone.utc)
    except ValueError as e:
        raise Falla(f"{que}: fecha invalida: {e}")
    if zona != "Z":
        dh, dm = int(zona[1:3]), int(zona[3:5])
        exige(dh <= 23 and dm <= 59,
              f"{que}: desplazamiento invalido")
        delta = datetime.timedelta(hours=dh,
                                   minutes=dm)
        base += -delta if zona[0] == "+" else delta
    return base.timestamp()


def iso(epoch):
    return datetime.datetime.fromtimestamp(
        epoch, datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")


def algoritmo(nodo, que):
    # AlgorithmIdentifier ::= SEQUENCE
    # { algorithm OID, parameters ANY OPTIONAL }
    hijos = seq(nodo, que)
    exige(1 <= len(hijos) <= 2,
          f"{que}: AlgorithmIdentifier mal")
    return oid_de(hijos[0], que), (
        hijos[1] if len(hijos) == 2 else None)


def params_nulos_o_ausentes(params, que):
    if params is not None:
        espera(params, 0, False, 5, que)


# --- certificados ---
def lee_pem_o_der(ruta, que):
    datos = open(ruta, "rb").read()
    if b"-----BEGIN CERTIFICATE-----" in datos:
        m = re.search(
            rb"-----BEGIN CERTIFICATE-----"
            rb"([A-Za-z0-9+/=\s]+?)"
            rb"-----END CERTIFICATE-----", datos)
        exige(m, f"{que}: PEM mal formado")
        try:
            return base64.b64decode(
                re.sub(rb"\s", b"", m.group(1)),
                validate=True)
        except ValueError:
            raise Falla(f"{que}: PEM base64 invalido")
    return datos


def nombre_texto(nodo):
    # Name ::= SEQUENCE OF RDN (SET OF ATV)
    espera(nodo, 0, True, 16, "Name")
    cortos = {"2.5.4.3": "CN", "2.5.4.6": "C",
              "2.5.4.7": "L", "2.5.4.8": "ST",
              "2.5.4.10": "O", "2.5.4.11": "OU",
              "2.5.4.5": "serialNumber"}
    partes = []
    for rdn in nodo.hijos():
        espera(rdn, 0, True, 17, "RDN")
        exige(rdn.hijos(), "RDN vacio")
        for atv in rdn.hijos():
            hijos = seq(atv, "AttributeTypeAndValue")
            exige(len(hijos) == 2, "ATV mal formado")
            oid = oid_de(hijos[0], "ATV oid")
            valor_nodo = hijos[1]
            try:
                valor = valor_nodo.contenido.decode(
                    "utf-8")
            except UnicodeDecodeError:
                valor = valor_nodo.contenido.hex()
            partes.append(
                f"{cortos.get(oid, oid)}={valor}")
    return ",".join(partes)


def extensiones(nodo_seq, que, conocidas):
    # SEQUENCE OF Extension; devuelve
    # {oid: (critica, valor_bytes)} y rechaza
    # duplicadas y criticas desconocidas.
    salida = {}
    for ext in seq(nodo_seq, que):
        hijos = seq(ext, que + " Extension")
        exige(2 <= len(hijos) <= 3,
              f"{que}: Extension mal formada")
        oid = oid_de(hijos[0], que + " ext oid")
        exige(oid not in salida,
              f"{que}: extension duplicada {oid}")
        critica = False
        valor_nodo = hijos[-1]
        if len(hijos) == 3:
            espera(hijos[1], 0, False, 1,
                   que + " ext critical")
            critica = hijos[1].contenido == b"\xff"
            exige(critica,
                  f"{que}: critical FALSE en DER "
                  "debe omitirse")
        valor = octetos(valor_nodo,
                        que + " extnValue")
        if critica and oid not in conocidas:
            raise Falla(
                f"{que}: extension critica "
                f"desconocida {oid}")
        salida[oid] = (critica, valor)
    return salida


def basic_constraints(ext, que, obligatoria=False):
    # BasicConstraints ::= SEQUENCE {
    # cA BOOLEAN DEFAULT FALSE,
    # pathLenConstraint INTEGER OPTIONAL }
    # Forma exacta: [] (no CA), [TRUE] o
    # [TRUE, pathLen>=0]. Basura extra, cA
    # FALSE explicito o pathLen sin cA veta:
    # antes bc[0] bastaba y el resto se ignoraba.
    if "2.5.29.19" not in ext:
        exige(not obligatoria,
              f"{que}: sin basicConstraints")
        return (False, None)
    bc = seq(parse_exacto(ext["2.5.29.19"][1],
                          "basicConstraints"),
             "basicConstraints")
    exige(len(bc) <= 2,
          f"{que}: basicConstraints con campos "
          "extra")
    if not bc:
        return (False, None)
    exige(bc[0].es(0, False, 1),
          f"{que}: basicConstraints sin cA "
          "booleano primero")
    exige(bc[0].contenido == b"\xff",
          f"{que}: basicConstraints cA FALSE "
          "explicito no es DER")
    pathlen = None
    if len(bc) == 2:
        pathlen = entero(bc[1],
                         "pathLenConstraint")
        exige(0 <= pathlen
              and pathlen.bit_length() <= 31,
              f"{que}: pathLenConstraint invalido")
    return (True, pathlen)


def razon_revocacion(valor, que):
    # CRLReason RFC 5280: 7 no se usa.
    exige(valor in (0, 1, 2, 3, 4, 5, 6, 8, 9, 10),
          f"{que}: razon de revocacion "
          f"desconocida {valor}")
    return valor


def parse_cert(der, que):
    raiz = parse_exacto(der, que)
    hijos = seq(raiz, que)
    exige(len(hijos) == 3,
          f"{que}: Certificate sin 3 partes")
    tbs, alg_nodo, firma_nodo = hijos
    alg_oid, alg_params = algoritmo(
        alg_nodo, que + " signatureAlgorithm")
    firma = bits(firma_nodo, que + " signature")
    campos = seq(tbs, que + " tbsCertificate")
    i = 0
    version_num = 0
    if campos and campos[0].es(2, True, 0):
        version = campos[0].hijos()
        exige(len(version) == 1,
              f"{que}: version X.509 invalida")
        version_num = entero(version[0], "version")
        exige(version_num in (0, 1, 2),
              f"{que}: version X.509 invalida")
        i = 1
    exige(len(campos) >= i + 6,
          f"{que}: tbsCertificate corto")
    serial = entero(campos[i], que + " serial")
    exige(serial > 0
          and serial.bit_length() <= 160,
          f"{que}: serial no positivo o pasa "
          "de 20 octetos")
    alg_tbs_oid, alg_tbs_params = algoritmo(
        campos[i + 1], que + " tbs signature")
    exige(alg_tbs_oid == alg_oid
          and (alg_tbs_params is None)
          == (alg_params is None)
          and (alg_params is None
               or alg_tbs_params.crudo
               == alg_params.crudo),
          f"{que}: algoritmo tbs != externo")
    emisor_nodo = campos[i + 2]
    espera(emisor_nodo, 0, True, 16, que + " issuer")
    exige(emisor_nodo.hijos(),
          f"{que}: issuer vacio")
    vigencia = seq(campos[i + 3], que + " validity")
    exige(len(vigencia) == 2,
          f"{que}: validity mal formada")
    no_antes = tiempo(vigencia[0], que + " notBefore",
                      perfil="x509")
    no_despues = tiempo(vigencia[1],
                        que + " notAfter",
                        perfil="x509")
    exige(no_antes <= no_despues,
          f"{que}: vigencia invertida")
    sujeto_nodo = campos[i + 4]
    espera(sujeto_nodo, 0, True, 16, que + " subject")
    spki = campos[i + 5]
    spki_hijos = seq(spki, que + " spki")
    exige(len(spki_hijos) == 2, f"{que}: spki mal")
    clave_oid, clave_params = algoritmo(
        spki_hijos[0], que + " spki algorithm")
    clave_bits = bits(spki_hijos[1],
                      que + " subjectPublicKey")
    ext = {}
    ultimo_extra = 0
    for extra in campos[i + 6:]:
        exige(extra.clase == 2
              and extra.numero in (1, 2, 3)
              and extra.numero > ultimo_extra,
              f"{que}: campo tbs opcional fuera "
              f"de orden o duplicado "
              f"[{extra.numero}]")
        ultimo_extra = extra.numero
        if extra.numero in (1, 2):
            exige(not extra.construido,
                  f"{que}: uniqueIdentifier "
                  "construido")
            exige(version_num >= 1,
                  f"{que}: uniqueIdentifier en "
                  "certificado v1")
            c = extra.contenido
            exige(len(c) >= 2 and c[0] <= 7
                  and not (c[-1]
                           & ((1 << c[0]) - 1)),
                  f"{que}: uniqueIdentifier "
                  "vacio o BIT STRING malo")
            continue
        exige(extra.construido,
              f"{que}: [3] extensions primitivo")
        exige(version_num == 2,
              f"{que}: extensiones en "
              "certificado que no es v3")
        dentro = extra.hijos()
        exige(len(dentro) == 1,
              f"{que}: [3] extensions mal")
        ext = extensiones(
            dentro[0], que + " extensions",
            EXT_CERT_CONOCIDAS)
    if not sujeto_nodo.hijos():
        exige("2.5.29.17" in ext
              and ext["2.5.29.17"][0],
              f"{que}: subject vacio sin SAN "
              "critico")
    clave = parse_clave(clave_oid, clave_params,
                        clave_bits, que)
    return {
        "der": der, "tbs": tbs.crudo,
        "serial": serial, "alg_oid": alg_oid,
        "alg_params": alg_params, "firma": firma,
        "emisor_crudo": emisor_nodo.crudo,
        "emisor": nombre_texto(emisor_nodo),
        "sujeto_crudo": sujeto_nodo.crudo,
        "sujeto": nombre_texto(sujeto_nodo),
        "no_antes": no_antes,
        "no_despues": no_despues,
        "clave": clave, "clave_bits": clave_bits,
        "extensiones": ext,
        "version": version_num,
    }


def _primos_hasta(n):
    criba = bytearray(b"\x01") * (n + 1)
    criba[0:2] = b"\x00\x00"
    for i in range(2, int(n ** 0.5) + 1):
        if criba[i]:
            paso = i
            inicio = i * i
            criba[inicio:n + 1:paso] = \
                b"\x00" * ((n - inicio) // paso + 1)
    return [i for i in range(n + 1) if criba[i]]


_PRODUCTO_PRIMOS_CHICOS = 1
for _p in _primos_hasta(1000):
    _PRODUCTO_PRIMOS_CHICOS *= _p


def _es_probable_primo(n):
    if n < 2:
        return False
    for p in _primos_hasta(100):
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    crudo = n.to_bytes((n.bit_length() + 7) // 8,
                       "big")
    for i in range(24):
        semilla = hashlib.sha256(
            crudo + bytes([i])).digest()
        a = 2 + int.from_bytes(semilla, "big") \
            % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _raiz_entera(n, k):
    x = 1 << ((n.bit_length() + k - 1) // k)
    while True:
        y = ((k - 1) * x + n // x ** (k - 1)) // k
        if y >= x:
            break
        x = y
    while pow(x + 1, k) <= n:
        x += 1
    while pow(x, k) > n:
        x -= 1
    return x


def _valida_modulo_rsa(n, que):
    # Ultima linea contra claves debiles que
    # una CA haya firmado: con n primo,
    # phi(n)=n-1 y cualquiera calcula
    # d=e^-1 mod (n-1) y firma como el
    # delegado/hoja. No se puede probar
    # n=p*q equilibrado desde la publica;
    # si se veta lo factorable obvio: par,
    # factor <=1000, potencia perfecta, primo.
    exige(n % 2 == 1,
          f"{que}: modulo RSA par")
    exige(math.gcd(n, _PRODUCTO_PRIMOS_CHICOS)
          == 1,
          f"{que}: modulo RSA con factor chico")
    for k in _primos_hasta(127):
        if k >= n.bit_length():
            break
        if pow(_raiz_entera(n, k), k) == n:
            raise Falla(
                f"{que}: modulo RSA es potencia "
                f"perfecta ^{k}")
    exige(not _es_probable_primo(n),
          f"{que}: modulo RSA primo: forjable "
          "sin la privada")


def parse_clave(oid, params, clave_bits, que):
    if oid == OID_RSA:
        params_nulos_o_ausentes(
            params, que + " rsaEncryption params")
        hijos = seq(parse_exacto(
            clave_bits, que + " RSAPublicKey"),
            que + " RSAPublicKey")
        exige(len(hijos) == 2,
              f"{que}: RSAPublicKey mal formada")
        n = entero(hijos[0], que + " modulus")
        e = entero(hijos[1], que + " exponent")
        exige(n.bit_length() == 2048,
              f"{que}: RSA no es 2048 bits")
        exige(e >= 3 and e % 2 == 1
              and e.bit_length() <= 32,
              f"{que}: exponente RSA invalido "
              "o enorme")
        _valida_modulo_rsa(n, que)
        return {"tipo": "rsa", "n": n, "e": e}
    if oid == OID_EC:
        exige(params is not None
              and oid_de(params, que + " curva")
              == OID_P256,
              f"{que}: curva EC no es P-256")
        exige(len(clave_bits) == 65
              and clave_bits[0] == 4,
              f"{que}: punto EC no comprimido "
              "P-256 esperado")
        x = int.from_bytes(clave_bits[1:33], "big")
        y = int.from_bytes(clave_bits[33:65], "big")
        exige(0 <= x < P256_P and 0 <= y < P256_P
              and (y * y - (x * x * x
                            + P256_A * x
                            + P256_B)) % P256_P == 0,
              f"{que}: punto EC fuera de P-256")
        return {"tipo": "ec", "x": x, "y": y}
    raise Falla(f"{que}: clave publica ajena "
                f"({oid}); solo RSA-2048 o "
                "ECDSA P-256")


# --- verificacion de firmas SHA-256 ---
def verifica_rsa_sha256(clave, mensaje, firma, que):
    n, e = clave["n"], clave["e"]
    exige(len(firma) == 256,
          f"{que}: firma RSA no mide 256 B")
    s = int.from_bytes(firma, "big")
    exige(s < n, f"{que}: firma RSA >= modulo")
    em = pow(s, e, n).to_bytes(256, "big")
    digest = hashlib.sha256(mensaje).digest()
    sufijo = bytes.fromhex(
        "3031300d060960864801650304020105000420")
    esperado = (b"\x00\x01"
                + b"\xff" * (256 - len(sufijo)
                             - 32 - 3)
                + b"\x00" + sufijo + digest)
    exige(em == esperado,
          f"{que}: firma RSA-2048/SHA-256 "
          "no verifica")


def _suma_p256(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if p == q:
        lam = (3 * x1 * x1 + P256_A) * pow(
            2 * y1, -1, P256_P) % P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1,
                              P256_P) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def _mult_p256(k, punto):
    resultado = None
    sumando = punto
    while k:
        if k & 1:
            resultado = _suma_p256(resultado,
                                   sumando)
        sumando = _suma_p256(sumando, sumando)
        k >>= 1
    return resultado


def verifica_ecdsa_sha256(clave, mensaje, firma_der,
                          que):
    hijos = seq(parse_exacto(firma_der, que), que)
    exige(len(hijos) == 2,
          f"{que}: Ecdsa-Sig-Value mal formada")
    r = entero(hijos[0], que + " r")
    s = entero(hijos[1], que + " s")
    exige(1 <= r < P256_N and 1 <= s < P256_N,
          f"{que}: r/s fuera de rango P-256")
    z = int.from_bytes(
        hashlib.sha256(mensaje).digest(), "big")
    w = pow(s, -1, P256_N)
    punto = _suma_p256(
        _mult_p256(z * w % P256_N,
                   (P256_GX, P256_GY)),
        _mult_p256(r * w % P256_N,
                   (clave["x"], clave["y"])))
    exige(punto is not None
          and punto[0] % P256_N == r,
          f"{que}: firma ECDSA P-256/SHA-256 "
          "no verifica")


def verifica_firma(clave_emisora, alg_oid, params,
                   mensaje, firma, que):
    # Solo dos parejas, consistentes con la
    # clave emisora; cualquier otro algoritmo
    # (SHA-384, RSA-PSS, Ed25519...) sale 9.
    if clave_emisora["tipo"] == "rsa":
        exige(alg_oid == OID_SHA256_RSA,
              f"{que}: algoritmo ajeno {alg_oid}; "
              "emisora RSA exige "
              "sha256WithRSAEncryption")
        params_nulos_o_ausentes(params,
                                que + " params")
        verifica_rsa_sha256(clave_emisora, mensaje,
                            firma, que)
        return "sha256WithRSAEncryption"
    exige(alg_oid == OID_SHA256_ECDSA,
          f"{que}: algoritmo ajeno {alg_oid}; "
          "emisora EC exige ecdsa-with-SHA256")
    exige(params is None,
          f"{que}: ecdsa-with-SHA256 con "
          "parametros no permitidos")
    verifica_ecdsa_sha256(clave_emisora, mensaje,
                          firma, que)
    return "ecdsa-with-SHA256"


# --- OCSP ---
def valida_delegado(delegado, emisora, ahora,
                    desfase):
    # RFC 6960 4.2.2.2: el certificado del
    # responder delegado lo emite la CA que
    # emitio la hoja y trae EKU
    # id-kp-OCSPSigning. Todo fail-closed.
    exige(delegado["emisor_crudo"]
          == emisora["sujeto_crudo"],
          "delegado OCSP no emitido por la "
          "emisora de la hoja")
    verifica_firma(emisora["clave"],
                   delegado["alg_oid"],
                   delegado["alg_params"],
                   delegado["tbs"],
                   delegado["firma"],
                   "firma del delegado OCSP")
    exige(delegado["no_antes"] - desfase
          <= ahora
          <= delegado["no_despues"] + desfase,
          "delegado OCSP fuera de vigencia")
    ext = delegado["extensiones"]
    exige("2.5.29.37" in ext,
          "delegado OCSP sin extendedKeyUsage: "
          "id-kp-OCSPSigning ausente")
    usos = seq(parse_exacto(ext["2.5.29.37"][1],
                            "extKeyUsage"),
               "extKeyUsage")
    oids = [oid_de(u, "extKeyUsage oid")
            for u in usos]
    exige(OID_OCSP_SIGNING in oids,
          "delegado OCSP sin id-kp-OCSPSigning "
          f"en EKU {oids}")
    if "2.5.29.15" in ext:
        ku = parse_exacto(ext["2.5.29.15"][1],
                          "delegado keyUsage")
        espera(ku, 0, False, 3,
               "delegado keyUsage")
        crudo = ku.contenido
        # digitalSignature es el bit 0 (0x80).
        exige(len(crudo) >= 2
              and crudo[1] & 0x80,
              "delegado OCSP keyUsage sin "
              "digitalSignature")
    ca_delegado, _pl = basic_constraints(
        ext, "delegado OCSP")
    exige(not ca_delegado,
          "delegado OCSP es CA: no es un "
          "responder delegado, es sub-CA")
    nocheck = OID_OCSP_NOCHECK in ext
    if nocheck:
        valor = parse_exacto(
            ext[OID_OCSP_NOCHECK][1],
            "OCSP NoCheck")
        espera(valor, 0, False, 5, "OCSP NoCheck")
    return {"sujeto": delegado["sujeto"],
            "serial": format(delegado["serial"],
                             "x"),
            "eku": oids,
            "ocsp_nocheck": nocheck}


def valida_ocsp(resp_der, hoja, emisora, ahora,
                desfase, max_edad, nonce_exigido):
    # La emisora tiene que ser CA y haber
    # firmado la hoja; si no, el CertID no
    # amarra nada.
    ext_emisora = emisora["extensiones"]
    ca_emisora, _pl = basic_constraints(
        ext_emisora, "emisora OCSP",
        obligatoria=True)
    exige(ca_emisora,
          "emisora no es CA (basicConstraints "
          "CA:TRUE ausente)")
    if "2.5.29.15" in ext_emisora:
        ku = parse_exacto(
            ext_emisora["2.5.29.15"][1], "keyUsage")
        espera(ku, 0, False, 3, "keyUsage")
        # keyCertSign es el bit 5 (0x04 del
        # primer byte de bits).
        crudo = ku.contenido
        exige(len(crudo) >= 2
              and crudo[1] & 0x04,
              "emisora keyUsage sin keyCertSign")
    exige(hoja["emisor_crudo"]
          == emisora["sujeto_crudo"],
          "la hoja no nombra a esta emisora")
    verifica_firma(emisora["clave"], hoja["alg_oid"],
                   hoja["alg_params"], hoja["tbs"],
                   hoja["firma"],
                   "firma de la hoja")
    raiz = parse_exacto(resp_der, "OCSPResponse")
    hijos = seq(raiz, "OCSPResponse")
    exige(1 <= len(hijos) <= 2,
          "OCSPResponse mal formada")
    estado_resp = enumerado(
        hijos[0], "responseStatus")
    exige(estado_resp == 0,
          f"responseStatus no es successful "
          f"({estado_resp})")
    exige(len(hijos) == 2,
          "successful sin responseBytes")
    espera(hijos[1], 2, True, 0, "responseBytes")
    dentro = hijos[1].hijos()
    exige(len(dentro) == 1,
          "responseBytes [0] mal formado")
    rb = seq(dentro[0], "ResponseBytes")
    exige(len(rb) == 2, "ResponseBytes mal formado")
    tipo = oid_de(rb[0], "responseType")
    exige(tipo == OID_BASIC_OCSP,
          f"responseType ajeno {tipo}; solo "
          "id-pkix-ocsp-basic")
    basic_der = octetos(rb[1], "response OCTET STRING")
    basic = parse_exacto(basic_der,
                         "BasicOCSPResponse")
    partes = seq(basic, "BasicOCSPResponse")
    exige(3 <= len(partes) <= 4,
          "BasicOCSPResponse mal formada")
    tbs, alg_nodo, firma_nodo = partes[:3]
    alg_oid, alg_params = algoritmo(
        alg_nodo, "OCSP signatureAlgorithm")
    firma = bits(firma_nodo, "OCSP signature")
    firmante = emisora
    firmante_tipo = "emisora"
    delegado_info = None
    if len(partes) == 4:
        espera(partes[3], 2, True, 0, "OCSP certs")
        dentro = partes[3].hijos()
        exige(len(dentro) == 1,
              "OCSP certs [0] mal formado")
        certs = seq(dentro[0], "OCSP certs")
        exige(len(certs) == 1,
              "OCSP certs: se exige exactamente "
              "un certificado (emisora o "
              "delegado unico); cadena de "
              "responder no soportada")
        if certs[0].crudo != emisora["der"]:
            delegado = parse_cert(
                certs[0].crudo, "delegado OCSP")
            delegado_info = valida_delegado(
                delegado, emisora, ahora, desfase)
            firmante = delegado
            firmante_tipo = "delegado"
    algoritmo_firma = verifica_firma(
        firmante["clave"], alg_oid, alg_params,
        tbs.crudo, firma, "firma OCSP")

    datos = seq(tbs, "ResponseData")
    i = 0
    if datos and datos[0].es(2, True, 0):
        version = datos[0].hijos()
        exige(len(version) == 1
              and entero(version[0],
                         "OCSP version") == 0,
              "version OCSP no es v1 (0)")
        i = 1
    exige(len(datos) >= i + 3,
          "ResponseData corta")
    responder = datos[i]
    if responder.es(2, True, 1):
        dentro = responder.hijos()
        exige(len(dentro) == 1
              and dentro[0].crudo
              == firmante["sujeto_crudo"],
              "responderID byName no es el "
              "firmante (emisora o delegado)")
        responder_tipo = "byName"
    elif responder.es(2, True, 2):
        dentro = responder.hijos()
        exige(len(dentro) == 1,
              "responderID byKey mal formado")
        clave_id = octetos(dentro[0],
                           "responderID byKey")
        exige(clave_id == hashlib.sha1(
            firmante["clave_bits"]).digest(),
              "responderID byKey no calza con "
              "la clave firmante")
        responder_tipo = "byKey"
    else:
        raise Falla("responderID ajeno: "
                    + responder.desc())
    producido = tiempo(datos[i + 1], "producedAt")
    respuestas = seq(datos[i + 2], "responses")
    exige(len(respuestas) == 1,
          "se exige exactamente una "
          "SingleResponse por respuesta")
    ext_respuesta = {}
    resto = datos[i + 3:]
    if resto:
        exige(len(resto) == 1
              and resto[0].es(2, True, 1),
              "ResponseData: campo inesperado")
        dentro = resto[0].hijos()
        exige(len(dentro) == 1,
              "responseExtensions [1] mal")
        ext_respuesta = extensiones(
            dentro[0], "responseExtensions",
            EXT_OCSP_CONOCIDAS | {OID_NONCE})

    single = seq(respuestas[0], "SingleResponse")
    exige(len(single) >= 3, "SingleResponse corta")
    cert_id = seq(single[0], "CertID")
    exige(len(cert_id) == 4, "CertID mal formado")
    hash_oid, hash_params = algoritmo(
        cert_id[0], "CertID hashAlgorithm")
    exige(hash_oid in HASHES_CERTID,
          f"CertID hashAlgorithm ajeno "
          f"{hash_oid}")
    params_nulos_o_ausentes(
        hash_params, "CertID hash params")
    hash_nombre, hash_fn = HASHES_CERTID[hash_oid]
    nombre_hash = octetos(cert_id[1],
                          "issuerNameHash")
    clave_hash = octetos(cert_id[2],
                         "issuerKeyHash")
    serial = entero(cert_id[3], "CertID serial")
    exige(0 < serial
          and serial.bit_length() <= 160,
          "CertID serial invalido")
    exige(nombre_hash == hash_fn(
        emisora["sujeto_crudo"]).digest(),
        "issuerNameHash no calza con la "
        "emisora")
    exige(clave_hash == hash_fn(
        emisora["clave_bits"]).digest(),
        "issuerKeyHash no calza con la "
        "clave emisora")
    exige(serial == hoja["serial"],
          "CertID serial no es el de la hoja")

    estado_nodo = single[1]
    detalle = {}
    if estado_nodo.es(2, False, 0):
        exige(estado_nodo.contenido == b"",
              "certStatus good mal formado")
        estado = "good"
    elif estado_nodo.es(2, True, 1):
        estado = "revoked"
        campos = estado_nodo.hijos()
        exige(1 <= len(campos) <= 2,
              "RevokedInfo mal formada")
        revocada = tiempo(campos[0],
                          "revocationTime")
        exige(revocada <= ahora + desfase,
              "revocationTime en el futuro")
        detalle["revocada_en"] = iso(revocada)
        if len(campos) == 2:
            espera(campos[1], 2, True, 0,
                   "revocationReason")
            dentro = campos[1].hijos()
            exige(len(dentro) == 1,
                  "revocationReason mal formado")
            detalle["razon"] = razon_revocacion(
                enumerado(dentro[0],
                          "revocationReason"),
                "revocationReason")
    elif estado_nodo.es(2, True, 2) or \
            estado_nodo.es(2, False, 2):
        # OpenSSL codifica UnknownInfo vacio
        # como [2] primitivo; con razon va
        # construido. Ambos se aceptan, otro
        # contenido primitivo no.
        estado = "unknown"
        if not estado_nodo.construido:
            exige(estado_nodo.contenido == b"",
                  "UnknownInfo primitivo con "
                  "contenido")
            campos = []
        else:
            campos = estado_nodo.hijos()
        exige(len(campos) <= 1,
              "UnknownInfo mal formada")
        if campos:
            espera(campos[0], 2, True, 0,
                   "unknown reason")
            dentro = campos[0].hijos()
            exige(len(dentro) == 1,
                  "unknown reason mal formado")
            detalle["razon"] = razon_revocacion(
                enumerado(dentro[0],
                          "unknown reason"),
                "unknown reason")
    else:
        raise Falla("certStatus ajeno: "
                    + estado_nodo.desc())

    este = tiempo(single[2], "thisUpdate")
    siguiente = None
    ext_single = None
    for extra in single[3:]:
        if extra.es(2, True, 0):
            exige(siguiente is None,
                  "nextUpdate duplicado")
            exige(ext_single is None,
                  "nextUpdate despues de "
                  "singleExtensions: orden "
                  "SingleResponse invalido")
            dentro = extra.hijos()
            exige(len(dentro) == 1,
                  "nextUpdate [0] mal formado")
            siguiente = tiempo(dentro[0],
                               "nextUpdate")
        elif extra.es(2, True, 1):
            exige(ext_single is None,
                  "singleExtensions duplicadas")
            dentro = extra.hijos()
            exige(len(dentro) == 1,
                  "singleExtensions [1] mal")
            ext_single = extensiones(
                dentro[0], "singleExtensions",
                EXT_OCSP_CONOCIDAS | {OID_NONCE})
        else:
            raise Falla("SingleResponse: campo "
                        "inesperado "
                        + extra.desc())
    exige(este <= ahora + desfase,
          "thisUpdate en el futuro")
    if siguiente is not None:
        exige(siguiente > este,
              "nextUpdate no pasa thisUpdate")
        exige(ahora <= siguiente + desfase,
              "respuesta OCSP vencida "
              "(nextUpdate paso)")
    # Frescura: max_edad manda siempre desde
    # thisUpdate; un nextUpdate lejano no
    # perdona evidencia vieja replayada.
    exige(ahora - este <= max_edad + desfase,
          "respuesta OCSP vieja (max-edad "
          "desde thisUpdate, aunque "
          "nextUpdate siga vigente)")
    exige(producido <= ahora + desfase,
          "producedAt en el futuro")
    exige(producido + desfase >= este,
          "producedAt antes de thisUpdate")
    if siguiente is not None:
        exige(producido <= siguiente + desfase,
              "producedAt despues de nextUpdate")
    exige(ahora - producido <= max_edad + desfase,
          "producedAt demasiado viejo "
          "(max-edad, aunque nextUpdate "
          "siga vigente)")

    for cert, que in ((hoja, "hoja"),
                      (emisora, "emisora")):
        exige(cert["no_antes"] - desfase <= ahora
              <= cert["no_despues"] + desfase,
              f"{que} fuera de vigencia al "
              "instante de validacion")

    if ext_single is None:
        ext_single = {}
    nonce = None
    for ext in (ext_respuesta, ext_single):
        if OID_NONCE in ext:
            exige(nonce is None,
                  "nonce duplicada")
            valor = parse_exacto(
                ext[OID_NONCE][1], "nonce ext")
            nonce = octetos(valor, "nonce value")
    if nonce_exigido is not None:
        exige(nonce is not None,
              "se exigio nonce y la respuesta "
              "no trae extension nonce")
        exige(nonce == nonce_exigido,
              "nonce no calza con la exigida")
    return {
        "ok": True,
        "estado": estado,
        "detalle": detalle,
        "serial": format(serial, "x"),
        "hoja": hoja["sujeto"],
        "emisora": emisora["sujeto"],
        "responder": responder_tipo,
        "firmante": firmante_tipo,
        "delegado": delegado_info,
        "algoritmo_firma": algoritmo_firma,
        "hash_certid": hash_nombre,
        "this_update": iso(este),
        "next_update": (iso(siguiente)
                        if siguiente else None),
        "produced_at": iso(producido),
        "nonce": nonce.hex() if nonce else None,
        "extensiones_respuesta":
            sorted(ext_respuesta),
        "extensiones_single": sorted(ext_single),
        "alcance": "validacion DER local de una "
                   "respuesta firmada por la "
                   "emisora o por su responder "
                   "delegado id-kp-OCSPSigning; "
                   "OCSP por red medido en "
                   "tls/ocsp_red.py y stapling en "
                   "tls/stapling.py y en el "
                   "handshake de signos, y C13 "
                   "sigue no_cumple",
    }


def main(argv):
    if argv[:1] != ["verifica"]:
        print(json.dumps(
            {"ok": False,
             "error": "uso: ocsp.py verifica "
                      "--respuesta resp.der "
                      "--hoja hoja.pem "
                      "--emisora ca.pem "
                      "[--exige-good] "
                      "[--nonce-hex HEX] "
                      "[--ahora EPOCH] "
                      "[--desfase-seg N] "
                      "[--max-edad-dias N]"},
            ensure_ascii=False))
        return 2
    opciones = {}
    exige_good = False
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--exige-good":
            exige_good = True
            i += 1
        elif a in ("--respuesta", "--hoja",
                   "--emisora", "--nonce-hex",
                   "--ahora", "--desfase-seg",
                   "--max-edad-dias") \
                and i + 1 < len(argv):
            opciones[a] = argv[i + 1]
            i += 2
        else:
            print(json.dumps(
                {"ok": False,
                 "error": f"opcion no valida: {a}"},
                ensure_ascii=False))
            return 2
    for requerida in ("--respuesta", "--hoja",
                      "--emisora"):
        if requerida not in opciones:
            print(json.dumps(
                {"ok": False,
                 "error": f"falta {requerida}"},
                ensure_ascii=False))
            return 2
    try:
        ahora = (float(opciones["--ahora"])
                 if "--ahora" in opciones
                 else time.time())
        desfase = float(opciones.get(
            "--desfase-seg", "300"))
        max_edad = float(opciones.get(
            "--max-edad-dias", "7")) * 86400
        exige(desfase >= 0 and max_edad > 0,
              "desfase/max-edad invalidos")
        nonce = None
        if "--nonce-hex" in opciones:
            nonce = bytes.fromhex(
                opciones["--nonce-hex"])
            exige(nonce, "nonce vacia")
        hoja = parse_cert(lee_pem_o_der(
            opciones["--hoja"], "hoja"), "hoja")
        emisora = parse_cert(lee_pem_o_der(
            opciones["--emisora"], "emisora"),
            "emisora")
        resp_der = open(opciones["--respuesta"],
                        "rb").read()
        resultado = valida_ocsp(
            resp_der, hoja, emisora, ahora,
            desfase, max_edad, nonce)
        if exige_good \
                and resultado["estado"] != "good":
            resultado["ok"] = False
            resultado["error"] = (
                "estado no es good: "
                + resultado["estado"])
            print(json.dumps(resultado,
                             ensure_ascii=False,
                             indent=2))
            return 9
    except (Falla, OSError, ValueError) as e:
        print(json.dumps(
            {"ok": False, "error": str(e)},
            ensure_ascii=False))
        return 9
    print(json.dumps(resultado, ensure_ascii=False,
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
