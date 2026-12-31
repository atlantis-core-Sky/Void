#!/usr/bin/env python3
# void v152: OCSP stapling TLS 1.3
# verificable (RFC 8446 4.2.2 y 4.4.2,
# RFC 6066 status_request, RFC 6960 OCSP,
# RFC 7633 must-staple). Solo biblioteca
# estandar, fail-closed, sin red propia:
# construye y valida la extension cliente
# status_request (tipo 5) en un ClientHello
# TLS 1.3 (registro o handshake crudo), y
# construye y valida el mensaje Certificate
# del servidor cuyo CertificateEntry de la
# hoja trae la extension status_request
# con el OCSPResponse DER grapado
# (CertificateStatus RFC 8446 4.4.2.1:
# status_type ocsp(1) + opaque<1..2^24-1>),
# reusando el
# validador DER de tls/ocsp.py contra
# hoja+emisora (firma de la emisora o de
# su responder delegado id-kp-OCSPSigning,
# CertID exacto, vigencia, nonce si se
# exige). La hoja del mensaje tiene que
# ser byte a byte la hoja dada y el
# contexto del Certificate de servidor
# tiene que venir vacio.
#
# Limites honestos: esto valida la
# estructura TLS 1.3 y la respuesta
# grapada ya obtenida; no es el handshake
# TLS de signos, no hace OCSP por red, no
# descifra el Certificate del cable (en
# TLS 1.3 viaja cifrado) y no cierra C13.
# El handshake real medido es OpenSSL
# s_server -status_file con s_client
# -status en la insignia tls_stapling de
# confianza/valida.py: ahi OpenSSL grapa
# el mismo DER que este validador acepta
# envuelto en CertificateEntry, y el
# ClientHello capturado de s_client
# -status pasa valida-solicitud aqui.
# status_request_v2 (RFC 6961, tipo 17)
# no se soporta: si viene, se reporta y
# no cuenta como status_request. Una
# sola respuesta grapada, solo en la
# hoja; grapada en intermedia sale 9.
# Verificar ECDSA en Python no es tiempo
# constante. Sin emojis.
#
# Uso:
#   python3 tls/stapling.py extension-cliente
#     [--responder-id-hex HEX]...
#     [--extension-solicitud TIPO:HEX]...
#   python3 tls/stapling.py client-hello
#     --salida ch.bin [--sni NOMBRE]
#     [--responder-id-hex HEX]...
#   python3 tls/stapling.py valida-solicitud
#     --client-hello ch.bin
#   python3 tls/stapling.py construye
#     --hoja hoja.pem --respuesta resp.der
#     --salida certificado.bin
#     [--intermedia inter.pem]...
#   python3 tls/stapling.py valida
#     --certificado certificado.bin
#     --hoja hoja.pem --emisora ca.pem
#     [--exige-good] [--exige-must-staple]
#     [--nonce-hex HEX] [--ahora EPOCH]
#     [--desfase-seg N] [--max-edad-dias N]
# Salida: un JSON. Exit 0 si calza, 9 si
# algo no calza, 2 de uso.
import hashlib, json, os, secrets, sys, time

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
import ocsp

Falla = ocsp.Falla
exige = ocsp.exige

EXT_STATUS_REQUEST = 5
EXT_STATUS_REQUEST_V2 = 17
EXT_SUPPORTED_VERSIONS = 43
EXT_SERVER_NAME = 0
OID_TLS_FEATURE = "1.3.6.1.5.5.7.1.24"


# --- lector estricto de bytes TLS ---
class Lector:
    def __init__(self, datos, que):
        self.datos = datos
        self.pos = 0
        self.que = que

    def resto(self):
        return len(self.datos) - self.pos

    def lee(self, n, que):
        exige(n >= 0 and self.resto() >= n,
              f"{self.que}: truncado en {que}")
        salida = self.datos[self.pos:self.pos + n]
        self.pos += n
        return salida

    def u8(self, que):
        return self.lee(1, que)[0]

    def u16(self, que):
        return int.from_bytes(self.lee(2, que),
                              "big")

    def u24(self, que):
        return int.from_bytes(self.lee(3, que),
                              "big")

    def vector(self, bytes_largo, que,
               minimo=0):
        if bytes_largo == 1:
            largo = self.u8(que + " largo")
        elif bytes_largo == 2:
            largo = self.u16(que + " largo")
        else:
            largo = self.u24(que + " largo")
        exige(largo >= minimo,
              f"{self.que}: {que} mas corto que "
              f"{minimo} B")
        return self.lee(largo, que)

    def fin(self):
        exige(self.resto() == 0,
              f"{self.que}: {self.resto()} B de "
              "basura al final")


def extensiones_tls(datos, que):
    # Extension extensions<0..2^16-1> ya sin
    # el largo externo: pares tipo u16 +
    # datos opaque<0..2^16-1>, sin duplicar
    # tipo y sin basura.
    lector = Lector(datos, que)
    salida = {}
    orden = []
    while lector.resto():
        tipo = lector.u16("tipo de extension")
        cuerpo = lector.vector(2, "datos de "
                               "extension")
        exige(tipo not in salida,
              f"{que}: extension duplicada "
              f"tipo {tipo}")
        salida[tipo] = cuerpo
        orden.append(tipo)
    lector.fin()
    return salida, orden


# --- extension cliente status_request ---
def construye_extension_cliente(responder_ids=(),
                                extensiones=()):
    # CertificateStatusRequest (RFC 6066):
    # status_type ocsp(1), responder_id_list
    # <0..2^16-1> de opaque<1..2^16-1>,
    # request_extensions <0..2^16-1>.
    lista = b""
    for rid in responder_ids:
        exige(1 <= len(rid) <= 0xFFFF,
              "responder_id vacio o enorme")
        lista += len(rid).to_bytes(2, "big") + rid
    exige(len(lista) <= 0xFFFF,
          "responder_id_list enorme")
    ext = b""
    vistos = set()
    for tipo, cuerpo in extensiones:
        exige(0 <= tipo <= 0xFFFF
              and tipo not in vistos
              and len(cuerpo) <= 0xFFFF,
              "extension de solicitud invalida "
              "o duplicada")
        vistos.add(tipo)
        ext += (tipo.to_bytes(2, "big")
                + len(cuerpo).to_bytes(2, "big")
                + cuerpo)
    exige(len(ext) <= 0xFFFF,
          "request_extensions enorme")
    datos = (b"\x01"
             + len(lista).to_bytes(2, "big") + lista
             + len(ext).to_bytes(2, "big") + ext)
    return (EXT_STATUS_REQUEST.to_bytes(2, "big")
            + len(datos).to_bytes(2, "big") + datos)


def valida_extension_cliente(datos):
    lector = Lector(datos, "status_request")
    tipo = lector.u8("status_type")
    exige(tipo == 1,
          f"status_type no es ocsp(1): {tipo}")
    lista = lector.vector(2, "responder_id_list")
    sub = Lector(lista, "responder_id_list")
    responder_ids = []
    while sub.resto():
        rid = sub.vector(2, "responder_id",
                         minimo=1)
        responder_ids.append(rid.hex())
    sub.fin()
    ext_datos = lector.vector(2,
                              "request_extensions")
    lector.fin()
    ext, orden = extensiones_tls(
        ext_datos, "request_extensions")
    return {"status_type": "ocsp",
            "responder_ids": responder_ids,
            "request_extensions": orden}


def construye_client_hello(sni="void.local",
                           responder_ids=(),
                           extensiones_solicitud=()):
    # ClientHello TLS 1.3 minimo pero real:
    # supported_versions 0304, key_share
    # x25519 de 32 B al azar (la clave no se
    # usa: esto prueba la estructura y la
    # solicitud, no un handshake de signos),
    # signature_algorithms, SNI y
    # status_request. Registro handshake.
    exige(sni and len(sni) <= 253
          and all(32 < ord(c) < 127 for c in sni),
          "SNI invalido")
    nombre = sni.encode("ascii")
    sni_datos = (b"\x00"
                 + len(nombre).to_bytes(2, "big")
                 + nombre)
    sni_ext = (EXT_SERVER_NAME.to_bytes(2, "big")
               + (len(sni_datos) + 2).to_bytes(
                   2, "big")
               + len(sni_datos).to_bytes(2, "big")
               + sni_datos)
    versiones = b"\x03\x04"
    sv_ext = (EXT_SUPPORTED_VERSIONS.to_bytes(
        2, "big")
        + (len(versiones) + 1).to_bytes(2, "big")
        + bytes([len(versiones)]) + versiones)
    grupos = b"\x00\x1d"  # x25519
    grupos_ext = ((10).to_bytes(2, "big")
                  + (len(grupos) + 2).to_bytes(
                      2, "big")
                  + len(grupos).to_bytes(2, "big")
                  + grupos)
    firmas = b"\x08\x04\x04\x03\x08\x07"
    firmas_ext = ((13).to_bytes(2, "big")
                  + (len(firmas) + 2).to_bytes(
                      2, "big")
                  + len(firmas).to_bytes(2, "big")
                  + firmas)
    clave = secrets.token_bytes(32)
    share = b"\x00\x1d" + (32).to_bytes(2, "big") \
        + clave
    share_ext = ((51).to_bytes(2, "big")
                 + (len(share) + 2).to_bytes(
                     2, "big")
                 + len(share).to_bytes(2, "big")
                 + share)
    status_ext = construye_extension_cliente(
        responder_ids, extensiones_solicitud)
    ext = (sni_ext + sv_ext + grupos_ext
           + firmas_ext + share_ext + status_ext)
    suites = b"\x13\x01\x13\x02\x13\x03"
    cuerpo = (b"\x03\x03" + secrets.token_bytes(32)
              + b"\x00"
              + len(suites).to_bytes(2, "big")
              + suites
              + b"\x01\x00"
              + len(ext).to_bytes(2, "big") + ext)
    handshake = (b"\x01"
                 + len(cuerpo).to_bytes(3, "big")
                 + cuerpo)
    return (b"\x16\x03\x01"
            + len(handshake).to_bytes(2, "big")
            + handshake)


def _handshake_de(datos, que):
    # Acepta registro TLS handshake unico o
    # handshake crudo. Fragmentacion entre
    # registros no se soporta y se declara.
    if datos[:1] == b"\x16":
        lector = Lector(datos, que + " registro")
        tipo = lector.u8("tipo de registro")
        version = lector.lee(2, "version registro")
        exige(tipo == 22
              and version in (b"\x03\x01",
                              b"\x03\x02",
                              b"\x03\x03"),
              f"{que}: registro no es handshake "
              "TLS")
        cuerpo = lector.vector(2, "fragmento",
                               minimo=4)
        lector.fin()
        return cuerpo
    return datos


def valida_client_hello(datos):
    handshake = _handshake_de(datos, "ClientHello")
    lector = Lector(handshake, "ClientHello")
    exige(lector.u8("handshake type") == 1,
          "handshake no es ClientHello(1)")
    largo = lector.u24("handshake largo")
    cuerpo = lector.lee(largo, "ClientHello body")
    lector.fin()
    ch = Lector(cuerpo, "ClientHello")
    exige(ch.lee(2, "legacy_version") == b"\x03\x03",
          "legacy_version no es 0303")
    ch.lee(32, "random")
    sesion = ch.vector(1, "legacy_session_id")
    exige(len(sesion) <= 32,
          "legacy_session_id mayor de 32 B")
    suites = ch.vector(2, "cipher_suites",
                       minimo=2)
    exige(len(suites) % 2 == 0,
          "cipher_suites impar")
    compresion = ch.vector(1,
                           "legacy_compression",
                           minimo=1)
    exige(b"\x00" in compresion,
          "compresion null ausente")
    ext_datos = ch.vector(2, "extensions",
                          minimo=1)
    ch.fin()
    ext, orden = extensiones_tls(ext_datos,
                                 "ClientHello ext")
    exige(EXT_SUPPORTED_VERSIONS in ext,
          "sin supported_versions: no se "
          "prueba TLS 1.3")
    sv = Lector(ext[EXT_SUPPORTED_VERSIONS],
                "supported_versions")
    versiones_datos = sv.vector(1, "versiones",
                                minimo=2)
    sv.fin()
    exige(len(versiones_datos) % 2 == 0,
          "supported_versions impar")
    versiones = [versiones_datos[i:i + 2].hex()
                 for i in range(
                     0, len(versiones_datos), 2)]
    exige("0304" in versiones,
          "supported_versions sin TLS 1.3 "
          "(0304)")
    exige(EXT_STATUS_REQUEST in ext,
          "ClientHello sin status_request(5): "
          "el cliente no pidio stapling"
          + ("; trae status_request_v2(17), "
             "no soportado"
             if EXT_STATUS_REQUEST_V2 in ext
             else ""))
    solicitud = valida_extension_cliente(
        ext[EXT_STATUS_REQUEST])
    sni = None
    if EXT_SERVER_NAME in ext:
        sub = Lector(ext[EXT_SERVER_NAME],
                     "server_name")
        lista = sub.vector(2, "ServerNameList",
                           minimo=1)
        sub.fin()
        nombres = Lector(lista, "ServerNameList")
        while nombres.resto():
            tipo_nombre = nombres.u8("name_type")
            nombre = nombres.vector(
                2, "host_name", minimo=1)
            if tipo_nombre == 0:
                exige(sni is None,
                      "SNI host_name duplicado")
                exige(all(b < 128 for b in nombre),
                      "SNI host_name no ASCII")
                # v184: LDH estricto, NUL/control veto
                _s=nombre.decode("ascii","strict")
                _partes=_s.split(".")
                exige(len(_s)<=253 and not _s.endswith(".")
                      and all(1<=len(x)<=63 for x in _partes)
                      and all(all(c.isalnum() or c=="-" for c in x)
                              and not x.startswith("-")
                              and not x.endswith("-") for x in _partes)
                      and not all(x.isdigit() for x in _partes),
                      "SNI host_name no es DNS LDH")
                sni = nombre.decode("ascii",
                                    "strict")
        nombres.fin()
    return {"ok": True,
            "tls": "1.3",
            "supported_versions": versiones,
            "extensiones": orden,
            "sni": sni,
            "status_request": solicitud,
            "status_request_v2_presente":
                EXT_STATUS_REQUEST_V2 in ext,
            "alcance": "solicitud status_request "
                       "en ClientHello TLS 1.3 "
                       "validada en local; no es "
                       "un handshake de signos y "
                       "C13 sigue no_cumple"}


# --- mensaje Certificate con grapada ---
def construye_certificate(hoja_der, resp_der,
                          intermedias_der=()):
    exige(hoja_der and resp_der,
          "hoja/respuesta vacias")
    grapada = (b"\x01"
               + len(resp_der).to_bytes(3, "big")
               + resp_der)
    ext_hoja = (EXT_STATUS_REQUEST.to_bytes(2, "big")
                + len(grapada).to_bytes(2, "big")
                + grapada)
    entradas = b""
    for i, der in enumerate(
            (hoja_der,) + tuple(intermedias_der)):
        ext = ext_hoja if i == 0 else b""
        entradas += (len(der).to_bytes(3, "big")
                     + der
                     + len(ext).to_bytes(2, "big")
                     + ext)
    cuerpo = (b"\x00"
              + len(entradas).to_bytes(3, "big")
              + entradas)
    return (b"\x0b"
            + len(cuerpo).to_bytes(3, "big")
            + cuerpo)


def must_staple(hoja):
    # RFC 7633: extension TLS Feature con la
    # lista de features; status_request es 5.
    ext = hoja["extensiones"]
    if OID_TLS_FEATURE not in ext:
        return False
    lista = ocsp.seq(ocsp.parse_exacto(
        ext[OID_TLS_FEATURE][1], "tlsfeature"),
        "tlsfeature")
    features = [ocsp.entero(n, "tlsfeature valor")
                for n in lista]
    return EXT_STATUS_REQUEST in features


MAX_CERTIFICADOS_MENSAJE = 10


def _valida_eslabon(cert, hija, ahora, desfase,
                    ca_debajo, que):
    # cert tiene que ser la CA que firmo a
    # hija: nombre exacto, firma, vigencia,
    # basicConstraints CA:TRUE (+ pathLen) y
    # keyUsage keyCertSign si viene.
    exige(cert["sujeto_crudo"]
          == hija["emisor_crudo"],
          f"{que}: no es la emisora de la "
          "anterior en la cadena")
    ocsp.verifica_firma(
        cert["clave"], hija["alg_oid"],
        hija["alg_params"], hija["tbs"],
        hija["firma"], f"firma de {que}")
    exige(cert["no_antes"] - desfase <= ahora
          <= cert["no_despues"] + desfase,
          f"{que}: fuera de vigencia al "
          "instante de validacion")
    ext = cert["extensiones"]
    ca, pathlen = ocsp.basic_constraints(
        ext, que, obligatoria=True)
    exige(ca, f"{que}: basicConstraints sin "
              "CA:TRUE")
    if pathlen is not None:
        exige(pathlen >= ca_debajo,
              f"{que}: pathLenConstraint "
              "excedido por la cadena")
    if "2.5.29.15" in ext:
        ku = ocsp.parse_exacto(
            ext["2.5.29.15"][1], "keyUsage")
        ocsp.espera(ku, 0, False, 3, "keyUsage")
        # keyCertSign es el bit 5 (0x04).
        exige(len(ku.contenido) >= 2
              and ku.contenido[1] & 0x04,
              f"{que}: keyUsage sin "
              "keyCertSign")


def valida_certificate(datos, hoja, emisora,
                       ahora, desfase, max_edad,
                       nonce, exige_must_staple):
    handshake = _handshake_de(datos, "Certificate")
    lector = Lector(handshake, "Certificate")
    exige(lector.u8("handshake type") == 11,
          "handshake no es Certificate(11)")
    largo = lector.u24("handshake largo")
    cuerpo = lector.lee(largo, "Certificate body")
    lector.fin()
    cert = Lector(cuerpo, "Certificate")
    contexto = cert.vector(1,
                           "certificate_request_"
                           "context")
    exige(contexto == b"",
          "contexto no vacio: no es el "
          "Certificate de servidor (alcance "
          "stapling de servidor)")
    lista = cert.vector(3, "certificate_list",
                        minimo=1)
    cert.fin()
    entradas = Lector(lista, "certificate_list")
    grapada = None
    conteo = 0
    intermedias = []
    while entradas.resto():
        exige(conteo < MAX_CERTIFICADOS_MENSAJE,
              "Certificate con demasiados "
              "certificados (tope "
              f"{MAX_CERTIFICADOS_MENSAJE})")
        der = entradas.vector(3, "cert_data",
                              minimo=1)
        ext_datos = entradas.vector(
            2, "CertificateEntry extensions")
        ext, _orden = extensiones_tls(
            ext_datos, "CertificateEntry ext")
        if conteo == 0:
            exige(der == hoja["der"],
                  "la hoja del Certificate no "
                  "es byte a byte la hoja dada")
            exige(EXT_STATUS_REQUEST in ext,
                  "hoja sin extension "
                  "status_request(5): no hay "
                  "respuesta grapada")
            datos_ext = ext[EXT_STATUS_REQUEST]
            sub = Lector(datos_ext,
                         "status_request grapada")
            exige(sub.u8("status_type") == 1,
                  "status_type de la grapada no "
                  "es ocsp(1): CertificateStatus "
                  "mal formado")
            grapada = sub.vector(
                3, "OCSPResponse grapada",
                minimo=1)
            sub.fin()
        else:
            exige(EXT_STATUS_REQUEST not in ext,
                  "status_request grapada en "
                  "certificado no hoja: fuera "
                  "de alcance declarado")
            intermedias.append(ocsp.parse_cert(
                der, f"intermedia {conteo}"))
        conteo += 1
    entradas.fin()
    exige(conteo >= 1 and grapada,
          "Certificate sin entradas/grapada")
    # Las intermedias del mensaje se validan
    # como cadena desde la hoja: la primera
    # tiene que ser byte a byte la emisora
    # dada (como la hoja, y como fija
    # status_v2; una cross-signed con la
    # misma clave pero otro DER veta: si se
    # quiere admitir, relajar a sujeto+clave
    # es decision de diseno) y cada
    # siguiente la CA que firmo a la
    # anterior. El ancla sigue siendo la
    # emisora clavada por el llamante; la
    # cima no se ancla a ninguna raiz.
    hija = hoja
    for i, cert in enumerate(intermedias):
        if i == 0:
            exige(cert["der"] == emisora["der"],
                  "primera intermedia no es "
                  "byte a byte la emisora dada: "
                  "cadena ajena")
        _valida_eslabon(
            cert, hija, ahora, desfase, i,
            f"intermedia {i + 1}")
        hija = cert
    exige_must = must_staple(hoja)
    if exige_must_staple:
        exige(exige_must,
              "se exigio must-staple y la hoja "
              "no trae TLS Feature "
              "status_request(5)")
    resultado = ocsp.valida_ocsp(
        grapada, hoja, emisora, ahora, desfase,
        max_edad, nonce)
    resultado["stapling"] = {
        "extension": "status_request(5) en "
                     "CertificateEntry de la "
                     "hoja, TLS 1.3",
        "ocsp_response_bytes": len(grapada),
        "ocsp_response_sha256":
            hashlib.sha256(grapada).hexdigest(),
        "certificados_en_mensaje": conteo,
        "intermedias_validadas":
            len(intermedias),
        "cadena": [hoja["sujeto"]] + [
            c["sujeto"] for c in intermedias],
        "must_staple_en_hoja": exige_must,
    }
    resultado["alcance"] = (
        "respuesta OCSP grapada en la "
        "estructura Certificate TLS 1.3 "
        "validada en local contra "
        "hoja+emisora, con las intermedias "
        "del mensaje validadas como cadena "
        "desde la hoja (primera = emisora "
        "dada byte a byte; cima sin "
        "anclar a raiz); no es OCSP por red "
        "ni el handshake TLS de signos y "
        "C13 sigue no_cumple")
    return resultado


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
            raise ValueError(f"opcion no valida: {a}")
    return opciones, activas


def _una(opciones, nombre, requerida=True):
    valores = opciones.get(nombre, [])
    if requerida:
        exige(len(valores) == 1, f"falta {nombre}")
    return valores[0] if valores else None


def _responder_ids(opciones):
    return [bytes.fromhex(v) for v in
            opciones.get("--responder-id-hex", [])]


def _extensiones_solicitud(opciones):
    salida = []
    for v in opciones.get(
            "--extension-solicitud", []):
        tipo, sep, hexv = v.partition(":")
        exige(sep, "extension-solicitud debe "
                   "ser TIPO:HEX")
        salida.append((int(tipo),
                       bytes.fromhex(hexv)))
    return salida


def main(argv):
    uso = ("uso: stapling.py extension-cliente | "
           "client-hello --salida CH | "
           "valida-solicitud --client-hello CH | "
           "construye --hoja H --respuesta R "
           "--salida CERT | valida "
           "--certificado CERT --hoja H "
           "--emisora CA [--exige-good] "
           "[--exige-must-staple]")
    if not argv:
        print(json.dumps({"ok": False,
                          "error": uso},
                         ensure_ascii=False))
        return 2
    comando, resto = argv[0], argv[1:]
    try:
        if comando == "extension-cliente":
            op, _b = _opciones(
                resto,
                ("--responder-id-hex",
                 "--extension-solicitud"), ())
            ext = construye_extension_cliente(
                _responder_ids(op),
                _extensiones_solicitud(op))
            datos = ext[4:]
            print(json.dumps({
                "ok": True,
                "extension_hex": ext.hex(),
                "datos_hex": datos.hex(),
                "validada":
                    valida_extension_cliente(datos),
            }, ensure_ascii=False, indent=2))
            return 0
        if comando == "client-hello":
            op, _b = _opciones(
                resto,
                ("--salida", "--sni",
                 "--responder-id-hex",
                 "--extension-solicitud"), ())
            ch = construye_client_hello(
                _una(op, "--sni", False)
                or "void.local",
                _responder_ids(op),
                _extensiones_solicitud(op))
            salida = _una(op, "--salida")
            with open(salida, "wb") as f:
                f.write(ch)
            datos = valida_client_hello(ch)
            datos["archivo"] = salida
            datos["bytes"] = len(ch)
            print(json.dumps(datos,
                             ensure_ascii=False,
                             indent=2))
            return 0
        if comando == "valida-solicitud":
            op, _b = _opciones(
                resto, ("--client-hello",), ())
            datos = open(_una(op, "--client-hello"),
                         "rb").read()
            print(json.dumps(
                valida_client_hello(datos),
                ensure_ascii=False, indent=2))
            return 0
        if comando == "construye":
            op, _b = _opciones(
                resto,
                ("--hoja", "--respuesta",
                 "--salida", "--intermedia"), ())
            hoja_der = ocsp.lee_pem_o_der(
                _una(op, "--hoja"), "hoja")
            ocsp.parse_cert(hoja_der, "hoja")
            resp_der = open(
                _una(op, "--respuesta"), "rb").read()
            intermedias = [
                ocsp.lee_pem_o_der(ruta,
                                   "intermedia")
                for ruta in op.get("--intermedia",
                                   [])]
            mensaje = construye_certificate(
                hoja_der, resp_der, intermedias)
            salida = _una(op, "--salida")
            with open(salida, "wb") as f:
                f.write(mensaje)
            print(json.dumps({
                "ok": True, "archivo": salida,
                "bytes": len(mensaje),
                "sha256": hashlib.sha256(
                    mensaje).hexdigest(),
                "ocsp_response_bytes":
                    len(resp_der),
                "certificados": 1 + len(intermedias),
            }, ensure_ascii=False, indent=2))
            return 0
        if comando == "valida":
            op, banderas = _opciones(
                resto,
                ("--certificado", "--hoja",
                 "--emisora", "--nonce-hex",
                 "--ahora", "--desfase-seg",
                 "--max-edad-dias"),
                ("--exige-good",
                 "--exige-must-staple"))
            ahora = (float(_una(op, "--ahora",
                                False))
                     if "--ahora" in op
                     else time.time())
            desfase = float(_una(
                op, "--desfase-seg", False) or 300)
            max_edad = float(_una(
                op, "--max-edad-dias", False)
                or 7) * 86400
            exige(desfase >= 0 and max_edad > 0,
                  "desfase/max-edad invalidos")
            nonce = None
            if "--nonce-hex" in op:
                nonce = bytes.fromhex(
                    _una(op, "--nonce-hex"))
                exige(nonce, "nonce vacia")
            hoja = ocsp.parse_cert(
                ocsp.lee_pem_o_der(
                    _una(op, "--hoja"), "hoja"),
                "hoja")
            emisora = ocsp.parse_cert(
                ocsp.lee_pem_o_der(
                    _una(op, "--emisora"),
                    "emisora"), "emisora")
            datos = open(
                _una(op, "--certificado"),
                "rb").read()
            resultado = valida_certificate(
                datos, hoja, emisora, ahora,
                desfase, max_edad, nonce,
                "--exige-must-staple" in banderas)
            if "--exige-good" in banderas \
                    and resultado["estado"] != "good":
                resultado["ok"] = False
                resultado["error"] = (
                    "estado no es good: "
                    + resultado["estado"])
                print(json.dumps(
                    resultado, ensure_ascii=False,
                    indent=2))
                return 9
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
