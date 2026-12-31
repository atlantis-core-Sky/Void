#!/usr/bin/env python3
# void v157: status_request_v2 verificable
# (RFC 6961 extension 17, RFC 8446 4.2.2 y
# 4.4.2, RFC 6066 status_request, RFC 6960
# OCSP, RFC 7633 must-staple). Solo
# biblioteca estandar, fail-closed, sin red
# propia: construye y valida la extension
# cliente status_request_v2 en un
# ClientHello TLS 1.3 (registro o handshake
# crudo) y construye y valida el mensaje
# Certificate del servidor con respuestas
# grapadas segun lo pedido, reusando el
# validador DER de tls/ocsp.py contra cada
# certificado y su emisora (firma de la
# emisora o de su responder delegado
# id-kp-OCSPSigning, CertID exacto,
# vigencia, nonce si se exige).
#
# Estructura cliente (RFC 6961):
# CertificateStatusRequestListV2 es una
# lista <1..2^16-1> de items; cada
# CertificateStatusRequestItemV2 lleva
# status_type ocsp(1) u ocsp_multi(2) y un
# OCSPStatusRequest con responder_id_list
# <0..2^16-1> de opaque<1..2^16-1> y
# request_extensions <0..2^16-1>. Lista
# vacia, tipo desconocido, item duplicado
# y ocsp+ocsp_multi a la vez salen 9
# (perfil declarado: un solo item, porque
# ocsp pide solo la hoja y ocsp_multi pide
# la cadena; pedir ambos es incoherente).
# status_request(5) y status_request_v2(17)
# en el mismo ClientHello tambien sale 9.
#
# Respuesta en TLS 1.3 (perfil declarado):
# la hoja grapa en su CertificateEntry la
# extension status_request(5) con el
# OCSPResponse DER en opaque<1..2^24-1>,
# igual que v152; cada intermedia grapa en
# su CertificateEntry la extension
# status_request_v2(17) cuyo dato es un
# CertificateStatusResponseListV2
# <1..2^24-1> con exactamente un item
# ocsp_multi(2) y un OCSPResponseList
# <1..2^24-1> con exactamente un
# OCSPResponse opaque<1..2^24-1>, el de esa
# intermedia contra su emisora. La raiz,
# si viene en el mensaje, no grapa: grapada
# en la raiz sale 9. Segun lo pedido:
# ocsp exige grapada solo en la hoja y
# veta v2 en cualquier entrada;
# ocsp_multi exige hoja con 5 e intermedia
# con 17; ninguno veta cualquier grapada.
# Pedido y ausente, no pedido y grapado,
# duplicado, certificado equivocado o
# ajeno, truncado y basura salen 9.
#
# Limites honestos: valida la estructura
# TLS 1.3 y las respuestas ya obtenidas;
# no es el handshake TLS de signos, no
# hace OCSP por red y no descifra el
# Certificate del cable (en TLS 1.3 viaja
# cifrado). OpenSSL s_client no soporta
# status_request_v2 de forma util, asi que
# el ClientHello y el Certificate se
# construyen con este modulo y las
# respuestas OCSP son DER reales de
# openssl ocsp con claves frescas en la
# insignia tls_status_v2 de
# confianza/valida.py, declarado. Cadena
# fija hoja+intermedia+raiz de este
# perfil, no cadena de largo variable.
# Verificar ECDSA en Python no es tiempo
# constante. No cierra C13. Sin emojis.
#
# Uso:
#   python3 tls/status_v2.py
#     extension-cliente
#     [--tipo ocsp|ocsp-multi]
#     [--responder-id-hex HEX]...
#     [--extension-solicitud TIPO:HEX]...
#   python3 tls/status_v2.py client-hello
#     --salida ch.bin [--sni NOMBRE]
#     [--tipo ocsp|ocsp-multi|ninguno]
#     [--tambien-status-request]
#   python3 tls/status_v2.py
#     valida-solicitud --client-hello ch.bin
#   python3 tls/status_v2.py construye
#     --hoja hoja.pem --intermedia inter.pem
#     --salida certificado.bin
#     [--respuesta-hoja resp.der]
#     [--respuesta-intermedia resp.der]
#     [--raiz raiz.pem]
#   python3 tls/status_v2.py valida
#     --certificado certificado.bin
#     --hoja hoja.pem --intermedia inter.pem
#     --raiz raiz.pem
#     [--client-hello ch.bin |
#      --pidio ocsp|ocsp-multi|ninguno]
#     [--exige-good] [--exige-must-staple]
#     [--nonce-hex HEX] [--ahora EPOCH]
#     [--desfase-seg N] [--max-edad-dias N]
# Salida: un JSON. Exit 0 si calza, 9 si
# algo no calza, 2 de uso.
import hashlib, json, os, secrets, sys, time

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
import ocsp
import stapling

Falla = ocsp.Falla
exige = ocsp.exige
Lector = stapling.Lector
extensiones_tls = stapling.extensiones_tls

EXT_STATUS_REQUEST = 5
EXT_STATUS_REQUEST_V2 = 17
EXT_SUPPORTED_VERSIONS = 43
EXT_SERVER_NAME = 0
TIPOS = {1: "ocsp", 2: "ocsp_multi"}
TIPOS_INV = {"ocsp": 1, "ocsp-multi": 2,
             "ocsp_multi": 2}


# --- extension cliente status_request_v2 ---
def _ocsp_status_request(responder_ids,
                         extensiones):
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
    return (len(lista).to_bytes(2, "big") + lista
            + len(ext).to_bytes(2, "big") + ext)


def construye_extension_cliente(tipo=2,
                                responder_ids=(),
                                extensiones=()):
    exige(tipo in TIPOS,
          f"status_type desconocido: {tipo}")
    item = (bytes([tipo])
            + _ocsp_status_request(
                responder_ids, extensiones))
    exige(1 <= len(item) <= 0xFFFF,
          "item status_request_v2 enorme")
    datos = len(item).to_bytes(2, "big") + item
    return (EXT_STATUS_REQUEST_V2.to_bytes(
                2, "big")
            + len(datos).to_bytes(2, "big")
            + datos)


def valida_extension_cliente(datos):
    lector = Lector(datos, "status_request_v2")
    lista = lector.vector(
        2, "certificate_status_req_list",
        minimo=1)
    lector.fin()
    items_lector = Lector(
        lista, "certificate_status_req_list")
    items = []
    vistos = set()
    while items_lector.resto():
        tipo = items_lector.u8("status_type")
        exige(tipo in TIPOS,
              "status_type desconocido en "
              f"status_request_v2: {tipo}")
        exige(tipo not in vistos,
              "status_type duplicado en "
              f"status_request_v2: {tipo}")
        vistos.add(tipo)
        rid_datos = items_lector.vector(
            2, "responder_id_list")
        sub = Lector(rid_datos,
                     "responder_id_list")
        responder_ids = []
        while sub.resto():
            rid = sub.vector(2, "responder_id",
                             minimo=1)
            responder_ids.append(rid.hex())
        sub.fin()
        ext_datos = items_lector.vector(
            2, "request_extensions")
        ext, orden = extensiones_tls(
            ext_datos, "request_extensions")
        items.append({
            "status_type": TIPOS[tipo],
            "status_type_numero": tipo,
            "responder_ids": responder_ids,
            "request_extensions": orden})
    items_lector.fin()
    exige(items,
          "certificate_status_req_list vacia")
    exige(len(items) == 1,
          "ocsp y ocsp_multi a la vez en "
          "status_request_v2: perfil de un "
          "solo item, pedido incoherente")
    return {"items": items,
            "pedido": items[0]["status_type"]}


def construye_client_hello(sni="void.local",
                           tipo=2,
                           responder_ids=(),
                           extensiones_solicitud=(),
                           tambien_status=False):
    # ClientHello TLS 1.3 minimo pero real,
    # mismo esqueleto que tls/stapling.py:
    # supported_versions 0304, key_share
    # x25519 de 32 B al azar (no se usa:
    # prueba estructura y solicitud, no un
    # handshake de signos), grupos, firmas,
    # SNI y status_request_v2 segun tipo
    # (None = ninguno, pa' probar el veto
    # de grapada no pedida).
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
    grupos = b"\x00\x1d"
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
    share = b"\x00\x1d" + (32).to_bytes(2, "big") \
        + secrets.token_bytes(32)
    share_ext = ((51).to_bytes(2, "big")
                 + (len(share) + 2).to_bytes(
                     2, "big")
                 + len(share).to_bytes(2, "big")
                 + share)
    ext = (sni_ext + sv_ext + grupos_ext
           + firmas_ext + share_ext)
    if tambien_status:
        ext += stapling.construye_extension_cliente(
            responder_ids, extensiones_solicitud)
    if tipo is not None:
        ext += construye_extension_cliente(
            tipo, responder_ids,
            extensiones_solicitud)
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


def _parse_client_hello(datos):
    handshake = stapling._handshake_de(
        datos, "ClientHello")
    lector = Lector(handshake, "ClientHello")
    exige(lector.u8("handshake type") == 1,
          "handshake no es ClientHello(1)")
    largo = lector.u24("handshake largo")
    cuerpo = lector.lee(largo,
                        "ClientHello body")
    lector.fin()
    ch = Lector(cuerpo, "ClientHello")
    exige(ch.lee(2, "legacy_version")
          == b"\x03\x03",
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
    ext, orden = extensiones_tls(
        ext_datos, "ClientHello ext")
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
    return ext, orden, versiones, sni


def pedido_de_client_hello(datos):
    ext, orden, versiones, sni = \
        _parse_client_hello(datos)
    con_5 = EXT_STATUS_REQUEST in ext
    con_17 = EXT_STATUS_REQUEST_V2 in ext
    exige(not (con_5 and con_17),
          "status_request(5) y "
          "status_request_v2(17) a la vez en "
          "el ClientHello: pedido incoherente")
    solicitud = None
    if con_17:
        solicitud = valida_extension_cliente(
            ext[EXT_STATUS_REQUEST_V2])
        pedido = solicitud["pedido"]
    elif con_5:
        stapling.valida_extension_cliente(
            ext[EXT_STATUS_REQUEST])
        pedido = "ocsp"
    else:
        pedido = "ninguno"
    return {"pedido": pedido,
            "status_request_v2": solicitud,
            "status_request_presente": con_5,
            "extensiones": orden,
            "supported_versions": versiones,
            "sni": sni}


def valida_client_hello(datos):
    info = pedido_de_client_hello(datos)
    exige(info["status_request_v2"] is not None,
          "ClientHello sin "
          "status_request_v2(17): el cliente "
          "no pidio status v2")
    return {"ok": True,
            "tls": "1.3",
            "supported_versions":
                info["supported_versions"],
            "extensiones": info["extensiones"],
            "sni": info["sni"],
            "pedido": info["pedido"],
            "status_request_v2":
                info["status_request_v2"],
            "alcance": "solicitud "
                       "status_request_v2 en "
                       "ClientHello TLS 1.3 "
                       "validada en local; "
                       "OpenSSL s_client no la "
                       "soporta de forma util y "
                       "esto no es un handshake "
                       "de signos, C13 sigue "
                       "no_cumple"}


# --- mensaje Certificate con grapadas v2 ---
def _grapada_hoja(resp_der):
    # CertificateStatus: status_type ocsp(1)
    # + opaque<1..2^24-1> OCSPResponse.
    grapada = (b"\x01"
               + len(resp_der).to_bytes(3, "big")
               + resp_der)
    return (EXT_STATUS_REQUEST.to_bytes(2, "big")
            + len(grapada).to_bytes(2, "big")
            + grapada)


def _grapada_v2(resp_der, tipo=2):
    # CertificateStatusResponseListV2 con un
    # item: status_type + OCSPResponseList
    # (ocsp_multi) u OCSPResponse (ocsp).
    if tipo == 2:
        una = (len(resp_der).to_bytes(3, "big")
               + resp_der)
        cuerpo = (len(una).to_bytes(3, "big")
                  + una)
    else:
        cuerpo = (len(resp_der).to_bytes(3, "big")
                  + resp_der)
    item = bytes([tipo]) + cuerpo
    datos = len(item).to_bytes(3, "big") + item
    return (EXT_STATUS_REQUEST_V2.to_bytes(
                2, "big")
            + len(datos).to_bytes(2, "big")
            + datos)


def construye_certificate(hoja_der, resp_hoja,
                          intermedia_der,
                          resp_intermedia,
                          raiz_der=None,
                          v2_en_hoja=False,
                          status_en_intermedia=False,
                          tipo_resp_intermedia=2):
    # v2_en_hoja, status_en_intermedia y
    # tipo_resp_intermedia solo pa' construir
    # los vetos de certificado equivocado en
    # las pruebas; la forma correcta es hoja
    # con 5 e intermedia con 17 ocsp_multi.
    entradas = []
    if resp_hoja:
        ext_hoja = (_grapada_v2(resp_hoja)
                    if v2_en_hoja
                    else _grapada_hoja(resp_hoja))
    else:
        ext_hoja = b""
    entradas.append((hoja_der, ext_hoja))
    if resp_intermedia:
        ext_inter = (
            _grapada_hoja(resp_intermedia)
            if status_en_intermedia
            else _grapada_v2(
                resp_intermedia,
                tipo_resp_intermedia))
    else:
        ext_inter = b""
    entradas.append((intermedia_der, ext_inter))
    if raiz_der:
        entradas.append((raiz_der, b""))
    cuerpo_entradas = b""
    for der, ext in entradas:
        exige(der, "certificado vacio")
        cuerpo_entradas += (
            len(der).to_bytes(3, "big") + der
            + len(ext).to_bytes(2, "big") + ext)
    cuerpo = (b"\x00"
              + len(cuerpo_entradas).to_bytes(
                  3, "big")
              + cuerpo_entradas)
    return (b"\x0b"
            + len(cuerpo).to_bytes(3, "big")
            + cuerpo)


def _lee_grapada_hoja(datos_ext):
    sub = Lector(datos_ext,
                 "status_request grapada")
    exige(sub.u8("status_type") == 1,
          "status_type de la grapada no es "
          "ocsp(1): CertificateStatus mal "
          "formado")
    grapada = sub.vector(3, "OCSPResponse "
                            "grapada", minimo=1)
    sub.fin()
    return grapada


def _lee_grapada_v2(datos_ext):
    lector = Lector(datos_ext,
                    "status_request_v2 grapada")
    lista = lector.vector(
        3, "certificate_status_resp_list",
        minimo=1)
    lector.fin()
    items = Lector(
        lista, "certificate_status_resp_list")
    salida = []
    while items.resto():
        tipo = items.u8("status_type respuesta")
        exige(tipo in TIPOS,
              "status_type desconocido en la "
              f"respuesta v2: {tipo}")
        if tipo == 2:
            lista_resp = items.vector(
                3, "ocsp_response_list",
                minimo=1)
            sub = Lector(lista_resp,
                         "ocsp_response_list")
            respuestas = []
            while sub.resto():
                respuestas.append(sub.vector(
                    3, "OCSPResponse grapada",
                    minimo=1))
            sub.fin()
            exige(respuestas,
                  "ocsp_response_list vacia")
        else:
            respuestas = [items.vector(
                3, "OCSPResponse grapada",
                minimo=1)]
        salida.append((tipo, respuestas))
    items.fin()
    exige(salida,
          "certificate_status_resp_list vacia")
    return salida


def _must_staple(cert, tipo_ext):
    ext = cert["extensiones"]
    oid = stapling.OID_TLS_FEATURE
    if oid not in ext:
        return False
    lista = ocsp.seq(ocsp.parse_exacto(
        ext[oid][1], "tlsfeature"),
        "tlsfeature")
    features = [ocsp.entero(n, "tlsfeature valor")
                for n in lista]
    return tipo_ext in features


def _verifica_cadena(hoja, intermedia, raiz,
                     ahora, desfase):
    # Cadena completa siempre, pida lo que
    # pida el cliente: antes vigencia y
    # BC/KU solo llegaban de refilon via
    # valida_ocsp segun grapadas, y con
    # pedido ocsp/ninguno una raiz vencida o
    # no CA pasaba como cadena buena.
    for cert, que in ((hoja, "hoja"),
                      (intermedia, "intermedia"),
                      (raiz, "raiz")):
        exige(cert["no_antes"] - desfase <= ahora
              <= cert["no_despues"] + desfase,
              f"{que} fuera de vigencia al "
              "instante de validacion")
    ca_hoja, _pl = ocsp.basic_constraints(
        hoja["extensiones"], "hoja")
    exige(not ca_hoja,
          "hoja con basicConstraints CA:TRUE")
    for cert, que, minimo in (
            (intermedia, "intermedia", 0),
            (raiz, "raiz", 1)):
        ca, pathlen = ocsp.basic_constraints(
            cert["extensiones"], que,
            obligatoria=True)
        exige(ca, f"{que} no es CA "
                  "(basicConstraints CA:TRUE "
                  "ausente)")
        if pathlen is not None:
            exige(pathlen >= minimo,
                  f"{que} pathLenConstraint "
                  "excedido por la cadena")
        ext = cert["extensiones"]
        if "2.5.29.15" in ext:
            ku = ocsp.parse_exacto(
                ext["2.5.29.15"][1], "keyUsage")
            ocsp.espera(ku, 0, False, 3,
                        "keyUsage")
            exige(len(ku.contenido) >= 2
                  and ku.contenido[1] & 0x04,
                  f"{que} keyUsage sin "
                  "keyCertSign")
    exige(hoja["emisor_crudo"]
          == intermedia["sujeto_crudo"],
          "la hoja no nombra a la intermedia "
          "como emisora: cadena ajena")
    ocsp.verifica_firma(
        intermedia["clave"], hoja["alg_oid"],
        hoja["alg_params"], hoja["tbs"],
        hoja["firma"], "firma de la hoja")
    exige(intermedia["emisor_crudo"]
          == raiz["sujeto_crudo"],
          "la intermedia no nombra a la raiz "
          "como emisora: cadena ajena")
    ocsp.verifica_firma(
        raiz["clave"], intermedia["alg_oid"],
        intermedia["alg_params"],
        intermedia["tbs"], intermedia["firma"],
        "firma de la intermedia")
    exige(raiz["emisor_crudo"]
          == raiz["sujeto_crudo"],
          "la raiz no es autofirmada en este "
          "perfil hoja+intermedia+raiz")
    ocsp.verifica_firma(
        raiz["clave"], raiz["alg_oid"],
        raiz["alg_params"], raiz["tbs"],
        raiz["firma"], "firma de la raiz")


def valida_certificate(datos, hoja, intermedia,
                       raiz, pedido, ahora,
                       desfase, max_edad, nonce,
                       exige_must_staple):
    exige(pedido in ("ocsp", "ocsp_multi",
                     "ninguno"),
          f"pedido desconocido: {pedido}")
    _verifica_cadena(hoja, intermedia, raiz,
                     ahora, desfase)
    handshake = stapling._handshake_de(
        datos, "Certificate")
    lector = Lector(handshake, "Certificate")
    exige(lector.u8("handshake type") == 11,
          "handshake no es Certificate(11)")
    largo = lector.u24("handshake largo")
    cuerpo = lector.lee(largo,
                        "Certificate body")
    lector.fin()
    cert = Lector(cuerpo, "Certificate")
    contexto = cert.vector(
        1, "certificate_request_context")
    exige(contexto == b"",
          "contexto no vacio: no es el "
          "Certificate de servidor")
    lista = cert.vector(3, "certificate_list",
                        minimo=1)
    cert.fin()
    esperados = [("hoja", hoja),
                 ("intermedia", intermedia),
                 ("raiz", raiz)]
    entradas_lector = Lector(lista,
                             "certificate_list")
    entradas = []
    while entradas_lector.resto():
        der = entradas_lector.vector(
            3, "cert_data", minimo=1)
        ext_datos = entradas_lector.vector(
            2, "CertificateEntry extensions")
        ext, _orden = extensiones_tls(
            ext_datos, "CertificateEntry ext")
        entradas.append((der, ext))
    entradas_lector.fin()
    exige(2 <= len(entradas) <= 3,
          "Certificate sin hoja+intermedia "
          "(+raiz opcional) en este perfil: "
          f"{len(entradas)} entradas")
    for i, (der, _ext) in enumerate(entradas):
        nombre, esperado = esperados[i]
        exige(der == esperado["der"],
              f"la {nombre} del Certificate no "
              f"es byte a byte la {nombre} dada: "
              "certificado equivocado o ajeno")
    ext_hoja = entradas[0][1]
    ext_inter = entradas[1][1]
    ext_raiz = entradas[2][1] \
        if len(entradas) == 3 else {}
    for nombre, ext in (("hoja", ext_hoja),
                        ("intermedia", ext_inter),
                        ("raiz", ext_raiz)):
        if pedido == "ninguno":
            exige(EXT_STATUS_REQUEST not in ext
                  and EXT_STATUS_REQUEST_V2
                  not in ext,
                  f"grapada en la {nombre} sin "
                  "haberse pedido status: v2/5 "
                  "no pedido pero grapado")
    exige(EXT_STATUS_REQUEST_V2 not in ext_hoja,
          "status_request_v2 grapada en la "
          "hoja: en este perfil la hoja grapa "
          "con status_request(5), certificado "
          "equivocado")
    exige(EXT_STATUS_REQUEST not in ext_inter,
          "status_request(5) grapada en la "
          "intermedia: en este perfil la "
          "intermedia grapa con "
          "status_request_v2(17), certificado "
          "equivocado")
    exige(EXT_STATUS_REQUEST not in ext_raiz
          and EXT_STATUS_REQUEST_V2
          not in ext_raiz,
          "grapada en la raiz: certificado "
          "equivocado, la raiz no grapa")
    resp_hoja = resp_inter = None
    if pedido in ("ocsp", "ocsp_multi"):
        exige(EXT_STATUS_REQUEST in ext_hoja,
              "pedido status y la hoja no trae "
              "status_request(5) grapada: "
              "pedido y ausente")
        resp_hoja = _lee_grapada_hoja(
            ext_hoja[EXT_STATUS_REQUEST])
    if pedido == "ocsp":
        exige(EXT_STATUS_REQUEST_V2
              not in ext_inter,
              "pedido ocsp (solo hoja) y la "
              "intermedia trae "
              "status_request_v2 grapada: no "
              "pedido pero grapado")
    if pedido == "ocsp_multi":
        exige(EXT_STATUS_REQUEST_V2 in ext_inter,
              "pedido ocsp_multi y la "
              "intermedia no trae "
              "status_request_v2(17) grapada: "
              "pedido y ausente")
        items = _lee_grapada_v2(
            ext_inter[EXT_STATUS_REQUEST_V2])
        exige(len(items) == 1,
              "respuesta v2 de la intermedia "
              "con mas de un item: duplicado "
              "fuera del perfil")
        tipo_resp, respuestas = items[0]
        exige(tipo_resp == 2,
              "respuesta v2 de la intermedia "
              "con status_type ocsp(1) y no "
              "ocsp_multi(2): tipo no pedido "
              "en ese certificado")
        exige(len(respuestas) == 1,
              "ocsp_response_list de la "
              "intermedia con mas de una "
              "respuesta: una por certificado "
              "en este perfil")
        resp_inter = respuestas[0]
    must_hoja = _must_staple(
        hoja, EXT_STATUS_REQUEST)
    must_inter = _must_staple(
        intermedia, EXT_STATUS_REQUEST_V2)
    if exige_must_staple:
        exige(must_hoja,
              "se exigio must-staple y la hoja "
              "no trae TLS Feature "
              "status_request(5)")
        if pedido == "ocsp_multi":
            exige(must_inter,
                  "se exigio must-staple y la "
                  "intermedia no trae TLS "
                  "Feature "
                  "status_request_v2(17)")
    resultado = {"ok": True,
                 "pedido": pedido,
                 "certificados_en_mensaje":
                     len(entradas),
                 "must_staple": {
                     "hoja": must_hoja,
                     "intermedia": must_inter},
                 "grapadas": {}}
    estados = {}
    if resp_hoja is not None:
        datos_hoja = ocsp.valida_ocsp(
            resp_hoja, hoja, intermedia, ahora,
            desfase, max_edad, nonce)
        estados["hoja"] = datos_hoja["estado"]
        resultado["grapadas"]["hoja"] = {
            "extension": "status_request(5) "
                         "en CertificateEntry "
                         "de la hoja",
            "ocsp_response_bytes":
                len(resp_hoja),
            "ocsp_response_sha256":
                hashlib.sha256(
                    resp_hoja).hexdigest(),
            "estado": datos_hoja["estado"],
            "firmante": datos_hoja["firmante"],
            "delegado": datos_hoja["delegado"],
            "this_update":
                datos_hoja["this_update"],
            "next_update":
                datos_hoja["next_update"],
        }
    if resp_inter is not None:
        datos_inter = ocsp.valida_ocsp(
            resp_inter, intermedia, raiz,
            ahora, desfase, max_edad, nonce)
        estados["intermedia"] = \
            datos_inter["estado"]
        resultado["grapadas"]["intermedia"] = {
            "extension": "status_request_v2(17) "
                         "en CertificateEntry "
                         "de la intermedia, "
                         "item ocsp_multi(2)",
            "ocsp_response_bytes":
                len(resp_inter),
            "ocsp_response_sha256":
                hashlib.sha256(
                    resp_inter).hexdigest(),
            "estado": datos_inter["estado"],
            "firmante":
                datos_inter["firmante"],
            "delegado":
                datos_inter["delegado"],
            "this_update":
                datos_inter["this_update"],
            "next_update":
                datos_inter["next_update"],
        }
    resultado["estados"] = estados
    if not estados:
        resultado["estado"] = "sin_grapada"
    elif "revoked" in estados.values():
        resultado["estado"] = "revoked"
    elif "unknown" in estados.values():
        resultado["estado"] = "unknown"
    else:
        resultado["estado"] = "good"
    resultado["alcance"] = (
        "respuestas OCSP grapadas segun "
        "status_request_v2 en la estructura "
        "Certificate TLS 1.3 validadas en "
        "local contra cada certificado y su "
        "emisora; ClientHello/Certificate "
        "construidos con este modulo porque "
        "OpenSSL s_client no soporta "
        "status_request_v2 de forma util, "
        "respuestas DER reales de openssl "
        "ocsp; no es el handshake TLS de "
        "signos ni OCSP por red y C13 sigue "
        "no_cumple")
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
            raise ValueError(
                f"opcion no valida: {a}")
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


def _tipo(opciones, defecto="ocsp-multi"):
    valor = _una(opciones, "--tipo", False) \
        or defecto
    if valor == "ninguno":
        return None
    exige(valor in TIPOS_INV,
          f"tipo desconocido: {valor}")
    return TIPOS_INV[valor]


def main(argv):
    uso = ("uso: status_v2.py "
           "extension-cliente | client-hello "
           "--salida CH | valida-solicitud "
           "--client-hello CH | construye "
           "--hoja H --intermedia I --salida "
           "CERT | valida --certificado CERT "
           "--hoja H --intermedia I --raiz R "
           "[--exige-good] "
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
                ("--tipo", "--responder-id-hex",
                 "--extension-solicitud"), ())
            tipo = _tipo(op)
            exige(tipo is not None,
                  "extension-cliente sin tipo")
            ext = construye_extension_cliente(
                tipo, _responder_ids(op),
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
            op, banderas = _opciones(
                resto,
                ("--salida", "--sni", "--tipo",
                 "--responder-id-hex",
                 "--extension-solicitud"),
                ("--tambien-status-request",))
            ch = construye_client_hello(
                _una(op, "--sni", False)
                or "void.local",
                _tipo(op),
                _responder_ids(op),
                _extensiones_solicitud(op),
                "--tambien-status-request"
                in banderas)
            salida = _una(op, "--salida")
            with open(salida, "wb") as f:
                f.write(ch)
            info = pedido_de_client_hello(ch) \
                if "--tambien-status-request" \
                not in banderas else {
                    "pedido": "incoherente",
                    "status_request_v2": None}
            print(json.dumps({
                "ok": True, "archivo": salida,
                "bytes": len(ch),
                "pedido": info["pedido"],
                "status_request_v2":
                    info["status_request_v2"],
            }, ensure_ascii=False, indent=2))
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
            op, banderas = _opciones(
                resto,
                ("--hoja", "--intermedia",
                 "--raiz", "--respuesta-hoja",
                 "--respuesta-intermedia",
                 "--salida",
                 "--tipo-respuesta-intermedia"),
                ("--v2-en-hoja",
                 "--status-en-intermedia"))
            hoja_der = ocsp.lee_pem_o_der(
                _una(op, "--hoja"), "hoja")
            ocsp.parse_cert(hoja_der, "hoja")
            inter_der = ocsp.lee_pem_o_der(
                _una(op, "--intermedia"),
                "intermedia")
            ocsp.parse_cert(inter_der,
                            "intermedia")
            raiz_der = None
            if "--raiz" in op:
                raiz_der = ocsp.lee_pem_o_der(
                    _una(op, "--raiz"), "raiz")
                ocsp.parse_cert(raiz_der, "raiz")
            resp_hoja = None
            if "--respuesta-hoja" in op:
                resp_hoja = open(
                    _una(op, "--respuesta-hoja"),
                    "rb").read()
                exige(resp_hoja,
                      "respuesta hoja vacia")
            resp_inter = None
            if "--respuesta-intermedia" in op:
                resp_inter = open(
                    _una(op,
                         "--respuesta-intermedia"),
                    "rb").read()
                exige(resp_inter,
                      "respuesta intermedia "
                      "vacia")
            tipo_resp = int(_una(
                op, "--tipo-respuesta-intermedia",
                False) or 2)
            mensaje = construye_certificate(
                hoja_der, resp_hoja, inter_der,
                resp_inter, raiz_der,
                "--v2-en-hoja" in banderas,
                "--status-en-intermedia"
                in banderas,
                tipo_resp)
            salida = _una(op, "--salida")
            with open(salida, "wb") as f:
                f.write(mensaje)
            print(json.dumps({
                "ok": True, "archivo": salida,
                "bytes": len(mensaje),
                "sha256": hashlib.sha256(
                    mensaje).hexdigest(),
                "certificados":
                    3 if raiz_der else 2,
                "grapada_hoja": bool(resp_hoja),
                "grapada_intermedia":
                    bool(resp_inter),
            }, ensure_ascii=False, indent=2))
            return 0
        if comando == "valida":
            op, banderas = _opciones(
                resto,
                ("--certificado", "--hoja",
                 "--intermedia", "--raiz",
                 "--client-hello", "--pidio",
                 "--nonce-hex", "--ahora",
                 "--desfase-seg",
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
            pedido = None
            if "--client-hello" in op:
                datos_ch = open(
                    _una(op, "--client-hello"),
                    "rb").read()
                pedido = pedido_de_client_hello(
                    datos_ch)["pedido"]
            if "--pidio" in op:
                pedido_explicito = _una(op,
                                        "--pidio")
                exige(pedido_explicito in
                      ("ocsp", "ocsp-multi",
                       "ocsp_multi", "ninguno"),
                      "pidio desconocido: "
                      + pedido_explicito)
                pedido_explicito = \
                    pedido_explicito.replace(
                        "-", "_")
                exige(pedido is None
                      or pedido
                      == pedido_explicito,
                      "--pidio no calza con el "
                      "ClientHello dado")
                pedido = pedido_explicito
            exige(pedido is not None,
                  "falta --client-hello o "
                  "--pidio: sin pedido declarado "
                  "no se valida grapada v2")
            hoja = ocsp.parse_cert(
                ocsp.lee_pem_o_der(
                    _una(op, "--hoja"), "hoja"),
                "hoja")
            intermedia = ocsp.parse_cert(
                ocsp.lee_pem_o_der(
                    _una(op, "--intermedia"),
                    "intermedia"), "intermedia")
            raiz = ocsp.parse_cert(
                ocsp.lee_pem_o_der(
                    _una(op, "--raiz"), "raiz"),
                "raiz")
            datos = open(
                _una(op, "--certificado"),
                "rb").read()
            resultado = valida_certificate(
                datos, hoja, intermedia, raiz,
                pedido, ahora, desfase,
                max_edad, nonce,
                "--exige-must-staple" in banderas)
            if "--exige-good" in banderas:
                exige(resultado["estados"],
                      "se exigio good y no hay "
                      "grapada que medir")
                if resultado["estado"] != "good":
                    resultado["ok"] = False
                    resultado["error"] = (
                        "estado no es good: "
                        + json.dumps(
                            resultado["estados"]))
                    print(json.dumps(
                        resultado,
                        ensure_ascii=False,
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
