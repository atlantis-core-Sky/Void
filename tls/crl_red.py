#!/usr/bin/env python3
# void v155: CRL por red verificable
# (RFC 5280 CRL + RFC 5019 perfil HTTP).
# Solo biblioteca estandar, fail-closed.
# Descarga una CRL DER por HTTP/1.1 GET
# application/pkix-crl del destino clavado
# por URL explicita o por la unica URI del
# CRL Distribution Points (2.5.29.31) de la
# hoja, y la valida DER estricta reusando
# el parser y las firmas de tls/ocsp.py:
# CertificateList v2, algoritmo dentro y
# fuera consistente, emisor exacto igual
# al sujeto de la emisora, thisUpdate <=
# ahora <= nextUpdate con nextUpdate
# obligatorio, firma RSA-2048/SHA-256 o
# ECDSA P-256/SHA-256 de la emisora,
# extensiones criticas desconocidas
# rechazadas (conocidas declaradas: AKI,
# SKI, IDP, AIA, numero de CRL, delta,
# freshest, issuerAltName), entradas
# revocadas con serial y fecha, y estado
# de la hoja good/revoked. Sin delta CRL
# ni IDP particionado: una CRL delta o un
# IDP con restricciones de alcance sale 9
# en vez de fingirse completa.
#
# HTTP estricto: solo http (la CRL viaja
# en claro por diseno, la firma manda;
# https sale 9, no se finge), sin userinfo
# ni fragmento, sin redirecciones ni
# reintento, status 200 exacto,
# Content-Type application/pkix-crl
# exacto, cuerpo por Content-Length o
# chunked estricto con tope de bytes y sin
# basura tras el cuerpo, plazo total duro.
# La URL es el destino clavado por el
# operador (o el CDP firmado en la hoja
# con --desde-cdp, exactamente una URI);
# no hay descubrimiento, proxy, cache ni
# reintento escondido. Si la emisora no
# nombra a la hoja no se manda nada.
# Medido en valida contra CRL reales de
# OpenSSL (openssl ca -gencrl/-revoke)
# servidas por HTTP en loopback con claves
# frescas; eso no es un repositorio CRL
# publico de produccion ni cierra C13:
# faltan status_request_v2, cobertura TLS
# general, HRR/PSK/KeyUpdate, cadena de
# largo variable, rotacion en produccion
# y ECDSA en tiempo constante, y
# listo_para_1_0 sigue falso. El handshake
# de signos todavia no descarga CRL por
# red: usa la CRL del cwd que refresca el
# operador. Verificar ECDSA en Python no
# es tiempo constante. Sin emojis.
#
# Uso:
#   python3 tls/crl_red.py consulta \
#     --hoja hoja.pem --emisora ca.pem \
#     (--url http://127.0.0.1:8080/crl.der | \
#      --desde-cdp) [--exige-good] \
#     [--timeout-seg 5] \
#     [--max-crl-bytes 1048576] \
#     [--ahora EPOCH] [--desfase-seg 0] \
#     [--guarda-crl crl.der]
# Salida: un JSON. Exit 0 si la CRL por
# red es autentica y vigente (con
# --exige-good, revoked sale 9 con el
# estado en el JSON), 9 si algo no calza,
# 2 de uso. --guarda-crl solo escribe una
# CRL autentica.
import hashlib, json, os, re, socket, sys
import time, urllib.parse

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
import ocsp as ocsp_mod

Falla = ocsp_mod.Falla
exige = ocsp_mod.exige
OID_CDP = "2.5.29.31"
OID_AKI = "2.5.29.35"
OID_SKI = "2.5.29.14"
OID_IDP = "2.5.29.28"
OID_AIA = "1.3.6.1.5.5.7.1.1"
# Extensiones de CRL conocidas declaradas;
# cualquier otra critica se rechaza. Delta
# e IDP restringido se conocen pero no se
# soportan: salen 9 en valida_crl.
EXT_CRL_CONOCIDAS = {
    OID_AKI,                    # authorityKeyId
    OID_SKI,                    # subjectKeyId
    OID_IDP,                    # issuingDistPoint
    OID_AIA,                    # authorityInfoAccess
    "2.5.29.18",                # issuerAltName
    "2.5.29.20",                # cRLNumber
    "2.5.29.27",                # deltaCRLIndicator
    "2.5.29.46",                # freshestCRL
}
EXT_ENTRADA_CONOCIDAS = {
    "2.5.29.21",                # reasonCode
    "2.5.29.23",                # holdInstruction
    "2.5.29.24",                # invalidityDate
    "2.5.29.29",                # certificateIssuer
}
MAX_CABECERA = 16384


def url_desde_cdp(hoja):
    ext = hoja["extensiones"]
    exige(OID_CDP in ext,
          "la hoja no trae CRL Distribution "
          "Points")
    raiz = ocsp_mod.parse_exacto(
        ext[OID_CDP][1], "CRLDistributionPoints")
    uris = []
    for punto in ocsp_mod.seq(
            raiz, "CRLDistributionPoints"):
        campos = ocsp_mod.seq(
            punto, "DistributionPoint")
        exige(campos,
              "DistributionPoint vacio")
        for campo in campos:
            if campo.es(2, True, 0):
                dentro = campo.hijos()
                exige(len(dentro) == 1,
                      "distributionPoint [0] mal")
                nombre = dentro[0]
                exige(nombre.es(2, True, 0),
                      "solo fullName [0] en el "
                      "CDP; nombre relativo al "
                      "emisor no soportado")
                for general in nombre.hijos():
                    if general.es(2, False, 6):
                        try:
                            uris.append(
                                general.contenido
                                .decode("ascii"))
                        except UnicodeDecodeError:
                            raise Falla(
                                "URI del CDP no "
                                "ASCII")
            elif campo.es(2, False, 1) or \
                    campo.es(2, True, 1):
                raise Falla(
                    "CDP con reasons: CRL "
                    "particionada por razon no "
                    "soportada")
            elif campo.es(2, True, 2):
                raise Falla(
                    "CDP con cRLIssuer: CRL "
                    "indirecta no soportada")
            else:
                raise Falla(
                    "DistributionPoint: campo "
                    "inesperado " + campo.desc())
    exige(len(uris) == 1,
          f"CDP con {len(uris)} URIs; se exige "
          "exactamente una")
    return uris[0]


# --- validacion DER de la CRL ---
def _ski_de(cert):
    ext = cert["extensiones"]
    if OID_SKI not in ext:
        return None
    valor = ocsp_mod.parse_exacto(
        ext[OID_SKI][1], "subjectKeyIdentifier")
    return ocsp_mod.octetos(
        valor, "subjectKeyIdentifier")


def _revisa_aki(ext_crl, emisora):
    if OID_AKI not in ext_crl:
        return
    aki = ocsp_mod.seq(ocsp_mod.parse_exacto(
        ext_crl[OID_AKI][1],
        "authorityKeyIdentifier"),
        "authorityKeyIdentifier")
    vistos = set()
    for campo in aki:
        exige(campo.numero not in vistos,
              "authorityKeyIdentifier con campo "
              f"duplicado [{campo.numero}]")
        vistos.add(campo.numero)
        if campo.es(2, False, 0):
            ski = _ski_de(emisora)
            esperado = ski if ski is not None \
                else hashlib.sha1(
                    emisora["clave_bits"]).digest()
            exige(campo.contenido == esperado,
                  "AKI de la CRL no calza con "
                  "la clave emisora")
        elif campo.es(2, False, 2):
            exige(1 <= len(campo.contenido) <= 21,
                  "AKI serial enorme")
            serial = int.from_bytes(
                campo.contenido, "big",
                signed=True)
            exige(serial == emisora["serial"],
                  "AKI serial de la CRL no es "
                  "el de la emisora")
        elif campo.es(2, True, 1):
            continue  # authorityCertIssuer
        else:
            raise Falla(
                "authorityKeyIdentifier: campo "
                "inesperado " + campo.desc())


def _revisa_idp(ext_crl):
    if OID_IDP not in ext_crl:
        return
    idp = ocsp_mod.seq(ocsp_mod.parse_exacto(
        ext_crl[OID_IDP][1],
        "issuingDistributionPoint"),
        "issuingDistributionPoint")
    vistos = set()
    for campo in idp:
        exige(campo.numero not in vistos,
              "IDP con campo duplicado "
              f"[{campo.numero}]")
        vistos.add(campo.numero)
        if campo.es(2, True, 0):
            dentro = campo.hijos()
            exige(len(dentro) == 1
                  and dentro[0].es(2, True, 0),
                  "IDP distributionPoint sin "
                  "fullName [0] unico")
            continue
        raise Falla(
            "IDP con restricciones de alcance "
            "(onlyContains/reasons/indirect): "
            "CRL particionada no soportada")


MAX_EDAD_CRL_DEFECTO = 90 * 86400


def valida_crl(crl_der, hoja, emisora, ahora,
               desfase,
               max_edad=MAX_EDAD_CRL_DEFECTO):
    # La emisora tiene que ser CA con
    # cRLSign si declara keyUsage, haber
    # firmado la hoja, y ambas vigentes al
    # instante de validacion; si no, la CRL
    # no amarra nada.
    ext_emisora = emisora["extensiones"]
    ca_emisora, _pl = ocsp_mod.basic_constraints(
        ext_emisora, "emisora CRL",
        obligatoria=True)
    exige(ca_emisora,
          "emisora no es CA (basicConstraints "
          "CA:TRUE ausente)")
    if "2.5.29.15" in ext_emisora:
        ku = ocsp_mod.parse_exacto(
            ext_emisora["2.5.29.15"][1],
            "keyUsage")
        ocsp_mod.espera(ku, 0, False, 3,
                        "keyUsage")
        # cRLSign es el bit 6 (0x02 del primer
        # byte de bits).
        crudo = ku.contenido
        exige(len(crudo) >= 2
              and crudo[1] & 0x02,
              "emisora keyUsage sin cRLSign")
    exige(hoja["emisor_crudo"]
          == emisora["sujeto_crudo"],
          "la hoja no nombra a esta emisora")
    ocsp_mod.verifica_firma(
        emisora["clave"], hoja["alg_oid"],
        hoja["alg_params"], hoja["tbs"],
        hoja["firma"], "firma de la hoja")
    for cert, que in ((hoja, "hoja"),
                      (emisora, "emisora")):
        exige(cert["no_antes"] - desfase <= ahora
              <= cert["no_despues"] + desfase,
              f"{que} fuera de vigencia al "
              "instante de validacion")

    raiz = ocsp_mod.parse_exacto(
        crl_der, "CertificateList")
    hijos = ocsp_mod.seq(raiz, "CertificateList")
    exige(len(hijos) == 3,
          "CertificateList sin 3 partes")
    tbs, alg_nodo, firma_nodo = hijos
    alg_oid, alg_params = ocsp_mod.algoritmo(
        alg_nodo, "CRL signatureAlgorithm")
    firma = ocsp_mod.bits(firma_nodo,
                          "CRL signatureValue")
    campos = ocsp_mod.seq(tbs, "tbsCertList")
    exige(len(campos) >= 4, "tbsCertList corta")
    i = 0
    version = ocsp_mod.entero(
        campos[0], "CRL version") \
        if campos[0].es(0, False, 2) else None
    exige(version == 1,
          "CRL no es v2 (version 1 ausente o "
          "ajena)")
    i = 1
    alg_tbs_oid, alg_tbs_params = \
        ocsp_mod.algoritmo(
            campos[i], "tbsCertList signature")
    exige(alg_tbs_oid == alg_oid
          and (alg_tbs_params is None)
          == (alg_params is None)
          and (alg_params is None
               or alg_tbs_params.crudo
               == alg_params.crudo),
          "algoritmo CRL tbs != externo")
    i += 1
    emisor_nodo = campos[i]
    ocsp_mod.espera(emisor_nodo, 0, True, 16,
                    "CRL issuer")
    exige(emisor_nodo.crudo
          == emisora["sujeto_crudo"],
          "emisor de la CRL no es exacto el "
          "sujeto de la emisora")
    i += 1
    este = ocsp_mod.tiempo(campos[i],
                           "CRL thisUpdate", perfil="x509")
    i += 1
    exige(i < len(campos)
          and campos[i].clase == 0
          and campos[i].numero in (23, 24),
          "CRL sin nextUpdate obligatorio")
    siguiente = ocsp_mod.tiempo(
        campos[i], "CRL nextUpdate", perfil="x509")
    i += 1
    exige(siguiente > este,
          "nextUpdate no pasa thisUpdate")
    exige(este - desfase <= ahora
          <= siguiente + desfase,
          "CRL fuera de ventana thisUpdate/"
          "nextUpdate contra el reloj")
    # Frescura: max_edad manda siempre desde
    # thisUpdate; un nextUpdate lejano no
    # perdona una CRL vieja replayada.
    exige(max_edad > 0, "max-edad CRL invalida")
    exige(ahora - este <= max_edad + desfase,
          "CRL vieja (max-edad desde "
          "thisUpdate, aunque nextUpdate "
          "siga vigente)")
    entradas = None
    ext_crl = None
    for extra in campos[i:]:
        if extra.es(0, True, 16):
            exige(ext_crl is None,
                  "revokedCertificates despues "
                  "de crlExtensions: orden "
                  "tbsCertList invalido")
            exige(entradas is None,
                  "revokedCertificates duplicado")
            entradas = []
            for entrada in extra.hijos():
                partes = ocsp_mod.seq(
                    entrada, "revoked entry")
                exige(2 <= len(partes) <= 3,
                      "entrada revocada mal "
                      "formada")
                serial = ocsp_mod.entero(
                    partes[0], "entry serial")
                exige(serial > 0
                      and serial.bit_length()
                      <= 160,
                      "entry serial no positivo "
                      "o enorme")
                revocada = ocsp_mod.tiempo(
                    partes[1], "revocationDate", perfil="x509")
                exige(revocada <= ahora + desfase,
                      "revocationDate en el "
                      "futuro")
                detalle = {
                    "serial": format(serial, "x"),
                    "revocada_en":
                        ocsp_mod.iso(revocada)}
                if len(partes) == 3:
                    ext_entrada = \
                        ocsp_mod.extensiones(
                            partes[2],
                            "crlEntryExtensions",
                            EXT_ENTRADA_CONOCIDAS)
                    if "2.5.29.21" in ext_entrada:
                        razon = ocsp_mod.parse_exacto(
                            ext_entrada["2.5.29.21"]
                            [1], "reasonCode")
                        detalle["razon"] = \
                            ocsp_mod.razon_revocacion(
                                ocsp_mod.enumerado(
                                    razon,
                                    "reasonCode"),
                                "reasonCode")
                    if "2.5.29.24" in ext_entrada:
                        invalida = \
                            ocsp_mod.parse_exacto(
                                ext_entrada[
                                    "2.5.29.24"][1],
                                "invalidityDate")
                        detalle["invalidity_date"] = \
                            ocsp_mod.iso(
                                ocsp_mod.tiempo(
                                    invalida,
                                    "invalidityDate",
                                    perfil="x509"))
                    detalle["extensiones"] = \
                        sorted(ext_entrada)
                entradas.append((serial, detalle))
        elif extra.es(2, True, 0):
            exige(ext_crl is None,
                  "crlExtensions duplicadas")
            dentro = extra.hijos()
            exige(len(dentro) == 1,
                  "crlExtensions [0] mal")
            ext_crl = ocsp_mod.extensiones(
                dentro[0], "crlExtensions",
                EXT_CRL_CONOCIDAS)
        else:
            raise Falla(
                "tbsCertList: campo inesperado "
                + extra.desc())
    if entradas is None:
        entradas = []
    if ext_crl is None:
        ext_crl = {}
    exige(len({s for s, _d in entradas})
          == len(entradas),
          "CRL con seriales duplicados")
    exige("2.5.29.27" not in ext_crl,
          "CRL delta (deltaCRLIndicator): no "
          "soportada, no se finge completa")
    _revisa_aki(ext_crl, emisora)
    _revisa_idp(ext_crl)
    numero_crl = None
    if "2.5.29.20" in ext_crl:
        nodo = ocsp_mod.parse_exacto(
            ext_crl["2.5.29.20"][1], "cRLNumber")
        numero_crl = ocsp_mod.entero(
            nodo, "cRLNumber")
        exige(numero_crl >= 0
              and numero_crl.bit_length() <= 160,
              "cRLNumber negativo o enorme")
    algoritmo_firma = ocsp_mod.verifica_firma(
        emisora["clave"], alg_oid, alg_params,
        tbs.crudo, firma, "firma CRL")
    estado = "good"
    detalle_hoja = {}
    for serial, detalle in entradas:
        if serial == hoja["serial"]:
            estado = "revoked"
            detalle_hoja = detalle
            break
    return {
        "ok": True,
        "estado": estado,
        "detalle": detalle_hoja,
        "serial": format(hoja["serial"], "x"),
        "hoja": hoja["sujeto"],
        "emisora": emisora["sujeto"],
        "algoritmo_firma": algoritmo_firma,
        "this_update": ocsp_mod.iso(este),
        "next_update": ocsp_mod.iso(siguiente),
        "entradas": len(entradas),
        "numero_crl": numero_crl,
        "extensiones_crl": sorted(ext_crl),
        "alcance": "CRL DER validada contra "
                   "hoja y emisora (v2, emisor "
                   "exacto, ventana this/next, "
                   "firma de la emisora); sin "
                   "delta ni IDP particionado, "
                   "y C13 sigue no_cumple",
    }


# --- HTTP estricto, destino clavado ---

def _host_ipv4_canonico(host):
    # v195 auditor: 2130706433 / 0x7f000001 / 0177.0.0.1
    # resuelven a 127.0.0.1 sin ser canonicos.
    h = host.lower()
    if h.startswith("0x") or all(
            c in "0123456789." for c in h):
        partes = h.split(".")
        if len(partes) != 4:
            return False
        for x in partes:
            if not x.isdigit() or (
                    len(x) > 1 and x[0] == "0") \
                    or int(x) > 255:
                return False
    return True


def parse_url(url):
    exige(url and all(33 <= ord(c) <= 126
                      for c in url)
          and "\\" not in url,
          "URL con espacios, controles o "
          "no ASCII")
    partes = urllib.parse.urlsplit(url)
    exige(partes.scheme == "http",
          "solo http: la CRL viaja en claro "
          "y la firma manda; https no se "
          "finge")
    exige(not partes.username
          and not partes.password,
          "URL con userinfo rechazada")
    exige(not partes.fragment,
          "URL con fragmento rechazado")
    host = partes.hostname
    exige(host, "URL sin host")
    exige(_host_ipv4_canonico(host),
          "host IPv4 no canonico rechazado")
    try:
        puerto = partes.port or 80
    except ValueError:
        raise Falla("puerto de URL invalido")
    exige(1 <= puerto <= 65535, "puerto invalido")
    ruta = partes.path or "/"
    if partes.query:
        ruta += "?" + partes.query
    try:
        socket.inet_pton(socket.AF_INET6, host)
        host_dns = host
        host_http = f"[{host}]:{puerto}"
    except OSError:
        try:
            host_dns = host.encode("idna") \
                .decode("ascii")
        except (UnicodeError, ValueError):
            raise Falla("host no codificable")
        host_http = f"{host_dns}:{puerto}"
    return {"url": url, "host": host,
            "host_dns": host_dns,
            "host_http": host_http,
            "puerto": puerto, "ruta": ruta}


def _recibe(sock, plazo, tope):
    restante = plazo - time.monotonic()
    exige(restante > 0, "plazo HTTP agotado")
    sock.settimeout(restante)
    try:
        datos = sock.recv(tope)
    except (socket.timeout, TimeoutError):
        raise Falla("plazo HTTP agotado")
    except OSError as e:
        raise Falla(f"red CRL: {e}")
    return datos


def _lee_cabecera(sock, plazo):
    buf = b""
    while b"\r\n\r\n" not in buf:
        exige(len(buf) <= MAX_CABECERA,
              "cabecera HTTP enorme")
        trozo = _recibe(
            sock, plazo,
            min(65536, MAX_CABECERA + 4 - len(buf)))
        exige(trozo,
              "servidor cerro sin cabecera HTTP")
        buf += trozo
    cabecera, resto = buf.split(b"\r\n\r\n", 1)
    exige(len(cabecera) <= MAX_CABECERA,
          "cabecera HTTP enorme")
    return cabecera, resto


def _lee_exacto(sock, plazo, inicial, n):
    buf = inicial
    while len(buf) < n:
        trozo = _recibe(sock, plazo,
                        min(65536, n - len(buf)))
        exige(trozo,
              "servidor cerro a mitad del cuerpo")
        buf += trozo
    return buf


def _lee_chunked(sock, plazo, inicial, max_bytes):
    # Lineal: offset sobre bytearray y partes
    # en lista. Antes buf=buf[tam+2:] y
    # cuerpo+=... por chunk hacian cuadratico
    # un chunked de 1 B (256 KiB en 3 s).
    buf = bytearray(inicial)
    pos = 0
    partes = []
    total = 0
    chunks = 0

    def asegura(n):
        nonlocal pos
        if pos > 65536:
            del buf[:pos]
            pos = 0
        while len(buf) - pos < n:
            trozo = _recibe(sock, plazo, 8192)
            exige(trozo,
                  "servidor cerro en chunked")
            buf.extend(trozo)

    def linea(maximo, que):
        nonlocal pos
        while True:
            fin = buf.find(b"\r\n", pos)
            if fin >= 0:
                exige(fin - pos <= maximo,
                      que + " enorme")
                salida = bytes(buf[pos:fin])
                pos = fin + 2
                return salida
            exige(len(buf) - pos <= maximo,
                  que + " enorme")
            asegura(len(buf) - pos + 1)

    while True:
        chunks += 1
        if chunks % 1024 == 0:
            exige(time.monotonic() < plazo,
                  "plazo HTTP agotado")
        cruda = linea(8192, "linea chunk")
        exige(re.fullmatch(rb"[0-9a-fA-F]{1,8}",
                           cruda),
              "tamano chunk invalido o con "
              "extensiones")
        tam = int(cruda, 16)
        if tam == 0:
            trailers = 0
            while True:
                cruda = linea(8192, "trailers chunk")
                trailers += len(cruda) + 2
                exige(trailers <= 8192,
                      "trailers chunk enormes")
                if cruda == b"":
                    break
            exige(pos == len(buf),
                  "basura tras el cuerpo chunked")
            extra = _recibe(sock, plazo, 1)
            exige(not extra,
                  "basura tras el cuerpo chunked")
            return b"".join(partes)
        exige(total + tam <= max_bytes,
              "CRL pasa el tope")
        asegura(tam + 2)
        exige(buf[pos + tam:pos + tam + 2]
              == b"\r\n",
              "chunk sin CRLF final")
        partes.append(bytes(buf[pos:pos + tam]))
        total += tam
        pos += tam + 2


def descarga_http(destino, timeout, max_bytes):
    plazo = time.monotonic() + timeout
    try:
        infos = socket.getaddrinfo(
            destino["host_dns"], destino["puerto"],
            type=socket.SOCK_STREAM)
    except OSError as e:
        raise Falla(f"DNS del repositorio CRL: {e}")
    exige(infos, "repositorio CRL sin direcciones")
    sock = None
    ultimo = None
    for familia, tipo, proto, _canon, dirr in infos:
        restante = plazo - time.monotonic()
        exige(restante > 0, "plazo HTTP agotado")
        candidato = socket.socket(
            familia, tipo, proto)
        candidato.settimeout(restante)
        try:
            candidato.connect(dirr)
            sock = candidato
            ip = dirr[0]
            break
        except OSError as e:
            ultimo = e
            candidato.close()
    exige(sock is not None,
          f"no conecta al repositorio CRL: {ultimo}")
    with sock:
        cabecera = (
            f"GET {destino['ruta']} HTTP/1.1\r\n"
            f"Host: {destino['host_http']}\r\n"
            "Accept: application/pkix-crl\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        restante = plazo - time.monotonic()
        exige(restante > 0, "plazo HTTP agotado")
        sock.settimeout(restante)
        try:
            sock.sendall(cabecera)
        except OSError as e:
            raise Falla(f"red CRL al mandar: {e}")
        cruda, resto = _lee_cabecera(sock, plazo)
        try:
            lineas = cruda.decode("ascii") \
                .split("\r\n")
        except UnicodeDecodeError:
            raise Falla("cabecera HTTP no ASCII")
        m = re.fullmatch(
            r"HTTP/1\.[01] ([0-9]{3})(?: .*)?",
            lineas[0])
        exige(m, "linea de estado HTTP invalida")
        estado_http = int(m.group(1))
        exige(estado_http == 200,
              f"repositorio HTTP {estado_http}; "
              "sin redirecciones ni reintento")
        cabeceras = {}
        for linea in lineas[1:]:
            exige(":" in linea
                  and not linea[:1].isspace(),
                  "cabecera HTTP mal formada")
            nombre, valor = linea.split(":", 1)
            nombre = nombre.strip().lower()
            exige(re.fullmatch(
                r"[!#$%&'*+\-.^_`|~0-9a-z]+",
                nombre), "nombre de cabecera malo")
            exige(nombre not in cabeceras,
                  f"cabecera duplicada {nombre}")
            cabeceras[nombre] = valor.strip()
        exige(cabeceras.get("content-type", "")
              .lower()
              == "application/pkix-crl",
              "Content-Type no es "
              "application/pkix-crl: "
              + cabeceras.get("content-type",
                              "(ausente)"))
        exige(cabeceras.get(
            "content-encoding", "identity").lower()
            == "identity",
            "Content-Encoding no identity")
        tiene_largo = "content-length" in cabeceras
        chunked = cabeceras.get(
            "transfer-encoding", "").lower() \
            == "chunked"
        exige(tiene_largo != chunked,
              "cuerpo sin Content-Length ni "
              "chunked exacto, o con ambos")
        if chunked:
            cuerpo = _lee_chunked(
                sock, plazo, resto, max_bytes)
            exige(cuerpo, "CRL vacia por chunked")
        else:
            exige(re.fullmatch(
                r"[0-9]{1,10}",
                cabeceras["content-length"]),
                "Content-Length invalido")
            largo = int(cabeceras["content-length"])
            exige(0 < largo <= max_bytes,
                  "CRL vacia o pasa el tope")
            cuerpo = _lee_exacto(
                sock, plazo, resto, largo)
            # Si la basura ya venia bufferizada
            # tras la cabecera, _lee_exacto la
            # devuelve entera: el largo manda.
            exige(len(cuerpo) == largo,
                  "basura tras el cuerpo HTTP")
            extra = _recibe(sock, plazo, 1)
            exige(not extra,
                  "basura tras el cuerpo HTTP")
    return cuerpo, {"http_estado": estado_http,
                    "ip": ip,
                    "bytes_crl": len(cuerpo)}


def consulta(hoja, emisora, url, timeout,
             max_bytes, ahora, desfase,
             max_edad=MAX_EDAD_CRL_DEFECTO):
    # Sin mandar nada si la emisora no nombra
    # a la hoja: el destino ni se resuelve.
    exige(hoja["emisor_crudo"]
          == emisora["sujeto_crudo"],
          "la hoja no nombra a esta emisora; "
          "no se manda nada")
    destino = parse_url(url)
    t0 = time.perf_counter()
    crl_der, red = descarga_http(
        destino, timeout, max_bytes)
    resultado = valida_crl(
        crl_der, hoja, emisora, ahora, desfase,
        max_edad)
    resultado["red"] = {
        "url": destino["url"],
        "host": destino["host"],
        "puerto": destino["puerto"],
        "ruta": destino["ruta"],
        "ip": red["ip"],
        "metodo": "GET",
        "http_estado": red["http_estado"],
        "content_type": "application/pkix-crl",
        "bytes_crl": red["bytes_crl"],
        "sha256_crl": hashlib.sha256(
            crl_der).hexdigest(),
        "ms": round(
            (time.perf_counter() - t0) * 1000, 1),
    }
    resultado["alcance"] = (
        "CRL por red HTTP GET al destino "
        "clavado, CRL DER validada estricta "
        "(v2, emisor exacto, ventana this/"
        "next obligatoria, firma de la "
        "emisora, good/revoked de la hoja); "
        "medida en loopback contra OpenSSL "
        "en valida, sin delta ni IDP "
        "particionado, el handshake de "
        "signos no descarga CRL por red, y "
        "C13 sigue no_cumple")
    return resultado, crl_der


def main(argv):
    uso = ("uso: crl_red.py consulta "
           "--hoja hoja.pem --emisora ca.pem "
           "(--url URL | --desde-cdp) "
           "[--exige-good] "
           "[--timeout-seg N] "
           "[--max-crl-bytes N] "
           "[--ahora EPOCH] [--desfase-seg N] "
           "[--max-edad-dias N] "
           "[--guarda-crl crl.der]")
    if argv[:1] != ["consulta"]:
        print(json.dumps(
            {"ok": False, "error": uso},
            ensure_ascii=False))
        return 2
    opciones = {}
    banderas = set()
    con_valor = (
        "--hoja", "--emisora", "--url",
        "--timeout-seg", "--max-crl-bytes",
        "--ahora", "--desfase-seg",
        "--max-edad-dias", "--guarda-crl")
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ("--exige-good", "--desde-cdp"):
            if a in banderas:
                print(json.dumps(
                    {"ok": False,
                     "error": f"bandera repetida {a}"},
                    ensure_ascii=False))
                return 2
            banderas.add(a)
            i += 1
        elif a in con_valor and i + 1 < len(argv) \
                and a not in opciones:
            opciones[a] = argv[i + 1]
            i += 2
        else:
            print(json.dumps(
                {"ok": False,
                 "error": f"opcion no valida: {a}"},
                ensure_ascii=False))
            return 2
    if "--hoja" not in opciones \
            or "--emisora" not in opciones \
            or ("--url" in opciones) \
            == ("--desde-cdp" in banderas):
        print(json.dumps(
            {"ok": False, "error": uso},
            ensure_ascii=False))
        return 2
    try:
        timeout = float(opciones.get(
            "--timeout-seg", "5"))
        exige(0 < timeout <= 60,
              "--timeout-seg fuera de (0,60]")
        max_bytes = int(opciones.get(
            "--max-crl-bytes", "1048576"))
        exige(1024 <= max_bytes <= 16777216,
              "--max-crl-bytes fuera de "
              "[1024,16777216]")
        ahora = (float(opciones["--ahora"])
                 if "--ahora" in opciones
                 else time.time())
        desfase = float(opciones.get(
            "--desfase-seg", "0"))
        exige(desfase >= 0, "desfase invalido")
        max_edad = float(opciones.get(
            "--max-edad-dias", "90")) * 86400
        exige(max_edad > 0, "max-edad invalida")
        hoja = ocsp_mod.parse_cert(
            ocsp_mod.lee_pem_o_der(
                opciones["--hoja"], "hoja"), "hoja")
        emisora = ocsp_mod.parse_cert(
            ocsp_mod.lee_pem_o_der(
                opciones["--emisora"], "emisora"),
            "emisora")
        exige(hoja["emisor_crudo"]
              == emisora["sujeto_crudo"],
              "la hoja no nombra a esta "
              "emisora; no se manda nada")
        url = opciones.get("--url") \
            or url_desde_cdp(hoja)
        resultado, crl_der = consulta(
            hoja, emisora, url, timeout,
            max_bytes, ahora, desfase, max_edad)
        if "--guarda-crl" in opciones:
            with open(opciones["--guarda-crl"],
                      "wb") as f:
                f.write(crl_der)
        if "--exige-good" in banderas \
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
