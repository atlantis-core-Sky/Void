#!/usr/bin/env python3
# void v154: OCSP por red verificable
# (RFC 6960 + RFC 5019 perfil HTTP).
# Solo biblioteca estandar, fail-closed.
# Construye el OCSPRequest DER aqui
# (CertID SHA-256 por defecto o SHA-1,
# nonce de 16 B de azar por defecto en
# requestExtensions), lo manda por
# HTTP/1.1 POST application/ocsp-request
# al responder de la URL explicita o de
# la unica URI OCSP del AIA de la hoja, y
# valida la respuesta con el validador
# existente tls/ocsp.py contra hoja y
# emisora: successful/BasicOCSPResponse,
# firma de la emisora o de un delegado
# unico id-kp-OCSPSigning, CertID exacto
# con el mismo hash pedido, good/revoked/
# unknown, thisUpdate/nextUpdate/
# producedAt contra reloj de pared y
# nonce exacta pedida. Sin nonce solo si
# el operador pasa --sin-nonce, y una
# nonce no pedida en la respuesta sale 9.
#
# HTTP estricto: solo http (OCSP viaja en
# claro por diseno, la firma manda; https
# sale 9, no se finge), sin userinfo ni
# fragmento, sin redirecciones, status
# 200 exacto, Content-Type
# application/ocsp-response exacto, cuerpo
# por Content-Length o chunked estricto
# con tope de bytes y sin basura tras el
# cuerpo, plazo total duro. La URL es el
# destino clavado por el operador (o el
# AIA firmado en la hoja con --desde-aia,
# exactamente una URI OCSP http); no hay
# descubrimiento, proxy, cache ni reintento
# escondido. Medido en valida contra el
# responder real de OpenSSL en loopback
# con claves frescas (emisora y delegado,
# good/revoked/unknown y vetos); eso no
# es un responder publico de produccion
# ni cierra C13: faltan status_request_v2,
# CRL por red, cobertura TLS general,
# HRR/PSK/KeyUpdate, cadena de largo
# variable, rotacion en produccion y
# ECDSA en tiempo constante, y
# listo_para_1_0 sigue falso. Verificar
# ECDSA en Python no es tiempo constante.
# Sin emojis.
#
# Uso:
#   python3 tls/ocsp_red.py consulta \
#     --hoja hoja.pem --emisora ca.pem \
#     (--url http://127.0.0.1:8080/ocsp | \
#      --desde-aia) [--exige-good] \
#     [--sin-nonce | --nonce-hex HEX] \
#     [--hash sha256|sha1] \
#     [--timeout-seg 5] \
#     [--max-respuesta-bytes 262144] \
#     [--ahora EPOCH] [--desfase-seg 300] \
#     [--max-edad-dias 7] \
#     [--guarda-peticion req.der] \
#     [--guarda-respuesta resp.der]
# Salida: un JSON. Exit 0 si la respuesta
# por red es autentica y vigente (con
# --exige-good, revoked/unknown salen 9
# igual que en tls/ocsp.py), 9 si algo no
# calza, 2 de uso. --guarda-respuesta
# solo escribe una respuesta autentica.
import hashlib, json, os, re, secrets
import socket, sys, time
import urllib.parse

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
import ocsp as ocsp_mod

Falla = ocsp_mod.Falla
exige = ocsp_mod.exige
OID_NONCE = ocsp_mod.OID_NONCE
OID_AIA = "1.3.6.1.5.5.7.1.1"
OID_OCSP_AIA = "1.3.6.1.5.5.7.48.1"
HASHES = {
    "sha1": ("1.3.14.3.2.26", hashlib.sha1),
    "sha256": ("2.16.840.1.101.3.4.2.1",
               hashlib.sha256),
}
MAX_CABECERA = 16384


# --- DER minimo pa' construir la peticion ---
def _largo(n):
    exige(0 <= n < 1 << 24, "DER enorme")
    if n < 128:
        return bytes([n])
    cuerpo = n.to_bytes((n.bit_length() + 7) // 8,
                        "big")
    return bytes([0x80 | len(cuerpo)]) + cuerpo


def _tlv(tag, contenido):
    return bytes([tag]) + _largo(len(contenido)) \
        + contenido


def _seq(contenido):
    return _tlv(0x30, contenido)


def _oid(texto):
    partes = [int(p) for p in texto.split(".")]
    exige(len(partes) >= 2 and partes[0] in (0, 1, 2)
          and (partes[0] == 2 or partes[1] < 40),
          f"OID invalido {texto}")
    cuerpo = bytearray([partes[0] * 40 + partes[1]])
    for valor in partes[2:]:
        exige(valor >= 0, "OID negativo")
        pila = [valor & 0x7F]
        valor >>= 7
        while valor:
            pila.append(0x80 | (valor & 0x7F))
            valor >>= 7
        cuerpo.extend(reversed(pila))
    return _tlv(0x06, bytes(cuerpo))


def _entero(valor):
    exige(valor > 0, "serial no positivo")
    cuerpo = valor.to_bytes(
        (valor.bit_length() + 8) // 8, "big")
    return _tlv(0x02, cuerpo)


def _octetos(datos):
    return _tlv(0x04, datos)


def construye_peticion(hoja, emisora, hash_nombre,
                       nonce):
    # OCSPRequest ::= SEQUENCE { tbsRequest }
    # TBSRequest ::= SEQUENCE { requestList,
    #   requestExtensions [2] EXPLICIT OPTIONAL }
    # Request ::= SEQUENCE { reqCert CertID }
    # Version v1 es el defecto DER: se omite.
    exige(hoja["emisor_crudo"]
          == emisora["sujeto_crudo"],
          "la hoja no nombra a esta emisora; "
          "no se manda peticion")
    oid_hash, hash_fn = HASHES[hash_nombre]
    cert_id = _seq(
        _seq(_oid(oid_hash) + _tlv(0x05, b""))
        + _octetos(hash_fn(
            emisora["sujeto_crudo"]).digest())
        + _octetos(hash_fn(
            emisora["clave_bits"]).digest())
        + _entero(hoja["serial"]))
    # requestList SEQUENCE OF Request, un
    # solo Request con el CertID.
    tbs = _seq(_seq(cert_id))
    if nonce is not None:
        # Extension nonce: extnValue envuelve
        # el DER OCTET STRING de la nonce
        # (RFC 6960 4.4.1, como OpenSSL).
        extension = _seq(
            _oid(OID_NONCE)
            + _octetos(_octetos(nonce)))
        tbs += _tlv(0xA2, _seq(extension))
    return _seq(_seq(tbs))


def url_desde_aia(hoja):
    ext = hoja["extensiones"]
    exige(OID_AIA in ext,
          "la hoja no trae Authority "
          "Information Access")
    raiz = ocsp_mod.parse_exacto(
        ext[OID_AIA][1], "AIA")
    uris = []
    for descripcion in ocsp_mod.seq(raiz, "AIA"):
        campos = ocsp_mod.seq(
            descripcion, "AccessDescription")
        exige(len(campos) == 2,
              "AccessDescription mal formada")
        metodo = ocsp_mod.oid_de(
            campos[0], "accessMethod")
        if metodo != OID_OCSP_AIA:
            continue
        lugar = campos[1]
        exige(lugar.es(2, False, 6),
              "URI OCSP del AIA no es "
              "uniformResourceIdentifier [6]")
        try:
            uris.append(
                lugar.contenido.decode("ascii"))
        except UnicodeDecodeError:
            raise Falla("URI OCSP del AIA no ASCII")
    exige(len(uris) == 1,
          f"AIA con {len(uris)} URIs OCSP; se "
          "exige exactamente una")
    return uris[0]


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
          "solo http: OCSP viaja en claro y "
          "la firma manda; https no se finge")
    exige(not partes.username
          and not partes.password,
          "URL con userinfo rechazada")
    exige(not partes.fragment,
          "URL con fragmento rechazada")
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
    # Host pa' DNS/Host: literal IP tal cual,
    # nombre en IDNA ASCII.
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
        raise Falla(f"red OCSP: {e}")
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
              "responder cerro sin cabecera HTTP")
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
              "responder cerro a mitad del cuerpo")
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
              "respuesta OCSP pasa el tope")
        asegura(tam + 2)
        exige(buf[pos + tam:pos + tam + 2]
              == b"\r\n",
              "chunk sin CRLF final")
        partes.append(bytes(buf[pos:pos + tam]))
        total += tam
        pos += tam + 2


def manda_http(destino, peticion, timeout,
               max_bytes):
    plazo = time.monotonic() + timeout
    try:
        infos = socket.getaddrinfo(
            destino["host_dns"], destino["puerto"],
            type=socket.SOCK_STREAM)
    except OSError as e:
        raise Falla(f"DNS del responder: {e}")
    exige(infos, "responder sin direcciones")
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
          f"no conecta al responder: {ultimo}")
    with sock:
        cabecera = (
            f"POST {destino['ruta']} HTTP/1.1\r\n"
            f"Host: {destino['host_http']}\r\n"
            "Content-Type: "
            "application/ocsp-request\r\n"
            "Accept: application/ocsp-response\r\n"
            f"Content-Length: {len(peticion)}\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        restante = plazo - time.monotonic()
        exige(restante > 0, "plazo HTTP agotado")
        sock.settimeout(restante)
        try:
            sock.sendall(cabecera + peticion)
        except OSError as e:
            raise Falla(f"red OCSP al mandar: {e}")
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
              f"responder HTTP {estado_http}; "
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
              == "application/ocsp-response",
              "Content-Type no es "
              "application/ocsp-response: "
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
        else:
            exige(re.fullmatch(
                r"[0-9]{1,10}",
                cabeceras["content-length"]),
                "Content-Length invalido")
            largo = int(cabeceras["content-length"])
            exige(0 < largo <= max_bytes,
                  "respuesta OCSP vacia o pasa "
                  "el tope")
            cuerpo = _lee_exacto(
                sock, plazo, resto, largo)
            # Si la basura ya venia bufferizada
            # tras la cabecera, _lee_exacto la
            # devuelve entera: el largo manda.
            exige(len(cuerpo) == largo,
                  "basura tras el cuerpo HTTP")
            # Connection: close: un byte mas es
            # basura tras el cuerpo, no se traga.
            extra = _recibe(sock, plazo, 1)
            exige(not extra,
                  "basura tras el cuerpo HTTP")
    return cuerpo, {"http_estado": estado_http,
                    "ip": ip,
                    "bytes_respuesta": len(cuerpo)}


def consulta(hoja, emisora, url, hash_nombre,
             nonce, timeout, max_bytes, ahora,
             desfase, max_edad):
    destino = parse_url(url)
    peticion = construye_peticion(
        hoja, emisora, hash_nombre, nonce)
    t0 = time.perf_counter()
    resp_der, red = manda_http(
        destino, peticion, timeout, max_bytes)
    resultado = ocsp_mod.valida_ocsp(
        resp_der, hoja, emisora, ahora, desfase,
        max_edad, nonce)
    exige(resultado["hash_certid"] == hash_nombre,
          "CertID de la respuesta con hash "
          f"{resultado['hash_certid']}, se "
          f"pidio {hash_nombre}")
    if nonce is None:
        exige(resultado["nonce"] is None,
              "respuesta con nonce no pedida")
    resultado["red"] = {
        "url": destino["url"],
        "host": destino["host"],
        "puerto": destino["puerto"],
        "ruta": destino["ruta"],
        "ip": red["ip"],
        "http_estado": red["http_estado"],
        "content_type":
            "application/ocsp-response",
        "bytes_peticion": len(peticion),
        "bytes_respuesta": red["bytes_respuesta"],
        "hash_certid_pedido": hash_nombre,
        "nonce_pedida": nonce.hex()
        if nonce else None,
        "ms": round(
            (time.perf_counter() - t0) * 1000, 1),
    }
    resultado["alcance"] = (
        "OCSP por red HTTP POST al destino "
        "clavado, respuesta validada con "
        "tls/ocsp.py (emisora o delegado "
        "id-kp-OCSPSigning, nonce exacta, "
        "vigencia); responder medido en "
        "loopback contra OpenSSL en valida, "
        "sin status_request_v2 ni CRL por "
        "red, y C13 sigue no_cumple")
    return resultado, peticion, resp_der


def main(argv):
    uso = ("uso: ocsp_red.py consulta "
           "--hoja hoja.pem --emisora ca.pem "
           "(--url URL | --desde-aia) "
           "[--exige-good] [--sin-nonce | "
           "--nonce-hex HEX] "
           "[--hash sha256|sha1] "
           "[--timeout-seg N] "
           "[--max-respuesta-bytes N] "
           "[--ahora EPOCH] [--desfase-seg N] "
           "[--max-edad-dias N] "
           "[--guarda-peticion req.der] "
           "[--guarda-respuesta resp.der]")
    if argv[:1] != ["consulta"]:
        print(json.dumps(
            {"ok": False, "error": uso},
            ensure_ascii=False))
        return 2
    opciones = {}
    banderas = set()
    con_valor = (
        "--hoja", "--emisora", "--url",
        "--nonce-hex", "--hash", "--timeout-seg",
        "--max-respuesta-bytes", "--ahora",
        "--desfase-seg", "--max-edad-dias",
        "--guarda-peticion", "--guarda-respuesta")
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ("--exige-good", "--sin-nonce",
                 "--desde-aia"):
            exige_uso = a not in banderas
            if not exige_uso:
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
            == ("--desde-aia" in banderas) \
            or ("--sin-nonce" in banderas
                and "--nonce-hex" in opciones):
        print(json.dumps(
            {"ok": False, "error": uso},
            ensure_ascii=False))
        return 2
    try:
        hash_nombre = opciones.get("--hash",
                                   "sha256")
        exige(hash_nombre in HASHES,
              "--hash solo sha256 o sha1")
        timeout = float(opciones.get(
            "--timeout-seg", "5"))
        exige(0 < timeout <= 60,
              "--timeout-seg fuera de (0,60]")
        max_bytes = int(opciones.get(
            "--max-respuesta-bytes", "262144"))
        exige(1024 <= max_bytes <= 1048576,
              "--max-respuesta-bytes fuera de "
              "[1024,1048576]")
        ahora = (float(opciones["--ahora"])
                 if "--ahora" in opciones
                 else time.time())
        desfase = float(opciones.get(
            "--desfase-seg", "300"))
        max_edad = float(opciones.get(
            "--max-edad-dias", "7")) * 86400
        exige(desfase >= 0 and max_edad > 0,
              "desfase/max-edad invalidos")
        if "--sin-nonce" in banderas:
            nonce = None
        elif "--nonce-hex" in opciones:
            nonce = bytes.fromhex(
                opciones["--nonce-hex"])
            exige(8 <= len(nonce) <= 32,
                  "nonce de 8 a 32 bytes")
        else:
            nonce = secrets.token_bytes(16)
        hoja = ocsp_mod.parse_cert(
            ocsp_mod.lee_pem_o_der(
                opciones["--hoja"], "hoja"), "hoja")
        emisora = ocsp_mod.parse_cert(
            ocsp_mod.lee_pem_o_der(
                opciones["--emisora"], "emisora"),
            "emisora")
        url = opciones.get("--url") \
            or url_desde_aia(hoja)
        # La peticion se guarda antes de mandar:
        # son bytes propios, no del responder.
        if "--guarda-peticion" in opciones:
            peticion = construye_peticion(
                hoja, emisora, hash_nombre, nonce)
            with open(opciones["--guarda-peticion"],
                      "wb") as f:
                f.write(peticion)
        resultado, _peticion, resp_der = consulta(
            hoja, emisora, url, hash_nombre, nonce,
            timeout, max_bytes, ahora, desfase,
            max_edad)
        if "--guarda-respuesta" in opciones:
            with open(
                    opciones["--guarda-respuesta"],
                    "wb") as f:
                f.write(resp_der)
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
