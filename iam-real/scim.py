#!/usr/bin/env python3
# void v144: adaptador SCIM 2.0 (RFC 7644)
# listo pa' proveedor real Entra/Okta, sin
# fingir que ya hay tenant: sin credenciales
# del operador C08 sigue no_cumple.
#
# Flujo duro: propuesta canonica (operacion
# acotada + base_url + usuario/grupo + nonce
# + ventana) -> aprobacion RSA-2048/SHA-256
# firmada fuera, ligada al hash exacto de la
# propuesta, y politica firmada opcional ->
# GET antes -> reserva anti-replay atomica ->
# PATCH real HTTP(S) -> GET despues que
# verifica el estado deseado -> recibo
# firmado verificable. Sin aprobacion, con
# otra, expirada o reusada: veto exit 7 sin
# PATCH. Denegar por defecto: solo
# desactivar, reactivar, grupo_agregar y
# grupo_quitar; nada de crear/borrar usuarios,
# cambiar claves ni atributos libres.
#
# Token bearer solo de archivo 0600 o de la
# variable VOID_SCIM_TOKEN; nunca se imprime
# ni va en propuesta/recibo. HTTPS obligatorio
# fuera de loopback; redirecciones vetadas pa'
# que el token no salga a otro host. Solo
# biblioteca estandar. Sin emojis.
#
# Uso operador (ver iam-real/README.md):
#   scim.py genera-claves --privada P --publica Q
#   scim.py leer --base-url URL --token-archivo T
#       (--usuario-id ID | --user-name NOMBRE)
#   scim.py propuesta --base-url URL
#       --operacion desactivar --usuario-id ID
#       --salida propuesta.json
#   scim.py aprueba --propuesta propuesta.json
#       --clave-privada P --salida aprobacion.json
#   scim.py ejecuta --propuesta propuesta.json
#       --aprobacion aprobacion.json
#       --clave-publica Q --clave-recibo-privada P
#       --token-archivo T --recibo recibo.json
#   scim.py verifica-recibo --recibo recibo.json
#       --clave-publica Q
import argparse, fcntl, hashlib, ipaddress, json
import math, os, re, secrets, ssl, stat, sys, time
import urllib.error, urllib.parse, urllib.request

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
PUBLICA_DEFECTO = os.path.join(
    RAIZ, "eco", "clave-publica.txt")
PRIVADA_DEFECTO = os.path.join(
    RAIZ, "eco", "clave-privada.txt")
OPERACIONES = ("desactivar", "reactivar",
               "grupo_agregar", "grupo_quitar")
MAX_RESPUESTA = 262144
MAX_ARCHIVO = 1048576
VENTANA_MAX = 3600
RE_ID = re.compile(r"^[A-Za-z0-9._~:\-]{1,256}$")
RE_NONCE = re.compile(r"^[0-9a-f]{32}$")
RE_HASH = re.compile(r"^[0-9a-f]{64}$")
MIN_TOKEN = 16
PATCHOP = ("urn:ietf:params:scim:api:messages:"
           "2.0:PatchOp")


class Veto(Exception):
    pass


class Falla(Exception):
    pass


def canonico(datos):
    return json.dumps(
        datos, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")


def sin_duplicados(pares):
    salida = {}
    for k, v in pares:
        if k in salida:
            raise ValueError(f"clave duplicada {k}")
        salida[k] = v
    return salida


def _sin_constantes(c):
    # F5: NaN/Infinity no son JSON; json.loads los
    # aceptaba y canonico() los re-emitia firmados.
    raise ValueError(f"constante {c} vetada")


def lee_json_archivo(ruta, maximo=MAX_ARCHIVO):
    datos = open(ruta, "rb").read(maximo + 1)
    if len(datos) > maximo:
        raise Falla(f"archivo enorme: {ruta}")
    try:
        valor = json.loads(
            datos.decode("utf-8"),
            object_pairs_hook=sin_duplicados,
            parse_constant=_sin_constantes)
    except (ValueError, UnicodeDecodeError,
            RecursionError) as e:
        raise Falla(f"JSON invalido en {ruta}: {e}")
    if not isinstance(valor, dict):
        raise Falla(f"JSON no es objeto: {ruta}")
    return valor


def escribe_json(ruta, datos, modo=0o600):
    cuerpo = (json.dumps(datos, ensure_ascii=False,
                         indent=2, sort_keys=True)
              + "\n").encode("utf-8")
    fd = os.open(ruta, os.O_WRONLY | os.O_CREAT
                 | os.O_TRUNC
                 | getattr(os, "O_NOFOLLOW", 0), modo)
    try:
        os.fchmod(fd, modo)
        os.write(fd, cuerpo)
    finally:
        os.close(fd)


# --- claves RSA-2048 formato void (n/e/d) ---
def _modulo_rsa_sano(n):
    # F5: modulo primo/par/con factor pequeno tiene
    # d calculable desde la publica (ver valida.py).
    if n % 2 == 0:
        return False
    criba = [True] * 10001
    for i in range(2, 10001):
        if criba[i]:
            if n % i == 0:
                return False
            for j in range(i * i, 10001, i):
                criba[j] = False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return True
    return False


def lee_clave(ruta, privada=False):
    if privada:
        modo = os.stat(ruta).st_mode & 0o777
        if modo & 0o077:
            raise Veto(
                f"clave privada sin 0600: {ruta} "
                f"{oct(modo)}")
    campos = {}
    for linea in open(ruta, encoding="utf-8"):
        linea = linea.strip()
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.split("=", 1)
            if k.strip() in campos:
                raise Falla(f"clave con campo duplicado: {ruta}")
            campos[k.strip()] = v.strip()
    if "n" not in campos or "e" not in campos:
        raise Falla(f"clave sin n/e: {ruta}")
    n = int(campos["n"], 16)
    e = int(campos["e"])
    if n.bit_length() != 2048 or e != 65537 \
            or not _modulo_rsa_sano(n):
        raise Falla(f"clave no RSA-2048 e=65537 sana: {ruta}")
    if privada:
        if "d" not in campos:
            raise Falla(f"privada sin d: {ruta}")
        return n, e, int(campos["d"], 16)
    return n, e


def huella_clave(n, e):
    return hashlib.sha256(
        n.to_bytes(256, "big") + b":"
        + str(e).encode()).hexdigest()


def _em_sha256(mensaje):
    digest = hashlib.sha256(mensaje).digest()
    sufijo = bytes.fromhex(
        "3031300d060960864801650304020105000420")
    relleno = 256 - len(sufijo) - 32 - 3
    return (b"\x00\x01" + b"\xff" * relleno
            + b"\x00" + sufijo + digest)


def firma_hex(n, d, mensaje):
    em = int.from_bytes(_em_sha256(mensaje), "big")
    return "%0512x" % pow(em, d, n)


def verifica_firma(n, e, hexfirma, mensaje):
    if not isinstance(hexfirma, str) \
            or not re.fullmatch(r"[0-9a-f]{512}",
                                hexfirma):
        return False
    s = int(hexfirma, 16)
    if s >= n:
        return False
    return pow(s, e, n).to_bytes(256, "big") \
        == _em_sha256(mensaje)


def _es_primo_probable(p):
    if p < 2:
        return False
    for q in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29,
              31, 37):
        if p % q == 0:
            return p == q
    d, r = p - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(24):
        a = secrets.randbelow(p - 3) + 2
        x = pow(a, d, p)
        if x in (1, p - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, p)
            if x == p - 1:
                break
        else:
            return False
    return True


def _primo_1024():
    while True:
        p = secrets.randbits(1024) | (1 << 1023) | 1
        if math.gcd(p - 1, 65537) == 1 \
                and _es_primo_probable(p):
            return p


def genera_claves(ruta_privada, ruta_publica):
    for ruta in (ruta_privada, ruta_publica):
        if os.path.exists(ruta):
            raise Falla(f"ya existe, no se pisa: {ruta}")
    while True:
        p, q = _primo_1024(), _primo_1024()
        if p != q and (p * q).bit_length() == 2048:
            break
    n, e = p * q, 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    fd = os.open(ruta_privada,
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                 0o600)
    try:
        os.write(fd, (
            "# void clave privada SCIM RSA-2048 "
            "v144: no compartir, sin HSM\n"
            f"n={n:0512x}\ne={e}\nd={d:0512x}\n"
        ).encode())
    finally:
        os.close(fd)
    with open(ruta_publica, "w", encoding="utf-8") as f:
        f.write("# void clave publica SCIM RSA-2048 "
                "v144\n")
        f.write(f"n={n:0512x}\ne={e}\n")
    return huella_clave(n, e)


# --- base URL y token ---
def valida_base_url(base):
    if not isinstance(base, str) or not base \
            or len(base) > 512:
        raise Veto("base_url invalida")
    if any(ord(c) <= 32 or ord(c) == 127
           for c in base) or "\\" in base:
        raise Veto("base_url con espacios/control/"
                   "backslash vetada")
    try:
        u = urllib.parse.urlsplit(base)
        hostname = u.hostname
        puerto = u.port
    except ValueError:
        # IPv6 mal formada ([::1, []), puerto no numerico
        # o fuera de rango, caracteres NFKC inseguros en
        # el netloc: veto limpio, sin traceback.
        raise Veto("base_url mal formada (host/puerto)")
    if u.scheme not in ("http", "https"):
        raise Veto("base_url solo http(s)")
    if "@" in u.netloc or "?" in base or "#" in base \
            or not hostname:
        raise Veto("base_url con credenciales/query/"
                   "fragmento vetada")
    if puerto is not None and not (1 <= puerto <= 65535):
        raise Veto("base_url con puerto invalido")
    host = hostname.lower()
    if "%" in host or not host.isascii():
        raise Veto("base_url con host no canonico "
                   "(IDNA en punycode)")
    # Loopback solo si es IP literal loopback real
    # (127.0.0.0/8, ::1) o el nombre exacto localhost.
    # Un nombre DNS que empieza por 127. no es loopback.
    loopback = False
    host_url = host
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if u.netloc.startswith("["):
            # Entre corchetes solo cabe IP literal; un
            # IPvFuture tipo [v1.fe] no se reescribe como
            # nombre DNS sin corchetes.
            raise Veto("base_url con host entre "
                       "corchetes no IP vetada")
        if all(c.isdigit() or c == "." for c in host):
            # Parece IPv4 pero no parsea: 127.999.999.999,
            # 127.1, 127.00.0.1... formas ambiguas vetadas.
            raise Veto("base_url con IPv4 no canonica")
        if not re.fullmatch(
                r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?"
                r"(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*\.?$",
                host):
            raise Veto("base_url con host invalido")
        loopback = host == "localhost"
    else:
        loopback = ip.is_loopback
        host_url = f"[{ip}]" if ip.version == 6 else str(ip)
    if u.scheme == "http" and not loopback:
        raise Veto("HTTPS obligatorio fuera de "
                   "loopback: no se conecta")
    ruta = u.path.rstrip("/")
    if ruta:
        if not ruta.startswith("/"):
            raise Veto("base_url con ruta invalida")
        for segmento in ruta.split("/")[1:]:
            decodificado = urllib.parse.unquote(segmento)
            if not segmento \
                    or decodificado in (".", "..") \
                    or "/" in decodificado \
                    or "\\" in decodificado \
                    or any(ord(c) <= 32 or ord(c) == 127
                           for c in decodificado) \
                    or re.search(r"%(?![0-9a-fA-F]{2})",
                                 segmento):
                raise Veto("base_url con ruta no canonica "
                           "(//, ., .. o separadores "
                           "codificados vetados)")
    puerto_txt = f":{puerto}" if puerto else ""
    return f"{u.scheme}://{host_url}{puerto_txt}{ruta}"


def valida_token(token):
    if not isinstance(token, str) \
            or not (MIN_TOKEN <= len(token) <= 8192) \
            or any(not (33 <= ord(c) <= 126)
                   for c in token):
        raise Veto(f"token ausente o invalido (minimo "
                   f"{MIN_TOKEN} caracteres ASCII "
                   "imprimibles sin espacios; archivo "
                   "0600 o VOID_SCIM_TOKEN)")
    return token


def lee_token(archivo=None):
    if archivo:
        modo = os.stat(archivo).st_mode & 0o777
        if modo & 0o077:
            raise Veto(f"archivo de token sin 0600: "
                       f"{oct(modo)}")
        datos = open(archivo, "rb").read(8193)
        if len(datos) > 8192:
            raise Veto("token enorme")
        try:
            token = datos.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise Veto("token no es UTF-8")
    else:
        token = os.environ.get("VOID_SCIM_TOKEN", "")
    return valida_token(token)


class SinRedireccion(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        raise Veto("redireccion SCIM vetada: el "
                   "token no sale a otro host")


class Cliente:
    def __init__(self, base_url, token, timeout=10):
        self.base = valida_base_url(base_url)
        self.token = valida_token(token)
        if not (1 <= timeout <= 30):
            raise Veto("timeout fuera de 1..30 s")
        self.timeout = timeout
        ctx = ssl.create_default_context()
        # ProxyHandler({}): nunca proxy de entorno; el
        # token solo sale directo al host de la base_url.
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            SinRedireccion(),
            urllib.request.HTTPSHandler(context=ctx))

    def pide(self, metodo, ruta, cuerpo=None):
        url = self.base + ruta
        datos = None
        cabeceras = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/scim+json",
        }
        if cuerpo is not None:
            datos = canonico(cuerpo)
            cabeceras["Content-Type"] = \
                "application/scim+json"
        req = urllib.request.Request(
            url, data=datos, headers=cabeceras,
            method=metodo)
        try:
            with self.opener.open(
                    req, timeout=self.timeout) as r:
                estado = r.status
                crudo = r.read(MAX_RESPUESTA + 1)
        except urllib.error.HTTPError as e:
            # No se ecoa el cuerpo del proveedor.
            raise Falla(f"proveedor SCIM HTTP "
                        f"{e.code} en {metodo} {ruta}")
        except Veto:
            raise
        except (urllib.error.URLError, OSError,
                ssl.SSLError) as e:
            raise Falla(f"red SCIM fallo en {metodo} "
                        f"{ruta}: {type(e).__name__}")
        if len(crudo) > MAX_RESPUESTA:
            raise Falla("respuesta SCIM enorme: "
                        "fail-closed")
        if estado == 204 and not crudo:
            return estado, {}
        try:
            valor = json.loads(
                crudo.decode("utf-8"),
                object_pairs_hook=sin_duplicados,
                parse_constant=_sin_constantes)
        except (ValueError, UnicodeDecodeError,
                RecursionError):
            raise Falla("respuesta SCIM no es JSON "
                        "estricto: fail-closed")
        if not isinstance(valor, dict):
            raise Falla("respuesta SCIM no es objeto")
        return estado, valor

    def usuario(self, usuario_id):
        valida_id(usuario_id, "usuario_id")
        estado, datos = self.pide(
            "GET", "/Users/" + urllib.parse.quote(
                usuario_id, safe=""))
        if estado != 200:
            raise Falla(f"GET usuario HTTP {estado}")
        return foto_usuario(datos, usuario_id)

    def busca_user_name(self, user_name):
        if not isinstance(user_name, str) \
                or not (1 <= len(user_name) <= 256) \
                or any(ord(c) < 32 for c in user_name):
            raise Veto("user_name invalido")
        escapado = user_name.replace("\\", "\\\\") \
            .replace('"', '\\"')
        filtro = urllib.parse.quote(
            f'userName eq "{escapado}"', safe="")
        estado, datos = self.pide(
            "GET", f"/Users?filter={filtro}")
        if estado != 200:
            raise Falla(f"GET filtro HTTP {estado}")
        recursos = datos.get("Resources")
        # F5: totalResults manda: una pagina con 1 de
        # 2 no es identidad unica aunque Resources
        # traiga uno solo.
        if datos.get("totalResults") != 1 \
                or not isinstance(recursos, list) \
                or len(recursos) != 1:
            raise Falla("filtro userName no dio "
                        "exactamente un usuario")
        foto = foto_usuario(recursos[0])
        if foto["userName"] != user_name:
            raise Falla("filtro devolvio otro userName")
        return foto

    def grupo(self, grupo_id):
        valida_id(grupo_id, "grupo_id")
        estado, datos = self.pide(
            "GET", "/Groups/" + urllib.parse.quote(
                grupo_id, safe=""))
        if estado != 200:
            raise Falla(f"GET grupo HTTP {estado}")
        return foto_grupo(datos, grupo_id)

    def patch_usuario_activo(self, usuario_id, activo):
        cuerpo = {"schemas": [PATCHOP], "Operations": [
            {"op": "replace", "path": "active",
             "value": activo}]}
        estado, _ = self.pide(
            "PATCH", "/Users/" + urllib.parse.quote(
                usuario_id, safe=""), cuerpo)
        if estado not in (200, 204):
            raise Falla(f"PATCH usuario HTTP {estado}")

    def patch_grupo(self, grupo_id, usuario_id, agregar):
        if agregar:
            operacion = {
                "op": "add", "path": "members",
                "value": [{"value": usuario_id}]}
        else:
            operacion = {
                "op": "remove",
                "path": f'members[value eq '
                        f'"{usuario_id}"]'}
        cuerpo = {"schemas": [PATCHOP],
                  "Operations": [operacion]}
        estado, _ = self.pide(
            "PATCH", "/Groups/" + urllib.parse.quote(
                grupo_id, safe=""), cuerpo)
        if estado not in (200, 204):
            raise Falla(f"PATCH grupo HTTP {estado}")


def valida_id(valor, nombre):
    if not isinstance(valor, str) \
            or not RE_ID.fullmatch(valor):
        raise Veto(f"{nombre} invalido")


def foto_usuario(datos, esperado=None):
    if not isinstance(datos, dict):
        raise Falla("usuario SCIM no es objeto")
    uid = datos.get("id")
    valida_id(uid, "id de usuario del proveedor")
    if esperado is not None and uid != esperado:
        raise Falla("proveedor devolvio otro id")
    user_name = datos.get("userName")
    if user_name is not None and (
            not isinstance(user_name, str)
            or len(user_name) > 256):
        raise Falla("userName del proveedor invalido")
    activo = datos.get("active")
    if activo is not None \
            and not isinstance(activo, bool):
        raise Falla("active del proveedor no es "
                    "booleano: fail-closed")
    return {"id": uid, "userName": user_name,
            "active": activo}


def foto_grupo(datos, esperado=None):
    if not isinstance(datos, dict):
        raise Falla("grupo SCIM no es objeto")
    gid = datos.get("id")
    valida_id(gid, "id de grupo del proveedor")
    if esperado is not None and gid != esperado:
        raise Falla("proveedor devolvio otro grupo")
    miembros = datos.get("members", [])
    if not isinstance(miembros, list) \
            or len(miembros) > 10000:
        raise Falla("members del proveedor invalido")
    ids = []
    for m in miembros:
        if not isinstance(m, dict):
            raise Falla("miembro SCIM no es objeto")
        valida_id(m.get("value"), "id de miembro")
        ids.append(m["value"])
    nombre = datos.get("displayName")
    if nombre is not None and not isinstance(nombre, str):
        raise Falla("displayName invalido")
    return {"id": gid, "displayName": nombre,
            "members": sorted(set(ids))}


# --- propuesta / aprobacion / politica ---
CLAVES_PROPUESTA = {
    "tipo", "operacion", "base_url", "usuario_id",
    "user_name", "grupo_id", "nonce", "emitida",
    "expira"}


def valida_propuesta(p):
    if not isinstance(p, dict) \
            or set(p) != CLAVES_PROPUESTA:
        raise Veto("propuesta con claves no exactas")
    if p["tipo"] != "void-scim-propuesta-v144":
        raise Veto("tipo de propuesta no es v144")
    if p["operacion"] not in OPERACIONES:
        raise Veto("operacion no listada: denegada "
                   "por defecto")
    if valida_base_url(p["base_url"]) != p["base_url"]:
        raise Veto("base_url no canonica")
    valida_id(p["usuario_id"], "usuario_id")
    if p["user_name"] is not None and (
            not isinstance(p["user_name"], str)
            or not (1 <= len(p["user_name"]) <= 256)):
        raise Veto("user_name invalido")
    if p["operacion"].startswith("grupo_"):
        valida_id(p["grupo_id"], "grupo_id")
    elif p["grupo_id"] is not None:
        raise Veto("grupo_id solo en operaciones "
                   "de grupo")
    if not isinstance(p["nonce"], str) \
            or not RE_NONCE.fullmatch(p["nonce"]):
        raise Veto("nonce invalido")
    for k in ("emitida", "expira"):
        if not isinstance(p[k], int) \
                or isinstance(p[k], bool):
            raise Veto(f"{k} no es entero")
    if not (1 <= p["expira"] - p["emitida"]
            <= VENTANA_MAX):
        raise Veto("ventana de propuesta fuera de "
                   f"1..{VENTANA_MAX} s")
    return p


def hash_propuesta(p):
    return hashlib.sha256(
        b"VOID-SCIM-PROP1\n" + canonico(p)).hexdigest()


def crea_propuesta(base_url, operacion, usuario_id,
                   user_name=None, grupo_id=None,
                   segundos=900):
    if operacion not in OPERACIONES:
        raise Veto("operacion no listada: denegada "
                   "por defecto")
    if not (1 <= segundos <= VENTANA_MAX):
        raise Veto("segundos fuera de ventana")
    ahora = int(time.time())
    p = {
        "tipo": "void-scim-propuesta-v144",
        "operacion": operacion,
        "base_url": valida_base_url(base_url),
        "usuario_id": usuario_id,
        "user_name": user_name,
        "grupo_id": grupo_id,
        "nonce": secrets.token_hex(16),
        "emitida": ahora,
        "expira": ahora + segundos,
    }
    return valida_propuesta(p)


def aprueba(p, ruta_privada):
    valida_propuesta(p)
    ahora = int(time.time())
    if not (p["emitida"] <= ahora <= p["expira"]):
        raise Veto("propuesta expirada o futura: "
                   "no se firma")
    n, e, d = lee_clave(ruta_privada, privada=True)
    cuerpo = {
        "tipo": "void-scim-aprobacion-v144",
        "propuesta_hash": hash_propuesta(p),
        "nonce": p["nonce"],
        "emitida": p["emitida"],
        "expira": p["expira"],
        "clave_publica_sha256": huella_clave(n, e),
    }
    cuerpo["firma"] = firma_hex(
        n, d, b"VOID-SCIM-APR1\n" + canonico(cuerpo))
    return cuerpo


def verifica_aprobacion(p, a, ruta_publica):
    valida_propuesta(p)
    if not isinstance(a, dict) or set(a) != {
            "tipo", "propuesta_hash", "nonce",
            "emitida", "expira",
            "clave_publica_sha256", "firma"}:
        raise Veto("aprobacion con claves no exactas")
    n, e = lee_clave(ruta_publica)
    if a["tipo"] != "void-scim-aprobacion-v144" \
            or a["propuesta_hash"] != hash_propuesta(p) \
            or a["nonce"] != p["nonce"] \
            or a["emitida"] != p["emitida"] \
            or a["expira"] != p["expira"] \
            or a["clave_publica_sha256"] \
            != huella_clave(n, e):
        raise Veto("aprobacion no calza con la "
                   "propuesta exacta")
    ahora = int(time.time())
    if not (p["emitida"] <= ahora <= p["expira"]):
        raise Veto("aprobacion expirada o futura")
    cuerpo = {k: v for k, v in a.items()
              if k != "firma"}
    if not verifica_firma(
            n, e, a["firma"],
            b"VOID-SCIM-APR1\n" + canonico(cuerpo)):
        raise Veto("firma de aprobacion invalida")


def firma_politica(base_url, operaciones, segundos,
                   ruta_privada):
    if not operaciones or any(
            o not in OPERACIONES for o in operaciones):
        raise Veto("politica con operacion no listada")
    ahora = int(time.time())
    n, e, d = lee_clave(ruta_privada, privada=True)
    cuerpo = {
        "tipo": "void-scim-politica-v144",
        "base_url": valida_base_url(base_url),
        "operaciones": sorted(set(operaciones)),
        "emitida": ahora,
        "expira": ahora + segundos,
        "clave_publica_sha256": huella_clave(n, e),
    }
    cuerpo["firma"] = firma_hex(
        n, d, b"VOID-SCIM-POL1\n" + canonico(cuerpo))
    return cuerpo


def verifica_politica(p, pol, ruta_publica):
    if not isinstance(pol, dict) or set(pol) != {
            "tipo", "base_url", "operaciones",
            "emitida", "expira",
            "clave_publica_sha256", "firma"}:
        raise Veto("politica con claves no exactas")
    n, e = lee_clave(ruta_publica)
    ahora = int(time.time())
    if pol["tipo"] != "void-scim-politica-v144" \
            or pol["base_url"] != p["base_url"] \
            or p["operacion"] not in pol["operaciones"] \
            or not (pol["emitida"] <= ahora
                    <= pol["expira"]) \
            or pol["clave_publica_sha256"] \
            != huella_clave(n, e):
        raise Veto("politica externa no autoriza "
                   "esta operacion/destino")
    cuerpo = {k: v for k, v in pol.items()
              if k != "firma"}
    if not verifica_firma(
            n, e, pol["firma"],
            b"VOID-SCIM-POL1\n" + canonico(cuerpo)):
        raise Veto("firma de politica invalida")


# --- registro anti-replay ---
def _lee_registro(ruta):
    # Inexistente = inicializacion legitima. Existente
    # pero vacio/corrupto/symlink = fail-closed: nunca
    # se lee como "sin usados" (eso resucita replays).
    try:
        st = os.lstat(ruta)
    except FileNotFoundError:
        return {"usados": []}
    if not stat.S_ISREG(st.st_mode):
        raise Veto("registro anti-replay no es archivo "
                   "regular (symlink vetado)")
    if st.st_mode & 0o022:
        raise Veto("registro anti-replay escribible por "
                   "grupo/otros")
    if st.st_size == 0:
        raise Veto("registro anti-replay vacio: corrupto "
                   "o truncado, fail-closed")
    try:
        fd = os.open(ruta, os.O_RDONLY
                     | getattr(os, "O_NOFOLLOW", 0))
    except OSError as e:
        raise Veto(f"registro anti-replay no legible: "
                   f"{type(e).__name__}")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Veto("registro anti-replay no es "
                       "archivo regular")
        crudo = b""
        while len(crudo) <= MAX_ARCHIVO:
            trozo = os.read(fd, 65536)
            if not trozo:
                break
            crudo += trozo
    finally:
        os.close(fd)
    if len(crudo) > MAX_ARCHIVO:
        raise Falla(f"archivo enorme: {ruta}")
    try:
        datos = json.loads(
            crudo.decode("utf-8"),
            object_pairs_hook=sin_duplicados,
            parse_constant=_sin_constantes)
    except (ValueError, UnicodeDecodeError,
            RecursionError) as e:
        raise Falla(f"JSON invalido en {ruta}: {e}")
    if not isinstance(datos, dict) \
            or set(datos) != {"usados"} \
            or not isinstance(datos["usados"], list) \
            or any(not isinstance(x, str)
                   or not RE_HASH.fullmatch(x)
                   for x in datos["usados"]) \
            or len(set(datos["usados"])) \
            != len(datos["usados"]):
        raise Veto("registro anti-replay invalido")
    return datos


def comprueba_no_usada(ruta, propuesta_hash):
    if not isinstance(propuesta_hash, str) \
            or not RE_HASH.fullmatch(propuesta_hash):
        raise Veto("hash de propuesta invalido")
    if propuesta_hash in _lee_registro(ruta)["usados"]:
        raise Veto("aprobacion reusada (replay): "
                   "veto sin tocar proveedor")


def _fsync_directorio(directorio):
    fd = os.open(directorio, os.O_RDONLY
                 | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def reserva(ruta, propuesta_hash):
    if not isinstance(propuesta_hash, str) \
            or not RE_HASH.fullmatch(propuesta_hash):
        raise Veto("hash de propuesta invalido")
    ruta_abs = os.path.abspath(ruta)
    directorio = os.path.dirname(ruta_abs)
    nombre = os.path.basename(ruta_abs)
    # Candado en archivo hermano estable: el registro se
    # reemplaza por rename, asi que flock sobre el propio
    # registro no serializaria entre inodos distintos.
    try:
        fd_lock = os.open(ruta_abs + ".lock",
                          os.O_RDWR | os.O_CREAT
                          | getattr(os, "O_NOFOLLOW", 0),
                          0o600)
    except OSError as e:
        raise Veto(f"registro anti-replay sin candado: "
                   f"{type(e).__name__}")
    try:
        os.fchmod(fd_lock, 0o600)
        fcntl.flock(fd_lock, fcntl.LOCK_EX)
        datos = _lee_registro(ruta_abs)
        if propuesta_hash in datos["usados"]:
            raise Veto("aprobacion reusada (replay)")
        datos["usados"].append(propuesta_hash)
        cuerpo = (json.dumps(datos, indent=2) + "\n") \
            .encode()
        # Escritura atomica: temporal O_EXCL 0600 en el
        # mismo directorio + fsync + rename + fsync del
        # directorio. Sin ventana de truncado: un crash
        # deja el registro viejo completo o el nuevo.
        tmp = None
        fd = None
        for _ in range(16):
            candidato = os.path.join(
                directorio,
                f".{nombre}.tmp.{os.getpid()}."
                f"{secrets.token_hex(8)}")
            try:
                fd = os.open(candidato,
                             os.O_WRONLY | os.O_CREAT
                             | os.O_EXCL
                             | getattr(os, "O_NOFOLLOW", 0),
                             0o600)
                tmp = candidato
                break
            except FileExistsError:
                continue
        if tmp is None:
            raise Falla("registro anti-replay: no se pudo "
                        "crear temporal")
        try:
            try:
                vista = memoryview(cuerpo)
                while vista:
                    vista = vista[os.write(fd, vista):]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, ruta_abs)
            tmp = None
            _fsync_directorio(directorio)
        finally:
            # Si write/fsync/replace fallan, el temporal
            # no queda huerfano en el directorio.
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
    finally:
        os.close(fd_lock)


# --- ejecucion y recibo ---
def ejecuta(p, aprobacion, ruta_publica,
            ruta_recibo_privada, token,
            registro, politica=None, timeout=10):
    verifica_aprobacion(p, aprobacion, ruta_publica)
    if politica is not None:
        verifica_politica(p, politica, ruta_publica)
    ph = hash_propuesta(p)
    comprueba_no_usada(registro, ph)
    cliente = Cliente(p["base_url"], token, timeout)
    antes_usuario = cliente.usuario(p["usuario_id"])
    if p["user_name"] is not None \
            and antes_usuario["userName"] \
            != p["user_name"]:
        raise Veto("userName no calza con el id: "
                   "no se toca proveedor")
    op = p["operacion"]
    antes_grupo = None
    if op == "desactivar" \
            and antes_usuario["active"] is not True:
        raise Veto("precondicion: usuario no esta "
                   "activo, no se hace PATCH")
    if op == "reactivar" \
            and antes_usuario["active"] is not False:
        raise Veto("precondicion: usuario no esta "
                   "desactivado, no se hace PATCH")
    if op.startswith("grupo_"):
        antes_grupo = cliente.grupo(p["grupo_id"])
        miembro = p["usuario_id"] \
            in antes_grupo["members"]
        if op == "grupo_agregar" and miembro:
            raise Veto("precondicion: ya es miembro")
        if op == "grupo_quitar" and not miembro:
            raise Veto("precondicion: no es miembro")
    antes = {"usuario": antes_usuario,
             "grupo": antes_grupo}
    # Los GET previos pudieron cruzar la expiracion:
    # revalidar justo antes de reservar y hacer PATCH.
    ahora = int(time.time())
    if not (p["emitida"] <= ahora <= p["expira"]):
        raise Veto("aprobacion expirada durante los GET "
                   "previos: veto sin PATCH")
    if politica is not None and not (
            politica["emitida"] <= ahora
            <= politica["expira"]):
        raise Veto("politica expirada durante los GET "
                   "previos: veto sin PATCH")
    # Desde aqui la aprobacion queda quemada aunque
    # el PATCH falle: fail-closed contra replay.
    reserva(registro, ph)
    t0 = time.perf_counter()
    try:
        if op in ("desactivar", "reactivar"):
            cliente.patch_usuario_activo(
                p["usuario_id"], op == "reactivar")
        else:
            cliente.patch_grupo(
                p["grupo_id"], p["usuario_id"],
                op == "grupo_agregar")
        despues_usuario = cliente.usuario(
            p["usuario_id"])
        despues_grupo = cliente.grupo(p["grupo_id"]) \
            if op.startswith("grupo_") else None
        if op == "desactivar" \
                and despues_usuario["active"] is not False:
            raise Falla("verificacion GET: sigue activo")
        if op == "reactivar" \
                and despues_usuario["active"] is not True:
            raise Falla("verificacion GET: sigue "
                        "desactivado")
        if op == "grupo_agregar" and p["usuario_id"] \
                not in despues_grupo["members"]:
            raise Falla("verificacion GET: no entro "
                        "al grupo")
        if op == "grupo_quitar" and p["usuario_id"] \
                in despues_grupo["members"]:
            raise Falla("verificacion GET: sigue en "
                        "el grupo")
    except (Falla, Veto) as e:
        recibo = _recibo(p, ph, antes, None,
                         "fallo_tras_reserva", str(e),
                         ruta_recibo_privada, t0)
        e.recibo = recibo
        raise
    despues = {"usuario": despues_usuario,
               "grupo": despues_grupo}
    return _recibo(p, ph, antes, despues, "ok", None,
                   ruta_recibo_privada, t0)


def _recibo(p, ph, antes, despues, resultado, error,
            ruta_privada, t0):
    n, e, d = lee_clave(ruta_privada, privada=True)
    cuerpo = {
        "tipo": "void-scim-recibo-v144",
        "propuesta": p,
        "propuesta_hash": ph,
        "antes": antes,
        "despues": despues,
        "resultado": resultado,
        "error": error,
        "ejecutada_en": int(time.time()),
        "ms_patch_y_verificacion": round(
            (time.perf_counter() - t0) * 1000, 3),
        "clave_publica_sha256": huella_clave(n, e),
    }
    cuerpo["firma"] = firma_hex(
        n, d, b"VOID-SCIM-REC1\n" + canonico(cuerpo))
    return cuerpo


def verifica_recibo(recibo, ruta_publica):
    # F5: firma valida no es exito. Un recibo firmado
    # de fallo_tras_reserva verificaba ok:true; ahora
    # se exige resultado ok, error nulo, claves exactas
    # y estado despues igual al deseado por la operacion.
    if not isinstance(recibo, dict) \
            or set(recibo) != {
                "tipo", "propuesta", "propuesta_hash",
                "antes", "despues", "resultado", "error",
                "ejecutada_en", "ms_patch_y_verificacion",
                "clave_publica_sha256", "firma"} \
            or recibo.get("tipo") \
            != "void-scim-recibo-v144":
        raise Veto("recibo no es v144 firmado exacto")
    if recibo.get("resultado") != "ok" \
            or recibo.get("error") is not None:
        raise Veto("recibo firmado de fallo: no es "
                   "prueba de ejecucion")
    p = valida_propuesta(recibo.get("propuesta"))
    despues = recibo.get("despues")
    if not isinstance(despues, dict) \
            or set(despues) != {"usuario", "grupo"}:
        raise Veto("recibo sin estado despues exacto")
    foto_u = foto_usuario(despues["usuario"], p["usuario_id"])
    op = p["operacion"]
    if op == "desactivar" and foto_u["active"] is not False:
        raise Veto("recibo ok pero usuario sigue activo")
    if op == "reactivar" and foto_u["active"] is not True:
        raise Veto("recibo ok pero usuario sigue desactivado")
    if op.startswith("grupo_"):
        foto_g = foto_grupo(despues["grupo"], p["grupo_id"])
        miembro = p["usuario_id"] in foto_g["members"]
        if op == "grupo_agregar" and not miembro:
            raise Veto("recibo ok pero no entro al grupo")
        if op == "grupo_quitar" and miembro:
            raise Veto("recibo ok pero sigue en el grupo")
    elif despues["grupo"] is not None:
        raise Veto("recibo ok con grupo ajeno")
    if recibo.get("propuesta_hash") \
            != hash_propuesta(p):
        raise Veto("hash de propuesta del recibo "
                   "no calza")
    n, e = lee_clave(ruta_publica)
    if recibo.get("clave_publica_sha256") \
            != huella_clave(n, e):
        raise Veto("recibo firmado por otra clave")
    cuerpo = {k: v for k, v in recibo.items()
              if k != "firma"}
    if not verifica_firma(
            n, e, recibo["firma"],
            b"VOID-SCIM-REC1\n" + canonico(cuerpo)):
        raise Veto("firma del recibo invalida: "
                   "alterado o ajeno")
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="void v144 adaptador SCIM 2.0")
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("genera-claves")
    g.add_argument("--privada", required=True)
    g.add_argument("--publica", required=True)

    l = sub.add_parser("leer")
    l.add_argument("--base-url", required=True)
    l.add_argument("--token-archivo")
    l.add_argument("--usuario-id")
    l.add_argument("--user-name")
    l.add_argument("--grupo-id")
    l.add_argument("--timeout", type=int, default=10)

    pr = sub.add_parser("propuesta")
    pr.add_argument("--base-url", required=True)
    pr.add_argument("--operacion", required=True,
                    choices=OPERACIONES)
    pr.add_argument("--usuario-id", required=True)
    pr.add_argument("--user-name")
    pr.add_argument("--grupo-id")
    pr.add_argument("--segundos", type=int,
                    default=900)
    pr.add_argument("--salida", required=True)

    a = sub.add_parser("aprueba")
    a.add_argument("--propuesta", required=True)
    a.add_argument("--clave-privada",
                   default=PRIVADA_DEFECTO)
    a.add_argument("--salida", required=True)

    po = sub.add_parser("firma-politica")
    po.add_argument("--base-url", required=True)
    po.add_argument("--operaciones", required=True,
                    help="lista separada por comas")
    po.add_argument("--segundos", type=int,
                    default=86400)
    po.add_argument("--clave-privada",
                    default=PRIVADA_DEFECTO)
    po.add_argument("--salida", required=True)

    ej = sub.add_parser("ejecuta")
    ej.add_argument("--propuesta", required=True)
    ej.add_argument("--aprobacion", required=True)
    ej.add_argument("--politica")
    ej.add_argument("--clave-publica",
                    default=PUBLICA_DEFECTO)
    ej.add_argument("--clave-recibo-privada",
                    default=PRIVADA_DEFECTO)
    ej.add_argument("--token-archivo")
    ej.add_argument("--registro",
                    default=".void-scim-usados.json")
    ej.add_argument("--recibo")
    ej.add_argument("--timeout", type=int, default=10)

    vr = sub.add_parser("verifica-recibo")
    vr.add_argument("--recibo", required=True)
    vr.add_argument("--clave-publica",
                    default=PUBLICA_DEFECTO)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "genera-claves":
            huella = genera_claves(args.privada,
                                   args.publica)
            print(json.dumps(
                {"ok": True,
                 "clave_publica_sha256": huella}))
        elif args.cmd == "leer":
            cliente = Cliente(
                args.base_url,
                lee_token(args.token_archivo),
                args.timeout)
            if args.grupo_id:
                salida = cliente.grupo(args.grupo_id)
            elif args.usuario_id:
                salida = cliente.usuario(
                    args.usuario_id)
            elif args.user_name:
                salida = cliente.busca_user_name(
                    args.user_name)
            else:
                raise Veto("leer exige --usuario-id, "
                           "--user-name o --grupo-id")
            print(json.dumps(salida, ensure_ascii=False))
        elif args.cmd == "propuesta":
            p = crea_propuesta(
                args.base_url, args.operacion,
                args.usuario_id, args.user_name,
                args.grupo_id, args.segundos)
            escribe_json(args.salida, p)
            print(json.dumps(
                {"ok": True,
                 "propuesta_hash": hash_propuesta(p)}))
        elif args.cmd == "aprueba":
            p = lee_json_archivo(args.propuesta)
            salida = aprueba(p, args.clave_privada)
            escribe_json(args.salida, salida)
            print(json.dumps(
                {"ok": True,
                 "propuesta_hash":
                     salida["propuesta_hash"]}))
        elif args.cmd == "firma-politica":
            salida = firma_politica(
                args.base_url,
                args.operaciones.split(","),
                args.segundos, args.clave_privada)
            escribe_json(args.salida, salida)
            print(json.dumps({"ok": True}))
        elif args.cmd == "ejecuta":
            p = lee_json_archivo(args.propuesta)
            aprobacion = lee_json_archivo(
                args.aprobacion)
            politica = lee_json_archivo(args.politica) \
                if args.politica else None
            try:
                recibo = ejecuta(
                    p, aprobacion, args.clave_publica,
                    args.clave_recibo_privada,
                    lee_token(args.token_archivo),
                    args.registro, politica,
                    args.timeout)
            except (Falla, Veto) as e:
                recibo = getattr(e, "recibo", None)
                if recibo is not None and args.recibo:
                    escribe_json(args.recibo, recibo)
                raise
            if args.recibo:
                escribe_json(args.recibo, recibo)
            print(json.dumps(recibo,
                             ensure_ascii=False))
        elif args.cmd == "verifica-recibo":
            recibo = lee_json_archivo(args.recibo)
            verifica_recibo(recibo, args.clave_publica)
            print(json.dumps(
                {"ok": True,
                 "resultado": recibo["resultado"],
                 "propuesta_hash":
                     recibo["propuesta_hash"]}))
        return 0
    except Veto as e:
        print(json.dumps({"ok": False, "veto": str(e)},
                         ensure_ascii=False),
              file=sys.stderr)
        return 7
    except (Falla, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e)},
                         ensure_ascii=False),
              file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
