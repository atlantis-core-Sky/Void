#!/usr/bin/env python3
# void v144: servidor SCIM 2.0 de referencia
# ligero, SOLO pa' probar el protocolo del
# adaptador iam-real/scim.py sin fingir que es
# Entra, Okta ni Keycloak. Subset declarado de
# RFC 7644:
#   GET   /ServiceProviderConfig
#   GET   /Users/{id}
#   GET   /Users?filter=userName eq "..."
#   PATCH /Users/{id}   replace active (bool)
#   GET   /Groups/{id}
#   PATCH /Groups/{id}  add members [{value}]
#                       remove members[value eq "id"]
# Todo lo demas: 404/405 SCIM. Bearer exigido
# (archivo 0600 o VOID_SCIM_TOKEN), escucha
# solo loopback, cuerpo maximo 65536 B, JSON
# estricto sin claves duplicadas, estado en un
# archivo JSON del operador (temporal en las
# pruebas) persistido atomico tras cada PATCH.
# El estado guarda _meta con conteos get/patch
# pa' que la verificacion pruebe que un veto
# no toco al proveedor; _meta no sale por API.
# Solo biblioteca estandar, un proceso
# secuencial. Sin emojis.
#
# Uso:
#   servidor_referencia.py --puerto 0 \
#     --estado estado.json --semilla semilla.json \
#     --token-archivo token.txt
# Imprime una linea JSON {"puerto": N} al
# escuchar. Semilla: {"users": [...], "groups":
# [...]} con id/userName/active y
# id/displayName/members [{value}].
import argparse, hmac, json, os, re, sys
import urllib.parse
from http.server import BaseHTTPRequestHandler
from http.server import HTTPServer

MAX_CUERPO = 65536
MIN_TOKEN = 16
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
PATCHOP = ("urn:ietf:params:scim:api:messages:"
           "2.0:PatchOp")
USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
LISTA = ("urn:ietf:params:scim:api:messages:"
         "2.0:ListResponse")
RE_FILTRO = re.compile(
    r'^userName eq "((?:\\.|[^"\\])*)"$')
RE_REMOVE = re.compile(
    r'^members\[value eq "([A-Za-z0-9._~:\-]{1,256})"\]$')


def sin_duplicados(pares):
    salida = {}
    for k, v in pares:
        if k in salida:
            raise ValueError("clave duplicada")
        salida[k] = v
    return salida


class Estado:
    def __init__(self, ruta, semilla):
        self.ruta = ruta
        if os.path.exists(ruta):
            self.datos = json.load(
                open(ruta, encoding="utf-8"))
        else:
            self.datos = {
                "users": semilla.get("users", []),
                "groups": semilla.get("groups", []),
                "_meta": {"get": 0, "patch": 0},
            }
            self.guarda()

    def guarda(self):
        # F5: tmp unico O_EXCL|NOFOLLOW: un .tmp
        # preplantado (symlink/hardlink) ya no se
        # sigue ni se trunca el destino.
        import secrets as _secrets
        tmp = self.ruta + ".tmp." + _secrets.token_hex(8)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT
                     | os.O_EXCL
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (json.dumps(
                self.datos, ensure_ascii=False,
                indent=2) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.ruta)

    def usuario(self, uid):
        for u in self.datos["users"]:
            if u.get("id") == uid:
                return u
        return None

    def grupo(self, gid):
        for g in self.datos["groups"]:
            if g.get("id") == gid:
                return g
        return None


def vista_usuario(u):
    return {"schemas": [USER], "id": u["id"],
            "userName": u.get("userName"),
            "active": u.get("active")}


def vista_grupo(g):
    return {"schemas": [GROUP], "id": g["id"],
            "displayName": g.get("displayName"),
            "members": [{"value": m["value"]}
                        for m in g.get("members", [])]}


def valida_token(token):
    # Un solo criterio para lee_token() y
    # haz_manejador(): vacio o corto nunca autentica
    # (sin esto, un archivo de token vacio hacia
    # valido "Authorization: Bearer ").
    if not isinstance(token, str) \
            or not (MIN_TOKEN <= len(token) <= 8192) \
            or any(not (33 <= ord(c) <= 126)
                   for c in token):
        raise ValueError(
            f"token invalido: minimo {MIN_TOKEN} "
            "caracteres ASCII imprimibles sin espacios "
            "(archivo 0600 o VOID_SCIM_TOKEN)")
    return token


def haz_manejador(estado, token):
    valida_token(token)
    class Manejador(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            # F5: un cliente lento no bloquea el
            # servidor secuencial para siempre.
            self.connection.settimeout(10)

        def log_message(self, *a):
            pass

        def responde(self, codigo, cuerpo):
            datos = json.dumps(
                cuerpo, ensure_ascii=False).encode()
            self.send_response(codigo)
            self.send_header(
                "Content-Type", "application/scim+json")
            self.send_header("Content-Length",
                             str(len(datos)))
            self.end_headers()
            self.wfile.write(datos)

        def error_scim(self, codigo, detalle):
            self.responde(codigo, {
                "schemas": [ERROR], "status": str(codigo),
                "detail": detalle})

        def autorizado(self):
            cab = self.headers.get("Authorization", "")
            esperado = f"Bearer {token}"
            return hmac.compare_digest(
                cab.encode("utf-8", "surrogateescape"),
                esperado.encode("utf-8"))

        def cuerpo_json(self):
            tipo = self.headers.get(
                "Content-Type", "").split(";")[0].strip()
            if tipo not in ("application/scim+json",
                            "application/json"):
                raise ValueError("content-type")
            largo = int(self.headers.get(
                "Content-Length", "0"))
            if largo <= 0 or largo > MAX_CUERPO:
                raise ValueError("largo")
            crudo = self.rfile.read(largo)
            valor = json.loads(
                crudo.decode("utf-8"),
                object_pairs_hook=sin_duplicados,
                parse_constant=lambda c: (_ for _ in ()).throw(
                    ValueError("constante vetada")))
            if not isinstance(valor, dict):
                raise ValueError("no objeto")
            return valor

        def do_GET(self):
            if not self.autorizado():
                return self.error_scim(401, "bearer")
            estado.datos["_meta"]["get"] += 1
            estado.guarda()
            u = urllib.parse.urlsplit(self.path)
            ruta = urllib.parse.unquote(u.path)
            if ruta == "/ServiceProviderConfig":
                return self.responde(200, {
                    "schemas": [
                        "urn:ietf:params:scim:schemas:"
                        "core:2.0:ServiceProviderConfig"],
                    "patch": {"supported": True},
                    "bulk": {"supported": False,
                             "maxOperations": 0,
                             "maxPayloadSize": 0},
                    "filter": {"supported": True,
                               "maxResults": 200},
                    "changePassword": {"supported": False},
                    "sort": {"supported": False},
                    "etag": {"supported": False},
                    "authenticationSchemes": [{
                        "type": "oauthbearertoken",
                        "name": "OAuth Bearer Token",
                        "description":
                            "referencia void v144"}],
                })
            if ruta == "/Users":
                q = urllib.parse.parse_qs(u.query)
                filtro = q.get("filter", [""])[0]
                m = RE_FILTRO.fullmatch(filtro)
                if not m:
                    return self.error_scim(
                        400, "filtro no soportado")
                nombre = m.group(1).replace(
                    '\\"', '"').replace("\\\\", "\\")
                hallados = [vista_usuario(x) for x in
                            estado.datos["users"]
                            if x.get("userName") == nombre]
                return self.responde(200, {
                    "schemas": [LISTA],
                    "totalResults": len(hallados),
                    "startIndex": 1,
                    "itemsPerPage": len(hallados),
                    "Resources": hallados})
            m = re.fullmatch(r"/Users/([^/]+)", ruta)
            if m:
                usuario = estado.usuario(m.group(1))
                if usuario is None:
                    return self.error_scim(
                        404, "usuario no existe")
                return self.responde(
                    200, vista_usuario(usuario))
            m = re.fullmatch(r"/Groups/([^/]+)", ruta)
            if m:
                grupo = estado.grupo(m.group(1))
                if grupo is None:
                    return self.error_scim(
                        404, "grupo no existe")
                return self.responde(
                    200, vista_grupo(grupo))
            return self.error_scim(404, "ruta no "
                                        "soportada")

        def do_PATCH(self):
            if not self.autorizado():
                return self.error_scim(401, "bearer")
            try:
                cuerpo = self.cuerpo_json()
            except (ValueError, UnicodeDecodeError,
                    RecursionError):
                return self.error_scim(400, "cuerpo")
            if cuerpo.get("schemas") != [PATCHOP] \
                    or not isinstance(
                        cuerpo.get("Operations"), list) \
                    or len(cuerpo["Operations"]) != 1 \
                    or not isinstance(
                        cuerpo["Operations"][0], dict):
                return self.error_scim(
                    400, "PatchOp de una operacion")
            operacion = cuerpo["Operations"][0]
            ruta = urllib.parse.unquote(
                urllib.parse.urlsplit(self.path).path)
            m = re.fullmatch(r"/Users/([^/]+)", ruta)
            if m:
                usuario = estado.usuario(m.group(1))
                if usuario is None:
                    return self.error_scim(
                        404, "usuario no existe")
                if operacion.get("op") != "replace" \
                        or operacion.get("path") \
                        != "active" \
                        or not isinstance(
                            operacion.get("value"), bool) \
                        or set(operacion) != {
                            "op", "path", "value"}:
                    return self.error_scim(
                        400, "solo replace active bool")
                usuario["active"] = operacion["value"]
                estado.datos["_meta"]["patch"] += 1
                estado.guarda()
                return self.responde(
                    200, vista_usuario(usuario))
            m = re.fullmatch(r"/Groups/([^/]+)", ruta)
            if m:
                grupo = estado.grupo(m.group(1))
                if grupo is None:
                    return self.error_scim(
                        404, "grupo no existe")
                miembros = grupo.setdefault("members", [])
                if operacion.get("op") == "add" \
                        and operacion.get("path") \
                        == "members" \
                        and isinstance(
                            operacion.get("value"), list) \
                        and len(operacion["value"]) == 1 \
                        and isinstance(
                            operacion["value"][0], dict) \
                        and set(operacion["value"][0]) \
                        == {"value"}:
                    uid = operacion["value"][0]["value"]
                    if estado.usuario(uid) is None:
                        return self.error_scim(
                            400, "miembro no existe")
                    if uid not in [x["value"]
                                   for x in miembros]:
                        miembros.append({"value": uid})
                elif operacion.get("op") == "remove":
                    mm = RE_REMOVE.fullmatch(
                        operacion.get("path", ""))
                    if not mm:
                        return self.error_scim(
                            400, "remove no soportado")
                    grupo["members"] = [
                        x for x in miembros
                        if x["value"] != mm.group(1)]
                else:
                    return self.error_scim(
                        400, "operacion de grupo no "
                             "soportada")
                estado.datos["_meta"]["patch"] += 1
                estado.guarda()
                return self.responde(
                    200, vista_grupo(grupo))
            return self.error_scim(404, "ruta no "
                                        "soportada")

        def _no(self):
            if not self.autorizado():
                return self.error_scim(401, "bearer")
            self.error_scim(405, "metodo no soportado")

        do_POST = _no
        do_PUT = _no
        do_DELETE = _no

    return Manejador


def lee_token(archivo):
    if archivo:
        modo = os.stat(archivo).st_mode & 0o777
        if modo & 0o077:
            raise SystemExit("token sin 0600")
        datos = open(archivo, "rb").read(8193)
        if len(datos) > 8192:
            raise SystemExit("token enorme")
        try:
            token = datos.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise SystemExit("token no es UTF-8")
    else:
        token = os.environ.get("VOID_SCIM_TOKEN", "")
    try:
        return valida_token(token)
    except ValueError as e:
        raise SystemExit(str(e))


def main():
    ap = argparse.ArgumentParser(
        description="SCIM referencia void v144")
    ap.add_argument("--puerto", type=int, default=0)
    ap.add_argument("--estado", required=True)
    ap.add_argument("--semilla")
    ap.add_argument("--token-archivo")
    args = ap.parse_args()
    semilla = {}
    if args.semilla:
        semilla = json.load(
            open(args.semilla, encoding="utf-8"))
    estado = Estado(args.estado, semilla)
    token = lee_token(args.token_archivo)
    servidor = HTTPServer(
        ("127.0.0.1", args.puerto),
        haz_manejador(estado, token))
    print(json.dumps(
        {"puerto": servidor.server_address[1]}),
        flush=True)
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
