#!/usr/bin/env python3
# void v174: guardia de la cache anti-replay
# 0-RTT (tls-early-replay.bin, registros de
# 40 B sha256(ticket) || expiracion BE) contra
# restauracion, borrado, snapshots y caidas
# de escritura. Sin caracteristicas nuevas:
# el servidor en signos (v171) ya marca con
# flock+fsync+relectura antes de aceptar y
# veta cache corrupta/llena 2027, pero crear
# la cache si falta hace que borrarla o
# restaurarla a un snapshot viejo resucite
# tickets. Esta guardia del operador corre
# ANTES de arrancar el servidor (compuerta
# fail-closed) y espeja la cabeza de la cache
# (registros + sha256 del prefijo) en un
# directorio separado 0700 con clave propia
# 0600 y HMAC VOID-TLS-AR1, escritura atomica
# temp+fsync+rename+fsync dir.
#
# init: crea cache vacia 0600 y espejo; si
# cualquiera ya existe (o queda estado
# parcial) veta, nunca re-inicializa encima.
# verifica: cache ausente, espejo ausente,
# cache mas corta que el espejo (truncado o
# snapshot viejo), prefijo distinto al
# espejado (restauracion/edicion) o espejo
# alterado vetan exit 7/9 sin tocar nada.
# Cache que crecio append-only desde el
# espejo (el servidor marco tickets) se
# acepta y se re-espeja. Cola rota (largo no
# multiplo de 40) mas alla del espejo es
# caida a mitad de append del servidor: ese
# registro nunca se acepto (el servidor
# fsync+relee antes de responder), se trunca
# al prefijo espejado y se reporta. Cola rota
# dentro del prefijo espejado veta.
#
# Honesto: restaurar cache Y espejo al mismo
# snapshot, o borrar ambos y re-init, sigue
# indetectable en la misma maquina (C09:
# ancla fuera del snapshot/TPM/HSM). El
# espejo debe vivir fuera del snapshot del
# cwd del servidor, ideal otro dueno/montaje,
# y el cwd del servidor 0700 del uid del
# servicio: sin la guardia en el arranque, el
# servidor solo todavia crea cache ausente.
# Solo biblioteca estandar. Sin emojis.
import fcntl, hashlib, hmac, json, os, re, secrets
import sys

DOMINIO = b"VOID-TLS-AR1\n"
REGISTRO = 40
MAX_REGISTROS = 4096
ESPEJO_CABEZA = "antireplay-espejo-cabeza.json"
ESPEJO_CLAVE = "antireplay-espejo-clave.bin"
CANDADO = "antireplay.lock"


class Falla(Exception):
    def __init__(self, mensaje, codigo=9):
        super().__init__(mensaje)
        self.codigo = codigo


def canonico(datos):
    return json.dumps(
        datos, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")


def fsync_dir(ruta):
    fd = os.open(ruta, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def chequea_dir(ruta, que):
    if os.path.islink(ruta) or not os.path.isdir(ruta):
        raise Falla(f"{que} no es directorio real: "
                    f"{ruta}")
    modo = os.stat(ruta).st_mode & 0o777
    if modo & 0o077:
        raise Falla(f"{que} con permisos "
                    f"{oct(modo)}, se exige 0700")


def chequea_archivo(ruta, que):
    if os.path.islink(ruta) or not os.path.isfile(ruta):
        raise Falla(f"{que} no es archivo regular: "
                    f"{ruta}")
    modo = os.stat(ruta).st_mode & 0o777
    if modo & 0o077:
        raise Falla(f"{que} con permisos "
                    f"{oct(modo)}, se exige 0600")


def escribe_atomico(ruta, datos):
    tmp = ruta + ".tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_TRUNC
                 | os.O_WRONLY | os.O_NOFOLLOW,
                 0o600)
    try:
        # Si el tmp ya existia con 0666, el
        # modo de creacion no aplica y el
        # rename dejaba la cabeza HMAC
        # escribible por otros: fchmod manda.
        os.fchmod(fd, 0o600)
        vista = memoryview(datos)
        while vista:
            escrito = os.write(fd, vista)
            vista = vista[escrito:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, ruta)
    fsync_dir(os.path.dirname(ruta) or ".")


class Guardia:
    def __init__(self, cache, espejo):
        self.cache = cache
        self.espejo = espejo
        self.fd_lock = None

    def __enter__(self):
        os.makedirs(self.espejo, exist_ok=True)
        if os.path.islink(self.espejo):
            raise Falla("espejo es symlink")
        self.fd_lock = os.open(
            os.path.join(self.espejo, CANDADO),
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
            0o600)
        fcntl.flock(self.fd_lock, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.fd_lock, fcntl.LOCK_UN)
        os.close(self.fd_lock)
        self.fd_lock = None
        return False

    def _clave(self):
        ruta = os.path.join(self.espejo, ESPEJO_CLAVE)
        if not os.path.isfile(ruta):
            raise Falla("espejo sin clave: estado "
                        "incompleto, veto", codigo=7)
        chequea_archivo(ruta, "clave del espejo")
        clave = open(ruta, "rb").read()
        if len(clave) != 32:
            raise Falla("clave del espejo no es "
                        "de 32 B")
        return clave

    def _lee_espejo(self):
        chequea_dir(self.espejo, "dir espejo")
        ruta = os.path.join(self.espejo, ESPEJO_CABEZA)
        if not os.path.isfile(ruta):
            raise Falla(
                "espejo borrado con cache presente: "
                "veto", codigo=7)
        chequea_archivo(ruta, "cabeza del espejo")
        try:
            datos = json.loads(
                open(ruta, encoding="utf-8").read())
        except ValueError:
            raise Falla("cabeza del espejo no es "
                        "JSON: corrupta o caida")
        if not isinstance(datos, dict) \
                or set(datos) != {"registros",
                                  "sha256",
                                  "hmac"} \
                or type(datos.get("registros")) \
                is not int \
                or datos["registros"] < 0 \
                or not isinstance(
                    datos.get("sha256"), str) \
                or not re.fullmatch(
                    r"[0-9a-f]{64}",
                    datos["sha256"]) \
                or not isinstance(
                    datos.get("hmac"), str):
            raise Falla(
                "cabeza del espejo mal formada",
                codigo=7)
        cuerpo = {k: v for k, v in datos.items()
                  if k != "hmac"}
        esperado = hmac.new(
            self._clave(), DOMINIO + canonico(cuerpo),
            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(
                str(datos.get("hmac", "")), esperado):
            raise Falla("HMAC del espejo no verifica: "
                        "alterado o clave ajena",
                        codigo=7)
        if not isinstance(datos.get("registros"), int) \
                or datos["registros"] < 0 \
                or len(str(datos.get("sha256", ""))) \
                != 64:
            raise Falla("cabeza del espejo mal formada")
        return datos

    def _escribe_espejo(self, registros, sha):
        chequea_dir(self.espejo, "dir espejo")
        cuerpo = {"registros": registros,
                  "sha256": sha}
        cuerpo["hmac"] = hmac.new(
            self._clave(), DOMINIO + canonico(cuerpo),
            hashlib.sha256).hexdigest()
        escribe_atomico(
            os.path.join(self.espejo, ESPEJO_CABEZA),
            canonico(cuerpo) + b"\n")

    def init(self):
        existe_cache = os.path.exists(self.cache)
        existe_espejo = os.path.exists(os.path.join(
            self.espejo, ESPEJO_CLAVE)) or \
            os.path.exists(os.path.join(
                self.espejo, ESPEJO_CABEZA))
        if existe_cache or existe_espejo:
            raise Falla(
                "cache o espejo ya existen (o quedo "
                "estado parcial): no se sobrescribe "
                "ni se re-inicializa",
                codigo=7 if existe_cache
                != existe_espejo else 9)
        dir_cache = os.path.dirname(
            os.path.abspath(self.cache))
        chequea_dir(dir_cache, "dir de la cache")
        os.chmod(self.espejo, 0o700)
        fd = os.open(os.path.join(self.espejo,
                                  ESPEJO_CLAVE),
                     os.O_CREAT | os.O_EXCL
                     | os.O_WRONLY | os.O_NOFOLLOW,
                     0o600)
        try:
            os.write(fd, secrets.token_bytes(32))
            os.fsync(fd)
        finally:
            os.close(fd)
        fd = os.open(self.cache,
                     os.O_CREAT | os.O_EXCL
                     | os.O_WRONLY | os.O_NOFOLLOW,
                     0o600)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        fsync_dir(dir_cache)
        self._escribe_espejo(
            0, hashlib.sha256(b"").hexdigest())
        return {"ok": True, "cache": self.cache,
                "espejo": self.espejo, "registros": 0}

    def verifica(self):
        espejo = self._lee_espejo()
        if not os.path.isfile(self.cache):
            raise Falla(
                "cache anti-replay borrada con "
                "espejo presente: restauracion/"
                "borrado, veto sin arrancar",
                codigo=7)
        chequea_archivo(self.cache, "cache anti-replay")
        chequea_dir(os.path.dirname(
            os.path.abspath(self.cache)),
            "dir de la cache")
        datos = open(self.cache, "rb").read()
        espejados = espejo["registros"]
        prefijo = espejados * REGISTRO
        if len(datos) < prefijo:
            raise Falla(
                f"cache {len(datos)} B mas corta que "
                f"el espejo ({espejados} registros): "
                "truncada o snapshot viejo, veto",
                codigo=7)
        if hashlib.sha256(
                datos[:prefijo]).hexdigest() \
                != espejo["sha256"]:
            raise Falla(
                "prefijo de la cache no calza con "
                "el espejo: restaurada o editada, "
                "veto", codigo=7)
        recuperado = None
        resto = len(datos) % REGISTRO
        if resto:
            if len(datos) - resto < prefijo:
                raise Falla(
                    "cola rota dentro del prefijo "
                    "espejado: veto", codigo=7)
            # Caida a mitad de append tras el
            # espejo: el registro parcial nunca
            # se acepto, se trunca a registros
            # enteros y se re-espeja abajo.
            fd = os.open(self.cache, os.O_WRONLY
                         | os.O_NOFOLLOW)
            try:
                os.ftruncate(fd, len(datos) - resto)
                os.fsync(fd)
            finally:
                os.close(fd)
            fsync_dir(os.path.dirname(
                os.path.abspath(self.cache)))
            datos = datos[:len(datos) - resto]
            recuperado = "cola-rota-truncada"
        registros = len(datos) // REGISTRO
        hashes = [datos[i * REGISTRO:
                         i * REGISTRO + 32]
                  for i in range(registros)]
        if len(set(hashes)) != len(hashes):
            raise Falla(
                "cache anti-replay con hash de "
                "ticket duplicado: el servidor "
                "nunca debe anexarlo dos veces, "
                "veto", codigo=7)
        if registros > MAX_REGISTROS:
            raise Falla(
                f"cache con {registros} registros "
                f"sobre el maximo {MAX_REGISTROS}: "
                "veto", codigo=7)
        crecio = registros - espejados
        if crecio or recuperado:
            self._escribe_espejo(
                registros,
                hashlib.sha256(datos).hexdigest())
        return {"ok": True, "registros": registros,
                "registros_espejados_antes": espejados,
                "crecio": crecio,
                "recuperado": recuperado,
                "sha256": hashlib.sha256(
                    datos).hexdigest()}


def parsea(argv):
    if not argv or argv[0] not in ("init", "verifica"):
        raise Falla(
            "uso: antireplay.py <init|verifica> "
            "--cache RUTA --espejo DIR", codigo=2)
    comando, resto = argv[0], argv[1:]
    args = {}
    i = 0
    while i < len(resto):
        if resto[i] not in ("--cache", "--espejo") \
                or i + 1 >= len(resto):
            raise Falla(f"argumento malo: {resto[i]}",
                        codigo=2)
        args[resto[i][2:]] = resto[i + 1]
        i += 2
    if "cache" not in args or "espejo" not in args:
        raise Falla("faltan --cache y --espejo",
                    codigo=2)
    if os.path.abspath(args["espejo"]) == \
            os.path.dirname(os.path.abspath(
                args["cache"])):
        raise Falla(
            "espejo y cache no pueden vivir en el "
            "mismo directorio (mismo snapshot)")
    return comando, args


def main():
    try:
        comando, args = parsea(sys.argv[1:])
        with Guardia(args["cache"],
                     args["espejo"]) as g:
            resultado = g.init() if comando == "init" \
                else g.verifica()
    except Falla as f:
        print(json.dumps({"ok": False,
                          "error": str(f)},
                         ensure_ascii=False))
        return f.codigo
    except (OSError, ValueError) as ex:
        print(json.dumps({"ok": False,
                          "error": str(ex)},
                         ensure_ascii=False))
        return 9
    print(json.dumps(resultado, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
