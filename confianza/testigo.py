#!/usr/bin/env python3
# void v174: endurecimiento anti-replay
# persistente contra restauracion, borrado,
# snapshots y caidas de escritura, sin
# caracteristicas nuevas de protocolo.
# Con --espejo DIR la cabeza de la cadena
# (seq + hmac) se espeja tras cada anota en
# un directorio separado (0700, clave propia
# 0600, HMAC VOID-TES-ESPEJO1, escritura
# atomica temp+fsync+rename+fsync dir).
# Restaurar el ancla a un snapshot viejo,
# truncar la cola, borrar cadena/clave o
# borrar el espejo veta fail-closed (exit 7
# restauracion, exit 9 estado incompleto):
# el espejo va adelante del ancla o el ancla
# va mas de una entrada adelante del espejo
# (eso no es una caida, es restauracion del
# espejo). Caida real de escritura: cola
# rota (ultima linea parcial sin espejar) se
# trunca a la ultima entrada espejada y se
# anota la recuperacion; espejo exactamente
# una entrada atras (caida entre cadena y
# espejo) se re-espeja. Ninguna recuperacion
# resucita un reto ejecutado: lo espejado
# manda. Sin --espejo el comportamiento es
# el de v128/v135 (compatibilidad), pero con
# chequeos de symlink/permisos 0700/0600.
# Honesto: restaurar ancla Y espejo al mismo
# snapshot viejo, o borrar ambos y re-init,
# sigue indetectable en la misma maquina:
# eso pide ancla fuera del snapshot
# (testigo remoto v131/v135, otra maquina o
# TPM/HSM, C09 abierto). El espejo debe
# vivir fuera del snapshot del ancla y del
# servidor, ideal otro dueno/montaje.
# Base v128: testigo anti-replay persistente
# + v131 ancla monotona en signos
# + v135 clientes autenticados y reserva
# atomica en el ancla remota.
# Compuerta del operador con ancla FUERA del
# snapshot del servidor: cadena append-only
# con secuencia monotonica propia y HMAC-
# SHA256 (clave en el ancla, 0600) sobre
# b"VOID-TES1\n" + JSON canonico de cada
# entrada, enlazada por prev. Ancla la foto
# VOID-IDS firmada por el IdP (secuencia +
# sha256), el recibo VOID-IDR firmado y la
# huella del reto ejecutado. Antes de
# ejecutar por la compuerta se consulta la
# foto y se compara contra el ancla bajo
# flock: foto con secuencia menor que la
# maxima anclada, o misma secuencia con otra
# huella, es rollback/divergencia y veta sin
# ejecutar (exit 7, deteccion anotada); reto
# ya anclado como ejecutado veta sin correr
# el ejecutor. El flock abarca comprobar +
# ejecutar + anclar, asi N compuertas
# concurrentes con la misma aprobacion
# ejecutan exactamente una vez.
#
# Honesto: esto es prevencion SOLO en el
# flujo de la compuerta. Quien hable directo
# con un servidor restaurado sin pasar por
# el testigo todavia puede resucitar el
# replay, y si re-ejecuta hasta el mismo
# estado el ancla no lo distingue despues.
# Restaurar tambien el ancla (cadena+clave)
# derrota al testigo: sin ancla monotona
# externa al snapshot (TPM/HSM/testigo fuera
# de la foto) es imposible resistir restaurar
# TODO el estado, y aqui no se finge. Truncar
# la cola de la cadena sin la clave no se
# caza sin fijar la cabeza por canal aparte
# (verifica --cabeza). El avance del servidor
# fuera de la compuerta se ancla al
# consultarlo: el testigo protege lo que vio.
# v131: con --ancla-remota PUERTO la compuerta
# ademas ancla en eco/testigo-ancla, servidor
# testigo en signos en proceso/cwd separados
# (cadena VOID-TAE firmada RSA-2048 en signos,
# seq monotonica, fsync antes de responder).
# v135 cierra los hallazgos GPT de v131: el
# testigo ya no acepta peticiones sin
# autenticar (cualquier proceso local anclaba
# foto_seq 2^64-2 y bloqueaba legitimos) ni
# intenciones sin reserva (dos intenciones
# del mismo reto se aceptaban). Protocolo
# VOID-TAQ v2: cabecera de 168 B firmada
# RSA-2048/SHA-256 con la privada del cliente
# (--cliente-testigo 1|2, privada 0600 en el
# cwd de la compuerta, publica fijada en el
# grafo del testigo), nonce creciente por
# cliente anti-replay de peticion; sin firma
# valida codigo 11 y nonce replay codigo 13,
# respuesta en cero sin anclar ni firmar.
# La ejecucion primero RESERVA el reto de
# forma atomica (tipo 1 con huella y ttl,
# entrada tipo 5; segunda reserva del mismo
# reto codigo 12 anotado tipo 6) y despues
# ancla la ejecucion tipo 2 solo contra esa
# reserva del mismo cliente/reto/foto.
# Recuperacion si muere tras reservar:
# expiracion por ttl o libera-remota
# autenticada del mismo cliente; ninguna
# resucita un reto ya ejecutado. Asi
# restaurar el cwd del IdP Y este ancla local
# ya no resucita el replay mientras el cwd
# del testigo no se restaure. Honesto: misma
# maquina, no TPM/HSM ni otra maquina;
# restaurar tambien la cadena del testigo o
# leer la privada de un cliente (0600 local)
# lo derrota pa' ese cliente. La firma de
# cada entrada se verifica aqui con pow
# contra eco/clave-testigo-publica.txt antes
# de creer codigo, seq o tipo. verifica-remota
# lee la cabeza firmada sin anclar (autenticada)
# y acepta fijarla con --cabeza-seq/--cabeza-hash
# por canal aparte. Solo biblioteca estandar.
# Sin emojis.
import fcntl, hashlib, hmac, json, os, secrets
import socket, struct, subprocess, sys, time

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
DOMINIO = b"VOID-TES1\n"
DOMINIO_ESPEJO = b"VOID-TES-ESPEJO1\n"
CADENA = "testigo-cadena.jsonl"
CLAVE = "testigo-clave.bin"
CANDADO = "testigo.lock"
ESPEJO_CABEZA = "testigo-espejo-cabeza.json"
ESPEJO_CLAVE = "testigo-espejo-clave.bin"


class Falla(Exception):
    def __init__(self, mensaje, codigo=9):
        super().__init__(mensaje)
        self.codigo = codigo


def canonico(datos):
    return json.dumps(
        datos, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")


def sha256_hex(datos):
    return hashlib.sha256(datos).hexdigest()


def palabras(datos):
    return [int.from_bytes(datos[i:i + 8], "little")
            for i in range(0, len(datos), 8)]


def numeros(texto):
    return [int(x) for x in texto.split()]


def fsync_dir(ruta):
    fd = os.open(ruta, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def chequea_dir(ruta, que):
    # v174: el estado anti-replay no vive en
    # directorios abiertos ni tras symlinks.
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
    # temp en el mismo dir + fsync + rename +
    # fsync del dir: una caida deja el viejo o
    # el nuevo, nunca medio archivo.
    # F5: tmp unico O_EXCL (antes predecible con
    # O_TRUNC: un hardlink preplantado se truncaba).
    tmp = ruta + ".tmp." + secrets.token_hex(8)
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL
                 | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, datos)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, ruta)
    fsync_dir(os.path.dirname(ruta) or ".")


class Ancla:
    # Ancla del operador: directorio separado
    # del cwd del servidor/ejecutor. Toda
    # operacion va bajo flock exclusivo.
    # v174: espejo opcional de la cabeza en
    # otro directorio (fuera del snapshot).
    def __init__(self, ruta, espejo=None):
        self.ruta = ruta
        self.espejo = espejo
        self.fd_lock = None
        self.recuperado = None

    def __enter__(self):
        os.makedirs(self.ruta, exist_ok=True)
        if os.path.islink(self.ruta):
            raise Falla("ancla es symlink: no se sigue")
        self.fd_lock = os.open(
            os.path.join(self.ruta, CANDADO),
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
        ruta = os.path.join(self.ruta, CLAVE)
        if not os.path.isfile(ruta):
            if self.espejo and os.path.exists(
                    os.path.join(self.espejo,
                                 ESPEJO_CABEZA)):
                raise Falla(
                    "clave del ancla borrada con "
                    "espejo presente: restauracion/"
                    "borrado, no se re-inicializa",
                    codigo=7)
            raise Falla("ancla sin clave: corre init")
        chequea_archivo(ruta, "clave del testigo")
        clave = open(ruta, "rb").read()
        if len(clave) != 32:
            raise Falla("clave del testigo no es "
                        "de 32 B")
        return clave

    def _clave_espejo(self):
        ruta = os.path.join(self.espejo, ESPEJO_CLAVE)
        if not os.path.isfile(ruta):
            raise Falla(
                "espejo sin clave: estado "
                "anti-replay incompleto, veto",
                codigo=7)
        chequea_archivo(ruta, "clave del espejo")
        clave = open(ruta, "rb").read()
        if len(clave) != 32:
            raise Falla("clave del espejo no es "
                        "de 32 B")
        return clave

    def _lee_espejo(self):
        # Cabeza espejada verificada o Falla.
        # Espejo ausente con ancla presente es
        # borrado: veto, nunca re-crear solo.
        chequea_dir(self.espejo, "dir espejo")
        ruta = os.path.join(self.espejo,
                            ESPEJO_CABEZA)
        if not os.path.isfile(ruta):
            raise Falla(
                "espejo borrado con ancla presente: "
                "no se acepta estado sin espejo",
                codigo=7)
        chequea_archivo(ruta, "cabeza del espejo")
        try:
            datos = json.loads(
                open(ruta, encoding="utf-8").read())
        except ValueError:
            raise Falla("cabeza del espejo no es "
                        "JSON: corrupta o caida")
        cuerpo = {k: v for k, v in datos.items()
                  if k != "hmac"}
        esperado = hmac.new(
            self._clave_espejo(),
            DOMINIO_ESPEJO + canonico(cuerpo),
            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(
                str(datos.get("hmac", "")), esperado):
            raise Falla(
                "HMAC del espejo no verifica: "
                "espejo alterado o clave ajena",
                codigo=7)
        if not isinstance(datos.get("seq"), int) \
                or datos["seq"] < 0 \
                or len(str(datos.get("cabeza", ""))) \
                != 64:
            raise Falla("cabeza del espejo mal "
                        "formada")
        return datos

    def _escribe_espejo(self, seq, cabeza):
        chequea_dir(self.espejo, "dir espejo")
        cuerpo = {"seq": seq, "cabeza": cabeza,
                  "entradas": seq + 1}
        cuerpo["hmac"] = hmac.new(
            self._clave_espejo(),
            DOMINIO_ESPEJO + canonico(cuerpo),
            hashlib.sha256).hexdigest()
        escribe_atomico(
            os.path.join(self.espejo, ESPEJO_CABEZA),
            canonico(cuerpo) + b"\n")

    def _hmac(self, clave, entrada):
        cuerpo = {k: v for k, v in entrada.items()
                  if k != "hmac"}
        return hmac.new(
            clave, DOMINIO + canonico(cuerpo),
            hashlib.sha256).hexdigest()

    def lee_cadena(self):
        # Verifica entera: secuencia del ancla
        # consecutiva desde 0, prev enlazado y
        # HMAC de cada entrada. v174 con espejo:
        # cruza la cabeza contra el espejo y
        # recupera solo caidas de escritura
        # (cola rota sin espejar, espejo una
        # entrada atras); restauracion, borrado
        # o truncado vetan codigo 7.
        chequea_dir(self.ruta, "dir ancla")
        clave = self._clave()
        ruta = os.path.join(self.ruta, CADENA)
        if not os.path.isfile(ruta):
            if self.espejo:
                raise Falla(
                    "cadena del ancla borrada con "
                    "espejo: restauracion/borrado, "
                    "veto", codigo=7)
            raise Falla("ancla sin cadena: corre init")
        chequea_archivo(ruta, "cadena del testigo")
        espejo = self._lee_espejo() if self.espejo \
            else None
        crudo = open(ruta, "rb").read()
        lineas = crudo.split(bytes([10]))
        cola_rota = False
        if lineas and lineas[-1] == b"":
            lineas.pop()
        elif lineas:
            # Sin newline final: ultima linea
            # parcial, firma de caida a mitad de
            # append (anota escribe linea+newline
            # y fsync antes de espejar/responder).
            cola_rota = True
        entradas = []
        prev = "0" * 64
        validas = 0
        for i, linea_b in enumerate(lineas):
            ultima = i == len(lineas) - 1
            try:
                linea = linea_b.decode("utf-8").strip()
                if not linea:
                    raise ValueError("vacia")
                e = json.loads(linea)
                if e.get("seq") != len(entradas):
                    raise ValueError("seq")
                if e.get("prev") != prev:
                    raise ValueError("prev")
                if not hmac.compare_digest(
                        str(e.get("hmac", "")),
                        self._hmac(clave, e)):
                    raise ValueError("hmac")
            except (ValueError, UnicodeDecodeError):
                if ultima and espejo is not None \
                        and entradas \
                        and espejo["seq"] \
                        == len(entradas) - 1 \
                        and espejo["cabeza"] == prev:
                    # Cola rota nunca espejada ni
                    # respondida: se trunca a lo
                    # espejado. Lo ejecutado y
                    # espejado no se toca.
                    cola_rota = True
                    break
                raise Falla(
                    "cadena del testigo no verifica "
                    f"en linea {i}: alterada, "
                    "truncada o clave ajena",
                    codigo=7 if espejo else 9)
            prev = e["hmac"]
            entradas.append(e)
            validas += len(linea_b) + 1
        if not entradas or entradas[0].get("tipo") \
                != "genesis":
            raise Falla("cadena del testigo sin "
                        "genesis")
        if cola_rota:
            if espejo is None:
                raise Falla(
                    "cola de la cadena rota sin "
                    "espejo: no se recupera a "
                    "ciegas, veto")
            if espejo["seq"] != len(entradas) - 1 \
                    or espejo["cabeza"] != prev:
                raise Falla(
                    "cola rota pero el espejo va "
                    "adelante: truncado/restauracion, "
                    "veto", codigo=7)
            fd = os.open(ruta, os.O_WRONLY
                         | os.O_NOFOLLOW)
            try:
                os.ftruncate(fd, validas)
                os.fsync(fd)
            finally:
                os.close(fd)
            fsync_dir(self.ruta)
            self.recuperado = "cola-rota-truncada"
        if espejo is not None:
            ultimo = len(entradas) - 1
            if espejo["seq"] > ultimo:
                raise Falla(
                    f"espejo seq {espejo['seq']} "
                    f"adelante del ancla seq "
                    f"{ultimo}: ancla restaurada o "
                    "truncada, veto", codigo=7)
            if espejo["seq"] == ultimo \
                    and espejo["cabeza"] != prev:
                raise Falla(
                    "cabeza del ancla no calza con "
                    "el espejo: cadena reemplazada, "
                    "veto", codigo=7)
            if espejo["seq"] < ultimo - 1:
                raise Falla(
                    f"espejo seq {espejo['seq']} mas "
                    f"de una entrada atras del "
                    f"ancla seq {ultimo}: espejo "
                    "restaurado, veto", codigo=7)
            if espejo["seq"] == ultimo - 1:
                if entradas[espejo["seq"]]["hmac"] \
                        != espejo["cabeza"]:
                    raise Falla(
                        "espejo no calza con la "
                        "penultima entrada: cadena "
                        "reemplazada, veto", codigo=7)
                # Caida entre append de cadena y
                # espejo: la entrada ya era
                # durable, se re-espeja.
                self._escribe_espejo(ultimo, prev)
                self.recuperado = \
                    self.recuperado or \
                    "espejo-retrasado-reespejado"
        max_foto = None
        foto_en_max = None
        ejecutados = set()
        for e in entradas:
            if e.get("tipo") in ("consulta-idp",
                                 "ejecucion-idp"):
                seq = e.get("foto_secuencia")
                if max_foto is None or seq > max_foto:
                    max_foto = seq
                    foto_en_max = e.get("foto_sha256")
                elif seq == max_foto:
                    foto_en_max = e.get("foto_sha256")
            if e.get("tipo") in ("ejecucion-idp",
                                 "ejecucion-efimera",
                                 "intencion-idp",
                                 "intencion-efimera"):
                # F5: la intencion anclada ANTES de
                # ejecutar quema el reto igual que la
                # ejecucion: si el proceso cae o el
                # recibo/foto falla tras ejecutar en el
                # servidor, restaurar y reintentar ya
                # no resucita el replay.
                ejecutados.add(e.get("reto_sha256"))
        resumen = {
            "entradas": len(entradas),
            "cabeza": prev,
            "foto_secuencia_maxima": max_foto,
            "foto_sha256_en_maxima": foto_en_max,
            "retos_ejecutados": len(ejecutados),
            "espejo": bool(self.espejo),
            "recuperado": self.recuperado,
        }
        return entradas, resumen, ejecutados

    def anota(self, tipo, foto_secuencia=None,
              foto_sha256=None, recibo_sha256=None,
              reto_sha256=None, detalle=""):
        entradas, resumen, _ = self.lee_cadena()
        clave = self._clave()
        entrada = {
            "seq": len(entradas),
            "tipo": tipo,
            "foto_secuencia": foto_secuencia,
            "foto_sha256": foto_sha256,
            "recibo_sha256": recibo_sha256,
            "reto_sha256": reto_sha256,
            "detalle": detalle,
            "prev": resumen["cabeza"],
        }
        entrada["hmac"] = self._hmac(clave, entrada)
        ruta = os.path.join(self.ruta, CADENA)
        fd = os.open(ruta, os.O_WRONLY | os.O_APPEND
                     | os.O_NOFOLLOW)
        try:
            os.write(fd, canonico(entrada) + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)
        fsync_dir(self.ruta)
        # v174: espejar la cabeza antes de
        # responder; si cae aqui, el espejo
        # queda una atras y lee_cadena
        # re-espeja (la entrada ya era durable
        # y nadie recibio ok todavia... salvo
        # que la ejecucion ya ocurrio: por eso
        # lo espejado manda y la entrada
        # durable cuenta como ejecutada).
        if self.espejo:
            self._escribe_espejo(entrada["seq"],
                                 entrada["hmac"])
        return entrada

    def init(self):
        ruta_clave = os.path.join(self.ruta, CLAVE)
        ruta_cadena = os.path.join(self.ruta, CADENA)
        existe_ancla = os.path.exists(ruta_clave) \
            or os.path.exists(ruta_cadena)
        existe_espejo = False
        if self.espejo:
            if os.path.abspath(self.espejo) == \
                    os.path.abspath(self.ruta):
                raise Falla(
                    "espejo y ancla no pueden ser "
                    "el mismo directorio")
            existe_espejo = os.path.exists(
                os.path.join(self.espejo,
                             ESPEJO_CLAVE)) or \
                os.path.exists(os.path.join(
                    self.espejo, ESPEJO_CABEZA))
        if existe_ancla or existe_espejo:
            # v174: estado parcial (ancla sin
            # espejo o espejo sin ancla) es
            # borrado/restauracion o init caido:
            # nunca re-inicializar encima, eso
            # resucitaria el replay.
            raise Falla(
                "ancla o espejo ya existen (o "
                "quedo estado parcial): no se "
                "sobrescribe ni se re-inicializa",
                codigo=7 if existe_ancla
                != existe_espejo and self.espejo
                else 9)
        os.chmod(self.ruta, 0o700)
        fd = os.open(ruta_clave,
                     os.O_CREAT | os.O_EXCL
                     | os.O_WRONLY | os.O_NOFOLLOW,
                     0o600)
        try:
            os.write(fd, secrets.token_bytes(32))
            os.fsync(fd)
        finally:
            os.close(fd)
        if self.espejo:
            os.makedirs(self.espejo, exist_ok=True)
            if os.path.islink(self.espejo):
                raise Falla("espejo es symlink")
            os.chmod(self.espejo, 0o700)
            fd = os.open(
                os.path.join(self.espejo,
                             ESPEJO_CLAVE),
                os.O_CREAT | os.O_EXCL | os.O_WRONLY
                | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, secrets.token_bytes(32))
                os.fsync(fd)
            finally:
                os.close(fd)
        # Genesis sin pasar por anota (la cadena
        # aun no existe).
        clave = self._clave()
        entrada = {
            "seq": 0, "tipo": "genesis",
            "foto_secuencia": None,
            "foto_sha256": None,
            "recibo_sha256": None,
            "reto_sha256": None,
            "detalle": "void testigo v128",
            "prev": "0" * 64,
        }
        entrada["hmac"] = self._hmac(clave, entrada)
        fd = os.open(ruta_cadena,
                     os.O_CREAT | os.O_EXCL
                     | os.O_WRONLY | os.O_NOFOLLOW,
                     0o600)
        try:
            os.write(fd, canonico(entrada) + bytes([10]))
            os.fsync(fd)
        finally:
            os.close(fd)
        fsync_dir(self.ruta)
        if self.espejo:
            self._escribe_espejo(0, entrada["hmac"])
            fsync_dir(self.espejo)
        return {"ok": True, "ancla": self.ruta,
                "espejo": self.espejo,
                "entradas": 1,
                "cabeza": entrada["hmac"]}


def lee_publica_idp(ruta):
    campos = {}
    for linea in open(ruta, encoding="utf-8"):
        linea = linea.strip()
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.split("=", 1)
            campos[k.strip()] = v.strip()
    return int(campos["n"], 16), int(campos["e"])


def verifica_firma_idp(datos, n, e, que):
    if len(datos) < 264:
        raise Falla(f"{que} demasiado corto")
    cuerpo, firma = datos[:-256], datos[-256:]
    m = pow(int.from_bytes(firma, "big"), e, n)
    em = m.to_bytes(256, "big")
    sufijo = bytes.fromhex(
        "003031300d060960864801650304020105000420")
    digest = hashlib.sha256(cuerpo).digest()
    relleno = em[2:-len(sufijo) - 32]
    if not (em[:2] == b"\x00\x01"
            and em.endswith(sufijo + digest)
            and set(relleno) == {255}):
        raise Falla(f"firma del IdP no verifica "
                    f"en {que}")


def lee_foto(cwd, n, e):
    ruta = os.path.join(cwd, "estado.bin")
    if not os.path.isfile(ruta):
        raise Falla("cliente no dejo foto estado.bin")
    foto = open(ruta, "rb").read()
    if foto[:8] != b"VOID-IDS" or len(foto) % 8:
        raise Falla("foto no es VOID-IDS")
    verifica_firma_idp(foto, n, e, "foto VOID-IDS")
    w = palabras(foto[:64])
    if w[1] != 1 or len(foto) != 64 + 40 * w[2] + 264:
        raise Falla("foto VOID-IDS mal formada")
    return foto, w[3]


def corre_cliente(cliente, cwd, modo):
    with open(os.path.join(cwd, "iam.cfg"), "wb") as f:
        f.write(b"VOID-IAM-IDP-TLS2\n"
                + str(modo).encode()
                + b"\nusuarios.csv\npropuesta.bin\n"
                  b"aprueba.bin\nrevoca.bin\n"
                  b"recibo.bin\nestado.bin\nclave-cliente.txt\n")
    r = subprocess.run([cliente, "iam.cfg"], cwd=cwd,
                       capture_output=True, text=True,
                       timeout=120)
    return r.returncode, numeros(r.stdout)



def lee_privada_cliente(args):
    # Privada del cliente de la compuerta: 0600
    # obligatorio, nunca viaja al testigo (solo
    # firma la cabecera aqui). La publica que
    # calza va fijada en el grafo del testigo.
    cliente = int(args.get("cliente_testigo", "1"))
    if cliente not in (1, 2):
        raise Falla("--cliente-testigo debe ser 1 o 2",
                    codigo=2)
    ruta = args.get("clave_cliente_testigo") or os.path.join(
        RAIZ, "eco",
        "clave-cliente-testigo-privada.txt" if cliente == 1
        else "clave-cliente2-testigo-privada.txt")
    if not os.path.isfile(ruta):
        raise Falla(f"falta privada de cliente: {ruta}")
    modo = os.stat(ruta).st_mode & 0o777
    if modo & 0o077:
        raise Falla(
            f"privada de cliente con permisos "
            f"{oct(modo)}, se exige 0600")
    campos = {}
    for linea in open(ruta, encoding="utf-8"):
        linea = linea.strip()
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.split("=", 1)
            campos[k.strip()] = v.strip()
    n = int(campos["n"], 16)
    e = int(campos["e"])
    d = int(campos["d"], 16)
    if n.bit_length() != 2048 or e != 65537:
        raise Falla("privada de cliente no es RSA-2048")
    return cliente, n, d


def firma_cabecera(cabecera, n, d):
    # RSA-2048/SHA-256 PKCS#1 v1.5 exacto como
    # lo verifica el testigo en signos.
    sufijo = bytes.fromhex(
        "003031300d060960864801650304020105000420")
    em = (b"\x00\x01"
          + b"\xff" * (256 - 2 - len(sufijo) - 32)
          + sufijo
          + hashlib.sha256(cabecera).digest())
    return pow(int.from_bytes(em, "big"), d, n) \
        .to_bytes(256, "big")


def ancla_remota(args, tipo, foto_secuencia,
                foto_sha256, reto_sha256=None,
                reserva_seq=0, ttl_ms=0,
                foto_reserva_secuencia=0,
                foto_reserva_sha256=None):
    # Habla con eco/testigo-ancla en 127.0.0.1:
    # peticion VOID-TAQ v2 de 424 B (cabecera
    # 168 B firmada por el cliente + firma),
    # respuesta de 440 B (codigo + entrada
    # VOID-TAE v2 firmada, o todo cero si el
    # testigo no autentico: codigo 11/13/10).
    # La firma de la entrada se verifica antes
    # de creer nada; veto rollback/replay sale
    # Falla codigo 7, veto reserva codigo 12
    # tambien exit 7 aqui, y formato/firma/red
    # codigo 9, fail-closed.
    if "ancla_remota" not in args:
        return None
    puerto = int(args["ancla_remota"])
    cliente, n_cli, d_cli = lee_privada_cliente(args)
    foto_h = bytes.fromhex(foto_sha256) \
        if foto_sha256 else b"\0" * 32
    reto_h = bytes.fromhex(reto_sha256) \
        if reto_sha256 else b"\0" * 32
    fres_h = bytes.fromhex(foto_reserva_sha256) \
        if foto_reserva_sha256 else b"\0" * 32
    nonce = time.time_ns()
    cabecera = struct.pack(
        "<4Q", int.from_bytes(b"VOID-TAQ", "little"),
        2, tipo, foto_secuencia) + foto_h + reto_h \
        + struct.pack("<5Q", cliente, nonce,
                      reserva_seq, ttl_ms,
                      foto_reserva_secuencia) + fres_h
    assert len(cabecera) == 168
    peticion = cabecera + firma_cabecera(
        cabecera, n_cli, d_cli)
    try:
        with socket.create_connection(
                ("127.0.0.1", puerto), timeout=30) as s:
            s.sendall(peticion)
            respuesta = b""
            while len(respuesta) < 440:
                trozo = s.recv(440 - len(respuesta))
                if not trozo:
                    break
                respuesta += trozo
    except OSError as ex:
        raise Falla(f"ancla remota no responde: {ex}")
    if len(respuesta) != 440:
        raise Falla("ancla remota respuesta no es "
                    f"440 B: {len(respuesta)}")
    codigo = struct.unpack("<Q", respuesta[:8])[0]
    if codigo in (10, 11, 13):
        # Sin anclar ni firmar: respuesta en cero.
        if any(respuesta[8:]):
            raise Falla("ancla remota rechazo con "
                        "entrada no cero")
        que = {10: "formato", 11: "no autenticado",
               13: "nonce replay"}[codigo]
        raise Falla(
            f"ancla remota rechazo {que} codigo "
            f"{codigo}: no se anclo nada")
    entrada, firma = respuesta[8:184], respuesta[184:]
    if entrada[:8] != b"VOID-TAE":
        raise Falla("ancla remota entrada no es "
                    "VOID-TAE")
    n, e = lee_publica_idp(args["publica_testigo"])
    verifica_firma_idp(entrada + firma, n, e,
                       "entrada VOID-TAE")
    w = palabras(entrada[:40])
    extra = palabras(entrada[104:144])
    if w[1] != 2:
        raise Falla("ancla remota version mala")
    datos = {
        "codigo": codigo, "seq": w[2], "tipo": w[3],
        "foto_secuencia": w[4],
        "foto_sha256": entrada[40:72].hex(),
        "reto_sha256": entrada[72:104].hex(),
        "cliente": extra[0], "nonce": extra[1],
        "reserva_seq": extra[2],
        "expira_ms": extra[3], "ahora_ms": extra[4],
        "cabeza": sha256_hex(entrada + firma),
    }
    if codigo == 12:
        raise Falla(
            f"ancla remota veto reserva codigo 12: "
            f"reto ya reservado o ejecucion sin "
            f"reserva valida del cliente {cliente} "
            f"(seq {w[2]}); no se ejecuta", codigo=7)
    if codigo == 7:
        clase = ("rollback" if w[3] == 3 else
                 "replay" if w[3] == 4 else "veto")
        raise Falla(
            f"ancla remota veto {clase}: foto "
            f"secuencia {foto_secuencia} contra el "
            f"testigo en signos (seq {w[2]}); "
            "no se ejecuta", codigo=7)
    if codigo != 0:
        raise Falla(f"ancla remota codigo {codigo}")
    if tipo != 0:
        esperado = {1: 5 if reto_sha256 else 1,
                    2: 2, 3: 7}[tipo]
        if (w[3] != esperado
                or w[4] != foto_secuencia
                or datos["foto_sha256"] != foto_sha256
                or datos["reto_sha256"] != reto_h.hex()
                or extra[0] != cliente
                or extra[1] != nonce):
            raise Falla("ancla remota entrada no calza "
                        "con la peticion")
        if tipo == 1 and reto_sha256 and \
                extra[2] != w[2]:
            raise Falla("reserva remota sin seq propio")
        if tipo in (2, 3) and extra[2] != reserva_seq:
            raise Falla("ancla remota reserva no calza")
    return datos


def cmd_verifica_remota(args):
    datos = ancla_remota(args, 0, 0, None)
    if datos is None:
        raise Falla("falta --ancla-remota PUERTO",
                    codigo=2)
    if "cabeza_seq" in args and int(
            args["cabeza_seq"]) != datos["seq"]:
        raise Falla(
            f"cabeza remota seq {datos['seq']} no "
            f"calza con la fijada "
            f"{args['cabeza_seq']}: cadena truncada "
            "o reemplazada", codigo=7)
    if "cabeza_hash" in args and args[
            "cabeza_hash"] != datos["cabeza"]:
        raise Falla("cabeza remota hash no calza "
                    "con la fijada: cadena truncada "
                    "o reemplazada", codigo=7)
    return {"ok": True, "tipo": "verifica-remota",
            **datos}


def cmd_libera_remota(args):
    # Recuperacion autenticada: libera una
    # reserva del mismo cliente sin ejecutar.
    # Solo seguro si el operador verifico que
    # la ejecucion no ocurrio; un reto ya
    # ejecutado sigue vetado permanente.
    for clave in ("reserva_seq", "foto_secuencia",
                  "foto_sha256", "reto_sha256"):
        if clave not in args:
            raise Falla(f"falta --{clave.replace('_', '-')}",
                        codigo=2)
    datos = ancla_remota(
        args, 3, int(args["foto_secuencia"]),
        args["foto_sha256"],
        reto_sha256=args["reto_sha256"],
        reserva_seq=int(args["reserva_seq"]))
    if datos is None:
        raise Falla("falta --ancla-remota PUERTO",
                    codigo=2)
    return {"ok": True, "tipo": "libera-remota",
            **datos}


def comprueba_foto_contra_ancla(ancla, resumen,
                                foto, secuencia):
    # Rollback/divergencia: secuencia menor que
    # la maxima anclada o misma con otra huella.
    # Anota la deteccion y veta (exit 7) sin
    # ejecutar nada mas.
    maxima = resumen["foto_secuencia_maxima"]
    if maxima is None:
        return
    huella = sha256_hex(foto)
    if secuencia < maxima or (
            secuencia == maxima
            and huella != resumen[
                "foto_sha256_en_maxima"]):
        ancla.anota(
            "rollback-detectado",
            foto_secuencia=secuencia,
            foto_sha256=huella,
            detalle=f"foto secuencia {secuencia} "
                    f"contra maxima anclada "
                    f"{maxima}")
        raise Falla(
            f"rollback detectado: foto secuencia "
            f"{secuencia} contra maxima anclada "
            f"{maxima}; no se ejecuta", codigo=7)


def reto_de(ruta, que):
    if not os.path.isfile(ruta):
        raise Falla(f"falta {que}")
    datos = open(ruta, "rb").read()
    if len(datos) < 320 or datos[:8] != b"VOID-AI2":
        raise Falla(f"{que} no trae reto VOID-AI2")
    return datos[:320]


def cmd_consulta_idp(ancla, args):
    n, e = lee_publica_idp(args["publica_idp"])
    _, resumen, _ = ancla.lee_cadena()
    codigo, salida = corre_cliente(
        args["cliente"], args["cwd"], 2)
    if codigo != 0:
        raise Falla(f"consulta cliente exit "
                    f"{codigo}: {salida}", codigo=7)
    foto, secuencia = lee_foto(args["cwd"], n, e)
    comprueba_foto_contra_ancla(
        ancla, resumen, foto, secuencia)
    remota = ancla_remota(args, 1, secuencia,
                          sha256_hex(foto))
    entrada = ancla.anota(
        "consulta-idp", foto_secuencia=secuencia,
        foto_sha256=sha256_hex(foto),
        detalle=(f"ancla remota seq {remota['seq']}"
                 if remota else ""))
    resultado = {"ok": True, "tipo": "consulta-idp",
                 "foto_secuencia": secuencia,
                 "foto_sha256": sha256_hex(foto),
                 "ancla_seq": entrada["seq"],
                 "cabeza": entrada["hmac"]}
    if remota:
        resultado["ancla_remota"] = remota
    return resultado


def cmd_ejecuta_idp(ancla, args):
    n, e = lee_publica_idp(args["publica_idp"])
    _, resumen, ejecutados = ancla.lee_cadena()
    reto = reto_de(os.path.join(args["cwd"],
                                "aprueba.bin"),
                   "aprueba.bin")
    reto_sha = sha256_hex(reto)
    # 1. Consulta y foto contra ancla ANTES de
    # mandar la aprobacion: rollback veta aqui.
    codigo, salida = corre_cliente(
        args["cliente"], args["cwd"], 2)
    if codigo != 0:
        raise Falla(f"consulta previa exit "
                    f"{codigo}: {salida}", codigo=7)
    foto, secuencia = lee_foto(args["cwd"], n, e)
    comprueba_foto_contra_ancla(
        ancla, resumen, foto, secuencia)
    # 2. Reto ya ejecutado segun el ancla: veto
    # sin mandar la aprobacion al servidor.
    if reto_sha in ejecutados:
        ancla.anota("veto-replay", reto_sha256=reto_sha,
                    detalle="reto ya anclado como "
                            "ejecutado")
        raise Falla("replay anclado: el reto ya "
                    "se ejecuto segun el testigo; "
                    "no se manda la aprobacion",
                    codigo=7)
    # 2b. Reserva atomica en el ancla remota
    # v135: foto + huella del reto antes de
    # mandar la aprobacion; rollback, reto ya
    # ejecutado o ya reservado por otra
    # compuerta veta aqui codigo 7/12. Sin
    # ancla remota no hay reserva (flujo v128).
    ttl_ms = int(args.get("reserva_ttl_ms", "600000"))
    if not (300000 <= ttl_ms <= 3600000):
        raise Falla("reserva-ttl-ms fuera de "
                    "300000..3600000: debe cubrir "
                    "ejecucion+consulta (2x120 s)",
                    codigo=2)
    remota_reserva = ancla_remota(
        args, 1, secuencia, sha256_hex(foto),
        reto_sha256=reto_sha,
        ttl_ms=ttl_ms)
    # 2c. Intencion local durable antes de ejecutar.
    ancla.anota("intencion-idp",
                foto_secuencia=secuencia,
                foto_sha256=sha256_hex(foto),
                reto_sha256=reto_sha,
                detalle="intencion previa a ejecucion")
    # 3. Ejecucion por el cliente void.
    codigo, salida = corre_cliente(
        args["cliente"], args["cwd"], 1)
    if codigo != 0:
        raise Falla(
            f"ejecucion cliente exit {codigo} "
            f"codigo {salida[1] if len(salida) > 1 else '?'}",
            codigo=7)
    recibo = open(os.path.join(args["cwd"],
                               "recibo.bin"),
                  "rb").read()
    if recibo[:8] != b"VOID-IDR":
        raise Falla("recibo no es VOID-IDR")
    verifica_firma_idp(recibo, n, e, "recibo VOID-IDR")
    q = palabras(recibo[:96])
    p = palabras(reto[:96])
    if q[7] != p[7] or q[8] != p[8] or q[9] != p[9]:
        raise Falla("recibo no calza con el reto")
    # 4. Foto aplicada y ancla de la ejecucion.
    codigo, salida = corre_cliente(
        args["cliente"], args["cwd"], 2)
    if codigo != 0:
        raise Falla(f"consulta aplicada exit "
                    f"{codigo}", codigo=7)
    foto2, secuencia2 = lee_foto(args["cwd"], n, e)
    if secuencia2 <= secuencia:
        raise Falla("foto aplicada no avanzo la "
                    "secuencia")
    remota = ancla_remota(
        args, 2, secuencia2, sha256_hex(foto2),
        reto_sha256=reto_sha,
        reserva_seq=(remota_reserva["seq"]
                     if remota_reserva else 0),
        foto_reserva_secuencia=secuencia,
        foto_reserva_sha256=sha256_hex(foto))
    entrada = ancla.anota(
        "ejecucion-idp", foto_secuencia=secuencia2,
        foto_sha256=sha256_hex(foto2),
        recibo_sha256=sha256_hex(recibo),
        reto_sha256=reto_sha,
        detalle=(f"ancla remota seq {remota['seq']}"
                 if remota else ""))
    resultado = {"ok": True, "tipo": "ejecucion-idp",
                 "foto_secuencia_antes": secuencia,
                 "foto_secuencia": secuencia2,
                 "recibo_sha256": sha256_hex(recibo),
                 "reto_sha256": reto_sha,
                 "ancla_seq": entrada["seq"],
                 "cabeza": entrada["hmac"]}
    if remota:
        resultado["ancla_remota"] = remota
        resultado["ancla_remota_reserva"] = \
            remota_reserva
    return resultado


def cmd_ejecuta_efimero(ancla, args):
    _, _, ejecutados = ancla.lee_cadena()
    reto = reto_de(os.path.join(
        args["cwd"], "iam-efimero-propuesta.bin"),
        "iam-efimero-propuesta.bin")
    reto_sha = sha256_hex(reto)
    if reto_sha in ejecutados:
        raise Falla("replay anclado: el reto ya "
                    "se ejecuto segun el testigo; "
                    "no se corre iam-efimero",
                    codigo=7)
    ancla.anota("intencion-efimera",
                reto_sha256=reto_sha,
                detalle="intencion previa a ejecucion")
    r = subprocess.run(
        [args["iam"],
         os.path.join(args["cwd"], args["csv"])],
        cwd=args["cwd"], capture_output=True,
        text=True, timeout=120)
    if r.returncode != 0:
        raise Falla(f"iam-efimero exit "
                    f"{r.returncode}: veto sin "
                    "anclar ejecucion", codigo=7)
    recibo = open(os.path.join(
        args["cwd"], "iam-efimero-recibo.bin"),
        "rb").read()
    if recibo[:8] != b"VOID-IAC":
        raise Falla("recibo no es VOID-IAC")
    entrada = ancla.anota(
        "ejecucion-efimera",
        recibo_sha256=sha256_hex(recibo),
        reto_sha256=reto_sha)
    return {"ok": True, "tipo": "ejecucion-efimera",
            "recibo_sha256": sha256_hex(recibo),
            "reto_sha256": reto_sha,
            "ancla_seq": entrada["seq"],
            "cabeza": entrada["hmac"]}


def parsea(argv):
    if not argv:
        raise Falla("uso: testigo.py <init|verifica|"
                    "anota|consulta-idp|ejecuta-idp|"
                    "ejecuta-efimero|verifica-remota|"
                    "libera-remota> "
                    "--ancla DIR [--espejo DIR] "
                    "[--detalle TEXTO] "
                    "[--cwd DIR --cliente RUTA | "
                    "--cwd DIR --iam RUTA "
                    "--csv NOMBRE] [--cabeza HEX] "
                    "[--publica-idp RUTA] "
                    "[--ancla-remota PUERTO "
                    "--publica-testigo RUTA "
                    "--cliente-testigo 1|2 "
                    "--clave-cliente-testigo RUTA "
                    "--reserva-ttl-ms N "
                    "--reserva-seq N "
                    "--foto-secuencia N "
                    "--foto-sha256 HEX "
                    "--reto-sha256 HEX "
                    "--cabeza-seq N --cabeza-hash HEX]",
                    codigo=2)
    comando, resto = argv[0], argv[1:]
    args = {"publica_idp": os.path.join(
        RAIZ, "eco", "clave-idp-publica.txt"),
        "publica_testigo": os.path.join(
            RAIZ, "eco", "clave-testigo-publica.txt"),
        "csv": "usuarios.csv"}
    i = 0
    while i < len(resto):
        clave = resto[i]
        if clave not in ("--ancla", "--espejo",
                         "--detalle", "--cwd",
                         "--cliente", "--iam", "--csv",
                         "--cabeza", "--publica-idp",
                         "--ancla-remota",
                         "--publica-testigo",
                         "--cliente-testigo",
                         "--clave-cliente-testigo",
                         "--reserva-ttl-ms",
                         "--reserva-seq",
                         "--foto-secuencia",
                         "--foto-sha256",
                         "--reto-sha256",
                         "--cabeza-seq",
                         "--cabeza-hash") \
                or i + 1 >= len(resto):
            raise Falla(f"argumento malo: {clave}",
                        codigo=2)
        args[clave[2:].replace("-", "_")] = resto[i + 1]
        i += 2
    if comando not in ("verifica-remota",
                       "libera-remota") \
            and "ancla" not in args:
        raise Falla("falta --ancla DIR", codigo=2)
    return comando, args


def main():
    try:
        comando, args = parsea(sys.argv[1:])
        if comando == "verifica-remota":
            resultado = cmd_verifica_remota(args)
            print(json.dumps(resultado,
                             ensure_ascii=False))
            return 0
        if comando == "libera-remota":
            resultado = cmd_libera_remota(args)
            print(json.dumps(resultado,
                             ensure_ascii=False))
            return 0
        with Ancla(args["ancla"],
                   args.get("espejo")) as ancla:
            if comando == "init":
                resultado = ancla.init()
            elif comando == "anota":
                # Nota del operador (latido/auditoria):
                # tipo fijo sin foto ni reto, no
                # puede forjar una ejecucion.
                entrada = ancla.anota(
                    "nota-operador",
                    detalle=args.get("detalle", "")[:200])
                resultado = {
                    "ok": True, "tipo": "nota-operador",
                    "ancla_seq": entrada["seq"],
                    "cabeza": entrada["hmac"],
                    "espejo": bool(ancla.espejo)}
            elif comando == "verifica":
                _, resumen, _ = ancla.lee_cadena()
                if "cabeza" in args and args["cabeza"] \
                        != resumen["cabeza"]:
                    raise Falla(
                        "cabeza del testigo no calza "
                        "con la fijada: cadena "
                        "truncada o reemplazada",
                        codigo=7)
                resultado = {"ok": True, **resumen}
            elif comando == "consulta-idp":
                resultado = cmd_consulta_idp(ancla, args)
            elif comando == "ejecuta-idp":
                resultado = cmd_ejecuta_idp(ancla, args)
            elif comando == "ejecuta-efimero":
                resultado = cmd_ejecuta_efimero(
                    ancla, args)
            else:
                raise Falla(f"comando malo: {comando}",
                            codigo=2)
    except Falla as f:
        print(json.dumps({"ok": False,
                          "error": str(f)},
                         ensure_ascii=False))
        return f.codigo
    except (OSError, ValueError, KeyError,
            subprocess.TimeoutExpired) as ex:
        print(json.dumps({"ok": False,
                          "error": str(ex)},
                         ensure_ascii=False))
        return 9
    print(json.dumps(resultado, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
