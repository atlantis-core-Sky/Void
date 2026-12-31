#!/usr/bin/env python3
# void v173: despliegue endurecido del servicio
# aislado IA/compuerta. Lo corre el operador
# como root una sola vez por despliegue:
#
#   python3 politica/despliega_servicio.py \
#     --destino /srv/void-servicio \
#     --politica /ruta/politica.firmada.json \
#     --publica eco/clave-publica.txt \
#     --uid-servicio 10001 --gid-ia 10002 \
#     --agente-uid 10002 --agente-nombre ia-externa
#
# v194 arch: --arch x86_64|aarch64 (sin --arch:
# arch del host). El toolchain se stagea en las
# mismas rutas relativas ejemplos/signos y
# ejemplos/voidc-auto: x86_64 desde
# ejemplos/signos + ejemplos/voidc-auto
# (e_machine 62); aarch64 desde
# ejemplos/signos-arm64 + eco/voidc-arm64 como
# voidc-auto (e_machine 183). El manifiesto
# registra arch, e_machine y hashes staged.
# Bundle cruzado: --arch distinta del host
# stagea igual (preparar en x86_64 el bundle
# pa' un host ARM64 es el uso medible sin
# hardware ARM), pero NO es ejecutable en este
# host: el recibo lo declara
# (ejecutable_en_host=false) y servicio.py lo
# veta al arrancar si el host no calza el
# e_machine del toolchain. No se finge que un
# bundle ARM corre en x86 ni al reves.
#
# ejemplos/signos-arm64 se regenera
# deterministicamente cruzando en x86_64:
#   cp ejemplos/signos.signos /tmp/signos-arm64
#   ejemplos/signos /tmp/signos-arm64
#     (texto signos -> grafo, in-place)
#   eco/voidc-arm /tmp/signos-arm64
#     (grafo -> ELF ARM64, in-place; voidc-arm
#      es el compilador x86 que emite ARM64,
#      eco/voidc-arm64 es el nativo ARM64 que
#      se stagea como voidc-auto)
#   install -m 0755 /tmp/signos-arm64 \
#     ejemplos/signos-arm64
# Verificar e_machine 183 y que repetir la
# receta da sha256 identico. En host ARM64 la
# receta equivalente seria signos-arm64 +
# voidc-arm64 in-place (sin probar aqui: no
# hay hardware ARM en esta VM).
#
# Stagea solo los archivos necesarios con hash
# sha256 en manifiesto-despliegue.json, sin
# ninguna privada:
#
#   DESTINO/                 0711 operador
#     servicio/              0750 root:gid_servicio
#       politica/servicio.py       0750 root
#       politica/compuerta.py      0750 root
#       politica/aisla_ayudante.py 0750 root
#       ia/void_ia.py              0750 root
#       ejemplos/signos            0750 root
#       ejemplos/voidc-auto        0750 root
#       config.json                0640 root
#       politica.firmada.json      0640 root
#       clave-publica.txt          0640 root
#       manifiesto-despliegue.json 0640 root
#     run/                   2710 uid_servicio:gid_ia
#       servicio.sock        0660 (lo crea servicio)
#
# La IA (uid mapeado, grupo gid_ia) solo atraviesa
# DESTINO y run/ hasta el socket: no atraviesa
# servicio/, no ejecuta el compilador, no lee ni
# escribe politica/config/confianza. Rechaza
# destino existente, uid_servicio root o igual a
# un uid IA, uid IA root, gid_ia igual al grupo
# del servicio y cualquier privada en el bundle
# (publica con d=, politica con material privado
# o fuente que sea enlace simbolico). Si algo
# falla a medias, borra el destino parcial.
# Cambiar politica/config/codigo es redesplegar
# a un destino nuevo, no editar en vivo.
# Solo biblioteca estandar. Sin emojis.
import argparse, hashlib, json, os, platform
import re, struct
import shutil, stat
import sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))

CODIGO_COMUN = (
    "politica/servicio.py",
    "politica/compuerta.py",
    "politica/seccomp.py",
    "politica/aisla_ayudante.py",
    "ia/void_ia.py",
)
# v194: ruta staged -> fuente en el arbol, por
# arch. Las rutas staged no cambian: servicio
# y sandbox siempre leen ejemplos/signos y
# ejemplos/voidc-auto del despliegue.
TOOLCHAIN = {
    "x86_64": {
        "ejemplos/signos": "ejemplos/signos",
        "ejemplos/voidc-auto":
            "ejemplos/voidc-auto",
    },
    "aarch64": {
        "ejemplos/signos": "ejemplos/signos-arm64",
        "ejemplos/voidc-auto": "eco/voidc-arm64",
    },
}
E_MACHINE = {"x86_64": 62, "aarch64": 183}
CODIGO = CODIGO_COMUN + (
    "ejemplos/signos", "ejemplos/voidc-auto")


def normaliza_arch(arch):
    # None = arch del host. Alias amd64/arm64
    # se canonizan; otra cosa es Falla clara,
    # nunca un bundle de arch adivinada.
    if arch is None:
        arch = platform.machine()
    a = str(arch).strip().lower()
    if a in ("x86_64", "amd64"):
        return "x86_64"
    if a in ("aarch64", "arm64"):
        return "aarch64"
    raise Falla(
        f"arch no soportada: {arch!r}; "
        "toolchain solo x86_64 (e_machine 62) "
        "o aarch64 (e_machine 183)")


def arch_host():
    try:
        return normaliza_arch(platform.machine())
    except Falla:
        return platform.machine().lower()



def error_elf_estricto(datos, e_machine):
    # Porton toolchain v199: ELF64 LE estatico
    # de la arch exacta, sin PT_INTERP/PT_DYNAMIC,
    # entry en PT_LOAD ejecutable y segmentos
    # dentro del archivo. None = pasa.
    if len(datos) < 64 or datos[:4] != b"\x7fELF" \
            or datos[4] != 2 or datos[5] != 1 \
            or datos[6] != 1:
        return "no ELF64 LE version 1"
    tipo, maquina = struct.unpack("<HH", datos[16:20])
    if tipo not in (2, 3):
        return f"e_type {tipo} no EXEC/DYN"
    if maquina != e_machine:
        return f"e_machine {maquina} != {e_machine}"
    entry, phoff = struct.unpack("<QQ", datos[24:40])
    ehsize, phentsize, phnum = struct.unpack(
        "<HHH", datos[52:58])
    if ehsize != 64 or phentsize != 56 \
            or not 1 <= phnum <= 128 \
            or phoff < 64 \
            or phoff + phnum * 56 > len(datos):
        return "cabecera/program headers malos"
    entry_ok = False
    for i in range(phnum):
        ph = datos[phoff + i * 56:
                   phoff + (i + 1) * 56]
        p_tipo, p_flags = struct.unpack("<II", ph[:8])
        p_off, p_vaddr, _p_paddr, p_filesz = \
            struct.unpack("<QQQQ", ph[8:40])
        if p_tipo in (2, 3):
            return "PT_DYNAMIC/PT_INTERP: no estatico"
        if p_tipo == 1:
            if p_off + p_filesz > len(datos):
                return "PT_LOAD fuera del archivo"
            if p_flags & 1 and p_vaddr <= entry \
                    < p_vaddr + p_filesz:
                entry_ok = True
    if not entry_ok:
        return "entry fuera de PT_LOAD ejecutable"
    return None


class Falla(Exception):
    pass


def exige(condicion, mensaje):
    if not condicion:
        raise Falla(mensaje)


def sha256_bytes(datos):
    return hashlib.sha256(datos).hexdigest()


def lee_fuente(ruta, que):
    st = os.lstat(ruta)
    exige(stat.S_ISREG(st.st_mode)
          and not stat.S_ISLNK(st.st_mode),
          f"{que} no es archivo regular sin "
          f"enlace: {ruta}")
    with open(ruta, "rb") as f:
        return f.read()


def escribe(ruta, datos, uid, gid, modo):
    fd = os.open(ruta, os.O_WRONLY | os.O_CREAT
                 | os.O_EXCL, 0o600)
    try:
        os.write(fd, datos)
        os.fchown(fd, uid, gid)
        os.fchmod(fd, modo)
        os.fsync(fd)
    finally:
        os.close(fd)


def crea_dir(ruta, uid, gid, modo):
    os.mkdir(ruta, 0o700)
    os.chown(ruta, uid, gid)
    os.chmod(ruta, modo)


# v192 auditor v191: publica con "d = <hex>" o
# semilla= ya no entran con
# privadas_en_bundle=[]: escaneo de contenido
# al desplegar, no recien al arrancar. v194:
# e_machine se exige contra la arch pedida
# (62 x86_64 / 183 aarch64), no fijo a 62.
# Familia clave v194 (auditor v192 REPORT-ae4590a5):
# allowlist, no denylist suelta. Nombre: solo
# eximen publica exacta clave-*-publica.txt y
# cert TLS exacto tls-...-(cert|hoja|intermedia|
# raiz).pem; todo lo demas con marca clave/llave/
# key/secret/credential/token/semilla/private o
# extension de llave (.p8/.pkcs8/.ppk/.kdbx/.ovpn/
# .key/.p12/.pfx/.keystore/.jks) o dir privada/
# llaves/keys/secrets/credentials/.aws/.ssh es
# privada, con homografos normalizados.
# Contenido: PEM/PGP/OpenSSH binario, DER PKCS8
# claro/cifrado/SEC1/PKCS1, base64 DER en lineas
# de 64, campos private_key/clave/semilla/d con
# valor hex/b64 (incl. escapes unicode/hex y
# semilla pegada), hex largo que decodifica a
# marcador privado. Cert/CRL DER publicos no
# cazan: DER privada se distingue por estructura.
# Puerta clave: fuente unica importada
# eco/puerta.py, sin copias sincronizadas.
import importlib.util as _ilu_puerta


def _carga_puerta():
    _aqui = os.path.dirname(
        os.path.abspath(__file__))
    for _cand in (
            os.path.join(_aqui, "..", "eco",
                         "puerta.py"),):
        if os.path.isfile(_cand):
            _sp = _ilu_puerta.spec_from_file_location(
                "void_puerta", _cand)
            _mod = _ilu_puerta.module_from_spec(_sp)
            _sp.loader.exec_module(_mod)
            return _mod
    raise ImportError(
        "falta eco/puerta.py (fuente unica)")


_puerta = _carga_puerta()
es_privada = _puerta.es_privada
contenido_privado = _puerta.contenido_privado

def exige_sin_privada(datos, que, largo=False):
    # v194 auditor v192: misma familia contenido
    # que las puertas publicas (PGP, JSON
    # private_key, DER cifrado, OpenSSH, b64
    # 64, semilla pegada, d=32hex en publica).
    rel = {
        "politica": "politica.firmada.json",
        "publica": "clave-publica.txt",
        "publica_grafo": "clave-grafo-publica.txt",
    }.get(que, que)
    exige(not contenido_privado(datos, rel),
          f"{que} trae material privado: "
          "no entra al bundle")
    if que == "politica":
        exige(not _puerta._json_privado(
            datos, estricto=True),
            "politica JSON con campo sensible, "
            "mnemonico o duplicadas: no stagea")


def exige_publica_allowlist(datos, que):
    # Allowlist n/e de la fuente unica: tamano
    # RSA estandar, comentarios escaneados,
    # cualquier otro campo veta.
    exige(_puerta._esquema_publica(datos),
          f"{que} fuera de allowlist n/e: "
          "no entra al bundle")


def exige_politica_sin_privada(pol):
    # Esquema cerrado v199 (auditor v197/v198) en
    # la fuente unica eco/puerta.py: sobre y
    # politica con claves exactas por version;
    # campo desconocido veta aunque sea inocuo.
    exige(_puerta._politica_objeto_cerrado(pol),
          "politica: esquema no cerrado")
    crudo = json.dumps(pol).encode("utf-8")
    exige(not _puerta._json_privado(
        crudo, estricto=True),
        "politica con campo privado: no stagea")


def despliega(destino, politica, publica,
              uid_servicio, gid_servicio, gid_ia,
              agentes, limites, origen=RAIZ,
              publica_grafo=None, arch=None):
    # v194: arch None = host; explicita permite
    # bundle cruzado verificable (ver cabecera).
    # Arch mala falla antes de leer/stagear nada.
    arch = normaliza_arch(arch)
    host = arch_host()
    e_machine = E_MACHINE[arch]
    toolchain = TOOLCHAIN[arch]
    exige(os.geteuid() == 0,
          "despliega_servicio corre como root: "
          "stagear duenos/permisos de otro uid "
          "exige privilegio; sin root no se finge")
    destino = os.path.abspath(destino)
    exige(not os.path.lexists(destino),
          f"destino ya existe: {destino}; "
          "redespliega a uno nuevo")
    exige(isinstance(uid_servicio, int)
          and uid_servicio > 0,
          "uid_servicio debe ser > 0: el servicio "
          "no corre root atendiendo cliente")
    exige(isinstance(gid_servicio, int)
          and gid_servicio > 0,
          "gid_servicio debe ser > 0")
    exige(isinstance(gid_ia, int) and gid_ia > 0,
          "gid_ia debe ser > 0")
    exige(gid_ia != gid_servicio,
          "gid_ia igual a gid_servicio: sin "
          "separacion de grupo")
    exige(agentes, "sin agentes uid->nombre")
    for uid_ia, nombre in agentes.items():
        exige(isinstance(uid_ia, int) and uid_ia > 0,
              "uid IA debe ser > 0: root no es IA")
        exige(uid_ia != uid_servicio,
              "uid_servicio igual a un uid IA: la "
              "IA podria saltarse la compuerta")
        exige(isinstance(nombre, str) and nombre
              and len(nombre) <= 64,
              "nombre de agente malo")
    # Fuentes: solo la lista fija de codigo, la
    # politica firmada y la publica. Ninguna
    # privada entra al bundle.
    archivos = {}
    for rel in CODIGO_COMUN:
        archivos[rel] = lee_fuente(
            os.path.join(origen, rel), rel)
    for rel, fuente in sorted(toolchain.items()):
        archivos[rel] = lee_fuente(
            os.path.join(origen, fuente), fuente)
    datos_politica = lee_fuente(politica, "politica")
    try:
        pol = json.loads(datos_politica.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Falla("politica no es JSON")
    exige(isinstance(pol, dict)
          and "firma" in pol and "politica" in pol,
          "politica sin firma: se stagea la "
          "firmada, no la plantilla")
    exige_sin_privada(datos_politica, "politica")
    exige_politica_sin_privada(pol)
    datos_publica = lee_fuente(publica, "publica")
    exige_sin_privada(datos_publica, "publica")
    exige_publica_allowlist(datos_publica,
                            "publica")
    datos_grafo = None
    if publica_grafo:
        datos_grafo = lee_fuente(
            publica_grafo, "publica_grafo")
        exige_sin_privada(datos_grafo,
                          "publica_grafo")
        exige_publica_allowlist(datos_grafo,
                                "publica_grafo")
    for rel, datos in archivos.items():
        exige_sin_privada(datos, rel, largo=True)
        if rel in toolchain:
            error = error_elf_estricto(
                datos, e_machine)
            exige(error is None,
                  f"{toolchain[rel]} (staged como "
                  f"{rel}) ELF no estricto {arch} "
                  f"e_machine {e_machine}: {error}; "
                  "no se stagea")
    servicio_dir = os.path.join(destino, "servicio")
    run_dir = os.path.join(destino, "run")
    config = {
        "version": 2,
        "socket": os.path.join(run_dir,
                               "servicio.sock"),
        "politica": os.path.join(
            servicio_dir, "politica.firmada.json"),
        "publica": os.path.join(
            servicio_dir, "clave-publica.txt"),
        "manifiesto": os.path.join(
            servicio_dir, "manifiesto-despliegue.json"),
        "agentes_por_uid": {
            str(uid): nombre
            for uid, nombre in sorted(agentes.items())},
        "socket_modo": "0660",
        "uid_servicio": uid_servicio,
        "gid_servicio": gid_servicio,
        "gid_ia": gid_ia,
        "max_programa_bytes":
            limites["max_programa_bytes"],
        "timeout_segundos":
            limites["timeout_segundos"],
        "memoria_mb": limites["memoria_mb"],
        "salida_max_bytes":
            limites["salida_max_bytes"],
    }
    if datos_grafo is not None:
        config["publica_grafo"] = os.path.join(
            servicio_dir, "clave-grafo-publica.txt")
    datos_config = (json.dumps(
        config, ensure_ascii=False, sort_keys=True,
        indent=2) + "\n").encode("utf-8")
    contenidos = dict(archivos)
    contenidos["config.json"] = datos_config
    contenidos["politica.firmada.json"] = \
        datos_politica
    contenidos["clave-publica.txt"] = datos_publica
    if datos_grafo is not None:
        contenidos["clave-grafo-publica.txt"] = \
            datos_grafo
    # v194 manifiesto v2: arch + e_machine del
    # toolchain staged junto a los hashes de
    # las rutas staged (signos/voidc-auto ya
    # son los de esa arch). servicio.py acepta
    # v1 legacy sin arch y v2 con arch exacto.
    manifiesto = {
        "version": 3,
        "tipo": "despliegue-servicio-void",
        "arch": arch,
        "e_machine": e_machine,
        "salida_e_machine": e_machine,
        "nativo_requerido": True,
        "ejecutable_en_este_host": arch == host,
        "estado": ("preparado_nativo"
                   if arch == host else
                   "preparado_cruzado_no_ejecutado"),
        "archivos": {
            rel: sha256_bytes(datos)
            for rel, datos in sorted(
                contenidos.items())},
    }
    datos_manifiesto = (json.dumps(
        manifiesto, ensure_ascii=False,
        sort_keys=True, indent=2) + "\n").encode(
        "utf-8")
    try:
        # DESTINO 0711 del operador: la IA solo
        # atraviesa; no lista ni renombra.
        os.mkdir(destino, 0o711)
        os.chmod(destino, 0o711)
        # v180: arbol de root, grupo servicio
        # solo lee/ejecuta: uid_servicio no
        # puede reescribir su propio codigo,
        # politica ni config aunque lo
        # comprometan.
        crea_dir(servicio_dir, 0,
                 gid_servicio, 0o750)
        for sub in ("politica", "ia", "ejemplos"):
            crea_dir(os.path.join(servicio_dir, sub),
                     0, gid_servicio, 0o750)
        crea_dir(run_dir, uid_servicio, gid_ia,
                 0o2710)
        for rel in CODIGO:
            escribe(os.path.join(servicio_dir, rel),
                    archivos[rel], 0,
                    gid_servicio, 0o750)
        for nombre, datos in (
                ("config.json", datos_config),
                ("politica.firmada.json",
                 datos_politica),
                ("clave-publica.txt", datos_publica),
                *(((("clave-grafo-publica.txt",
                   datos_grafo),)
                if datos_grafo is not None else ())),
                ("manifiesto-despliegue.json",
                 datos_manifiesto)):
            escribe(os.path.join(servicio_dir, nombre),
                    datos, 0, gid_servicio, 0o640)
    except BaseException:
        shutil.rmtree(destino, ignore_errors=True)
        raise
    return {
        "ok": True,
        "version": 203,
        "arch": arch,
        "e_machine": e_machine,
        "arch_host": host,
        "ejecutable_en_host": arch == host,
        "ejecutable_en_este_host": arch == host,
        "estado": manifiesto["estado"],
        "salida_e_machine": e_machine,
        "nativo_requerido": True,
        "fuentes_toolchain": dict(
            sorted(toolchain.items())),
        "destino": destino,
        "servicio": servicio_dir,
        "socket": config["socket"],
        "config": os.path.join(servicio_dir,
                               "config.json"),
        "uid_servicio": uid_servicio,
        "gid_servicio": gid_servicio,
        "gid_ia": gid_ia,
        "agentes_por_uid": config["agentes_por_uid"],
        "socket_modo": "0660",
        "archivos": manifiesto["archivos"],
        "privadas_en_bundle": sorted(
            rel for rel, datos in
            list(contenidos.items())
            + [("manifiesto-despliegue.json",
                datos_manifiesto)]
            if es_privada(rel)
            or contenido_privado(datos, rel)),
        "arranque": (
            "python3 "
            + os.path.join(servicio_dir, "politica",
                           "servicio.py")
            + " servidor --config "
            + os.path.join(servicio_dir,
                           "config.json")),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="despliegue endurecido del "
                    "servicio void pa' IA (root)")
    ap.add_argument("--destino", required=True)
    ap.add_argument("--politica", required=True,
                    help="politica firmada del operador")
    ap.add_argument("--publica", required=True,
                    help="clave publica del aprobador")
    ap.add_argument("--publica-grafo", default=None,
                    help="clave publica grafo v4")
    ap.add_argument(
        "--arch", default=None,
        choices=("x86_64", "amd64",
                 "aarch64", "arm64"),
        help="arch del toolchain staged "
             "(defecto: arch del host); otra "
             "arch stagea bundle cruzado no "
             "ejecutable en este host")
    ap.add_argument("--uid-servicio", type=int,
                    required=True)
    ap.add_argument("--gid-servicio", type=int,
                    default=None)
    ap.add_argument("--gid-ia", type=int,
                    required=True)
    ap.add_argument("--agente-uid", type=int,
                    action="append", required=True)
    ap.add_argument("--agente-nombre",
                    action="append", required=True)
    ap.add_argument("--max-programa-bytes",
                    type=int, default=2097152)
    ap.add_argument("--timeout-segundos", type=int,
                    default=30)
    ap.add_argument("--memoria-mb", type=int,
                    default=512)
    ap.add_argument("--salida-max-bytes", type=int,
                    default=262144)
    args = ap.parse_args(argv)
    try:
        # v194: sin puerta x86_64-only; despliega
        # valida arch/e_machine del toolchain y
        # el recibo declara si calza este host.
        exige(len(args.agente_uid)
              == len(args.agente_nombre),
              "--agente-uid y --agente-nombre van "
              "en pares")
        agentes = dict(zip(args.agente_uid,
                           args.agente_nombre))
        exige(len(agentes) == len(args.agente_uid),
              "uid IA repetido")
        limites = {
            "max_programa_bytes":
                args.max_programa_bytes,
            "timeout_segundos":
                args.timeout_segundos,
            "memoria_mb": args.memoria_mb,
            "salida_max_bytes":
                args.salida_max_bytes,
        }
        for campo, minimo, maximo in (
                ("max_programa_bytes", 1024,
                 2 * 1024 * 1024),
                ("timeout_segundos", 1, 300),
                ("memoria_mb", 64, 4096),
                ("salida_max_bytes", 1024,
                 1024 * 1024)):
            exige(minimo <= limites[campo] <= maximo,
                  f"{campo} fuera de rango")
        recibo = despliega(
            args.destino, args.politica,
            args.publica, args.uid_servicio,
            args.gid_servicio
            if args.gid_servicio is not None
            else args.uid_servicio,
            args.gid_ia, agentes, limites,
            publica_grafo=args.publica_grafo,
            arch=args.arch)
    except (Falla, OSError, ValueError) as exc:
        print(json.dumps(
            {"ok": False, "error": str(exc)},
            ensure_ascii=False))
        return 9
    print(json.dumps(recibo, ensure_ascii=False,
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
