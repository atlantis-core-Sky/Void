#!/usr/bin/env python3
# void v173: endurecimiento bypass compuerta IA.
# v140 dejo el servicio separado, pero corrido
# como root sobre un bundle 0755/0644 con socket
# 0666 la IA podia llamar voidc-auto/signos
# directo y saltarse la compuerta. Desde v173 el
# unico camino de produccion es el despliegue
# endurecido de politica/despliega_servicio.py:
#
# - Config v2: uid_servicio dedicado no-root,
#   distinto de todo uid IA mapeado, gid_ia del
#   grupo de la IA y socket_modo solo "0660"
#   (0666 y config v1 se rechazan al arrancar).
# - Arbol de servicio 0750 root:gid_servicio (v180) con
#   compilador/signos/servicio.py/compuerta/
#   ayudante/void_ia 0700 y config/politica/
#   publica/manifiesto 0600: la IA no atraviesa
#   el arbol, no ejecuta el compilador, no lee
#   ni escribe politica/config/confianza. El
#   directorio del socket es 2710 grupo gid_ia
#   (0710 + setgid pa' que el socket nazca del
#   grupo IA) y el socket 0660 grupo gid_ia.
# - Al arrancar se verifica fail-closed dueno y
#   permisos exactos de dirs/archivos/socket,
#   hashes del manifiesto de despliegue y que
#   el euid sea el esperado. Cambiar politica
#   o config es redesplegar, no editar en vivo.
# - Si arranca root es solo lanzador/supervisor
#   minimo: valida, crea el socket, fork y el
#   hijo baja a uid_servicio (setgroups/setgid/
#   setuid, no_new_privs) y atiende cliente y
#   politica ya sin root. El padre root no lee
#   politica, cliente ni privadas y no importa
#   compuerta/void_ia: solo recibe del hijo por
#   socketpair solicitudes fijas ya autorizadas
#   {programa, args, capacidades} y corre
#   bwrap+seccomp+prlimit con el programa bajado
#   a nobody (monta copias con hash verificado
#   en dir root 0700: dentro de bwrap sin caps
#   no se exec el 0700 uid_servicio original). Esto existe porque en esta VM el
#   user namespace como uid no-root falla
#   (uid_map Permission denied, bwrap no setuid).
# - Si arranca ya como uid_servicio y el user
#   namespace de bwrap funciona, modo directo
#   declarado; si no funciona, fail-closed: no
#   se corre nada sin sandbox de verdad.
# - Identidad por SO_PEERCRED, solicitud con
#   campos exactos, sin accion compila: el ELF
#   nunca sale del servicio. El recibo declara
#   uid_servicio, uid_supervisor, mismo_uid y
#   modo, sin fingir otra cosa.
# v194 arch generica: el toolchain staged en
# ejemplos/signos + ejemplos/voidc-auto debe
# calzar el host (x86_64 e_machine 62 /
# aarch64 e_machine 183); bundle de otra arch
# se veta al arrancar con mensaje claro, no a
# mitad de una solicitud. Sandbox/syscalls ya
# son arch-aware via politica/seccomp.py.
# Al ayudante se le pasa familias=... con las
# familias socket derivadas de capacidades
# (red/externa: 2, red6/externa6: 10; sin red:
# familias= vacio = ninguna).
# Solo biblioteca estandar + bwrap/prlimit del
# sistema, fail-closed si faltan. Sin emojis.
import argparse, ctypes, hashlib, importlib.util
import platform
import json, os, shutil, signal, socket
import socketserver, stat, struct, subprocess
import sys, tempfile, threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
MAX_SOLICITUD = 4 * 1024 * 1024
VERSION_SERVICIO = 200

# La compuerta se importa tarde a proposito: el
# supervisor root nunca ejecuta compuerta.py ni
# ia/void_ia.py; solo el hijo uid_servicio (o el
# modo directo uid_servicio) los carga.
compuerta = None


def carga_compuerta():
    global compuerta
    if compuerta is None:
        spec = importlib.util.spec_from_file_location(
            "compuerta", os.path.join(
                RAIZ, "politica", "compuerta.py"))
        modulo = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(modulo)
        compuerta = modulo
    return compuerta


# Capacidades que el supervisor acepta del hijo.
# Es la misma lista cerrada de la compuerta; el
# supervisor deriva el seccomp de aqui, nunca
# acepta una lista de syscalls del hijo.
CAPACIDADES = {
    "arena", "registro", "simd", "hilo", "tiempo",
    "azar", "humano.aprueba", "sesion.revocar",
    "disco.leer", "disco.escribir",
    "archivo.leer", "archivo.escribir",
    "red", "red6", "red.leer",
    "externa", "externa6",
}

# Archivos de codigo/binarios del despliegue,
# relativos a RAIZ, todos 0750 root:gid_servicio, no escribibles por uid_servicio (v180).
CODIGO_DESPLIEGUE = (
    "politica/servicio.py",
    "politica/compuerta.py",
    "politica/seccomp.py",
    "politica/aisla_ayudante.py",
    "ia/void_ia.py",
    "ejemplos/signos",
    "ejemplos/voidc-auto",
)
DIRS_DESPLIEGUE = ("", "politica", "ia", "ejemplos")

# Syscalls x86_64 por capacidad. Base minima pa'
# un ELF estatico void; cada capacidad suma solo
# lo suyo. Lo demas: EPERM por seccomp.
SYS_BASE = {
    0,    # read
    1,    # write
    3,    # close
    5,    # fstat
    8,    # lseek
    9,    # mmap
    10,   # mprotect
    11,   # munmap
    12,   # brk
    13,   # rt_sigaction
    14,   # rt_sigprocmask
    59,   # execve (el ayudante exec el ELF)
    60,   # exit
    158,  # arch_prctl
    218,  # set_tid_address
    231,  # exit_group
    273,  # set_robust_list
    302,  # prlimit64
    334,  # rseq
}
SYS_DISCO = {
    2,    # open
    257,  # openat
    21,   # access
    262,  # newfstatat
    269,  # faccessat
    87,   # unlink
    263,  # unlinkat
    82,   # rename
    264,  # renameat
    316,  # renameat2
    83,   # mkdir
    258,  # mkdirat
    73,   # flock
    74,   # fsync
    75,   # fdatasync
    77,   # ftruncate
    17,   # pread64
    18,   # pwrite64
    19,   # readv
    20,   # writev
}
SYS_HILO = {56, 202, 24}          # clone, futex, yield
SYS_TIEMPO = {228, 35, 230, 283, 286}
SYS_AZAR = {318}                  # getrandom
SYS_RED = {
    41, 42, 43, 49, 50, 44, 45, 46, 47, 54, 55,
    48, 288, 7, 270, 23, 271, 291, 232, 233,
    39, 310, 311,
}
SYS_COMPILADOR = SYS_BASE | SYS_DISCO | {
    39, 61, 102, 104, 107, 186, 247}


def _seccomp_mod():
    import importlib.util as _ilu
    _s=_ilu.spec_from_file_location("void_seccomp",os.path.join(os.path.dirname(os.path.abspath(__file__)),"seccomp.py"))
    _m=_ilu.module_from_spec(_s);_s.loader.exec_module(_m)
    return _m

def syscalls_para(capacidades,arch=None):
    return _seccomp_mod().syscalls_para(capacidades,arch)

def syscalls_compilador(arch=None):
    # v187 GPT: numeros por arch host, no
    # la tabla x86_64 fija de arriba.
    return _seccomp_mod().syscalls_compilador(arch)


# v194 familias socket por capacidad: el
# ayudante (aisla_ayudante.py) recibe el token
# familias=2,10 y cierra socket() a esas
# familias; sin capacidad de red el token va
# vacio (familias=) = ninguna familia, no
# "sin restriccion". red.leer sola no abre
# sockets: no suma familia.
FAMILIAS_POR_CAPACIDAD = {
    "red": 2, "externa": 2,
    "red6": 10, "externa6": 10,
}


def familias_para(capacidades):
    return sorted({
        FAMILIAS_POR_CAPACIDAD[c]
        for c in capacidades
        if c in FAMILIAS_POR_CAPACIDAD})


def token_familias(capacidades):
    return "familias=" + ",".join(
        str(n) for n in familias_para(capacidades))


def longitudes_para(capacidades):
    # v199 addrlen sockaddr exacto por capacidad.
    caps=set(capacidades or ())
    bind=sorted(({16} if "red" in caps else set())
                | ({28} if "red6" in caps else set()))
    connect=sorted(
        ({16} if caps & {"red","externa"} else set())
        | ({28} if "externa6" in caps else set()))
    return bind,connect


def tokens_longitudes(capacidades):
    bind,connect=longitudes_para(capacidades)
    return ["longitudes_bind=" + ",".join(
                str(n) for n in bind),
            "longitudes_connect=" + ",".join(
                str(n) for n in connect)]


# v194 arch host <-> e_machine del toolchain
# staged (ejemplos/signos, ejemplos/voidc-auto).
E_MACHINE_ARCH = {"x86_64": 62, "aarch64": 183}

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



def normaliza_arch_host(machine=None):
    m = (platform.machine() if machine is None
         else str(machine)).strip().lower()
    if m in ("x86_64", "amd64"):
        return "x86_64"
    if m in ("aarch64", "arm64"):
        return "aarch64"
    raise Falla(
        f"arch host no soportada: {m!r}; "
        "toolchain solo x86_64 (e_machine 62) "
        "o aarch64 (e_machine 183)")


class Falla(Exception):
    pass


def exige(condicion, mensaje):
    if not condicion:
        raise Falla(mensaje)


def sha256_de(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(65536), b""):
            h.update(bloque)
    return h.hexdigest()


def ruta_config(base, valor):
    exige(isinstance(valor, str) and valor,
          "config: ruta vacia")
    if os.path.isabs(valor):
        return os.path.normpath(valor)
    return os.path.normpath(os.path.join(base, valor))


def exige_dueno_modo(ruta, uid, modo, que,
                     gid=None, directorio=False,
                     zocalo=False):
    st = os.lstat(ruta)
    exige(not stat.S_ISLNK(st.st_mode),
          f"{que} es enlace simbolico: {ruta}")
    if directorio:
        exige(stat.S_ISDIR(st.st_mode),
              f"{que} no es directorio: {ruta}")
    elif zocalo:
        exige(stat.S_ISSOCK(st.st_mode),
              f"{que} no es socket: {ruta}")
    else:
        exige(stat.S_ISREG(st.st_mode),
              f"{que} no es archivo regular: {ruta}")
    exige(st.st_uid == uid,
          f"{que} dueno {st.st_uid} != {uid}: {ruta}")
    if gid is not None:
        exige(st.st_gid == gid,
              f"{que} grupo {st.st_gid} != {gid}: {ruta}")
    exige(stat.S_IMODE(st.st_mode) == modo,
          f"{que} modo {oct(stat.S_IMODE(st.st_mode))} "
          f"!= {oct(modo)}: {ruta}")
    return st


def lee_config(ruta):
    ruta = os.path.abspath(ruta)
    base = os.path.dirname(ruta)
    exige(base == RAIZ,
          "config fuera del arbol de servicio "
          "desplegado: el servidor se lanza desde "
          "el despliegue, no desde el repo")
    datos = json.load(open(ruta, encoding="utf-8"))
    campos = {"version", "socket", "politica",
              "publica", "manifiesto",
              "agentes_por_uid", "socket_modo",
              "uid_servicio", "gid_servicio",
              "gid_ia", "max_programa_bytes",
              "timeout_segundos", "memoria_mb",
              "salida_max_bytes"}
    exige(isinstance(datos, dict)
          and campos <= set(datos)
          and set(datos) <= campos | {"publica_grafo"},
          "config: campos no exactos "
          f"{sorted(datos) if isinstance(datos, dict) else datos}")
    exige(datos["version"] == 2,
          "config version != 2: la v1 (servicio "
          "root, socket 0666, bundle legible) "
          "quedo rechazada en v173")
    exige(datos["socket_modo"] == "0660",
          "config: socket_modo debe ser 0660; "
          "0666 deja conectar a cualquier uid")
    for campo in ("uid_servicio", "gid_servicio",
                  "gid_ia"):
        exige(isinstance(datos[campo], int)
              and not isinstance(datos[campo], bool)
              and datos[campo] > 0,
              f"config: {campo} debe ser entero > 0")
    uid_servicio = datos["uid_servicio"]
    gid_servicio = datos["gid_servicio"]
    gid_ia = datos["gid_ia"]
    exige(gid_ia != gid_servicio,
          "config: gid_ia igual a gid_servicio")
    agentes = datos["agentes_por_uid"]
    exige(isinstance(agentes, dict) and agentes,
          "config: agentes_por_uid vacio")
    mapa = {}
    for uid, agente in agentes.items():
        exige(uid.isdigit() and int(uid) > 0
              and isinstance(agente, str)
              and agente and len(agente) <= 64,
              "config: mapa uid->agente malo "
              "(uid IA root no se mapea)")
        mapa[int(uid)] = agente
    exige(uid_servicio not in mapa,
          "config: uid_servicio igual a un uid IA "
          "mapeado: sin separacion no hay compuerta")
    for campo, minimo, maximo in (
            ("max_programa_bytes", 1024, 2 * 1024 * 1024),
            ("timeout_segundos", 1, 300),
            ("memoria_mb", 64, 4096),
            ("salida_max_bytes", 1024, 1024 * 1024)):
        valor = datos[campo]
        exige(isinstance(valor, int)
              and minimo <= valor <= maximo,
              f"config: {campo} fuera de rango")
    config = {
        "socket": ruta_config(base, datos["socket"]),
        "politica": ruta_config(base, datos["politica"]),
        "publica": ruta_config(base, datos["publica"]),
        "publica_grafo": ruta_config(
            base, datos["publica_grafo"])
            if "publica_grafo" in datos else None,
        "manifiesto": ruta_config(
            base, datos["manifiesto"]),
        "config": ruta,
        "agentes_por_uid": mapa,
        "socket_modo": 0o660,
        "uid_servicio": uid_servicio,
        "gid_servicio": gid_servicio,
        "gid_ia": gid_ia,
        "max_programa_bytes": datos["max_programa_bytes"],
        "timeout_segundos": datos["timeout_segundos"],
        "memoria_mb": datos["memoria_mb"],
        "salida_max_bytes": datos["salida_max_bytes"],
    }
    agentes_politica = set(mapa.values())
    exige(len(agentes_politica) == 1,
          "config: una politica firmada, un agente; "
          "varios agentes piden varios servicios")
    config["agente"] = next(iter(agentes_politica))
    verifica_despliegue(config)
    return config


def verifica_despliegue(config):
    # Fail-closed: duenos/permisos exactos y hashes
    # del manifiesto de despliegue. Si la IA (o
    # cualquiera) pudo tocar algo, no se escucha.
    uid = config["uid_servicio"]
    # v180: codigo/config de root 0750/0640
    # grupo servicio; uid_servicio lee y
    # ejecuta, no escribe su despliegue.
    for rel in DIRS_DESPLIEGUE:
        exige_dueno_modo(
            os.path.join(RAIZ, rel) if rel else RAIZ,
            0, 0o750, f"directorio {rel or '.'}",
            gid=config["gid_servicio"],
            directorio=True)
    for rel in CODIGO_DESPLIEGUE:
        exige_dueno_modo(os.path.join(RAIZ, rel),
                         0, 0o750, rel,
                         gid=config["gid_servicio"])
    nombres = {}
    for campo in ("config", "politica", "publica",
                  "manifiesto") + (
                  ("publica_grafo",)
                  if config.get("publica_grafo")
                  else ()):
        ruta = config[campo]
        exige(os.path.dirname(ruta) == RAIZ,
              f"{campo} fuera del arbol de servicio: "
              f"{ruta}")
        exige_dueno_modo(ruta, 0, 0o640, campo,
                         gid=config["gid_servicio"])
        nombres[campo] = os.path.basename(ruta)
    exige(len(set(nombres.values())) == len(nombres),
          "config/politica/publica/manifiesto "
          "comparten nombre")
    # Socket fuera del arbol 0700, en el dir hermano
    # run/ 2710 grupo IA; el padre comun no lo
    # puede renombrar ni la IA ni el servicio.
    dir_socket = os.path.dirname(config["socket"])
    padre = os.path.dirname(RAIZ)
    exige(os.path.dirname(dir_socket) == padre
          and dir_socket != RAIZ,
          "directorio del socket no es hermano del "
          "arbol de servicio")
    exige_dueno_modo(dir_socket, uid, 0o2710,
                     "directorio socket",
                     gid=config["gid_ia"],
                     directorio=True)
    st_padre = os.lstat(padre)
    exige(stat.S_ISDIR(st_padre.st_mode)
          and not stat.S_IMODE(st_padre.st_mode) & 0o022,
          "padre del despliegue escribible por "
          "grupo/otros: podrian renombrar el arbol")
    exige(st_padre.st_uid not in
          config["agentes_por_uid"]
          and st_padre.st_uid != uid,
          "padre del despliegue es de la IA o del "
          "servicio: podria renombrar el arbol")
    ancestro = os.path.dirname(padre)
    while True:
        st = os.lstat(ancestro)
        modo = stat.S_IMODE(st.st_mode)
        exige(not modo & 0o022 or modo & 0o1000,
              f"ancestro escribible sin sticky: "
              f"{ancestro}")
        if ancestro == "/":
            break
        ancestro = os.path.dirname(ancestro)
    # Manifiesto de despliegue: hashes exactos de
    # codigo/binarios y de config/politica/publica.
    mani = json.load(open(config["manifiesto"],
                          encoding="utf-8"))
    # v194: manifiesto v2 registra arch y
    # e_machine del toolchain staged; v1
    # legacy (sin arch) se acepta y manda el
    # e_machine real del toolchain en
    # exige_arch. v2 con arch que no calza el
    # host se veta aqui tambien, no solo en
    # sirve(): bundle cruzado preparado en
    # otro host no arranca en este.
    exige(isinstance(mani, dict)
          and mani.get("tipo")
          == "despliegue-servicio-void"
          and isinstance(mani.get("archivos"), dict)
          and (
              (mani.get("version") == 2
               and set(mani) == {
                   "version", "tipo", "arch",
                   "e_machine", "archivos"})
              or (mani.get("version") == 3
                  and set(mani) == {
                      "version", "tipo", "arch",
                      "e_machine",
                      "salida_e_machine",
                      "nativo_requerido",
                      "ejecutable_en_este_host",
                      "estado", "archivos"})),
          "manifiesto de despliegue mal formado")
    if mani["version"] in (2, 3):
        host = normaliza_arch_host()
        exige(mani["arch"] in E_MACHINE_ARCH
              and mani["e_machine"]
              == E_MACHINE_ARCH[mani["arch"]],
              "manifiesto: arch/e_machine no "
              f"calzan {mani['arch']!r}/"
              f"{mani['e_machine']!r}")
        if mani["version"] == 3:
            exige(mani["salida_e_machine"]
                  == mani["e_machine"]
                  and mani["nativo_requerido"] is True
                  and mani["ejecutable_en_este_host"]
                  is (mani["arch"] == host)
                  and mani["estado"] == (
                      "preparado_nativo"
                      if mani["arch"] == host else
                      "preparado_cruzado_no_ejecutado"),
                  "manifiesto v3: salida/nativo/"
                  "estado no calzan")
        exige(mani["arch"] == host,
              f"bundle arch {mani['arch']} "
              f"(e_machine {mani['e_machine']}) "
              f"en host {host}: toolchain no "
              "ejecutable aqui; redespliega con "
              f"--arch {host}")
    esperados = set(CODIGO_DESPLIEGUE) | {
        nombres["config"], nombres["politica"],
        nombres["publica"]} | (
        {nombres["publica_grafo"]}
        if "publica_grafo" in nombres else set())
    exige(set(mani["archivos"]) == esperados,
          "manifiesto de despliegue: archivos no "
          f"exactos {sorted(mani['archivos'])}")
    for rel, huella in sorted(mani["archivos"].items()):
        exige(isinstance(huella, str)
              and len(huella) == 64,
              f"manifiesto: huella mala {rel}")
        exige(sha256_de(os.path.join(RAIZ, rel))
              == huella,
              f"manifiesto: hash no calza {rel}; "
              "cambiar el despliegue es redesplegar")
    # La publica no puede traer privada: si trae
    # d=, alguien stageo la privada por error.
    for campo in ("publica", "publica_grafo"):
        if not config.get(campo):
            continue
        publica = open(config[campo],
                       encoding="utf-8").read()
        exige("n=" in publica and "e=" in publica
              and not any(
                  linea.strip().startswith("d=")
                  for linea in publica.splitlines()),
              f"{campo} sin n/e o trae d=: no se "
              "arranca")


def verifica_politica(config):
    # Solo lo corre el hijo uid_servicio (o el modo
    # directo): el supervisor root no lee politica.
    # Politica mala: no se escucha.
    modulo = carga_compuerta()
    fib_sonda = '\u25c83\xb7\u29d7\xb7\u25c60:25\xb7\u29341\xb7\u2399\xb7\u25c67\xb7\u23fb7\xb7\u26911\xb7\u25c61:2\xb7\u225f0:1\xb7<2\xb7\u21e9\xb7\u25c61:1\xb7\u22960:1\xb7\u29341\xb7\u21c42\xb7\u21e7\xb7\u21e92\xb7\u25c61:2\xb7\u22960:1\xb7\u29341\xb7\u21e72\xb7\u22950:2\xb7\u26912\xb7\u2935\xb7\u235f1463312743\n'
    with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", suffix=".signos",
            delete=False) as f:
        f.write(fib_sonda)
        sonda = f.name
    try:
        recibo = modulo.revisa(
            sonda, config["politica"],
            config["agente"], config["publica"],
            config.get("publica_grafo"))
    finally:
        os.unlink(sonda)
    exige(not recibo.get("error_politica"),
          "politica no verifica al arrancar: "
          + "; ".join(recibo.get("motivos", [])))


def corre_capturando(cmd, timeout, max_salida,
                     pass_fds=()):
    """Corre con salida acotada y mata el grupo."""
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True, pass_fds=pass_fds)
    salida, errores = bytearray(), bytearray()
    excede = threading.Event()

    def lector(flujo, destino):
        while True:
            bloque = flujo.read(65536)
            if not bloque:
                return
            if len(destino) + len(bloque) > max_salida:
                excede.set()
                # Matar ya, no al timeout: dejar de
                # leer solo bloquea al programa en el
                # pipe lleno reteniendo el servicio.
                # poll() acota la ventana de reuso de
                # pid; si el principal ya salio, el
                # killpg tras wait mata a los nietos.
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid,
                                  signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                destino.extend(
                    bloque[:max_salida - len(destino)])
                return
            destino.extend(bloque)

    hilos = [threading.Thread(
        target=lector, args=(proc.stdout, salida),
        daemon=True),
        threading.Thread(
            target=lector, args=(proc.stderr, errores),
            daemon=True)]
    for hilo in hilos:
        hilo.start()
    try:
        codigo = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        codigo = proc.wait()
        for hilo in hilos:
            hilo.join(timeout=2)
        # Exceso real, no siempre True: un timeout
        # sin salida no es salida excedida.
        return None, bytes(salida), bytes(errores), \
            excede.is_set()
    if excede.is_set():
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    for hilo in hilos:
        hilo.join(timeout=2)
    return codigo, bytes(salida), bytes(errores), \
        excede.is_set()


def es_transitorio_bwrap(codigo, errores):
    # Namespace agotado bajo carga (EAGAIN): bwrap
    # muere antes de exec, el programa nunca corrio
    # ni toco /work. Reintentar acotado no abre
    # frontera; cualquier otro fallo no se reintenta.
    return (codigo == 1 and errores.startswith(
        b"bwrap: Creating new namespace failed: "
        b"Resource temporarily unavailable"))


class Sandbox:
    def __init__(self, config):
        self.config = config
        self.bwrap = shutil.which("bwrap")
        self.prlimit = shutil.which("prlimit")
        exige(self.bwrap,
              "falta bubblewrap (bwrap): sin sandbox "
              "no se corre nada de la IA")
        exige(self.prlimit,
              "falta prlimit: sin limites no se corre")
        self.signos = os.path.join(
            RAIZ, "ejemplos", "signos")
        self.voidc = os.path.join(
            RAIZ, "ejemplos", "voidc-auto")
        self.ayudante = os.path.join(
            RAIZ, "politica", "aisla_ayudante.py")
        for ruta in (self.signos, self.voidc,
                     self.ayudante):
            exige(os.path.isfile(ruta), f"falta {ruta}")
        self.temporal = None
        if os.geteuid() == 0:
            # Supervisor: los originales son 0700
            # uid_servicio y dentro de bwrap el
            # proceso va sin caps (uid 0 sin
            # CAP_DAC_OVERRIDE no exec un 0700
            # ajeno). Se stagean copias con hash
            # verificado en un dir root 0700 que
            # la IA no atraviesa; solo esas copias
            # se montan en el sandbox. El arbol de
            # servicio sigue cerrado.
            self.temporal = tempfile.mkdtemp(
                prefix="void-supervisor-")
            os.chmod(self.temporal, 0o700)
            copias = {}
            for nombre, ruta, modo in (
                    ("signos", self.signos, 0o755),
                    ("voidc-auto", self.voidc, 0o755),
                    ("aisla_ayudante.py",
                     self.ayudante, 0o644)):
                destino = os.path.join(
                    self.temporal, nombre)
                shutil.copyfile(ruta, destino)
                os.chmod(destino, modo)
                exige(sha256_de(destino)
                      == sha256_de(ruta),
                      f"copia supervisor no calza: "
                      f"{nombre}")
                copias[nombre] = destino
            self.signos = copias["signos"]
            self.voidc = copias["voidc-auto"]
            self.ayudante = copias["aisla_ayudante.py"]
        self.red_namespace = self._prueba_red_ns()
        self.user_namespace = (
            os.geteuid() != 0
            and self._prueba_user_ns())

    def cierra(self):
        if self.temporal:
            shutil.rmtree(self.temporal,
                          ignore_errors=True)
            self.temporal = None

    def _prueba(self, extra):
        cmd = [self.bwrap, "--die-with-parent",
               "--new-session", "--clearenv",
               "--unshare-pid", "--unshare-ipc",
               "--unshare-uts", "--cap-drop", "ALL",
               *extra,
               "--ro-bind", self.signos, "/void/signos",
               "--dev", "/dev", "--tmpfs", "/tmp",
               "/void/signos", "/no-existe"]
        try:
            r = subprocess.run(
                cmd, capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return False
        # signos rechaza el archivo ausente; lo que
        # importa es que bwrap haya montado y exec.
        return b"bwrap:" not in r.stderr

    def _prueba_red_ns(self):
        return self._prueba(["--unshare-net"])

    def _prueba_user_ns(self):
        return self._prueba(
            ["--unshare-user", "--uid", "0",
             "--gid", "0", "--disable-userns"])

    def _comando(self, trabajo, comando, syscalls,
                 red, compilador=False):
        cfg = self.config
        limite = [
            self.prlimit,
            f"--cpu={cfg['timeout_segundos'] + 2}",
            f"--as={cfg['memoria_mb'] * 1024 * 1024}",
            "--stack=8388608",
            "--fsize=16777216", "--nofile=1024",
            "--nproc=128", "--core=0", "--",
        ]
        cmd = limite + [
            self.bwrap, "--die-with-parent",
            "--new-session", "--clearenv",
            "--unshare-pid", "--unshare-ipc",
            "--unshare-uts", "--cap-drop", "ALL",
            "--hostname", "void",
        ]
        if self.user_namespace:
            cmd += ["--unshare-user", "--uid", "0",
                    "--gid", "0", "--disable-userns"]
        elif not compilador and os.geteuid() == 0:
            # Solo pa' que el ayudante baje a nobody;
            # al cambiar uid las caps se pierden.
            cmd += ["--cap-add", "CAP_SETUID",
                    "--cap-add", "CAP_SETGID"]
        if not red and self.red_namespace:
            cmd += ["--unshare-net"]
        if compilador:
            cmd += ["--ro-bind", self.signos,
                    "/void/signos",
                    "--ro-bind", self.voidc,
                    "/void/voidc-auto"]
        else:
            # Python del ayudante: /usr en solo
            # lectura, sin arbol del operador.
            cmd += ["--ro-bind", "/usr", "/usr",
                    "--symlink", "usr/lib64", "/lib64",
                    "--symlink", "usr/lib", "/lib",
                    "--symlink", "usr/bin", "/bin",
                    "--ro-bind", self.ayudante,
                    "/void/aisla_ayudante.py"]
        cmd += ["--bind", trabajo, "/work",
                "--dev", "/dev", "--tmpfs", "/tmp",
                "--chdir", "/work"]
        # Seccomp via fd: bwrap lo instala antes de
        # exec. Pa' correr, el ayudante instala el
        # suyo tras bajar uid; aqui solo compila.
        return cmd + comando

    def _corre_bwrap(self, trabajo, comando, syscalls,
                     red, compilador=False):
        for intento in range(5):
            # Filtro seccomp en un pipe heredado,
            # recreado en cada reintento transitorio.
            r_fd, w_fd = os.pipe()
            try:
                os.write(w_fd,
                         filtro_seccomp(syscalls))
                os.close(w_fd)
                w_fd = None
                cmd = self._comando(
                    trabajo, comando, syscalls, red,
                    compilador)
                corte = len(cmd) - len(comando)
                cmd = cmd[:corte] + \
                    ["--seccomp", str(r_fd)] + \
                    cmd[corte:]
                resultado = corre_capturando(
                    cmd,
                    self.config["timeout_segundos"],
                    self.config["salida_max_bytes"],
                    pass_fds=(r_fd,))
            finally:
                os.close(r_fd)
                if w_fd is not None:
                    os.close(w_fd)
            if not es_transitorio_bwrap(
                    resultado[0], resultado[2]):
                return resultado
            time.sleep(0.2 * (intento + 1))
        return resultado

    def compila_y_corre(self, programa_texto, args,
                        capacidades,
                        presupuesto_ms=None):
        # Presupuesto declarado (FORMA 1/2, del
        # recibo de la compuerta): deadline de
        # pared de la corrida, min con el timeout
        # de config. Nunca lo alarga, asi que un
        # valor mentido solo aprieta. Compilar no
        # cuenta (cada fase sigue con su timeout:
        # L-04 queda abierto). FORMA 3 llega con
        # None y manda solo la config.
        exige(presupuesto_ms is None or
              (type(presupuesto_ms) is int and
               0 < presupuesto_ms < 1 << 31),
              "presupuesto_ms fuera de rango")
        cfg = self.config
        red = bool(capacidades & {
            "red", "red6", "red.leer", "externa",
            "externa6"})
        inicio_total=time.monotonic()
        techo_total=cfg["timeout_segundos"]
        if presupuesto_ms is not None:
            techo_total=min(techo_total,presupuesto_ms/1000)
        with tempfile.TemporaryDirectory(
                prefix="void-servicio-") as trabajo:
            os.chmod(trabajo, 0o700)
            ruta = os.path.join(trabajo, "programa")
            with open(ruta, "w", encoding="utf-8") as f:
                f.write(programa_texto)
            os.chmod(ruta, 0o600)
            for herramienta in ("/void/signos",
                                "/void/voidc-auto"):
                codigo, salida, errores, excede = \
                    self._corre_bwrap(
                        trabajo,
                        [herramienta, "/work/programa"],
                        syscalls_compilador(), False,
                        compilador=True)
                exige(codigo == 0 and not excede,
                      "sandbox: "
                      f"{herramienta} rechazo exit "
                      f"{codigo}: "
                      f"{errores.decode('utf-8', 'replace')[:200]}")
            os.chmod(ruta, 0o700)
            if os.geteuid() == 0:
                os.chown(trabajo, 65534, 65534)
                os.chown(ruta, 65534, 65534)
                os.chmod(trabajo, 0o711)
            permitidas = syscalls_para(capacidades)
            uid = 65534 if os.geteuid() == 0 else 0
            comando = [
                "/usr/bin/python3",
                "/void/aisla_ayudante.py",
                str(uid), str(uid),
                ",".join(str(n) for n in permitidas),
                "escritura" if capacidades & {"disco.escribir","archivo.escribir"} else "solo-lectura",
                # v194: familias socket de las
                # capacidades (2=IPv4, 10=IPv6);
                # vacio sin red = ninguna.
                token_familias(capacidades),
                *tokens_longitudes(capacidades),
                "--", "/work/programa", *args]
            # Sin seccomp de bwrap aqui: el ayudante
            # baja uid y luego instala el filtro del
            # programa. El sandbox de montaje ya
            # aisla el ayudante mismo.
            cmd = self._comando(
                trabajo, comando, permitidas, red)
            # La pared corre desde lanzar el
            # comando sandbox (prlimit+bwrap+
            # ayudante), no desde la primera
            # instruccion: un presupuesto de 1 ms
            # vence siempre en el servicio.
            # v184: compilar cuenta; FORMA 3 sin
            # declarado usa techo config/politica.
            for intento in range(5):
                timeout_corrida = techo_total-(
                    time.monotonic()-inicio_total)
                exige(timeout_corrida>0,
                      "presupuesto total excedido "
                      "compilando")
                codigo, salida, errores, excede = \
                    corre_capturando(
                        cmd, timeout_corrida,
                        cfg["salida_max_bytes"])
                if not es_transitorio_bwrap(
                        codigo, errores):
                    break
                time.sleep(0.2 * (intento + 1))
            return {
                "exit_programa": codigo,
                "presupuesto_ms": presupuesto_ms,
                "timeout_presupuesto": bool(
                    codigo is None and
                    presupuesto_ms is not None and
                    presupuesto_ms / 1000
                    < cfg["timeout_segundos"]),
                "salida_programa": salida.decode(
                    "utf-8", "replace"),
                "stderr_programa": errores.decode(
                    "utf-8", "replace"),
                "salida_excedio": excede,
                "sandbox": {
                    "bubblewrap": True,
                    "montaje_solo_work_y_compilador": True,
                    "arbol_operador_visible": False,
                    "privadas_visibles": False,
                    "red_namespace": bool(
                        not red and self.red_namespace),
                    "red_compartida": red,
                    "seccomp_allowlist": len(permitidas),
                    "familias_socket": familias_para(capacidades),
                    "longitudes_sockaddr": {
                        "bind": longitudes_para(capacidades)[0],
                        "connect": longitudes_para(capacidades)[1]},
                    "seccomp_argumentos_open": not bool(capacidades & {"disco.escribir","archivo.escribir"}),
                    "landlock_solo_lectura": not bool(capacidades & {"disco.escribir","archivo.escribir"}),
                    "landlock_confinado_work": True,
                    "uid_sandbox": uid,
                    "user_namespace": self.user_namespace,
                    "elf_exportado": False,
                },
            }


def filtro_seccomp(permitidas,capacidades=None):
    import importlib.util as _ilu
    _s=_ilu.spec_from_file_location("void_seccomp",os.path.join(os.path.dirname(os.path.abspath(__file__)),"seccomp.py"))
    _m=_ilu.module_from_spec(_s);_s.loader.exec_module(_m)
    return _m.filtro_seccomp(permitidas,capacidades)

def manda_mensaje(sock, datos):
    cuerpo = json.dumps(
        datos, ensure_ascii=False).encode("utf-8")
    sock.sendall(struct.pack(">I", len(cuerpo))
                 + cuerpo)


def recibe_mensaje(sock, maximo=MAX_SOLICITUD):
    cabecera = b""
    while len(cabecera) < 4:
        bloque = sock.recv(4 - len(cabecera))
        if not bloque:
            return None
        cabecera += bloque
    largo = struct.unpack(">I", cabecera)[0]
    exige(largo <= maximo, "mensaje enorme")
    datos = bytearray()
    while len(datos) < largo:
        bloque = sock.recv(min(65536, largo - len(datos)))
        if not bloque:
            return None
        datos.extend(bloque)
    return json.loads(bytes(datos).decode("utf-8"))


class Servicio:
    # Corre como uid_servicio: atiende cliente y
    # politica. Compilar/correr va al supervisor
    # root por socketpair (modo supervisor) o al
    # sandbox local con user namespace (directo).
    def __init__(self, config, modo, canal=None,
                 sandbox=None):
        self.config = config
        self.modo = modo
        self.canal = canal
        self.sandbox = sandbox
        self.candado = threading.Semaphore(4)
        self.candado_canal = threading.Lock()

    def uid_supervisor(self):
        if self.modo == "supervisor":
            return 0
        return self.config["uid_servicio"]

    def compila_y_corre(self, programa, args,
                        capacidades,
                        presupuesto_ms=None):
        if self.modo == "directo":
            return self.sandbox.compila_y_corre(
                programa, args, capacidades,
                presupuesto_ms)
        solicitud = {
            "programa": programa,
            "args": args,
            "capacidades": sorted(capacidades),
            "presupuesto_ms": presupuesto_ms,
        }
        with self.candado_canal:
            manda_mensaje(self.canal, solicitud)
            respuesta = recibe_mensaje(
                self.canal, maximo=4 * 1024 * 1024)
        exige(isinstance(respuesta, dict),
              "supervisor cerro sin responder")
        if respuesta.get("error_supervisor"):
            raise Falla(respuesta["error_supervisor"])
        return respuesta

    def atiende(self, solicitud, uid_cliente):
        cfg = self.config
        base = {
            "version": VERSION_SERVICIO,
            "uid_cliente": uid_cliente,
            "uid_servicio": cfg["uid_servicio"],
            "uid_supervisor": self.uid_supervisor(),
            "mismo_uid": uid_cliente
            == cfg["uid_servicio"],
            "modo": self.modo,
            "decision": "error",
            "motivos": [],
        }
        agente = cfg["agentes_por_uid"].get(uid_cliente)
        if agente is None:
            base["motivos"] = [
                f"uid {uid_cliente} no mapeado a un "
                "agente: el servicio no acepta "
                "identidad declarada por el cliente"]
            return 9, base
        base["agente"] = agente
        if not isinstance(solicitud, dict) or set(
                solicitud) != {"version", "accion",
                               "programa", "args"}:
            base["motivos"] = [
                "solicitud con campos no exactos "
                "{version, accion, programa, args}: "
                "politica/agente/publica no se "
                "nombran desde el cliente"]
            return 9, base
        if solicitud["version"] != 1:
            base["motivos"] = ["version de solicitud != 1"]
            return 9, base
        accion = solicitud["accion"]
        if accion not in ("revisa", "corre"):
            base["motivos"] = [
                "accion no existe: no hay compila, "
                "el ELF nunca sale del servicio"]
            return 9, base
        programa = solicitud["programa"]
        args = solicitud["args"]
        if not isinstance(programa, str) or len(
                programa.encode("utf-8")) > \
                cfg["max_programa_bytes"]:
            base["motivos"] = ["programa enorme o no texto"]
            return 9, base
        if not isinstance(args, list) or len(args) > 16 \
                or any(not isinstance(a, str)
                       or len(a) > 256 or "\0" in a
                       for a in args):
            base["motivos"] = ["args malos"]
            return 9, base
        modulo = carga_compuerta()
        with tempfile.TemporaryDirectory(
                prefix="void-revisa-") as td:
            ruta = os.path.join(td, "programa.signos")
            with open(ruta, "w", encoding="utf-8") as f:
                f.write(programa)
            recibo = modulo.revisa(
                ruta, cfg["politica"], agente,
                cfg["publica"],
                cfg.get("publica_grafo"))
        base.update(recibo)
        # El recibo de la compuerta no pisa la
        # identidad del servicio.
        base["version"] = VERSION_SERVICIO
        base["uid_servicio"] = cfg["uid_servicio"]
        base["uid_supervisor"] = self.uid_supervisor()
        base["mismo_uid"] = \
            uid_cliente == cfg["uid_servicio"]
        base["modo"] = self.modo
        codigo = modulo.codigo_de(recibo)
        if accion == "revisa" or codigo != 0:
            return codigo, base
        capacidades = set(
            recibo.get("capacidades_pedidas", []))
        t0 = time.time()
        try:
            corrida = self.compila_y_corre(
                programa, args, capacidades,
                recibo.get("presupuesto_ms"))
        except (Falla, OSError, ValueError) as exc:
            base["decision"] = "error"
            base["motivos"] = [str(exc)]
            return 9, base
        base.update(corrida)
        base["ms"] = round((time.time() - t0) * 1000, 2)
        if corrida["exit_programa"] is None:
            base["motivos"] = [
                "presupuesto_ms excedido: grupo "
                "terminado"
                if corrida.get("timeout_presupuesto")
                else "timeout del programa"]
            return 9, base
        if corrida.get("salida_excedio"):
            # Exceso = codigo 9 siempre: el exit
            # real puede ser -9 (nuestro SIGKILL)
            # o 0 si salio antes de que el lector
            # matara (carrera); queda en el recibo.
            base["motivos"] = [
                "salida excedio salida_max_bytes: "
                "grupo terminado"]
            return 9, base
        return corrida["exit_programa"], base


class Manejador(socketserver.BaseRequestHandler):
    def handle(self):
        servicio = self.server.servicio
        if not servicio.candado.acquire(timeout=5):
            self._responde(9, {
                "version": VERSION_SERVICIO,
                "decision": "error",
                "motivos": ["servicio ocupado"]})
            return
        try:
            self.request.settimeout(
                servicio.config["timeout_segundos"] + 10)
            cred = self.request.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED,
                struct.calcsize("iII"))
            _pid, uid, _gid = struct.unpack("iII", cred)
            cabecera = self._lee_exactos(4)
            if cabecera is None:
                return
            largo = struct.unpack(">I", cabecera)[0]
            if largo > MAX_SOLICITUD:
                self._responde(9, {
                    "version": VERSION_SERVICIO,
                    "decision": "error",
                    "motivos": ["solicitud enorme"]})
                return
            cuerpo = self._lee_exactos(largo)
            if cuerpo is None:
                return
            try:
                solicitud = json.loads(
                    cuerpo.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._responde(9, {
                    "version": VERSION_SERVICIO,
                    "decision": "error",
                    "motivos": ["solicitud no es JSON"]})
                return
            codigo, recibo = servicio.atiende(
                solicitud, uid)
            self._responde(codigo, recibo)
        finally:
            servicio.candado.release()

    def _lee_exactos(self, n):
        datos = bytearray()
        while len(datos) < n:
            bloque = self.request.recv(n - len(datos))
            if not bloque:
                return None
            datos.extend(bloque)
        return bytes(datos)

    def _responde(self, codigo, recibo):
        recibo = dict(recibo)
        recibo["codigo"] = codigo
        cuerpo = json.dumps(
            recibo, ensure_ascii=False).encode("utf-8")
        self.request.sendall(
            struct.pack(">I", len(cuerpo)) + cuerpo)


class Servidor(socketserver.ThreadingMixIn,
               socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False


def crea_socket(config):
    ruta_socket = config["socket"]
    if os.path.lexists(ruta_socket):
        raise Falla(f"socket ya existe: {ruta_socket}")
    servidor = Servidor(ruta_socket, Manejador)
    try:
        os.chmod(ruta_socket, 0o660)
        try:
            os.chown(ruta_socket,
                     config["uid_servicio"],
                     config["gid_ia"])
        except PermissionError:
            # Modo directo: el dir 2710 setgid ya
            # dejo el socket grupo gid_ia; se exige
            # abajo dueno/grupo/modo exactos.
            pass
        exige_dueno_modo(
            ruta_socket, config["uid_servicio"],
            0o660, "socket", gid=config["gid_ia"],
            zocalo=True)
    except BaseException:
        servidor.server_close()
        if os.path.lexists(ruta_socket):
            os.unlink(ruta_socket)
        raise
    return servidor


def baja_a_servicio(config):
    # Hijo del supervisor: de root a uid_servicio
    # sin grupos extra y sin privilegios nuevos.
    # PDEATHSIG: si el supervisor muere, el hijo
    # no queda huerfano escuchando.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0):
        raise Falla("prctl PDEATHSIG fallo")
    os.setgroups([])
    os.setgid(config["gid_servicio"])
    os.setuid(config["uid_servicio"])
    exige(os.geteuid() == config["uid_servicio"]
          and os.getegid() == config["gid_servicio"]
          and os.getgroups() == [],
          "no se pudo bajar a uid_servicio")
    if libc.prctl(38, 1, 0, 0, 0):
        raise Falla("prctl no_new_privs fallo")
    os.umask(0o077)
    os.environ.clear()


def corre_supervisor(config, sandbox, canal,
                     pid_hijo, ruta_socket):
    # Padre root minimo: solo solicitudes fijas
    # del hijo ya autorizado por la compuerta.
    # No lee politica, cliente ni privadas; los
    # limites salen de la config validada y el
    # seccomp de las capacidades nombradas.
    def al_terminar(_sig, _marco):
        try:
            os.kill(pid_hijo, signal.SIGTERM)
        except ProcessLookupError:
            pass
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, al_terminar)
    signal.signal(signal.SIGINT, al_terminar)
    try:
        while True:
            solicitud = recibe_mensaje(canal)
            if solicitud is None:
                raise Falla(
                    "hijo uid_servicio cerro el canal")
            try:
                exige(isinstance(solicitud, dict)
                      and set(solicitud) == {
                          "programa", "args",
                          "capacidades",
                          "presupuesto_ms"},
                      "solicitud al supervisor con "
                      "campos no exactos")
                programa = solicitud["programa"]
                args = solicitud["args"]
                capacidades = solicitud["capacidades"]
                presupuesto_ms = \
                    solicitud["presupuesto_ms"]
                # Solo aprieta (min con config en
                # el sandbox): mentirlo no alarga.
                exige(presupuesto_ms is None or
                      (type(presupuesto_ms) is int
                       and 0 < presupuesto_ms
                       < 1 << 31),
                      "presupuesto_ms fuera de rango")
                exige(isinstance(programa, str)
                      and len(programa.encode("utf-8"))
                      <= config["max_programa_bytes"],
                      "programa enorme o no texto")
                exige(isinstance(args, list)
                      and len(args) <= 16
                      and all(isinstance(a, str)
                              and len(a) <= 256
                              and "\0" not in a
                              for a in args),
                      "args malos")
                exige(isinstance(capacidades, list)
                      and set(capacidades)
                      <= CAPACIDADES,
                      "capacidades fuera de la lista "
                      "cerrada")
                respuesta = sandbox.compila_y_corre(
                    programa, args, set(capacidades),
                    presupuesto_ms)
            except (Falla, OSError, ValueError) as exc:
                respuesta = {
                    "error_supervisor": str(exc)}
            manda_mensaje(canal, respuesta)
    finally:
        try:
            os.kill(pid_hijo, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(pid_hijo, 0)
        except ChildProcessError:
            pass
        sandbox.cierra()
        if os.path.lexists(ruta_socket):
            os.unlink(ruta_socket)


def exige_arch(raiz=None, machine=None):
    # v194 generico (antes x86_64-only v188/
    # v189): el host manda y el toolchain
    # staged debe calzarlo. Bundle ARM64 en
    # host x86_64 (o al reves, o mezclado) se
    # veta al arrancar con el e_machine real
    # de cada pieza, no a mitad de solicitud.
    # Puerta en sirve() tambien si se importa,
    # no solo en main(); el cliente solo habla
    # socket y no se bloquea.
    host = normaliza_arch_host(machine)
    esperado = E_MACHINE_ARCH[host]
    base = RAIZ if raiz is None else raiz
    for nombre in ("signos", "voidc-auto"):
        ruta = os.path.join(base, "ejemplos", nombre)
        try:
            with open(ruta, "rb") as f:
                cab = f.read()
        except OSError as e:
            raise Falla(f"toolchain {nombre} ilegible: {e}")
        if len(cab) < 20 or cab[:4] != b"\x7fELF" \
                or cab[4] != 2 or cab[5] != 1:
            raise Falla(
                f"toolchain {nombre} no es ELF64 "
                f"little-endian pa' host {host} "
                f"(e_machine {esperado} esperado)")
        hallado = struct.unpack("<H", cab[18:20])[0]
        error = error_elf_estricto(cab, esperado)
        if error and hallado == esperado:
            raise Falla(
                f"toolchain {nombre} ELF no "
                f"estricto pa' {host}: {error}")
        if hallado != esperado:
            otra = next(
                (a for a, e in E_MACHINE_ARCH.items()
                 if e == hallado), "desconocida")
            raise Falla(
                f"toolchain {nombre} e_machine "
                f"{hallado} ({otra}) no calza host "
                f"{host} (e_machine {esperado}): "
                "bundle de otra arch no corre "
                f"aqui; redespliega con --arch {host}")
    return host


def exige_arch_x86():
    # Alias legacy v189: hoy exige la arch del
    # host, sea x86_64 o aarch64.
    return exige_arch()


def sirve(ruta_config):
    exige_arch()
    os.umask(0o077)
    config = lee_config(ruta_config)
    euid = os.geteuid()
    if euid == 0:
        modo = "supervisor"
    elif euid == config["uid_servicio"]:
        modo = "directo"
    else:
        raise Falla(
            f"euid {euid} no esperado: el servicio "
            "arranca root solo como supervisor o ya "
            f"como uid_servicio "
            f"{config['uid_servicio']}")
    if modo == "directo":
        verifica_politica(config)
        sandbox = Sandbox(config)
        exige(sandbox.user_namespace,
              "modo directo sin user namespace de "
              "bwrap en este entorno: fail-closed, "
              "usa el supervisor root minimo o un "
              "entorno con userns pa' uid no-root")
        servidor = crea_socket(config)
        servidor.servicio = Servicio(
            config, modo, sandbox=sandbox)
        print(json.dumps({
            "ok": True,
            "escuchando": config["socket"],
            "agente": config["agente"],
            "uid_servicio": config["uid_servicio"],
            "uid_supervisor":
                config["uid_servicio"],
            "mismo_uid": False,
            "modo": modo,
            "red_namespace": sandbox.red_namespace,
            "user_namespace": sandbox.user_namespace,
        }, ensure_ascii=False), flush=True)
        try:
            servidor.serve_forever(poll_interval=0.2)
        finally:
            servidor.server_close()
            if os.path.lexists(config["socket"]):
                os.unlink(config["socket"])
        return 0
    # Supervisor: sandbox probado antes de crear
    # el socket; sin bwrap/prlimit no se escucha.
    sandbox = Sandbox(config)
    servidor = crea_socket(config)
    canal_padre, canal_hijo = socket.socketpair()
    listo_r, listo_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        # Hijo: baja a uid_servicio y atiende
        # cliente/politica. Nunca vuelve de aqui.
        try:
            canal_padre.close()
            os.close(listo_r)
            baja_a_servicio(config)
            verifica_politica(config)
            servidor.servicio = Servicio(
                config, modo, canal=canal_hijo)
            os.write(listo_w, b"1")
            os.close(listo_w)
            servidor.serve_forever(poll_interval=0.2)
            os._exit(0)
        except BaseException as exc:
            try:
                os.write(2, (json.dumps({
                    "ok": False,
                    "error": f"hijo servicio: {exc}",
                }, ensure_ascii=False) + "\n").encode())
            except OSError:
                pass
            os._exit(9)
    canal_hijo.close()
    os.close(listo_w)
    servidor.socket.close()
    listo = os.read(listo_r, 1)
    os.close(listo_r)
    if listo != b"1":
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        if os.path.lexists(config["socket"]):
            os.unlink(config["socket"])
        raise Falla(
            "hijo uid_servicio no arranco; ver "
            "stderr")
    print(json.dumps({
        "ok": True,
        "escuchando": config["socket"],
        "agente": config["agente"],
        "uid_servicio": config["uid_servicio"],
        "uid_supervisor": 0,
        "mismo_uid": False,
        "modo": modo,
        "red_namespace": sandbox.red_namespace,
        "user_namespace": sandbox.user_namespace,
    }, ensure_ascii=False), flush=True)
    corre_supervisor(config, sandbox, canal_padre,
                     pid, config["socket"])
    return 0


def cliente(ruta_socket, accion, ruta_programa, args):
    programa = open(ruta_programa, encoding="utf-8").read()
    solicitud = {"version": 1, "accion": accion,
                 "programa": programa, "args": args}
    cuerpo = json.dumps(
        solicitud, ensure_ascii=False).encode("utf-8")
    with socket.socket(socket.AF_UNIX,
                       socket.SOCK_STREAM) as s:
        s.settimeout(320)
        s.connect(ruta_socket)
        s.sendall(struct.pack(">I", len(cuerpo)) + cuerpo)
        cabecera = b""
        while len(cabecera) < 4:
            bloque = s.recv(4 - len(cabecera))
            if not bloque:
                raise Falla("servicio cerro sin responder")
            cabecera += bloque
        largo = struct.unpack(">I", cabecera)[0]
        datos = bytearray()
        while len(datos) < largo:
            bloque = s.recv(min(65536, largo - len(datos)))
            if not bloque:
                raise Falla("respuesta cortada")
            datos.extend(bloque)
    recibo = json.loads(bytes(datos).decode("utf-8"))
    print(json.dumps(recibo, ensure_ascii=False,
                     indent=2))
    return int(recibo.get("codigo", 9))


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="servicio aislado void pa' IA")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser(
        "servidor",
        help="operador: arranca el despliegue "
             "endurecido (root supervisor o "
             "uid_servicio directo)")
    p.add_argument("--config", required=True)
    p = sub.add_parser(
        "cliente", help="IA: revisa/corre por el socket")
    p.add_argument("accion", choices=("revisa", "corre"))
    p.add_argument("programa")
    p.add_argument("resto", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)
    try:
        # v194: sirve() exige que el toolchain
        # staged calce la arch del host
        # (62 x86_64 / 183 aarch64) y falla al
        # arrancar si no, no a mitad de una
        # solicitud.
        if args.cmd == "servidor":
            return sirve(args.config)
        resto = list(args.resto)
        if "--socket" not in resto:
            raise Falla("cliente: falta --socket RUTA")
        i = resto.index("--socket")
        if i + 1 >= len(resto):
            raise Falla("cliente: --socket sin ruta")
        ruta_socket = resto[i + 1]
        resto = resto[:i] + resto[i + 2:]
        if resto and resto[0] == "--":
            resto = resto[1:]
        return cliente(ruta_socket, args.accion,
                       args.programa, resto)
    except (Falla, OSError, ValueError) as exc:
        print(json.dumps(
            {"ok": False, "error": str(exc)},
            ensure_ascii=False))
        return 9


if __name__ == "__main__":
    sys.exit(main())
