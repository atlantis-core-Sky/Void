#!/usr/bin/env python3
# void v196 carril red: procedencia fd por
# rangos (FD_RANGOS) con co-otorgamiento
# RED+EXTERNA+ARCHIVO+TIEMPO, revocacion
# EXTERNA en medio de la corrida, DNS
# rebinding/TTL y ARM64 emitido. Sin
# caracteristicas nuevas, sin tocar copia
# auditor ni claves. Compila con la semilla
# src/voidc.py en temporal (no el ELF del
# arbol); grafos DNS desde hace_dns
# construye()/construye_aaaa(). Solo
# loopback y tmp. Sin emojis.
#
# Rangos: archivo_leer 64-191, escribir
# 192-319, red_escucha 320-351, red_conexion
# 352-607, red6_escucha 608-639, red6_conexion
# 640-767, externa 768-799, externa6 800-831,
# tiempo 832-863, epoll 864-895. Consumidor
# fuera de rango: -9 sin syscall. Poll con
# pollfd externa/archivo: -9; epoll ctl
# objetivo externa/archivo: -9.
import hashlib, ipaddress, os, shutil, socket
import struct, subprocess, sys, tempfile
import threading, time
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
for sub in ("src", "eco", "politica"):
    sys.path.insert(0, os.path.join(RAIZ, sub))
from hace_todo import P
import hace_dns, hace_voidc_arm, seccomp, voidc

TMP = tempfile.mkdtemp(prefix="void-v196-red-")
ID_EXTERNA = 196
CADUCIDAD = 4102444800


def firmado(x):
    x = int(x)
    return x - (1 << 64) if x >= (1 << 63) else x


def compila_semilla(prog, nombre):
    # prog: P (o Q de hace_dns) con .signos().
    ruta = os.path.join(TMP, nombre + ".signos")
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    destino = os.path.join(TMP, nombre)
    r = subprocess.run(
        [sys.executable, "-B",
         os.path.join(RAIZ, "src", "voidc.py"),
         ruta, "-o", destino],
        capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, (nombre, r.stdout,
                               r.stderr)
    os.chmod(destino, 0o755)
    return destino


def corre(elf, cwd):
    r = subprocess.run([elf], cwd=cwd,
                       capture_output=True, text=True,
                       timeout=20)
    return r.returncode, [firmado(x)
                          for x in r.stdout.split()]


def chequea_specs(nombres, specs, nums, contexto):
    assert len(nums) == len(specs), (
        contexto, len(nums), len(specs), nums)
    for nombre, spec, valor in zip(nombres, specs,
                                   nums):
        if isinstance(spec, tuple) and \
                spec[0] == "rango":
            assert spec[1] <= valor <= spec[2], (
                contexto, nombre, valor, spec)
        elif isinstance(spec, tuple) and \
                spec[0] == "min":
            assert valor >= spec[1], (
                contexto, nombre, valor, spec)
        else:
            assert valor == spec, (
                contexto, nombre, valor, spec)


class Servidor:
    # Listener loopback de un solo cliente:
    # guarda todo lo recibido hasta EOF.
    def __init__(self):
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET,
                            socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.srv.settimeout(0.5)
        self.puerto = self.srv.getsockname()[1]
        self.datos = None
        self.error = None
        self.parar = False
        self.hilo = threading.Thread(
            target=self._atiende, daemon=True)

    def _atiende(self):
        try:
            while not self.parar:
                try:
                    c, _ = self.srv.accept()
                    break
                except socket.timeout:
                    continue
            else:
                return
            c.settimeout(10)
            trozos = []
            while True:
                b = c.recv(4096)
                if not b:
                    break
                trozos.append(b)
            self.datos = b"".join(trozos)
            c.close()
        except OSError as e:
            self.error = str(e)

    def arranca(self):
        self.hilo.start()
        return self

    def cierra(self):
        self.parar = True
        self.hilo.join(timeout=5)
        self.srv.close()


# ---------- programa FD co-otorgado ----------
# Slots u64 en arena.
(S_EXT, S_ARCH_E, S_ARCH_L, S_ESCUCHA, S_CONN,
 S_ACEPTA, S_TIEMPO, S_EPOLL, S_PUERTO,
 S_REVOCA) = (i * 8 for i in range(10))
RECIBO = 512
RUTA_SALIDA = 1024
RUTA_REVOCA = 1088
PAY = 1280
BUF = 2048
POLLFD = 3072


class Autor:
    # Envuelve P: cada resultado se imprime
    # (PRINT u64) y se anota su spec/nombre
    # en el mismo orden pa' asertar en Python.
    def __init__(self, puerto_externa):
        self.p = P()
        self.specs = []
        self.nombres = []
        self.payloads = {}
        p = self.p
        p.llave_red()
        p.llave_tiempo()
        p.llave_archivo_leer()
        p.llave_archivo_escribir()
        p.llave_externa("127.0.0.1", puerto_externa,
                        CADUCIDAD, ID_EXTERNA)
        p.arena(8192)

    def texto(self, off, datos):
        if isinstance(datos, str):
            datos = datos.encode()
        datos = datos + b"\0"
        for i in range(0, len(datos), 8):
            trozo = datos[i:i + 8]
            valor = int.from_bytes(
                trozo.ljust(8, b"\0"), "little")
            self.p.const(2, valor).const(6, 0)
            self.p.storex(2, 0, 6, 1, off + i)
        return self

    def payload(self, datos):
        if datos not in self.payloads:
            off = PAY + 64 * len(self.payloads)
            self.payloads[datos] = off
            self.texto(off, datos)
        return self.payloads[datos]

    def guarda(self, slot):
        self.p.const(6, 0)
        self.p.storex(1, 0, 6, 1, slot)
        return self

    def carga(self, reg, slot):
        self.p.const(6, 0)
        self.p.loadx(reg, 0, 6, 1, slot)
        return self

    def ptr(self, reg, off):
        self.p.mov(reg, 0).const(7, off)
        self.p.n("ADD", reg, 7)
        return self

    def reg(self, spec, nombre, slot=None):
        if slot is not None:
            self.guarda(slot)
        self.p.n("PRINT", 1)
        self.specs.append(spec)
        self.nombres.append(nombre)
        return self

    def fd_en_r2(self, fd):
        # fd: ("slot", off) o ("const", valor)
        if fd[0] == "slot":
            self.carga(2, fd[1])
        else:
            self.p.const(2, fd[1])
        return self

    def escribe(self, familia, fd, datos, spec,
                nombre):
        off = self.payload(datos)
        self.fd_en_r2(fd)
        self.ptr(3, off)
        self.p.const(4, len(datos.encode()))
        getattr(self.p, familia + "_escribe")(
            1, 2, 3, 4)
        return self.reg(spec, nombre)

    def lee(self, familia, fd, largo, spec, nombre):
        self.fd_en_r2(fd)
        self.ptr(3, BUF)
        self.p.const(4, largo)
        getattr(self.p, familia + "_lee")(1, 2, 3, 4)
        return self.reg(spec, nombre)

    def byte_buf(self, spec, nombre):
        self.p.const(6, 0)
        self.p.loadx(1, 0, 6, 1, BUF, byte=True)
        return self.reg(spec, nombre)

    def cierra(self, familia, fd, spec, nombre):
        self.fd_en_r2(fd)
        getattr(self.p, familia + "_cierra")(1, 2)
        return self.reg(spec, nombre)


def construye_fd(puerto_externa):
    a = Autor(puerto_externa)
    p = a.p
    a.texto(RUTA_SALIDA, "salida-v196.txt")
    # externa conecta: fd en su rango.
    a.ptr(2, RECIBO)
    p.externa_conecta(1, 2)
    a.reg(("rango", 768, 799), "externa fd",
          slot=S_EXT)
    # archivo abre_escribir: rango escribir.
    a.ptr(2, RUTA_SALIDA)
    p.archivo_abre_escribir(1, 2)
    a.reg(("rango", 192, 319), "archivo escribir fd",
          slot=S_ARCH_E)
    # Cruzados sobre el fd externa: -9 y el
    # servidor no recibe esos payloads.
    a.escribe("archivo", ("slot", S_EXT),
              "CRUZADO-ARCHIVO\n", -9,
              "archivo_escribe fd externa")
    a.escribe("red", ("slot", S_EXT),
              "CRUZADO-RED\n", -9,
              "red_escribe fd externa")
    a.lee("red", ("slot", S_EXT), 4, -9,
          "red_lee fd externa")
    a.lee("archivo", ("slot", S_EXT), 4, -9,
          "archivo_lee fd externa")
    # Propios: externa y archivo escriben.
    a.escribe("externa", ("slot", S_EXT),
              "EXTERNA-OK\n", 11,
              "externa_escribe propia")
    a.escribe("archivo", ("slot", S_ARCH_E),
              "ARCHIVO-OK\n", 11,
              "archivo_escribe propia")
    # archivo_lee sobre fd-escribir: -9 (rango
    # leer es otro). Abre leer: 64-191, lee ok,
    # y escribir sobre fd-leer tambien -9.
    a.lee("archivo", ("slot", S_ARCH_E), 4, -9,
          "archivo_lee fd-escribir")
    a.ptr(2, RUTA_SALIDA)
    p.archivo_abre_leer(1, 2)
    a.reg(("rango", 64, 191), "archivo leer fd",
          slot=S_ARCH_L)
    a.lee("archivo", ("slot", S_ARCH_L), 16, 11,
          "archivo_lee propia")
    a.byte_buf(ord("A"), "archivo primer byte")
    a.escribe("archivo", ("slot", S_ARCH_L),
              "NO\n", -9, "archivo_escribe fd-leer")
    # RED: escucha efimero, conecta, acepta.
    p.const(2, 0)
    p.red_escucha(1, 2)
    a.reg(("rango", 320, 351), "red escucha fd",
          slot=S_ESCUCHA)
    a.carga(2, S_ESCUCHA)
    p.red_puerto(1, 2)
    a.reg(("rango", 1, 65535), "red puerto",
          slot=S_PUERTO)
    a.carga(2, S_PUERTO)
    p.red_conecta(1, 2)
    a.reg(("rango", 352, 607), "red conexion fd",
          slot=S_CONN)
    a.carga(2, S_ESCUCHA)
    p.red_acepta(1, 2)
    a.reg(("rango", 352, 607), "red acepta fd",
          slot=S_ACEPTA)
    # Lee/escribe propio en ambos sentidos.
    a.escribe("red", ("slot", S_CONN), "RED-OK",
              6, "red_escribe conexion")
    a.lee("red", ("slot", S_ACEPTA), 16, 6,
          "red_lee acepta")
    a.byte_buf(ord("R"), "red primer byte")
    a.escribe("red", ("slot", S_ACEPTA), "ECO",
              3, "red_escribe acepta")
    a.lee("red", ("slot", S_CONN), 16, 3,
          "red_lee conexion")
    a.byte_buf(ord("E"), "red eco byte")
    # Cruzados red/archivo/externa entre si.
    a.escribe("archivo", ("slot", S_CONN),
              "CRUZADO2\n", -9,
              "archivo_escribe fd conexion")
    a.escribe("externa", ("slot", S_CONN),
              "CRUZADO3\n", -9,
              "externa_escribe fd conexion")
    a.escribe("externa", ("slot", S_ARCH_E),
              "CRUZADO4\n", -9,
              "externa_escribe fd archivo")
    a.escribe("red", ("slot", S_ARCH_E),
              "CRUZADO5\n", -9,
              "red_escribe fd archivo")
    # TIEMPO: crea/arma propio, cruzado -9.
    p.tiempo_crea(1)
    a.reg(("rango", 832, 863), "tiempo fd",
          slot=S_TIEMPO)
    a.carga(2, S_TIEMPO)
    p.const(3, 60000)
    p.tiempo_arma(1, 2, 3)
    a.reg(0, "tiempo_arma propia")
    a.carga(2, S_TIEMPO)
    p.tiempo_lee(1, 2)
    a.reg(-11, "tiempo_lee sin vencer")
    a.carga(2, S_EXT)
    p.const(3, 10)
    p.tiempo_arma(1, 2, 3)
    a.reg(-9, "tiempo_arma fd externa")
    a.carga(2, S_CONN)
    p.tiempo_lee(1, 2)
    a.reg(-9, "tiempo_lee fd conexion")
    # EPOLL: crea, agrega conexion/tiempo ok,
    # externa/archivo -9, epfd ajeno -9.
    p.epoll_crea(1)
    a.reg(("rango", 864, 895), "epoll fd",
          slot=S_EPOLL)
    for slot_fd, spec, nombre in (
            (S_CONN, 0, "epoll agrega conexion"),
            (S_TIEMPO, 0, "epoll agrega tiempo"),
            (S_EXT, -9, "epoll agrega externa"),
            (S_ARCH_E, -9, "epoll agrega archivo")):
        a.carga(2, S_EPOLL)
        a.carga(3, slot_fd)
        p.const(4, 1 | (777 << 32))
        p.epoll_agrega(1, 2, 3, 4)
        a.reg(spec, nombre)
    a.carga(2, S_EXT)
    a.carga(3, S_CONN)
    p.const(4, 1)
    p.epoll_agrega(1, 2, 3, 4)
    a.reg(-9, "epoll epfd externa")
    # POLL: pollfd externa/archivo -9 sin
    # esperar, conexion POLLOUT lista, escucha
    # sin pendientes 0, nfds>1024 -22.
    def poll(fd, eventos, nfds, spec, nombre):
        if fd[0] == "slot":
            a.carga(2, fd[1])
        else:
            p.const(2, fd[1])
        p.const(3, eventos << 32)
        p.n("ADD", 2, 3)
        p.const(6, 0)
        p.storex(2, 0, 6, 1, POLLFD)
        a.ptr(2, POLLFD)
        p.const(3, nfds)
        p.const(4, 0)
        p.red_espera(1, 2, 3, 4)
        a.reg(spec, nombre)
    poll(("slot", S_EXT), 1, 1, -9,
         "poll pollfd externa")
    poll(("slot", S_ARCH_E), 1, 1, -9,
         "poll pollfd archivo")
    poll(("slot", S_CONN), 4, 1, 1,
         "poll conexion POLLOUT")
    poll(("slot", S_ESCUCHA), 1, 1, 0,
         "poll escucha sin pendientes")
    poll(("slot", S_CONN), 4, 1025, -22,
         "poll nfds 1025")
    # fd adivinado via archivo/red: siempre -9,
    # incluido stdio 0/1/2 y bordes de rango.
    for adivinado in (0, 1, 2, 63, 896, -1):
        a.escribe("archivo", ("const", adivinado),
                  "X", -9,
                  f"archivo_escribe fd {adivinado}")
        a.escribe("red", ("const", adivinado),
                  "X", -9,
                  f"red_escribe fd {adivinado}")
    # Cierres cruzados: -9, nadie cierra ajeno.
    a.cierra("archivo", ("slot", S_EXT), -9,
             "archivo_cierra externa")
    a.cierra("red", ("slot", S_EXT), -9,
             "red_cierra externa")
    a.cierra("externa", ("slot", S_ARCH_E), -9,
             "externa_cierra archivo")
    a.cierra("externa", ("slot", S_CONN), -9,
             "externa_cierra conexion")
    a.cierra("tiempo", ("slot", S_CONN), -9,
             "tiempo_cierra conexion")
    a.cierra("archivo", ("slot", S_TIEMPO), -9,
             "archivo_cierra tiempo")
    a.cierra("red", ("slot", S_ARCH_E), -9,
             "red_cierra archivo")
    a.cierra("tiempo", ("slot", S_EPOLL), -9,
             "tiempo_cierra epoll")
    # Cierres propios: 0 (epoll cierra via red).
    a.cierra("externa", ("slot", S_EXT), 0,
             "externa_cierra propia")
    a.cierra("archivo", ("slot", S_ARCH_E), 0,
             "archivo_cierra escribir")
    a.cierra("archivo", ("slot", S_ARCH_L), 0,
             "archivo_cierra leer")
    a.cierra("red", ("slot", S_CONN), 0,
             "red_cierra conexion")
    a.cierra("red", ("slot", S_ACEPTA), 0,
             "red_cierra acepta")
    a.cierra("red", ("slot", S_ESCUCHA), 0,
             "red_cierra escucha")
    a.cierra("tiempo", ("slot", S_TIEMPO), 0,
             "tiempo_cierra propia")
    a.cierra("red", ("slot", S_EPOLL), 0,
             "red_cierra epoll")
    p.salir()
    return a


def seccion_fd():
    work = os.path.join(TMP, "fd")
    os.makedirs(work)
    with open(os.path.join(work,
                           "void-externa.revoca"),
              "w") as f:
        f.write("")
    srv = Servidor().arranca()
    try:
        autor = construye_fd(srv.puerto)
        elf = compila_semilla(autor.p, "fd-v196")
        rc, nums = corre(elf, work)
    finally:
        srv.cierra()
    assert rc == 0, (rc, nums)
    chequea_specs(autor.nombres, autor.specs,
                  nums, "fd")
    assert srv.error is None, srv.error
    assert srv.datos == b"EXTERNA-OK\n", srv.datos
    with open(os.path.join(work,
                           "salida-v196.txt"),
              "rb") as f:
        assert f.read() == b"ARCHIVO-OK\n"
    print(f"FD co-otorgado RED+EXTERNA+ARCHIVO+"
          f"TIEMPO: {len(nums)} resultados, rangos "
          "externa 768-799 / archivo 192-319 y "
          "64-191 / escucha 320-351 / conexion "
          "352-607 / tiempo 832-863 / epoll "
          "864-895; cruzados, poll y epoll con "
          "externa/archivo -9; fd adivinado "
          "0/1/2/63/896/-1 -9; servidor solo "
          "recibio EXTERNA-OK")
    return autor


# ---------- revocacion en medio ----------
def construye_revoca(puerto_externa):
    a = Autor(puerto_externa)
    p = a.p
    a.texto(RUTA_REVOCA, "void-externa.revoca")
    a.ptr(2, RECIBO)
    p.externa_conecta(1, 2)
    a.reg(("rango", 768, 799), "revoca externa fd",
          slot=S_EXT)
    # El propio programa escribe su id en la
    # lista con ARCHIVO (trunca y escribe).
    a.ptr(2, RUTA_REVOCA)
    p.archivo_abre_escribir(1, 2)
    a.reg(("rango", 192, 319), "revoca archivo fd",
          slot=S_REVOCA)
    a.escribe("archivo", ("slot", S_REVOCA),
              f"{ID_EXTERNA}\n", 4,
              "archivo_escribe lista revoca")
    a.cierra("archivo", ("slot", S_REVOCA), 0,
             "archivo_cierra lista revoca")
    # Ya revocado: externa da -1002 sin enviar,
    # y la via cruzada archivo/red da -9.
    a.escribe("externa", ("slot", S_EXT),
              "REVOCADO-NO\n", -1002,
              "externa_escribe revocada")
    a.escribe("archivo", ("slot", S_EXT),
              "CRUZADO-REVOCADO\n", -9,
              "archivo_escribe fd revocado")
    a.escribe("red", ("slot", S_EXT),
              "CRUZADO-REVOCADO2\n", -9,
              "red_escribe fd revocado")
    a.lee("externa", ("slot", S_EXT), 4, -1002,
          "externa_lee revocada")
    a.cierra("externa", ("slot", S_EXT), 0,
             "externa_cierra revocada")
    p.salir()
    return a


def construye_conecta_solo(puerto_externa):
    a = Autor(puerto_externa)
    a.ptr(2, RECIBO)
    a.p.externa_conecta(1, 2)
    a.reg(-1002, "externa_conecta revocada inicio")
    a.p.salir()
    return a


def seccion_revoca():
    # Caso auditor: revocar a mitad de corrida.
    work = os.path.join(TMP, "revoca-medio")
    os.makedirs(work)
    with open(os.path.join(work,
                           "void-externa.revoca"),
              "w") as f:
        f.write("")
    srv = Servidor().arranca()
    try:
        autor = construye_revoca(srv.puerto)
        elf = compila_semilla(autor.p, "revoca-v196")
        rc, nums = corre(elf, work)
    finally:
        srv.cierra()
    assert rc == 0, (rc, nums)
    chequea_specs(autor.nombres, autor.specs,
                  nums, "revoca-medio")
    assert srv.error is None, srv.error
    assert srv.datos == b"", srv.datos
    with open(os.path.join(work,
                           "void-externa.revoca")) as f:
        assert f.read() == f"{ID_EXTERNA}\n"
    print("revocacion en medio: conecta ok, "
          "archivo escribe el id en "
          "void-externa.revoca, externa_escribe/"
          "lee -1002, archivo/red sobre ese fd "
          "-9, servidor recibio 0 bytes")
    # Revocada desde el inicio: conecta -1002
    # y ni siquiera llega conexion.
    work2 = os.path.join(TMP, "revoca-inicio")
    os.makedirs(work2)
    with open(os.path.join(work2,
                           "void-externa.revoca"),
              "w") as f:
        f.write(f"{ID_EXTERNA}\n")
    srv2 = Servidor().arranca()
    try:
        autor2 = construye_conecta_solo(srv2.puerto)
        elf2 = compila_semilla(autor2.p,
                               "revoca-inicio-v196")
        rc, nums = corre(elf2, work2)
        time.sleep(0.6)
    finally:
        srv2.cierra()
    assert rc == 0, (rc, nums)
    chequea_specs(autor2.nombres, autor2.specs,
                  nums, "revoca-inicio")
    assert srv2.datos is None, srv2.datos
    print("revocada desde el inicio: "
          "externa_conecta -1002 sin conexion")


# ---------- DNS rebinding / TTL ----------
def seccion_dns():
    work = os.path.join(TMP, "dns")
    os.makedirs(work)
    with open(os.path.join(work,
                           "void-externa.revoca"),
              "w") as f:
        f.write("")
    # Puerto de catalogo 18053 clavado en la
    # llave; si esta ocupado tras reintentos,
    # se reconstruye el grafo a puerto efimero
    # (hace_dns acepta puerto) y se declara.
    puerto = hace_dns.PUERTO_CATALOGO
    for intento in range(10):
        sonda = socket.socket()
        sonda.setsockopt(socket.SOL_SOCKET,
                         socket.SO_REUSEADDR, 1)
        try:
            sonda.bind(("127.0.0.1", puerto))
            sonda.close()
            break
        except OSError:
            sonda.close()
            if intento == 9:
                sonda = socket.socket()
                sonda.bind(("127.0.0.1", 0))
                puerto = sonda.getsockname()[1]
                sonda.close()
                print(f"DNS puerto {hace_dns.PUERTO_CATALOGO} "
                      f"ocupado: grafo reconstruido "
                      f"a efimero {puerto}")
            else:
                time.sleep(0.3)
    elfs = {}
    for nombre, prog in (
            ("a", hace_dns.construye(puerto=puerto)),
            ("aaaa", hace_dns.construye_aaaa(
                puerto=puerto))):
        elfs[nombre] = compila_semilla(
            prog, f"dns-{nombre}-v196")
    puntero = b"\xc0\x0c"

    def rr(tipo=1, clase=1, ttl=300,
           rdata=b"\x5d\xb8\xd8\x22"):
        return puntero + struct.pack(
            ">HHIH", tipo, clase, ttl,
            len(rdata)) + rdata

    def respuesta(q, respuestas):
        cuerpo = q[:2] + struct.pack(
            ">HHHHH", 0x8180, 1, len(respuestas),
            0, 0) + q[12:] + b"".join(respuestas)
        return struct.pack(">H", len(cuerpo)) + cuerpo

    def corre_dns(caso, respuestas, esperado,
                  elf="a"):
        # Servidor DNS TCP local en hilo, con
        # reintento de bind si el puerto sigue
        # en TIME_WAIT del caso anterior.
        srv = None
        for intento in range(20):
            srv = socket.socket()
            srv.setsockopt(socket.SOL_SOCKET,
                           socket.SO_REUSEADDR, 1)
            try:
                srv.bind(("127.0.0.1", puerto))
                break
            except OSError:
                srv.close()
                srv = None
                time.sleep(0.25)
        assert srv is not None, (caso, puerto)
        srv.listen(1)
        srv.settimeout(15)

        def atiende():
            try:
                c, _ = srv.accept()
                c.settimeout(10)
                cab = c.recv(2)
                largo = struct.unpack(">H", cab)[0]
                datos = b""
                while len(datos) < largo:
                    b = c.recv(largo - len(datos))
                    if not b:
                        break
                    datos += b
                c.sendall(respuesta(datos,
                                    respuestas))
                c.close()
            except OSError:
                pass
        hilo = threading.Thread(target=atiende,
                                daemon=True)
        hilo.start()
        r = subprocess.run([elfs[elf]], cwd=work,
                           capture_output=True,
                           text=True, timeout=20)
        hilo.join(timeout=5)
        srv.close()
        salida = r.stdout.strip().replace("\n", " ")
        esperado_rc = 0 if esperado.startswith(
            "1 ") else 9
        assert salida == esperado and \
            r.returncode == esperado_rc, (
                caso, r.returncode, salida, esperado)
        print(f"DNS {caso}: {salida}")

    def ip4(texto):
        return ipaddress.IPv4Address(texto).packed

    ok_a = "1 1 1572395042"      # 93.184.216.34
    corre_dns("A global", [rr()], ok_a)
    for caso, ip in (
            ("A privada 192.168.1.1", "192.168.1.1"),
            ("A metadata 169.254.169.254",
             "169.254.169.254"),
            ("A loopback 127.0.0.1", "127.0.0.1"),
            ("A CGNAT 100.64.0.1", "100.64.0.1")):
        corre_dns(caso, [rr(rdata=ip4(ip))], "0 3006")
    corre_dns("A mixta global+privada",
              [rr(), rr(rdata=ip4("192.168.1.1"))],
              "0 3006")
    corre_dns("A TTL 2147483648",
              [rr(ttl=2147483648)], "0 3003")
    corre_dns("A TTL 2147483647",
              [rr(ttl=2147483647)], ok_a)
    corre_dns("A TTL 0", [rr(ttl=0)], ok_a)
    # Lo saltado por tipo/clase no se filtra:
    # privada en clase ajena o TXT no veta.
    corre_dns("A clase ajena privada saltada",
              [rr(clase=3, rdata=ip4("192.168.1.1")),
               rr()], ok_a)
    corre_dns("TXT privado saltado + A global",
              [rr(tipo=16, rdata=ip4("10.0.0.1")),
               rr()], ok_a)

    def ip6(texto):
        return ipaddress.IPv6Address(texto).packed

    global6 = "2606:4700:4700::1111"
    valor6 = int(ipaddress.IPv6Address(global6))
    ok_aaaa = f"1 1 {valor6 >> 64} " \
              f"{valor6 & (1 << 64) - 1}"
    corre_dns("AAAA global",
              [rr(tipo=28, rdata=ip6(global6))],
              ok_aaaa, elf="aaaa")
    for caso, ip in (
            ("AAAA ::1", "::1"),
            ("AAAA fe80::1", "fe80::1"),
            ("AAAA fd00:ec2::254", "fd00:ec2::254"),
            ("AAAA 2001:db8::1", "2001:db8::1"),
            ("AAAA v4-mapped ::ffff:1.2.3.4",
             "::ffff:1.2.3.4")):
        corre_dns(caso, [rr(tipo=28, rdata=ip6(ip))],
                  "0 3006", elf="aaaa")
    corre_dns("AAAA mixta global+::1",
              [rr(tipo=28, rdata=ip6(global6)),
               rr(tipo=28, rdata=ip6("::1"))],
              "0 3006", elf="aaaa")
    corre_dns("AAAA TTL 2147483648",
              [rr(tipo=28, ttl=2147483648,
                  rdata=ip6(global6))],
              "0 3003", elf="aaaa")
    corre_dns("AAAA TTL 0",
              [rr(tipo=28, ttl=0,
                  rdata=ip6(global6))],
              ok_aaaa, elf="aaaa")
    print(f"DNS puerto {puerto}: rebinding 3006 "
          "veta respuesta entera, TTL>2147483647 "
          "3003, TTL 0..max ok, saltado por "
          "tipo/clase sin filtrar")


# ---------- familia sockaddr seccomp ----------
HIJO_FAMILIA = (
    "import ctypes,os,socket,sys\n"
    "datos=open(sys.argv[1],'rb').read()\n"
    "class F(ctypes.Structure):\n"
    " _fields_=[('code',ctypes.c_ushort),"
    "('jt',ctypes.c_ubyte),('jf',ctypes.c_ubyte),"
    "('k',ctypes.c_uint)]\n"
    "class P(ctypes.Structure):\n"
    " _fields_=[('len',ctypes.c_ushort),"
    "('filter',ctypes.POINTER(F))]\n"
    "n=len(datos)//8\n"
    "arr=(F*n).from_buffer_copy(datos)\n"
    "prog=P(n,arr)\n"
    "libc=ctypes.CDLL(None,use_errno=True)\n"
    "assert libc.prctl(38,1,0,0,0)==0\n"
    "assert libc.prctl(22,2,ctypes.byref(prog),"
    "0,0)==0\n"
    "for fam in (1,2,10,16):\n"
    " try:\n"
    "  s=socket.socket(fam,socket.SOCK_STREAM);"
    "s.close();print(fam,'ok')\n"
    " except OSError as e: print(fam,'errno',"
    "e.errno)\n")


def seccion_familia():
    hijo = os.path.join(TMP, "hijo_familia.py")
    with open(hijo, "w") as f:
        f.write(HIJO_FAMILIA)
    casos = [
        (["red"], {1: 1, 2: "ok", 10: 1, 16: 1}),
        (["red6"], {1: 1, 2: 1, 10: "ok", 16: 1}),
        (["externa"], {1: 1, 2: "ok", 10: 1, 16: 1}),
        (["externa6"], {1: 1, 2: 1, 10: "ok", 16: 1}),
    ]
    for caps, esperado in casos:
        ruta_f = os.path.join(
            TMP, "filtro-" + "-".join(caps) + ".bpf")
        with open(ruta_f, "wb") as f:
            f.write(seccomp.filtro_seccomp(
                seccomp.syscalls_para(caps), caps))
        r = subprocess.run(
            [sys.executable, "-B", hijo, ruta_f],
            capture_output=True, text=True,
            timeout=20)
        assert r.returncode == 0, (caps, r.stderr)
        visto = {}
        for linea in r.stdout.splitlines():
            partes = linea.split()
            visto[int(partes[0])] = (
                "ok" if partes[1] == "ok"
                else int(partes[2]))
        assert visto == esperado, (caps, visto)
    print("familia sockaddr: AF_UNIX/AF_NETLINK "
          "EPERM, red/externa=AF_INET, "
          "red6/externa6=AF_INET6, seccomp vivo")


# ---------- ARM64 emitido ----------
def seccion_arm(autor_fd):
    assert hace_voidc_arm.FD_RANGOS == \
        voidc.FD_RANGOS
    grafos = [
        ("fd", autor_fd.p,
         (64, 192, 320, 352, 768, 832, 864)),
        ("dns-a", hace_dns.construye(), (768,)),
        ("dns-aaaa", hace_dns.construye_aaaa(),
         (768,)),
    ]
    # movz x8,#25 (fcntl) + svc; movz x1,#1030
    # (F_DUPFD_CLOEXEC); movz x2,#base por rango.
    seq_fcntl = struct.pack(
        "<II", 0xD2800000 | (25 << 5) | 8,
        0xD4000001)
    movz_dupfd = struct.pack(
        "<I", 0xD2800000 | (1030 << 5) | 1)
    for nombre, prog, bases in grafos:
        datos = voidc.encode(
            voidc.con_huella(prog.nodes))
        elf1 = hace_voidc_arm.compila_oraculo(datos)
        elf2 = hace_voidc_arm.compila_oraculo(datos)
        assert elf1 is not None, nombre
        assert elf1 == elf2, nombre
        assert elf1[:4] == b"\x7fELF", nombre
        assert struct.unpack(
            "<H", elf1[18:20])[0] == 183, nombre
        assert seq_fcntl in elf1, nombre
        assert movz_dupfd in elf1, nombre
        for base in bases:
            movz_base = struct.pack(
                "<I", 0xD2800000 | (base << 5) | 2)
            assert movz_base in elf1, (nombre, base)
        print(f"ARM64 {nombre}: {len(elf1)} B "
              f"sha256 "
              f"{hashlib.sha256(elf1).hexdigest()[:16]}"
              " determinista, fcntl svc 25, "
              "F_DUPFD_CLOEXEC 1030, bases "
              f"{bases}")
    print("servicio ARM64: plantilla emitida por "
          "compila_oraculo con rangos FD_RANGOS "
          "identicos a x86, sin hardware ARM "
          "(emitido, no ejecutado)")


def main():
    try:
        autor_fd = seccion_fd()
        seccion_revoca()
        seccion_dns()
        seccion_familia()
        seccion_arm(autor_fd)
    except BaseException:
        print(f"temporal retenido: {TMP}")
        raise
    shutil.rmtree(TMP, ignore_errors=True)
    print("VERIFICACION v196 RED OK")


if __name__ == "__main__":
    main()
