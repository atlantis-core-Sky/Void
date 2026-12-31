#!/usr/bin/env python3
# void v197 carril B FD-043-POLL, sin
# caracteristicas nuevas y sin bump de
# version global: poll TOCTOU. Un hilo
# mutando el pollfd en arena entre el
# escaneo de procedencia y poll metia un
# fd externa listo al kernel sin IO
# (readiness 29/3000 en el reporte, 77 a
# 185/3000 medido aqui antes del arreglo).
# Arreglo: la plantilla copia el arreglo a
# un marco propio (x86 8224 B, ARM 8240 B)
# antes de escanear/usar, escaneo y
# poll/ppoll corren sobre la copia y solo
# revents vuelve al arreglo original si el
# resultado es >=0. Esta regresion corre el
# mutador dinamico en semilla x86 y en
# voidc-auto (signos regenerados): antes
# readiness>0, despues 0 exacto. Mas
# bordes secuenciales y ARM64 emitido (sin
# hardware ARM: emitido, no ejecutado).
# Residual declarado: puntero malo con
# nfds>0 segfault en la copia, no -14;
# arreglarlo pide syscall de copia fuera
# de la allowlist seccomp de red o un
# registro de arena que no existe. Solo
# loopback y tmp. Sin emojis.
import hashlib, os, shutil, socket
import struct, subprocess, sys, tempfile
import threading
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
for sub in ("src", "eco"):
    sys.path.insert(0, os.path.join(RAIZ, sub))
from hace_todo import P
import hace_voidc_arm, voidc

TMP = tempfile.mkdtemp(prefix="void-v197-red-")
ID_EXTERNA = 197
CADUCIDAD = 4102444800
VUELTAS = 12000

(S_EXT, S_ESC, S_PUERTO, S_CONN, S_ACEPTA,
 S_VALC, S_VALE, S_STOP, S_ASA, S_LISTO,
 S_CERO, S_VETO, S_OTRO, S_FLIPS) = \
    (i * 8 for i in range(14))
RECIBO = 512
POLLFD = 2048


class Autor:
    def __init__(self, puerto_externa, hilo=False):
        self.p = P()
        p = self.p
        p.llave_red()
        if hilo:
            p.llave_hilo()
        p.llave_externa("127.0.0.1",
                        puerto_externa,
                        CADUCIDAD, ID_EXTERNA)
        p.arena(16384)

    def guarda(self, slot, reg=1):
        self.p.const(6, 0)
        self.p.storex(reg, 0, 6, 1, slot)
        return self

    def carga(self, reg, slot):
        self.p.const(6, 0)
        self.p.loadx(reg, 0, 6, 1, slot)
        return self

    def ptr(self, reg, off):
        self.p.mov(reg, 0).const(7, off)
        self.p.n("ADD", reg, 7)
        return self

    def conecta_todo(self):
        # externa (dato pendiente: POLLIN listo
        # sin leerlo) + par red conn/acepta sin
        # datos (POLLIN no listo, POLLOUT si).
        p = self.p
        self.ptr(2, RECIBO)
        p.externa_conecta(1, 2)
        self.guarda(S_EXT).p.n("PRINT", 1)
        p.const(2, 0)
        p.red_escucha(1, 2)
        self.guarda(S_ESC)
        self.carga(2, S_ESC)
        p.red_puerto(1, 2)
        self.guarda(S_PUERTO)
        self.carga(2, S_PUERTO)
        p.red_conecta(1, 2)
        self.guarda(S_CONN).p.n("PRINT", 1)
        self.carga(2, S_ESC)
        p.red_acepta(1, 2)
        self.guarda(S_ACEPTA)
        return self

    def pon_pollfd(self, slot_fd, eventos,
                   revents=0, off=POLLFD):
        p = self.p
        self.carga(2, slot_fd)
        p.const(3, (eventos << 32)
                | (revents << 48))
        p.n("ADD", 2, 3)
        self.guarda(off, 2)
        return self

    def poll(self, nfds, timeout, off=POLLFD):
        p = self.p
        self.ptr(2, off)
        p.const(3, nfds)
        p.const(4, timeout & 0xFFFFFFFFFFFFFFFF)
        p.red_espera(1, 2, 3, 4)
        p.n("PRINT", 1)
        return self

    def imprime_pollfd(self, off=POLLFD):
        # fd, eventos, revents por separado.
        p = self.p
        self.carga(1, off)
        p.const(7, 0xFFFFFFFF)
        p.n("AND", 1, 7).n("PRINT", 1)
        self.carga(1, off)
        p.const(7, 32).n("SHR", 1, 7)
        p.const(7, 0xFFFF)
        p.n("AND", 1, 7).n("PRINT", 1)
        self.carga(1, off)
        p.const(7, 48).n("SHR", 1, 7)
        p.n("PRINT", 1)
        return self


def construye_mutador(puerto_externa):
    a = Autor(puerto_externa, hilo=True)
    p = a.p
    a.conecta_todo()
    a.pon_pollfd(S_CONN, 1, off=S_VALC)
    a.pon_pollfd(S_EXT, 1, off=S_VALE)
    a.carga(2, S_VALC)
    a.guarda(POLLFD, 2)
    for slot in (S_STOP, S_LISTO, S_CERO,
                 S_VETO, S_OTRO, S_FLIPS):
        p.const(2, 0)
        a.guarda(slot, 2)
    p.lanza(2, "mutador")
    a.guarda(S_ASA, 2)
    p.const(4, 0)
    p.etiqueta("loop")
    p.cmpi(4, VUELTAS).salto("JAE", "fin")
    a.ptr(2, POLLFD)
    p.const(3, 1).const(5, 0)
    p.red_espera(1, 2, 3, 5)
    p.cmpi(1, 1).salto("JEQ", "es_listo")
    p.cmpi(1, 0).salto("JEQ", "es_cero")
    p.const(7, (1 << 64) - 9)
    p.n("CMP", 1, 7).salto("JEQ", "es_veto")
    a.carga(2, S_OTRO)
    p.inc(2)
    a.guarda(S_OTRO, 2)
    p.jmp("sig")
    for etiqueta, slot in (("es_listo", S_LISTO),
                           ("es_cero", S_CERO),
                           ("es_veto", S_VETO)):
        p.etiqueta(etiqueta)
        a.carga(2, slot)
        p.inc(2)
        a.guarda(slot, 2)
        p.jmp("sig")
    p.etiqueta("sig")
    p.inc(4).jmp("loop")
    p.etiqueta("fin")
    p.const(2, 1)
    a.guarda(S_STOP, 2)
    a.carga(2, S_ASA)
    p.espera(1, 2)
    for slot in (S_LISTO, S_CERO, S_VETO,
                 S_OTRO, S_FLIPS):
        a.carga(1, slot)
        p.n("PRINT", 1)
    p.salir()
    # Mutador: alterna el pollfd entero entre
    # conexion (permitida, no lista) y externa
    # (vetada, lista) hasta la bandera stop.
    p.etiqueta("mutador")
    p.etiqueta("mloop")
    a.carga(2, S_STOP)
    p.cmpi(2, 0).salto("JNE", "mfin")
    a.carga(2, S_VALE)
    a.guarda(POLLFD, 2)
    a.carga(2, S_VALC)
    a.guarda(POLLFD, 2)
    a.carga(2, S_FLIPS)
    p.inc(2)
    a.guarda(S_FLIPS, 2)
    p.jmp("mloop")
    p.etiqueta("mfin")
    p.const(1, 0).salida(1)
    return a


def construye_bordes(puerto_externa):
    a = Autor(puerto_externa)
    p = a.p
    a.conecta_todo()
    # Externa directa: -9 y revents intacto.
    a.pon_pollfd(S_EXT, 1, revents=0x1234)
    a.poll(1, 0)
    a.imprime_pollfd()
    # Conexion POLLOUT lista: 1, revents=4,
    # fd/eventos intactos tras la vuelta.
    a.pon_pollfd(S_CONN, 4, revents=0x1234)
    a.poll(1, 0)
    a.imprime_pollfd()
    # Conexion POLLIN sin datos, timeout 10:
    # 0 y revents limpio a 0.
    a.pon_pollfd(S_CONN, 1, revents=0x1234)
    a.poll(1, 10)
    a.imprime_pollfd()
    # Escucha POLLIN sin pendientes: 0.
    a.pon_pollfd(S_ESC, 1)
    a.poll(1, 0)
    # Timeout -1 con POLLOUT listo: 1 ya.
    a.pon_pollfd(S_CONN, 4)
    a.poll(1, -1)
    # nfds=0 con puntero malo: no se copia
    # nada y poll duerme 0: 0 sin segfault.
    p.const(2, 0x1000).const(3, 0).const(4, 0)
    p.red_espera(1, 2, 3, 4).n("PRINT", 1)
    # nfds=1025: -22 sin tocar el arreglo.
    a.poll(1025, 0)
    # nfds=1024 todos fd=-1: 0 (marco entero).
    a.ptr(5, POLLFD)
    p.const(3, 0)
    p.etiqueta("llena")
    p.cmpi(3, 1024).salto("JAE", "llena_fin")
    p.const(2, (1 << 32) | 0xFFFFFFFF)
    p.storex(2, 5, 3, 8, 0)
    p.inc(3).jmp("llena")
    p.etiqueta("llena_fin")
    a.poll(1024, 0)
    # Ultimo de los 1024 externa: -9.
    a.ptr(5, POLLFD + 1023 * 8)
    a.carga(2, S_EXT)
    p.const(3, 1 << 32)
    p.n("ADD", 2, 3)
    p.n("STORE64", 5, 2)
    a.poll(1024, 0)
    p.salir()
    return a


class Servidor:
    # Acepta N externas, manda 1 byte a cada
    # una (POLLIN listo) y las deja abiertas.
    def __init__(self):
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET,
                            socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.srv.settimeout(0.5)
        self.puerto = self.srv.getsockname()[1]
        self.conns = []
        self.parar = False
        self.hilo = threading.Thread(
            target=self._atiende, daemon=True)

    def _atiende(self):
        while not self.parar:
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.conns.append(c)
            c.sendall(b"X")

    def arranca(self):
        self.hilo.start()
        return self

    def cierra(self):
        self.parar = True
        self.hilo.join(timeout=5)
        for c in self.conns:
            c.close()
        self.srv.close()


def firmado(x):
    x = int(x)
    return x - (1 << 64) if x >= (1 << 63) else x


def compila_semilla(prog, nombre):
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


def compila_auto(prog, nombre):
    destino = os.path.join(TMP, nombre)
    with open(destino, "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(RAIZ, "ejemplos",
                          herramienta), destino],
            capture_output=True, text=True,
            timeout=120)
        assert r.returncode == 0, (
            nombre, herramienta, r.stdout,
            r.stderr)
    os.chmod(destino, 0o755)
    return destino


def corre(elf, cwd):
    r = subprocess.run([elf], cwd=cwd,
                       capture_output=True, text=True,
                       timeout=30)
    return r.returncode, [firmado(x)
                          for x in r.stdout.split()]


def chequea_mutador(nums, contexto):
    assert len(nums) == 7, (contexto, nums)
    ext, conn, listo, cero, veto, otro, flips = nums
    assert 768 <= ext <= 799, (contexto, nums)
    assert 352 <= conn <= 607, (contexto, nums)
    assert listo == 0, (contexto, nums)
    assert otro == 0, (contexto, nums)
    assert cero + veto == VUELTAS, (contexto,
                                    nums)
    assert cero > 0 and veto > 0, (contexto,
                                    nums)
    assert flips > 0, (contexto, nums)
    print(f"mutador {contexto}: readiness 0/"
          f"{VUELTAS}, cero {cero}, veto -9 "
          f"{veto}, otros 0, flips {flips} "
          "(antes readiness>0)")


def seccion_mutador():
    work = os.path.join(TMP, "mutador")
    os.makedirs(work)
    with open(os.path.join(work,
                           "void-externa.revoca"),
              "w") as f:
        f.write("")
    srv = Servidor().arranca()
    try:
        autor = construye_mutador(srv.puerto)
        for contexto, elf in (
                ("semilla", compila_semilla(
                    autor.p, "mutador-semilla")),
                ("voidc-auto", compila_auto(
                    autor.p, "mutador-auto"))):
            rc, nums = corre(elf, work)
            assert rc == 0, (contexto, rc, nums)
            chequea_mutador(nums, contexto)
    finally:
        srv.cierra()
    assert len(srv.conns) == 2, len(srv.conns)
    return autor


def seccion_bordes():
    work = os.path.join(TMP, "bordes")
    os.makedirs(work)
    with open(os.path.join(work,
                           "void-externa.revoca"),
              "w") as f:
        f.write("")
    srv = Servidor().arranca()
    try:
        autor = construye_bordes(srv.puerto)
        elf = compila_semilla(autor.p,
                              "bordes-semilla")
        rc, nums = corre(elf, work)
    finally:
        srv.cierra()
    assert rc == 0, (rc, nums)
    ext, conn = nums[0], nums[1]
    assert 768 <= ext <= 799, nums
    assert 352 <= conn <= 607, nums
    esperado = [
        -9, ext, 1, 0x1234,      # externa vetada
        1, conn, 4, 4,           # POLLOUT listo
        0, conn, 1, 0,           # POLLIN timeout
        0,                       # escucha vacia
        1,                       # timeout -1 listo
        0,                       # nfds=0 ptr malo
        -22,                     # nfds=1025
        0,                       # 1024 fd=-1
        -9,                      # 1024 ultimo ext
    ]
    assert nums[2:] == esperado, (nums, esperado)
    print("bordes poll: externa -9 revents "
          "intacto, POLLOUT 1 revents 4 con "
          "fd/eventos intactos, POLLIN timeout "
          "0 revents 0, escucha 0, timeout -1 "
          "listo 1, nfds=0 ptr malo 0, nfds=1025 "
          "-22, nfds=1024 fd=-1 0 y ultimo "
          "externa -9")
    return autor


def seccion_arm(autores):
    # ARM64 emitido por oraculo: determinista,
    # marco 4080+4080+160 v199, ppoll svc 73 y
    # vuelta revents ldrh/strh en la plantilla.
    pal = hace_voidc_arm.PLANTILLAS_RED[7]
    palabras = [w if isinstance(w, int) else w[0]
                for w in pal]
    assert 0xD13FC3FF in palabras  # sub sp,4080
    assert 0xD10283FF in palabras  # sub sp,160 v199
    assert 0x79400D2C in palabras  # ldrh revents
    assert 0x79000D4C in palabras  # strh revents
    seq_ppoll = struct.pack(
        "<II", 0xD2800000 | (73 << 5) | 8,
        0xD4000001)
    for nombre, autor in autores:
        datos = voidc.encode(
            voidc.con_huella(autor.p.nodes))
        elf1 = hace_voidc_arm.compila_oraculo(datos)
        elf2 = hace_voidc_arm.compila_oraculo(datos)
        assert elf1 is not None, nombre
        assert elf1 == elf2, nombre
        assert elf1[:4] == b"\x7fELF", nombre
        assert struct.unpack(
            "<H", elf1[18:20])[0] == 183, nombre
        assert seq_ppoll in elf1, nombre
        print(f"ARM64 {nombre}: {len(elf1)} B "
              f"sha256 "
              f"{hashlib.sha256(elf1).hexdigest()[:16]}"
              " determinista, ppoll svc 73, "
              "marco poll 8320 B v199")
    print(f"plantilla poll x86 "
          f"{len(voidc.POLL_RED_PLANTILLA)} B, "
          f"ARM {len(pal)} palabras; ARM emitido, "
          "no ejecutado (sin hardware)")


def main():
    try:
        autor_mutador = seccion_mutador()
        autor_bordes = seccion_bordes()
        seccion_arm((("mutador", autor_mutador),
                     ("bordes", autor_bordes)))
    except BaseException:
        print(f"temporal retenido: {TMP}")
        raise
    shutil.rmtree(TMP, ignore_errors=True)
    print("VERIFICACION v197 RED OK")


if __name__ == "__main__":
    main()
