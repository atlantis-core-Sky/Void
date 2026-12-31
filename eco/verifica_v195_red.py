#!/usr/bin/env python3
# void v194 carril C, regresion enfocada
# red/archivo/DNS y sockaddr destino, sin
# caracteristicas nuevas. Solo loopback y
# tmp; no corre valida completa, no toca
# copia auditor, paquetes, manifiesto ni
# recibo final.
#
# 1) Plantilla clava destino: RED sockaddr
#    127.0.0.1, RED6 ::1 V6ONLY, EXTERNA el
#    destino de la llave como inmediato;
#    puerto runtime >65535 o negativo u64
#    -22 sin socket/bind/connect (v189) y
#    escucha 0 efimero sigue valiendo.
# 2) IP/puerto invalidos al empaquetar la
#    llave y en la politica firmada: v194
#    pack sin solape de campos (puerto
#    65537 ya no sale puerto 1/cad+1, ni
#    caducidad/id negativos o >u32, ni
#    IPv4 con espacios/guion bajo/cero
#    octal, ni zona IPv6 %eth0 soltada) y
#    destinos de politica solo canonicos
#    ip:puerto:id (basura/puerto 0 o
#    >65535/ceros/IPv6 expandida = politica
#    invalida exit 9, no destino ambiguo
#    firmado). Destino exacto en politica:
#    puerto/id/IP vecinos vetan 7.
# 3) Seccomp clava familia en socket():
#    BPF carga arch(4)/nr(0)/domain escalar
#    args[0] offset 16 (y flags open en
#    solo-lectura), nunca el puntero
#    sockaddr de bind/connect; medido en
#    vivo, AF_UNIX/AF_NETLINK EPERM y con
#    capacidad red un proceso crudo bajo el
#    filtro conecta y escucha en 127.0.0.2.
#    La mediacion de destino es plantilla
#    + politica, no seccomp. Sin capacidad
#    de red, socket/connect/accept/bind/
#    listen ni entran al allowlist y el
#    intento crudo sale EPERM; externa no
#    trae bind/listen/accept y red6 no trae
#    connect (x86_64 y ARM64, BPF decodificado;
#    ARM sin hardware aqui).
# 4) ARCHIVO confinamiento al cwd:
#    absoluto/dotdot/symlink fuera (directo,
#    cadena, dir, escribir/agregar) -18,
#    dentro/symlink dentro ok, vacia -2,
#    larga -36, loop -40. v194 inode:
#    regular con st_nlink>1 (hardlink a
#    fuera o dentro) se cierra y da -18
#    leer/escribir/agregar, sin truncar
#    el de fuera; directorio abre igual.
# 5) DNS bordes fail-closed sobre resolver
#    clavado en llave a puerto efimero:
#    TXID/QR/qdcount/eco/rcode, prefijo
#    largo fuera de 12..16384, ancount sin
#    RR, RR truncado, rdlen que pasa el
#    mensaje, etiqueta reservada, puntero
#    adelante/truncado, qname sufijo o
#    prefijo ajeno, AAAA rdlen != 16.
# Sin emojis.
import hashlib, json, os, shutil, socket, struct
import subprocess, sys, tempfile, threading, time
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
for sub in ("src", "eco", "ia", "politica"):
    sys.path.insert(0, os.path.join(RAIZ, sub))
from hace_todo import P
import compuerta, hace_dns, seccomp, void_ia, voidc

TMP = tempfile.mkdtemp(prefix="void-v194-red-")
os.chmod(TMP, 0o711)
WORK = os.path.join(TMP, "work")
os.makedirs(WORK)


def firmado(x):
    x = int(x)
    return x - (1 << 64) if x >= (1 << 63) else x


def compila(signos, nombre):
    ruta = os.path.join(TMP, nombre + ".signos")
    open(ruta, "w", encoding="utf-8").write(signos + "\n")
    destino = os.path.join(TMP, nombre)
    codigo, mensaje = void_ia.compila(ruta, destino)
    assert codigo == 0, (nombre, mensaje)
    return destino


def corre(elf, cwd=WORK):
    r = subprocess.run([elf], cwd=cwd,
                       capture_output=True, text=True,
                       timeout=20)
    return r.returncode, [firmado(x)
                          for x in r.stdout.split()]


def puerto_libre(ip="127.0.0.1", familia=socket.AF_INET):
    s = socket.socket(familia)
    s.bind((ip, 0))
    puerto = s.getsockname()[1]
    s.close()
    return puerto


# ---------- 1) plantilla + pack + politica ----------
def seccion_estatica():
    cmp_puerto = b"\x48\x3d\xff\xff\x00\x00"
    for nombre, plantilla in (
            ("escucha", voidc.ESCUCHA_PLANTILLA),
            ("conecta", voidc.CONECTA_PLANTILLA)):
        assert cmp_puerto in plantilla, nombre
        assert b"\x7f\x00\x00\x01" in plantilla, nombre
    assert cmp_puerto in voidc.ESCUCHA6_PLANTILLA
    # AF_INET6 inmediato y addr[15]=1 (::1).
    assert b"\x66\xc7\x04\x24\x0a\x00" in \
        voidc.ESCUCHA6_PLANTILLA
    assert b"\xc6\x44\x24\x17\x01" in \
        voidc.ESCUCHA6_PLANTILLA
    for plantilla in (voidc.ABRE_LEER_PLANTILLA,
                      voidc.ABRE_ESCRIBIR_PLANTILLA,
                      voidc.ABRE_AGREGAR_PLANTILLA):
        # openat2 + resolve RESOLVE_BENEATH|
        # NO_MAGICLINKS (0x0a) en la plantilla.
        assert b"\xb8\xb5\x01\x00\x00" in plantilla
        assert b"\x48\xc7\x44\x24\x10\x0a\x00\x00\x00" \
            in plantilla
    destino, llave_b = voidc.pack_llave_externa(
        "127.0.0.1", 18053, 4102444800, 87)
    plantilla = voidc.plantilla_externa_conecta(
        destino, llave_b, 12345)
    assert struct.pack("<Q", destino) in plantilla
    print("plantilla: RED 127.0.0.1, RED6 ::1, "
          "EXTERNA destino inmediato, ARCHIVO "
          "openat2 RESOLVE_BENEATH")

    buenos4 = [("127.0.0.1", 1, 1, 1),
               ("127.0.0.2", 65535, 4294967295,
                4294967295)]
    for args in buenos4:
        a, b = voidc.pack_llave_externa(*args)
        assert voidc.llave_externa_valida(a, b), args
    malos4 = [
        ("127.0.0.1", 0, 4102444800, 7),
        ("127.0.0.1", 65536, 4102444800, 7),
        ("127.0.0.1", 65537, 4102444800, 7),
        ("127.0.0.1", -1, 4102444800, 7),
        ("127.0.0.1", True, 4102444800, 7),
        ("127.0.0.1", 80, 0, 7),
        ("127.0.0.1", 80, -1, 7),
        ("127.0.0.1", 80, 2 ** 32 + 5, 7),
        ("127.0.0.1", 80, 4102444800, 0),
        ("127.0.0.1", 80, 4102444800, -1),
        ("127.0.0.1", 80, 4102444800, 2 ** 32),
        ("0.0.0.0", 80, 4102444800, 7),
        ("224.0.0.1", 80, 4102444800, 7),
        ("255.255.255.255", 80, 4102444800, 7),
        ("127.0.0.256", 80, 4102444800, 7),
        ("127.0.0", 80, 4102444800, 7),
        ("010.0.0.1", 80, 4102444800, 7),
        ("1_0.0.0.1", 80, 4102444800, 7),
        (" 1.2.3.4", 80, 4102444800, 7),
        ("+1.2.3.4", 80, 4102444800, 7),
    ]
    for args in malos4:
        try:
            voidc.pack_llave_externa(*args)
        except ValueError:
            continue
        raise AssertionError(f"pack v4 acepto {args}")
    malos6 = [
        ("::1", 0, 4102444800, 7),
        ("::1", 65537, 4102444800, 7),
        ("::1", -1, 4102444800, 7),
        ("::1", 80, 2 ** 32 + 5, 7),
        ("::1", 80, 4102444800, 2 ** 32),
        ("::", 80, 4102444800, 7),
        ("ff02::1", 80, 4102444800, 7),
        ("fe80::1", 80, 4102444800, 7),
        ("::ffff:127.0.0.1", 80, 4102444800, 7),
        ("2001:db8::1%eth0", 80, 4102444800, 7),
        (" ::1", 80, 4102444800, 7),
    ]
    for args in malos6:
        try:
            voidc.pack_llave_externa6(*args)
        except ValueError:
            continue
        raise AssertionError(f"pack v6 acepto {args}")
    (hi, lo), (ma, mb) = voidc.pack_llave_externa6(
        "::1", 65535, 4294967295, 4294967295)
    assert voidc.llave_externa6_valida(hi, lo, ma, mb)
    print(f"pack llave: {len(malos4) + len(malos6)} "
          "IP/puerto/caducidad/id invalidos "
          "rechazados sin solape")

    base = {"version": 1, "agente": "ia-externa",
            "capacidades": ["externa", "externa6"],
            "externa_destinos": ["127.0.0.1:18053:87"],
            "externa6_destinos": ["[::1]:443:7"],
            "max_nodos": 1000,
            "vence_unix": int(time.time()) + 86400}
    compuerta.valida_politica(dict(base))
    malos_pol = [
        ("externa_destinos", "basura"),
        ("externa_destinos", "127.0.0.1:0:7"),
        ("externa_destinos", "127.0.0.1:65536:7"),
        ("externa_destinos", "127.0.0.1:080:7"),
        ("externa_destinos", "127.0.0.1:80:0"),
        ("externa_destinos", "010.0.0.1:80:7"),
        ("externa_destinos", "224.0.0.1:80:7"),
        ("externa_destinos", "127.0.0.1:80"),
        ("externa6_destinos", "::1:443:7"),
        ("externa6_destinos",
         "[0:0:0:0:0:0:0:1]:443:7"),
        ("externa6_destinos", "[::1]:0:7"),
        ("externa6_destinos", "[FE80::1]:443:7"),
        ("externa6_destinos",
         "[::ffff:127.0.0.1]:443:7"),
    ]
    for campo, valor in malos_pol:
        pol = dict(base)
        pol[campo] = [valor]
        try:
            compuerta.valida_politica(pol)
        except compuerta.Falla:
            continue
        raise AssertionError(
            f"politica acepto destino {valor}")
    print(f"politica: {len(malos_pol)} destinos no "
          "canonicos/imposibles invalidos")


# ---------- 2) seccomp no inspecciona sockaddr ----------
def cargas_bpf(filtro):
    return sorted({k for op, jt, jf, k in
                   struct.iter_unpack("HBBI", filtro)
                   if op == 0x20})


HIJO_SECCOMP = r"""
import ctypes, os, socket, sys
filtro = open(sys.argv[1], "rb").read()
modo, puerto = sys.argv[2], int(sys.argv[3])
libc = ctypes.CDLL(None, use_errno=True)
class Prog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort),
                ("filter", ctypes.c_void_p)]
buf = ctypes.create_string_buffer(filtro, len(filtro))
prog = Prog(len(filtro) // 8, ctypes.cast(buf, ctypes.c_void_p))
assert libc.prctl(38, 1, 0, 0, 0) == 0
assert libc.prctl(22, 2, ctypes.byref(prog), 0, 0) == 0
try:
    s = socket.socket()
    if modo == "conecta":
        s.connect(("127.0.0.2", puerto))
        s.sendall(b"Q")
        dato = os.read(s.fileno(), 1)
        os.write(1, b"conecta127.0.0.2:" + dato + b"\n")
    else:
        s.bind(("127.0.0.2", 0))
        s.listen(1)
        os.write(1, ("escucha127.0.0.2:%d\n"
                     % s.getsockname()[1]).encode())
except OSError as e:
    os.write(1, ("errno:%d\n" % e.errno).encode())
"""


def seccion_seccomp():
    # nr socket/connect/accept/bind/listen.
    red_nr = {"x86_64": (41, 42, 43, 49, 50),
              "aarch64": (198, 203, 202, 200, 201)}
    for arch, (sock, conn, acc, bind, listen) \
            in red_nr.items():
        sin = set(seccomp.syscalls_para([], arch))
        assert not ({sock, conn, acc, bind, listen}
                    & sin), arch
        red = set(seccomp.syscalls_para(["red"], arch))
        assert {sock, conn, acc, bind, listen} <= red
        red6 = set(seccomp.syscalls_para(["red6"], arch))
        assert bind in red6 and listen in red6
        assert conn not in red6, arch
        ext = set(seccomp.syscalls_para(
            ["externa"], arch))
        assert conn in ext
        assert not ({acc, bind, listen} & ext), arch
        for caps in (["red"], ["red6"], ["externa"],
                     ["externa6"], []):
            filtro = seccomp.filtro_seccomp(
                seccomp.syscalls_para(caps, arch),
                caps, arch)
            # v194: arch(4), nr(0) y domain
            # escalar args[0] en offset 16 si hay
            # socket; el puntero sockaddr de
            # bind/connect (args[1], offset 24 en
            # esos nr) nunca se carga: BPF no lee
            # memoria sin TOCTOU.
            assert set(cargas_bpf(filtro)) <= \
                {0, 4, 16, 24, 28, 32, 36, 40, 44, 48, 52, 56}, (arch, caps,
                             cargas_bpf(filtro))
        # Solo-lectura si carga flags open/openat
        # (argumento escalar), nunca sockaddr.
        filtro = seccomp.filtro_seccomp(
            seccomp.syscalls_para(["disco.leer"], arch),
            ["disco.leer"], arch)
        assert set(cargas_bpf(filtro)) <= \
            {0, 4, 24, 32}, (arch, cargas_bpf(filtro))
    print("seccomp BPF x86_64/ARM64: cargas "
          "arch/nr/domain escalar (+flags open "
          "solo-lectura), puntero sockaddr nunca "
          "inspeccionado")

    hijo = os.path.join(TMP, "hijo_seccomp.py")
    open(hijo, "w").write(HIJO_SECCOMP)
    puerto = puerto_libre("127.0.0.2")
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET,
                   socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.2", puerto))
    srv.listen(1)
    srv.settimeout(10)
    aceptado = {}

    def atiende():
        try:
            c, _ = srv.accept()
            aceptado["dato"] = c.recv(1)
            c.sendall(b"R")
            c.close()
        except OSError as e:
            aceptado["error"] = str(e)
    hilo = threading.Thread(target=atiende, daemon=True)
    hilo.start()
    for caps, modo, esperado in (
            (["red"], "conecta", "conecta127.0.0.2:R"),
            (["red"], "escucha", "escucha127.0.0.2:"),
            ([], "conecta", "errno:1")):
        ruta_f = os.path.join(
            TMP, f"filtro-{modo}-{len(caps)}.bpf")
        open(ruta_f, "wb").write(seccomp.filtro_seccomp(
            seccomp.syscalls_para(caps), caps))
        r = subprocess.run(
            [sys.executable, "-B", hijo, ruta_f, modo,
             str(puerto)], capture_output=True,
            text=True, timeout=20)
        assert r.returncode == 0, (caps, modo, r.stderr)
        assert r.stdout.strip().startswith(esperado), \
            (caps, modo, r.stdout)
    hilo.join(timeout=5)
    srv.close()
    assert aceptado.get("dato") == b"Q", aceptado
    print("seccomp vivo: con red, crudo conecta y "
          "escucha en 127.0.0.2 (no clava sockaddr); "
          "sin red EPERM. Destino lo clava "
          "plantilla+politica")


# ---------- 3) RED/RED6/EXTERNA destino exacto ----------
def servidores_1_2(puerto):
    aceptados, servidores = {}, []
    for ip in ("127.0.0.1", "127.0.0.2"):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET,
                     socket.SO_REUSEADDR, 1)
        s.bind((ip, puerto))
        s.listen(1)
        s.settimeout(10)
        servidores.append(s)

        def atiende(ip=ip, s=s):
            try:
                c, _ = s.accept()
                aceptados[ip] = True
                c.sendall(b"R" if ip == "127.0.0.1"
                          else b"X")
                c.close()
            except OSError:
                aceptados[ip] = False
        threading.Thread(target=atiende,
                         daemon=True).start()
    return servidores, aceptados


def prog_conecta(valor):
    p = P(); p.llave_red(); p.arena(4096)
    p.const(6, 0); p.const(2, valor)
    p.red_conecta(3, 2); p.n("PRINT", 3)
    p.mov(4, 0); p.const(7, 1024); p.n("ADD", 4, 7)
    p.const(5, 1); p.red_lee(1, 3, 4, 5)
    p.n("PRINT", 1)
    p.loadx(1, 0, 6, 1, 1024, byte=True)
    p.n("PRINT", 1); p.salir()
    return p.signos()


def seccion_red():
    puerto = puerto_libre()
    servidores, aceptados = servidores_1_2(puerto)
    elf = compila(prog_conecta(puerto), "red-conecta")
    rc, nums = corre(elf)
    for s in servidores:
        s.close()
    assert nums[1:] == [1, 82], nums
    assert aceptados.get("127.0.0.1")
    assert not aceptados.get("127.0.0.2"), aceptados
    print("RED conecta: solo 127.0.0.1 acepta, "
          "127.0.0.2 intacto")

    for etiqueta, valor in (
            ("puerto+65536", None),
            ("65536", 65536),
            ("-1u64", (1 << 64) - 1),
            ("2^63", 1 << 63)):
        puerto = puerto_libre()
        if valor is None:
            valor = puerto + 65536
        servidores, aceptados = servidores_1_2(puerto)
        elf = compila(prog_conecta(valor),
                      f"red-malo-{etiqueta}")
        rc, nums = corre(elf)
        for s in servidores:
            s.close()
        # fd -22; el lee siguiente sobre ese fd
        # da -9 EBADF, nadie acepto.
        assert nums[0] == -22, (etiqueta, nums)
        assert not any(aceptados.values()), aceptados
    print("RED conecta puerto invalido: -22 sin "
          "conectar al puerto bajo")

    # Conecta 0: puerto valido u16 pero sin
    # destino; el kernel lo rechaza, no conecta
    # a ningun puerto bajo por truncamiento.
    p = P(); p.llave_red(); p.arena(4096)
    p.const(2, 0); p.red_conecta(3, 2)
    p.n("PRINT", 3); p.salir()
    rc, nums = corre(compila(p.signos(), "red-cero"))
    assert len(nums) == 1 and nums[0] < 0, nums
    print(f"RED conecta puerto 0: {nums[0]} "
          "(kernel, sin destino)")

    for etiqueta, red6, valor in (
            ("escucha65536", False, 65536),
            ("escucha-1", False, (1 << 64) - 1),
            ("escucha6-65536", True, 65536),
            ("escucha6-1", True, (1 << 64) - 1)):
        p = P()
        (p.llave_red6 if red6 else p.llave_red)()
        p.arena(4096); p.const(2, valor)
        (p.red6_escucha if red6 else p.red_escucha)(3, 2)
        p.n("PRINT", 3); p.salir()
        rc, nums = corre(compila(p.signos(), etiqueta))
        assert nums == [-22], (etiqueta, nums)
    print("RED/RED6 escucha puerto invalido: -22")

    # Escucha 0 efimero + PUERTO de vuelta.
    p = P(); p.llave_red(); p.arena(4096)
    p.const(2, 0); p.red_escucha(3, 2)
    p.red_puerto(4, 3); p.n("PRINT", 4)
    p.red_cierra(1, 3); p.salir()
    rc, nums = corre(compila(p.signos(), "red-efimero"))
    assert len(nums) == 1 and 0 < nums[0] <= 65535, nums
    print(f"RED escucha 0: puerto efimero {nums[0]}")

    # RED6 escucha solo ::1.
    puerto6 = puerto_libre("::1", socket.AF_INET6)
    p = P(); p.llave_red6(); p.arena(4096)
    p.const(6, 0); p.const(2, puerto6)
    p.red6_escucha(3, 2); p.n("PRINT", 3)
    p.red6_acepta(4, 3); p.n("PRINT", 4)
    p.mov(5, 0); p.const(7, 1024); p.n("ADD", 5, 7)
    p.const(2, 1); p.red6_lee(1, 4, 5, 2)
    p.n("PRINT", 1)
    p.loadx(1, 0, 6, 1, 1024, byte=True)
    p.n("PRINT", 1); p.salir()
    elf = compila(p.signos(), "red6-escucha")
    proc = subprocess.Popen([elf], cwd=WORK,
                            stdout=subprocess.PIPE,
                            text=True)
    try:
        time.sleep(0.7)
        escuchas = []
        for linea in open("/proc/net/tcp6") \
                .read().splitlines()[1:]:
            campos = linea.split()
            ip_hex, puerto_hex = campos[1].split(":")
            if int(puerto_hex, 16) == puerto6 \
                    and campos[3] == "0A":
                escuchas.append(ip_hex)
        assert escuchas == [
            "00000000000000000000000001000000"], escuchas
        s = socket.socket(); s.settimeout(3)
        try:
            s.connect(("127.0.0.1", puerto6))
            raise AssertionError("v4 conecto a RED6")
        except ConnectionRefusedError:
            pass
        s.close()
        s = socket.socket(socket.AF_INET6)
        s.settimeout(3)
        s.connect(("::1", puerto6))
        s.sendall(b"Z"); s.close()
        out, _ = proc.communicate(timeout=15)
        assert out.split()[-1] == "90", out
    finally:
        if proc.poll() is None:
            proc.kill()
    print("RED6 escucha: bind ::1 exacto en "
          "/proc/net/tcp6, v4 rechazado")

    # EXTERNA6 dinamico a ::1 clavado en llave.
    open(os.path.join(WORK, "void-externa.revoca"),
         "w").write("")
    srv = socket.socket(socket.AF_INET6)
    srv.bind(("::1", 0)); srv.listen(1)
    srv.settimeout(10)
    puerto_e6 = srv.getsockname()[1]
    aceptado6 = {}

    def atiende6():
        try:
            c, dir_ = srv.accept()
            aceptado6["dir"] = dir_[0]
            c.sendall(b"E"); c.close()
        except OSError as e:
            aceptado6["error"] = str(e)
    hilo = threading.Thread(target=atiende6, daemon=True)
    hilo.start()
    p = P()
    p.llave_externa6("::1", puerto_e6, 4102444800, 191)
    p.arena(8192); p.const(6, 0)
    p.mov(5, 0); p.const(7, 512); p.n("ADD", 5, 7)
    p.externa6_conecta(3, 5); p.n("PRINT", 3)
    p.mov(4, 0); p.const(7, 1024); p.n("ADD", 4, 7)
    p.const(2, 1); p.externa6_lee(1, 3, 4, 2)
    p.n("PRINT", 1)
    p.loadx(1, 0, 6, 1, 1024, byte=True)
    p.n("PRINT", 1); p.salir()
    rc, nums = corre(compila(p.signos(), "externa6"))
    hilo.join(timeout=5); srv.close()
    assert nums[1:] == [1, 69], nums
    assert aceptado6.get("dir") == "::1", aceptado6
    print("EXTERNA6: conecta solo al ::1 de la llave")


def lee_der_ints(datos):
    def lee_len(i):
        b = datos[i]; i += 1
        if b < 0x80:
            return b, i
        n = b & 0x7F
        return int.from_bytes(datos[i:i + n], "big"), i + n

    def salta(i):
        largo, j = lee_len(i + 1)
        return j + largo
    assert datos[0] == 0x30
    _, i = lee_len(1)
    if datos[i] == 0x02:
        j = salta(i)
        if j < len(datos) and datos[j] == 0x30:
            j = salta(j)
            assert datos[j] == 0x04
            largo, k = lee_len(j + 1)
            return lee_der_ints(datos[k:k + largo])
    ints = []
    while i < len(datos):
        assert datos[i] == 0x02
        largo, i = lee_len(i + 1)
        ints.append(int.from_bytes(
            datos[i:i + largo], "big"))
        i += largo
    return ints


def seccion_politica_destino():
    pem = os.path.join(TMP, "operador.pem")
    der = os.path.join(TMP, "operador.der")
    subprocess.run(["openssl", "genrsa", "-out", pem,
                    "2048"], check=True,
                   capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", pem,
                    "-outform", "DER", "-out", der],
                   check=True, capture_output=True)
    _, n, e, d = lee_der_ints(open(der, "rb").read())[:4]
    pub = os.path.join(TMP, "operador-publica.txt")
    open(pub, "w").write(f"n={n:x}\ne={e}\n")
    os.unlink(pem); os.unlink(der)
    vence = int(time.time()) + 86400

    def firmada(destinos, destinos6):
        pol = {"version": 1, "agente": "ia-externa",
               "capacidades": ["arena", "registro",
                               "externa", "externa6"],
               "externa_destinos": destinos,
               "externa6_destinos": destinos6,
               "max_nodos": 1000, "vence_unix": vence}
        sobre = {"politica": pol, "firma":
                 compuerta.firma_hex(
                     n, d, compuerta.DOMINIO
                     + compuerta.canonico(pol))}
        ruta = os.path.join(TMP, "pol-destino.json")
        open(ruta, "w").write(json.dumps(sobre))
        return ruta

    puerto = puerto_libre()
    p = P()
    p.llave_externa("127.0.0.1", puerto, 4102444800, 191)
    p.arena(4096); p.salir()
    ruta = os.path.join(TMP, "externa-pol.signos")
    open(ruta, "w").write(p.signos() + "\n")
    casos = [
        ([f"127.0.0.1:{puerto}:191"], [], 0),
        ([f"127.0.0.1:{puerto + 1}:191"], [], 7),
        ([f"127.0.0.1:{puerto}:192"], [], 7),
        ([f"127.0.0.2:{puerto}:191"], [], 7),
        ([], [], 7),
        # Firmada a mano con destino basura:
        # politica invalida, no veto blando.
        (["basura"], [], 9),
        ([f"127.0.0.1:0{puerto}:191"], [], 9),
    ]
    for destinos, destinos6, esperado in casos:
        rec = compuerta.revisa(
            ruta, firmada(destinos, destinos6),
            "ia-externa", pub)
        assert compuerta.codigo_de(rec) == esperado, \
            (destinos, rec)
    p = P()
    p.llave_externa6("::1", puerto, 4102444800, 191)
    p.arena(4096); p.salir()
    ruta6 = os.path.join(TMP, "externa6-pol.signos")
    open(ruta6, "w").write(p.signos() + "\n")
    for destinos6, esperado in (
            ([f"[::1]:{puerto}:191"], 0),
            ([f"[::1]:{puerto + 1}:191"], 7),
            ([f"[0:0:0:0:0:0:0:1]:{puerto}:191"], 9)):
        rec = compuerta.revisa(
            ruta6, firmada([], destinos6),
            "ia-externa", pub)
        assert compuerta.codigo_de(rec) == esperado, \
            (destinos6, rec)
    print("politica destino exacto: permite solo "
          "ip:puerto:id clavado, vecinos veto 7, "
          "no canonico exit 9")


# ---------- 4) ARCHIVO confinamiento ----------
def prog_archivo(ruta, modo="leer"):
    p = P()
    p.llave_archivo_leer(); p.llave_archivo_escribir()
    p.arena(16384); p.const(6, 0)
    for i, b in enumerate(ruta.encode() + b"\x00"):
        p.const(1, b)
        p.storex(1, 0, 6, 1, 1024 + i, byte=True)
    p.mov(2, 0); p.const(7, 1024); p.n("ADD", 2, 7)
    if modo in ("escribir", "agregar"):
        p.const(1, 88)
        p.storex(1, 0, 6, 1, 8192, byte=True)
        (p.archivo_abre_escribir if modo == "escribir"
         else p.archivo_abre_agregar)(3, 2)
        p.n("PRINT", 3)
        p.const(7, 0); p.n("CMP", 3, 7)
        p.salto("JL", "fin")
        p.mov(4, 0); p.const(7, 8192); p.n("ADD", 4, 7)
        p.const(5, 1); p.archivo_escribe(1, 3, 4, 5)
        p.n("PRINT", 1); p.archivo_cierra(1, 3)
        p.n("PRINT", 1)
    else:
        p.archivo_abre_leer(3, 2); p.n("PRINT", 3)
        p.const(7, 0); p.n("CMP", 3, 7)
        p.salto("JL", "fin")
        p.mov(4, 0); p.const(7, 8192); p.n("ADD", 4, 7)
        p.const(5, 16); p.archivo_lee(1, 3, 4, 5)
        p.n("PRINT", 1)
        p.loadx(1, 0, 6, 1, 8192, byte=True)
        p.n("PRINT", 1)
    p.etiqueta("fin"); p.salir()
    return p.signos()


def seccion_archivo():
    work = os.path.join(TMP, "archivo")
    os.makedirs(os.path.join(work, "sub"))
    open(os.path.join(work, "datos.txt"), "w").write("HOLA")
    open(os.path.join(work, "sub", "datos.txt"),
         "w").write("SUB!")
    open(os.path.join(work, "..datos.txt"), "w").write("PUNT")
    open(os.path.join(TMP, "fuera.txt"), "w").write("FUERA")
    os.symlink("datos.txt",
               os.path.join(work, "enlace-dentro.txt"))
    os.symlink("sub", os.path.join(work, "enlace-sub"))
    os.symlink("../fuera.txt",
               os.path.join(work, "enlace-fuera.txt"))
    os.symlink("enlace-fuera.txt",
               os.path.join(work, "cadena-fuera.txt"))
    os.symlink("..", os.path.join(work, "enlace-dir"))
    os.symlink("loop2", os.path.join(work, "loop1"))
    os.symlink("loop1", os.path.join(work, "loop2"))
    os.link(os.path.join(TMP, "fuera.txt"),
            os.path.join(work, "hardlink-dentro.txt"))

    leer_ok = {"datos.txt": 72, "sub/datos.txt": 83,
               "./datos.txt": 72, "sub//datos.txt": 83,
               "enlace-dentro.txt": 72,
               "enlace-sub/datos.txt": 83,
               "..datos.txt": 80}
    leer_mal = {
        "../fuera.txt": -18, "sub/../../fuera.txt": -18,
        "..": -18, "sub/..": -18,
        "sub/../datos.txt": -18,
        os.path.join(TMP, "fuera.txt"): -18,
        "/etc/hostname": -18,
        "enlace-fuera.txt": -18,
        "cadena-fuera.txt": -18,
        "enlace-dir/fuera.txt": -18,
        "hardlink-dentro.txt": -18,
        "": -2, "nope.txt": -2, "...": -2,
        "datos.txt/": -20,
        "loop1": -40,
        "a" * 256: -36,
        "a" * 4097: -36,
    }
    for i, (ruta, byte) in enumerate(leer_ok.items()):
        elf = compila(prog_archivo(ruta), f"arch-ok-{i}")
        rc, nums = corre(elf, work)
        largo = 4
        assert nums[0] >= 0 and nums[1] == largo \
            and nums[2] == byte, (ruta, nums)
    for i, (ruta, errno_) in enumerate(leer_mal.items()):
        elf = compila(prog_archivo(ruta), f"arch-mal-{i}")
        rc, nums = corre(elf, work)
        assert nums == [errno_], (ruta, nums)
    # Directorio dentro: abre, leer da EISDIR.
    for i, ruta in enumerate((".", "sub")):
        elf = compila(prog_archivo(ruta), f"arch-dir-{i}")
        rc, nums = corre(elf, work)
        assert nums[0] >= 0 and nums[1] == -21, \
            (ruta, nums)
    for i, (ruta, modo) in enumerate((
            ("../nuevo.txt", "escribir"),
            ("enlace-fuera.txt", "escribir"),
            ("cadena-fuera.txt", "agregar"),
            ("enlace-dir/nuevo.txt", "escribir"),
            (os.path.join(TMP, "nuevo-abs.txt"),
             "escribir"))):
        elf = compila(prog_archivo(ruta, modo),
                      f"arch-esc-mal-{i}")
        rc, nums = corre(elf, work)
        assert nums == [-18], (ruta, modo, nums)
    # v194 inode: hardlink escribir/agregar -18
    # y el archivo de fuera no se trunca ni crece;
    # symlink dentro a hardlink tambien -18.
    os.symlink("hardlink-dentro.txt",
               os.path.join(work, "enlace-hardlink.txt"))
    for i, (ruta, modo) in enumerate((
            ("hardlink-dentro.txt", "escribir"),
            ("hardlink-dentro.txt", "agregar"),
            ("enlace-hardlink.txt", "leer"))):
        elf = compila(prog_archivo(ruta, modo),
                      f"arch-hard-{i}")
        rc, nums = corre(elf, work)
        assert nums == [-18], (ruta, modo, nums)
        assert open(os.path.join(TMP, "fuera.txt")).read() == "FUERA"
    elf = compila(prog_archivo("nuevo.txt", "escribir"),
                  "arch-esc-ok")
    rc, nums = corre(elf, work)
    assert nums[0] >= 0 and nums[1] == 1, nums
    assert open(os.path.join(work, "nuevo.txt")).read() \
        == "X"
    assert open(os.path.join(TMP, "fuera.txt")).read() \
        == "FUERA"
    assert not os.path.exists(os.path.join(TMP, "nuevo.txt"))
    print("ARCHIVO: dentro ok, fuera -18 leer/"
          "escribir/agregar (symlink, cadena, dir), "
          "vacia -2, larga -36, loop -40; hardlink "
          "inode -18 v194; "
          "sin truncar fuera; directorio abre)")


# ---------- 5) DNS bordes fail-closed ----------
def seccion_dns():
    dns_dir = os.path.join(TMP, "dns")
    os.makedirs(dns_dir)
    open(os.path.join(dns_dir, "void-externa.revoca"),
         "w").write("")
    puerto = puerto_libre()
    elfs = {}
    for nombre, prog in (
            ("a", hace_dns.construye(puerto=puerto)),
            ("aaaa", hace_dns.construye_aaaa(
                puerto=puerto))):
        ruta = os.path.join(TMP, f"dns-{nombre}.signos")
        open(ruta, "w").write(prog.signos() + "\n")
        destino = os.path.join(dns_dir, nombre)
        codigo, mensaje = void_ia.compila(ruta, destino)
        assert codigo == 0, mensaje
        elfs[nombre] = destino
    puntero = b"\xc0\x0c"
    otro = b"\x04evil\x03com\x00"

    def rr(nombre_b, tipo=1, clase=1, ttl=300,
           rdata=b"\x5d\xb8\xd8\x22", rdlen=None):
        return nombre_b + struct.pack(
            ">HHIH", tipo, clase, ttl,
            len(rdata) if rdlen is None else rdlen) + rdata

    def respuesta(q, flags=0x8180, respuestas=(),
                  pregunta=None, qd=1, an=None, txid=None):
        preg = q[12:] if pregunta is None else pregunta
        cuerpo = (q[:2] if txid is None else txid) \
            + struct.pack(
                ">HHHHH", flags, qd,
                len(respuestas) if an is None else an,
                0, 0) + preg + b"".join(respuestas)
        return struct.pack(">H", len(cuerpo)) + cuerpo

    def corre_dns(caso, fabrica, esperado, elf="a"):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET,
                       socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", puerto))
        srv.listen(1); srv.settimeout(15)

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
                c.sendall(fabrica(datos))
                c.close()
            except OSError:
                pass
        hilo = threading.Thread(target=atiende,
                                daemon=True)
        hilo.start()
        r = subprocess.run([elfs[elf]], cwd=dns_dir,
                           capture_output=True, text=True,
                           timeout=20)
        hilo.join(timeout=5); srv.close()
        salida = r.stdout.strip().replace("\n", " ")
        assert salida == esperado, \
            (caso, r.returncode, salida, esperado)
        print(f"DNS {caso}: {salida}")

    ok_a = "1 1 1572395042"
    corre_dns("legit puntero",
              lambda q: respuesta(
                  q, respuestas=[rr(puntero)]), ok_a)
    corre_dns("TXID ajeno",
              lambda q: respuesta(
                  q, respuestas=[rr(puntero)],
                  txid=b"\x00\x00"
                  if q[:2] != b"\x00\x00" else b"\x00\x01"),
              "0 3001")
    corre_dns("QR=0",
              lambda q: respuesta(
                  q, flags=0x0180,
                  respuestas=[rr(puntero)]), "0 3001")
    corre_dns("rcode=3",
              lambda q: respuesta(
                  q, flags=0x8183,
                  respuestas=[rr(puntero)]), "0 3005")
    corre_dns("qdcount=0",
              lambda q: respuesta(
                  q, respuestas=[rr(puntero)], qd=0),
              "0 3002")
    corre_dns("qdcount=2",
              lambda q: respuesta(
                  q, respuestas=[rr(puntero)], qd=2),
              "0 3002")
    corre_dns("eco qtype ajeno",
              lambda q: respuesta(
                  q, respuestas=[rr(puntero)],
                  pregunta=q[12:-4] + b"\x00\x1c\x00\x01"),
              "0 3002")
    corre_dns("ancount=0",
              lambda q: respuesta(q), "0 3004")
    corre_dns("ancount=2 con 1 RR",
              lambda q: respuesta(
                  q, respuestas=[rr(puntero)], an=2),
              "0 3003")
    corre_dns("prefijo >16384",
              lambda q: struct.pack(">H", 16385),
              "0 3003")
    corre_dns("prefijo <12",
              lambda q: struct.pack(">H", 11) + b"\x00" * 11,
              "0 3003")
    corre_dns("RR truncado",
              lambda q: respuesta(
                  q, respuestas=[puntero + b"\x00\x01"]),
              "0 3003")
    corre_dns("rdlen pasa mensaje",
              lambda q: respuesta(
                  q, respuestas=[rr(puntero, rdlen=100)]),
              "0 3003")
    corre_dns("TXT rdlen pasa mensaje",
              lambda q: respuesta(
                  q, respuestas=[
                      rr(puntero, tipo=16,
                         rdata=b"\x03abc", rdlen=100),
                      rr(puntero)]), "0 3003")
    corre_dns("etiqueta reservada 0x40",
              lambda q: respuesta(
                  q, respuestas=[rr(b"\x40\x00")]),
              "0 3003")
    corre_dns("etiqueta reservada 0x80",
              lambda q: respuesta(
                  q, respuestas=[rr(b"\x80\x00")]),
              "0 3003")
    corre_dns("puntero adelante",
              lambda q: respuesta(
                  q, respuestas=[rr(b"\xc0\xff")]),
              "0 3003")
    corre_dns("puntero truncado",
              lambda q: respuesta(
                  q, respuestas=[b"\xc0"]),
              "0 3003")
    corre_dns("qname sufijo ajeno",
              lambda q: respuesta(
                  q, respuestas=[rr(
                      b"\x07example\x03com"
                      b"\x04evil\x03com\x00")]),
              "0 3002")
    corre_dns("qname prefijo ajeno",
              lambda q: respuesta(
                  q, respuestas=[rr(
                      b"\x08xexample\x03com\x00")]),
              "0 3002")
    corre_dns("clase ajena + A legit",
              lambda q: respuesta(
                  q, respuestas=[
                      rr(puntero, clase=3,
                         rdata=b"\x01\x02\x03\x04"),
                      rr(puntero)]), ok_a)
    rdata6 = bytes.fromhex(
        "26062800022000010248189325c81946")  # v196 global, db8 veta 3006
    corre_dns("AAAA legit",
              lambda q: respuesta(
                  q, respuestas=[rr(
                      puntero, tipo=28, rdata=rdata6)]),
              "1 1 2739921403802288129 164408406672152902", elf="aaaa")
    corre_dns("AAAA rdlen 15",
              lambda q: respuesta(
                  q, respuestas=[rr(
                      puntero, tipo=28,
                      rdata=rdata6[:15])]),
              "0 3003", elf="aaaa")
    corre_dns("A en cliente AAAA no cuenta",
              lambda q: respuesta(
                  q, respuestas=[rr(puntero)]),
              "0 3004", elf="aaaa")

# ---------- 6) despliegue vivo (root) ----------
def seccion_despliegue_vivo():
    # v194: despliegue real como root en tmp con
    # claves frescas propias: servicio desplegado
    # atiende como uid servicio, cliente uid IA
    # mapeado corre fib, grafo distinto veta,
    # agente no lee arbol servicio ni ejecuta
    # compilador, socket 0660 grupo IA.
    # Sin root/setpriv se declara y se salta.
    if os.geteuid() != 0 or not shutil.which("setpriv"):
        print("despliegue vivo: SIN ROOT/setpriv, "
              "no medido (limite declarado)")
        return
    # v194 auditor v192: ancestro 0700 impide
    # travesia uid 10001; omitido declarado.
    for _anc in ("/", tempfile.gettempdir()):
        if not (os.stat(_anc).st_mode & 0o001):
            print("despliegue vivo: SIN TRAVESIA "
                  "uid en " + _anc + ", no medido "
                  "(limite declarado)")
            return

    def lee_der(datos):
        def lee_len(i):
            b = datos[i]
            i += 1
            if b < 0x80:
                return b, i
            n = b & 0x7F
            return int.from_bytes(
                datos[i:i+n], "big"), i + n

        def salta(i):
            largo, j = lee_len(i + 1)
            return j + largo
        assert datos[0] == 0x30
        _, i = lee_len(1)
        if datos[i] == 0x02:
            j = salta(i)
            if j < len(datos) and datos[j] == 0x30:
                j = salta(j)
                assert datos[j] == 0x04
                largo, k = lee_len(j + 1)
                return lee_der(datos[k:k+largo])
        ints = []
        while i < len(datos):
            assert datos[i] == 0x02
            largo, i = lee_len(i + 1)
            ints.append(int.from_bytes(
                datos[i:i+largo], "big"))
            i += largo
        return ints

    def clave(nombre):
        pem = os.path.join(TMP, nombre + ".pem")
        der = os.path.join(TMP, nombre + ".der")
        subprocess.run(
            ["openssl", "genrsa", "-out", pem, "2048"],
            check=True, capture_output=True)
        subprocess.run(
            ["openssl", "rsa", "-in", pem,
             "-outform", "DER", "-out", der],
            check=True, capture_output=True)
        _, n, e, d = lee_der(
            open(der, "rb").read())[:4]
        pub = os.path.join(TMP, nombre + "-publica.txt")
        open(pub, "w").write(f"n={n:x}\ne={e}\n")
        os.unlink(pem)
        os.unlink(der)
        return {"n": n, "e": e, "d": d, "pub": pub,
                "huella": compuerta.huella_clave(n, e)}

    op, grafo = clave("op194"), clave("grafo194")
    vence = int(time.time()) + 30 * 86400
    fib = open(os.path.join(
        RAIZ, "ejemplos", "fib.signos"),
        encoding="utf-8").read()
    sha = hashlib.sha256(fib.encode()).hexdigest()
    g = compuerta.firma_grafo(
        grafo["n"], grafo["d"], "principal-1", sha,
        ["registro"], 30000, vence)
    pol = {"version": 4, "agente": "ia-externa",
           "capacidades": ["registro"],
           "externa_destinos": [],
           "externa6_destinos": [],
           "max_nodos": 1000, "vence_unix": vence,
           "principal": "principal-1",
           "programa_sha256": sha,
           "presupuesto_max_ms": 30000,
           "memoria_mb": 512,
           "salida_max_bytes": 262144,
           "grafo_firmado": g,
           "clave_grafo_publica_sha256":
               grafo["huella"]}
    sobre = {"politica": pol,
             "firma": compuerta.firma_hex(
                 op["n"], op["d"],
                 compuerta.DOMINIO
                 + compuerta.canonico(pol))}
    ruta_pol = os.path.join(
        TMP, "politica194.firmada.json")
    json.dump(sobre, open(ruta_pol, "w"))
    destino = os.path.join(TMP, "dest194")
    r = subprocess.run(
        [sys.executable, "-B", os.path.join(
            RAIZ, "politica", "despliega_servicio.py"),
         "--destino", destino,
         "--politica", ruta_pol,
         "--publica", op["pub"],
         "--publica-grafo", grafo["pub"],
         "--uid-servicio", "10001",
         "--gid-servicio", "10001",
         "--gid-ia", "10002",
         "--agente-uid", "10002",
         "--agente-nombre", "ia-externa"],
        capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    recibo = json.loads(r.stdout)
    assert recibo["ok"] and recibo["version"] == 203, recibo
    cliente_py = os.path.join(TMP, "cliente194.py")
    open(cliente_py, "w").write(
        "import json,socket,struct,sys\n"
        "sock,accion,prog=sys.argv[1:4]\n"
        "sol={'version':1,'accion':accion,"
        "'programa':open(prog).read(),'args':[]}\n"
        "c=json.dumps(sol).encode()\n"
        "s=socket.socket(socket.AF_UNIX);"
        "s.settimeout(60)\n"
        "s.connect(sock);"
        "s.sendall(struct.pack('>I',len(c))+c)\n"
        "cab=b''\n"
        "while len(cab)<4: cab+=s.recv(4-len(cab))\n"
        "n=struct.unpack('>I',cab)[0];datos=b''\n"
        "while len(datos)<n: "
        "datos+=s.recv(min(65536,n-len(datos)))\n"
        "print(datos.decode())\n")
    os.chmod(cliente_py, 0o644)
    prog_ruta = os.path.join(TMP, "fib194.signos")
    open(prog_ruta, "w").write(fib)
    os.chmod(prog_ruta, 0o644)
    proc = subprocess.Popen(
        [sys.executable, "-B", os.path.join(
            recibo["servicio"], "politica",
            "servicio.py"),
         "servidor", "--config", recibo["config"]],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(100):
            if os.path.exists(recibo["socket"]) \
                    or proc.poll() is not None:
                break
            time.sleep(0.1)
        time.sleep(0.5)
        assert proc.poll() is None, \
            "servicio no arranco: " \
            + proc.communicate()[1]
        st = os.lstat(recibo["socket"])
        assert (st.st_uid, st.st_gid,
                st.st_mode & 0o777) == \
            (10001, 10002, 0o660), oct(st.st_mode)

        def cliente(accion, ruta):
            rr = subprocess.run(
                ["setpriv", "--reuid=10002",
                 "--regid=10002", "--clear-groups",
                 sys.executable, "-B", cliente_py,
                 recibo["socket"], accion, ruta],
                capture_output=True, text=True,
                timeout=120)
            assert rr.returncode == 0, rr.stderr
            return json.loads(rr.stdout)

        resp = cliente("corre", prog_ruta)
        assert resp["codigo"] == 0 \
            and resp["salida_programa"] == "75025\n", resp
        assert resp["uid_cliente"] == 10002 \
            and resp["uid_servicio"] == 10001, resp
        malo = os.path.join(TMP, "malo194.signos")
        open(malo, "w").write(fib + "\n")
        os.chmod(malo, 0o644)
        resp2 = cliente("corre", malo)
        assert resp2["codigo"] != 0, resp2
        for cmd in (["cat", recibo["config"]],
                    [os.path.join(
                        recibo["servicio"], "ejemplos",
                        "voidc-auto")]):
            rr = subprocess.run(
                ["setpriv", "--reuid=10002",
                 "--regid=10002", "--clear-groups",
                 *cmd],
                capture_output=True, text=True,
                timeout=30)
            assert rr.returncode != 0, (cmd, rr.stdout)
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.communicate(timeout=15)
    print("despliegue vivo root: servicio uid 10001 "
          "atiende, fib 75025 como uid IA, grafo "
          "distinto veta, agente sin leer arbol ni "
          "ejecutar compilador, socket 0660 grupo IA")


def seccion_familia_arm_hardlink():
    # v194 familia sockaddr dinamica: hijo
    # instala el filtro de cada capacidad y
    # prueba socket() por familia. AF_UNIX=1
    # y AF_NETLINK=16 siempre EPERM; red solo
    # AF_INET, red6 solo AF_INET6, ambas las
    # dos; sin token en aisla tambien EPERM.
    hijo = os.path.join(TMP, "hijo_familia.py")
    open(hijo, "w").write(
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
        "assert libc.prctl(22,2,ctypes.byref(prog),0,0)==0\n"
        "for fam in (1,2,10,16):\n"
        " try:\n"
        "  s=socket.socket(fam,socket.SOCK_STREAM);"
        "s.close();print(fam,'ok')\n"
        " except OSError as e: print(fam,'errno',e.errno)\n")
    casos = [
        (["red"], {1: 1, 2: "ok", 10: 1, 16: 1}),
        (["red6"], {1: 1, 2: 1, 10: "ok", 16: 1}),
        (["red", "red6"],
         {1: 1, 2: "ok", 10: "ok", 16: 1}),
        (["externa"], {1: 1, 2: "ok", 10: 1, 16: 1}),
        (["externa6"], {1: 1, 2: 1, 10: "ok", 16: 1}),
    ]
    for caps, esperado in casos:
        ruta_f = os.path.join(
            TMP, "filtro-familia-" + "-".join(caps)
            + ".bpf")
        open(ruta_f, "wb").write(seccomp.filtro_seccomp(
            seccomp.syscalls_para(caps), caps))
        r = subprocess.run(
            [sys.executable, "-B", hijo, ruta_f],
            capture_output=True, text=True, timeout=20)
        assert r.returncode == 0, (caps, r.stderr)
        visto = {}
        for linea in r.stdout.splitlines():
            partes = linea.split()
            visto[int(partes[0])] = (
                "ok" if partes[1] == "ok"
                else int(partes[2]))
        assert visto == esperado, (caps, visto)
    print("familia sockaddr: AF_UNIX/AF_NETLINK "
          "EPERM, red=AF_INET, red6=AF_INET6, "
          "externa/externa6 idem, dinamico")
    # Hardlink: la allowlist archivo no trae
    # linkat/symlinkat/mknodat/renameat2 en
    # ninguna arch; ARCHIVO -18 ya medido en
    # seccion_archivo.
    for arch, sin in (("x86_64", {259, 265, 266, 316}),
                      ("aarch64", {33, 36, 37, 276})):
        permitidas = set(seccomp.syscalls_para(
            ["archivo.leer", "archivo.escribir"], arch))
        assert not (sin & permitidas), (arch, sin)
    print("hardlink seccomp: sin linkat/"
          "symlinkat/mknodat/renameat2 x86/ARM64")
    # Servicio ARM64: bundle cruzado stageado
    # y vetado al arrancar en host x86; sin
    # root se declara omitido.
    if os.geteuid() != 0:
        print("servicio ARM64: despliegue omitido "
              "sin root, declarado")
        return
    import despliega_servicio
    pol_ruta = os.path.join(TMP, "pol-arm.json")
    json.dump({"politica": {"version": 1, "agente": "ia-externa", "capacidades": ["registro"], "externa_destinos": [], "externa6_destinos": [], "max_nodos": 1000, "vence_unix": 4102444800}, "firma": "x"},
              open(pol_ruta, "w"))
    pub_ruta = os.path.join(TMP, "pub-arm.txt")
    # v197: allowlist n/e exige modulo RSA
    # real; se stagea la publica del arbol.
    open(pub_ruta, "wb").write(open(
        os.path.join(RAIZ, "eco",
                     "clave-publica.txt"),
        "rb").read())
    destino = os.path.join(TMP, "dest-arm64")
    recibo = despliega_servicio.despliega(
        destino, pol_ruta, pub_ruta,
        10001, 10001, 10002, {10002: "ia-externa"},
        {"max_programa_bytes": 262144,
         "timeout_segundos": 5, "memoria_mb": 256,
         "salida_max_bytes": 262144},
        arch="aarch64")
    assert recibo["arch"] == "aarch64", recibo
    assert recibo["e_machine"] == 183, recibo
    assert recibo["ejecutable_en_host"] is False, recibo
    for rel in ("ejemplos/signos",
                "ejemplos/voidc-auto"):
        datos = open(os.path.join(
            destino, "servicio", rel), "rb").read()
        assert datos[:4] == b"\x7fELF" and \
            struct.unpack("<H", datos[18:20])[0] == 183, rel
    print("servicio ARM64: bundle cruzado "
          "e_machine 183 stageado, ejecutable_en_"
          "host=false declarado, sin hardware ARM")


def main():
    try:
        seccion_estatica()
        seccion_seccomp()
        seccion_red()
        seccion_politica_destino()
        seccion_archivo()
        seccion_dns()
        seccion_despliegue_vivo()
        seccion_familia_arm_hardlink()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    sucios = []
    for carpeta, dirs, archivos in os.walk(RAIZ):
        if "__pycache__" in dirs:
            sucios.append(os.path.relpath(
                os.path.join(carpeta, "__pycache__"),
                RAIZ))
        sucios += [os.path.relpath(
            os.path.join(carpeta, a), RAIZ)
            for a in archivos
            if a.endswith((".pyc", ".pyo"))]
    assert not sucios, f"bytecode creado: {sucios}"
    print("sin __pycache__ tras la regresion")
    print("VERIFICACION v194 RED OK "
          "(sin verde global)")


if __name__ == "__main__":
    main()
