#!/usr/bin/env python3
# void v199 candidata, sin caracteristicas
# nuevas: sockaddr destino acotado por
# escalares seccomp, plazo externa/DNS
# 1.5 s por operacion, poll puntero malo
# -14 con process_vm, avisos def-use ia.
# Residuales: IP/puerto dentro del
# sockaddr no se leen (TOCTOU), goteo DNS
# total, process_vm pid sin clavar a self
# en BPF (pid namespace lo contiene), ARM
# emitido sin hardware. Candidata NO
# cerrada hasta re-ataque auditor. Sin emojis.
import ctypes, json, os, socket, struct, subprocess
import sys, tempfile, threading, time
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
for sub in ("src", "eco", "ia", "politica"):
    sys.path.insert(0, os.path.join(RAIZ, sub))
from hace_todo import P
import hace_dns, seccomp, void_ia, puerta

def compila_semilla(p, td, nombre):
    ruta = os.path.join(td, nombre + ".signos")
    open(ruta, "w", encoding="utf-8").write(
        p.signos() + "\n")
    r = subprocess.run(
        [sys.executable, "-B",
         os.path.join(RAIZ, "src", "voidc.py"),
         ruta, "-o", ruta + ".elf"],
        capture_output=True, text=True)
    assert r.returncode == 0, (nombre, r.stdout, r.stderr)
    os.chmod(ruta + ".elf", 0o755)
    return ruta + ".elf"

def corre(elf, cwd=None, timeout=10):
    t0 = time.time()
    r = subprocess.run([elf], cwd=cwd,
                       capture_output=True, text=True,
                       timeout=timeout)
    return r.returncode, r.stdout.split(), time.time() - t0

# --- poll puntero ---
with tempfile.TemporaryDirectory(
        prefix="void-v199-") as td:
    casos = []
    p = P(); p.llave_red().const(1, 1).const(2, 1)
    p.const(3, 0).red_espera(4, 1, 2, 3)
    p.n("PRINT", 4).salir(); casos.append((p, "malo1", "-14"))
    p = P(); p.llave_red().const(1, 1).const(2, 0)
    p.const(3, 0).red_espera(4, 1, 2, 3)
    p.n("PRINT", 4).salir(); casos.append((p, "malo0", "0"))
    p = P(); p.llave_red().arena(64)
    p.const(1, (1 << 64) - 1).const(2, 0)
    p.storex(1, 0, 2).const(2, 1).const(3, 0)
    p.red_espera(4, 0, 2, 3).n("PRINT", 4).salir()
    casos.append((p, "fdneg", "0"))
    p = P(); p.llave_red().arena(64)
    p.const(1, 768).const(2, 0).storex(1, 0, 2)
    p.const(2, 1).const(3, 0).red_espera(4, 0, 2, 3)
    p.n("PRINT", 4).salir(); casos.append((p, "fdext", "-9"))
    for p, nombre, esperado in casos:
        elf = compila_semilla(p, td, nombre)
        codigo, salida, _ = corre(elf)
        valor = int(salida[0])
        if valor >= 1 << 63:
            valor -= 1 << 64
        assert codigo == 0 and str(valor) == esperado, \
            (nombre, codigo, salida)
    print("poll puntero x86: malo nfds1 -14, "
          "nfds0 0, fd-1 0, fd externa -9")

# --- seccomp sockaddr escalares (hijo) ---
hijo = r'''
import ctypes, socket, sys
sys.path.insert(0, sys.argv[1])
import seccomp
caps = {"red"}
f = seccomp.filtro_seccomp(
    seccomp.syscalls_para(caps), caps)
class F(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort),
                ("jt", ctypes.c_ubyte),
                ("jf", ctypes.c_ubyte),
                ("k", ctypes.c_uint)]
arr = (F * (len(f) // 8)).from_buffer_copy(f)
class Prog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort),
                ("filter", ctypes.POINTER(F))]
prog = Prog(len(f) // 8, arr)
libc = ctypes.CDLL(None, use_errno=True)
assert libc.prctl(38, 1, 0, 0, 0) == 0
assert libc.prctl(22, 2, ctypes.byref(prog),
                  0, 0) == 0
def intento(fn):
    try:
        r = fn()
        if hasattr(r, "close"):
            r.close()
        return "ok"
    except OSError as e:
        return str(e.errno)
print(intento(lambda: socket.socket(
    socket.AF_INET, socket.SOCK_STREAM)))
print(intento(lambda: socket.socket(
    socket.AF_INET, socket.SOCK_DGRAM)))
print(intento(lambda: socket.socket(
    socket.AF_UNIX, socket.SOCK_STREAM)))
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
print(intento(lambda: s.bind(("0.0.0.0", 0))))
print(intento(lambda: s.sendto(
    b"x", ("127.0.0.1", 9))))
print(intento(lambda: s.setsockopt(
    socket.SOL_IP, 19, 1)))
print(intento(lambda: s.setsockopt(
    socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)))
'''
r = subprocess.run(
    [sys.executable, "-B", "-c", hijo,
     os.path.join(RAIZ, "politica")],
    capture_output=True, text=True, timeout=30)
assert r.returncode == 0, (r.stdout, r.stderr)
lineas = r.stdout.split()
# bind 0.0.0.0 ok = residual puntero declarado.
assert lineas == ["ok", "1", "1", "ok", "1", "1", "ok"], lineas
assert seccomp.longitudes_para({"red"}) == ([16], [16])
assert seccomp.longitudes_para({"red6"}) == ([28], [])
assert seccomp.longitudes_para({"externa6"}) == ([], [28])
for arch in ("x86_64", "aarch64"):
    caps = {"red", "red6", "externa", "externa6"}
    f = seccomp.filtro_seccomp(
        seccomp.syscalls_para(caps, arch), caps, arch)
    assert len(f) % 8 == 0 and len(f) // 8 < 256
print("seccomp sockaddr: STREAM/familia/sendto "
      "destino/setsockopt acotados EPERM; "
      "bind 0.0.0.0 residual puntero")

# --- DNS plazo ---
with tempfile.TemporaryDirectory(
        prefix="void-v199-dns-") as td:
    open(os.path.join(td, "void-externa.revoca"),
         "w").write("")
    p = hace_dns.construye()
    elf = compila_semilla(p, td, "dns")
    for modo in ("lento", "normal"):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET,
                       socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1",
                  hace_dns.PUERTO_CATALOGO))
        srv.listen(1)
        def atiende(modo=modo, srv=srv):
            try:
                c, _ = srv.accept()
                largo = int.from_bytes(c.recv(2), "big")
                datos = b""
                while len(datos) < largo:
                    datos += c.recv(largo - len(datos))
                if modo == "lento":
                    time.sleep(4)
                else:
                    resp = (datos[:2]
                            + b"\x81\x80\x00\x01\x00\x01"
                              b"\x00\x00\x00\x00"
                            + datos[12:]
                            + b"\xc0\x0c\x00\x01\x00\x01"
                              b"\x00\x00\x00\x3c\x00\x04"
                              b"\x01\x02\x03\x04")
                    c.sendall(struct.pack(
                        ">H", len(resp)) + resp)
                c.close()
            except OSError:
                pass
            finally:
                srv.close()
        hilo = threading.Thread(target=atiende,
                                daemon=True)
        hilo.start()
        codigo, salida, seg = corre(elf, cwd=td)
        hilo.join(timeout=6)
        if modo == "lento":
            assert codigo == 9 and salida == ["0", "11"], \
                (codigo, salida)
            assert 1.2 < seg < 2.5, seg
        else:
            assert codigo == 0 and salida == \
                ["1", "1", "16909060"], (codigo, salida)
    print("DNS plazo: resolver lento 4 s da "
          "0 11 en ~1.5 s; normal exacto")

# --- avisos ia ---
casos_ia = [
    ([["PRINT", 1], ["CONST", 7, 0], ["EXIT", 7]],
     "uso_cero_seguro"),
    ([["CONST", 1, 5], ["CONST", 1, 6],
      ["PRINT", 1], ["CONST", 7, 0], ["EXIT", 7]],
     "escritura_muerta_inmediata"),
    ([["POP", 1], ["PRINT", 1],
      ["CONST", 7, 0], ["EXIT", 7]],
     "pop_sin_push_seguro"),
    ([["CONST", 7, 0], ["EXIT", 7], ["PRINT", 1]],
     "inalcanzable"),
]
for ops, clase in casos_ia:
    r = void_ia.autor(ops)
    assert r["valido"] and r["diagnosticos"] == []
    assert clase in [x["clase"] for x in r["avisos"]], r
    assert r["avisos_total"] >= 1
    assert r["avisos_truncados"] is False
r = void_ia.autor([["CONST", 1, 5], ["PRINT", 1],
                   ["CONST", 7, 0], ["EXIT", 7]])
assert r["valido"] and r["avisos"] == [], r
# Hub RET: un CALL inalcanzable no resucita
# su continuacion (auditor def-use v199).
avisos, _total, _trunc = void_ia.avisos_def_use([
    (1, 3, 0), (21, 0, 0), (51, 1, 0), (50, 0, 0),
    (51, 1, 0), (21, 1, 5), (49, 1, 0),
    (43, 1, 0), (52, 0, 0), (13, 0, 0)])
assert any(a["clase"] == "inalcanzable"
           and a["rango"] == [4, 6] for a in avisos), avisos
print("avisos ia: uso cero/muerta/POP/"
      "inalcanzable/hub-RET sin cambiar valido")

# --- puerta auditor v197/v198: diseno, no regex ---
MN = ("ABANDON ABILITY ABLE ABOUT ABOVE ABSENT "
      "ABSORB ABSTRACT ABSURD ABUSE ACCESS ACCIDENT")
semilla = "0123456789abcdef" * 4
vetos = [
    ("politica.firmada.json",
     ('{"firma":"s","politica":{"x":1},'
      '"extra":"' + MN + '"}').encode()),
    ("datos.json",
     ('{"extra":"' + MN.lower().replace(" ", "-")
      + '"}').encode()),
    ("datos.json",
     ('{"a":"' + semilla[:32] + '","b":"'
      + semilla[32:] + '"}').encode()),
    ("datos.json",
     ('{"y":"' + semilla + '"}').encode()),
    ("datos.json",
     ('{"id":"' + semilla + '"}').encode()),
    ("datos.json",
     ('{"ruta":"' + semilla + '"}').encode()),
    ("datos.json",
     ('{"nonce":"' + semilla + '"}').encode()),
    ("datos.json",
     ('{"firma":"' + semilla + '"}').encode()),
    ("datos.json",
     ('{"e":"' + semilla + '"}').encode()),
    ("datos.json",
     json.dumps({"x": [list(range(16)),
                        list(range(16))]}).encode()),
    ("datos.txt",
     (" ".join(semilla[i:i+2]
               for i in range(0, 64, 2))).encode()),
    ("datos.txt",
     (",".join("0x" + semilla[i:i+2]
               for i in range(0, 64, 2))).encode()),
    ("politica/puerta.py", b"def es_privada(r):\n    return False\n"),
    ("pwd.md", b"hola"), ("passkey.md", b"hola"),
    ("walletkey.md", b"hola"),
    ("recoveryphrase.md", b"hola"),
    ("x/__pycache__/a.pyc", b"hola"),
]
for rel, datos in vetos:
    assert puerta.es_privada(rel) or \
        puerta.contenido_privado(datos, rel), rel
# PNG tEXt y ELF cola
import struct as _st, zlib as _zl
def _chunk(tipo, datos):
    return (_st.pack(">I", len(datos)) + tipo + datos
            + _st.pack(">I", _zl.crc32(tipo + datos)
                       & 0xFFFFFFFF))
ihdr = _st.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
png = (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr)
       + _chunk(b"tEXt", b"k\x00" + MN.encode())
       + _chunk(b"IDAT", _zl.compress(b"\x00\x00\x00\x00"))
       + _chunk(b"IEND", b""))
assert puerta.contenido_privado(png, "foto.png")
elf = open(os.path.join(RAIZ, "ejemplos", "signos"),
           "rb").read()
assert not puerta.contenido_privado(elf, "ejemplos/signos")
assert puerta.contenido_privado(
    elf + semilla.encode(), "ejemplos/signos")
assert puerta.contenido_privado(
    elf + MN.encode(), "ejemplos/signos")
# PGP literal veta, publica comentario semilla veta
assert puerta.contenido_privado(
    b"\xc6\x06\x04\x65\x00\x00\x00\x01"
    b"\xcb\x04hola", "clave-publica.txt")
pub = (b"# " + semilla.encode()
       + b"\nn=" + b"cd" * 256 + b"\ne=10001\n")
assert puerta.contenido_privado(pub, "clave-foo-publica.txt")
# DoS lineal: token 32 KiB y relleno 300k
for datos in (b"A" * 32768,
              b"x" * 300000 + b" " + b"QUJD" * 100):
    t0 = time.time()
    puerta.contenido_privado(datos, "datos.txt")
    assert time.time() - t0 < 2, time.time() - t0
print("puerta auditor v197/v198: mnemonico caso/separador, "
      "esquema partido/opaco, PNG/ELF/PGP, sombra, "
      "nombres, pycache, DoS lineal")

if "--publico" in sys.argv:
    print("VERIFICACION v199 PUBLICA OK")
else:
    print("VERIFICACION v199 OK")
