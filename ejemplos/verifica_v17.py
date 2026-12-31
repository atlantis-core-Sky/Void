#!/usr/bin/env python3
# Verifica void v17 red con llave en signos: nodo RED=67 signo
# ⌁ y llave 68 signo ⚴. TCP solo 127.0.0.1, la direccion vive
# en la plantilla y no viaja en el grafo: un programa void no
# puede expresar otra direccion. Sub-ops escucha/acepta/
# conecta/lee/escribe/cierra/puerto, resultado o -errno en a.
# Sin llave no compila, SIN_RED_ENVIAR prohibe aunque haya
# llave, paquete imposible no compila. Interop real contra
# sockets Python en ambas direcciones y eco medido contra C.
# Sin emojis en codigo.
import hashlib, os, shutil, socket, statistics, subprocess, sys
import threading, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import hace_voidc, hace_signos, hace_todo, voidc
EJ = os.path.join(RAIZ, "ejemplos")
AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
O = voidc.OPS


def corre(cmd, ok=True, timeout=120):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=timeout)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


for nombre, autor in (("voidc", hace_voidc.construye()),
                      ("signos", hace_signos.construye())):
    txt = open(os.path.join(EJ, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == autor.signos(), nombre
    print(f"{nombre}.signos: {len(autor.nodes) + 1} nodos, autor calza")


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v17-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta]); os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


gen1_ruta, gen1 = bootstrap("voidc", SIGNOS, AUTO)
_, gen2 = bootstrap("voidc", SIGNOS, gen1_ruta, "2")
assert gen1 == gen2, "voidc gen1 != gen2"
escribe(AUTO, gen2); os.chmod(AUTO, 0o755)
print(f"punto fijo voidc: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")

gen1_ruta, gen1 = bootstrap("signos", SIGNOS, AUTO)
_, gen2 = bootstrap("signos", gen1_ruta, AUTO, "2")
assert gen1 == gen2, "signos gen1 != gen2"
escribe(SIGNOS, gen2); os.chmod(SIGNOS, 0o755)
print(f"punto fijo signos: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v17-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
    corre([AUTO, ruta]); os.chmod(ruta, 0o755)
    if destino:
        shutil.copyfile(ruta, destino); os.chmod(destino, 0o755)
        return destino
    return ruta


def compila_disco(nombre, destino=None):
    texto = open(os.path.join(EJ, nombre + ".signos"),
                 encoding="utf-8").read()
    return compila_signos(nombre, texto, destino)


def suma_patron(n):
    return sum(i % 251 for i in range(n))


def checksum_esperado(total, chunk):
    llenos, resto = divmod(total, chunk)
    return llenos * suma_patron(chunk) + suma_patron(resto)


# Programas red en disco: signos + ELF por el camino sin humano.
for nombre, hacer in hace_todo.PROGRAMAS_RED.items():
    prog = hacer()
    escribe(os.path.join(EJ, nombre + ".signos"),
            (prog.signos() + "\n").encode("utf-8"))
    ruta = compila_disco(nombre, os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{os.path.getsize(ruta)} B ELF")

# Plantillas compartidas: la partera y voidc-en-void incrustan
# los mismos bytes x86 de RED; el ELF completo difiere solo en
# saltos cortos que la partera acorta (como desde v6).
for nombre in list(hace_todo.PROGRAMAS_RED):
    src = os.path.join(EJ, nombre + ".signos")
    corre([sys.executable, os.path.join(RAIZ, "src", "voidc.py"),
           src, "-o", "/tmp/void-v17-semilla"])
    semilla = open("/tmp/void-v17-semilla", "rb").read()
    auto = open(os.path.join(EJ, nombre), "rb").read()
    for plantilla in (voidc.ESCUCHA_PLANTILLA,
                      voidc.CONECTA_PLANTILLA,
                      voidc.PUERTO_PLANTILLA):
        assert (plantilla in semilla) == (plantilla in auto), nombre
    if nombre != "red-servidor":
        out_s = corre(["/tmp/void-v17-semilla"]).stdout
        out_a = corre([os.path.join(EJ, nombre)]).stdout
        if nombre == "bordes-red":
            # puerto efimero difiere; el resto calza
            assert out_s.splitlines()[:5] == out_a.splitlines()[:5]
            assert out_s.splitlines()[6:] == out_a.splitlines()[6:]
        else:
            assert out_s.splitlines()[1:] == out_a.splitlines()[1:]
print("plantillas RED compartidas semilla/voidc, mismo comportamiento")

# Bordes: centinelas, puerto efimero, -errno exactos.
out = corre([os.path.join(EJ, "bordes-red")]).stdout.strip().split("\n")
vals = [int(x) for x in out]
u64 = lambda v: v - (1 << 64) if v >= (1 << 63) else v
assert vals[:5] == [111, 222, 0, 555, 666], vals
assert 0 < vals[5] < 65536, vals
assert [u64(v) for v in vals[6:]] == [-98, -9, 0, -111, 1], vals
print(f"bordes-red exacto: puerto efimero {vals[5]}, "
      f"EADDRINUSE/EBADF/ECONNREFUSED visibles")

# Sistema completo: servidor+hilo cliente en un binario, exacto
# en bordes de total y chunk (incluido chunk que no divide).
for total, chunk in ((0, 65536), (1, 65536), (100000, 1000),
                     (1000000, 65536), (999983, 4096), (5000, 1)):
    prog = hace_todo.red_sistema(total=total, chunk=chunk)
    ruta = compila_signos(f"sistema-{total}-{chunk}", prog.signos())
    out = corre([ruta], timeout=60).stdout.strip().split("\n")
    puerto, ecoado, checksum = (int(x) for x in out)
    assert 0 < puerto < 65536, out
    assert ecoado == total, (total, chunk, out)
    assert checksum == checksum_esperado(total, chunk), \
        (total, chunk, out)
print("red-sistema exacto en 6 combinaciones total/chunk")


def servidor_void():
    ruta = os.path.join(EJ, "red-servidor")
    srv = subprocess.Popen([ruta], stdout=subprocess.PIPE, text=True)
    puerto = int(srv.stdout.readline())
    return srv, puerto


# Interop 1: servidor void, cliente Python, eco byte a byte.
for total in (0, 1, 65535, 65536, 200000, 5000000):
    srv, puerto = servidor_void()
    datos = bytes(i % 251 for i in range(total))
    with socket.create_connection(("127.0.0.1", puerto),
                                  timeout=30) as c:
        c.sendall(datos)
        c.shutdown(socket.SHUT_WR)
        eco = b""
        while True:
            b = c.recv(65536)
            if not b:
                break
            eco += b
    resto = srv.stdout.read()
    assert srv.wait(timeout=30) == 0
    assert eco == datos, total
    assert int(resto.strip()) == total, (total, resto)
print("servidor void eco exacto contra cliente Python, 0 a 5M")

# Varias conexiones seguidas en el mismo servidor: tres clientes
# en secuencia, eco exacto de cada uno y total sumado al final.
prog = hace_todo.red_servidor(clientes=3)
ruta = compila_signos("servidor-3", prog.signos())
srv = subprocess.Popen([ruta], stdout=subprocess.PIPE, text=True)
puerto = int(srv.stdout.readline())
esperado_total = 0
for total in (0, 12345, 200000):
    datos = bytes(i % 251 for i in range(total))
    esperado_total += total
    with socket.create_connection(("127.0.0.1", puerto),
                                  timeout=30) as c:
        c.sendall(datos)
        c.shutdown(socket.SHUT_WR)
        eco = b""
        while True:
            b = c.recv(65536)
            if not b:
                break
            eco += b
    assert eco == datos, total
resto = srv.stdout.read()
assert srv.wait(timeout=30) == 0
assert int(resto.strip()) == esperado_total, resto
print("servidor void: 3 clientes seguidos exactos, total sumado")

# Par que cierra con RST a mitad del eco: ESCRIBE es sendto con
# MSG_NOSIGNAL, asi el servidor sale con -EPIPE/-ECONNRESET
# visible y exit 1, nunca muerto por SIGPIPE (returncode -13).
import struct as _struct
for intento in range(3):
    srv, puerto = servidor_void()
    c = socket.create_connection(("127.0.0.1", puerto), timeout=30)
    c.sendall(b"x" * 65536)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                 _struct.pack("ii", 1, 0))
    c.close()                                   # RST inmediato
    resto = srv.stdout.read()
    rc = srv.wait(timeout=30)
    assert rc == 1, (intento, rc, resto)
    valor = int(resto.strip())
    if valor >= (1 << 63):
        valor -= 1 << 64                        # PRINT va sin signo
    assert valor in (-32, -104), (intento, resto)
print("par cerrado con RST: -EPIPE/-ECONNRESET visible, sin SIGPIPE")

# Interop 2: cliente void, servidor Python.
for total, chunk in ((0, 65536), (1, 65536), (200000, 65536),
                     (123457, 1000)):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", 0)); ls.listen(1)
    puerto = ls.getsockname()[1]

    def eco_py():
        conn, _ = ls.accept()
        with conn:
            while True:
                b = conn.recv(65536)
                if not b:
                    break
                conn.sendall(b)
        ls.close()

    t = threading.Thread(target=eco_py); t.start()
    prog = hace_todo.red_cliente(puerto, total=total, chunk=chunk)
    ruta = compila_signos(f"cliente-{total}-{chunk}", prog.signos())
    out = corre([ruta], timeout=60).stdout.strip().split("\n")
    t.join(timeout=30)
    assert int(out[0]) == checksum_esperado(total, chunk), out
    assert int(out[1]) == 0, out
print("cliente void eco exacto contra servidor Python")

# Errores duros: exit 9 con archivo intacto.
def grafo_red(extra, red_node):
    nodes = [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0),
             (O["ARENA"], 0, 0)] + extra + [red_node,
             (O["CONST"], 7, 0), (O["EXIT"], 7, 0)]
    return voidc.a_signos(voidc.con_huella(nodes))

escucha = (O["RED"], 1, voidc.pack_red_reg("ESCUCHA", 4))
casos_malos = {
    "sin-llave": grafo_red([], escucha),
    "sin-red-con-llave": grafo_red(
        [(O["LLAVE_RED"], 0, 0), (O["SIN_RED_ENVIAR"], 0, 0)],
        escucha),
    # v19: ESPERA=7/APAGA=8/SUELTA=9 ya son validas; imposible=10
    "sub-imposible": grafo_red([(O["LLAVE_RED"], 0, 0)],
                               (O["RED"], 1, 10)),
    "paquete-sobrante": grafo_red([(O["LLAVE_RED"], 0, 0)],
                                  (O["RED"], 1, 128)),
    "io-sobrante": grafo_red(
        [(O["LLAVE_RED"], 0, 0)],
        (O["RED"], 1, voidc.pack_red_io("LEE", 1, 2, 3) | 8192)),
    "destino-imposible": grafo_red([(O["LLAVE_RED"], 0, 0)],
                                   (O["RED"], 8, 64)),
}
for nombre, texto in casos_malos.items():
    ruta = f"/tmp/void-v17-malo-{nombre}"
    escribe(ruta, (texto + "\n").encode("utf-8"))
    corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
    antes = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert open(ruta, "rb").read() == antes, nombre
# Huella alterada sobre un programa red bueno.
texto = hace_todo.red_servidor().signos()
ruta = "/tmp/void-v17-malo-huella"
escribe(ruta, (texto[:-1] + ("0" if texto[-1] != "0" else "1")
               + "\n").encode("utf-8"))
corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
antes = open(ruta, "rb").read()
r = corre([AUTO, ruta], ok=False)
assert r.returncode == 9 and open(ruta, "rb").read() == antes
print(f"errores duros exit 9 archivo intacto: "
      f"{len(casos_malos) + 1} casos")

# Benchmark eco bulk: mismo cliente Python, mismo chunk 64K,
# servidores void y C -O2/-O3 native con el mismo bucle
# read/write-completo. Mediana intercalada.
C_ECO = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
int main(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int uno = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &uno, sizeof uno);
    struct sockaddr_in dir = {0};
    dir.sin_family = AF_INET;
    dir.sin_addr.s_addr = htonl(0x7f000001);
    dir.sin_port = 0;
    if (bind(s, (struct sockaddr *)&dir, sizeof dir) < 0) return 1;
    if (listen(s, 128) < 0) return 1;
    socklen_t len = sizeof dir;
    getsockname(s, (struct sockaddr *)&dir, &len);
    printf("%d\n", ntohs(dir.sin_port)); fflush(stdout);
    int c = accept(s, 0, 0);
    if (c < 0) return 1;
    static char buf[65536];
    long long total = 0;
    for (;;) {
        ssize_t n = read(c, buf, sizeof buf);
        if (n == 0) break;
        if (n < 0) return 1;
        total += n;
        ssize_t escrito = 0;
        while (escrito < n) {
            ssize_t w = write(c, buf + escrito, n - escrito);
            if (w < 0) return 1;
            escrito += w;
        }
    }
    printf("%lld\n", total);
    close(c); close(s);
    return 0;
}
"""
escribe("/tmp/void-v17-eco.c", C_ECO.encode())
corre(["gcc", "-O2", "-o", "/tmp/void-v17-eco-c", "/tmp/void-v17-eco.c"])
corre(["gcc", "-O3", "-march=native", "-o", "/tmp/void-v17-eco-cn",
       "/tmp/void-v17-eco.c"])

TOTAL_BENCH = 256 * 1024 * 1024
BLOQUE = bytes(i % 251 for i in range(65536))


def corre_eco(cmd):
    srv = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
    puerto = int(srv.stdout.readline())
    recibido = [0]
    muestra = []
    with socket.create_connection(("127.0.0.1", puerto),
                                  timeout=60) as c:
        def receptor():
            while True:
                b = c.recv(65536)
                if not b:
                    break
                if recibido[0] == 0:
                    muestra.append(b[:251])
                recibido[0] += len(b)
        t = threading.Thread(target=receptor); t.start()
        t0 = time.perf_counter()
        for _ in range(TOTAL_BENCH // len(BLOQUE)):
            c.sendall(BLOQUE)
        c.shutdown(socket.SHUT_WR)
        t.join(timeout=60)
        dt = (time.perf_counter() - t0) * 1000
    resto = srv.stdout.read()
    assert srv.wait(timeout=30) == 0
    assert recibido[0] == TOTAL_BENCH, recibido
    assert muestra[0] == BLOQUE[:251]
    assert int(resto.strip()) == TOTAL_BENCH, resto
    return dt


rivales = [("void", [os.path.join(EJ, "red-servidor")]),
           ("C -O2", ["/tmp/void-v17-eco-c"]),
           ("C native", ["/tmp/void-v17-eco-cn"])]
tiempos = {nombre: [] for nombre, _ in rivales}
for _ in range(7):
    for nombre, cmd in rivales:
        tiempos[nombre].append(corre_eco(cmd))
med = {n: statistics.median(ts) for n, ts in tiempos.items()}
for nombre, _ in rivales:
    mbps = TOTAL_BENCH / (med[nombre] / 1000) / 1e6
    print(f"eco 256MiB {nombre}: {med[nombre]:.1f} ms "
          f"({mbps:.0f} MB/s ida, x2 con eco)")
print(f"void contra C -O2 {med['C -O2'] / med['void']:.2f}x, "
      f"contra C native {med['C native'] / med['void']:.2f}x")

# Regresion: formas y programas de versiones anteriores exactos
# con el compilador v17.
for nombre, esperado in (
        ("fib", "75025"), ("primos", "664579"),
        ("caza", "void cuenta=660066 suma=3300335709573")):
    ruta = compila_disco(nombre)
    out = corre([ruta], timeout=60).stdout.strip()
    assert out == esperado, (nombre, out)
ruta = compila_disco("datos")
out = corre([ruta, os.path.join(EJ, "datos.vcol")],
            timeout=60).stdout.strip()
assert out == "void cuenta=3987 suma=198431496", out
ruta = compila_disco("revoca")
r = corre([ruta, os.path.join(EJ, "sesiones.vcol")],
          ok=False, timeout=60)
assert r.returncode == 7 and "ejecutadas=0" in r.stdout, r.stdout
for nombre in ("suma-vec", "pool-lote", "canal-mpmc"):
    ruta = compila_disco(nombre)
    out = corre([ruta], timeout=120).stdout.strip()
    print(f"regresion {nombre}: {out.splitlines()[0]}")
print("regresion v4-v16 exacta con compilador v17")
print("verifica_v17 OK")
