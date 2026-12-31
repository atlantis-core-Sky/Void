#!/usr/bin/env python3
# Verifica void v25 epoll edge-triggered en signos: EPOLLET
# es el bit alto del eventos u32 que la plantilla epoll_ctl
# ya pasa intacto, sin opcode ni compilador nuevo. Listener
# y clientes EPOLLIN|EPOLLET con SUELTA, drenado de accept
# y lectura hasta -11 en un solo evento, backpressure
# EPOLLOUT|EPOLLET con resto pendiente. Bordes prueban que
# un fd listo no re-avisa sin rafaga nueva (flanco, no
# nivel) y el servidor cuenta esperas/eventos/lecturas pa'
# asertar eventos << lecturas con chunk chico. Sin emojis.
import hashlib, os, shutil, socket, statistics, struct
import subprocess, sys, threading, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, os.path.join(RAIZ, "eco"))
import hace_eco, hace_signos, hace_todo, hace_voidc, voidc
O = voidc.OPS
EJ = os.path.join(RAIZ, "ejemplos")
AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")


def corre(cmd, ok=True, timeout=120):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=timeout)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout[-2000:], r.stderr)
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


# Autor calza y punto fijo doble en copias temporales: los
# binarios en disco no se pisan, se comparan byte a byte.
for nombre, autor in (("voidc", hace_voidc.construye()),
                      ("signos", hace_signos.construye())):
    txt = open(os.path.join(EJ, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == autor.signos(), nombre
    print(f"{nombre}.signos: {len(autor.nodes) + 1} nodos, autor calza")


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v25-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta]); os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


gen1_ruta, gen1 = bootstrap("voidc", SIGNOS, AUTO)
_, gen2 = bootstrap("voidc", SIGNOS, gen1_ruta, "2")
assert gen1 == gen2, "voidc gen1 != gen2"
assert gen2 == open(AUTO, "rb").read(), "voidc difiere de disco"
print(f"punto fijo voidc: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}, "
      f"identico a disco sin pisarlo")

gen1_ruta, gen1 = bootstrap("signos", SIGNOS, AUTO)
_, gen2 = bootstrap("signos", gen1_ruta, AUTO, "2")
assert gen1 == gen2, "signos gen1 != gen2"
assert gen2 == open(SIGNOS, "rb").read(), "signos difiere de disco"
print(f"punto fijo signos: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}, "
      f"identico a disco sin pisarlo")


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v25-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
    corre([AUTO, ruta]); os.chmod(ruta, 0o755)
    if destino:
        shutil.copyfile(ruta, destino); os.chmod(destino, 0o755)
        return destino
    return ruta


for nombre, hacer in hace_todo.PROGRAMAS_RED_EPOLL_ET.items():
    prog = hacer()
    escribe(os.path.join(EJ, nombre + ".signos"),
            (prog.signos() + "\n").encode("utf-8"))
    ruta = compila_signos(nombre, prog.signos(),
                          os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{len(prog.signos().encode('utf-8'))} B signos, "
          f"{os.path.getsize(ruta)} B ELF")

# Bordes ET exactos: -errno sale como u64 en PRINT. Los
# espera0=0 tras el primer aviso son la prueba de flanco:
# en nivel volverian 1 con la conexion/datos sin tocar.
r = corre([os.path.join(EJ, "bordes-epoll-et")])
v = [int(x) for x in r.stdout.split()]
assert len(v) == 47, v
assert v[0] > 0 and v[1] >= 0 and v[2] == 0 and v[3] == 0, v
assert v[4] >= 0 and v[5:8] == [1, 1, 777] and v[8] == 0, v
assert v[9] >= 0 and v[10:14] == [0, 0, 0, 0], v
assert v[14] == 10 and v[15:18] == [1, 1, 888] and v[18] == 0, v
assert v[19] == 4 and v[20] == 0, v          # parcial, sin re-aviso
assert v[21] == 5 and v[22:25] == [1, 1, 888], v   # rafaga nueva
assert v[25] == 11 and v[26] == 2**64 - 11 and v[27] == 0, v
assert v[28] == 0 and v[29:32] == [1, 4, 999] and v[32] == 0, v
assert v[33] == 0 and v[34] == 0 and v[35] == 0, v
assert v[36] == 1 and v[37] & 1 and v[38] == 888, v  # EOF avisa
assert v[39] == 0 and v[40] == 0 and v[41] == 2**64 - 2, v
assert v[42:] == [0, 0, 0, 0, 0], v
print("bordes-epoll-et exacto: flanco sin re-aviso en listen, "
      "datos, resto parcial y EPOLLOUT; rafaga nueva y EOF "
      "avisan; drenado -11 visible")


def servidor(ruta, *args):
    srv = subprocess.Popen([ruta, *args], stdout=subprocess.PIPE,
                           text=True)
    puerto = int(srv.stdout.readline())
    assert 0 < puerto < 65536, puerto
    return srv, puerto


def fin_servidor(srv):
    resto = srv.stdout.read()
    assert srv.wait(timeout=60) == 0
    return [int(x) for x in resto.split()]


def cliente_eco(puerto, datos):
    # Manda en hilo y recibe en paralelo: sin deadlock aunque
    # el eco llene buffers con datos grandes de golpe.
    with socket.create_connection(("127.0.0.1", puerto),
                                  timeout=30) as c:
        def manda():
            c.sendall(datos); c.shutdown(socket.SHUT_WR)
        hilo = threading.Thread(target=manda)
        hilo.start()
        eco = b""
        while True:
            b = c.recv(65536)
            if not b:
                break
            eco += b
        hilo.join(30)
    assert eco == datos, (len(eco), len(datos))


def clientes_en_paralelo(puerto, totales):
    errores = []
    def trabajo(total):
        try:
            cliente_eco(puerto, bytes(i % 251 for i in range(total)))
        except BaseException as e:
            errores.append(e)
    hilos = [threading.Thread(target=trabajo, args=(t,))
             for t in totales]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join(60)
    assert not any(h.is_alive() for h in hilos)
    assert not errores, errores


# 128 simultaneos en disco, 1 obrero ET: byte eco sin cerrar
# y luego eco completo exacto por cliente.
srv, puerto = servidor(os.path.join(EJ, "red-epoll-et"))
conns = [socket.create_connection(("127.0.0.1", puerto), timeout=15)
         for _ in range(128)]
for i, c in enumerate(conns):
    c.sendall(bytes([i]))
for i, c in enumerate(conns):
    assert c.recv(1) == bytes([i]), i
total_esperado = 128
for c in conns:
    datos = bytes(j % 251 for j in range(20000))
    c.sendall(datos); c.shutdown(socket.SHUT_WR)
    eco = b""
    while True:
        b = c.recv(65536)
        if not b:
            break
        eco += b
    assert eco == datos
    c.close(); total_esperado += len(datos)
recibo = fin_servidor(srv)
total, servidos, cortados, maximo, obreros, aceptados, \
    esperas, eventos, lecturas = recibo
assert total == total_esperado, (total, total_esperado)
assert (servidos, cortados, maximo, obreros, aceptados) == \
    (128, 0, 128, 1, 128), recibo
assert esperas <= eventos and eventos < lecturas, recibo
print(f"red-epoll-et 1 obrero: 128 simultaneos, maximo {maximo}, "
      f"total {total} exacto, esperas {esperas}, eventos "
      f"{eventos}, lecturas {lecturas}")

# Drenado ET con chunk chico: un cliente manda mucho de
# golpe y se ecoa entero en un solo evento de datos. Si no
# drenara hasta -11, con ET se quedaria esperando un flanco
# que nunca llega y esto colgaria hasta el timeout.
for clientes, chunk, totales in (
        (1, 64, [200000]),
        (1, 1, [5000]),
        (5, 37, [123457, 0, 999, 54321, 77777]),
        (17, 1000, [i * 31337 % 150000 for i in range(17)]),
        (2, 8192, [0, 999983])):
    prog = hace_todo.red_epoll_et(clientes=clientes, chunk=chunk)
    ruta = compila_signos(f"et-{clientes}-{chunk}", prog.signos())
    srv, puerto = servidor(ruta)
    clientes_en_paralelo(puerto, totales)
    recibo = fin_servidor(srv)
    total, servidos, cortados, maximo, obreros, aceptados, \
        esperas, eventos, lecturas = recibo
    assert total == sum(totales), (clientes, chunk, recibo)
    assert (servidos, cortados, obreros, aceptados) == \
        (clientes, 0, 1, clientes), recibo
    assert 1 <= maximo <= clientes, recibo
    if chunk <= 64 and sum(totales) >= 5000:
        # la cota que distingue drenado ET de nivel sin drenar
        assert eventos * 50 < lecturas, recibo
    print(f"variante clientes={clientes} chunk={chunk}: eco "
          f"exacto {total} B, eventos {eventos}, lecturas "
          f"{lecturas}, esperas {esperas}")

# Rafagas separadas sin cerrar: tras drenar a -11, la
# segunda rafaga es flanco nuevo y avisa otra vez.
ruta = compila_signos(
    "et-rafagas",
    hace_todo.red_epoll_et(clientes=1, chunk=128).signos())
srv, puerto = servidor(ruta)
with socket.create_connection(("127.0.0.1", puerto), timeout=15) as c:
    for rafaga in range(3):
        datos = bytes((i + rafaga) % 251 for i in range(50000))
        c.sendall(datos)
        eco = b""
        while len(eco) < len(datos):
            eco += c.recv(65536)
        assert eco == datos, rafaga
        time.sleep(0.05)
    c.shutdown(socket.SHUT_WR)
    assert c.recv(1) == b""
recibo = fin_servidor(srv)
total, servidos, cortados, maximo, obreros, aceptados, \
    esperas, eventos, lecturas = recibo
assert (total, servidos, cortados, aceptados) == \
    (150000, 1, 0, 1), recibo
assert eventos <= 12 and eventos * 50 < lecturas, recibo
print(f"rafagas separadas: 3 x 50000 exactos sin cerrar, "
      f"eventos {eventos}, lecturas {lecturas}")

# Lento sin leer no bloquea: backpressure EPOLLOUT|ET,
# rapido pasa, vacio y RST no tumban, lento completa exacto
# (el MOD de vuelta a EPOLLIN|ET re-evalua lo que llego
# mientras habia pendiente).
ruta = compila_signos(
    "et-lento",
    hace_todo.red_epoll_et(clientes=4, chunk=4096).signos())
srv, puerto = servidor(ruta)
lento = socket.socket()
lento.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
lento.settimeout(15); lento.connect(("127.0.0.1", puerto))
datos_lento = bytes(i % 251 for i in range(4 * 1024 * 1024))
lento.setblocking(False); enviado = 0
try:
    while enviado < len(datos_lento):
        enviado += lento.send(datos_lento[enviado:])
except BlockingIOError:
    pass
lento.setblocking(True)
t0 = time.perf_counter()
rapido = socket.create_connection(("127.0.0.1", puerto), timeout=10)
rapido.sendall(b"hola-void")
assert rapido.recv(9) == b"hola-void"
ms_rapido = (time.perf_counter() - t0) * 1000
assert ms_rapido < 2000, ms_rapido
rapido.shutdown(socket.SHUT_WR); assert rapido.recv(9) == b""
rapido.close()
vacio = socket.create_connection(("127.0.0.1", puerto), timeout=10)
vacio.shutdown(socket.SHUT_WR); assert vacio.recv(1) == b""
vacio.close()
corte = socket.create_connection(("127.0.0.1", puerto), timeout=10)
corte.sendall(b"x" * 100000)
corte.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                 struct.pack("ii", 1, 0))
corte.close()
eco = b""
while enviado < len(datos_lento):
    trozo = datos_lento[enviado:enviado + 65536]
    lento.sendall(trozo); enviado += len(trozo)
    lento.settimeout(0.05)
    try:
        while True:
            b = lento.recv(65536)
            if not b:
                break
            eco += b
    except socket.timeout:
        pass
    lento.settimeout(15)
lento.shutdown(socket.SHUT_WR)
while True:
    b = lento.recv(65536)
    if not b:
        break
    eco += b
lento.close()
assert eco == datos_lento, (len(eco), len(datos_lento))
recibo = fin_servidor(srv)
total, servidos, cortados, maximo, obreros, aceptados, \
    esperas, eventos, lecturas = recibo
base = len(datos_lento) + 9
assert base <= total <= base + 100000, (total, base)
assert (servidos, cortados, obreros, aceptados) == (3, 1, 1, 4), \
    recibo
print(f"lento sin leer no bloquea ET: rapido eco en "
      f"{ms_rapido:.1f} ms, vacio ok, RST contado, total "
      f"{total}, eventos {eventos}, lecturas {lecturas}")

# Errores duros exit 9, grafo intacto.
prog = hace_todo.red_epoll_et()
def muta(fn):
    nodos = [fn(op, a, b) for op, a, b in prog.nodes]
    return voidc.a_signos(voidc.con_huella(
        [n for n in nodos if n is not None]))

def es_red(sub):
    return lambda op, a, b: op == O["RED"] and (b & 15) == sub

casos = {
    "sin-llave": muta(lambda op, a, b:
                      None if op == O["LLAVE_RED"] else (op, a, b)),
    "sin-red": muta(lambda op, a, b:
                    (O["SIN_RED_ENVIAR"], 0, 0)
                    if op == O["LLAVE_RED"] else (op, a, b)),
    "crea-sobrante": muta(lambda op, a, b:
                          (op, a, b | 16) if es_red(10)(op, a, b)
                          else (op, a, b)),
    "agrega-sobrante": muta(lambda op, a, b:
                            (op, a, b | 8192) if es_red(11)(op, a, b)
                            else (op, a, b)),
    "cambia-sobrante": muta(lambda op, a, b:
                            (op, a, b | 8192) if es_red(12)(op, a, b)
                            else (op, a, b)),
    "espera-sobrante": muta(lambda op, a, b:
                            (op, a, b | 8192) if es_red(14)(op, a, b)
                            else (op, a, b)),
    "destino-imposible": muta(lambda op, a, b:
                              (op, 8, b) if es_red(14)(op, a, b)
                              else (op, a, b)),
}
for nombre, texto in casos.items():
    ruta = f"/tmp/void-v25-malo-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
    antes = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == antes, nombre
texto = prog.signos()
ruta = "/tmp/void-v25-malo-huella"
escribe(ruta, (texto[:-1] + str((int(texto[-1]) + 1) % 10))
        .encode("utf-8"))
corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
antes = open(ruta, "rb").read()
r = corre([AUTO, ruta], ok=False)
assert r.returncode == 9 and open(ruta, "rb").read() == antes
print(f"errores duros exit 9 grafo intacto: {len(casos) + 1} casos")

# Bench honesto: lentos 64 x 50 ms, void ET contra void
# nivel (v22) y C epoll ET mismo diseno. Manda la espera
# del kernel: se espera paridad, no 10x.
C_ET = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
static int suelta(int fd) {
    int f = fcntl(fd, F_GETFL, 0);
    return fcntl(fd, F_SETFL, f | O_NONBLOCK);
}
int main(int argc, char **argv) {
    int clientes = atoi(argv[1]);
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    int uno = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &uno, sizeof uno);
    struct sockaddr_in dir = {0};
    dir.sin_family = AF_INET;
    dir.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(ls, (struct sockaddr *)&dir, sizeof dir);
    listen(ls, 128); suelta(ls);
    socklen_t largo = sizeof dir;
    getsockname(ls, (struct sockaddr *)&dir, &largo);
    printf("%d\n", ntohs(dir.sin_port)); fflush(stdout);
    int ep = epoll_create1(0);
    struct epoll_event ev = {0}, listos[64];
    ev.events = EPOLLIN | EPOLLET; ev.data.u64 = 0;
    epoll_ctl(ep, EPOLL_CTL_ADD, ls, &ev);
    static int fds[128]; static char bufs[128][4096];
    static int desde[128], hasta[128];
    for (int i = 0; i < 128; i++) fds[i] = -1;
    long total = 0; int hechos = 0, aceptados = 0;
    while (hechos < clientes) {
        int n = epoll_wait(ep, listos, 64, -1);
        if (n < 0 && errno == EINTR) continue;
        for (int i = 0; i < n; i++) {
            if (listos[i].data.u64 == 0) {
                for (;;) {
                    int c = accept(ls, 0, 0);
                    if (c < 0) break;
                    if (aceptados >= clientes) { close(c); continue; }
                    suelta(c);
                    int s = 0; while (fds[s] >= 0) s++;
                    fds[s] = c; desde[s] = hasta[s] = 0;
                    ev.events = EPOLLIN | EPOLLET;
                    ev.data.u64 = s + 1;
                    epoll_ctl(ep, EPOLL_CTL_ADD, c, &ev);
                    aceptados++;
                }
                continue;
            }
            int s = (int)listos[i].data.u64 - 1, fd = fds[s];
            if (fd < 0) continue;
            int corte = 0;
            if (hasta[s] > 0) {
                while (desde[s] < hasta[s]) {
                    ssize_t w = write(fd, bufs[s] + desde[s],
                                      hasta[s] - desde[s]);
                    if (w > 0) { desde[s] += w; total += w; }
                    else if (w < 0 && errno == EINTR) continue;
                    else if (w < 0 && errno == EAGAIN) break;
                    else { corte = 1; break; }
                }
                if (!corte && desde[s] >= hasta[s]) {
                    desde[s] = hasta[s] = 0;
                    ev.events = EPOLLIN | EPOLLET;
                    ev.data.u64 = s + 1;
                    epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev);
                }
            } else {
                for (;;) {
                    ssize_t r = read(fd, bufs[s], 4096);
                    if (r == 0) { corte = 2; break; }
                    if (r < 0 && errno == EAGAIN) break;
                    if (r < 0 && errno == EINTR) continue;
                    if (r < 0) { corte = 1; break; }
                    int off = 0;
                    while (off < r) {
                        ssize_t w = write(fd, bufs[s] + off, r - off);
                        if (w > 0) { off += w; total += w; }
                        else if (w < 0 && errno == EINTR) continue;
                        else if (w < 0 && errno == EAGAIN) break;
                        else { corte = 1; break; }
                    }
                    if (corte) break;
                    if (off < r) {
                        desde[s] = off; hasta[s] = r;
                        ev.events = EPOLLOUT | EPOLLET;
                        ev.data.u64 = s + 1;
                        epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev);
                        break;
                    }
                }
            }
            if (corte) {
                epoll_ctl(ep, EPOLL_CTL_DEL, fd, 0);
                close(fd); fds[s] = -1; hechos++;
            }
        }
    }
    printf("%ld %d\n", total, hechos);
    return 0;
}
"""
escribe("/tmp/void-v25-c-et.c", C_ET.encode("utf-8"))
corre(["cc", "-O2", "-o", "/tmp/void-v25-c-et", "/tmp/void-v25-c-et.c"])


def mide_lentos(ruta, args=(), n=64):
    srv, puerto = servidor(ruta, *args)
    t0 = time.perf_counter()
    conns = [socket.create_connection(("127.0.0.1", puerto),
                                      timeout=15)
             for _ in range(n)]
    time.sleep(0.05)
    for c in conns:
        c.sendall(b"void")
    for c in conns:
        datos = b""
        while len(datos) < 4:
            datos += c.recv(4 - len(datos))
        assert datos == b"void"
        c.shutdown(socket.SHUT_WR); c.close()
    fin_servidor(srv)
    return (time.perf_counter() - t0) * 1000


ruta_et64 = compila_signos(
    "et64", hace_todo.red_epoll_et(clientes=64, chunk=4096).signos())
ruta_nivel64 = compila_signos(
    "nivel64", hace_todo.red_epoll(clientes=64, chunk=4096).signos())
tiempos = {"et": [], "nivel": [], "c": []}
for _ in range(5):
    tiempos["et"].append(mide_lentos(ruta_et64))
    tiempos["nivel"].append(mide_lentos(ruta_nivel64))
    tiempos["c"].append(mide_lentos("/tmp/void-v25-c-et", ("64",)))
med = {k: statistics.median(v) for k, v in tiempos.items()}
print(f"lentos 64x50ms mediana: void ET {med['et']:.1f} ms, "
      f"void nivel {med['nivel']:.1f} ms, C ET {med['c']:.1f} ms "
      f"(paridad, manda la espera)")

# Bulk: 8 clientes x 1 MiB, void ET contra C ET.
def mide_bulk(ruta, args=()):
    srv, puerto = servidor(ruta, *args)
    t0 = time.perf_counter()
    clientes_en_paralelo(puerto, [1024 * 1024] * 8)
    ms = (time.perf_counter() - t0) * 1000
    fin_servidor(srv)
    return ms


ruta_et8 = compila_signos(
    "et8", hace_todo.red_epoll_et(clientes=8, chunk=4096).signos())
bulk = {"et": [], "c": []}
for _ in range(3):
    bulk["et"].append(mide_bulk(ruta_et8))
    bulk["c"].append(mide_bulk("/tmp/void-v25-c-et", ("8",)))
med_bulk = {k: statistics.median(v) for k, v in bulk.items()}
print(f"bulk 8x1MiB mediana: void ET {med_bulk['et']:.1f} ms, "
      f"C ET {med_bulk['c']:.1f} ms, "
      f"{med_bulk['c'] / med_bulk['et']:.2f}x C/void")

# Regresion v23 (con v22 dentro) y eco v24 (con v20 y eco
# dentro), con respaldo: si un binario en disco cambiara,
# se restaura y se falla.
respaldo = {ruta: open(ruta, "rb").read()
            for ruta in (AUTO, SIGNOS, os.path.join(EJ, "voidc"))}
r = corre([sys.executable, os.path.join(EJ, "verifica_v23.py")],
          timeout=600)
assert "verifica_v23 OK" in r.stdout, r.stdout[-2000:]
print("regresion v23 completa verde (v22 dentro)")
r = corre([sys.executable,
           os.path.join(RAIZ, "eco", "verifica_v24.py")],
          timeout=600)
assert "verifica_v24 OK" in r.stdout, r.stdout[-2000:]
print("regresion eco v24 completa verde (v20 y eco dentro)")
for ruta, datos in respaldo.items():
    if open(ruta, "rb").read() != datos:
        escribe(ruta, datos); os.chmod(ruta, 0o755)
        raise AssertionError(f"regresion piso {ruta}, restaurado")

# Catalogo regenerado con los programas ET dentro.
entradas, cuenta = hace_eco.escribe_todo()
nombres = [e["nombre"] for e in entradas]
assert "red-epoll-et" in nombres and "bordes-epoll-et" in nombres
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); autoria src "
      f"{cuenta['bytes_src_autoria']} B, eco "
      f"{cuenta['bytes_eco_autoria']} B, pruebas "
      f"{cuenta['bytes_pruebas']} B, docs "
      f"{cuenta['bytes_docs']} B")
print("verifica_v25 OK")
