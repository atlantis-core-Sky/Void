#!/usr/bin/env python3
# Verifica void v19 event loop en signos: sub-ops RED nuevas
# ESPERA=7 poll, APAGA=8 shutdown, SUELTA=9 O_NONBLOCK, con la
# misma llave de red y solo 127.0.0.1. UN obrero sin hilos
# atiende N clientes concurrentes: poll decide quien tiene algo,
# pendiente por cliente con POLLOUT (backpressure) pa' que quien
# no lee no bloquee a los demas, EOF/RST cierra su slot sin
# tumbar el bucle y APAGA cierra limpio al completar el grafo.
# Sin emojis en codigo.
import hashlib, os, shutil, socket, statistics, struct, subprocess
import sys, threading, time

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
    ruta = f"/tmp/void-v19-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v19-{nombre}"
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


# Programas en disco por el camino sin idioma humano.
for nombre, hacer in hace_todo.PROGRAMAS_RED_EVENTO.items():
    prog = hacer()
    escribe(os.path.join(EJ, nombre + ".signos"),
            (prog.signos() + "\n").encode("utf-8"))
    ruta = compila_disco(nombre, os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{len(prog.signos().encode('utf-8'))} B signos, "
          f"{os.path.getsize(ruta)} B ELF")


def servidor(ruta, args=()):
    srv = subprocess.Popen([ruta, *args], stdout=subprocess.PIPE,
                           text=True)
    puerto = int(srv.stdout.readline())
    assert 0 < puerto < 65536, puerto
    return srv, puerto


def fin_servidor(srv):
    resto = srv.stdout.read()
    assert srv.wait(timeout=60) == 0
    return [int(x) for x in resto.split()]


# Bordes exactos ESPERA/APAGA/SUELTA: relaciones porque fd y
# puerto los asigna el kernel, -9 sale como u64 en el PRINT.
r = corre([os.path.join(EJ, "bordes-evento")])
v = [int(x) for x in r.stdout.split()]
assert len(v) == 19, v
assert v[0] > 0 and v[1] >= 0 and v[2] >= 0, v
assert v[3] == 0 and v[4] == 0, v          # suelta, apaga WR
assert v[5] == 1 and v[6] & 1, v           # poll listos, POLLIN
assert v[7] == 0, v                        # EOF tras apaga WR
assert v[8] == 0 and v[9] == 0 and v[10] == 0, v
assert v[11] == 0 and v[12] == 0, v        # poll vacio, nfds 0
assert v[13] == 1 and v[14] == 32, v       # fd malo: POLLNVAL
assert v[15] == 2**64 - 9 and v[16] == 2**64 - 9, v
assert v[17] == 0 and v[18] == 0, v        # apaga+cierra listen
print(f"bordes-evento exacto: revents {v[6]}, POLLNVAL {v[14]}, "
      f"-errno visible")

# Concurrencia real con UN obrero: 32 clientes abiertos a la vez
# mandan un byte y reciben su eco SIN cerrar (en secuencia solo
# el primero lo recibiria; con pool harian falta 32 obreros).
srv, puerto = servidor(os.path.join(EJ, "red-evento"))
conns = [socket.create_connection(("127.0.0.1", puerto), timeout=10)
         for _ in range(32)]
for i, c in enumerate(conns):
    c.sendall(bytes([i]))
for i, c in enumerate(conns):
    assert c.recv(1) == bytes([i]), i
total_esperado = 32
for c in conns:
    datos = bytes(j % 251 for j in range(50000))
    c.sendall(datos)
    c.shutdown(socket.SHUT_WR)
    eco = b""
    while True:
        b = c.recv(65536)
        if not b:
            break
        eco += b
    assert eco == datos
    c.close()
    total_esperado += len(datos)
total, servidos, cortados, maximo, obreros, aceptados = \
    fin_servidor(srv)
assert total == total_esperado, (total, total_esperado)
assert (servidos, cortados, maximo, obreros, aceptados) == \
    (32, 0, 32, 1, 32), (servidos, cortados, maximo, obreros,
                          aceptados)
print(f"red-evento 1 obrero: 32 simultaneos, maximo {maximo}, "
      f"total {total} exacto")


def cliente_eco(puerto, datos):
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
    assert not any(h.is_alive() for h in hilos), "cliente colgado"
    assert not errores, errores


# Variantes nunca vistas: cliente vacio, chunk que no divide,
# chunk 1, muchos clientes. Total y conteos exactos.
for clientes, chunk, totales in (
        (1, 65536, [0]),
        (3, 1000, [1, 999983, 12345]),
        (16, 4096, [i * 7777 % 200000 for i in range(16)]),
        (7, 1, [0, 1, 2, 5000, 65535, 65536, 100000])):
    prog = hace_todo.red_evento(clientes=clientes, chunk=chunk)
    ruta = compila_signos(f"ev-{clientes}-{chunk}", prog.signos())
    srv, puerto = servidor(ruta)
    clientes_en_paralelo(puerto, totales)
    total, servidos, cortados, maximo, obreros, aceptados = \
        fin_servidor(srv)
    assert total == sum(totales), (clientes, chunk, total)
    assert (servidos, cortados, obreros, aceptados) == \
        (clientes, 0, 1, clientes), (clientes, servidos, cortados)
    assert 1 <= maximo <= clientes, maximo
print("red-evento exacto en 4 variantes clientes/chunk")

# Cliente que no lee su eco (ventana chica, manda mucho sin leer)
# no bloquea a un rapido; vacio y corte con RST no tumban.
prog = hace_todo.red_evento(clientes=4, chunk=4096)
ruta = compila_signos("ev-lento", prog.signos())
srv, puerto = servidor(ruta)
lento = socket.socket()
lento.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
lento.settimeout(15)
lento.connect(("127.0.0.1", puerto))
datos_lento = bytes(i % 251 for i in range(4 * 1024 * 1024))
lento.setblocking(False)
enviado = 0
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
rapido.shutdown(socket.SHUT_WR)
assert rapido.recv(9) == b""
rapido.close()
vacio = socket.create_connection(("127.0.0.1", puerto), timeout=10)
vacio.shutdown(socket.SHUT_WR)
assert vacio.recv(1) == b""
vacio.close()
corte = socket.create_connection(("127.0.0.1", puerto), timeout=10)
corte.sendall(b"x" * 100000)
corte.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                 struct.pack("ii", 1, 0))
corte.close()                                   # RST a mitad
# El lento ahora manda el resto y lee todo su eco exacto.
eco = b""
while enviado < len(datos_lento):
    trozo = datos_lento[enviado:enviado + 65536]
    lento.sendall(trozo)
    enviado += len(trozo)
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
total, servidos, cortados, maximo, obreros, aceptados = \
    fin_servidor(srv)
base = len(datos_lento) + 9
assert base <= total <= base + 100000, (total, base)
assert (servidos, cortados, obreros, aceptados) == (3, 1, 1, 4), \
    (servidos, cortados, aceptados)
print(f"lento sin leer no bloquea: rapido eco en {ms_rapido:.1f} ms, "
      f"vacio ok, corte RST contado, total {total}")

# Errores duros exit 9 con grafo intacto: sin llave, sub-op
# imposible, paquete sobrante por sub-op nueva, destino
# imposible y huella alterada.
prog = hace_todo.red_evento()
def muta(fn):
    nodos = [fn(op, a, b) for op, a, b in prog.nodes]
    return voidc.a_signos(voidc.con_huella(
        [n for n in nodos if n is not None]))

def es_red(sub):
    return lambda op, a, b: op == O["RED"] and (b & 15) == sub

casos = {
    "sin-llave": muta(lambda op, a, b:
                      None if op == O["LLAVE_RED"] else (op, a, b)),
    "sub-imposible": muta(lambda op, a, b:
                          (op, a, (b & ~15) | 10)
                          if es_red(7)(op, a, b) else (op, a, b)),
    "espera-sobrante": muta(lambda op, a, b:
                            (op, a, b | 8192)
                            if es_red(7)(op, a, b) else (op, a, b)),
    "apaga-sobrante": muta(lambda op, a, b:
                           (op, a, b | 1024)
                           if es_red(8)(op, a, b) else (op, a, b)),
    "suelta-sobrante": muta(lambda op, a, b:
                            (op, a, b | 128)
                            if es_red(9)(op, a, b) else (op, a, b)),
    "destino-imposible": muta(lambda op, a, b:
                              (op, 8, b)
                              if es_red(7)(op, a, b) else (op, a, b)),
}
for nombre, texto in casos.items():
    ruta = f"/tmp/void-v19-malo-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
    antes = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == antes, nombre
# Huella alterada: un digito del texto sin rehacer huella.
texto = prog.signos()
ruta = "/tmp/void-v19-malo-huella"
escribe(ruta, (texto[:-1] + str((int(texto[-1]) + 1) % 10))
        .encode("utf-8"))
corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
antes = open(ruta, "rb").read()
r = corre([AUTO, ruta], ok=False)
assert r.returncode == 9 and open(ruta, "rb").read() == antes
print(f"errores duros exit 9 grafo intacto: {len(casos) + 1} casos")

# Clientes lentos que duermen con la conexion abierta: la espera
# se elimina, no se acelera. Secuencia paga 16 esperas, pool de 4
# paga 4 rondas, event loop de 1 obrero paga 1, C poll igual.
C_POLL = r"""
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static void suelta(int fd) {
    int f = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, f | O_NONBLOCK);
}
int main(int argc, char **argv) {
    int clientes = atoi(argv[1]);
    int lf = socket(AF_INET, SOCK_STREAM, 0);
    int uno = 1;
    setsockopt(lf, SOL_SOCKET, SO_REUSEADDR, &uno, sizeof uno);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = 0;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(lf, (struct sockaddr *)&a, sizeof a)) return 1;
    if (listen(lf, 128)) return 1;
    socklen_t largo = sizeof a;
    getsockname(lf, (struct sockaddr *)&a, &largo);
    printf("%d\n", ntohs(a.sin_port)); fflush(stdout);
    suelta(lf);
    static int fds[64]; static long desde[64], hasta[64];
    static char bufs[64][4096];
    for (int i = 0; i < clientes; i++) fds[i] = -1;
    long total = 0; int servidos = 0, aceptados = 0;
    int activos = 0, maximo = 0;
    while (servidos < clientes) {
        struct pollfd pf[65];
        pf[0].fd = aceptados < clientes ? lf : -1;
        pf[0].events = POLLIN; pf[0].revents = 0;
        for (int i = 0; i < clientes; i++) {
            pf[i + 1].fd = fds[i];
            pf[i + 1].events = hasta[i] ? POLLOUT : POLLIN;
            pf[i + 1].revents = 0;
        }
        if (poll(pf, clientes + 1, -1) < 0) return 1;
        if (pf[0].revents & POLLIN) {
            int c = accept(lf, 0, 0);
            if (c >= 0) {
                suelta(c);
                for (int i = 0; i < clientes; i++)
                    if (fds[i] < 0) { fds[i] = c; break; }
                aceptados++;
                if (++activos > maximo) maximo = activos;
            }
        }
        for (int i = 0; i < clientes; i++) {
            short re = pf[i + 1].revents;
            if (!re || fds[i] < 0) continue;
            if (hasta[i]) {
                if (!(re & (POLLOUT | POLLERR | POLLHUP))) continue;
                ssize_t w = send(fds[i], bufs[i] + desde[i],
                                 hasta[i] - desde[i], MSG_NOSIGNAL);
                if (w > 0) {
                    total += w; desde[i] += w;
                    if (desde[i] >= hasta[i]) desde[i] = hasta[i] = 0;
                } else if (w < 0) return 1;
                continue;
            }
            if (!(re & (POLLIN | POLLERR | POLLHUP))) continue;
            ssize_t n = recv(fds[i], bufs[i], 4096, 0);
            if (n == 0) {
                shutdown(fds[i], SHUT_RDWR); close(fds[i]);
                fds[i] = -1; servidos++; activos--;
            } else if (n > 0) {
                long off = 0;
                while (off < n) {
                    ssize_t w = send(fds[i], bufs[i] + off, n - off,
                                     MSG_NOSIGNAL);
                    if (w < 0) { desde[i] = off; hasta[i] = n; break; }
                    total += w; off += w;
                }
            }
        }
    }
    shutdown(lf, SHUT_RDWR);
    printf("%ld\n%d\n0\n%d\n1\n%d\n", total, servidos, maximo,
           aceptados);
    close(lf);
    return 0;
}
"""
escribe("/tmp/void-v19-poll.c", C_POLL.encode())
corre(["cc", "-O2", "/tmp/void-v19-poll.c", "-o", "/tmp/void-v19-poll-c"])

N_LENTOS = 16
seq = compila_signos("servidor-seq",
                     hace_todo.red_servidor(clientes=N_LENTOS).signos())
pool = compila_signos("pool16",
                      hace_todo.red_pool(clientes=N_LENTOS,
                                         obreros=4).signos())
evento = compila_signos("evento16",
                        hace_todo.red_evento(clientes=N_LENTOS).signos())


def mide(ruta, args=()):
    srv, puerto = servidor(ruta, args)
    def lento():
        datos = bytes(i % 251 for i in range(65536))
        with socket.create_connection(("127.0.0.1", puerto),
                                      timeout=30) as c:
            c.sendall(datos[:1])
            assert c.recv(1) == datos[:1]
            time.sleep(0.05)
            c.sendall(datos[1:])
            c.shutdown(socket.SHUT_WR)
            eco = datos[:1]
            while True:
                b = c.recv(65536)
                if not b:
                    break
                eco += b
        assert eco == datos
    errores = []
    def trabajo():
        try:
            lento()
        except BaseException as e:
            errores.append(e)
    hilos = [threading.Thread(target=trabajo)
             for _ in range(N_LENTOS)]
    t0 = time.perf_counter()
    for h in hilos:
        h.start()
    for h in hilos:
        h.join(60)
    assert not errores, errores
    vals = fin_servidor(srv)
    dt = time.perf_counter() - t0
    assert vals[0] == N_LENTOS * 65536, vals
    return dt


tiempos = {"secuencia": [], "pool": [], "evento": [], "c": []}
for ronda in range(5):
    tiempos["secuencia"].append(mide(seq))
    tiempos["pool"].append(mide(pool))
    tiempos["evento"].append(mide(evento))
    tiempos["c"].append(mide("/tmp/void-v19-poll-c", (str(N_LENTOS),)))
med = {k: statistics.median(v) for k, v in tiempos.items()}
print(f"clientes lentos {N_LENTOS}x50ms: void secuencia "
      f"{med['secuencia'] * 1000:.1f} ms, void pool4 "
      f"{med['pool'] * 1000:.1f} ms, void evento1 "
      f"{med['evento'] * 1000:.1f} ms "
      f"({med['secuencia'] / med['evento']:.2f}x contra secuencia, "
      f"{med['pool'] / med['evento']:.2f}x contra pool), C poll "
      f"{med['c'] * 1000:.1f} ms "
      f"({med['c'] / med['evento']:.2f}x void contra C)")

# Regresion: v18 completa con el mismo compilador.
r = corre([sys.executable, os.path.join(EJ, "verifica_v18.py")],
          timeout=900)
assert "punto fijo voidc" in r.stdout
print("regresion v18 completa verde")
print("void v19 OK")
