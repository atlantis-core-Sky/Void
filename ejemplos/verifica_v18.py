#!/usr/bin/env python3
# Verifica void v18 servidor pool paralelo en signos: W obreros
# lanzados una vez aceptan sobre el mismo listen fd, cliente
# reclamado con fetch-add antes de aceptar, buffer propio por
# obrero, total/activos atomicos y maximo simultaneo con CAS.
# Sin opcode nuevo: RED v17 + HILO v13 componen el sistema.
# Prueba de paralelismo real: 4 clientes abiertos a la vez
# reciben eco sin cerrar (en secuencia solo el primero lo
# recibiria) y clientes lentos no bloquean a los demas.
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
    ruta = f"/tmp/void-v18-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v18-{nombre}"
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


# Programa en disco por el camino sin idioma humano.
for nombre, hacer in hace_todo.PROGRAMAS_RED_POOL.items():
    prog = hacer()
    escribe(os.path.join(EJ, nombre + ".signos"),
            (prog.signos() + "\n").encode("utf-8"))
    ruta = compila_disco(nombre, os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{os.path.getsize(ruta)} B ELF")


def servidor(ruta):
    srv = subprocess.Popen([ruta], stdout=subprocess.PIPE, text=True)
    puerto = int(srv.stdout.readline())
    assert 0 < puerto < 65536, puerto
    return srv, puerto


def cliente_eco(puerto, datos, pausa=0.0):
    with socket.create_connection(("127.0.0.1", puerto),
                                  timeout=30) as c:
        c.sendall(datos)
        if pausa:
            time.sleep(pausa)
        c.shutdown(socket.SHUT_WR)
        eco = b""
        while True:
            b = c.recv(65536)
            if not b:
                break
            eco += b
    assert eco == datos, (len(eco), len(datos))
    return len(datos)


def clientes_en_paralelo(puerto, totales, pausa=0.0):
    errores = []
    def trabajo(total):
        try:
            cliente_eco(puerto,
                        bytes(i % 251 for i in range(total)), pausa)
        except BaseException as e:      # se reporta al final
            errores.append(e)
    hilos = [threading.Thread(target=trabajo, args=(t,))
             for t in totales]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join(60)
    assert not any(h.is_alive() for h in hilos), "cliente colgado"
    assert not errores, errores


# Paralelismo real: 4 clientes abiertos a la vez, cada uno manda
# un byte y recibe su eco SIN cerrar. Un servidor en secuencia
# solo ecoaria al primero y los demas esperarian EOF.
srv, puerto = servidor(os.path.join(EJ, "red-pool"))
total_esperado = 0
for ronda in range(2):
    conns = [socket.create_connection(("127.0.0.1", puerto),
                                      timeout=10)
             for _ in range(4)]
    for i, c in enumerate(conns):
        c.sendall(bytes([65 + ronda * 4 + i]))
    for i, c in enumerate(conns):
        eco = c.recv(1)
        assert eco == bytes([65 + ronda * 4 + i]), (ronda, i, eco)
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
        total_esperado += 1 + len(datos)
resto = srv.stdout.read()
assert srv.wait(timeout=30) == 0
total, servidos, maximo, lanzas = (int(x) for x in resto.split())
assert total == total_esperado, (total, total_esperado)
assert servidos == 8, servidos
assert maximo == 4, maximo
assert lanzas == 4, lanzas
print(f"red-pool paralelo real: 8 clientes, maximo simultaneo "
      f"{maximo}, total {total} exacto, lanzas {lanzas}")

# Variantes nunca vistas: obreros > clientes, chunk chico que
# no divide, cliente vacio, muchos clientes con pocos obreros.
for clientes, obreros, chunk, totales in (
        (1, 1, 65536, [0]),
        (3, 8, 1000, [1, 999983, 12345]),
        (16, 4, 4096, [i * 7777 % 200000 for i in range(16)]),
        (7, 3, 1, [0, 1, 2, 5000, 65535, 65536, 100000])):
    prog = hace_todo.red_pool(clientes=clientes, obreros=obreros,
                              chunk=chunk)
    ruta = compila_signos(f"pool-{clientes}-{obreros}-{chunk}",
                          prog.signos())
    srv, puerto = servidor(ruta)
    clientes_en_paralelo(puerto, totales)
    resto = srv.stdout.read()
    assert srv.wait(timeout=30) == 0
    total, servidos, maximo, lanzas = (int(x) for x in resto.split())
    assert total == sum(totales), (clientes, obreros, total)
    assert servidos == clientes, (clientes, servidos)
    assert 1 <= maximo <= min(clientes, obreros), maximo
    assert lanzas == obreros, lanzas
print("red-pool exacto en 4 variantes clientes/obreros/chunk")

# Sin llave de red o sin llave de hilo no compila, exit 9 y el
# grafo queda intacto: el sistema exige ambas llaves.
prog = hace_todo.red_pool()
for llave in ("LLAVE_RED", "LLAVE_HILO"):
    nodos = [n for n in prog.nodes if n[0] != O[llave]]
    texto = voidc.a_signos(voidc.con_huella(nodos))
    ruta = f"/tmp/void-v18-sin-{llave.lower()}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
    antes = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (llave, r.returncode)
    assert open(ruta, "rb").read() == antes, llave
print("sin llave red o hilo: exit 9, grafo intacto")

# Clientes lentos: cada cliente manda 1 byte, espera su eco y
# duerme 50 ms con la conexion abierta antes de mandar el resto
# y cerrar. En secuencia el servidor paga 8 esperas seguidas;
# con pool de 4 paga 2 rondas. Mismo trabajo, espera eliminada.
C_POOL = r"""
#include <arpa/inet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static int listen_fd, clientes;
static atomic_long ticket, total, activos, maximo;
static void *obrero(void *arg) {
    (void)arg; long servidos = 0; char buf[65536];
    for (;;) {
        if (atomic_fetch_add(&ticket, 1) >= clientes) break;
        int c = accept(listen_fd, 0, 0); if (c < 0) exit(1);
        long ahora = atomic_fetch_add(&activos, 1) + 1, m;
        while ((m = atomic_load(&maximo)) < ahora)
            if (atomic_compare_exchange_weak(&maximo, &m, ahora)) break;
        for (;;) {
            ssize_t n = recv(c, buf, sizeof buf, 0);
            if (n == 0) break; if (n < 0) exit(1);
            atomic_fetch_add(&total, n);
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = send(c, buf + off, n - off, MSG_NOSIGNAL);
                if (w < 0) exit(1); off += w;
            }
        }
        close(c); atomic_fetch_add(&activos, -1); servidos++;
    }
    return (void *)servidos;
}
int main(int argc, char **argv) {
    clientes = atoi(argv[1]); int obreros = atoi(argv[2]);
    listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int uno = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &uno, sizeof uno);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = 0;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listen_fd, (struct sockaddr *)&a, sizeof a)) return 1;
    if (listen(listen_fd, 64)) return 1;
    socklen_t largo = sizeof a;
    getsockname(listen_fd, (struct sockaddr *)&a, &largo);
    printf("%d\n", ntohs(a.sin_port)); fflush(stdout);
    pthread_t th[64];
    for (int i = 0; i < obreros; i++)
        pthread_create(&th[i], 0, obrero, 0);
    long servidos = 0;
    for (int i = 0; i < obreros; i++) {
        void *v; pthread_join(th[i], &v); servidos += (long)v;
    }
    printf("%ld\n%ld\n%ld\n%d\n", atomic_load(&total), servidos,
           atomic_load(&maximo), obreros);
    close(listen_fd);
    return 0;
}
"""
escribe("/tmp/void-v18-pool.c", C_POOL.encode())
corre(["cc", "-O2", "-pthread", "/tmp/void-v18-pool.c",
       "-o", "/tmp/void-v18-pool-c"])

seq = compila_signos("servidor-seq",
                     hace_todo.red_servidor(clientes=8).signos())
pool = os.path.join(EJ, "red-pool")


def mide(ruta, args=()):
    srv = subprocess.Popen([ruta, *args], stdout=subprocess.PIPE,
                           text=True)
    puerto = int(srv.stdout.readline())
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
    hilos = [threading.Thread(target=trabajo) for _ in range(8)]
    t0 = time.perf_counter()
    for h in hilos:
        h.start()
    for h in hilos:
        h.join(60)
    assert not errores, errores
    resto = srv.stdout.read()
    assert srv.wait(timeout=30) == 0
    dt = time.perf_counter() - t0
    vals = [int(x) for x in resto.split()]
    assert vals[0] == 8 * 65536, vals
    if len(vals) > 1:
        assert vals[1] == 8 and vals[3] == 4, vals
    return dt


tiempos = {"secuencia": [], "pool": [], "c": []}
for ronda in range(5):
    tiempos["secuencia"].append(mide(seq))
    tiempos["pool"].append(mide(pool))
    tiempos["c"].append(mide("/tmp/void-v18-pool-c", ("8", "4")))
med = {k: statistics.median(v) for k, v in tiempos.items()}
print(f"clientes lentos 8x50ms: void secuencia "
      f"{med['secuencia'] * 1000:.1f} ms, void pool "
      f"{med['pool'] * 1000:.1f} ms "
      f"({med['secuencia'] / med['pool']:.2f}x), C pthread pool "
      f"{med['c'] * 1000:.1f} ms "
      f"({med['c'] / med['pool']:.2f}x void contra C)")

# Regresion: v17 completa con el mismo compilador.
r = corre([sys.executable, os.path.join(EJ, "verifica_v17.py")],
          timeout=600)
assert "punto fijo voidc" in r.stdout
print("regresion v17 completa verde")
print("void v18 OK")
