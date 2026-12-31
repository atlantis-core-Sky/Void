#!/usr/bin/env python3
# Verifica void v22 epoll con llave en signos: sub-ops RED
# EPOLL_CREA=10, AGREGA=11, CAMBIA=12, QUITA=13, ESPERA=14,
# ESPERA0=15, misma llave red y solo 127.0.0.1 fisico. Un obrero
# atiende 128 clientes sin barrido poll: el kernel devuelve solo
# listos con dato=slot+1. Backpressure con CAMBIA a EPOLLOUT.
# Sin emojis en codigo.
import hashlib, os, shutil, socket, statistics, struct, subprocess
import sys, threading, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import hace_signos, hace_todo, hace_voidc, voidc
O = voidc.OPS
EJ = os.path.join(RAIZ, "ejemplos")
AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")


def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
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
    ruta = f"/tmp/void-v22-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v22-{nombre}"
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


for nombre, hacer in hace_todo.PROGRAMAS_RED_EPOLL.items():
    prog = hacer()
    escribe(os.path.join(EJ, nombre + ".signos"),
            (prog.signos() + "\n").encode("utf-8"))
    ruta = compila_disco(nombre, os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{len(prog.signos().encode('utf-8'))} B signos, "
          f"{os.path.getsize(ruta)} B ELF")


def servidor(ruta):
    srv = subprocess.Popen([ruta], stdout=subprocess.PIPE, text=True)
    puerto = int(srv.stdout.readline())
    assert 0 < puerto < 65536, puerto
    return srv, puerto


def fin_servidor(srv):
    resto = srv.stdout.read()
    assert srv.wait(timeout=60) == 0
    return [int(x) for x in resto.split()]


# Bordes exactos: -errno sale como u64 en PRINT.
r = corre([os.path.join(EJ, "bordes-epoll")])
v = [int(x) for x in r.stdout.split()]
assert len(v) == 27, v
assert v[0] > 0 and v[1] >= 0, v
assert v[2] == 0 and v[3] == 2**64 - 17 and v[4] == 0, v
assert v[5] >= 0 and v[6] == 1 and v[7] == 1 and v[8] == 777, v
assert v[9] >= 0 and v[10] == 0 and v[11] == 0, v
assert v[12] == 1 and v[13] & 1 and v[14] == 888, v
assert v[15] == 0 and v[16] == 0 and v[17] == 0, v
assert v[18] == 2**64 - 2 and v[19] == 0, v
assert v[20] == 2**64 - 9 and v[21] == 2**64 - 9, v
assert v[22:] == [0, 0, 0, 0, 0], v
print(f"bordes-epoll exacto: dato 777/888, evento EOF {v[13]}, "
      f"-17/-2/-9 visibles")

# 128 simultaneos, 1 obrero: byte eco sin cerrar y luego eco
# completo exacto por cliente.
srv, puerto = servidor(os.path.join(EJ, "red-epoll"))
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
total, servidos, cortados, maximo, obreros, aceptados = fin_servidor(srv)
assert total == total_esperado, (total, total_esperado)
assert (servidos, cortados, maximo, obreros, aceptados) == \
    (128, 0, 128, 1, 128), (servidos, cortados, maximo, aceptados)
print(f"red-epoll 1 obrero: 128 simultaneos, maximo {maximo}, "
      f"total {total} exacto")


def cliente_eco(puerto, datos):
    with socket.create_connection(("127.0.0.1", puerto),
                                  timeout=30) as c:
        c.sendall(datos); c.shutdown(socket.SHUT_WR)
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
    assert not any(h.is_alive() for h in hilos)
    assert not errores, errores


for clientes, chunk, totales in (
        (1, 65536, [0]),
        (3, 1000, [1, 999983, 12345]),
        (64, 4096, [i * 7777 % 200000 for i in range(64)]),
        (7, 1, [0, 1, 2, 5000, 65535, 65536, 100000])):
    prog = hace_todo.red_epoll(clientes=clientes, chunk=chunk)
    ruta = compila_signos(f"ep-{clientes}-{chunk}", prog.signos())
    srv, puerto = servidor(ruta)
    clientes_en_paralelo(puerto, totales)
    total, servidos, cortados, maximo, obreros, aceptados = \
        fin_servidor(srv)
    assert total == sum(totales), (clientes, chunk, total)
    assert (servidos, cortados, obreros, aceptados) == \
        (clientes, 0, 1, clientes), (clientes, servidos, cortados)
    assert 1 <= maximo <= clientes, maximo
print("red-epoll exacto en 4 variantes clientes/chunk")

# Lento sin leer no bloquea: backpressure EPOLLOUT, rapido pasa,
# vacio y RST no tumban, lento completa exacto.
prog = hace_todo.red_epoll(clientes=4, chunk=4096)
ruta = compila_signos("ep-lento", prog.signos())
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
total, servidos, cortados, maximo, obreros, aceptados = fin_servidor(srv)
base = len(datos_lento) + 9
assert base <= total <= base + 100000, (total, base)
assert (servidos, cortados, obreros, aceptados) == (3, 1, 1, 4), \
    (servidos, cortados, aceptados)
print(f"lento sin leer no bloquea: rapido eco en {ms_rapido:.1f} ms, "
      f"vacio ok, RST contado, total {total}")

# Errores duros exit 9, grafo intacto.
prog = hace_todo.red_epoll()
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
    "espera-sobrante": muta(lambda op, a, b:
                            (op, a, b | 8192) if es_red(14)(op, a, b)
                            else (op, a, b)),
    "destino-imposible": muta(lambda op, a, b:
                              (op, 8, b) if es_red(14)(op, a, b)
                              else (op, a, b)),
}
for nombre, texto in casos.items():
    ruta = f"/tmp/void-v22-malo-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
    antes = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == antes, nombre
texto = prog.signos()
ruta = "/tmp/void-v22-malo-huella"
escribe(ruta, (texto[:-1] + str((int(texto[-1]) + 1) % 10))
        .encode("utf-8"))
corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
antes = open(ruta, "rb").read()
r = corre([AUTO, ruta], ok=False)
assert r.returncode == 9 and open(ruta, "rb").read() == antes
print(f"errores duros exit 9 grafo intacto: {len(casos) + 1} casos")

# Clientes lentos 64 x 50 ms: epoll 1 obrero contra poll v19
# 1 obrero y C epoll mismo diseno. Manda la espera: paridad.
def mide_lentos(ruta, n=64):
    srv, puerto = servidor(ruta)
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


ruta_ep64 = compila_signos(
    "ep64", hace_todo.red_epoll(clientes=64, chunk=4096).signos())
ruta_poll64 = compila_signos(
    "poll64", hace_todo.red_evento(clientes=64, chunk=4096).signos())
tiempos = {"epoll": [], "poll": []}
for _ in range(5):
    tiempos["epoll"].append(mide_lentos(ruta_ep64))
    tiempos["poll"].append(mide_lentos(ruta_poll64))
med = {k: statistics.median(v) for k, v in tiempos.items()}
print(f"lentos 64x50ms: void epoll {med['epoll']:.1f} ms, "
      f"void poll {med['poll']:.1f} ms, "
      f"{med['poll'] / med['epoll']:.2f}x poll/epoll")

# Regresion: fib e IAM exactos con compilador v22.
for nombre, esperado in (("fib", "75025"),):
    ruta = compila_disco(nombre)
    assert corre([ruta]).stdout.strip() == esperado
ruta = compila_disco("iam-general")
salida = corre([ruta]).stdout.split()
assert salida[:2] == ["1979259", "9898183943636"], salida
print("regresion fib/IAM exacta con compilador v22")
print("verifica_v22 OK")
