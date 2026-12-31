#!/usr/bin/env python3
# Verifica void v23 timers con llave en signos: nodo TIEMPO=69
# signo reloj, llave 70. AHORA=0 ms monotonicos, DUERME=1,
# CREA=2 timerfd no-bloqueante, ARMA=3 periodico (0 desarma),
# LEE=4 expiraciones o -11, CIERRA=5. Sin llave no compila.
# El timerfd se registra en epoll con dato 999: servidor con
# reloj sin hilo dormido aparte. Sin emojis en codigo.
import hashlib, os, shutil, socket, statistics, subprocess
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
    ruta = f"/tmp/void-v23-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta]); os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


gen1_ruta, gen1 = bootstrap("voidc", SIGNOS, AUTO)
_, gen2 = bootstrap("voidc", SIGNOS, gen1_ruta, "2")
assert gen1 == gen2, "voidc gen1 != gen2"
escribe(AUTO, gen2); os.chmod(AUTO, 0o755)
escribe(os.path.join(EJ, "voidc"), gen2)
os.chmod(os.path.join(EJ, "voidc"), 0o755)
print(f"punto fijo voidc: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")

gen1_ruta, gen1 = bootstrap("signos", SIGNOS, AUTO)
_, gen2 = bootstrap("signos", gen1_ruta, AUTO, "2")
assert gen1 == gen2, "signos gen1 != gen2"
escribe(SIGNOS, gen2); os.chmod(SIGNOS, 0o755)
print(f"punto fijo signos: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v23-{nombre}"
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


for nombre, hacer in hace_todo.PROGRAMAS_TIEMPO.items():
    prog = hacer()
    escribe(os.path.join(EJ, nombre + ".signos"),
            (prog.signos() + "\n").encode("utf-8"))
    ruta = compila_disco(nombre, os.path.join(EJ, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{len(prog.signos().encode('utf-8'))} B signos, "
          f"{os.path.getsize(ruta)} B ELF")

# Bordes exactos: -errno sale como u64 en PRINT.
t0 = time.perf_counter()
r = corre([os.path.join(EJ, "bordes-tiempo")])
pared = (time.perf_counter() - t0) * 1000
v = [int(x) for x in r.stdout.split()]
assert len(v) == 17, v
assert v[0] == 0 and 60 <= v[1] < 200, v          # duerme 60
assert v[2:5] == [111, 555, 666], v               # centinelas
assert v[5] > 0 and v[6] == 0, v                  # fd, arma
assert v[7] == 2**64 - 11, v                      # lee sin vencer
assert 3 <= v[8] <= 6, v                          # expiraciones 95/30
assert v[9] == 2**64 - 11 and v[10] == 0, v       # lee, desarma
assert v[11] == 2**64 - 11 and v[12] == 0, v      # desarmado, cierra
assert v[13] == 2**64 - 9 and v[14] == 2**64 - 9, v
assert v[15] == 0 and 225 <= v[16] < 500, v       # total monotonico
print(f"bordes-tiempo exacto: delta {v[1]} ms, expiraciones "
      f"{v[8]}, total {v[16]} ms, pared {pared:.1f} ms")


def servidor(ruta):
    srv = subprocess.Popen([ruta], stdout=subprocess.PIPE, text=True)
    puerto = int(srv.stdout.readline())
    assert 0 < puerto < 65536, puerto
    return srv, puerto


def fin_servidor(srv):
    resto = srv.stdout.read()
    assert srv.wait(timeout=60) == 0
    return [int(x) for x in resto.split()]


def corre_clientes(ruta, n, lento_ms, tam):
    srv, puerto = servidor(ruta)
    errores = []
    def cliente(i):
        datos = (f"cliente-{i}-".encode() * 10000)[:tam]
        try:
            with socket.create_connection(("127.0.0.1", puerto),
                                          timeout=15) as s:
                if i % 2 == 0 and lento_ms:
                    time.sleep(lento_ms / 1000)
                s.sendall(datos); s.shutdown(socket.SHUT_WR)
                eco = b""
                while True:
                    b = s.recv(65536)
                    if not b:
                        break
                    eco += b
                assert eco == datos, (i, len(eco), len(datos))
        except Exception as e:
            errores.append((i, repr(e)))
    hilos = [threading.Thread(target=cliente, args=(i,))
             for i in range(n)]
    t0 = time.perf_counter()
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    ms = (time.perf_counter() - t0) * 1000
    recibo = fin_servidor(srv)
    assert not errores, errores
    return ms, recibo


# red-timer en disco: 8 clientes, mitad lentos 320 ms, timer
# 50 ms: ticks mientras espera, eco exacto.
ms, recibo = corre_clientes(os.path.join(EJ, "red-timer"), 8, 320, 20000)
total, servidos, cortados, maximo, obreros, aceptados, ticks = recibo
assert (total, servidos, cortados, obreros, aceptados) == \
    (160000, 8, 0, 1, 8), recibo
assert ticks >= 4, recibo
print(f"red-timer: 8 clientes eco exacto en {ms:.1f} ms, "
      f"ticks {ticks} (timer 50 ms en el mismo epoll)")

# Variantes nunca vistas: clientes/timer/chunk distintos.
for n, timer_ms, chunk, lento in ((3, 25, 4096, 130),
                                  (16, 100, 1000, 260),
                                  (1, 40, 65536, 90)):
    ruta = compila_signos(
        f"rt{n}-{timer_ms}",
        hace_todo.red_epoll(clientes=n, chunk=chunk,
                            timer_ms=timer_ms).signos())
    ms, recibo = corre_clientes(ruta, n, lento, 5000)
    total, servidos, cortados, maximo, obreros, aceptados, ticks = recibo
    assert (servidos, cortados, aceptados) == (n, 0, n), recibo
    assert total == n * 5000, recibo
    assert ticks >= 1, recibo
    print(f"variante n={n} timer={timer_ms} chunk={chunk}: "
          f"eco exacto, ticks {ticks}, {ms:.1f} ms")

# Errores duros exit 9, grafo intacto.
prog = hace_todo.bordes_tiempo()
def muta(fn):
    nodos = [fn(op, a, b) for op, a, b in prog.nodes]
    return voidc.a_signos(voidc.con_huella(
        [n for n in nodos if n is not None]))

def es_tiempo(sub):
    return lambda op, a, b: op == O["TIEMPO"] and (b & 15) == sub

casos = {
    "sin-llave": muta(lambda op, a, b:
                      None if op == O["LLAVE_TIEMPO"] else (op, a, b)),
    "ahora-sobrante": muta(lambda op, a, b:
                           (op, a, b | 16) if es_tiempo(0)(op, a, b)
                           else (op, a, b)),
    "crea-sobrante": muta(lambda op, a, b:
                          (op, a, b | 16) if es_tiempo(2)(op, a, b)
                          else (op, a, b)),
    "arma-sobrante": muta(lambda op, a, b:
                          (op, a, b | 1024) if es_tiempo(3)(op, a, b)
                          else (op, a, b)),
    "lee-sobrante": muta(lambda op, a, b:
                         (op, a, b | 128) if es_tiempo(4)(op, a, b)
                         else (op, a, b)),
    "sub-imposible": muta(lambda op, a, b:
                          (op, a, 6) if es_tiempo(0)(op, a, b)
                          else (op, a, b)),
    "destino-imposible": muta(lambda op, a, b:
                              (op, 8, b) if es_tiempo(0)(op, a, b)
                              else (op, a, b)),
}
for nombre, texto in casos.items():
    ruta = f"/tmp/void-v23-malo-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
    antes = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == antes, nombre
texto = prog.signos()
ruta = "/tmp/void-v23-malo-huella"
escribe(ruta, (texto[:-1] + str((int(texto[-1]) + 1) % 10))
        .encode("utf-8"))
corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
antes = open(ruta, "rb").read()
r = corre([AUTO, ruta], ok=False)
assert r.returncode == 9 and open(ruta, "rb").read() == antes
print(f"errores duros exit 9 grafo intacto: {len(casos) + 1} casos")

# Precision DUERME contra Python: mediana de dormir 50 ms.
def duerme_void():
    p = hace_todo.P(); p.llave_tiempo().arena(4096)
    p.tiempo_ahora(1)
    p.const(4, 50).tiempo_duerme(4, 4)
    p.tiempo_ahora(2).n("SUB", 2, 1).n("PRINT", 2).salir()
    return p

ruta = compila_signos("duerme50", duerme_void().signos())
void_ms = [int(corre([ruta]).stdout) for _ in range(7)]
py_ms = []
for _ in range(7):
    t0 = time.perf_counter(); time.sleep(0.05)
    py_ms.append((time.perf_counter() - t0) * 1000)
print(f"duerme 50 ms: void mediana {statistics.median(void_ms)} ms "
      f"(rango {min(void_ms)}-{max(void_ms)}), Python mediana "
      f"{statistics.median(py_ms):.1f} ms")
assert 50 <= statistics.median(void_ms) <= 65

# AHORA en loop: costo por lectura de reloj.
def ahora_loop(n=200000):
    p = hace_todo.P(); p.llave_tiempo().arena(4096)
    p.const(1, 0).const(2, 0)
    p.etiqueta("l").cmpi(1, n).salto("JAE", "fin")
    p.tiempo_ahora(3).n("ADD", 2, 3)
    p.inc(1).jmp("l")
    p.etiqueta("fin").n("PRINT", 2).salir()
    return p

ruta = compila_signos("ahora-loop", ahora_loop().signos())
tiempos = []
for _ in range(5):
    t0 = time.perf_counter(); corre([ruta])
    tiempos.append((time.perf_counter() - t0) * 1000)
med = statistics.median(tiempos)
print(f"ahora x200000: {med:.1f} ms mediana, "
      f"{med * 1000 / 200000:.2f} us por lectura")

# Regresion v22 completa con compilador v23.
r = corre([sys.executable, os.path.join(EJ, "verifica_v22.py")])
assert "verifica_v22 OK" in r.stdout, r.stdout[-2000:]
print("regresion v22 completa verde con compilador v23")
print("verifica_v23 OK")
