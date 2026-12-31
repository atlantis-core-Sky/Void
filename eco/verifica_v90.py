# void v90: EXTERNA6 IPv6 con llave en dos nodos.
# Eco real ::1 x86 (partera y voidc-auto) y ARM
# gen0/gen1 en simulador, recibo VOIDEXT2 de
# 96 B con FNV, rechazos de compilacion y corrida
# (caducada/revocada/sin lista/lista mala),
# revocacion entre conecta y escribe, punto fijo
# x86 y ARM, cuenta exacta y regresion v89.
import ast
import hashlib
import ipaddress
import os
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_todo
import hace_voidc
import hace_signos
import hace_eco
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

O = voidc.OPS
U64 = 1 << 64


def con_signo(v):
    return v - U64 if v >= (1 << 63) else v


def fnv(datos):
    h = 14695981039346656037
    for byte in datos:
        h = ((h ^ byte) * 1099511628211) % U64
    return h


def chequea_recibo(vals, puerto, huella, id_llave=90):
    # vals tras fd/eco: hi, lo, meta_a, meta_b,
    # huella, resultado, instante, FNV.
    hi, lo, meta_a, meta_b = vals[:4]
    assert (hi, lo) == (0, 1), vals
    assert meta_a == puerto | (4102444800 << 16), vals
    assert meta_b == id_llave, vals
    assert vals[4] == huella, vals
    previo = b"VOIDEXT2" + struct.pack(
        "<11Q", hi, lo, meta_a, meta_b, huella,
        vals[5] % U64, vals[6], 1, 10, 0, 0)[:80]
    assert len(previo) == 88
    assert fnv(previo) == vals[7], vals


# --- autoria, catalogo y cuenta exacta ---
assert hace_voidc.construye().signos() + "\n" == open(
    os.path.join(RAIZ, "ejemplos/voidc.signos"),
    encoding="utf-8").read()
assert hace_signos.construye().signos() + "\n" == open(
    os.path.join(RAIZ, "ejemplos/signos.signos"),
    encoding="utf-8").read()
assert hace_todo.externa6().signos() + "\n" == open(
    os.path.join(RAIZ, "ejemplos/externa6.signos"),
    encoding="utf-8").read()
assert hs.construye().signos() + "\n" == open(
    os.path.join(ECO, "voidc-arm.signos"),
    encoding="utf-8").read()
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
ext6 = [e for e in entradas if e["nombre"] == "externa6"]
assert ext6 and ext6[0]["capacidades"] == "red-externa6", ext6
assert O["EXTERNA6"] == 79 and O["LLAVE_EXTERNA6"] == 80
assert O["LLAVE_EXTERNA6B"] == 81
assert voidc.SIGNOS[79] == "⬡"
assert voidc.SIGNOS[80] == "⬢"
assert voidc.SIGNOS[81] == "⬣"
print(f"catalogo: {len(entradas)} programas, "
      f"{cuenta['bytes_signos']} B signos")

# --- llave: pack y validacion unitaria ---
(hi, lo), (ma, mb) = voidc.pack_llave_externa6(
    "2606:4700:4700::1111", 443, 4102444800, 7)
assert (hi, lo) == (0x2606470047000000, 0x1111)
assert ma == 443 | (4102444800 << 16) and mb == 7
for ip in ("::1", "2606:4700:4700::1111"):
    (h, l), (a, b) = voidc.pack_llave_externa6(
        ip, 443, 4102444800, 7)
    assert voidc.llave_externa6_valida(h, l, a, b), ip
for ip in ("::", "ff02::1", "fe80::1", "fec0::1",
           "::ffff:127.0.0.1", "::127.0.0.1"):
    crudo = ipaddress.IPv6Address(ip).packed
    h = int.from_bytes(crudo[:8], "big")
    l = int.from_bytes(crudo[8:], "big")
    assert not voidc.llave_externa6_valida(
        h, l, ma, mb), ip
print("llave externa6: pack hi/lo y destinos ok")


class ServidorEco6:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET6)
        self.sock.bind(("::1", 0))
        self.sock.listen(64)
        self.puerto = self.sock.getsockname()[1]
        self.recibidos = []
        self.aceptados = 0
        self.activo = True
        self.hilo = threading.Thread(
            target=self._corre, daemon=True)
        self.hilo.start()

    def _corre(self):
        while self.activo:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.aceptados += 1
            try:
                datos = c.recv(4096)
                self.recibidos.append(datos)
                if datos:
                    c.sendall(datos)
            except OSError:
                pass
            c.close()

    def cierra(self):
        self.activo = False
        self.sock.close()


def compila_auto(nodos, nombre):
    ruta = f"/tmp/void-v90-{nombre}"
    with open(ruta, "wb") as f:
        f.write(voidc.encode(voidc.con_huella(nodos)))
    r = subprocess.run(
        [os.path.join(RAIZ, "ejemplos/voidc-auto"), ruta],
        capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, (nombre, r.stdout, r.stderr)
    os.chmod(ruta, 0o755)
    return ruta


def corre(ruta, lista=""):
    with tempfile.TemporaryDirectory() as td:
        if lista is not None:
            with open(os.path.join(
                    td, voidc.EXTERNA_LISTA), "w") as f:
                f.write(lista)
        r = subprocess.run([ruta], capture_output=True,
                           text=True, cwd=td, timeout=30)
    assert r.returncode == 0, (r.returncode, r.stdout,
                               r.stderr)
    return [int(x) for x in r.stdout.split()]


def eco_ok(vals, puerto, huella):
    assert vals[0] >= 0, vals
    assert vals[1:5] == [4, 4, 1684631414, 0], vals
    assert con_signo(vals[10]) == vals[0], vals
    assert abs(vals[11] - int(time.time())) < 120, vals
    chequea_recibo(vals[5:], puerto, huella)


# --- x86: punto fijo y cadena signos ---
propio = voidc.de_signos(open(
    os.path.join(RAIZ, "ejemplos/voidc.signos"),
    encoding="utf-8").read())
grafo_propio = voidc.encode(propio)
gen = {}
compilador = os.path.join(RAIZ, "ejemplos/voidc-auto")
for n in (2, 3):
    ruta = f"/tmp/void-v90-gen{n}"
    with open(ruta, "wb") as f:
        f.write(grafo_propio)
    r = subprocess.run([compilador, ruta],
                       capture_output=True, text=True,
                       timeout=300)
    assert r.returncode == 0, r.stdout
    gen[n] = open(ruta, "rb").read()
    os.chmod(ruta, 0o755)
    compilador = ruta
assert gen[2] == gen[3]
assert gen[2] == open(
    os.path.join(RAIZ, "ejemplos/voidc-auto"), "rb").read()
print(f"punto fijo x86 gen2==gen3: {len(gen[2])} B")

cadena = "/tmp/void-v90-cadena"
with open(cadena, "w", encoding="utf-8") as f:
    f.write(hace_todo.externa6().signos() + "\n")
for herramienta in ("signos", "voidc-auto"):
    r = subprocess.run(
        [os.path.join(RAIZ, "ejemplos", herramienta),
         cadena], capture_output=True, text=True,
        timeout=120)
    assert r.returncode == 0, (herramienta, r.stdout)
assert open(cadena, "rb").read() == open(
    os.path.join(RAIZ, "ejemplos/externa6"), "rb").read()
print("cadena signos->grafo->voidc-auto externa6 ok")

# --- x86: eco real ::1 auto y partera ---
servidor = ServidorEco6()
try:
    prog = hace_todo.externa6(puerto=servidor.puerto)
    huella = voidc.con_huella(prog.nodes)[-1][1]
    ruta = compila_auto(prog.nodes, "eco-auto")
    eco_ok(corre(ruta), servidor.puerto, huella)
    signos_ruta = "/tmp/void-v90-eco.signos"
    with open(signos_ruta, "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    r = subprocess.run(
        [sys.executable,
         os.path.join(RAIZ, "src/voidc.py"), signos_ruta,
         "-o", "/tmp/void-v90-eco-partera"],
        capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    eco_ok(corre("/tmp/void-v90-eco-partera"),
           servidor.puerto, huella)
    assert servidor.recibidos == [b"void", b"void"]
    print("eco ::1 x86 auto+partera, recibo VOIDEXT2 ok")

    # otro id en la lista no bloquea el 90
    eco_ok(corre(ruta, "7 99\n"), servidor.puerto, huella)

    # --- rechazos de corrida, sin conectar ---
    aceptados = servidor.aceptados
    for nombre, lista, codigo in (
            ("revocada", "90\n", -1002),
            ("sin lista", None, -1003),
            ("lista mala", "basura\n", -1003)):
        vals = corre(ruta, lista)
        assert con_signo(vals[0]) == codigo, (nombre, vals)
        assert con_signo(vals[6]) == codigo, (nombre, vals)
        chequea_recibo(vals[1:], servidor.puerto, huella)
    caducada = hace_todo.externa6(
        puerto=servidor.puerto, caducidad=1)
    huella_cad = voidc.con_huella(caducada.nodes)[-1][1]
    ruta_cad = compila_auto(caducada.nodes, "caducada")
    vals = corre(ruta_cad)
    assert con_signo(vals[0]) == -1001, vals
    # meta_a lleva caducidad=1, no la de chequea_recibo
    assert vals[3] == servidor.puerto | (1 << 16), vals
    assert vals[5] == huella_cad, vals
    time.sleep(0.2)
    assert servidor.aceptados == aceptados, \
        "un rechazo de corrida conecto"
    print("corrida: -1001 caducada, -1002 revocada, "
          "-1003 sin lista/mala, sin conectar")

finally:
    servidor.cierra()

# Servidor dedicado pa' revocar entre conecta y
# escribe con llave a su puerto efimero.
dedicado = socket.socket(socket.AF_INET6)
dedicado.bind(("::1", 0))
dedicado.listen(1)
puerto_d = dedicado.getsockname()[1]
p = hace_todo.P()
p.llave_externa6("::1", puerto_d, 4102444800, 90)
p.llave_tiempo()
p.arena(8192)
p.mov(6, 0)
p.externa6_conecta(1, 6).n("PRINT", 1)
p.const(7, 0).storex(1, 0, 7, 8, 512)
p.mov(6, 0).const(7, 2048).n("ADD", 6, 7)
p.const(7, 0).loadx(1, 0, 7, 8, 512)
p.const(7, 1).externa6_lee(2, 1, 6, 7).n("PRINT", 2)
# Duerme tras leer: el servidor revoca en esa ventana y
# el escribe siguiente debe ver -1002 sin carrera.
p.const(7, 500).tiempo_duerme(7, 7)
p.const(2, 0x64696F76)
p.const(7, 0).storex(2, 0, 7, 8, 1024)
p.mov(6, 0).const(7, 1024).n("ADD", 6, 7)
p.const(7, 0).loadx(1, 0, 7, 8, 512)
p.const(7, 4).externa6_escribe(2, 1, 6, 7).n("PRINT", 2)
p.const(7, 0).loadx(1, 0, 7, 8, 512)
p.externa6_cierra(2, 1).n("PRINT", 2)
p.salir()
ruta_io = compila_auto(p.nodes, "revoca-io2")
recibido_io = []
with tempfile.TemporaryDirectory() as td:
    lista_ruta = os.path.join(td, voidc.EXTERNA_LISTA)
    open(lista_ruta, "w").write("")

    def atiende():
        c, _ = dedicado.accept()
        c.sendall(b"x")
        time.sleep(0.2)
        with open(lista_ruta, "w") as f:
            f.write("90\n")
        c.settimeout(5)
        try:
            recibido_io.append(c.recv(4096))
        except OSError:
            recibido_io.append(b"<timeout>")
        c.close()
        dedicado.close()

    hilo = threading.Thread(target=atiende, daemon=True)
    hilo.start()
    r = subprocess.run([ruta_io], capture_output=True,
                       text=True, cwd=td, timeout=30)
    hilo.join(timeout=10)
assert r.returncode == 0, r.stdout
vals = [int(x) for x in r.stdout.split()]
assert vals[0] >= 0 and vals[1] == 1, vals
assert con_signo(vals[2]) == -1002, vals
assert vals[3] == 0, vals
assert recibido_io == [b""], recibido_io
print("revocacion entre conecta y escribe: -1002, "
      "cero bytes, cierra ok")

# --- rechazos de compilacion x86 voidc-auto ---
base = hace_todo.externa6().nodes


def muta_llave(nodos, ip=None, puerto=None,
               caducidad=None, id_llave=None,
               meta_a=None, meta_b=None):
    crudo = ipaddress.IPv6Address(ip or "::1").packed
    hi = int.from_bytes(crudo[:8], "big")
    lo = int.from_bytes(crudo[8:], "big")
    ma = (puerto or 18081) | \
        ((caducidad or 4102444800) << 16)
    mb = id_llave or 90
    if meta_a is not None:
        ma = meta_a
    if meta_b is not None:
        mb = meta_b
    return [(op, hi, lo) if op == 80 else
            (op, ma, mb) if op == 81 else (op, a, b)
            for op, a, b in nodos]


rechazos = {
    "sin llave": [n for n in base if n[0] != 80],
    "solo llave": [n for n in base if n[0] != 81],
    "sin pareja": [n for n in base if n[0] not in (80, 81)],
    "dup llave": base + [n for n in base if n[0] == 80],
    "dup meta": base + [n for n in base if n[0] == 81],
    "unspecified": muta_llave(base, ip="::"),
    "multicast": muta_llave(base, ip="ff02::1"),
    "link-local": muta_llave(base, ip="fe80::1"),
    "site-local": muta_llave(base, ip="fec0::1"),
    "v4-mapeada": muta_llave(base, ip="::ffff:127.0.0.1"),
    "compatible": muta_llave(base, ip="::127.0.0.1"),
    "puerto cero": muta_llave(
        base, meta_a=4102444800 << 16),
    "caducidad cero": muta_llave(base, meta_a=18081),
    "id cero": muta_llave(base, meta_b=0),
    "meta_a sobrante": muta_llave(
        base, meta_a=(1 << 48) | (4102444800 << 16)
        | 18081),
    "meta_b sobrante": muta_llave(base, meta_b=(1 << 32) | 90),
    "sin disco": base + [(O["SIN_DISCO"], 0, 0)],
    "sin red enviar": base + [(O["SIN_RED_ENVIAR"], 0, 0)],
    "sub-op mala": [(op, a, (b & ~15) | 4)
                    if op == 79 else (op, a, b)
                    for op, a, b in base],
    "registro malo": [(op, 8, b) if op == 79
                      else (op, a, b)
                      for op, a, b in base],
}
for nombre, nodos in rechazos.items():
    grafo = voidc.encode(voidc.con_huella(nodos))
    ruta = "/tmp/void-v90-rechazo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run(
        [os.path.join(RAIZ, "ejemplos/voidc-auto"), ruta],
        capture_output=True, text=True, timeout=120)
    assert r.returncode != 0, nombre
    assert open(ruta, "rb").read() == grafo, nombre
    assert hv.compila_oraculo(grafo) is None, nombre
# huella alterada
nodos_h = voidc.con_huella(base)
grafo_mal = voidc.encode(
    nodos_h[:-1] + [(nodos_h[-1][0], nodos_h[-1][1] + 1, 0)])
ruta = "/tmp/void-v90-rechazo"
with open(ruta, "wb") as f:
    f.write(grafo_mal)
r = subprocess.run(
    [os.path.join(RAIZ, "ejemplos/voidc-auto"), ruta],
    capture_output=True, text=True, timeout=120)
assert r.returncode != 0
assert open(ruta, "rb").read() == grafo_mal
print(f"rechazos compilacion x86+oraculo: "
      f"{len(rechazos) + 1} casos, archivo intacto")

# --- ARM gen0/gen1/oraculo y punto fijo ---
fuente_sim = open(os.path.join(
    ECO, "verifica_v75.py"), encoding="utf-8").read()
sim_c = None
for nodo in ast.parse(fuente_sim).body:
    if isinstance(nodo, ast.Assign) and getattr(
            nodo.targets[0], "id", "") == "SIM_C":
        sim_c = ast.literal_eval(nodo.value)
assert sim_c
with open("/tmp/sim_arm64_v90.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v90",
                "/tmp/sim_arm64_v90.c"], check=True)
SIM = "/tmp/sim_arm64_v90"


def gen0(grafo):
    return subprocess.run(
        [SIM, os.path.join(ECO, "voidc-arm64")],
        input=grafo, capture_output=True, timeout=600)


def con_compilador(compilador, grafo, nombre):
    ruta = f"/tmp/void-v90-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


grafo_arm = hs.grafo()
r = gen0(grafo_arm)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_arm)
assert gen1 == open(os.path.join(ECO, "voidc-arm"),
                    "rb").read()
assert gen1 == open(os.path.join(
    RAIZ, "prueba-termux/voidc-arm"), "rb").read()
open("/tmp/void-v90-gen1-arm", "wb").write(gen1)
os.chmod("/tmp/void-v90-gen1-arm", 0o755)
r, gen2 = con_compilador("/tmp/void-v90-gen1-arm",
                         grafo_arm, "gen2arm")
assert r.returncode == 0 and gen2 == gen1
open("/tmp/void-v90-gen2-arm", "wb").write(gen2)
os.chmod("/tmp/void-v90-gen2-arm", 0o755)
r, gen3 = con_compilador("/tmp/void-v90-gen2-arm",
                         grafo_arm, "gen3arm")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: {len(gen1)} B")

grafo_ext6 = voidc.encode(voidc.con_huella(base))
elf_oraculo = hv.compila_oraculo(grafo_ext6)
r = gen0(grafo_ext6)
assert r.returncode == 0 and r.stdout == elf_oraculo
r, elf_gen1 = con_compilador(
    os.path.join(ECO, "voidc-arm"), grafo_ext6, "ext6arm")
assert r.returncode == 0 and elf_gen1 == elf_oraculo
assert elf_oraculo == open(os.path.join(
    ECO, "externa6-arm64"), "rb").read()
assert elf_oraculo == open(os.path.join(
    RAIZ, "prueba-termux/externa6-arm64"), "rb").read()
print(f"externa6 ARM gen0==gen1==oraculo: "
      f"{len(elf_oraculo)} B")

# eco ARM simulado ::1 efimero
servidor = ServidorEco6()
try:
    prog = hace_todo.externa6(puerto=servidor.puerto)
    huella = voidc.con_huella(prog.nodes)[-1][1]
    elf = hv.compila_oraculo(
        voidc.encode(voidc.con_huella(prog.nodes)))
    open("/tmp/void-v90-ext6-arm", "wb").write(elf)
    os.chmod("/tmp/void-v90-ext6-arm", 0o755)
    with tempfile.TemporaryDirectory() as td:
        open(os.path.join(td, voidc.EXTERNA_LISTA),
             "w").write("")
        r = subprocess.run(
            [SIM, "/tmp/void-v90-ext6-arm", "-"],
            capture_output=True, text=True, cwd=td,
            timeout=120)
    assert r.returncode == 0, (r.stdout, r.stderr)
    eco_ok([int(x) for x in r.stdout.split()],
           servidor.puerto, huella)
    assert servidor.recibidos == [b"void"]
    print("eco ::1 ARM simulado, recibo VOIDEXT2 ok")
finally:
    servidor.cierra()

# rechazos ARM gen0/gen1 (subconjunto)
for nombre in ("sin llave", "solo llave", "multicast",
               "v4-mapeada", "puerto cero", "sin disco",
               "dup meta"):
    grafo = voidc.encode(voidc.con_huella(rechazos[nombre]))
    r = gen0(grafo)
    assert r.returncode != 0 or not r.stdout, nombre
    r, salida = con_compilador(
        os.path.join(ECO, "voidc-arm"), grafo, "recharm")
    assert r.returncode != 0, nombre
    assert salida == grafo, nombre
print("rechazos compilacion ARM gen0/gen1: 7 casos")

# --- comparacion honesta medida ---
servidor = ServidorEco6()
try:
    prog = hace_todo.externa6(puerto=servidor.puerto)
    ruta = compila_auto(prog.nodes, "eco-bench")
    tiempos_void = []
    for _ in range(15):
        t0 = time.perf_counter()
        corre(ruta)
        tiempos_void.append(time.perf_counter() - t0)
    codigo_py = (
        "import socket,sys;"
        "s=socket.socket(socket.AF_INET6);"
        f"s.connect(('::1',{servidor.puerto}));"
        "s.sendall(b'void');"
        "assert s.recv(4)==b'void';s.close()")
    tiempos_py = []
    for _ in range(15):
        t0 = time.perf_counter()
        subprocess.run([sys.executable, "-c", codigo_py],
                       check=True, capture_output=True,
                       timeout=30)
        tiempos_py.append(time.perf_counter() - t0)
    print(f"proceso entero eco ::1 mediana 15: "
          f"void {statistics.median(tiempos_void)*1000:.2f} ms, "
          f"python {statistics.median(tiempos_py)*1000:.2f} ms "
          f"(arranque+socket+eco; ARM solo simulado)")
finally:
    servidor.cierra()

print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

# --- regresion v89 completa ---
r = subprocess.run(
    [sys.executable, os.path.join(ECO, "verifica_v89.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]
print("VERIFICACION v90 OK")
