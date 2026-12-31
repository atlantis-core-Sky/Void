#!/usr/bin/env python3
# Verifica void v81 EXTERNA=74 en ARM gen0 y
# gen1 autocompilado en signos, misma semantica
# v80 x86: LLAVE_EXTERNA=75 exactamente una,
# destino IPv4:puerto/caducidad/id clavados en
# la llave y validados en compilacion, destino
# como inmediato movz/movk fijo en la plantilla
# (sockaddr sale del inmediato, ningun registro
# del programa lo mueve), chequeo de caducidad
# CLOCK_REALTIME y revocacion en la lista fija
# void-externa.revoca del cwd (openat2
# RESOLVE_BENEATH|NO_MAGICLINKS) antes de
# conectar/leer/escribir, fail-closed -1001
# caducada, -1002 revocada, -1003 sin lista
# legible/reloj, CIERRA siempre cierra, recibo
# de 64 B VOIDEXT1 en CONECTA, SIN_RED_ENVIAR
# y SIN_DISCO la prohiben. TCP en claro, NO
# TLS. Eco local determinista en el simulador
# AArch64 de verifica_v75 (socket/connect/
# sendto/read/close/clock_gettime/openat2
# reales del host): servidor en 127.0.0.1
# puerto efimero clavado exacto en la llave de
# cada programa de prueba, sin internet
# externo ni destino arbitrario. Punto fijo
# ARM gen1 == gen2 == gen3, gen0/gen1 byte a
# byte contra el oraculo, rechazos de
# compilacion exit 9 sin stdout y archivo
# intacto en gen1, bench honesto y regresion
# verifica_v80 completa (encadena v79..).
# Sin emojis.
import ast, hashlib, os, socket, statistics
import struct, subprocess, sys, tempfile
import threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_arm, hace_eco, hace_todo
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113, len(entradas)
ext = [e for e in entradas if e["nombre"] == "externa"]
assert len(ext) == 1 and ext[0]["capacidades"] == \
    "red-externa", ext
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B, "
      f"externa {ext[0]['nodos']} nodos "
      f"{ext[0]['bytes']} B red-externa")

datos0 = hv.construye()
assert datos0 == hace_arm.elf_general(hv.registros())
copia = open(os.path.join(
    RAIZ, "prueba-termux", "voidc-arm64"), "rb").read()
assert copia == datos0
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")
print(f"gen0 eco/voidc-arm64: {len(datos0)} B, "
      f"sha256 {hashlib.sha256(datos0).hexdigest()}, "
      f"copia prueba-termux identica")
print(f"plantillas EXTERNA ARM: conecta "
      f"{len(hv.PLANTILLAS_EXTERNA[0]) * 4} B, lee "
      f"{len(hv.PLANTILLAS_EXTERNA[1]) * 4} B, "
      f"escribe {len(hv.PLANTILLAS_EXTERNA[2]) * 4} B, "
      f"cierra {len(hv.PLANTILLAS_EXTERNA[3]) * 4} B")

fuente75 = open(os.path.join(ECO, "verifica_v75.py"),
                encoding="utf-8").read()
sim_c = None
for nodo in ast.parse(fuente75).body:
    if (isinstance(nodo, ast.Assign)
            and len(nodo.targets) == 1
            and isinstance(nodo.targets[0], ast.Name)
            and nodo.targets[0].id == "SIM_C"):
        sim_c = ast.literal_eval(nodo.value)
assert sim_c
with open("/tmp/sim_arm64_v81.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v81",
                "/tmp/sim_arm64_v81.c"], check=True)
SIM = "/tmp/sim_arm64_v81"


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True,
                          timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v81-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def corre_emitido(elf, nombre, lista=""):
    # Corre lo emitido en el simulador con cwd
    # temporal y la lista de revocacion dada
    # (None = sin lista, fail-closed).
    ruta = f"/tmp/void-v81-{nombre}-arm64"
    with open(ruta, "wb") as f:
        f.write(elf)
    with tempfile.TemporaryDirectory() as td:
        if lista is not None:
            with open(os.path.join(
                    td, voidc.EXTERNA_LISTA), "w") as f:
                f.write(lista)
        r = subprocess.run([SIM, ruta, "-"],
                           capture_output=True,
                           text=True, cwd=td, timeout=120)
    assert r.returncode == 0, (nombre, r.returncode,
                               r.stdout, r.stderr)
    return [int(x) for x in r.stdout.split()]


prog = hs.construye()
ops_propias = {op for op, a, b in prog.nodes}
assert ops_propias <= set(hs.DECL) | {O["FORMA"]} | \
    set(range(21, 57)), ops_propias
signos_disco = open(os.path.join(ECO, "voidc-arm.signos"),
                    encoding="utf-8").read()
assert signos_disco == prog.signos() + "\n"
grafo_propio = hs.grafo()
assert voidc.encode(voidc.de_signos(signos_disco)) \
    == grafo_propio
print(f"voidc-arm.signos: {len(prog.nodes) + 1} nodos "
      f"con huella, {len(signos_disco.encode())} B "
      f"signos, grafo {len(grafo_propio)} B, "
      f"{len(prog.labels)} etiquetas")

r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v81-gen1-arm64"
with open(GEN1, "wb") as f:
    f.write(gen1)
for destino in (os.path.join(ECO, "voidc-arm"),
                os.path.join(RAIZ, "prueba-termux",
                             "voidc-arm")):
    with open(destino, "wb") as f:
        f.write(gen1)
    os.chmod(destino, 0o755)
print(f"gen1: {len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()}, "
      f"copias eco/voidc-arm y prueba-termux")
r, gen2 = compila_con(GEN1, grafo_propio, "self")
assert r.returncode == 0 and r.stdout == b"", \
    (r.returncode, r.stdout, r.stderr)
assert gen2 == gen1, "gen2 != gen1"
GEN2 = "/tmp/void-v81-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
r, gen3 = compila_con(GEN2, grafo_propio, "self3")
assert r.returncode == 0 and r.stdout == b"" \
    and gen3 == gen1
print(f"punto fijo ARM: gen1 == gen2 == gen3, "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()}")


def caso(nombre, grafo):
    # gen0 y gen1 byte a byte contra el oraculo.
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 0 and r0.stdout == oraculo, \
        (nombre, r0.returncode, r0.stderr)
    r, elf = compila_con(GEN1, grafo, nombre)
    assert r.returncode == 0 and r.stdout == b"", \
        (nombre, r.returncode, r.stderr)
    assert elf == oraculo, nombre
    print(f"{nombre}: gen0/gen1 ELF {len(elf)} B "
          f"== oraculo")
    return elf


def con_signo(v):
    return v - (1 << 64) if v >= (1 << 63) else v


def verifica_recibo(vals, destino, llave_b, huella,
                    resultado):
    assert vals[0] == destino, vals
    assert vals[1] == llave_b, vals
    assert vals[2] == huella, vals
    assert con_signo(vals[3]) == resultado, vals
    instante = vals[4]
    assert abs(instante - int(time.time())) <= 120, vals
    cuerpo = struct.pack(
        "<7Q", voidc.EXTERNA_MAGIA, destino, llave_b,
        huella, resultado & (1 << 64) - 1, instante, 1)
    h = 14695981039346656037
    for byte in cuerpo:
        h = ((h ^ byte) * 1099511628211) & (1 << 64) - 1
    assert vals[5] == h, (vals, h)
    return instante


class Eco:
    # Servidor eco local determinista: acepta n
    # clientes, devuelve lo recibido y registra.
    def __init__(self, clientes=1):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(clientes)
        self.srv.settimeout(15)
        self.puerto = self.srv.getsockname()[1]
        self.recibido = []
        self.hilo = threading.Thread(
            target=self._corre, args=(clientes,),
            daemon=True)
        self.hilo.start()

    def _corre(self, clientes):
        for _ in range(clientes):
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            c.settimeout(15)
            datos = b""
            try:
                while True:
                    trozo = c.recv(4096)
                    if not trozo:
                        break
                    datos += trozo
                    c.sendall(trozo)
            except OSError:
                pass
            self.recibido.append(datos)
            c.close()
        self.srv.close()

    def espera(self):
        self.hilo.join(20)
        assert not self.hilo.is_alive()
        return self.recibido


# Programa de catalogo externa (127.0.0.1:18080
# clavado) compila en ARM gen0/gen1 exacto.
grafo_cat = voidc.encode(voidc.de_signos(open(
    os.path.join(EJ, "externa.signos"),
    encoding="utf-8").read()))
caso("externa-catalogo", grafo_cat)

# Eco real simulado con destino clavado
# 127.0.0.1:puerto efimero del servidor local.
eco = Eco(clientes=1)
nodes = voidc.con_huella(
    hace_todo.externa(puerto=eco.puerto).nodes)
destino, llave_b = voidc.pack_llave_externa(
    "127.0.0.1", eco.puerto, 4102444800, 80)
elf = caso("externa-eco", voidc.encode(nodes))
vals = corre_emitido(elf, "externa-eco", "7 99\n")
assert len(vals) == 11, vals
fd = vals[0]
assert 0 <= fd < 1024, vals
assert vals[1:5] == [4, 4, 0x64696f76, 0], vals
instante = verifica_recibo(
    vals[5:], destino, llave_b, nodes[-1][1], fd)
assert eco.espera() == [b"void"]
print(f"eco ARM simulado: fd {fd}, escribe/lee 4/4, "
      f"eco void exacto, servidor recibio b'void', "
      f"recibo destino {destino} huella "
      f"{nodes[-1][1]} instante {instante} FNV ok")

# Rechazos en corrida: no conecta, recibo con
# el codigo, servidor sin un byte.
for nombre, cad, id_llave, lista, codigo in (
        ("caducada", 1000000000, 80, "", -1001),
        ("revocada", 4102444800, 80, "7 80 99\n",
         -1002),
        ("sin-lista", 4102444800, 80, None, -1003),
        ("lista-malformada", 4102444800, 80,
         "basura!\n", -1003),
        ("lista-grande", 4102444800, 80,
         "1 " * 3000, -1003),
        ("id-sobre-u32", 4102444800, 80,
         "4294967296\n", -1003)):
    eco = Eco(clientes=1)
    nodes = voidc.con_huella(hace_todo.externa(
        puerto=eco.puerto, caducidad=cad,
        id_llave=id_llave).nodes)
    elf = caso(nombre, voidc.encode(nodes))
    vals = corre_emitido(elf, nombre, lista)
    assert len(vals) == 7, (nombre, vals)
    assert con_signo(vals[0]) == codigo, (nombre, vals)
    d, b = voidc.pack_llave_externa(
        "127.0.0.1", eco.puerto, cad, id_llave)
    verifica_recibo(vals[1:], d, b, nodes[-1][1],
                    codigo)
    eco.srv.close()
    eco.hilo.join(2)
    assert eco.recibido == [], (nombre, eco.recibido)
    print(f"rechazo corrida {nombre}: {codigo}, "
          f"sin conectar, recibo ok")

# Revocacion antes de enviar: conecta y escribe
# con lista limpia, el propio programa revoca
# su id y el segundo ESCRIBE devuelve -1002 sin
# que el servidor reciba un byte mas.
eco = Eco(clientes=1)
p = hace_todo.P()
p.llave_externa("127.0.0.1", eco.puerto,
                4102444800, 80)
p.llave_archivo_escribir().arena(8192)
p.mov(6, 0).externa_conecta(1, 6).n("PRINT", 1)
p.const(7, 0).storex(1, 0, 7, 8, 512)
p.const(2, 0x64696f76)
p.const(7, 0).storex(2, 0, 7, 8, 1024)
p.mov(6, 0).const(7, 1024).n("ADD", 6, 7)
p.const(7, 0).loadx(1, 0, 7, 8, 512)
p.const(7, 4).externa_escribe(2, 1, 6, 7)
p.n("PRINT", 2)
for off, texto in ((2048, b"void-externa.revoca\0"),
                   (3072, b"80\n")):
    for i, byte in enumerate(texto):
        p.const(2, byte).const(7, 0)
        p.storex(2, 0, 7, 1, off + i, byte=True)
p.mov(6, 0).const(7, 2048).n("ADD", 6, 7)
p.archivo_abre_escribir(3, 6)
p.mov(6, 0).const(7, 3072).n("ADD", 6, 7)
p.const(7, 3).archivo_escribe(4, 3, 6, 7)
p.archivo_cierra(4, 3)
p.mov(6, 0).const(7, 1024).n("ADD", 6, 7)
p.const(7, 0).loadx(1, 0, 7, 8, 512)
p.const(7, 4).externa_escribe(2, 1, 6, 7)
p.n("PRINT", 2)
p.const(7, 0).loadx(1, 0, 7, 8, 512)
p.externa_cierra(2, 1).n("PRINT", 2).salir()
nodes = voidc.con_huella(p.nodes)
elf = caso("revoca-antes-enviar", voidc.encode(nodes))
vals = corre_emitido(elf, "revoca-antes-enviar", "")
assert vals[1] == 4 and con_signo(vals[2]) == -1002 \
    and vals[3] == 0, vals
assert eco.espera() == [b"void"]
print(f"revocacion antes de enviar: primer escribe "
      f"4, segundo {con_signo(vals[2])}, servidor "
      f"solo recibio b'void'")

# Rechazos de compilacion: oraculo None, gen0
# exit 9 sin stdout, gen1 exit 9 stdout vacio y
# archivo intacto. Misma bateria v80 x86 mas
# llave sola invalida y dos llaves sin efecto.
def grafo(cuerpo):
    return voidc.con_huella(
        [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0),
         (O["ARENA"], 0, 0)] + cuerpo
        + [(O["CONST"], 7, 0), (O["EXIT"], 7, 0)])


def llave(ip="127.0.0.1", puerto=18080,
          cad=4102444800, id_llave=80):
    octetos = [int(x) for x in ip.split(".")]
    a = (octetos[0] | octetos[1] << 8
         | octetos[2] << 16 | octetos[3] << 24
         | puerto << 32)
    return (O["LLAVE_EXTERNA"], a, cad | id_llave << 32)


conecta = (O["EXTERNA"], 1,
           voidc.pack_externa_conecta(6))
buena = llave()
alterado = grafo([buena, conecta])
alterado[-1] = (O["HUELLA"], alterado[-1][1] ^ 1, 0)
rechazos = {
    "sin-llave": grafo([conecta]),
    "dos-llaves": grafo([buena, buena, conecta]),
    "dos-llaves-sin-efecto": grafo([buena, buena]),
    "llave-sola-invalida": grafo([llave(puerto=0)]),
    "destino-cero": grafo(
        [llave(ip="0.0.0.0"), conecta]),
    "destino-multicast": grafo(
        [llave(ip="224.0.0.1"), conecta]),
    "destino-broadcast": grafo(
        [llave(ip="255.255.255.255"), conecta]),
    "puerto-cero": grafo([llave(puerto=0), conecta]),
    "caducidad-cero": grafo([llave(cad=0), conecta]),
    "id-cero": grafo([llave(id_llave=0), conecta]),
    "bits-sobre-puerto": grafo(
        [(O["LLAVE_EXTERNA"], buena[1] | 1 << 48,
          buena[2]), conecta]),
    "sub-4": grafo([buena, (O["EXTERNA"], 1, 4)]),
    "conecta-paquete-sobra": grafo(
        [buena, (O["EXTERNA"], 1, 128)]),
    "io-paquete-sobra": grafo(
        [buena, (O["EXTERNA"], 1, 8192 | 1)]),
    "cierra-paquete-sobra": grafo(
        [buena, (O["EXTERNA"], 1, 128 | 3)]),
    "registro-8": grafo([buena, (O["EXTERNA"], 8, 96)]),
    "sin-red": grafo(
        [(O["SIN_RED_ENVIAR"], 0, 0), buena, conecta]),
    "sin-disco": grafo(
        [(O["SIN_DISCO"], 0, 0), buena, conecta]),
    "huella-alterada": alterado,
}
for nombre, nodes in rechazos.items():
    datos = voidc.encode(nodes)
    assert hv.compila_oraculo(datos) is None, nombre
    r0 = compila_gen0(datos)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode, r0.stdout[:32])
    r, final = compila_con(GEN1, datos, "rechaza")
    assert r.returncode == 9, (nombre, r.returncode,
                               r.stderr)
    assert r.stdout == b"", nombre
    assert final == datos, nombre
print(f"rechazos compilacion: {len(rechazos)} casos "
      f"exit 9 en gen0/gen1, stdout vacio, "
      f"archivo intacto en gen1, oraculo espejo")

# Llave sola valida sin efecto compila y corre;
# SIN_RED/SIN_DISCO con llave sola tambien, sin
# efecto externa no prohiben la declaracion.
for nombre, cuerpo in (
        ("llave-sola", [buena]),
        ("llave-sola-sin-red",
         [(O["SIN_RED_ENVIAR"], 0, 0), buena]),
        ("llave-sola-sin-disco",
         [(O["SIN_DISCO"], 0, 0), buena])):
    elf = caso(nombre,
               voidc.encode(grafo(cuerpo)))
    vals = corre_emitido(elf, nombre, None)
    assert vals == [], (nombre, vals)
print("llave sola compila y corre en ARM; "
      "SIN_RED/SIN_DISCO sin efecto no la prohiben")

# Bench honesto compilar externa y el grafo
# propio: gen1 simulado proceso contra gen0
# simulado proceso y oraculo Python en proceso,
# mediana intercalada de 7. El simulador no es
# Termux y el chequeo en corrida abre y lee la
# lista en cada conecta/lee/escribe.
nodes_ext = voidc.con_huella(hace_todo.externa().nodes)
for nombre, grafo_b in (
        ("externa", voidc.encode(nodes_ext)),
        ("voidc-arm", grafo_propio)):
    t_gen1, t_gen0, t_py = [], [], []
    esperado = hv.compila_oraculo(grafo_b)
    for _ in range(7):
        t0 = time.perf_counter()
        r, final = compila_con(GEN1, grafo_b, "bench")
        t_gen1.append((time.perf_counter() - t0) * 1000)
        assert r.returncode == 0 and final == esperado
        t0 = time.perf_counter()
        r = compila_gen0(grafo_b)
        t_gen0.append((time.perf_counter() - t0) * 1000)
        assert r.returncode == 0 and r.stdout == esperado
        t0 = time.perf_counter()
        assert hv.compila_oraculo(grafo_b) == esperado
        t_py.append((time.perf_counter() - t0) * 1000)
    print(f"bench compilar {nombre}: gen1 simulado "
          f"{statistics.median(t_gen1):.2f} ms proceso, "
          f"gen0 simulado "
          f"{statistics.median(t_gen0):.2f} ms proceso, "
          f"oraculo Python "
          f"{statistics.median(t_py):.2f} ms en proceso, "
          f"mediana intercalada de 7")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v80.py")],
               check=True, timeout=3600)
print("regresion verifica_v80 completa verde "
      "(encadena v79..v57..)")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v81 OK")
