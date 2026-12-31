#!/usr/bin/env python3
# Verifica void v80 red externa segura minima, NO TLS:
# EXTERNA=74 con LLAVE_EXTERNA=75 separada de RED
# (localhost), destino IPv4:puerto clavado en la llave
# (exactamente una, validado en compilacion), caducidad
# e id en la llave, chequeo de caducidad/revocacion
# antes de conectar/leer/escribir (lista fija
# void-externa.revoca del cwd, fail-closed -1003,
# caducada -1001, revocada -1002) y recibo de 64 B
# escrito por la plantilla. TCP en claro: sin cifrado
# ni autenticacion del par. Pruebas locales con servidor
# eco en 127.0.0.1 clavado exacto en la llave de cada
# programa de prueba; ningun destino sale de registros.
# Punto fijo x86 gen2 == gen3, ARM compila
# EXTERNA desde v81 (oraculo) y regresion
# verifica_v79 completa.
# Sin emojis.
import hashlib, os, socket, statistics, struct
import subprocess, sys, tempfile, threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_todo, hace_voidc, hace_signos, hace_eco
import hace_voidc_arm as hv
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

# Autoria calza: voidc, conversor signos y externa.
for nombre, autor in (
        ("voidc", hace_voidc.construye()),
        ("signos", hace_signos.construye()),
        ("externa", hace_todo.externa())):
    disco = open(os.path.join(EJ, nombre + ".signos"),
                 encoding="utf-8").read()
    assert disco == autor.signos() + "\n", nombre
    print(f"{nombre}.signos: {len(autor.nodes) + 1} "
          f"nodos, {len(disco.encode())} B, autor calza")

# Punto fijo x86: partera arranca gen1, gen1 compila
# su propio grafo a gen2, gen2 a gen3 byte a byte.
propio = voidc.de_signos(open(
    os.path.join(EJ, "voidc.signos"),
    encoding="utf-8").read())
grafo_propio = voidc.encode(propio)
subprocess.run([sys.executable,
                os.path.join(RAIZ, "src", "voidc.py"),
                os.path.join(EJ, "voidc.signos"),
                "-o", "/tmp/void-v80-gen1"],
               check=True, capture_output=True)
os.chmod("/tmp/void-v80-gen1", 0o755)
gen = {}
for n, comp in ((2, "/tmp/void-v80-gen1"),
                (3, "/tmp/void-v80-gen2")):
    ruta = f"/tmp/void-v80-gen{n}-in"
    with open(ruta, "wb") as f:
        f.write(grafo_propio)
    r = subprocess.run([comp, ruta], capture_output=True,
                       timeout=300)
    assert r.returncode == 0, (n, r.stdout, r.stderr)
    gen[n] = open(ruta, "rb").read()
    with open(f"/tmp/void-v80-gen{n}", "wb") as f:
        f.write(gen[n])
    os.chmod(f"/tmp/void-v80-gen{n}", 0o755)
assert gen[2] == gen[3], "gen2 != gen3"
for nombre in ("voidc", "voidc-auto"):
    assert open(os.path.join(EJ, nombre), "rb").read() \
        == gen[2], nombre
print(f"punto fijo x86: gen2 == gen3, {len(gen[2])} B, "
      f"sha256 {hashlib.sha256(gen[2]).hexdigest()}")
GEN2 = "/tmp/void-v80-gen2"

# Cadena signos -> grafo -> voidc-auto con externa.
ruta = "/tmp/void-v80-externa-cadena"
with open(os.path.join(EJ, "externa.signos"), "rb") as f:
    datos_signos = f.read()
with open(ruta, "wb") as f:
    f.write(datos_signos)
r = subprocess.run([os.path.join(EJ, "signos"), ruta],
                   capture_output=True)
assert r.returncode == 0 and r.stdout == b"62\n", r
assert open(ruta, "rb").read() == voidc.encode(
    voidc.de_signos(datos_signos.decode()))
r = subprocess.run([GEN2, ruta], capture_output=True)
assert r.returncode == 0, r
elf_cadena = open(ruta, "rb").read()
assert elf_cadena == open(os.path.join(
    EJ, "externa"), "rb").read()
print(f"cadena externa: signos 62 nodos -> grafo -> "
      f"ELF {len(elf_cadena)} B == ejemplos/externa")


def compila_gen2(nodes, nombre):
    ruta = f"/tmp/void-v80-{nombre}"
    with open(ruta, "wb") as f:
        f.write(voidc.encode(nodes))
    r = subprocess.run([GEN2, ruta], capture_output=True,
                       timeout=120)
    assert r.returncode == 0, (nombre, r.stdout, r.stderr)
    os.chmod(ruta, 0o755)
    return ruta, open(ruta, "rb").read()


def con_signo(v):
    return v - (1 << 64) if v >= (1 << 63) else v


def verifica_recibo(vals, destino, llave_b, huella,
                    resultado):
    # vals: destino, llave_b, huella, resultado,
    # instante, fnv impresos por el programa.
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
    # clientes, devuelve lo recibido y registra bytes.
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


def corre_programa(ruta, lista):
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


# Eco real con destino clavado 127.0.0.1:puerto del
# servidor local, compilado por gen2 y por la partera.
eco = Eco(clientes=2)
p = hace_todo.externa(puerto=eco.puerto)
nodes = voidc.con_huella(p.nodes)
destino, llave_b = voidc.pack_llave_externa(
    "127.0.0.1", eco.puerto, 4102444800, 80)
ruta_gen2, elf_gen2 = compila_gen2(nodes, "eco-gen2")
elf_partera = voidc.elf(voidc.codegen_general(nodes))
ruta_partera = "/tmp/void-v80-eco-partera"
with open(ruta_partera, "wb") as f:
    f.write(elf_partera)
os.chmod(ruta_partera, 0o755)
for nombre, ruta in (("gen2", ruta_gen2),
                     ("partera", ruta_partera)):
    vals = corre_programa(ruta, "7 99\n")
    assert len(vals) == 11, vals
    fd = vals[0]
    assert 0 <= fd < 1024, vals
    assert vals[1:5] == [4, 4, 0x64696f76, 0], vals
    instante = verifica_recibo(
        vals[5:], destino, llave_b, nodes[-1][1], fd)
    print(f"eco {nombre}: fd {fd}, escribe/lee 4/4, "
          f"recibo destino {destino} huella "
          f"{nodes[-1][1]} instante {instante} FNV ok")
assert eco.espera() == [b"void", b"void"]

# Rechazos en corrida: no conecta, recibo con codigo.
for nombre, cad, id_llave, lista, codigo in (
        ("caducada", 1000000000, 80, "", -1001),
        ("revocada", 4102444800, 80, "7 80 99\n", -1002),
        ("sin-lista", 4102444800, 80, None, -1003),
        ("lista-malformada", 4102444800, 80,
         "basura!\n", -1003),
        ("lista-grande", 4102444800, 80,
         "1 " * 3000, -1003),
        ("id-sobre-u32", 4102444800, 80,
         "4294967296\n", -1003)):
    eco = Eco(clientes=1)
    p = hace_todo.externa(puerto=eco.puerto,
                          caducidad=cad, id_llave=id_llave)
    nodes = voidc.con_huella(p.nodes)
    ruta, _ = compila_gen2(nodes, nombre)
    vals = corre_programa(ruta, lista)
    assert len(vals) == 7, (nombre, vals)
    assert con_signo(vals[0]) == codigo, (nombre, vals)
    d, b = voidc.pack_llave_externa(
        "127.0.0.1", eco.puerto, cad, id_llave)
    verifica_recibo(vals[1:], d, b, nodes[-1][1], codigo)
    eco.srv.close()
    eco.hilo.join(2)
    assert eco.recibido == [], (nombre, eco.recibido)
    print(f"rechazo corrida {nombre}: {codigo}, "
          f"sin conectar, recibo ok")

# Revocacion antes de enviar: conecta y escribe con
# lista limpia, el propio programa revoca su id en la
# lista y el segundo ESCRIBE devuelve -1002 sin que
# el servidor reciba un byte mas.
eco = Eco(clientes=1)
p = hace_todo.P()
p.llave_externa("127.0.0.1", eco.puerto, 4102444800, 80)
p.llave_archivo_escribir().arena(8192)
p.mov(6, 0).externa_conecta(1, 6).n("PRINT", 1)
p.const(7, 0).storex(1, 0, 7, 8, 512)
p.const(2, 0x64696f76)
p.const(7, 0).storex(2, 0, 7, 8, 1024)
p.mov(6, 0).const(7, 1024).n("ADD", 6, 7)
p.const(7, 0).loadx(1, 0, 7, 8, 512)
p.const(7, 4).externa_escribe(2, 1, 6, 7).n("PRINT", 2)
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
p.const(7, 4).externa_escribe(2, 1, 6, 7).n("PRINT", 2)
p.const(7, 0).loadx(1, 0, 7, 8, 512)
p.externa_cierra(2, 1).n("PRINT", 2).salir()
nodes = voidc.con_huella(p.nodes)
ruta, _ = compila_gen2(nodes, "revoca-antes-enviar")
vals = corre_programa(ruta, "")
assert vals[1] == 4 and con_signo(vals[2]) == -1002 \
    and vals[3] == 0, vals
assert eco.espera() == [b"void"]
print(f"revocacion antes de enviar: primer escribe "
      f"4, segundo {con_signo(vals[2])}, servidor "
      f"solo recibio b'void'")

# Rechazos de compilacion: partera no emite y gen2
# sale 9 con el archivo intacto.
def grafo(cuerpo):
    return voidc.con_huella(
        [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0),
         (O["ARENA"], 0, 0)] + cuerpo
        + [(O["CONST"], 7, 0), (O["EXIT"], 7, 0)])


def llave(ip="127.0.0.1", puerto=18080, cad=4102444800,
          id_llave=80):
    octetos = [int(x) for x in ip.split(".")]
    a = (octetos[0] | octetos[1] << 8 | octetos[2] << 16
         | octetos[3] << 24 | puerto << 32)
    return (O["LLAVE_EXTERNA"], a, cad | id_llave << 32)


conecta = (O["EXTERNA"], 1, voidc.pack_externa_conecta(6))
buena = llave()
alterado = grafo([buena, conecta])
alterado[-1] = (O["HUELLA"], alterado[-1][1] ^ 1, 0)
rechazos = {
    "sin-llave": grafo([conecta]),
    "dos-llaves": grafo([buena, buena, conecta]),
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
    try:
        voidc.check(nodes)
    except SystemExit:
        pass
    else:
        raise AssertionError(nombre + " partera compilo")
    ruta = "/tmp/void-v80-rechaza"
    datos = voidc.encode(nodes)
    with open(ruta, "wb") as f:
        f.write(datos)
    r = subprocess.run([GEN2, ruta], capture_output=True)
    assert r.returncode == 9, (nombre, r.returncode)
    assert r.stdout == b"9\n", (nombre, r.stdout)
    assert open(ruta, "rb").read() == datos, nombre
print(f"rechazos compilacion: {len(rechazos)} casos, "
      f"partera no emite, gen2 exit 9 archivo intacto")

# Llave sola sin efecto compila, como las demas llaves;
# ARM compila EXTERNA desde v81 (verifica_v81).
ruta, _ = compila_gen2(grafo([buena]), "llave-sola")
nodes_ext = voidc.con_huella(hace_todo.externa().nodes)
assert hv.compila_oraculo(voidc.encode(nodes_ext)) \
    is not None
print("llave sola compila en x86; oraculo ARM "
      "compila EXTERNA desde v81")

# Bench honesto: compilar externa con gen2 proceso
# contra partera Python en proceso, mediana de 7.
t_gen2, t_py = [], []
for _ in range(7):
    t0 = time.perf_counter()
    compila_gen2(nodes_ext, "bench")
    t_gen2.append((time.perf_counter() - t0) * 1000)
    t0 = time.perf_counter()
    voidc.check(nodes_ext)
    voidc.elf(voidc.codegen_general(nodes_ext))
    t_py.append((time.perf_counter() - t0) * 1000)
print(f"bench compilar externa: gen2 "
      f"{statistics.median(t_gen2):.2f} ms proceso, "
      f"partera Python {statistics.median(t_py):.2f} ms "
      f"en proceso, mediana intercalada de 7")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v79.py")],
               check=True, timeout=3600)
print("regresion verifica_v79 completa verde "
      "(encadena v78..v57..)")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v80 OK")
