#!/usr/bin/env python3
# Verifica void v30 servidor de registro paralelo: pool de
# obreros en signos (llaves disco.leer + archivo.leer + red
# + hilo) sirve el paquete firmado por TCP solo 127.0.0.1.
# Cada cliente se reclama con ticket atomico antes de
# aceptar; servidos, bytes, cortados, maximo simultaneo y
# obreros lanzados se imprimen al final. Cliente que corta
# con RST cuenta cortado y no tumba el pool. Sin llaves no
# compila. Sin emojis en codigo.
import hashlib, os, shutil, socket, statistics, struct
import subprocess, sys, tempfile, threading, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_firma, hace_registro

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
SERVIDOR = os.path.join(ECO, "registro-servidor")
SERVIDOR_PAR = os.path.join(ECO, "registro-servidor-par")


def corre(cmd, ok=True, cwd=None, timeout=300):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=timeout, cwd=cwd)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout[-2000:],
                                   r.stderr[-2000:])
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v30-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    corre([AUTO, ruta])
    os.chmod(ruta, 0o755)
    if destino:
        shutil.copyfile(ruta, destino)
        os.chmod(destino, 0o755)
        return destino
    return ruta


# Ecosistema regenerado con el servidor paralelo en catalogo.
entradas, cuenta = hace_eco.escribe_todo()
nombres = {e["nombre"] for e in entradas}
assert {"eco/registro-servidor", "eco/registro-servidor-par",
        "eco/registro-cliente", "eco/firma"} <= nombres
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")

# Autor calza y compila por el camino void.
prog = hace_registro.servidor_par()
txt = open(os.path.join(ECO, "registro-servidor-par.signos"),
           encoding="utf-8").read()
assert txt.strip() == prog.signos()
compila_signos("registro-servidor-par", txt, SERVIDOR_PAR)
print(f"registro-servidor-par.signos: {len(prog.nodes) + 1} "
      f"nodos, {len(prog.signos().encode())} B, "
      f"{os.path.getsize(SERVIDOR_PAR)} B ELF")

# Punto fijo doble intacto: el compilador no cambio en v30.
def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v30-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta])
    os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


gen1_ruta, gen1 = bootstrap("voidc", SIGNOS, AUTO)
_, gen2 = bootstrap("voidc", SIGNOS, gen1_ruta, "2")
assert gen1 == gen2
for destino in (AUTO, os.path.join(EJ, "voidc")):
    escribe(destino, gen2)
    os.chmod(destino, 0o755)
print(f"punto fijo doble voidc: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")
gen1_ruta, gen1 = bootstrap("signos", SIGNOS, AUTO)
_, gen2 = bootstrap("signos", gen1_ruta, AUTO, "2")
assert gen1 == gen2
escribe(SIGNOS, gen2)
os.chmod(SIGNOS, 0o755)
print(f"punto fijo doble signos: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")

paquete_real = open(hace_firma.RUTA_FIRMADO, "rb").read()
assert hace_firma.verifica_python(paquete_real)


def paquete_de(manifiesto_bytes):
    n, e, d = hace_firma.lee_llave()
    em = int.from_bytes(hace_firma.bloque_pkcs(manifiesto_bytes),
                        "big")
    firma = pow(em, d, n).to_bytes(256, "big")
    return (hace_firma.MAGIA
            + len(manifiesto_bytes).to_bytes(8, "little")
            + manifiesto_bytes + firma
            + n.to_bytes(256, "big"))


class RegistroPar:
    def __init__(self, paquete, clientes, obreros):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        escribe(os.path.join(d, "manifiesto.firmado"), paquete)
        cfg = os.path.join(d, "srv.cfg")
        escribe(cfg, f"VOID-REGISTRO-PAR1\n{clientes}\n"
                     f"{obreros}\nmanifiesto.firmado\n".encode())
        self.proc = subprocess.Popen(
            [SERVIDOR_PAR, cfg], cwd=d,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True)
        linea = self.proc.stdout.readline()
        assert linea.strip().isdigit(), linea
        self.puerto = int(linea)

    def descarga(self):
        with socket.create_connection(
                ("127.0.0.1", self.puerto), timeout=30) as s:
            datos = b""
            while True:
                trozo = s.recv(262144)
                if not trozo:
                    break
                datos += trozo
        return datos

    def descargas(self, n):
        salidas = [None] * n
        errores = []

        def cliente(i):
            try:
                salidas[i] = self.descarga()
            except Exception as exc:  # se afirma abajo
                errores.append(exc)

        hilos = [threading.Thread(target=cliente, args=(i,))
                 for i in range(n)]
        for h in hilos:
            h.start()
        for h in hilos:
            h.join()
        assert not errores, errores
        return salidas

    def cierra(self):
        resto, err = self.proc.communicate(timeout=60)
        return self.proc.returncode, resto.split(), err

    def __enter__(self):
        return self

    def __exit__(self, *args):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        self.tmp.cleanup()


# Variantes clientes/obreros exactas byte a byte.
for clientes, obreros in ((1, 1), (3, 8), (16, 4), (7, 3),
                          (32, 64)):
    with RegistroPar(paquete_real, clientes, obreros) as reg:
        salidas = reg.descargas(clientes)
        assert all(s == paquete_real for s in salidas)
        codigo, resto, err = reg.cierra()
        assert codigo == 0, (resto, err)
        servidos, bytes_, cortados, maximo, lanzas = (
            int(x) for x in resto)
        assert servidos == clientes, resto
        assert bytes_ == clientes * len(paquete_real), resto
        assert cortados == 0, resto
        assert 1 <= maximo <= min(clientes, obreros), resto
        assert lanzas == obreros, resto
print("variantes exactas: 1/1, 3/8, 16/4, 7/3 y 32/64 "
      "clientes/obreros byte a byte, ticket sin duplicar")

# Paquete grande: paralelismo real con maximo simultaneo.
grande = bytes((i * 37 + 11) % 251 for i in range(1000000))
paquete_grande = paquete_de(grande)
assert hace_firma.verifica_python(paquete_grande)
with RegistroPar(paquete_grande, 16, 16) as reg:
    salidas = reg.descargas(16)
    assert all(s == paquete_grande for s in salidas)
    codigo, resto, err = reg.cierra()
    assert codigo == 0, (resto, err)
    servidos, bytes_, cortados, maximo, lanzas = (
        int(x) for x in resto)
    assert servidos == 16 and cortados == 0, resto
    assert bytes_ == 16 * len(paquete_grande), resto
    assert maximo >= 2, resto
    assert lanzas == 16, resto
print(f"paquete grande exacto: 16 clientes x "
      f"{len(paquete_grande)} B, maximo simultaneo {maximo} "
      f"con 16 obreros")

# Cliente que corta con RST: cortado contado, pool sigue.
with RegistroPar(paquete_grande, 4, 4) as reg:
    s = socket.create_connection(("127.0.0.1", reg.puerto),
                                 timeout=10)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                 struct.pack("ii", 1, 0))
    s.close()
    salidas = reg.descargas(3)
    assert all(x == paquete_grande for x in salidas)
    codigo, resto, err = reg.cierra()
    assert codigo == 0, (resto, err)
    servidos, bytes_, cortados, maximo, lanzas = (
        int(x) for x in resto)
    assert servidos == 3 and cortados == 1, resto
    assert 3 * len(paquete_grande) <= bytes_ < (
        4 * len(paquete_grande)), resto
    assert lanzas == 4, resto
print(f"corte RST exacto: servidos 3, cortados 1, bytes "
      f"parciales contados ({bytes_})")

# Sin llaves o con huella alterada no compila, exit 9.
casos = {
    "par-sin-hilo": hace_registro.servidor_par(
        ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
         "LLAVE_RED"]).signos(),
    "par-sin-red": hace_registro.servidor_par(
        ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
         "LLAVE_HILO"]).signos(),
    "par-sin-archivo": hace_registro.servidor_par(
        ["LLAVE_DISCO_LEER", "LLAVE_RED",
         "LLAVE_HILO"]).signos(),
    "par-sin-disco": hace_registro.servidor_par(
        ["LLAVE_ARCHIVO_LEER", "LLAVE_RED",
         "LLAVE_HILO"]).signos(),
    "par-huella": txt.strip()[:-1] + str(
        (int(txt.strip()[-1]) + 1) % 10),
}
for nombre, texto in casos.items():
    ruta = f"/tmp/void-v30-{nombre}"
    escribe(ruta, (texto + "\n").encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    grafo = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert open(ruta, "rb").read() == grafo, nombre
print(f"sin llaves y huella alterada: exit 9, grafo intacto "
      f"en {len(casos)} casos")

# Bench honesto: 64 clientes x paquete de 1 MB, secuencial
# contra pool 4/16, mediana intercalada. Manda kernel y
# clientes Python; no se canta ventaja que no salga.
def corrida(exe, cfg_texto):
    with tempfile.TemporaryDirectory() as d:
        escribe(os.path.join(d, "manifiesto.firmado"),
                paquete_grande)
        cfg = os.path.join(d, "srv.cfg")
        escribe(cfg, cfg_texto.encode())
        proc = subprocess.Popen(
            [exe, cfg], cwd=d, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        puerto = int(proc.stdout.readline())
        salidas = [None] * 64

        def cliente(i):
            with socket.create_connection(
                    ("127.0.0.1", puerto), timeout=30) as s:
                datos = b""
                while True:
                    trozo = s.recv(262144)
                    if not trozo:
                        break
                    datos += trozo
            salidas[i] = datos

        hilos = [threading.Thread(target=cliente, args=(i,))
                 for i in range(64)]
        t0 = time.perf_counter()
        for h in hilos:
            h.start()
        for h in hilos:
            h.join()
        ms = (time.perf_counter() - t0) * 1000
        resto, err = proc.communicate(timeout=60)
        assert proc.returncode == 0, (resto, err)
        assert all(s == paquete_grande for s in salidas)
        return ms, resto.split()


modos = (
    ("secuencial", SERVIDOR,
     "VOID-REGISTRO1\n64\nmanifiesto.firmado\n"),
    ("pool4", SERVIDOR_PAR,
     "VOID-REGISTRO-PAR1\n64\n4\nmanifiesto.firmado\n"),
    ("pool16", SERVIDOR_PAR,
     "VOID-REGISTRO-PAR1\n64\n16\nmanifiesto.firmado\n"),
)
tiempos = {nombre: [] for nombre, _, _ in modos}
ultimo = {}
for _ in range(7):
    for nombre, exe, cfg_texto in modos:
        ms, resto = corrida(exe, cfg_texto)
        tiempos[nombre].append(ms)
        ultimo[nombre] = resto
med = {k: statistics.median(v) for k, v in tiempos.items()}
print(f"bench 64 clientes x {len(paquete_grande)} B: "
      f"secuencial {med['secuencial']:.1f} ms, "
      f"pool4 {med['pool4']:.1f} ms, "
      f"pool16 {med['pool16']:.1f} ms, mediana intercalada "
      f"de 7; salidas {ultimo}")

# Regresion: suite v29 completa (v28, v27 y eco dentro).
corre([sys.executable, os.path.join(ECO, "verifica_v29.py")], timeout=1800)
print("regresion verifica_v29 completa verde")
entradas, cuenta = hace_eco.escribe_todo()
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v30 servidor de registro paralelo: todo verde")
