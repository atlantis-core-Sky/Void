#!/usr/bin/env python3
# Verifica void v29 registro remoto local firmado: el
# servidor en signos sirve eco/mod/manifiesto.firmado por
# TCP solo 127.0.0.1 con llave red y archivo.leer; el
# cliente en signos descarga con llave red, fija el modulo
# RSA esperado en el grafo, verifica SHA-256 + Montgomery
# en void y solo tras valido escribe paquete y manifiesto
# con llave archivo.escribir. Paquete de otra llave,
# alterado, truncado o sobrante se rechaza sin tocar las
# salidas. Sin emojis en codigo.
import hashlib, os, shutil, socket, statistics, subprocess
import sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_firma, hace_registro

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
SERVIDOR = os.path.join(ECO, "registro-servidor")
CLIENTE = os.path.join(ECO, "registro-cliente")
DIRECTO = os.path.join(ECO, "enlaza-directo")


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
    ruta = f"/tmp/void-v29-{nombre}"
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


# Ecosistema regenerado con servidor y cliente en catalogo.
entradas, cuenta = hace_eco.escribe_todo()
nombres = {e["nombre"] for e in entradas}
assert {"eco/registro-servidor", "eco/registro-cliente",
        "eco/firma"} <= nombres
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")

# Autor calza y ambos compilan por el camino void.
for nombre, prog, destino in (
        ("registro-servidor", hace_registro.servidor(),
         SERVIDOR),
        ("registro-cliente", hace_registro.cliente(),
         CLIENTE)):
    txt = open(os.path.join(ECO, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == prog.signos(), nombre
    compila_signos(nombre, txt, destino)
    print(f"{nombre}.signos: {len(prog.nodes) + 1} nodos, "
          f"{len(prog.signos().encode())} B, "
          f"{os.path.getsize(destino)} B ELF")

# Punto fijo doble intacto: el compilador no cambio en v29.
def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v29-{nombre}{sufijo}"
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
manifiesto_real = open(os.path.join(hace_firma.MOD,
                                    "manifiesto.eco"),
                       "rb").read()
assert hace_firma.verifica_python(paquete_real)




class Registro:
    def __init__(self, paquete, clientes=1):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.srv = os.path.join(d, "srv")
        os.mkdir(self.srv)
        escribe(os.path.join(self.srv, "manifiesto.firmado"),
                paquete)
        cfg = os.path.join(d, "srv.cfg")
        escribe(cfg, f"VOID-REGISTRO1\n{clientes}\n"
                     "manifiesto.firmado\n".encode())
        self.proc = subprocess.Popen(
            [SERVIDOR, cfg], cwd=self.srv,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True)
        linea = self.proc.stdout.readline()
        assert linea.strip().isdigit(), linea
        self.puerto = int(linea)
        self.d = d
        self.contador = 0

    def descarga(self, centinela=False):
        self.contador += 1
        cli = os.path.join(self.d, f"cli{self.contador}")
        os.mkdir(cli)
        if centinela:
            escribe(os.path.join(cli, "paquete.firmado"),
                    b"centinela-paquete")
            escribe(os.path.join(cli, "manifiesto.eco"),
                    b"centinela-manifiesto")
        cfg = os.path.join(self.d, f"cli{self.contador}.cfg")
        escribe(cfg, f"VOID-REGISTRO-CLIENTE1\n{self.puerto}\n"
                     "paquete.firmado\nmanifiesto.eco\n".encode())
        r = corre([CLIENTE, cfg], ok=False, cwd=cli)
        return r, cli

    def cierra(self):
        resto, err = self.proc.communicate(timeout=30)
        return self.proc.returncode, resto, err

    def __enter__(self):
        return self

    def __exit__(self, *args):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        self.tmp.cleanup()


# Registro real: 3 clientes en secuencia, byte a byte.
with Registro(paquete_real, clientes=3) as reg:
    for _ in range(3):
        r, cli = reg.descarga()
        assert r.returncode == 0, r.stdout
        assert r.stdout.split() == [
            "1", str(len(manifiesto_real)),
            str(len(paquete_real))], r.stdout
        assert open(os.path.join(cli, "paquete.firmado"),
                    "rb").read() == paquete_real
        assert open(os.path.join(cli, "manifiesto.eco"),
                    "rb").read() == manifiesto_real
    codigo, resto, err = reg.cierra()
    assert codigo == 0, (resto, err)
    assert resto.split() == ["3", str(3 * len(paquete_real))]
print(f"registro real exacto: 3 clientes, paquete "
      f"{len(paquete_real)} B y manifiesto "
      f"{len(manifiesto_real)} B byte a byte")

# Componer desde lo descargado y verificado: enlaza-directo
# usa el manifiesto que el cliente escribio tras verificar.
with Registro(paquete_real, clientes=1) as reg:
    r, cli = reg.descarga()
    assert r.returncode == 0, r.stdout
    shutil.copytree(os.path.join(hace_firma.MOD),
                    os.path.join(cli, "mod"),
                    ignore=shutil.ignore_patterns(
                        "manifiesto.eco", "manifiesto.firmado"))
    cfg = os.path.join(cli, "directo.cfg")
    escribe(cfg, "\n".join((
        "VOID-ENLACE-DIRECTO1", "mod/audita.app",
        "mod/audita.main.signos", "manifiesto.eco", "mod/",
        "audita.signos")).encode() + b"\n")
    r2 = corre([DIRECTO, cfg], ok=False, cwd=cli)
    assert r2.returncode == 0, r2.stdout
    compuesto = open(os.path.join(cli, "audita.signos"),
                     "rb").read()
    assert compuesto == open(os.path.join(ECO, "audita.signos"),
                             "rb").read()
    codigo, resto, err = reg.cierra()
    assert codigo == 0, (resto, err)
print("compone desde manifiesto descargado: audita byte a byte")


def paquete_de(manifiesto_bytes, n_, d_):
    em = int.from_bytes(hace_firma.bloque_pkcs(manifiesto_bytes),
                        "big")
    firma = pow(em, d_, n_).to_bytes(256, "big")
    return (hace_firma.MAGIA
            + len(manifiesto_bytes).to_bytes(8, "little")
            + manifiesto_bytes + firma
            + n_.to_bytes(256, "big"))


def llave_nueva():
    while True:
        p_, q_ = hace_firma._primo(1024), hace_firma._primo(1024)
        if p_ != q_ and (p_ * q_).bit_length() == 2048:
            try:
                return p_ * q_, pow(65537, -1,
                                    (p_ - 1) * (q_ - 1))
            except ValueError:
                pass


# Rechazos sin tocar salidas centinela.
n2, d2 = llave_nueva()
otra_llave = paquete_de(manifiesto_real, n2, d2)
assert hace_firma.verifica_python(otra_llave)
# La firma generica lo acepta; el cliente remoto no, porque
# el modulo esperado vive fijado en su grafo.
ruta_otra = "/tmp/void-v29-otra-llave.firmado"
escribe(ruta_otra, otra_llave)
r = corre([os.path.join(ECO, "firma"), ruta_otra], ok=False)
assert r.returncode == 0 and r.stdout.split()[0] == "1", r.stdout
alterado = bytearray(paquete_real)
alterado[20] ^= 1
casos = {
    "otra llave": otra_llave,
    "manifiesto alterado": bytes(alterado),
    "truncado": paquete_real[:-1],
    "sobrante": paquete_real + b"\x00",
}
for nombre, datos in casos.items():
    with Registro(datos, clientes=1) as reg:
        r, cli = reg.descarga(centinela=True)
        assert r.returncode == 1, (nombre, r.stdout)
        assert r.stdout.split()[0] == "0", (nombre, r.stdout)
        assert open(os.path.join(cli, "paquete.firmado"),
                    "rb").read() == b"centinela-paquete", nombre
        assert open(os.path.join(cli, "manifiesto.eco"),
                    "rb").read() == b"centinela-manifiesto", nombre
        codigo, resto, err = reg.cierra()
        assert codigo == 0, (nombre, resto, err)
print(f"rechazos remotos exactos: {len(casos)} casos, "
      "salidas centinela intactas, otra llave rechazada "
      "aunque firma generica la acepta")

# Manifiesto grande firmado con la llave del proyecto:
# descarga exacta por trozos de red/archivo.
n, e, d = hace_firma.lee_llave()
grande = bytes((i * 37 + 11) % 251 for i in range(200000))
paquete_grande = paquete_de(grande, n, d)
assert hace_firma.verifica_python(paquete_grande)
with Registro(paquete_grande, clientes=1) as reg:
    r, cli = reg.descarga()
    assert r.returncode == 0, r.stdout
    assert r.stdout.split() == ["1", "200000",
                                str(len(paquete_grande))]
    assert open(os.path.join(cli, "paquete.firmado"),
                "rb").read() == paquete_grande
    assert open(os.path.join(cli, "manifiesto.eco"),
                "rb").read() == grande
    codigo, resto, err = reg.cierra()
    assert codigo == 0, (resto, err)
print(f"manifiesto grande exacto: {len(grande)} B, paquete "
      f"{len(paquete_grande)} B por red local")

# Sin llaves o con huella alterada no compila, exit 9.
sin_red_srv = hace_registro.servidor(
    ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER"]).signos()
sin_archivo_srv = hace_registro.servidor(
    ["LLAVE_DISCO_LEER", "LLAVE_RED"]).signos()
sin_red_cli = hace_registro.cliente(
    ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_ESCRIBIR"]).signos()
sin_escribir_cli = hace_registro.cliente(
    ["LLAVE_DISCO_LEER", "LLAVE_RED"]).signos()
sin_disco_cli = hace_registro.cliente(
    ["LLAVE_RED", "LLAVE_ARCHIVO_ESCRIBIR"]).signos()
txt_cli = open(os.path.join(ECO, "registro-cliente.signos"),
               encoding="utf-8").read().strip()
huella_mala = txt_cli[:-1] + str((int(txt_cli[-1]) + 1) % 10)
for nombre, texto in (
        ("srv-sin-red", sin_red_srv),
        ("srv-sin-archivo", sin_archivo_srv),
        ("cli-sin-red", sin_red_cli),
        ("cli-sin-escribir", sin_escribir_cli),
        ("cli-sin-disco", sin_disco_cli),
        ("cli-huella", huella_mala)):
    ruta = f"/tmp/void-v29-{nombre}"
    escribe(ruta, (texto + "\n").encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    grafo = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert open(ruta, "rb").read() == grafo, nombre
print("sin llaves y huella alterada: exit 9, grafo intacto "
      "en 6 casos")

# Bench honesto extremo a extremo, mismo servidor void:
# cliente void contra cliente Python (socket + verifica +
# escribe). Incluye arranque de servidor y cliente.
def descarga_void():
    with Registro(paquete_real, clientes=1) as reg:
        r, cli = reg.descarga()
        assert r.returncode == 0
        codigo, resto, err = reg.cierra()
        assert codigo == 0


def descarga_python():
    with Registro(paquete_real, clientes=1) as reg:
        with socket.create_connection(
                ("127.0.0.1", reg.puerto), timeout=10) as s:
            datos = b""
            while True:
                trozo = s.recv(65536)
                if not trozo:
                    break
                datos += trozo
        assert datos == paquete_real
        assert hace_firma.verifica_python(datos)
        mlen = int.from_bytes(datos[8:16], "little")
        cli = os.path.join(reg.d, "cli-py")
        os.mkdir(cli)
        escribe(os.path.join(cli, "paquete.firmado"), datos)
        escribe(os.path.join(cli, "manifiesto.eco"),
                datos[16:16 + mlen])
        codigo, resto, err = reg.cierra()
        assert codigo == 0


tiempos = {"void": [], "python": []}
for _ in range(11):
    for nombre, fn in (("void", descarga_void),
                       ("python", descarga_python)):
        t0 = time.perf_counter()
        fn()
        tiempos[nombre].append(
            (time.perf_counter() - t0) * 1000)
med = {k: statistics.median(v) for k, v in tiempos.items()}
print(f"bench registro extremo a extremo: void "
      f"{med['void']:.2f} ms, Python {med['python']:.2f} ms "
      f"mediana intercalada de 11")

# Regresion: suite v28 completa (v27 y eco dentro).
corre([sys.executable, os.path.join(ECO, "verifica_v28.py")], timeout=1800)
print("regresion verifica_v28 completa verde")
entradas, cuenta = hace_eco.escribe_todo()
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v29 registro remoto local firmado: todo verde")
