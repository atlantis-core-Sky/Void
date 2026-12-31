#!/usr/bin/env python3
# Verifica void v28 Montgomery en signos: el mulmod
# doble-y-suma bit a bit de v27 (129 miembros base 2^16,
# 29 ms) se reemplaza por multiplicacion de Montgomery
# por escuela base 2^32 en eco/firma: 64 miembros,
# producto 64x64 y reduccion 64x64 con n' = -n^-1
# mod 2^32 por Newton y R^2 mod n por 4096 dobles, todo
# en signos, bucle interno en registros por punteros.
# La firma RSA-2048 del registro se verifica igual que
# v27 (SHA-256 + SIG^65537 mod n + PKCS byte a byte),
# solo cambia la aritmetica grande. Sin emojis.
import hashlib, os, random, shutil, statistics, subprocess
import sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_firma
import voidc

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
FIRMA = os.path.join(ECO, "firma")
M32 = 0xFFFFFFFF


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
    ruta = f"/tmp/void-v28-{nombre}"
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


# Oraculo Montgomery independiente: misma matematica que
# el grafo (escuela base 2^32, reduccion con n', R^2 por
# dobles) contra pow nativo, con n impares de 2048 bits
# nunca vistos y bordes a/b en 0, 1 y n-1.
def miembros(x):
    return [(x >> (32 * i)) & M32 for i in range(65)]


def desmiembros(a):
    return sum(v << (32 * i) for i, v in enumerate(a))


def ninv_de(n):
    inv = 1
    for _ in range(5):
        inv = (inv * ((2 - ((n & M32) * inv & M32)) & M32)) & M32
    assert ((n & M32) * inv) & M32 == 1
    return (-inv) & M32


def mulmont_sim(a, b, n, ninv):
    A, B, N = miembros(a), miembros(b), miembros(n)
    T = [0] * 140
    for i in range(64):
        acarreo = 0
        for j in range(64):
            t = T[i + j] + A[i] * B[j] + acarreo
            assert t < 1 << 64
            T[i + j] = t & M32
            acarreo = t >> 32
        T[i + 64] += acarreo
        assert T[i + 64] <= M32
    for i in range(64):
        m = (T[i] * ninv) & M32
        acarreo = 0
        for j in range(64):
            t = T[i + j] + m * N[j] + acarreo
            assert t < 1 << 64
            T[i + j] = t & M32
            acarreo = t >> 32
        k = i + 64
        while acarreo:
            t = T[k] + acarreo
            T[k] = t & M32
            acarreo = t >> 32
            k += 1
            assert k < 140
        assert T[i] == 0
    r = desmiembros(T[64:129])
    assert r < 2 * n
    while r >= n:
        r -= n
    return r


def r2_sim(n):
    x = 1
    for _ in range(4096):
        x = 2 * x
        if x >= n:
            x -= n
    return x


rng = random.Random(28)
R = 1 << 2048
for caso in range(30):
    n = rng.getrandbits(2048) | (1 << 2047) | 1
    a = rng.randrange(n)
    b = rng.randrange(n)
    if caso == 0:
        a, b = n - 1, n - 1
    elif caso == 1:
        a, b = 0, n - 1
    elif caso == 2:
        a, b = 1, 1
    ninv = ninv_de(n)
    assert mulmont_sim(a, b, n, ninv) == \
        a * b * pow(R, -1, n) % n, caso
print("oraculo Montgomery exacto: 30 casos, bordes 0/1/n-1")
for caso in range(3):
    n = rng.getrandbits(2048) | (1 << 2047) | 1
    sig = rng.randrange(n)
    ninv = ninv_de(n)
    r2 = r2_sim(n)
    assert r2 == pow(R, 2, n)
    sig_m = mulmont_sim(sig, r2, n, ninv)
    res = sig_m
    for paso in range(16):
        res = mulmont_sim(res, res, n, ninv)
        if paso == 15:
            res = mulmont_sim(res, sig_m, n, ninv)
    assert mulmont_sim(res, 1, n, ninv) == pow(sig, 65537, n)
print("oraculo modoexp Montgomery exacto: 3 casos contra pow")

# Ecosistema regenerado: manifiesto firmado y catalogo
# con firma dentro.
entradas, cuenta = hace_eco.escribe_todo()
assert any(e["nombre"] == "eco/firma" for e in entradas)
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")

# Autor calza y firma compila por el camino void.
prog = hace_firma.construye()
txt = open(os.path.join(ECO, "firma.signos"),
           encoding="utf-8").read()
assert txt.strip() == prog.signos()
compila_signos("firma", txt, FIRMA)
print(f"firma.signos: {len(prog.nodes) + 1} nodos, "
      f"{len(prog.signos().encode())} B, "
      f"{os.path.getsize(FIRMA)} B ELF")

# Punto fijo doble intacto: el compilador no cambio en v28.
def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v28-{nombre}{sufijo}"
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

# Paquete real del registro: valido en void y oraculo.
paquete = open(hace_firma.RUTA_FIRMADO, "rb").read()
manifiesto = open(os.path.join(hace_firma.MOD,
                               "manifiesto.eco"), "rb").read()
assert hace_firma.verifica_python(paquete)
r = corre([FIRMA, hace_firma.RUTA_FIRMADO])
assert r.stdout.split() == ["1", str(len(manifiesto))], r.stdout
print(f"manifiesto.firmado valido en void: "
      f"{len(paquete)} B, manifiesto {len(manifiesto)} B")

n, e, d = hace_firma.lee_llave()
mlen = int.from_bytes(paquete[8:16], "little")
assert int.from_bytes(paquete[16 + mlen + 256:], "big") == n
assert e == 65537
modo = os.stat(hace_firma.RUTA_PRIVADA).st_mode & 0o777
assert modo == 0o600, oct(modo)
catalogo = open(os.path.join(ECO, "catalogo.eco"),
                encoding="utf-8").read()
assert f"{d:0512x}"[:32] not in catalogo
print("llave publica calza, privada 0600 fuera del catalogo")


def paquete_de(manifiesto_bytes, n_, d_):
    em = int.from_bytes(hace_firma.bloque_pkcs(manifiesto_bytes),
                        "big")
    firma = pow(em, d_, n_).to_bytes(256, "big")
    return (hace_firma.MAGIA
            + len(manifiesto_bytes).to_bytes(8, "little")
            + manifiesto_bytes + firma
            + n_.to_bytes(256, "big"))


def corre_firma(datos):
    ruta = "/tmp/void-v28-paquete.firmado"
    escribe(ruta, datos)
    return corre([FIRMA, ruta], ok=False)


# Variantes nunca vistas con la misma llave: tamanos
# borde de SHA-256 y grandes.
for tamano in (1, 55, 56, 63, 64, 65, 119, 120, 1000,
               65536, 200000):
    datos = bytes((i * 37 + tamano) % 251
                  for i in range(tamano))
    pq = paquete_de(datos, n, d)
    assert hace_firma.verifica_python(pq)
    r = corre_firma(pq)
    assert r.returncode == 0, (tamano, r.stdout, r.stderr)
    assert r.stdout.split() == ["1", str(tamano)], r.stdout
print("variantes firmadas exactas: 11 tamanos, "
      "bordes SHA 55/56/64 incluidos")


def llave_nueva():
    while True:
        p_, q_ = hace_firma._primo(1024), hace_firma._primo(1024)
        if p_ != q_ and (p_ * q_).bit_length() == 2048:
            try:
                return p_ * q_, pow(65537, -1,
                                    (p_ - 1) * (q_ - 1))
            except ValueError:
                pass


# Llaves RSA nunca vistas: otro n, otro n' de Montgomery,
# manifiestos nuevos. Exacto en void y oraculo.
otras = []
for tamano in (2, 57, 12345):
    n2, d2 = llave_nueva()
    otras.append((n2, d2))
    datos = bytes((i * 91 + tamano) % 253
                  for i in range(tamano))
    pq = paquete_de(datos, n2, d2)
    assert hace_firma.verifica_python(pq)
    r = corre_firma(pq)
    assert r.returncode == 0, (tamano, r.stdout, r.stderr)
    assert r.stdout.split() == ["1", str(tamano)], r.stdout
print("llaves RSA nuevas exactas: 3 modulos nunca vistos")


def alterado(pos):
    b = bytearray(paquete)
    b[pos] ^= 1
    return bytes(b)


def paquete_crudo(manifiesto_bytes, firma_int, n_):
    return (hace_firma.MAGIA
            + len(manifiesto_bytes).to_bytes(8, "little")
            + manifiesto_bytes
            + firma_int.to_bytes(256, "big")
            + n_.to_bytes(256, "big"))


casos = {
    "manifiesto alterado": alterado(16 + 10),
    "firma alterada": alterado(16 + mlen + 100),
    "modulo alterado": alterado(len(paquete) - 10),
    "magia alterada": alterado(0),
    "largo alterado": alterado(8),
    "truncado": paquete[:-1],
    "sobrante": paquete + b"\x00",
    "vacio": b"",
    "firma cero": paquete_crudo(manifiesto, 0, n),
    "firma uno": paquete_crudo(manifiesto, 1, n),
    "firma n-1": paquete_crudo(manifiesto, n - 1, n),
    "firma igual a n": paquete_crudo(manifiesto, n, n),
    "modulo par": paquete_crudo(manifiesto, 2, n - 1),
    "modulo sin bit alto": paquete_crudo(
        manifiesto, 2, (n >> 1) | 1),
}
# Firma de otra llave con el modulo del registro: no.
n2, d2 = otras[0]
otro = paquete_de(manifiesto, n2, d2)
assert hace_firma.verifica_python(otro)
casos["firma de otra llave"] = (
    otro[:16 + mlen + 256] + n.to_bytes(256, "big"))
for nombre, datos in casos.items():
    assert not hace_firma.verifica_python(datos), nombre
    r = corre_firma(datos)
    if nombre == "vacio":
        assert r.returncode == 3, (nombre, r.returncode)
        continue
    assert r.returncode == 1, (nombre, r.returncode, r.stdout)
    assert r.stdout.split()[0] == "0", (nombre, r.stdout)
print(f"rechazos exactos en {len(casos)} casos: "
      "alterado/truncado/otra llave/bordes sale 1 valido=0")

# Sin llave disco.leer y con huella alterada el
# verificador no compila, exit 9 con el grafo intacto.
sin_llave = hace_firma.construye(con_llave=False).signos() + "\n"
for nombre, texto in (
        ("sin-llave", sin_llave),
        ("huella", txt.strip()[:-1]
         + str((int(txt.strip()[-1]) + 1) % 10) + "\n")):
    ruta = f"/tmp/void-v28-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    grafo = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert open(ruta, "rb").read() == grafo, nombre
print("sin llave y huella alterada: exit 9, grafo intacto")

# Bench honesto intercalado: void v28 (proceso incluido)
# contra Python pow nativo en proceso y, si esta la copia
# preservada del binario v27, contra el doble-y-suma.
rivales = [("void v28", lambda: corre(
    [FIRMA, hace_firma.RUTA_FIRMADO])),
    ("Python pow", lambda: hace_firma.verifica_python(paquete))]
if os.path.exists("/tmp/void-firma-v27"):
    rivales.insert(1, ("void v27", lambda: corre(
        ["/tmp/void-firma-v27", hace_firma.RUTA_FIRMADO])))
tiempos = {nombre: [] for nombre, _ in rivales}
for _ in range(15):
    for nombre, fn in rivales:
        t0 = time.perf_counter()
        fn()
        tiempos[nombre].append(
            (time.perf_counter() - t0) * 1000)
med = {nombre: statistics.median(v)
       for nombre, v in tiempos.items()}
for nombre, _ in rivales:
    print(f"bench {nombre}: {med[nombre]:.2f} ms mediana")
if "void v27" in med:
    print(f"bench v27/v28: "
          f"{med['void v27'] / med['void v28']:.1f}x")
print(f"bench v28/Python pow: "
      f"{med['void v28'] / med['Python pow']:.1f}x mas lento")

# Regresion: la suite v27 completa (con verifica_eco
# dentro) sigue verde con la aritmetica Montgomery.
corre([sys.executable, os.path.join(ECO, "verifica_v27.py")], timeout=1800)
print("regresion verifica_v27 completa verde")
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v28 Montgomery en signos: todo verde")
