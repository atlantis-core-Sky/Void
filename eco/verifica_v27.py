#!/usr/bin/env python3
# Verifica void v27 registro firmado: el manifiesto de
# modulos va firmado RSA-2048 PKCS#1 v1.5 + SHA-256 y
# eco/firma lo verifica entero en signos (SHA-256 y
# SIG^65537 mod n con 129 miembros base 2^16, el 129 es
# guardian del doble). Firmar es autoria con llave
# privada local 0600; verificar no toca idioma humano:
# signos -> grafo -> voidc-auto -> ELF. Sin emojis.
import hashlib, os, shutil, statistics, subprocess, sys
import tempfile, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_firma, hace_signos, hace_voidc
import voidc

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
FIRMA = os.path.join(ECO, "firma")


def corre(cmd, ok=True, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=180, cwd=cwd)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout[-2000:],
                                   r.stderr[-2000:])
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v27-{nombre}"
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

# Punto fijo doble intacto: el compilador no cambio en v27.
def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v27-{nombre}{sufijo}"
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

# La publica en disco calza con el modulo del paquete y
# la privada es 0600 y no aparece en el catalogo.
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
    ruta = "/tmp/void-v27-paquete.firmado"
    escribe(ruta, datos)
    return corre([FIRMA, ruta], ok=False)


# Variantes nunca vistas: tamanos borde de SHA-256
# (55/56/64) y grandes, firmadas con la misma llave.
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

# Todo lo alterado se rechaza: manifiesto, firma, modulo,
# magia, largo, truncado y firma de otra llave.
def alterado(pos):
    b = bytearray(paquete)
    b[pos] ^= 1
    return bytes(b)


casos = {
    "manifiesto alterado": alterado(16 + 10),
    "firma alterada": alterado(16 + mlen + 100),
    "modulo alterado": alterado(len(paquete) - 10),
    "magia alterada": alterado(0),
    "largo alterado": alterado(8),
    "truncado": paquete[:-1],
    "sobrante": paquete + b"\x00",
    "vacio": b"",
}
# Otra llave RSA de verdad firmando el mismo manifiesto:
# su paquete verifica solo, pero no calza con la publica
# del registro y el modulo distinto se detecta.
n2, e2, d2 = None, None, None
while n2 is None:
    p_, q_ = hace_firma._primo(1024), hace_firma._primo(1024)
    if p_ != q_ and (p_ * q_).bit_length() == 2048:
        try:
            d2 = pow(65537, -1, (p_ - 1) * (q_ - 1))
            n2, e2 = p_ * q_, 65537
        except ValueError:
            pass
otro = paquete_de(manifiesto, n2, d2)
assert hace_firma.verifica_python(otro)
assert int.from_bytes(otro[16 + mlen + 256:], "big") != n
# Firma de la otra llave con el modulo del registro: no.
mezcla = (otro[:16 + mlen + 256]
          + n.to_bytes(256, "big"))
casos["firma de otra llave"] = mezcla
for nombre, datos in casos.items():
    assert not hace_firma.verifica_python(datos), nombre
    r = corre_firma(datos)
    if nombre == "vacio":
        # READFILE no mapea 0 B: la plantilla sale 3.
        assert r.returncode == 3, (nombre, r.returncode)
        continue
    assert r.returncode == 1, (nombre, r.returncode, r.stdout)
    assert r.stdout.split()[0] == "0", (nombre, r.stdout)
print(f"rechazos exactos en {len(casos)} casos: "
      "alterado/truncado/otra llave sale 1 con valido=0")

# Sin llave disco.leer el verificador no compila, exit 9
# con el grafo intacto.
sin_llave = hace_firma.construye(con_llave=False).signos() + "\n"
ruta = "/tmp/void-v27-sin-llave"
escribe(ruta, sin_llave.encode("utf-8"))
corre([SIGNOS, ruta])
os.chmod(ruta, 0o755)
grafo = open(ruta, "rb").read()
r = corre([AUTO, ruta], ok=False)
assert r.returncode == 9, (r.returncode, r.stdout)
assert open(ruta, "rb").read() == grafo
print("sin llave disco.leer: exit 9, grafo intacto")

# Bench honesto: verificar en void contra el oraculo
# Python (pow nativo C). Manda la aritmetica grande.
def mediana_ms(fn, veces=9):
    tiempos = []
    for _ in range(veces):
        t0 = time.perf_counter()
        fn()
        tiempos.append((time.perf_counter() - t0) * 1000)
    return statistics.median(tiempos)


ms_void = mediana_ms(
    lambda: corre([FIRMA, hace_firma.RUTA_FIRMADO]))
ms_py = mediana_ms(lambda: hace_firma.verifica_python(paquete))
print(f"bench verificar: void {ms_void:.1f} ms, "
      f"Python pow {ms_py:.2f} ms "
      f"({ms_py / ms_void:.2f}x)")

# Regresion: ecosistema y enlazador directo siguen verdes
# con el manifiesto firmado presente.
corre([sys.executable, os.path.join(ECO, "verifica_eco.py")])
print("regresion verifica_eco verde")
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v27 registro firmado: todo verde")
