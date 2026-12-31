#!/usr/bin/env python3
# Verifica void v31 firma del compuesto al enlazar:
# eco/firma-compuesto firma en signos el programa compuesto
# que emite enlaza-directo (SHA-256 + EM^d mod n Montgomery
# sobre los 2048 bits de d). Llave privada leida por nombre
# confinado al cwd con llave archivo.leer, nunca en el
# grafo ni en el paquete; salida VOIDFIR1 solo tras firmar.
# Sin llaves no compila. Sin emojis en codigo.
import hashlib, os, shutil, statistics, subprocess, sys
import tempfile, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_firma

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
FIRMA = os.path.join(ECO, "firma")
FIRMANTE = os.path.join(ECO, "firma-compuesto")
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
    ruta = f"/tmp/void-v31-{nombre}"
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


# Ecosistema regenerado con el firmante en catalogo.
entradas, cuenta = hace_eco.escribe_todo()
nombres = {e["nombre"] for e in entradas}
assert {"eco/firma", "eco/firma-compuesto",
        "eco/enlaza-directo"} <= nombres
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")

# Autor calza y compila por el camino void.
prog = hace_firma.construye_firmante()
txt = open(os.path.join(ECO, "firma-compuesto.signos"),
           encoding="utf-8").read()
assert txt.strip() == prog.signos()
compila_signos("firma-compuesto", txt, FIRMANTE)
compila_signos(
    "firma",
    open(os.path.join(ECO, "firma.signos"),
         encoding="utf-8").read(), FIRMA)
print(f"firma-compuesto.signos: {len(prog.nodes) + 1} "
      f"nodos, {len(prog.signos().encode())} B, "
      f"{os.path.getsize(FIRMANTE)} B ELF")

# Punto fijo doble intacto: el compilador no cambio en v31.
def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v31-{nombre}{sufijo}"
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

n, e, d = hace_firma.lee_llave()
clave_txt = open(hace_firma.RUTA_PRIVADA, "rb").read()


def paquete_esperado(compuesto, n_, d_):
    em = int.from_bytes(hace_firma.bloque_pkcs(compuesto),
                        "big")
    return (hace_firma.MAGIA
            + len(compuesto).to_bytes(8, "little")
            + compuesto + pow(em, d_, n_).to_bytes(256, "big")
            + n_.to_bytes(256, "big"))


def firma_en_void(compuesto, clave=clave_txt, centinela=None):
    # Firma en un cwd temporal: compuesto y llave por nombre
    # confinado, salida compuesto.firmado. Devuelve
    # (returncode, stdout, paquete o centinela intacta).
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "compuesto.signos"), compuesto)
        ruta_clave = os.path.join(td, "clave.txt")
        escribe(ruta_clave, clave)
        os.chmod(ruta_clave, 0o600)
        if centinela is not None:
            escribe(os.path.join(td, "compuesto.firmado"),
                    centinela)
        cfg = os.path.join(td, "firma.cfg")
        escribe(cfg, b"VOID-FIRMA-COMPUESTO1\n"
                     b"compuesto.signos\nclave.txt\n"
                     b"compuesto.firmado\n")
        r = corre([FIRMANTE, cfg], ok=False, cwd=td)
        salida = os.path.join(td, "compuesto.firmado")
        datos = (open(salida, "rb").read()
                 if os.path.exists(salida) else None)
        return r.returncode, r.stdout, datos


def verifica_con_firma(paquete):
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, "compuesto.firmado")
        escribe(ruta, paquete)
        r = corre([FIRMA, ruta], ok=False)
        return r.returncode, r.stdout.split()


# Flujo completo al enlazar: enlaza-directo compone audita,
# firma-compuesto lo firma en void, eco/firma lo verifica y
# el paquete calza byte a byte con la firma RSA de
# referencia. El compuesto extraido es el enlazado.
with tempfile.TemporaryDirectory() as td:
    shutil.copytree(hace_firma.MOD, os.path.join(td, "mod"))
    cfg = os.path.join(td, "directo.cfg")
    escribe(cfg, b"VOID-ENLACE-DIRECTO1\nmod/audita.app\n"
                 b"mod/audita.main.signos\n"
                 b"mod/manifiesto.eco\nmod/\n"
                 b"compuesto.signos\n")
    r = corre([DIRECTO, cfg], ok=False, cwd=td)
    assert r.returncode == 0, r.stdout
    compuesto = open(os.path.join(td, "compuesto.signos"),
                     "rb").read()
    assert compuesto == open(os.path.join(ECO, "audita.signos"),
                             "rb").read()
    ruta_clave = os.path.join(td, "clave.txt")
    escribe(ruta_clave, clave_txt)
    os.chmod(ruta_clave, 0o600)
    cfg2 = os.path.join(td, "firma.cfg")
    escribe(cfg2, b"VOID-FIRMA-COMPUESTO1\ncompuesto.signos\n"
                  b"clave.txt\ncompuesto.firmado\n")
    r = corre([FIRMANTE, cfg2], ok=False, cwd=td)
    assert r.returncode == 0, r.stdout
    assert r.stdout.split() == [
        "1", str(len(compuesto)),
        str(len(compuesto) + 528)], r.stdout
    paquete = open(os.path.join(td, "compuesto.firmado"),
                   "rb").read()
    assert paquete == paquete_esperado(compuesto, n, d)
    assert hace_firma.verifica_python(paquete)
    codigo, salida = verifica_con_firma(paquete)
    assert codigo == 0 and salida == ["1", str(len(compuesto))]
print("enlazar y firmar en void: audita compuesto firmado "
      "byte a byte contra RSA de referencia, eco/firma "
      "verifica")

# Variantes nunca vistas: bordes SHA y compuesto grande.
for tam in (1, 55, 56, 64, 65, 1000, 200000):
    compuesto = bytes((i * 37 + 11) % 251 for i in range(tam))
    codigo, salida, paquete = firma_en_void(compuesto)
    assert codigo == 0, (tam, salida)
    assert paquete == paquete_esperado(compuesto, n, d), tam
    assert hace_firma.verifica_python(paquete), tam
print("variantes exactas: compuestos de 1 a 200000 B, "
      "bordes SHA incluidos, byte a byte")

# Llave RSA nueva nunca vista: firma en void y verifica.
while True:
    p_, q_ = hace_firma._primo(1024), hace_firma._primo(1024)
    if p_ != q_ and (p_ * q_).bit_length() == 2048:
        try:
            n2 = p_ * q_
            d2 = pow(65537, -1, (p_ - 1) * (q_ - 1))
            break
        except ValueError:
            pass
clave2 = (f"# llave de prueba v31\nn={n2:0512x}\n"
          f"e=65537\nd={d2:0512x}\n").encode()
compuesto = open(os.path.join(ECO, "resumen.signos"),
                 "rb").read()
codigo, salida, paquete = firma_en_void(compuesto, clave2)
assert codigo == 0, salida
assert paquete == paquete_esperado(compuesto, n2, d2)
codigo_v, salida_v = verifica_con_firma(paquete)
assert codigo_v == 0 and salida_v == ["1", str(len(compuesto))]
print("llave RSA nueva nunca vista: firma en void exacta "
      "y eco/firma verifica")

# Rechazos duros exit 9 sin tocar la salida centinela.
centinela = b"CENTINELA-V31"
texto_clave = clave_txt.decode()
casos_error = {
    "hex-invalido": texto_clave.replace("n=", "n=z", 1),
    "d-par": texto_clave[:-2] + (
        "0" if texto_clave[-2] in "13579bdf" else "2") + "\n",
    "sin-d": "\n".join(
        l for l in texto_clave.splitlines()
        if not l.startswith("d=")) + "\n",
    "n-corto": texto_clave.replace("n=", "n=0", 1),
}
for nombre, clave_mala in casos_error.items():
    codigo, salida, datos = firma_en_void(
        compuesto, clave_mala.encode(), centinela)
    assert codigo == 9, (nombre, codigo, salida)
    assert datos == centinela, nombre
# Compuesto vacio y ruta fuera del cwd tambien salen 9.
codigo, salida, datos = firma_en_void(b"", clave_txt,
                                      centinela)
assert codigo == 9 and datos == centinela, (codigo, salida)
with tempfile.TemporaryDirectory() as td:
    escribe(os.path.join(td, "compuesto.firmado"), centinela)
    cfg = os.path.join(td, "firma.cfg")
    escribe(cfg, b"VOID-FIRMA-COMPUESTO1\n../compuesto.signos\n"
                 b"clave.txt\ncompuesto.firmado\n")
    r = corre([FIRMANTE, cfg], ok=False, cwd=td)
    assert r.returncode == 9, r.stdout
    assert open(os.path.join(td, "compuesto.firmado"),
                "rb").read() == centinela
print(f"rechazos exactos exit 9 con salida intacta en "
      f"{len(casos_error) + 2} casos")

# Sin llaves o con huella alterada no compila, exit 9.
casos = {
    "firmante-sin-disco": hace_firma.construye_firmante(
        ["LLAVE_ARCHIVO_LEER",
         "LLAVE_ARCHIVO_ESCRIBIR"]).signos(),
    "firmante-sin-archivo-leer": hace_firma.construye_firmante(
        ["LLAVE_DISCO_LEER",
         "LLAVE_ARCHIVO_ESCRIBIR"]).signos(),
    "firmante-sin-archivo-escribir":
        hace_firma.construye_firmante(
            ["LLAVE_DISCO_LEER",
             "LLAVE_ARCHIVO_LEER"]).signos(),
    "firmante-huella": txt.strip()[:-1] + str(
        (int(txt.strip()[-1]) + 1) % 10),
}
for nombre, texto in casos.items():
    ruta = f"/tmp/void-v31-{nombre}"
    escribe(ruta, (texto + "\n").encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    grafo = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert open(ruta, "rb").read() == grafo, nombre
print(f"sin llaves y huella alterada: exit 9, grafo intacto "
      f"en {len(casos)} casos")

# Bench honesto: firmar audita en void (proceso entero)
# contra firmar en Python en proceso (SHA + pow nativo).
compuesto = open(os.path.join(ECO, "audita.signos"),
                 "rb").read()
tiempos_void, tiempos_py = [], []
for _ in range(11):
    t0 = time.perf_counter()
    codigo, salida, paquete = firma_en_void(compuesto)
    tiempos_void.append((time.perf_counter() - t0) * 1000)
    assert codigo == 0, salida
    t0 = time.perf_counter()
    esperado = paquete_esperado(compuesto, n, d)
    tiempos_py.append((time.perf_counter() - t0) * 1000)
    assert paquete == esperado
med_void = statistics.median(tiempos_void)
med_py = statistics.median(tiempos_py)
print(f"bench firmar compuesto {len(compuesto)} B: void "
      f"{med_void:.1f} ms proceso entero contra Python "
      f"{med_py:.2f} ms en proceso, mediana intercalada "
      f"de 11")

# Regresion: suite v30 completa (v29, v28, v27 y eco).
corre([sys.executable, os.path.join(ECO, "verifica_v30.py")], timeout=1800)
print("regresion verifica_v30 completa verde")
entradas, cuenta = hace_eco.escribe_todo()
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v31 firma del compuesto al enlazar: todo verde")
