#!/usr/bin/env python3
# Verifica void v39 ventana Montgomery de 4 bits al
# firmar: eco/firma-compuesto recorre d por 512 nibbles
# con tabla de 16 potencias de la base en forma
# Montgomery en la arena, en vez del cuadrado-y-
# multiplica bit a bit de v31. Firma exacta byte a byte
# contra RSA de referencia con la llave real y llaves
# nuevas nunca vistas, rechazos exit 9 con salida intacta,
# sin llaves no compila, bench contra Python y regresion
# v38. Sin emojis en codigo.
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
    ruta = f"/tmp/void-v39-{nombre}"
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


entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")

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


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v39-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta])
    os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


for nombre in ("voidc", "signos"):
    gen1_ruta, gen1 = bootstrap(nombre, SIGNOS, AUTO)
    if nombre == "voidc":
        _, gen2 = bootstrap(nombre, SIGNOS, gen1_ruta, "2")
    else:
        _, gen2 = bootstrap(nombre, gen1_ruta, AUTO, "2")
    assert gen1 == gen2, nombre
    destinos = ([AUTO, os.path.join(EJ, "voidc")]
                if nombre == "voidc" else [SIGNOS])
    for destino in destinos:
        escribe(destino, gen2)
        os.chmod(destino, 0o755)
    print(f"punto fijo doble {nombre}: {len(gen2)} B, "
          f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")

n, e, d = hace_firma.lee_llave()
clave_txt = open(hace_firma.RUTA_PRIVADA, "rb").read()

# Cuenta de mulmont: ventana contra bit a bit, con la
# llave real. Entrar/salir de Montgomery son 3 en ambos.
mulmont_bit = 3 + 2048 + bin(d).count("1")
mulmont_ventana = 3 + 14 + 511 * 4 + sum(
    1 for i in range(511) if (d >> (4 * i)) & 15)
print(f"mulmont con la llave real: ventana "
      f"{mulmont_ventana} contra bit a bit {mulmont_bit} "
      f"({mulmont_bit - mulmont_ventana} menos)")
assert mulmont_ventana < mulmont_bit


def paquete_esperado(compuesto, n_, d_):
    em = int.from_bytes(hace_firma.bloque_pkcs(compuesto),
                        "big")
    return (hace_firma.MAGIA
            + len(compuesto).to_bytes(8, "little")
            + compuesto + pow(em, d_, n_).to_bytes(256, "big")
            + n_.to_bytes(256, "big"))


def firma_en_void(compuesto, clave=clave_txt, centinela=None):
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


# Variantes nunca vistas: bordes SHA y compuesto grande,
# firma por ventana exacta byte a byte.
for tam in (1, 55, 56, 64, 65, 1000, 200000):
    compuesto = bytes((i * 37 + 11) % 251 for i in range(tam))
    codigo, salida, paquete = firma_en_void(compuesto)
    assert codigo == 0, (tam, salida)
    assert paquete == paquete_esperado(compuesto, n, d), tam
    assert hace_firma.verifica_python(paquete), tam
print("variantes exactas por ventana: compuestos de 1 a "
      "200000 B, bordes SHA incluidos, byte a byte")

# Dos llaves RSA nuevas nunca vistas: patrones de nibble
# de d distintos, firma exacta y eco/firma verifica.
compuesto = open(os.path.join(ECO, "resumen.signos"),
                 "rb").read()
for vuelta in range(2):
    while True:
        p_, q_ = hace_firma._primo(1024), hace_firma._primo(1024)
        if p_ != q_ and (p_ * q_).bit_length() == 2048:
            try:
                n2 = p_ * q_
                d2 = pow(65537, -1, (p_ - 1) * (q_ - 1))
                break
            except ValueError:
                pass
    clave2 = (f"# llave de prueba v39\nn={n2:0512x}\n"
              f"e=65537\nd={d2:0512x}\n").encode()
    codigo, salida, paquete = firma_en_void(compuesto, clave2)
    assert codigo == 0, salida
    assert paquete == paquete_esperado(compuesto, n2, d2)
    codigo_v, salida_v = verifica_con_firma(paquete)
    assert codigo_v == 0 and salida_v == [
        "1", str(len(compuesto))]
    print(f"llave RSA nueva {vuelta + 1}: firma por ventana "
          f"exacta y eco/firma verifica")

# Rechazos duros exit 9 sin tocar la salida centinela.
centinela = b"CENTINELA-V39"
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
codigo, salida, datos = firma_en_void(b"", clave_txt,
                                      centinela)
assert codigo == 9 and datos == centinela, (codigo, salida)
print(f"rechazos exactos exit 9 con salida intacta en "
      f"{len(casos_error) + 1} casos")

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
    ruta = f"/tmp/void-v39-{nombre}"
    escribe(ruta, (texto + "\n").encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    grafo = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert open(ruta, "rb").read() == grafo, nombre
print(f"sin llaves y huella alterada: exit 9, grafo intacto "
      f"en {len(casos)} casos")

# Bench honesto: firmar audita en void por ventana
# (proceso entero) contra firmar en Python en proceso.
compuesto = open(os.path.join(ECO, "audita.signos"),
                 "rb").read()
tiempos_void, tiempos_py = [], []
for _ in range(15):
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
print(f"bench firmar compuesto {len(compuesto)} B por "
      f"ventana: void {med_void:.1f} ms proceso entero "
      f"contra Python {med_py:.2f} ms en proceso "
      f"({med_py / med_void:.2f}x), mediana intercalada "
      f"de 15")

corre([sys.executable, os.path.join(ECO, "verifica_v38.py")], timeout=1800)
print("regresion verifica_v38 completa verde")
entradas, cuenta = hace_eco.escribe_todo()
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v39 ventana Montgomery de 4 bits al firmar: "
      "todo verde")
