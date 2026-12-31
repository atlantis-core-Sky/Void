#!/usr/bin/env python3
# void v94: recibo IAM firmado RSA-2048 en signos.
# eco/firma-iam valida la forma VOID-IAC exacta del
# recibo iam-csv v93 (version, propuestas<=100000,
# largo 40+40*p, ids crecientes, accion 1..3,
# motivo 1..7, simulado=1, FNV de forma) y firma
# SHA-256 PKCS#1 v1.5 con la clave privada leida de
# archivo confinado al cwd (nunca en grafo ni
# catalogo); salida recibo + firma 256 B.
# eco/verifica-iam fija la clave publica en el
# grafo y rechaza recibo alterado aun con FNV
# rehecho, firma alterada, otra llave y truncado.
# Recibo real de iam-csv aprobado, vacio y maximo
# de 100000 propuestas, byte a byte contra
# hashlib+pow y OpenSSL, x86 por cadena signos y
# ARM gen0/gen1 contra oraculo con copias
# prueba-termux, punto fijo x86/ARM, rechazos sin
# llaves y regresion v93 completa. La firma prueba
# quien firmo ese recibo exacto; no revoca nada
# real ni identifica a quien aprobo el token.
# Sin emojis.
import ast, hashlib, os, shutil, statistics, struct
import subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_firma as hf
import hace_iam_csv as hc
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
assert por_nombre["eco/firma-iam"]["capacidades"] == \
    "archivo.leer,archivo.escribir,disco.leer," \
    "memoria-indexada"
assert por_nombre["eco/verifica-iam"]["capacidades"] == \
    "disco.leer,memoria-indexada"
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

n, e, d = hf.lee_llave()
clave_txt = open(hf.RUTA_PRIVADA, "rb").read()
progs = {}
for nombre, prog in (
        ("firma-iam", hf.construye_firmante_iam()),
        ("verifica-iam", hf.construye_verifica_iam())):
    texto = open(os.path.join(ECO, nombre + ".signos"),
                 encoding="utf-8").read()
    assert texto == prog.signos() + "\n", nombre
    nodos = voidc.de_signos(texto)
    voidc.check_general(nodos)
    progs[nombre] = (prog, texto, voidc.encode(nodos))
    print(f"eco/{nombre}: {len(nodos)} nodos, "
          f"{len(texto.encode())} B signos, grafo "
          f"{len(progs[nombre][2])} B")
catalogo = open(os.path.join(ECO, "catalogo.eco"),
                encoding="utf-8").read()
for texto in [progs[k][1] for k in progs] + [catalogo]:
    assert f"{d:0512x}" not in texto
    assert "clave-privada" not in texto
print("clave privada fuera de signos y catalogo")

# Simulador AArch64 de verifica_v75.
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
with open("/tmp/sim_arm64_v94.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v94",
                "/tmp/sim_arm64_v94.c"], check=True)
SIM = "/tmp/sim_arm64_v94"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v94-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def compila_auto(signos_texto, destino):
    grafo = voidc.encode(voidc.de_signos(signos_texto))
    ruta = destino + ".grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, (r.returncode, r.stdout)
    elf = open(ruta, "rb").read()
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    return elf


elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v94-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")

elf_x86 = {}
for nombre in progs:
    cadena = f"/tmp/void-v94-{nombre}-cadena"
    with open(cadena, "w", encoding="utf-8") as f:
        f.write(progs[nombre][1])
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), cadena],
            capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, (nombre, herramienta,
                                   r.stdout)
    elf = open(cadena, "rb").read()
    os.chmod(cadena, 0o755)
    destino = os.path.join(ECO, nombre)
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    assert struct.unpack_from("<H", elf, 18)[0] == 62
    elf_x86[nombre] = elf
    print(f"eco/{nombre} x86: ELF {len(elf)} B, "
          f"sha256 {hashlib.sha256(elf).hexdigest()}, "
          f"cadena signos->grafo->voidc-auto ok")

datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v94-gen1-arm64"
with open(GEN1, "wb") as f:
    f.write(gen1)
os.chmod(GEN1, 0o755)
for destino in (os.path.join(ECO, "voidc-arm"),
                os.path.join(TERMUX, "voidc-arm")):
    with open(destino, "wb") as f:
        f.write(gen1)
    os.chmod(destino, 0o755)
r, gen2 = compila_con(GEN1, grafo_propio, "gen2")
assert r.returncode == 0 and gen2 == gen1
GEN2 = "/tmp/void-v94-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: {len(gen1)} B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()}")


def compila_arm(grafo, nombre):
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 0 and r0.stdout == oraculo, \
        (nombre, r0.returncode, r0.stderr)
    r1, elf1 = compila_con(GEN1, grafo, nombre)
    assert r1.returncode == 0 and r1.stdout == b"", \
        (nombre, r1.returncode, r1.stderr)
    assert elf1 == oraculo, nombre
    assert struct.unpack_from("<H", oraculo, 18)[0] == 183
    return oraculo


elf_arm = {}
for nombre in progs:
    elf = compila_arm(progs[nombre][2], nombre + "-arm64")
    elf_arm[nombre] = elf
    for destino in (os.path.join(ECO, nombre + "-arm64"),
                    os.path.join(TERMUX,
                                 nombre + "-arm64")):
        with open(destino, "wb") as f:
            f.write(elf)
        os.chmod(destino, 0o755)
    print(f"eco/{nombre}-arm64: ELF {len(elf)} B "
          f"e_machine=183, sha256 "
          f"{hashlib.sha256(elf).hexdigest()}, gen0 == "
          f"gen1 == oraculo byte a byte, copia "
          f"prueba-termux identica")
    print(f"comparacion ELF {nombre}: ARM {len(elf)} B "
          f"contra x86 {len(elf_x86[nombre])} B "
          f"({len(elf) / len(elf_x86[nombre]):.2f}x)")

FIRMANTE = os.path.join(ECO, "firma-iam")
VERIFICADOR = os.path.join(ECO, "verifica-iam")
FIRMANTE_ARM = os.path.join(ECO, "firma-iam-arm64")
VERIFICADOR_ARM = os.path.join(ECO, "verifica-iam-arm64")


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def firma_en_void(recibo, clave=clave_txt, centinela=None,
                  arm=False, ruta=None):
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "recibo.bin"), recibo)
        ruta_clave = os.path.join(td, "clave.txt")
        escribe(ruta_clave, clave)
        os.chmod(ruta_clave, 0o600)
        if centinela is not None:
            escribe(os.path.join(td, "recibo.firmado"),
                    centinela)
        cfg = os.path.join(td, "firma.cfg")
        escribe(cfg, b"VOID-FIRMA-IAM1\nrecibo.bin\n"
                b"clave.txt\nrecibo.firmado\n")
        cmd = ([SIM, ruta or FIRMANTE_ARM, "firma.cfg"]
               if arm else [ruta or FIRMANTE, cfg])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td, timeout=600)
        ms = (time.perf_counter() - t0) * 1000
        salida = os.path.join(td, "recibo.firmado")
        datos = (open(salida, "rb").read()
                 if os.path.exists(salida) else None)
        return r.returncode, r.stdout.split(), datos, ms


def verifica_en_void(datos, arm=False, ruta=None):
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "recibo.firmado"), datos)
        cmd = ([SIM, ruta or VERIFICADOR_ARM,
                "recibo.firmado"] if arm else
               [ruta or VERIFICADOR,
                os.path.join(td, "recibo.firmado")])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td, timeout=600)
        ms = (time.perf_counter() - t0) * 1000
        return r.returncode, r.stdout.split(), ms


def fnv(datos):
    h = hf.FNV_BASE
    for byte in datos:
        h = ((h ^ byte) * hf.FNV_PRIMO) & (1 << 64) - 1
    return h


def rehace_fnv(recibo):
    return recibo[:-8] + struct.pack("<Q",
                                     fnv(recibo[:-8]))


def pon_palabra(recibo, indice, valor, fnv_ok=True):
    datos = bytearray(recibo)
    struct.pack_into("<Q", datos, indice * 8, valor)
    datos = bytes(datos)
    return rehace_fnv(datos) if fnv_ok else datos


# Recibo REAL: iam-csv x86 aprobado con token exacto.
mano = [(1, "ana", 10, 1, 1, 0, 1),
        (2, "beto.admin", 90, 1, 3, 120, 2),
        (3, "cora-ops", 85, 1, 1, 95, 0),
        (4, "dario_9", 20, 1, 2, 200, 0),
        (5, "elena", 95, 1, 4, 0, 1),
        (6, "fabio", 88, 1, 2, 3, 7),
        (7, "gala", 10, 0, 1, 30, 3),
        (8, "hugo", 10, 0, 3, 30, 0),
        (9, "ines", 79, 1, 4, 89, 4)]
token = hc.analiza(mano)["token"]
with tempfile.TemporaryDirectory() as td:
    escribe(os.path.join(td, "usuarios.csv"),
            hc.empaqueta_csv(mano))
    escribe(os.path.join(td, "iam-csv-aprueba.txt"),
            f"{token}\n".encode())
    r = subprocess.run(
        [os.path.join(ECO, "iam-csv"), "usuarios.csv"],
        capture_output=True, text=True, cwd=td,
        timeout=300)
    assert r.returncode == 0, r.stdout
    assert [int(x) for x in r.stdout.split()] == \
        hc.salida_esperada(mano, True)
    recibo_real = open(os.path.join(
        td, "iam-csv-recibo.bin"), "rb").read()
assert recibo_real == hc.recibo_de(mano)
assert hf.recibo_iam_valido(recibo_real)
codigo, salida, firmado, _ = firma_en_void(recibo_real)
assert codigo == 0 and salida == [
    "1", str(len(recibo_real)),
    str(len(recibo_real) + 256)], salida
esperado = hf.firma_recibo_iam(recibo_real, n, d)
assert firmado == esperado
assert hf.verifica_recibo_iam(firmado, n)
codigo_v, salida_v, _ = verifica_en_void(firmado)
assert codigo_v == 0 and salida_v == [
    "1", str(len(recibo_real))]
print(f"recibo real iam-csv firmado en void: "
      f"{len(recibo_real)} B + firma 256 B = "
      f"{len(firmado)} B byte a byte contra "
      f"hashlib+pow, sha256 "
      f"{hashlib.sha256(firmado).hexdigest()}, "
      f"verifica-iam 1 {len(recibo_real)} exit 0")

# OpenSSL verifica la firma hecha en void.
openssl = shutil.which("openssl")
if openssl:
    def der_len(x):
        if x < 128:
            return bytes([x])
        b = x.to_bytes((x.bit_length() + 7) // 8, "big")
        return bytes([128 | len(b)]) + b

    def der(tag, cuerpo):
        return bytes([tag]) + der_len(len(cuerpo)) + cuerpo

    def der_int(x):
        b = x.to_bytes((x.bit_length() + 7) // 8 or 1,
                       "big")
        if b[0] & 128:
            b = b"\0" + b
        return der(2, b)

    rsa_pub = der(0x30, der_int(n) + der_int(e))
    spki = der(0x30, der(0x30, bytes.fromhex(
        "06092a864886f70d0101010500"))
        + der(3, b"\0" + rsa_pub))
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "pub.der"), spki)
        escribe(os.path.join(td, "recibo.bin"),
                recibo_real)
        escribe(os.path.join(td, "firma.bin"),
                firmado[len(recibo_real):])
        r = subprocess.run(
            [openssl, "dgst", "-sha256", "-verify",
             os.path.join(td, "pub.der"), "-keyform",
             "DER", "-signature",
             os.path.join(td, "firma.bin"),
             os.path.join(td, "recibo.bin")],
            capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and \
            "Verified OK" in r.stdout, (r.stdout, r.stderr)
    print("OpenSSL verifica la firma IAM hecha en "
          "void: Verified OK")

# Vacio (0 propuestas, 40 B) y maximo (100000).
for nombre, recibo in (
        ("vacio", hc.recibo_de([])),
        ("maximo", None)):
    if recibo is None:
        palabras = [hc.MAGIA_RECIBO, 1, hf.MAX_PROP_IAM,
                    token]
        for i in range(hf.MAX_PROP_IAM):
            palabras += [i + 1, 1 + i % 3, 1 + i % 7,
                         fnv(f"user{i}".encode()), 1]
        cuerpo = struct.pack(f"<{len(palabras)}Q",
                             *palabras)
        recibo = cuerpo + struct.pack("<Q", fnv(cuerpo))
    assert hf.recibo_iam_valido(recibo), nombre
    codigo, salida, firmado_x, ms = firma_en_void(recibo)
    assert codigo == 0 and salida == [
        "1", str(len(recibo)),
        str(len(recibo) + 256)], (nombre, salida)
    assert firmado_x == hf.firma_recibo_iam(recibo, n, d)
    codigo_v, salida_v, _ = verifica_en_void(firmado_x)
    assert codigo_v == 0 and salida_v == [
        "1", str(len(recibo))], nombre
    print(f"recibo {nombre}: {len(recibo)} B firmado "
          f"y verificado exacto en void x86 "
          f"({ms:.1f} ms proceso entero)")

# Firmante rechaza forma mala sin tocar la salida.
centinela = b"firmado-viejo-no-tocar"
malos_firma = {
    "magia": b"VOID-IACX" + recibo_real[8:],
    "version": pon_palabra(recibo_real, 1, 2),
    "propuestas+1": pon_palabra(recibo_real, 2, 8),
    "propuestas-max": pon_palabra(
        recibo_real, 2, hf.MAX_PROP_IAM + 1),
    "truncado": recibo_real[:-8],
    "sobrante": recibo_real + b"\0" * 8,
    "id-desorden": pon_palabra(recibo_real, 9, 2),
    "id-cero": pon_palabra(recibo_real, 4, 0),
    "accion-0": pon_palabra(recibo_real, 5, 0),
    "accion-4": pon_palabra(recibo_real, 5, 4),
    "motivo-0": pon_palabra(recibo_real, 6, 0),
    "motivo-8": pon_palabra(recibo_real, 6, 8),
    "simulado-0": pon_palabra(recibo_real, 8, 0),
    "fnv-malo": pon_palabra(recibo_real, 7, 12345,
                            fnv_ok=False),
    "externa-64": bytes(64),
    "vacio": b"",
}
for nombre, malo in malos_firma.items():
    assert not hf.recibo_iam_valido(malo), nombre
    codigo, salida, datos, _ = firma_en_void(
        malo, centinela=centinela)
    assert codigo == 9, (nombre, codigo, salida)
    assert datos == centinela, nombre
print(f"firmante rechaza {len(malos_firma)} formas "
      f"malas exit 9 sin tocar salida previa "
      f"(magia/version/propuestas/largo/ids/"
      f"accion/motivo/simulado/FNV)")

# Verificador rechaza alterados y otra llave.
alterado = pon_palabra(recibo_real, 7, 12345)
assert hf.recibo_iam_valido(alterado)
malos_verifica = {
    "recibo-alterado-fnv-rehecho":
        alterado + firmado[len(recibo_real):],
    "firma-alterada": firmado[:-1] +
        bytes([firmado[-1] ^ 1]),
    "truncado": firmado[:-1],
    "sobrante": firmado + b"\0",
    "solo-recibo": recibo_real,
}
# Otra llave firma bien, pero la publica fijada no.
while True:
    p2, q2 = hf._primo(1024), hf._primo(1024)
    n2 = p2 * q2
    if n2.bit_length() == 2048 and n2 != n:
        d2 = pow(e, -1, (p2 - 1) * (q2 - 1))
        break
malos_verifica["otra-llave"] = hf.firma_recibo_iam(
    recibo_real, n2, d2)
assert hf.verifica_recibo_iam(
    malos_verifica["otra-llave"], n2)
for nombre, malo in malos_verifica.items():
    assert not hf.verifica_recibo_iam(malo, n), nombre
    codigo_v, salida_v, _ = verifica_en_void(malo)
    assert codigo_v == 1 and salida_v[0] == "0", \
        (nombre, codigo_v, salida_v)
print(f"verificador rechaza {len(malos_verifica)} "
      f"casos exit 1 (recibo alterado con FNV "
      f"rehecho lo caza la firma, firma alterada, "
      f"truncado, sobrante, otra llave)")

# ARM simulado: firma y verifica el recibo real,
# tambien con la copia de prueba-termux.
for ruta_f, ruta_v in (
        (None, None),
        (os.path.join(TERMUX, "firma-iam-arm64"),
         os.path.join(TERMUX, "verifica-iam-arm64"))):
    codigo, salida, firmado_arm, _ = firma_en_void(
        recibo_real, arm=True, ruta=ruta_f)
    assert codigo == 0 and firmado_arm == esperado, \
        (codigo, salida)
    codigo_v, salida_v, _ = verifica_en_void(
        firmado_arm, arm=True, ruta=ruta_v)
    assert codigo_v == 0 and salida_v == [
        "1", str(len(recibo_real))]
codigo, salida, datos, _ = firma_en_void(
    malos_firma["accion-4"], centinela=centinela,
    arm=True)
assert codigo == 9 and datos == centinela
codigo_v, salida_v, _ = verifica_en_void(
    malos_verifica["recibo-alterado-fnv-rehecho"],
    arm=True)
assert codigo_v == 1 and salida_v[0] == "0"
print("ARM simulado: firma/verifica recibo real "
      "byte a byte, copia prueba-termux igual, "
      "forma mala y alterado rechazados")

# Rechazos de compilacion sin llaves, x86 y ARM.
def grafo_de(prog):
    return voidc.encode(voidc.con_huella(prog.nodes))


def sin_llave(prog, *fuera):
    nodos = [x for x in prog.nodes
             if x[0] not in {O[f] for f in fuera}]
    return voidc.encode(voidc.con_huella(nodos))


casos_malos = {}
for fuera in ("LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
              "LLAVE_ARCHIVO_ESCRIBIR"):
    casos_malos[f"firma-sin-{fuera}"] = sin_llave(
        progs["firma-iam"][0], fuera)
casos_malos["firma-sin-llaves"] = sin_llave(
    progs["firma-iam"][0], "LLAVE_DISCO_LEER",
    "LLAVE_ARCHIVO_LEER", "LLAVE_ARCHIVO_ESCRIBIR")
casos_malos["verifica-sin-disco"] = sin_llave(
    progs["verifica-iam"][0], "LLAVE_DISCO_LEER")
for nombre in progs:
    nodos = voidc.de_signos(progs[nombre][1])
    casos_malos[f"{nombre}-sin-disco-decl"] = \
        voidc.encode(voidc.con_huella(
            [x for x in nodos if x[0] != O["HUELLA"]]
            + [(O["SIN_DISCO"], 0, 0)]))
    grafo = progs[nombre][2]
    casos_malos[f"{nombre}-huella"] = grafo[:-2] + \
        bytes([grafo[-2] ^ 1]) + grafo[-1:]
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    ruta = "/tmp/void-v94-rechazo"
    escribe(ruta, malo)
    r = subprocess.run(
        [os.path.join(EJ, "voidc-auto"), ruta],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == malo, nombre
    r0 = compila_gen0(malo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode, len(r0.stdout))
    r1, final = compila_con(GEN1, malo, f"malo-{nombre}")
    assert r1.returncode == 9 and final == malo, nombre
print(f"rechazos compilacion x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos sin llaves/SIN_DISCO/"
      f"huella, exit 9, intacto")

# Bench honesto firmar/verificar recibo real.
tiempos_f, tiempos_v, tiempos_py = [], [], []
for _ in range(7):
    codigo, salida, datos, ms = firma_en_void(recibo_real)
    assert codigo == 0 and datos == esperado
    tiempos_f.append(ms)
    codigo_v, salida_v, ms = verifica_en_void(firmado)
    assert codigo_v == 0
    tiempos_v.append(ms)
    t0 = time.perf_counter()
    assert hf.firma_recibo_iam(recibo_real, n, d) == \
        esperado
    assert hf.verifica_recibo_iam(firmado, n)
    tiempos_py.append((time.perf_counter() - t0) * 1000)
print(f"bench recibo {len(recibo_real)} B: firmar "
      f"void x86 proceso entero mediana "
      f"{statistics.median(tiempos_f):.1f} ms, "
      f"verificar mediana "
      f"{statistics.median(tiempos_v):.1f} ms, "
      f"Python hashlib+pow firmar+verificar en "
      f"proceso mediana "
      f"{statistics.median(tiempos_py):.1f} ms")

r = subprocess.run(
    [sys.executable, os.path.join(ECO,
                                  "verifica_v93.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v93 completa verde "
      "(encadena v92..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v94 OK")
