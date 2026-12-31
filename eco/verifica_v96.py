#!/usr/bin/env python3
# void v96: aprobacion IAM firmada RSA en signos.
# eco/iam-csv-firmado sucede a iam-csv v93 (mismo
# CSV estricto, reglas, token de consistencia y
# recibo VOID-IAC) pero la aprobacion humana ya
# no es el token FNV decimal: en veto exit 7
# escribe la propuesta canonica VOID-AIP exacta
# en iam-csv-propuesta.bin con el recibo intacto,
# eco/aprueba-iam valida esa forma exacta y la
# firma SHA-256 RSA-2048 PKCS#1 v1.5 con la
# privada del aprobador leida de archivo
# confinado al cwd (nunca en grafo ni catalogo),
# y iam-csv-firmado solo ejecuta simulado si
# iam-csv-aprueba.bin trae la propuesta exacta
# recalculada + firma que calza con la publica
# fijada en el grafo (verificacion RSA entera en
# signos). Sin firma, firma de otra propuesta,
# otra llave o el token txt v93: veto, recibo
# intacto. x86 por cadena signos, ARM gen0/gen1
# byte a byte contra oraculo con copias
# prueba-termux, punto fijo x86/ARM, rechazos
# sin llaves y regresion v95 completa. Honesto:
# ejecucion simulada, nada real se revoca en un
# IdP; sin nonce/expiracion, replay de la misma
# propuesta exacta posible. Sin emojis.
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
import hace_iam_firmado as hfirm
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
assert por_nombre["eco/aprueba-iam"]["capacidades"] == \
    "archivo.leer,archivo.escribir,disco.leer," \
    "memoria-indexada"
assert por_nombre["eco/iam-csv-firmado"][
    "capacidades"] == \
    "archivo.leer,archivo.escribir,disco.leer," \
    "humano.aprueba,memoria-indexada"
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

n, e, d = hf.lee_llave()
clave_txt = open(hf.RUTA_PRIVADA, "rb").read()
progs = {}
for nombre, prog in (
        ("aprueba-iam", hf.construye_aprueba_iam()),
        ("iam-csv-firmado", hfirm.construye())):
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
with open("/tmp/sim_arm64_v96.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v96",
                "/tmp/sim_arm64_v96.c"], check=True)
SIM = "/tmp/sim_arm64_v96"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v96-{nombre}.grafo"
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


auto = open(os.path.join(EJ, "voidc-auto"), "rb").read()
for gen in (2, 3):
    elf = compila_auto(
        open(os.path.join(EJ, "voidc.signos"),
             encoding="utf-8").read(),
        f"/tmp/void-v96-fijo{gen}")
    assert elf == auto, gen
print(f"punto fijo x86: voidc-auto {len(auto)} B "
      f"sha256 {hashlib.sha256(auto).hexdigest()} "
      f"se recompila byte a byte (gen2 y gen3)")

elf_x86 = {}
for nombre in progs:
    cadena = f"/tmp/void-v96-{nombre}-cadena"
    with open(cadena, "w", encoding="utf-8") as f:
        f.write(progs[nombre][1])
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), cadena],
            capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, (nombre, herramienta,
                                   r.stdout)
    elf = open(cadena, "rb").read()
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
GEN1 = "/tmp/void-v96-gen1-arm64"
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
GEN2 = "/tmp/void-v96-gen2-arm64"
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
          f"e_machine=183, "
          f"sha256 {hashlib.sha256(elf).hexdigest()}, "
          f"gen0 == gen1 == oraculo byte a byte, "
          f"copia prueba-termux identica")
    print(f"comparacion ELF {nombre}: ARM {len(elf)} B "
          f"contra x86 {len(elf_x86[nombre])} B "
          f"({len(elf) / len(elf_x86[nombre]):.2f}x)")

FIRMADO = os.path.join(ECO, "iam-csv-firmado")
APRUEBA = os.path.join(ECO, "aprueba-iam")
FIRMADO_ARM = os.path.join(ECO, "iam-csv-firmado-arm64")
APRUEBA_ARM = os.path.join(ECO, "aprueba-iam-arm64")
CENTINELA = b"recibo-viejo-no-tocar"


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def corre_firmado(registros, aprobacion=None,
                  extra=None, arm=False, ruta=None):
    # Devuelve (codigo, salida, propuesta, recibo, ms).
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "usuarios.csv"),
                hc.empaqueta_csv(registros))
        escribe(os.path.join(td, "iam-csv-recibo.bin"),
                CENTINELA)
        if aprobacion is not None:
            escribe(os.path.join(
                td, "iam-csv-aprueba.bin"), aprobacion)
        for nombre, datos in (extra or {}).items():
            escribe(os.path.join(td, nombre), datos)
        cmd = ([SIM, ruta or FIRMADO_ARM, "usuarios.csv"]
               if arm else
               [ruta or FIRMADO,
                os.path.join(td, "usuarios.csv")])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td, timeout=600)
        ms = (time.perf_counter() - t0) * 1000
        def lee(nombre):
            ruta2 = os.path.join(td, nombre)
            return (open(ruta2, "rb").read()
                    if os.path.exists(ruta2) else None)
        return (r.returncode,
                [int(x) for x in r.stdout.split()],
                lee("iam-csv-propuesta.bin"),
                lee("iam-csv-recibo.bin"), ms)


def aprueba_en_void(propuesta, clave=clave_txt,
                    centinela=None, arm=False, ruta=None):
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "propuesta.bin"),
                propuesta)
        ruta_clave = os.path.join(td, "clave.txt")
        escribe(ruta_clave, clave)
        os.chmod(ruta_clave, 0o600)
        if centinela is not None:
            escribe(os.path.join(td, "aprobacion.bin"),
                    centinela)
        cfg = os.path.join(td, "aprueba.cfg")
        escribe(cfg, b"VOID-APRUEBA-IAM1\n"
                b"propuesta.bin\nclave.txt\n"
                b"aprobacion.bin\n")
        cmd = ([SIM, ruta or APRUEBA_ARM, "aprueba.cfg"]
               if arm else [ruta or APRUEBA, cfg])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td, timeout=600)
        ms = (time.perf_counter() - t0) * 1000
        salida = os.path.join(td, "aprobacion.bin")
        datos = (open(salida, "rb").read()
                 if os.path.exists(salida) else None)
        return r.returncode, r.stdout.split(), datos, ms


def fnv(datos):
    h = hf.FNV_BASE
    for byte in datos:
        h = ((h ^ byte) * hf.FNV_PRIMO) & (1 << 64) - 1
    return h


def rehace_token(propuesta):
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(0, len(propuesta), 8)]
    token_palabras = [int.from_bytes(b"IAM-PCSV",
                                     "little"),
                      1] + palabras[2:7] + palabras[8:]
    cuerpo = b"".join(x.to_bytes(8, "little")
                      for x in token_palabras)
    palabras[7] = fnv(cuerpo)
    return struct.pack(f"<{len(palabras)}Q", *palabras)


def pon_palabra(propuesta, indice, valor,
                token_ok=True):
    datos = bytearray(propuesta)
    struct.pack_into("<Q", datos, indice * 8, valor)
    datos = bytes(datos)
    if token_ok and indice != 7:
        datos = rehace_token(datos)
    return datos


# Caso a mano: los 7 motivos, flujo completo.
mano = [(1, "ana", 10, 1, 1, 0, 1),
        (2, "beto.admin", 90, 1, 3, 120, 2),
        (3, "cora-ops", 85, 1, 1, 95, 0),
        (4, "dario_9", 20, 1, 2, 200, 0),
        (5, "elena", 95, 1, 4, 0, 1),
        (6, "fabio", 88, 1, 2, 3, 7),
        (7, "gala", 10, 0, 1, 30, 3),
        (8, "hugo", 10, 0, 3, 30, 0),
        (9, "ines", 79, 1, 4, 89, 4)]
propuesta = hfirm.propuesta_de(mano)
assert hf.propuesta_iam_valida(propuesta)
codigo, salida, prop_archivo, recibo, _ = \
    corre_firmado(mano)
assert codigo == 7, (codigo, salida)
assert salida == hc.salida_esperada(mano, False)
assert prop_archivo == propuesta
assert recibo == CENTINELA
print(f"veto sin firma: exit 7, propuesta VOID-AIP "
      f"{len(propuesta)} B exacta en "
      f"iam-csv-propuesta.bin, recibo intacto, "
      f"salida igual a iam-csv v93 en veto")
codigo, salida_a, aprobacion, _ = aprueba_en_void(
    prop_archivo)
assert codigo == 0 and salida_a == [
    "1", str(len(propuesta)),
    str(len(propuesta) + 256)], salida_a
esperada = hf.firma_propuesta_iam(propuesta, n, d)
assert aprobacion == esperada
assert hf.verifica_aprobacion_iam(aprobacion, n)
codigo, salida, _, recibo, _ = corre_firmado(
    mano, aprobacion)
assert codigo == 0, (codigo, salida)
assert salida == hc.salida_esperada(mano, True)
assert recibo == hc.recibo_de(mano)
print(f"aprueba-iam firma la propuesta exacta: "
      f"{len(aprobacion)} B byte a byte contra "
      f"hashlib+pow, sha256 "
      f"{hashlib.sha256(aprobacion).hexdigest()}; "
      f"iam-csv-firmado verifica en signos y ejecuta "
      f"simulado, recibo VOID-IAC {len(recibo)} B "
      f"identico al de v93")

# OpenSSL verifica la firma de aprobacion en void.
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
        escribe(os.path.join(td, "propuesta.bin"),
                propuesta)
        escribe(os.path.join(td, "firma.bin"),
                aprobacion[len(propuesta):])
        r = subprocess.run(
            [openssl, "dgst", "-sha256", "-verify",
             os.path.join(td, "pub.der"), "-keyform",
             "DER", "-signature",
             os.path.join(td, "firma.bin"),
             os.path.join(td, "propuesta.bin")],
            capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and \
            "Verified OK" in r.stdout, (r.stdout, r.stderr)
    print("OpenSSL verifica la aprobacion hecha en "
          "void: Verified OK")

# Otra llave: firma bien, la publica fijada no.
while True:
    p2, q2 = hf._primo(1024), hf._primo(1024)
    n2 = p2 * q2
    if n2.bit_length() == 2048 and n2 != n:
        d2 = pow(e, -1, (p2 - 1) * (q2 - 1))
        break
clave_otra = (f"# otra llave de prueba\n"
              f"n={n2:0512x}\ne={e}\nd={d2:0512x}\n"
              ).encode()
codigo, _, aprobacion_otra, _ = aprueba_en_void(
    propuesta, clave=clave_otra)
assert codigo == 0
assert aprobacion_otra == hf.firma_propuesta_iam(
    propuesta, n2, d2)
assert hf.verifica_aprobacion_iam(aprobacion_otra, n2)
assert not hf.verifica_aprobacion_iam(aprobacion_otra, n)

# Firma de otra propuesta: otro CSV firmado exacto.
otros = [(1, "ana", 90, 1, 4, 100, 9),
         (2, "bob", 10, 1, 1, 0, 0)]
aprobacion_otros = hf.firma_propuesta_iam(
    hfirm.propuesta_de(otros), n, d)
token_mano = hc.analiza(mano)["token"]
vetos = {
    "token-txt-v93": (None, {
        "iam-csv-aprueba.txt":
            f"{token_mano}\n".encode()}),
    "token-en-bin": (f"{token_mano}\n".encode(), None),
    "basura-largo-exacto": (
        bytes(len(aprobacion)), None),
    "truncada": (aprobacion[:-1], None),
    "sobrante": (aprobacion + b"\0", None),
    "solo-propuesta": (propuesta, None),
    "firma-alterada": (
        aprobacion[:-1] +
        bytes([aprobacion[-1] ^ 1]), None),
    "propuesta-alterada": (
        bytes([aprobacion[0] ^ 1]) + aprobacion[1:],
        None),
    "firma-otra-propuesta": (aprobacion_otros, None),
    "otra-llave": (aprobacion_otra, None),
}
for nombre, (datos, extra) in vetos.items():
    codigo, salida, prop_archivo, recibo, _ = \
        corre_firmado(mano, datos, extra)
    assert codigo == 7, (nombre, codigo, salida)
    assert salida == hc.salida_esperada(mano, False), \
        nombre
    assert prop_archivo == propuesta, nombre
    assert recibo == CENTINELA, nombre
# Nombre o numero cambiado: la aprobacion vieja veta
# y la propuesta escrita es la nueva exacta.
for nombre, cambiados in (
        ("nombre-cambiado",
         mano[:1] + [(2, "beto.admin2", 90, 1, 3,
                      120, 2)] + mano[2:]),
        ("numero-cambiado",
         mano[:1] + [(2, "beto.admin", 90, 1, 3,
                      10, 2)] + mano[2:])):
    codigo, salida, prop_archivo, recibo, _ = \
        corre_firmado(cambiados, aprobacion)
    assert codigo == 7, (nombre, codigo)
    assert salida == hc.salida_esperada(cambiados,
                                        False), nombre
    assert prop_archivo == hfirm.propuesta_de(
        cambiados), nombre
    assert prop_archivo != propuesta, nombre
    assert recibo == CENTINELA, nombre
print(f"vetos iam-csv-firmado: {len(vetos) + 2} casos "
      f"exit 7 con recibo intacto (sin firma/token "
      f"v93/basura/truncada/sobrante/firma alterada/"
      f"propuesta alterada/firma de otra propuesta/"
      f"otra llave/nombre o numero cambiado)")

# Vacia y sin propuestas: firma y ejecuta exacto.
for nombre, registros in (
        ("vacia", []),
        ("sin-propuestas",
         [(1, "ana", 10, 1, 1, 0, 1),
          (2, "bob", 0, 0, 0, 999, 0)])):
    prop = hfirm.propuesta_de(registros)
    assert len(prop) == 64
    assert hf.propuesta_iam_valida(prop)
    codigo, salida, prop_archivo, recibo, _ = \
        corre_firmado(registros)
    assert codigo == 7 and prop_archivo == prop
    assert recibo == CENTINELA
    codigo, _, aprob, _ = aprueba_en_void(prop)
    assert codigo == 0
    assert aprob == hf.firma_propuesta_iam(prop, n, d)
    codigo, salida, _, recibo, _ = corre_firmado(
        registros, aprob)
    assert codigo == 0
    assert salida == hc.salida_esperada(registros, True)
    assert recibo == hc.recibo_de(registros)
    print(f"propuesta {nombre}: 64 B firmada y "
          f"ejecutada exacta, recibo {len(recibo)} B")

# Aleatorio determinista 1000 usuarios.
regs = []
for i in range(1000):
    regs.append((i + 1, f"user{i}", (i * 37) % 101,
                 i % 2, i % 5, (i * 53) % 400,
                 (i * 7) % 11))
prop = hfirm.propuesta_de(regs)
codigo, salida, prop_archivo, recibo, _ = \
    corre_firmado(regs)
assert codigo == 7 and prop_archivo == prop
assert salida == hc.salida_esperada(regs, False)
aprob = hf.firma_propuesta_iam(prop, n, d)
codigo, salida, _, recibo, _ = corre_firmado(regs, aprob)
assert codigo == 0
assert salida == hc.salida_esperada(regs, True)
assert recibo == hc.recibo_de(regs)
print(f"aleatorio 1000 usuarios: "
      f"{len(hc.analiza(regs)['propuestas'])} "
      f"propuestas, propuesta {len(prop)} B, veto y "
      f"aprobado exactos contra oraculo")

# aprueba-iam rechaza propuesta torcida sin tocar
# la salida previa (token rehecho donde aplica pa'
# que cace la forma, no solo el token).
malas = {
    "magia": b"VOID-AIQ" + propuesta[8:],
    "version": pon_palabra(propuesta, 1, 2),
    "n-max": pon_palabra(propuesta, 2,
                         hf.MAX_PROP_IAM + 1),
    "propuestas-max": pon_palabra(
        propuesta, 3, hf.MAX_PROP_IAM + 1),
    "propuestas-mayor-n": pon_palabra(propuesta, 2, 3),
    "truncada": propuesta[:-8],
    "sobrante": propuesta + b"\0" * 8,
    "acc-suma": pon_palabra(propuesta, 4, 99),
    "acc-conteo": rehace_token(
        pon_palabra(
            pon_palabra(propuesta, 4,
                        hc.analiza(mano)["acc"][0] + 1,
                        token_ok=False),
            5, hc.analiza(mano)["acc"][1] - 1,
            token_ok=False)),
    "id-desorden": pon_palabra(propuesta, 12, 2),
    "id-cero": pon_palabra(propuesta, 8, 0),
    "accion-0": pon_palabra(propuesta, 9, 0),
    "accion-4": pon_palabra(propuesta, 9, 4),
    "motivo-0": pon_palabra(propuesta, 10, 0),
    "motivo-8": pon_palabra(propuesta, 10, 8),
    "token-malo": pon_palabra(propuesta, 7, 12345),
    "recibo-void-iac": hc.recibo_de(mano),
    "vacia": b"",
}
for nombre, mala in malas.items():
    assert not hf.propuesta_iam_valida(mala), nombre
    codigo, salida, datos, _ = aprueba_en_void(
        mala, centinela=CENTINELA)
    assert codigo == 9, (nombre, codigo, salida)
    assert datos == CENTINELA, nombre
print(f"aprueba-iam rechaza {len(malas)} propuestas "
      f"torcidas exit 9 sin tocar salida previa "
      f"(magia/version/n/propuestas/largo/conteos/"
      f"ids/accion/motivo/token/recibo)")

# Maximo: propuesta de 100000 firmada en void y
# CSV de 100000 filas aprobado con firma oraculo.
palabras = [hfirm.MAGIA_PROPUESTA, 1, 100000, 100000]
acc_max = [0, 0, 0]
registros_max = []
for i in range(100000):
    accion = 1 + i % 3
    acc_max[accion - 1] += 1
    registros_max.append(
        [i + 1, accion, 1 + i % 7,
         fnv(f"user{i}".encode())])
palabras += acc_max + [0]
for reg in registros_max:
    palabras += reg
prop_max = rehace_token(
    struct.pack(f"<{len(palabras)}Q", *palabras))
assert len(prop_max) == hf.MAX_PROPUESTA_IAM
assert hf.propuesta_iam_valida(prop_max)
codigo, salida_a, aprob_max, ms_max = aprueba_en_void(
    prop_max)
assert codigo == 0 and salida_a == [
    "1", str(len(prop_max)), str(len(prop_max) + 256)]
assert aprob_max == hf.firma_propuesta_iam(prop_max,
                                           n, d)
print(f"propuesta maxima {len(prop_max)} B firmada "
      f"en void exacta ({ms_max:.1f} ms proceso "
      f"entero)")

regs_max = [(i + 1, f"user{i}", 90, 1, 4, 100, 9)
            for i in range(100000)]
prop_csv_max = hfirm.propuesta_de(regs_max)
aprob_csv_max = hf.firma_propuesta_iam(prop_csv_max,
                                       n, d)
codigo, salida, prop_archivo, recibo, ms_veto = \
    corre_firmado(regs_max)
assert codigo == 7 and prop_archivo == prop_csv_max
assert recibo == CENTINELA
assert salida == hc.salida_esperada(regs_max, False)
codigo, salida, _, recibo, ms_ok = corre_firmado(
    regs_max, aprob_csv_max)
assert codigo == 0
assert salida == hc.salida_esperada(regs_max, True)
assert recibo == hc.recibo_de(regs_max)
print(f"CSV maximo 100000 filas/propuestas: veto "
      f"{ms_veto:.1f} ms y aprobado con verificacion "
      f"RSA {ms_ok:.1f} ms proceso entero x86, "
      f"propuesta {len(prop_csv_max)} B y recibo "
      f"{len(recibo)} B exactos")

# ARM simulado: flujo completo y copia Termux.
for ruta_f, ruta_a in (
        (None, None),
        (os.path.join(TERMUX, "iam-csv-firmado-arm64"),
         os.path.join(TERMUX, "aprueba-iam-arm64"))):
    codigo, salida, prop_archivo, recibo, _ = \
        corre_firmado(mano, arm=True, ruta=ruta_f)
    assert codigo == 7 and prop_archivo == propuesta
    assert recibo == CENTINELA
    assert salida == hc.salida_esperada(mano, False)
    codigo, _, aprob_arm, _ = aprueba_en_void(
        propuesta, arm=True, ruta=ruta_a)
    assert codigo == 0 and aprob_arm == esperada
    codigo, salida, _, recibo, _ = corre_firmado(
        mano, aprob_arm, arm=True, ruta=ruta_f)
    assert codigo == 0 and recibo == hc.recibo_de(mano)
    assert salida == hc.salida_esperada(mano, True)
codigo, salida, _, recibo, _ = corre_firmado(
    mano, aprobacion_otra, arm=True)
assert codigo == 7 and recibo == CENTINELA
codigo, _, datos, _ = aprueba_en_void(
    malas["token-malo"], centinela=CENTINELA, arm=True)
assert codigo == 9 and datos == CENTINELA
print("ARM simulado: veto/propuesta, aprueba-iam "
      "firma byte a byte, ejecuta exacto, copia "
      "prueba-termux igual, otra llave veta y "
      "propuesta torcida rechazada")

# Rechazos de compilacion sin llaves, x86 y ARM.
def grafo_de(prog):
    return voidc.encode(voidc.con_huella(prog.nodes))


def sin_llave(prog, *fuera):
    nodos = [x for x in prog.nodes
             if x[0] not in {O[f] for f in fuera}]
    return voidc.encode(voidc.con_huella(nodos))


casos_malos = {}
for nombre in progs:
    for fuera in ("LLAVE_DISCO_LEER",
                  "LLAVE_ARCHIVO_LEER",
                  "LLAVE_ARCHIVO_ESCRIBIR"):
        casos_malos[f"{nombre}-sin-{fuera}"] = \
            sin_llave(progs[nombre][0], fuera)
    casos_malos[f"{nombre}-sin-llaves"] = sin_llave(
        progs[nombre][0], "LLAVE_DISCO_LEER",
        "LLAVE_ARCHIVO_LEER", "LLAVE_ARCHIVO_ESCRIBIR")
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
    ruta = "/tmp/void-v96-rechazo"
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

# Bench honesto: firmar propuesta a mano, veto y
# aprobado a mano, Python firmar+verificar.
tiempos_a, tiempos_veto, tiempos_ok, tiempos_py = \
    [], [], [], []
for _ in range(7):
    codigo, _, datos, ms = aprueba_en_void(propuesta)
    assert codigo == 0 and datos == esperada
    tiempos_a.append(ms)
    codigo, _, _, _, ms = corre_firmado(mano)
    assert codigo == 7
    tiempos_veto.append(ms)
    codigo, _, _, _, ms = corre_firmado(mano, aprobacion)
    assert codigo == 0
    tiempos_ok.append(ms)
    t0 = time.perf_counter()
    assert hf.firma_propuesta_iam(propuesta, n, d) == \
        esperada
    assert hf.verifica_aprobacion_iam(esperada, n)
    tiempos_py.append((time.perf_counter() - t0) * 1000)
print(f"bench propuesta {len(propuesta)} B: "
      f"aprueba-iam void x86 proceso entero mediana "
      f"{statistics.median(tiempos_a):.1f} ms, "
      f"iam-csv-firmado veto mediana "
      f"{statistics.median(tiempos_veto):.1f} ms, "
      f"aprobado con verificacion RSA mediana "
      f"{statistics.median(tiempos_ok):.1f} ms, "
      f"Python hashlib+pow firmar+verificar en "
      f"proceso mediana "
      f"{statistics.median(tiempos_py):.1f} ms")

r = subprocess.run(
    [sys.executable, os.path.join(ECO,
                                  "verifica_v95.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v95 completa verde "
      "(encadena v94..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v96 OK")
