#!/usr/bin/env python3
# void v112: aprobacion GPU firmada RSA-2048/
# SHA-256 en signos sin op nuevo. eco/aprueba-gpu
# valida la propuesta VOID-GL1 exacta de 72 B y
# la firma con la privada del aprobador del cwd;
# eco/gpu-lanza-firmado recalcula la propuesta
# desde la spec VOID-GPU, exige gpu-aprueba.bin
# = propuesta + firma 256 B byte a byte y
# verifica la firma en signos contra la publica
# fijada antes de escribir kernel.lanza. Sin
# firma, firma de otra spec, otra llave, token
# txt de v111 o basura: veto exit 7, kernel.lanza
# intacto y propuesta en gpu-propuesta.bin.
# Verifica catalogo/cuenta y regresion v111 de
# catalogo (115 programas y 8632840 B de v111
# mas aprueba-gpu y gpu-lanza-firmado, viejos
# gpu-lanza/aprueba-iam/iam-csv-firmado nodo a
# nodo intactos), flujo veto->firma->aprobado
# contra oraculo byte a byte, OpenSSL, otra
# llave, vetos, errores de spec y de propuesta,
# ARM gen0/gen1 byte a byte con copias
# prueba-termux, punto fijo x86/ARM, rechazos
# sin llaves de efecto y bench. Honesto: no hay
# GPU ni driver, nada se lanza de verdad; sin
# nonce ni expiracion la misma aprobacion
# relanza la misma spec. La regresion v111 aqui
# es de catalogo/cuenta y viejos intactos, no la
# suite v111 completa encadenada. Sin emojis.
import ast, hashlib, os, random, shutil, statistics
import struct, subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_firma as hf
import hace_gpu as hg, hace_gpu_lanza as gl
import hace_gpu_firmado as gf
import hace_iam_firmado as hi
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS
U64 = 1 << 64
n_pub, e_pub, d_priv = hf.lee_llave()

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 117, len(entradas)
assert cuenta["bytes_signos"] == 8693136, cuenta
assert cuenta["programas_signos"] == 117, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
ent_apr = por_nombre["eco/aprueba-gpu"]
ent_gate = por_nombre["eco/gpu-lanza-firmado"]
assert ent_apr["capacidades"] == (
    "archivo.leer,archivo.escribir,disco.leer,"
    "memoria-indexada"), ent_apr
assert ent_apr["nodos"] == 3860, ent_apr
assert ent_apr["bytes"] == 36658, ent_apr
assert ent_gate["capacidades"] == (
    "archivo.leer,archivo.escribir,disco.leer,"
    "humano.aprueba,memoria-indexada"), ent_gate
assert ent_gate["nodos"] == 2335, ent_gate
assert ent_gate["bytes"] == 23638, ent_gate
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

# Regresion v111 de catalogo: 115 programas y
# 8632840 B siguen, los dos nuevos suman, y los
# viejos clave quedan nodo a nodo intactos.
assert len(entradas) - 2 == 115
assert cuenta["bytes_signos"] - ent_apr["bytes"] \
    - ent_gate["bytes"] == 8632840
for nombre, prog in (
        ("gpu-lanza", gl.construye()),
        ("aprueba-iam", hf.construye_aprueba_iam()),
        ("iam-csv-firmado", hi.construye()),
        ("gpu-ptx", hg.construye())):
    assert prog.signos() + "\n" == open(
        os.path.join(ECO, nombre + ".signos"),
        encoding="utf-8").read(), nombre
lineas_cat = open(os.path.join(ECO, "catalogo.eco"),
                  encoding="utf-8").read().splitlines()
assert len(lineas_cat) == 118, len(lineas_cat)
for nombre in ("eco/aprueba-gpu|",
               "eco/gpu-lanza-firmado|",
               "eco/gpu-lanza|"):
    assert any(l.startswith(nombre) for l in lineas_cat)
print("regresion v111 catalogo: 115 programas y "
      "8632840 B de v111 + aprueba-gpu 36658 B + "
      "gpu-lanza-firmado 23638 B = 117 y 8693136 B, "
      "gpu-lanza/aprueba-iam/iam-csv-firmado/gpu-ptx "
      "nodo a nodo intactos")

PROGRAMAS = {}
for nombre, prog in (
        ("aprueba-gpu", hf.construye_aprueba_gpu()),
        ("gpu-lanza-firmado", gf.construye())):
    signos = open(os.path.join(ECO, nombre + ".signos"),
                  encoding="utf-8").read()
    assert signos == prog.signos() + "\n", nombre
    nodos = voidc.de_signos(signos)
    voidc.check_general(nodos)
    ops = {op for op, a, b in nodos}
    for presente in ("READFILE", "ARCHIVO",
                     "LLAVE_DISCO_LEER",
                     "LLAVE_ARCHIVO_LEER",
                     "LLAVE_ARCHIVO_ESCRIBIR",
                     "REGISTRO", "ARENA"):
        assert O[presente] in ops, (nombre, presente)
    for ausente in ("WRITEFILE", "LLAVE_DISCO_ESCRIBIR",
                    "RED", "LLAVE_RED", "RED6",
                    "LLAVE_RED6", "EXTERNA", "EXTERNA6",
                    "AZAR", "LLAVE_AZAR", "HILO",
                    "LLAVE_HILO", "TIEMPO",
                    "LLAVE_TIEMPO"):
        assert O[ausente] not in ops, (nombre, ausente)
    grafo = voidc.encode(nodos)
    PROGRAMAS[nombre] = (signos, nodos, grafo)
    print(f"eco/{nombre}: {len(nodos)} nodos, "
          f"{len(signos.encode())} B signos, grafo "
          f"{len(grafo)} B, llaves disco.leer + "
          f"archivo.leer/escribir"
          + (" + humano.aprueba" if nombre.endswith(
              "firmado") else "")
          + ", sin red/azar/hilos/tiempo")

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
with open("/tmp/sim_arm64_v112.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v112",
                "/tmp/sim_arm64_v112.c"], check=True)
SIM = "/tmp/sim_arm64_v112"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v112-{nombre}.grafo"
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


# Punto fijo x86 y cadena signos de los dos.
elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v112-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
ELF_X86 = {}
for nombre, (signos, nodos, grafo) in PROGRAMAS.items():
    cadena = f"/tmp/void-v112-{nombre}"
    with open(cadena, "w", encoding="utf-8") as f:
        f.write(signos)
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), cadena],
            capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, (nombre, herramienta,
                                   r.stdout)
    elf = open(cadena, "rb").read()
    os.chmod(cadena, 0o755)
    with open(os.path.join(ECO, nombre), "wb") as f:
        f.write(elf)
    os.chmod(os.path.join(ECO, nombre), 0o755)
    assert struct.unpack_from("<H", elf, 18)[0] == 62
    ELF_X86[nombre] = elf
    print(f"eco/{nombre} x86: ELF {len(elf)} B, "
          f"sha256 {hashlib.sha256(elf).hexdigest()}, "
          f"cadena signos->grafo->voidc-auto ok")

# Punto fijo ARM gen1==gen2==gen3.
datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v112-gen1-arm64"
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
GEN2 = "/tmp/void-v112-gen2-arm64"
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


ELF_ARM = {}
for nombre, (signos, nodos, grafo) in PROGRAMAS.items():
    elf_arm = compila_arm(grafo, nombre + "-arm64")
    for destino in (os.path.join(ECO, nombre + "-arm64"),
                    os.path.join(TERMUX,
                                 nombre + "-arm64")):
        with open(destino, "wb") as f:
            f.write(elf_arm)
        os.chmod(destino, 0o755)
    assert open(os.path.join(ECO, nombre + "-arm64"),
                "rb").read() == open(
        os.path.join(TERMUX, nombre + "-arm64"),
        "rb").read()
    ELF_ARM[nombre] = elf_arm
    print(f"eco/{nombre}-arm64: ELF {len(elf_arm)} B "
          f"e_machine=183, sha256 "
          f"{hashlib.sha256(elf_arm).hexdigest()}, "
          f"gen0 == gen1 == oraculo byte a byte, copia "
          f"prueba-termux identica")
    print(f"comparacion ELF {nombre}: ARM "
          f"{len(elf_arm)} B contra x86 "
          f"{len(ELF_X86[nombre])} B "
          f"({len(elf_arm) / len(ELF_X86[nombre]):.2f}x)")

GATE = os.path.join(ECO, "gpu-lanza-firmado")
GATE_ARM = os.path.join(ECO, "gpu-lanza-firmado-arm64")
APR = os.path.join(ECO, "aprueba-gpu")
APR_ARM = os.path.join(ECO, "aprueba-gpu-arm64")
CLAVE = open(os.path.join(ECO, "clave-privada.txt"),
             "rb").read()


def corre_gate(datos, aprobacion="ausente", previo=None,
               arm=False, ruta=None, timeout=120,
               extra=None):
    with tempfile.TemporaryDirectory() as td:
        if datos is not None:
            with open(os.path.join(td, "spec.bin"),
                      "wb") as f:
                f.write(datos)
        if aprobacion != "ausente":
            with open(os.path.join(td, "gpu-aprueba.bin"),
                      "wb") as f:
                f.write(aprobacion)
        if extra:
            for nombre, contenido in extra.items():
                with open(os.path.join(td, nombre),
                          "wb") as f:
                    f.write(contenido)
        if previo is not None:
            with open(os.path.join(td, "kernel.lanza"),
                      "wb") as f:
                f.write(previo)
        cmd = ([SIM, ruta or GATE_ARM, "spec.bin"] if arm
               else [ruta or GATE, "spec.bin"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        def lee(nombre):
            ruta_f = os.path.join(td, nombre)
            return open(ruta_f, "rb").read() \
                if os.path.exists(ruta_f) else None
        recibo = lee("kernel.lanza")
        propuesta = lee("gpu-propuesta.bin")
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, recibo, propuesta, ms


def corre_aprueba(propuesta, clave=CLAVE, previo=None,
                  arm=False, ruta=None, timeout=120):
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "gpu-propuesta.bin"),
                  "wb") as f:
            f.write(propuesta)
        with open(os.path.join(td, "clave.txt"),
                  "wb") as f:
            f.write(clave)
        with open(os.path.join(td, "config"), "w") as f:
            f.write("VOID-APRUEBA-GPU1\n"
                    "gpu-propuesta.bin\nclave.txt\n"
                    "gpu-aprueba.bin\n")
        if previo is not None:
            with open(os.path.join(td, "gpu-aprueba.bin"),
                      "wb") as f:
                f.write(previo)
        cmd = ([SIM, ruta or APR_ARM, "config"] if arm
               else [ruta or APR, "config"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        ruta_sal = os.path.join(td, "gpu-aprueba.bin")
        salida_bin = open(ruta_sal, "rb").read() \
            if os.path.exists(ruta_sal) else None
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, salida_bin, ms


def caso_aprobado(op, n, bloque, a=0, arm=False,
                  ruta=None):
    aprobacion = gf.aprobacion_de(op, n, bloque, a)
    codigo, salida, recibo, propuesta, _ = corre_gate(
        hg.empaqueta(op, n, bloque, a),
        aprobacion=aprobacion, arm=arm, ruta=ruta)
    assert codigo == 0, (op, codigo, salida)
    assert salida == gf.salida_esperada(op, n, bloque, a)
    assert recibo == gf.propuesta_de(op, n, bloque, a)
    assert propuesta is None
    campos = struct.unpack("<9Q", recibo)
    assert campos[0] == gl.MAGIA_RECIBO
    assert campos[5] == -(-n // bloque)
    assert campos[7] == hg.fnv1a64(
        hg.empaqueta(op, n, bloque, a))
    assert campos[8] == hg.fnv1a64(recibo[:64])
    return recibo


# Flujo entero: veto sin firma escribe propuesta,
# aprueba-gpu la firma en void, la compuerta
# aprueba y kernel.lanza calza byte a byte.
spec = hg.empaqueta(2, 100000, 256, -3)
previo = b"lanza-viejo-no-tocar"
codigo, salida, recibo, propuesta, _ = corre_gate(
    spec, previo=previo)
assert codigo == 7
assert salida == gf.salida_esperada(
    2, 100000, 256, -3, aprobado=False)
assert recibo == previo
assert propuesta == gf.propuesta_de(2, 100000, 256, -3)
codigo, salida, aprobacion, _ = corre_aprueba(propuesta)
assert codigo == 0 and salida == [1, 72, 328], salida
assert aprobacion == gf.aprobacion_de(2, 100000, 256, -3)
assert hf.verifica_aprobacion_gpu(aprobacion, n_pub)
codigo, salida, recibo, propuesta2, _ = corre_gate(
    spec, aprobacion=aprobacion, previo=previo)
assert codigo == 0
assert salida == gf.salida_esperada(2, 100000, 256, -3)
assert recibo == propuesta and propuesta2 is None
print("flujo x86: veto exit 7 con propuesta "
      "VOID-GL1 exacta y kernel.lanza intacto, "
      "aprueba-gpu firma en void (1 72 328) byte a "
      "byte contra oraculo RSA, compuerta aprueba "
      "y kernel.lanza calza")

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

    rsa_pub = der(0x30, der_int(n_pub) + der_int(e_pub))
    spki = der(0x30, der(0x30, bytes.fromhex(
        "06092a864886f70d0101010500"))
        + der(3, b"\0" + rsa_pub))
    with tempfile.TemporaryDirectory() as td:
        for nombre, datos in (("pub.der", spki),
                              ("propuesta.bin", propuesta),
                              ("firma.bin", aprobacion[72:])):
            with open(os.path.join(td, nombre), "wb") as f:
                f.write(datos)
        r = subprocess.run(
            [openssl, "dgst", "-sha256", "-verify",
             os.path.join(td, "pub.der"), "-keyform",
             "DER", "-signature",
             os.path.join(td, "firma.bin"),
             os.path.join(td, "propuesta.bin")],
            capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and \
            "Verified OK" in r.stdout, (r.stdout, r.stderr)
    print("OpenSSL verifica la aprobacion GPU hecha "
          "en void: Verified OK")

# Las 4 ops y bordes aprobados con firma oraculo.
for op, n, bloque, a in (
        (1, 1, 32, 0), (1, 33, 32, 0),
        (1, hg.N_MAX, 1024, 0),
        (2, 999, 32, 2147483647),
        (3, 12345, 128, 0),
        (4, 16777216, 512, -2147483648),
        (4, 7, 64, 1)):
    caso_aprobado(op, n, bloque, a)
print("ops x86 aprobadas con firma: suma/saxpy/"
      "relu/escala, bordes n/bloque/a/grid, "
      "kernel.lanza VOID-GL1 byte a byte")

# Aleatorio determinista aprobado.
azar = random.Random(112)
for _ in range(12):
    op = azar.choice((1, 2, 3, 4))
    n = azar.randrange(1, hg.N_MAX + 1)
    bloque = azar.choice((32, 64, 128, 256, 512, 1024))
    a = 0
    if op in (2, 4):
        a = azar.randrange(-2147483648, 2147483648) or 1
    caso_aprobado(op, n, bloque, a)
print("aleatorio semilla 112 x86: 12 especificaciones "
      "aprobadas con firma exacta contra oraculo")

# Vetos: sin firma, firma de otra spec, firma
# alterada, propuesta alterada con FNV recalculado,
# truncada, larga, basura y token txt de v111.
buena = gf.aprobacion_de(2, 100000, 256, -3)
alterada = bytearray(buena)
alterada[100] ^= 1
prop_torcida = bytearray(gf.propuesta_de(
    2, 100000, 256, -3))
struct.pack_into("<Q", prop_torcida, 24, 100001)
struct.pack_into("<Q", prop_torcida, 40,
                 -(-100001 // 256))
struct.pack_into("<Q", prop_torcida, 64,
                 hg.fnv1a64(bytes(prop_torcida[:64])))
vetos = {
    "sin-firma": "ausente",
    "firma-otra-n": gf.aprobacion_de(2, 100001, 256, -3),
    "firma-otra-op": gf.aprobacion_de(4, 100000, 256, -3),
    "firma-otro-bloque": gf.aprobacion_de(
        2, 100000, 128, -3),
    "firma-otro-a": gf.aprobacion_de(2, 100000, 256, -4),
    "firma-alterada": bytes(alterada),
    "propuesta-torcida-fnv": bytes(prop_torcida)
        + buena[72:],
    "truncada": buena[:327],
    "larga": buena + b"\0",
    "basura": b"si, lanza" * 40,
    "vacia": b"",
}
for nombre, aprob in vetos.items():
    codigo, salida, recibo, propuesta_v, _ = corre_gate(
        spec, aprobacion=aprob, previo=previo)
    assert codigo == 7, (nombre, codigo, salida)
    assert salida == gf.salida_esperada(
        2, 100000, 256, -3, aprobado=False), nombre
    assert recibo == previo, nombre
    assert propuesta_v == gf.propuesta_de(
        2, 100000, 256, -3), nombre
codigo, salida, recibo, propuesta_v, _ = corre_gate(
    spec, previo=previo,
    extra={"gpu-aprueba.txt": gl.token_de(
        2, 100000, 256, -3).encode()})
assert codigo == 7 and recibo == previo
print(f"vetos x86: {len(vetos) + 1} casos (sin firma, "
      f"otra spec, alterada, propuesta torcida con "
      f"FNV recalculado, truncada/larga/basura y "
      f"token txt v111) exit 7, kernel.lanza intacto "
      f"y propuesta escrita")

# Otra llave: firma bien, la publica fijada no.
while True:
    p2, q2 = hf._primo(1024), hf._primo(1024)
    n2 = p2 * q2
    if n2.bit_length() == 2048 and n2 != n_pub:
        d2 = pow(e_pub, -1, (p2 - 1) * (q2 - 1))
        break
clave_otra = (f"# otra llave de prueba\n"
              f"n={n2:0512x}\ne={e_pub}\n"
              f"d={d2:0512x}\n").encode()
codigo, _, aprob_otra, _ = corre_aprueba(
    propuesta, clave=clave_otra)
assert codigo == 0
assert aprob_otra == hf.firma_propuesta_gpu(
    propuesta, n2, d2)
assert hf.verifica_aprobacion_gpu(aprob_otra, n2)
assert not hf.verifica_aprobacion_gpu(aprob_otra, n_pub)
codigo, salida, recibo, _, _ = corre_gate(
    spec, aprobacion=aprob_otra, previo=previo)
assert codigo == 7 and recibo == previo
print("otra llave x86: aprueba-gpu firma exacto con "
      "ella, la compuerta veta exit 7 porque la "
      "publica fijada en el grafo no calza")

# aprueba-gpu no firma propuesta torcida: forma
# mala exit 9 sin tocar salida previa.
torcidas = {}
base_prop = gf.propuesta_de(2, 100000, 256, -3)
def con_campo(off, valor, refix=True):
    datos = bytearray(base_prop)
    struct.pack_into("<Q", datos, off, valor % U64)
    if refix:
        struct.pack_into("<Q", datos, 64,
                         hg.fnv1a64(bytes(datos[:64])))
    return bytes(datos)
torcidas["magia"] = b"VOID-GL2" + base_prop[8:]
torcidas["version"] = con_campo(8, 2)
torcidas["op"] = con_campo(16, 9)
torcidas["n-cero"] = con_campo(24, 0)
torcidas["bloque-no-pot2"] = con_campo(32, 96)
torcidas["grid-mal"] = con_campo(40, 390)
torcidas["a-cero-saxpy"] = con_campo(48, 0)
torcidas["fnv-mal"] = con_campo(64, 12345, refix=False)
torcidas["corta"] = base_prop[:71]
torcidas["larga"] = base_prop + b"\0"
for nombre, datos in torcidas.items():
    assert not hf.propuesta_gpu_valida(datos), nombre
    codigo, salida, salida_bin, _ = corre_aprueba(
        datos, previo=previo)
    assert codigo == 9, (nombre, codigo, salida)
    assert salida_bin == previo, nombre
print(f"aprueba-gpu x86: {len(torcidas)} propuestas "
      f"torcidas (magia/version/op/n/bloque/grid/a/"
      f"FNV/largo) exit 9 sin tocar salida previa")

# Errores de spec: 5001/5002 exit 9, sin tocar
# kernel.lanza ni escribir propuesta nueva.
def con_spec(op=2, n=100000, bloque=256, a=-3,
             magia=None, version=None, reservado=None):
    datos = bytearray(hg.empaqueta(
        op if 1 <= op <= 4 else 1, max(1, min(n, hg.N_MAX)),
        bloque if bloque in (32, 64, 128, 256, 512, 1024)
        else 256, a if op in (2, 4) and a else
        (-3 if op in (2, 4) else 0)))
    if op != struct.unpack_from("<Q", datos, 16)[0]:
        struct.pack_into("<Q", datos, 16, op % U64)
    if n != struct.unpack_from("<Q", datos, 24)[0]:
        struct.pack_into("<Q", datos, 24, n % U64)
    if bloque != struct.unpack_from("<Q", datos, 32)[0]:
        struct.pack_into("<Q", datos, 32, bloque % U64)
    if a != struct.unpack_from("<q", datos, 40)[0]:
        struct.pack_into("<Q", datos, 40, a % U64)
    if magia is not None:
        struct.pack_into("<Q", datos, 0, magia % U64)
    if version is not None:
        struct.pack_into("<Q", datos, 8, version % U64)
    if reservado is not None:
        struct.pack_into("<Q", datos, 48, reservado % U64)
    return bytes(datos)

errores = {
    "corta": (spec[:55], 5001),
    "larga": (spec + b"\0", 5001),
    "magia": (con_spec(magia=123), 5001),
    "version": (con_spec(version=2), 5001),
    "reservado": (con_spec(reservado=1), 5001),
    "op-cero": (con_spec(op=0), 5002),
    "op-cinco": (con_spec(op=5), 5002),
    "n-cero": (con_spec(n=0), 5002),
    "n-grande": (con_spec(n=hg.N_MAX + 1), 5002),
    "bloque-chico": (con_spec(bloque=16), 5002),
    "bloque-no-pot2": (con_spec(bloque=96), 5002),
    "a-en-suma": (con_spec(op=1, a=1), 5002),
    "a-cero-saxpy": (con_spec(a=0), 5002),
    "a-fuera-i32": (con_spec(a=2147483648), 5002),
}
for nombre, (datos, esperado) in errores.items():
    codigo, salida, recibo, propuesta_e, _ = corre_gate(
        datos, aprobacion=buena, previo=previo)
    assert codigo == 9 and salida == [0, esperado], \
        (nombre, codigo, salida)
    assert recibo == previo and propuesta_e is None, nombre
codigo, salida, recibo, propuesta_e, _ = corre_gate(
    None, aprobacion=buena, previo=previo)
assert codigo == 3 and salida == [] and recibo == previo
print(f"errores x86: {len(errores)} casos 5001/5002 "
      f"exit 9 con kernel.lanza intacto y sin "
      f"propuesta; entrada ausente exit 3 READFILE")

# ARM simulado: flujo firmado, veto, otra spec,
# error, y copias prueba-termux corriendo igual.
caso_aprobado(2, 100000, 256, -3, arm=True)
caso_aprobado(3, 999, 32, 0, arm=True,
              ruta=os.path.join(
                  TERMUX, "gpu-lanza-firmado-arm64"))
codigo, salida, recibo, propuesta_arm, _ = corre_gate(
    spec, previo=previo, arm=True)
assert codigo == 7 and recibo == previo
assert propuesta_arm == propuesta
codigo, salida, aprob_arm, _ = corre_aprueba(
    propuesta, arm=True,
    ruta=os.path.join(TERMUX, "aprueba-gpu-arm64"))
assert codigo == 0 and salida == [1, 72, 328]
assert aprob_arm == buena
for aprob in (gf.aprobacion_de(2, 100001, 256, -3),
              aprob_otra):
    codigo, salida, recibo, _, _ = corre_gate(
        spec, aprobacion=aprob, previo=previo, arm=True)
    assert codigo == 7 and recibo == previo
codigo, salida, recibo, _, _ = corre_gate(
    con_spec(op=9), aprobacion=buena, previo=previo,
    arm=True)
assert codigo == 9 and salida == [0, 5002]
assert recibo == previo
print("ARM simulado: aprobado y flujo veto->firma "
      "con copias prueba-termux byte a byte, firma "
      "de otra spec y otra llave veto exit 7 "
      "intacto, op mala exit 9")

# Rechazos de compilacion sin llaves de efecto
# en ambos programas, x86+ARM gen0/gen1.
def grafo_de(prog):
    return voidc.encode(voidc.de_signos(prog.signos()))

sin_gate = lambda *fuera: [d for d in gf.LLAVES
                           if d not in fuera]
llaves_apr = ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
              "LLAVE_ARCHIVO_ESCRIBIR"]
sin_apr = lambda *fuera: [d for d in llaves_apr
                          if d not in fuera]
casos_malos = {}
for etiqueta, llaves in (
        ("sin-disco-leer", sin_gate("LLAVE_DISCO_LEER")),
        ("sin-archivo-leer",
         sin_gate("LLAVE_ARCHIVO_LEER")),
        ("sin-archivo-escribir",
         sin_gate("LLAVE_ARCHIVO_ESCRIBIR")),
        ("sin-llaves", [])):
    casos_malos["gate-" + etiqueta] = grafo_de(
        gf.construye(llaves=llaves))
for etiqueta, llaves in (
        ("sin-disco-leer", sin_apr("LLAVE_DISCO_LEER")),
        ("sin-archivo-leer",
         sin_apr("LLAVE_ARCHIVO_LEER")),
        ("sin-archivo-escribir",
         sin_apr("LLAVE_ARCHIVO_ESCRIBIR")),
        ("sin-llaves-efecto",
         ["SIN_RED_ENVIAR", "SIN_AZAR"])):
    casos_malos["aprueba-" + etiqueta] = grafo_de(
        hf.construye_aprueba_gpu(llaves=llaves))
nodos_gate = PROGRAMAS["gpu-lanza-firmado"][1]
grafo_gate = PROGRAMAS["gpu-lanza-firmado"][2]
casos_malos["gate-con-sin-disco"] = voidc.encode(
    voidc.con_huella(
        [n for n in nodos_gate if n[0] != O["HUELLA"]]
        + [(O["SIN_DISCO"], 0, 0)]))
casos_malos["gate-huella"] = grafo_gate[:-2] + bytes(
    [grafo_gate[-2] ^ 1]) + grafo_gate[-1:]
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    ruta = "/tmp/void-v112-rechazo"
    with open(ruta, "wb") as f:
        f.write(malo)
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
print(f"rechazos x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos (ambos programas sin "
      f"disco.leer/archivo.leer/archivo.escribir, sin "
      f"llaves, SIN_DISCO y huella en la compuerta), "
      f"exit 9, intacto")

# Bench honesto: aprobado con verificacion RSA y
# veto proceso entero, firmar en void, oraculo
# Python en proceso y ARM simulado.
datos_bench = hg.empaqueta(2, 1000000, 256, -3)
aprob_bench = gf.aprobacion_de(2, 1000000, 256, -3)
prop_bench = gf.propuesta_de(2, 1000000, 256, -3)
tiempos_ok, tiempos_veto, tiempos_firma = [], [], []
tiempos_py = []
for _ in range(9):
    codigo, salida, recibo, _, ms = corre_gate(
        datos_bench, aprobacion=aprob_bench)
    assert codigo == 0 and recibo == prop_bench
    tiempos_ok.append(ms)
for _ in range(9):
    codigo, salida, recibo, propuesta_b, ms = corre_gate(
        datos_bench)
    assert codigo == 7 and recibo is None
    assert propuesta_b == prop_bench
    tiempos_veto.append(ms)
for _ in range(5):
    codigo, salida, salida_bin, ms = corre_aprueba(
        prop_bench)
    assert codigo == 0 and salida_bin == aprob_bench
    tiempos_firma.append(ms)
for _ in range(9):
    t0 = time.perf_counter()
    assert hf.verifica_aprobacion_gpu(
        aprob_bench, n_pub)
    tiempos_py.append((time.perf_counter() - t0) * 1000)
codigo, salida, recibo_arm, _, ms_arm = corre_gate(
    datos_bench, aprobacion=aprob_bench, arm=True,
    timeout=600)
assert codigo == 0 and recibo_arm == prop_bench
print(f"bench saxpy n=1000000: void x86 aprobado "
      f"con RSA proceso entero mediana "
      f"{statistics.median(tiempos_ok):.2f} ms, veto "
      f"sin firma mediana "
      f"{statistics.median(tiempos_veto):.2f} ms, "
      f"aprueba-gpu firmar mediana "
      f"{statistics.median(tiempos_firma):.2f} ms, "
      f"Python en proceso verificar mediana "
      f"{statistics.median(tiempos_py):.3f} ms, ARM "
      f"simulado aprobado {ms_arm:.1f} ms "
      f"(simulador, no Termux nativo; sin GPU no "
      f"hay kernel que cronometrar)")

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 117
assert cuenta["bytes_signos"] == 8693136, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); autoria "
      f"src {cuenta['bytes_src_autoria']} B, eco "
      f"{cuenta['bytes_eco_autoria']} B, pruebas "
      f"{cuenta['bytes_pruebas']} B, docs "
      f"{cuenta['bytes_docs']} B")
print("VERIFICACION v112 OK")
