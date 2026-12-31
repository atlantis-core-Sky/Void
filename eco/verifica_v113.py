#!/usr/bin/env python3
# void v113: aprobacion GPU efimera anti-replay
# en signos sin op nuevo. eco/gpu-lanza-efimero
# emite reto VOID-GL2 (nonce 128 bits de AZAR,
# ventana monotonica exacta 300000 ms con TIEMPO),
# estado VOID-GLE pendiente/consumida/revocada en
# el cwd que rota el reto al consumir/revocar/
# vencer y mata el replay; eco/aprueba-gpu-
# efimero no firma vencida ni futura y
# eco/revoca-gpu-efimero firma el registro
# VOID-GLR ligado a nonce/ventana/huellas, ambas
# firmas RSA-2048/SHA-256 verificadas en signos
# con publica fijada antes de escribir
# kernel.lanza VOID-GL1. Verifica catalogo/cuenta
# y regresion v112 de catalogo (117 programas y
# 8693136 B de v112 mas los tres nuevos, viejos
# gpu-lanza-firmado/aprueba-gpu/iam-efimero/
# aprueba-efimero nodo a nodo intactos), flujo
# veto->firma->aprobado->replay contra oraculo
# byte a byte, revocacion, vencida/futura, otra
# llave, vetos, errores de spec y de propuesta,
# ARM gen0/gen1 byte a byte con copias
# prueba-termux, punto fijo x86/ARM, rechazos
# sin llaves de efecto y bench. Honesto: no hay
# GPU ni driver, nada se lanza de verdad; el
# estado vive en archivos del cwd y restaurar
# una foto vieja del cwd entero resucita el
# replay. La regresion v112 aqui es de catalogo/
# cuenta y viejos intactos, no la suite v112
# completa encadenada. Sin emojis.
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
import hace_gpu_efimero as ge
import hace_iam_efimero as ie
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS
U64 = 1 << 64
n_pub, e_pub, d_priv = hf.lee_llave()


def ahora_ms():
    return time.clock_gettime_ns(
        time.CLOCK_MONOTONIC) // 1000000


entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 120, len(entradas)
assert cuenta["bytes_signos"] == 8816023, cuenta
assert cuenta["programas_signos"] == 120, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
ESPERADO = {
    "aprueba-gpu-efimero": (
        3918, 37209,
        "tiempo,archivo.leer,archivo.escribir,"
        "disco.leer,memoria-indexada"),
    "revoca-gpu-efimero": (
        3973, 37835,
        "archivo.leer,archivo.escribir,disco.leer,"
        "memoria-indexada"),
    "gpu-lanza-efimero": (
        4653, 47843,
        "azar,tiempo,archivo.leer,archivo.escribir,"
        "disco.leer,humano.aprueba,memoria-indexada"),
}
for nombre, (nodos, bytes_, caps) in ESPERADO.items():
    ent = por_nombre["eco/" + nombre]
    assert ent["nodos"] == nodos, ent
    assert ent["bytes"] == bytes_, ent
    assert ent["capacidades"] == caps, ent
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

# Regresion v112 de catalogo: 117 programas y
# 8693136 B siguen, los tres nuevos suman, y los
# viejos clave quedan nodo a nodo intactos.
assert len(entradas) - 3 == 117
assert cuenta["bytes_signos"] - sum(
    v[1] for v in ESPERADO.values()) == 8693136
for nombre, prog in (
        ("gpu-lanza-firmado", gf.construye()),
        ("aprueba-gpu", hf.construye_aprueba_gpu()),
        ("iam-efimero", ie.construye()),
        ("aprueba-efimero",
         hf.construye_aprueba_efimero()),
        ("revoca-efimero",
         hf.construye_revoca_efimero())):
    assert prog.signos() + "\n" == open(
        os.path.join(ECO, nombre + ".signos"),
        encoding="utf-8").read(), nombre
lineas_cat = open(os.path.join(ECO, "catalogo.eco"),
                  encoding="utf-8").read().splitlines()
assert len(lineas_cat) == 121, len(lineas_cat)
for nombre in ("eco/aprueba-gpu-efimero|",
               "eco/revoca-gpu-efimero|",
               "eco/gpu-lanza-efimero|",
               "eco/gpu-lanza-firmado|"):
    assert any(l.startswith(nombre) for l in lineas_cat)
print("regresion v112 catalogo: 117 programas y "
      "8693136 B de v112 + aprueba-gpu-efimero "
      "37209 B + revoca-gpu-efimero 37835 B + "
      "gpu-lanza-efimero 47843 B = 120 y 8816023 B, "
      "gpu-lanza-firmado/aprueba-gpu/iam-efimero/"
      "aprueba-efimero/revoca-efimero nodo a nodo "
      "intactos")

PROGRAMAS = {}
for nombre, prog in (
        ("aprueba-gpu-efimero",
         hf.construye_aprueba_gpu_efimero()),
        ("revoca-gpu-efimero",
         hf.construye_revoca_gpu_efimero()),
        ("gpu-lanza-efimero", ge.construye())):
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
                    "HILO", "LLAVE_HILO"):
        assert O[ausente] not in ops, (nombre, ausente)
    if nombre == "gpu-lanza-efimero":
        for presente in ("AZAR", "LLAVE_AZAR", "TIEMPO",
                         "LLAVE_TIEMPO",
                         "HUMANO_APRUEBA",
                         "SIN_RED_ENVIAR"):
            assert O[presente] in ops, (nombre, presente)
        assert O["SIN_AZAR"] not in ops
    elif nombre == "aprueba-gpu-efimero":
        for presente in ("TIEMPO", "LLAVE_TIEMPO"):
            assert O[presente] in ops, (nombre, presente)
        for ausente in ("AZAR", "LLAVE_AZAR"):
            assert O[ausente] not in ops, (nombre, ausente)
    else:
        for ausente in ("AZAR", "LLAVE_AZAR", "TIEMPO",
                        "LLAVE_TIEMPO"):
            assert O[ausente] not in ops, (nombre, ausente)
    grafo = voidc.encode(nodos)
    PROGRAMAS[nombre] = (signos, nodos, grafo)
    print(f"eco/{nombre}: {len(nodos)} nodos, "
          f"{len(signos.encode())} B signos, grafo "
          f"{len(grafo)} B, llaves disco.leer + "
          f"archivo.leer/escribir"
          + (" + humano.aprueba + azar + tiempo"
             if nombre == "gpu-lanza-efimero" else
             " + tiempo"
             if nombre == "aprueba-gpu-efimero" else "")
          + ", sin red/hilos")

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
with open("/tmp/sim_arm64_v113.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v113",
                "/tmp/sim_arm64_v113.c"], check=True)
SIM = "/tmp/sim_arm64_v113"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v113-{nombre}.grafo"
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


# Punto fijo x86 y cadena signos de los tres.
elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v113-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
ELF_X86 = {}
for nombre, (signos, nodos, grafo) in PROGRAMAS.items():
    cadena = f"/tmp/void-v113-{nombre}"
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
GEN1 = "/tmp/void-v113-gen1-arm64"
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
GEN2 = "/tmp/void-v113-gen2-arm64"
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

CLAVE = open(os.path.join(ECO, "clave-privada.txt"),
             "rb").read()
PREVIO = b"lanza-viejo-no-tocar"
SPEC = (2, 100000, 256, -3)


class Caso:
    # Sesion con estado en un cwd temporal: spec,
    # kernel.lanza previo y los cuatro archivos
    # efimeros viven entre corridas, como en uso.
    def __init__(self, spec=SPEC, arm=False,
                 rutas=None, previo=PREVIO):
        self.td = tempfile.mkdtemp(
            prefix="void-v113-")
        self.spec = spec
        self.arm = arm
        base = TERMUX if rutas == "termux" else ECO
        sufijo = "-arm64" if arm else ""
        self.rutas = (
            os.path.join(base, "gpu-lanza-efimero" + sufijo),
            os.path.join(base,
                         "aprueba-gpu-efimero" + sufijo),
            os.path.join(base,
                         "revoca-gpu-efimero" + sufijo))
        self.pon("spec.bin",
                 hg.empaqueta(*spec) if spec else None)
        if previo is not None:
            self.pon("kernel.lanza", previo)

    def pon(self, nombre, datos):
        ruta = os.path.join(self.td, nombre)
        if datos is None:
            if os.path.exists(ruta):
                os.remove(ruta)
        else:
            with open(ruta, "wb") as f:
                f.write(datos)

    def lee(self, nombre):
        ruta = os.path.join(self.td, nombre)
        return open(ruta, "rb").read() \
            if os.path.exists(ruta) else None

    def propuesta(self):
        return self.lee("gpu-efimero-propuesta.bin")

    def estado(self):
        return self.lee("gpu-efimero-estado.bin")

    def kernel(self):
        return self.lee("kernel.lanza")

    def corre(self, cual, arg):
        cmd = ([SIM, self.rutas[cual], arg] if self.arm
               else [self.rutas[cual], arg])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=self.td,
                           timeout=600)
        ms = (time.perf_counter() - t0) * 1000
        return r.returncode, \
            [int(x) for x in r.stdout.split()], ms

    def gate(self):
        return self.corre(0, "spec.bin")

    def firma(self, cual=1, clave=CLAVE, salida=None):
        # cual 1 aprueba, 2 revoca. Config con rutas
        # confinadas; salida por defecto la que la
        # compuerta lee.
        if salida is None:
            salida = ("gpu-efimero-aprueba.bin" if cual == 1
                      else "gpu-efimero-revoca.bin")
        cabecera = ("VOID-APRUEBA-GPU-EFIMERO1"
                    if cual == 1 else
                    "VOID-REVOCA-GPU-EFIMERO1")
        self.pon("clave.txt", clave)
        self.pon("config", (
            f"{cabecera}\ngpu-efimero-propuesta.bin\n"
            f"clave.txt\n{salida}\n").encode())
        codigo, salida_nums, ms = self.corre(cual, "config")
        return codigo, salida_nums, self.lee(salida), ms

    def cierra(self):
        shutil.rmtree(self.td, ignore_errors=True)


def reto_valido(caso, spec=SPEC):
    # La propuesta pendiente es VOID-GL2 exacta de
    # esta spec, vigente, con estado 0 que calza.
    propuesta = caso.propuesta()
    assert propuesta is not None
    assert hf.propuesta2_gpu_valida(propuesta)
    campos = struct.unpack("<13Q", propuesta)
    op, n, bloque, a = spec
    assert campos[2:8] == (
        op, n, bloque, gl.grid_de(n, bloque), a % U64,
        gl.huella_spec(hg.empaqueta(*spec))), campos
    assert campos[8] or campos[9]
    assert campos[11] - campos[10] == 300000
    assert campos[10] <= ahora_ms() <= campos[11]
    assert caso.estado() == hf.estado_gpu_de(
        propuesta, 0)
    return propuesta


def flujo_aprobado(spec=SPEC, arm=False, rutas=None):
    caso = Caso(spec, arm=arm, rutas=rutas)
    try:
        codigo, salida, _ = caso.gate()
        assert codigo == 7, (codigo, salida)
        propuesta = reto_valido(caso, spec)
        assert salida == ge.salida_esperada(
            *spec, propuesta, aprobado=False), salida
        assert caso.kernel() == PREVIO
        caso.pon("gpu-efimero-aprueba.bin",
                 ge.aprobacion_de(propuesta))
        codigo, salida, _ = caso.gate()
        assert codigo == 0, (codigo, salida)
        assert salida == ge.salida_esperada(
            *spec, propuesta, aprobado=True), salida
        assert caso.kernel() == gl.recibo_esperado(*spec)
        assert caso.estado() == hf.estado_gpu_de(
            propuesta, 1)
        return caso, propuesta
    except Exception:
        caso.cierra()
        raise


# Flujo entero x86: veto emite reto, veto sin
# firma idempotente (mismo nonce), aprueba-gpu-
# efimero firma en void, compuerta aprueba y
# consume, replay de la misma aprobacion rota.
caso = Caso()
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
propuesta = reto_valido(caso)
assert salida == ge.salida_esperada(
    *SPEC, propuesta, aprobado=False)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.propuesta() == propuesta
assert caso.estado() == hf.estado_gpu_de(propuesta, 0)
codigo, salida, aprobacion, _ = caso.firma()
assert codigo == 0 and salida == [1, 104, 360], salida
assert aprobacion == ge.aprobacion_de(propuesta)
assert hf.verifica_aprobacion2_gpu(aprobacion, n_pub)
codigo, salida, _ = caso.gate()
assert codigo == 0, (codigo, salida)
assert salida == ge.salida_esperada(
    *SPEC, propuesta, aprobado=True)
assert caso.kernel() == gl.recibo_esperado(*SPEC)
assert caso.estado() == hf.estado_gpu_de(propuesta, 1)
kernel_ok = caso.kernel()
codigo, salida, _ = caso.gate()
assert codigo == 7, "replay"
propuesta2 = reto_valido(caso)
assert propuesta2 != propuesta
assert salida == ge.salida_esperada(
    *SPEC, propuesta2, aprobado=False)
assert caso.kernel() == kernel_ok
caso.cierra()
print("flujo x86: veto emite reto VOID-GL2 vigente "
      "con estado 0, veto sin firma idempotente, "
      "aprueba-gpu-efimero firma en void "
      "(1 104 360) byte a byte contra oraculo RSA, "
      "compuerta aprueba, consume estado 1 antes "
      "de kernel.lanza y el replay de la misma "
      "aprobacion veta y rota a reto fresco")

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
        for nombre, datos in (
                ("pub.der", spki),
                ("propuesta.bin", propuesta),
                ("firma.bin", aprobacion[104:])):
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
    print("OpenSSL verifica la aprobacion GPU efimera "
          "hecha en void: Verified OK")

# Ops y bordes aprobados con firma oraculo, y
# aleatorio determinista: cada flujo emite reto,
# firma el reto exacto y aprueba una sola vez.
for spec in ((1, 1, 32, 0), (1, 33, 32, 0),
             (2, 999, 32, 2147483647),
             (3, 12345, 128, 0),
             (4, 16777216, 512, -2147483648),
             (4, 7, 64, 1)):
    caso, _ = flujo_aprobado(spec)
    caso.cierra()
print("ops x86 aprobadas efimeras: suma/saxpy/"
      "relu/escala, bordes n/bloque/a/grid, "
      "kernel.lanza VOID-GL1 byte a byte")
azar = random.Random(113)
for _ in range(8):
    op = azar.choice((1, 2, 3, 4))
    n = azar.randrange(1, hg.N_MAX + 1)
    bloque = azar.choice((32, 64, 128, 256, 512, 1024))
    a = 0
    if op in (2, 4):
        a = azar.randrange(-2147483648, 2147483648) or 1
    caso, _ = flujo_aprobado((op, n, bloque, a))
    caso.cierra()
print("aleatorio semilla 113 x86: 8 especificaciones "
      "aprobadas efimeras exactas contra oraculo")

# Vetos de aprobacion: sin firma, firma de otro
# reto/spec, alterada, propuesta torcida con FNV
# recalculado, truncada/larga/basura, token txt
# v111 y aprobacion firmada v112. El reto
# pendiente y el estado quedan intactos.
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
buena = ge.aprobacion_de(propuesta)
alterada = bytearray(buena)
alterada[200] ^= 1
prop_torcida = bytearray(propuesta)
struct.pack_into("<Q", prop_torcida, 64,
                 struct.unpack_from(
                     "<Q", propuesta, 64)[0] ^ 1)
struct.pack_into("<Q", prop_torcida, 96,
                 hg.fnv1a64(bytes(prop_torcida[:96])))
otro_reto = ge.propuesta2_de(
    *SPEC, 111, 222, ahora_ms())
vetos = {
    "firma-otro-reto": ge.aprobacion_de(otro_reto),
    "firma-alterada": bytes(alterada),
    "propuesta-torcida-fnv": bytes(prop_torcida)
        + buena[104:],
    "truncada": buena[:359],
    "larga": buena + b"\0",
    "basura": b"si, lanza" * 40,
    "vacia": b"",
    "aprobacion-v112": gf.aprobacion_de(*SPEC),
}
for nombre, aprob in vetos.items():
    caso.pon("gpu-efimero-aprueba.bin", aprob)
    codigo, salida, _ = caso.gate()
    assert codigo == 7, (nombre, codigo, salida)
    assert salida == ge.salida_esperada(
        *SPEC, propuesta, aprobado=False), nombre
    assert caso.kernel() == PREVIO, nombre
    assert caso.propuesta() == propuesta, nombre
    assert caso.estado() == hf.estado_gpu_de(
        propuesta, 0), nombre
caso.pon("gpu-efimero-aprueba.bin", None)
caso.pon("gpu-aprueba.txt",
         gl.token_de(*SPEC).encode())
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert caso.propuesta() == propuesta
# Y la buena todavia aprueba tras los vetos.
caso.pon("gpu-efimero-aprueba.bin", buena)
codigo, salida, _ = caso.gate()
assert codigo == 0 and caso.kernel() == \
    gl.recibo_esperado(*SPEC)
caso.cierra()
print(f"vetos x86: {len(vetos) + 1} casos (otro "
      f"reto, alterada, propuesta torcida con FNV "
      f"recalculado, truncada/larga/basura, "
      f"aprobacion v112 y token txt v111) exit 7 "
      f"con reto/estado/kernel.lanza intactos, y "
      f"la aprobacion buena aprueba despues")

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
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
codigo, _, aprob_otra, _ = caso.firma(clave=clave_otra)
assert codigo == 0
assert aprob_otra == hf.firma_propuesta2_gpu(
    propuesta, n2, d2)
assert hf.verifica_aprobacion2_gpu(aprob_otra, n2)
assert not hf.verifica_aprobacion2_gpu(aprob_otra, n_pub)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert caso.propuesta() == propuesta
caso.cierra()
print("otra llave x86: aprueba-gpu-efimero firma "
      "exacto con ella, la compuerta veta exit 7 "
      "porque la publica fijada en el grafo no calza")

# Revocacion: valida graba estado 2 y veta sin
# rotar; borrarla no resucita (siguiente corrida
# rota por estado); basura/otra propuesta/otra
# llave veta sin rotar y quitarla restaura.
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.pon("gpu-efimero-aprueba.bin",
         ge.aprobacion_de(propuesta))
codigo, salida, revocacion, _ = caso.firma(cual=2)
assert codigo == 0 and salida == [1, 72, 328], salida
assert revocacion == hf.firma_revocacion_gpu(
    propuesta, n_pub, d_priv)
assert hf.verifica_revocacion_gpu(
    revocacion, propuesta, n_pub)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert caso.propuesta() == propuesta
assert caso.estado() == hf.estado_gpu_de(propuesta, 2)
caso.pon("gpu-efimero-revoca.bin", None)
codigo, salida, _ = caso.gate()
assert codigo == 7
propuesta2 = reto_valido(caso)
assert propuesta2 != propuesta
caso.cierra()

caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
for nombre, rev in (
        ("basura", b"revoca" * 60),
        ("otra-propuesta", hf.firma_revocacion_gpu(
            otro_reto, n_pub, d_priv)),
        ("otra-llave", hf.firma_revocacion_gpu(
            propuesta, n2, d2)),
        ("truncada", hf.firma_revocacion_gpu(
            propuesta, n_pub, d_priv)[:327])):
    caso.pon("gpu-efimero-revoca.bin", rev)
    codigo, salida, _ = caso.gate()
    assert codigo == 7, (nombre, codigo, salida)
    assert caso.kernel() == PREVIO, nombre
    assert caso.propuesta() == propuesta, nombre
    assert caso.estado() == hf.estado_gpu_de(
        propuesta, 0), nombre
caso.pon("gpu-efimero-revoca.bin", None)
caso.pon("gpu-efimero-aprueba.bin",
         ge.aprobacion_de(propuesta))
codigo, salida, _ = caso.gate()
assert codigo == 0 and caso.kernel() == \
    gl.recibo_esperado(*SPEC)
caso.cierra()
print("revocacion x86: VOID-GLR firmada en void "
      "(1 72 328) graba estado 2 y veta sin rotar, "
      "borrarla rota por estado sin resucitar; "
      "basura/otra propuesta/otra llave/truncada "
      "veta fail-closed sin rotar y quitarla "
      "restaura la aprobacion")

# Vencida y futura: el firmante no firma, la
# compuerta rota el pendiente vencido/futuro, y
# revocar una vencida si se firma (sin tiempo).
ahora = ahora_ms()
vencida = ge.propuesta2_de(
    *SPEC, 333, 444, ahora - 400000)
futura = ge.propuesta2_de(
    *SPEC, 555, 666, ahora + 100000)
for nombre, prop in (("vencida", vencida),
                     ("futura", futura)):
    caso = Caso()
    caso.pon("gpu-efimero-propuesta.bin", prop)
    codigo, salida, salida_bin, _ = caso.firma(
        salida="salida.bin")
    assert codigo == 9, (nombre, codigo, salida)
    assert salida_bin is None, nombre
    codigo, salida, revocacion, _ = caso.firma(
        cual=2, salida="salida-rev.bin")
    assert codigo == 0 and salida == [1, 72, 328], \
        (nombre, codigo, salida)
    assert revocacion == hf.firma_revocacion_gpu(
        prop, n_pub, d_priv)
    caso.cierra()
    # Pendiente vencido/futuro con estado 0 y
    # aprobacion firmada valida: rota y veta.
    caso = Caso()
    caso.pon("gpu-efimero-propuesta.bin", prop)
    caso.pon("gpu-efimero-estado.bin",
             hf.estado_gpu_de(prop, 0))
    caso.pon("gpu-efimero-aprueba.bin",
             ge.aprobacion_de(prop))
    codigo, salida, _ = caso.gate()
    assert codigo == 7, (nombre, codigo, salida)
    nueva = reto_valido(caso)
    assert nueva != prop
    assert caso.kernel() == PREVIO
    caso.cierra()
print("vencida/futura x86: aprueba-gpu-efimero no "
      "firma exit 9 sin salida, revoca-gpu-efimero "
      "si firma el VOID-GLR, y la compuerta rota "
      "el pendiente fuera de ventana aunque la "
      "aprobacion firmada sea valida")

# Estado borrado/torcido y spec distinta rotan.
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.pon("gpu-efimero-aprueba.bin",
         ge.aprobacion_de(propuesta))
caso.pon("gpu-efimero-estado.bin", None)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert reto_valido(caso) != propuesta
caso.cierra()
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.pon("gpu-efimero-aprueba.bin",
         ge.aprobacion_de(propuesta))
caso.pon("gpu-efimero-estado.bin", b"x" * 64)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert reto_valido(caso) != propuesta
caso.cierra()
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.spec = (2, 100001, 256, -3)
caso.pon("spec.bin", hg.empaqueta(*caso.spec))
caso.pon("gpu-efimero-aprueba.bin",
         ge.aprobacion_de(propuesta))
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
nueva = reto_valido(caso, caso.spec)
assert nueva != propuesta
caso.cierra()
print("estado/spec x86: estado borrado o torcido "
      "mata la aprobacion y rota, y cambiar la "
      "spec rota a reto de la spec nueva")

# Firmantes no firman propuesta torcida: forma
# mala exit 9 sin tocar salida previa.
base_prop = ge.propuesta2_de(
    *SPEC, 777, 888, ahora_ms())


def con_campo(off, valor, refix=True):
    datos = bytearray(base_prop)
    struct.pack_into("<Q", datos, off, valor % U64)
    if refix:
        struct.pack_into("<Q", datos, 96,
                         hg.fnv1a64(bytes(datos[:96])))
    return bytes(datos)


torcidas = {
    "magia": b"VOID-GL1" + base_prop[8:],
    "version": con_campo(8, 1),
    "op": con_campo(16, 9),
    "n-cero": con_campo(24, 0),
    "bloque-no-pot2": con_campo(32, 96),
    "grid-mal": con_campo(40, 390),
    "a-cero-saxpy": con_campo(48, 0),
    "nonce-cero": con_campo(64, 0),
    "ventana": con_campo(
        88, struct.unpack_from("<Q", base_prop, 88)[0] + 1),
    "fnv-mal": con_campo(96, 12345, refix=False),
    "corta": base_prop[:103],
    "larga": base_prop + b"\0",
}
# nonce-cero de verdad: ambos en cero.
datos = bytearray(base_prop)
struct.pack_into("<Q", datos, 64, 0)
struct.pack_into("<Q", datos, 72, 0)
struct.pack_into("<Q", datos, 96,
                 hg.fnv1a64(bytes(datos[:96])))
torcidas["nonce-cero"] = bytes(datos)
for nombre, datos in torcidas.items():
    assert not hf.propuesta2_gpu_valida(datos), nombre
    for cual in (1, 2):
        caso = Caso()
        caso.pon("gpu-efimero-propuesta.bin", datos)
        caso.pon("salida.bin", PREVIO)
        codigo, salida, salida_bin, _ = caso.firma(
            cual=cual, salida="salida.bin")
        assert codigo == 9, (nombre, cual, codigo, salida)
        assert salida_bin == PREVIO, (nombre, cual)
        caso.cierra()
print(f"firmantes x86: {len(torcidas)} propuestas "
      f"torcidas (magia/version/op/n/bloque/grid/a/"
      f"nonce/ventana/FNV/largo) exit 9 en aprueba "
      f"y revoca sin tocar salida previa")

# Errores de spec: 5001/5002 exit 9, sin tocar
# kernel.lanza ni emitir reto.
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


spec_bytes = hg.empaqueta(*SPEC)
errores = {
    "corta": (spec_bytes[:55], 5001),
    "larga": (spec_bytes + b"\0", 5001),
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
    caso = Caso()
    caso.pon("spec.bin", datos)
    codigo, salida, _ = caso.gate()
    assert codigo == 9 and salida == [0, esperado], \
        (nombre, codigo, salida)
    assert caso.kernel() == PREVIO, nombre
    assert caso.propuesta() is None, nombre
    caso.cierra()
caso = Caso(spec=None)
codigo, salida, _ = caso.gate()
assert codigo == 3 and salida == []
assert caso.kernel() == PREVIO
caso.cierra()
print(f"errores x86: {len(errores)} casos 5001/5002 "
      f"exit 9 con kernel.lanza intacto y sin reto; "
      f"entrada ausente exit 3 READFILE")

# ARM simulado: flujo entero con copias
# prueba-termux, replay y revocacion.
caso, propuesta = flujo_aprobado(arm=True,
                                 rutas="termux")
codigo, salida, _ = caso.gate()
assert codigo == 7, "replay ARM"
propuesta2 = reto_valido(caso)
assert propuesta2 != propuesta
codigo, salida, revocacion, _ = caso.firma(cual=2)
assert codigo == 0 and salida == [1, 72, 328]
assert revocacion == hf.firma_revocacion_gpu(
    propuesta2, n_pub, d_priv)
codigo, salida, _ = caso.gate()
assert codigo == 7
assert caso.estado() == hf.estado_gpu_de(
    propuesta2, 2)
caso.cierra()
caso = Caso(arm=True)
caso.gate()
propuesta = reto_valido(caso)
codigo, salida, aprobacion, _ = caso.firma()
assert codigo == 0 and salida == [1, 104, 360]
assert aprobacion == ge.aprobacion_de(propuesta)
codigo, salida, _ = caso.gate()
assert codigo == 0
assert caso.kernel() == gl.recibo_esperado(*SPEC)
caso.cierra()
print("ARM simulado: reto/firma/aprueba/replay/"
      "revocacion con copias prueba-termux byte a "
      "byte contra oraculo")

# Rechazos de compilacion sin llaves de efecto
# en los tres programas, x86+ARM gen0/gen1.
def grafo_de(prog):
    return voidc.encode(voidc.de_signos(prog.signos()))


sin_gate = lambda *fuera: [d for d in ge.LLAVES
                           if d not in fuera]
llaves_apr = ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
              "LLAVE_ARCHIVO_ESCRIBIR", "LLAVE_TIEMPO"]
llaves_rev = ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
              "LLAVE_ARCHIVO_ESCRIBIR"]
sin_apr = lambda *fuera: [d for d in llaves_apr
                          if d not in fuera]
sin_rev = lambda *fuera: [d for d in llaves_rev
                          if d not in fuera]
casos_malos = {}
for etiqueta, llaves in (
        ("sin-disco-leer", sin_gate("LLAVE_DISCO_LEER")),
        ("sin-archivo-leer",
         sin_gate("LLAVE_ARCHIVO_LEER")),
        ("sin-archivo-escribir",
         sin_gate("LLAVE_ARCHIVO_ESCRIBIR")),
        ("sin-azar", sin_gate("LLAVE_AZAR")),
        ("sin-tiempo", sin_gate("LLAVE_TIEMPO")),
        ("sin-llaves", [])):
    casos_malos["gate-" + etiqueta] = grafo_de(
        ge.construye(llaves=llaves))
for etiqueta, llaves in (
        ("sin-disco-leer", sin_apr("LLAVE_DISCO_LEER")),
        ("sin-archivo-leer",
         sin_apr("LLAVE_ARCHIVO_LEER")),
        ("sin-archivo-escribir",
         sin_apr("LLAVE_ARCHIVO_ESCRIBIR")),
        ("sin-tiempo", sin_apr("LLAVE_TIEMPO"))):
    casos_malos["aprueba-" + etiqueta] = grafo_de(
        hf.construye_aprueba_gpu_efimero(llaves=llaves))
for etiqueta, llaves in (
        ("sin-disco-leer", sin_rev("LLAVE_DISCO_LEER")),
        ("sin-archivo-leer",
         sin_rev("LLAVE_ARCHIVO_LEER")),
        ("sin-archivo-escribir",
         sin_rev("LLAVE_ARCHIVO_ESCRIBIR"))):
    casos_malos["revoca-" + etiqueta] = grafo_de(
        hf.construye_revoca_gpu_efimero(llaves=llaves))
nodos_gate = PROGRAMAS["gpu-lanza-efimero"][1]
grafo_gate = PROGRAMAS["gpu-lanza-efimero"][2]
casos_malos["gate-con-sin-disco"] = voidc.encode(
    voidc.con_huella(
        [n for n in nodos_gate if n[0] != O["HUELLA"]]
        + [(O["SIN_DISCO"], 0, 0)]))
casos_malos["gate-con-sin-azar"] = voidc.encode(
    voidc.con_huella(
        [n for n in nodos_gate if n[0] != O["HUELLA"]]
        + [(O["SIN_AZAR"], 0, 0)]))
casos_malos["gate-huella"] = grafo_gate[:-2] + bytes(
    [grafo_gate[-2] ^ 1]) + grafo_gate[-1:]
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    ruta = "/tmp/void-v113-rechazo"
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
      f"{len(casos_malos)} casos (compuerta sin "
      f"disco.leer/archivo.leer/archivo.escribir/"
      f"azar/tiempo, firmantes sin llaves de "
      f"efecto, SIN_DISCO/SIN_AZAR y huella), "
      f"exit 9, intacto")

# Bench honesto: aprobado con verificacion RSA y
# consumo, veto que emite reto, firmar en void,
# oraculo Python en proceso y ARM simulado.
spec_bench = (2, 1000000, 256, -3)
tiempos_ok, tiempos_veto, tiempos_firma = [], [], []
tiempos_py = []
for _ in range(5):
    caso = Caso(spec_bench)
    codigo, salida, ms = caso.gate()
    assert codigo == 7
    tiempos_veto.append(ms)
    propuesta = reto_valido(caso, spec_bench)
    caso.pon("gpu-efimero-aprueba.bin",
             ge.aprobacion_de(propuesta))
    codigo, salida, ms = caso.gate()
    assert codigo == 0
    assert caso.kernel() == gl.recibo_esperado(
        *spec_bench)
    tiempos_ok.append(ms)
    caso.cierra()
caso = Caso(spec_bench)
caso.gate()
propuesta = reto_valido(caso, spec_bench)
aprob_bench = ge.aprobacion_de(propuesta)
for _ in range(5):
    codigo, salida, salida_bin, ms = caso.firma()
    assert codigo == 0 and salida_bin == aprob_bench
    tiempos_firma.append(ms)
caso.cierra()
for _ in range(9):
    t0 = time.perf_counter()
    assert hf.verifica_aprobacion2_gpu(
        aprob_bench, n_pub)
    tiempos_py.append((time.perf_counter() - t0) * 1000)
caso = Caso(spec_bench, arm=True)
caso.gate()
propuesta = reto_valido(caso, spec_bench)
caso.pon("gpu-efimero-aprueba.bin",
         ge.aprobacion_de(propuesta))
codigo, salida, ms_arm = caso.gate()
assert codigo == 0
assert caso.kernel() == gl.recibo_esperado(*spec_bench)
caso.cierra()
print(f"bench saxpy n=1000000: void x86 aprobado "
      f"efimero con RSA y consumo proceso entero "
      f"mediana {statistics.median(tiempos_ok):.2f} "
      f"ms, veto que emite reto mediana "
      f"{statistics.median(tiempos_veto):.2f} ms, "
      f"aprueba-gpu-efimero firmar mediana "
      f"{statistics.median(tiempos_firma):.2f} ms, "
      f"Python en proceso verificar mediana "
      f"{statistics.median(tiempos_py):.3f} ms, ARM "
      f"simulado aprobado {ms_arm:.1f} ms "
      f"(simulador, no Termux nativo; sin GPU no "
      f"hay kernel que cronometrar)")

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 120
assert cuenta["bytes_signos"] == 8816023, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); autoria "
      f"src {cuenta['bytes_src_autoria']} B, eco "
      f"{cuenta['bytes_eco_autoria']} B, pruebas "
      f"{cuenta['bytes_pruebas']} B, docs "
      f"{cuenta['bytes_docs']} B")
print("VERIFICACION v113 OK")
