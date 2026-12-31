#!/usr/bin/env python3
# void v115: compuerta de aprobacion pa' la spec
# GPU v2 f32 en signos sin op nuevo.
# eco/gpu2-lanza-efimero valida la especificacion
# VOID-GPU version 2 de 72 B (op 5..11 de v114)
# con disco.leer y emite reto VOID-G2P de 120 B
# (nonce 128 bits de AZAR, ventana monotonica
# exacta 300000 ms con TIEMPO), estado VOID-G2E
# pendiente/consumida/revocada en el cwd que rota
# el reto al consumir/revocar/vencer y mata el
# replay; eco/aprueba-gpu2-efimero no firma
# vencida ni futura y eco/revoca-gpu2-efimero
# firma el registro VOID-G2R ligado a nonce/
# ventana/huellas, ambas firmas RSA-2048/SHA-256
# verificadas en signos con publica fijada antes
# de escribir kernel2.lanza VOID-G2L de 88 B.
# Verifica catalogo/cuenta y regresion v114 de
# catalogo (122 programas y 8902637 B de v114 mas
# los tres nuevos, viejos gpu-lanza-efimero/
# aprueba-gpu-efimero/revoca-gpu-efimero/gpu2-ptx/
# gpu2-spirv/gpu-lanza-firmado nodo a nodo
# intactos), flujo veto->reto->firma->aprobado->
# replay contra oraculo byte a byte, los 7 ops
# con bordes, revocacion, vencida/futura, otra
# llave, vetos (incluida la aprobacion v1 v113,
# que no calza en la compuerta v2 ni al reves),
# errores de spec v2 y de propuesta, ARM
# gen0/gen1 byte a byte con copias prueba-termux,
# punto fijo x86/ARM, rechazos sin llaves de
# efecto y bench honesto. Honesto: no hay GPU ni
# driver, nada se lanza de verdad y ningun kernel
# f32 se ejecuto; el estado vive en archivos del
# cwd y restaurar una foto vieja del cwd entero
# resucita el replay. La regresion v114 aqui es
# de catalogo/cuenta y viejos intactos, no la
# suite v114 completa encadenada. Sin emojis.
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
import hace_gpu as hg, hace_gpu2 as g2
import hace_gpu2_spirv as gs
import hace_gpu_lanza as gl
import hace_gpu_firmado as gf
import hace_gpu_efimero as ge
import hace_gpu2_efimero as g2e
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS
U64 = 1 << 64
n_pub, e_pub, d_priv = hf.lee_llave()


def ahora_ms():
    return time.clock_gettime_ns(
        time.CLOCK_MONOTONIC) // 1000000


entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 125, len(entradas)
assert cuenta["bytes_signos"] == 9028200, cuenta
assert cuenta["programas_signos"] == 125, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
ESPERADO = {
    "aprueba-gpu2-efimero": (
        4006, 37983,
        "tiempo,archivo.leer,archivo.escribir,"
        "disco.leer,memoria-indexada"),
    "revoca-gpu2-efimero": (
        4061, 38609,
        "archivo.leer,archivo.escribir,disco.leer,"
        "memoria-indexada"),
    "gpu2-lanza-efimero": (
        4777, 48971,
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

# Regresion v114 de catalogo: 122 programas y
# 8902637 B siguen, los tres nuevos suman, y los
# viejos clave quedan nodo a nodo intactos.
assert len(entradas) - 3 == 122
assert cuenta["bytes_signos"] - sum(
    v[1] for v in ESPERADO.values()) == 8902637
for nombre, prog in (
        ("gpu-lanza-efimero", ge.construye()),
        ("aprueba-gpu-efimero",
         hf.construye_aprueba_gpu_efimero()),
        ("revoca-gpu-efimero",
         hf.construye_revoca_gpu_efimero()),
        ("gpu2-ptx", g2.construye()),
        ("gpu2-spirv", gs.construye()),
        ("gpu-lanza-firmado", gf.construye())):
    assert prog.signos() + "\n" == open(
        os.path.join(ECO, nombre + ".signos"),
        encoding="utf-8").read(), nombre
lineas_cat = open(os.path.join(ECO, "catalogo.eco"),
                  encoding="utf-8").read().splitlines()
assert len(lineas_cat) == 126, len(lineas_cat)
for nombre in ("eco/aprueba-gpu2-efimero|",
               "eco/revoca-gpu2-efimero|",
               "eco/gpu2-lanza-efimero|",
               "eco/gpu-lanza-efimero|",
               "eco/gpu2-ptx|", "eco/gpu2-spirv|"):
    assert any(l.startswith(nombre) for l in lineas_cat)
print("regresion v114 catalogo: 122 programas y "
      "8902637 B de v114 + aprueba-gpu2-efimero "
      "37983 B + revoca-gpu2-efimero 38609 B + "
      "gpu2-lanza-efimero 48971 B = 125 y 9028200 B, "
      "gpu-lanza-efimero/aprueba-gpu-efimero/"
      "revoca-gpu-efimero/gpu2-ptx/gpu2-spirv/"
      "gpu-lanza-firmado nodo a nodo intactos")

PROGRAMAS = {}
for nombre, prog in (
        ("aprueba-gpu2-efimero",
         hf.construye_aprueba_gpu2_efimero()),
        ("revoca-gpu2-efimero",
         hf.construye_revoca_gpu2_efimero()),
        ("gpu2-lanza-efimero", g2e.construye())):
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
    if nombre == "gpu2-lanza-efimero":
        for presente in ("AZAR", "LLAVE_AZAR", "TIEMPO",
                         "LLAVE_TIEMPO",
                         "HUMANO_APRUEBA",
                         "SIN_RED_ENVIAR"):
            assert O[presente] in ops, (nombre, presente)
        assert O["SIN_AZAR"] not in ops
    elif nombre == "aprueba-gpu2-efimero":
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
             if nombre == "gpu2-lanza-efimero" else
             " + tiempo"
             if nombre == "aprueba-gpu2-efimero" else "")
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
with open("/tmp/sim_arm64_v115.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v115",
                "/tmp/sim_arm64_v115.c"], check=True)
SIM = "/tmp/sim_arm64_v115"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v115-{nombre}.grafo"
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
         encoding="utf-8").read(), "/tmp/void-v115-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
ELF_X86 = {}
for nombre, (signos, nodos, grafo) in PROGRAMAS.items():
    cadena = f"/tmp/void-v115-{nombre}"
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
GEN1 = "/tmp/void-v115-gen1-arm64"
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
GEN2 = "/tmp/void-v115-gen2-arm64"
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
PREVIO = b"lanza2-viejo-no-tocar"
# Spec v2: (op, d0, bloque, a_bits, d1, d2).
SPEC = (9, 128, 256, 0, 128, 128)


class Caso:
    # Sesion con estado en un cwd temporal: spec,
    # kernel2.lanza previo y los cuatro archivos
    # efimeros viven entre corridas, como en uso.
    def __init__(self, spec=SPEC, arm=False,
                 rutas=None, previo=PREVIO):
        self.td = tempfile.mkdtemp(
            prefix="void-v115-")
        self.spec = spec
        self.arm = arm
        base = TERMUX if rutas == "termux" else ECO
        sufijo = "-arm64" if arm else ""
        self.rutas = (
            os.path.join(base,
                         "gpu2-lanza-efimero" + sufijo),
            os.path.join(base,
                         "aprueba-gpu2-efimero" + sufijo),
            os.path.join(base,
                         "revoca-gpu2-efimero" + sufijo))
        self.pon("spec.bin",
                 g2.empaqueta(*spec) if spec else None)
        if previo is not None:
            self.pon("kernel2.lanza", previo)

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
        return self.lee("gpu2-efimero-propuesta.bin")

    def estado(self):
        return self.lee("gpu2-efimero-estado.bin")

    def kernel(self):
        return self.lee("kernel2.lanza")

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
            salida = ("gpu2-efimero-aprueba.bin"
                      if cual == 1
                      else "gpu2-efimero-revoca.bin")
        cabecera = ("VOID-APRUEBA-GPU2-EFIMERO1"
                    if cual == 1 else
                    "VOID-REVOCA-GPU2-EFIMERO1")
        self.pon("clave.txt", clave)
        self.pon("config", (
            f"{cabecera}\ngpu2-efimero-propuesta.bin\n"
            f"clave.txt\n{salida}\n").encode())
        codigo, salida_nums, ms = self.corre(cual, "config")
        return codigo, salida_nums, self.lee(salida), ms

    def cierra(self):
        shutil.rmtree(self.td, ignore_errors=True)


def reto_valido(caso, spec=SPEC):
    # La propuesta pendiente es VOID-G2P exacta de
    # esta spec v2, vigente, con estado 0 que calza.
    propuesta = caso.propuesta()
    assert propuesta is not None
    assert hf.propuesta_gpu2_valida(propuesta)
    campos = struct.unpack("<15Q", propuesta)
    op, d0, bloque, a, d1, d2 = spec
    assert campos[2:10] == (
        op, d0, bloque, g2e.grid_de(op, d0, bloque, d1),
        a & 0xFFFFFFFF, d1, d2,
        g2e.huella_spec(g2.empaqueta(*spec))), campos
    assert campos[10] or campos[11]
    assert campos[13] - campos[12] == 300000
    assert campos[12] <= ahora_ms() <= campos[13]
    assert caso.estado() == hf.estado_gpu2_de(
        propuesta, 0)
    return propuesta


def flujo_aprobado(spec=SPEC, arm=False, rutas=None):
    caso = Caso(spec, arm=arm, rutas=rutas)
    try:
        codigo, salida, _ = caso.gate()
        assert codigo == 7, (codigo, salida)
        propuesta = reto_valido(caso, spec)
        assert salida == g2e.salida_esperada(
            *spec, propuesta, aprobado=False), salida
        assert caso.kernel() == PREVIO
        caso.pon("gpu2-efimero-aprueba.bin",
                 g2e.aprobacion_de(propuesta))
        codigo, salida, _ = caso.gate()
        assert codigo == 0, (codigo, salida)
        assert salida == g2e.salida_esperada(
            *spec, propuesta, aprobado=True), salida
        assert caso.kernel() == g2e.recibo_esperado(*spec)
        assert hf.recibo_gpu2_valido(caso.kernel())
        assert caso.estado() == hf.estado_gpu2_de(
            propuesta, 1)
        return caso, propuesta
    except Exception:
        caso.cierra()
        raise


# Flujo entero x86: veto emite reto, veto sin
# firma idempotente (mismo nonce), aprueba-gpu2-
# efimero firma en void, compuerta aprueba y
# consume, replay de la misma aprobacion rota.
caso = Caso()
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
propuesta = reto_valido(caso)
assert salida == g2e.salida_esperada(
    *SPEC, propuesta, aprobado=False)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.propuesta() == propuesta
assert caso.estado() == hf.estado_gpu2_de(propuesta, 0)
codigo, salida, aprobacion, _ = caso.firma()
assert codigo == 0 and salida == [1, 120, 376], salida
assert aprobacion == g2e.aprobacion_de(propuesta)
assert hf.verifica_aprobacion_gpu2(aprobacion, n_pub)
codigo, salida, _ = caso.gate()
assert codigo == 0, (codigo, salida)
assert salida == g2e.salida_esperada(
    *SPEC, propuesta, aprobado=True)
assert caso.kernel() == g2e.recibo_esperado(*SPEC)
assert caso.estado() == hf.estado_gpu2_de(propuesta, 1)
kernel_ok = caso.kernel()
codigo, salida, _ = caso.gate()
assert codigo == 7, "replay"
propuesta2 = reto_valido(caso)
assert propuesta2 != propuesta
assert salida == g2e.salida_esperada(
    *SPEC, propuesta2, aprobado=False)
assert caso.kernel() == kernel_ok
caso.cierra()
print("flujo x86: veto emite reto VOID-G2P vigente "
      "con estado 0, veto sin firma idempotente, "
      "aprueba-gpu2-efimero firma en void "
      "(1 120 376) byte a byte contra oraculo RSA, "
      "compuerta aprueba, consume estado 1 antes "
      "de kernel2.lanza VOID-G2L y el replay de la "
      "misma aprobacion veta y rota a reto fresco")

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
                ("firma.bin", aprobacion[120:])):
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
    print("OpenSSL verifica la aprobacion GPU v2 "
          "efimera hecha en void: Verified OK")

# Los 7 ops f32 con bordes aprobados con firma
# oraculo, y aleatorio determinista: cada flujo
# emite reto, firma el reto exacto y aprueba una
# sola vez.
for spec in ((5, 1, 32, 0, 0, 0),
             (5, 33, 32, 0, 0, 0),
             (6, 999, 32, g2.bits_f32(2.5), 0, 0),
             (6, 100000, 256, g2.bits_f32(-1.5), 0, 0),
             (7, 12345, 128, 0, 0, 0),
             (8, 16777216, 512, 1, 0, 0),
             (8, 7, 64, g2.bits_f32(-0.5), 0, 0),
             (9, 1, 32, 0, 1, 1),
             (9, 4096, 1024, 0, 16, 16),
             (9, 4096, 32, 0, 4096, 1),
             (10, 16777216, 1024, 0, 0, 0),
             (11, 7, 64, 0, 0, 0)):
    caso, _ = flujo_aprobado(spec)
    caso.cierra()
print("ops x86 aprobadas efimeras v2: suma/saxpy/"
      "relu/escala f32, matmul y reducciones suma/"
      "max, bordes d0/dimensiones/bloque/a/grid "
      "(reduccion grid 1), kernel2.lanza VOID-G2L "
      "byte a byte")
azar = random.Random(115)
for _ in range(8):
    op = azar.choice((5, 6, 7, 8, 9, 10, 11))
    bloque = azar.choice((32, 64, 128, 256, 512, 1024))
    if op == 9:
        spec = (op, azar.randrange(1, 513), bloque, 0,
                azar.randrange(1, 513),
                azar.randrange(1, 513))
    else:
        a = azar.choice((g2.bits_f32(0.25),
                         g2.bits_f32(-3.75), 1,
                         0x7F7FFFFF)) \
            if op in (6, 8) else 0
        spec = (op, azar.randrange(1, hg.N_MAX + 1),
                bloque, a, 0, 0)
    caso, _ = flujo_aprobado(spec)
    caso.cierra()
print("aleatorio semilla 115 x86: 8 especificaciones "
      "v2 aprobadas efimeras exactas contra oraculo")

# Vetos de aprobacion: sin firma, firma de otro
# reto/spec, alterada, propuesta torcida con FNV
# recalculado, truncada/larga/basura, aprobacion
# v1 efimera v113 y aprobacion firmada v112. El
# reto pendiente y el estado quedan intactos.
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
buena = g2e.aprobacion_de(propuesta)
alterada = bytearray(buena)
alterada[200] ^= 1
prop_torcida = bytearray(propuesta)
struct.pack_into("<Q", prop_torcida, 80,
                 struct.unpack_from(
                     "<Q", propuesta, 80)[0] ^ 1)
struct.pack_into("<Q", prop_torcida, 112,
                 hg.fnv1a64(bytes(prop_torcida[:112])))
otro_reto = g2e.propuesta_de(
    *SPEC, 111, 222, ahora_ms())
vetos = {
    "firma-otro-reto": g2e.aprobacion_de(otro_reto),
    "firma-alterada": bytes(alterada),
    "propuesta-torcida-fnv": bytes(prop_torcida)
        + buena[120:],
    "truncada": buena[:375],
    "larga": buena + b"\0",
    "basura": b"si, lanza" * 42,
    "vacia": b"",
    "aprobacion-v113": ge.aprobacion_de(
        ge.propuesta2_de(2, 100000, 256, -3,
                         111, 222, ahora_ms())),
    "aprobacion-v112": gf.aprobacion_de(2, 100000,
                                        256, -3),
}
for nombre, aprob in vetos.items():
    caso.pon("gpu2-efimero-aprueba.bin", aprob)
    codigo, salida, _ = caso.gate()
    assert codigo == 7, (nombre, codigo, salida)
    assert salida == g2e.salida_esperada(
        *SPEC, propuesta, aprobado=False), nombre
    assert caso.kernel() == PREVIO, nombre
    assert caso.propuesta() == propuesta, nombre
    assert caso.estado() == hf.estado_gpu2_de(
        propuesta, 0), nombre
caso.pon("gpu2-efimero-aprueba.bin", None)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert caso.propuesta() == propuesta
# Y la buena todavia aprueba tras los vetos.
caso.pon("gpu2-efimero-aprueba.bin", buena)
codigo, salida, _ = caso.gate()
assert codigo == 0 and caso.kernel() == \
    g2e.recibo_esperado(*SPEC)
caso.cierra()
print(f"vetos x86: {len(vetos) + 1} casos (otro "
      f"reto, alterada, propuesta torcida con FNV "
      f"recalculado, truncada/larga/basura, "
      f"aprobacion v1 v113 y v112, sin firma) exit "
      f"7 con reto/estado/kernel2.lanza intactos, "
      f"y la aprobacion buena aprueba despues")

# Cruce de formatos: el firmante v1 no firma la
# propuesta v2 y los firmantes v2 no firman la
# propuesta v1 VOID-GL2.
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.pon("clave.txt", CLAVE)
caso.pon("config", (
    "VOID-APRUEBA-GPU-EFIMERO1\n"
    "gpu2-efimero-propuesta.bin\nclave.txt\n"
    "salida.bin\n").encode())
r = subprocess.run(
    [os.path.join(ECO, "aprueba-gpu-efimero"),
     "config"], capture_output=True, text=True,
    cwd=caso.td, timeout=300)
assert r.returncode == 9, (r.returncode, r.stdout)
assert caso.lee("salida.bin") is None
caso.pon("gpu2-efimero-propuesta.bin",
         ge.propuesta2_de(2, 100000, 256, -3,
                          111, 222, ahora_ms()))
for cual in (1, 2):
    codigo, salida, salida_bin, _ = caso.firma(
        cual=cual, salida="salida.bin")
    assert codigo == 9, (cual, codigo, salida)
    assert salida_bin is None, cual
caso.cierra()
print("cruce v1/v2 x86: aprueba-gpu-efimero v113 "
      "no firma la propuesta VOID-G2P y los "
      "firmantes v2 no firman la VOID-GL2, exit 9 "
      "sin salida")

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
assert aprob_otra == hf.firma_propuesta_gpu2(
    propuesta, n2, d2)
assert hf.verifica_aprobacion_gpu2(aprob_otra, n2)
assert not hf.verifica_aprobacion_gpu2(aprob_otra, n_pub)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert caso.propuesta() == propuesta
caso.cierra()
print("otra llave x86: aprueba-gpu2-efimero firma "
      "exacto con ella, la compuerta veta exit 7 "
      "porque la publica fijada en el grafo no calza")

# Revocacion: valida graba estado 2 y veta sin
# rotar; borrarla no resucita (siguiente corrida
# rota por estado); basura/otra propuesta/otra
# llave veta sin rotar y quitarla restaura.
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.pon("gpu2-efimero-aprueba.bin",
         g2e.aprobacion_de(propuesta))
codigo, salida, revocacion, _ = caso.firma(cual=2)
assert codigo == 0 and salida == [1, 72, 328], salida
assert revocacion == hf.firma_revocacion_gpu2(
    propuesta, n_pub, d_priv)
assert hf.verifica_revocacion_gpu2(
    revocacion, propuesta, n_pub)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert caso.propuesta() == propuesta
assert caso.estado() == hf.estado_gpu2_de(propuesta, 2)
caso.pon("gpu2-efimero-revoca.bin", None)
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
        ("otra-propuesta", hf.firma_revocacion_gpu2(
            otro_reto, n_pub, d_priv)),
        ("otra-llave", hf.firma_revocacion_gpu2(
            propuesta, n2, d2)),
        ("revocacion-v113", hf.firma_revocacion_gpu(
            ge.propuesta2_de(2, 100000, 256, -3,
                             111, 222, ahora_ms()),
            n_pub, d_priv)),
        ("truncada", hf.firma_revocacion_gpu2(
            propuesta, n_pub, d_priv)[:327])):
    caso.pon("gpu2-efimero-revoca.bin", rev)
    codigo, salida, _ = caso.gate()
    assert codigo == 7, (nombre, codigo, salida)
    assert caso.kernel() == PREVIO, nombre
    assert caso.propuesta() == propuesta, nombre
    assert caso.estado() == hf.estado_gpu2_de(
        propuesta, 0), nombre
caso.pon("gpu2-efimero-revoca.bin", None)
caso.pon("gpu2-efimero-aprueba.bin",
         g2e.aprobacion_de(propuesta))
codigo, salida, _ = caso.gate()
assert codigo == 0 and caso.kernel() == \
    g2e.recibo_esperado(*SPEC)
caso.cierra()
print("revocacion x86: VOID-G2R firmada en void "
      "(1 72 328) graba estado 2 y veta sin rotar, "
      "borrarla rota por estado sin resucitar; "
      "basura/otra propuesta/otra llave/"
      "revocacion v1 v113/truncada veta fail-closed "
      "sin rotar y quitarla restaura la aprobacion")

# Vencida y futura: el firmante no firma, la
# compuerta rota el pendiente vencido/futuro, y
# revocar una vencida si se firma (sin tiempo).
ahora = ahora_ms()
vencida = g2e.propuesta_de(
    *SPEC, 333, 444, ahora - 400000)
futura = g2e.propuesta_de(
    *SPEC, 555, 666, ahora + 100000)
for nombre, prop in (("vencida", vencida),
                     ("futura", futura)):
    caso = Caso()
    caso.pon("gpu2-efimero-propuesta.bin", prop)
    codigo, salida, salida_bin, _ = caso.firma(
        salida="salida.bin")
    assert codigo == 9, (nombre, codigo, salida)
    assert salida_bin is None, nombre
    codigo, salida, revocacion, _ = caso.firma(
        cual=2, salida="salida-rev.bin")
    assert codigo == 0 and salida == [1, 72, 328], \
        (nombre, codigo, salida)
    assert revocacion == hf.firma_revocacion_gpu2(
        prop, n_pub, d_priv)
    caso.cierra()
    # Pendiente vencido/futuro con estado 0 y
    # aprobacion firmada valida: rota y veta.
    caso = Caso()
    caso.pon("gpu2-efimero-propuesta.bin", prop)
    caso.pon("gpu2-efimero-estado.bin",
             hf.estado_gpu2_de(prop, 0))
    caso.pon("gpu2-efimero-aprueba.bin",
             g2e.aprobacion_de(prop))
    codigo, salida, _ = caso.gate()
    assert codigo == 7, (nombre, codigo, salida)
    nueva = reto_valido(caso)
    assert nueva != prop
    assert caso.kernel() == PREVIO
    caso.cierra()
print("vencida/futura x86: aprueba-gpu2-efimero "
      "no firma exit 9 sin salida, revoca-gpu2-"
      "efimero si firma el VOID-G2R, y la "
      "compuerta rota el pendiente fuera de "
      "ventana aunque la aprobacion sea valida")

# Estado borrado/torcido y spec distinta rotan.
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.pon("gpu2-efimero-aprueba.bin",
         g2e.aprobacion_de(propuesta))
caso.pon("gpu2-efimero-estado.bin", None)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert reto_valido(caso) != propuesta
caso.cierra()
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.pon("gpu2-efimero-aprueba.bin",
         g2e.aprobacion_de(propuesta))
caso.pon("gpu2-efimero-estado.bin", b"x" * 64)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert reto_valido(caso) != propuesta
caso.cierra()
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.spec = (9, 128, 256, 0, 129, 128)
caso.pon("spec.bin", g2.empaqueta(*caso.spec))
caso.pon("gpu2-efimero-aprueba.bin",
         g2e.aprobacion_de(propuesta))
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
nueva = reto_valido(caso, caso.spec)
assert nueva != propuesta
caso.cierra()
print("estado/spec x86: estado borrado o torcido "
      "mata la aprobacion y rota, y cambiar la "
      "spec v2 (d1 del matmul) rota a reto nuevo")

# Firmantes no firman propuesta torcida: forma
# mala exit 9 sin tocar salida previa.
base_prop = g2e.propuesta_de(
    *SPEC, 777, 888, ahora_ms())
base_saxpy = g2e.propuesta_de(
    6, 1000, 256, g2.bits_f32(2.5), 0, 0,
    777, 888, ahora_ms())


def con_campo(base, off, valor, refix=True):
    datos = bytearray(base)
    struct.pack_into("<Q", datos, off, valor % U64)
    if refix:
        struct.pack_into("<Q", datos, 112,
                         hg.fnv1a64(bytes(datos[:112])))
    return bytes(datos)


torcidas = {
    "magia-v1": b"VOID-GL2" + base_prop[8:],
    "version": con_campo(base_prop, 8, 1),
    "op-v1": con_campo(base_prop, 16, 4),
    "op-reservada": con_campo(base_prop, 16, 12),
    "d0-cero": con_campo(base_prop, 24, 0),
    "bloque-no-pot2": con_campo(base_prop, 32, 96),
    "grid-mal": con_campo(base_prop, 40, 63),
    "a-en-matmul": con_campo(
        base_prop, 48, g2.bits_f32(1.0)),
    "d1-cero-matmul": con_campo(base_prop, 56, 0),
    "trabajo-grande": con_campo(
        con_campo(base_prop, 24, 4096), 56, 4096),
    "a-cero-saxpy": con_campo(base_saxpy, 48, 0),
    "a-inf-saxpy": con_campo(base_saxpy, 48, 0x7F800000),
    "a-altos-saxpy": con_campo(
        base_saxpy, 48,
        g2.bits_f32(2.5) | (1 << 32)),
    "d1-en-saxpy": con_campo(base_saxpy, 56, 1),
    "ventana": con_campo(
        base_prop, 104,
        struct.unpack_from("<Q", base_prop, 104)[0] + 1),
    "fnv-mal": con_campo(base_prop, 112, 12345,
                         refix=False),
    "corta": base_prop[:119],
    "larga": base_prop + b"\0",
}
# trabajo-grande de verdad: 4096x4096x128 pasa el
# tope; grid tambien deja de calzar, igual invalida.
datos = bytearray(base_prop)
struct.pack_into("<Q", datos, 80, 0)
struct.pack_into("<Q", datos, 88, 0)
struct.pack_into("<Q", datos, 112,
                 hg.fnv1a64(bytes(datos[:112])))
torcidas["nonce-cero"] = bytes(datos)
for nombre, datos in torcidas.items():
    assert not hf.propuesta_gpu2_valida(datos), nombre
    for cual in (1, 2):
        caso = Caso()
        caso.pon("gpu2-efimero-propuesta.bin", datos)
        caso.pon("salida.bin", PREVIO)
        codigo, salida, salida_bin, _ = caso.firma(
            cual=cual, salida="salida.bin")
        assert codigo == 9, (nombre, cual, codigo, salida)
        assert salida_bin == PREVIO, (nombre, cual)
        caso.cierra()
print(f"firmantes x86: {len(torcidas)} propuestas "
      f"torcidas (magia/version/op/d0/bloque/grid/"
      f"a/d1/trabajo/nonce/ventana/FNV/largo) exit "
      f"9 en aprueba y revoca sin tocar salida")

# Errores de spec v2: 5001/5002 exit 9, sin tocar
# kernel2.lanza ni emitir reto.
def con_spec(op=9, d0=128, bloque=256, a=0, d1=128,
             d2=128, magia=None, version=None,
             reservado=None):
    datos = bytearray(g2.empaqueta(
        op if 5 <= op <= 11 else 9,
        d0 if 1 <= d0 <= 4096 else 128,
        bloque if bloque in (32, 64, 128, 256, 512, 1024)
        else 256,
        a if op in (6, 8) else 0,
        d1 if op == 9 else 0, d2 if op == 9 else 0))
    for off, valor in ((16, op), (24, d0), (32, bloque),
                       (40, a), (48, d1), (56, d2)):
        if valor != struct.unpack_from(
                "<Q", datos, off)[0]:
            struct.pack_into("<Q", datos, off,
                             valor % U64)
    if magia is not None:
        struct.pack_into("<Q", datos, 0, magia % U64)
    if version is not None:
        struct.pack_into("<Q", datos, 8, version % U64)
    if reservado is not None:
        struct.pack_into("<Q", datos, 64,
                         reservado % U64)
    return bytes(datos)


spec_bytes = g2.empaqueta(*SPEC)
errores = {
    "corta": (spec_bytes[:71], 5001),
    "larga": (spec_bytes + b"\0", 5001),
    "spec-v1": (hg.empaqueta(2, 100000, 256, -3), 5001),
    "magia": (con_spec(magia=123), 5001),
    "version-1": (con_spec(version=1), 5001),
    "version-3": (con_spec(version=3), 5001),
    "reservado": (con_spec(reservado=1), 5001),
    "op-cero": (con_spec(op=0), 5002),
    "op-v1": (con_spec(op=4), 5002),
    "op-reservada": (con_spec(op=12), 5002),
    "d0-cero": (con_spec(d0=0), 5002),
    "n-grande": (con_spec(op=5, d0=hg.N_MAX + 1,
                          d1=0, d2=0), 5002),
    "bloque-chico": (con_spec(bloque=16), 5002),
    "bloque-no-pot2": (con_spec(bloque=96), 5002),
    "d1-en-suma": (con_spec(op=5, d0=100, d1=1, d2=0),
                   5002),
    "a-en-suma": (con_spec(op=5, d0=100, d1=0, d2=0,
                           a=g2.bits_f32(1.0)), 5002),
    "a-cero-saxpy": (con_spec(op=6, d0=100, d1=0, d2=0,
                              a=0), 5002),
    "a-menos-cero": (con_spec(op=8, d0=100, d1=0, d2=0,
                              a=0x80000000), 5002),
    "a-inf": (con_spec(op=6, d0=100, d1=0, d2=0,
                       a=0x7F800000), 5002),
    "a-nan": (con_spec(op=6, d0=100, d1=0, d2=0,
                       a=0x7FC00000), 5002),
    "a-altos": (con_spec(op=6, d0=100, d1=0, d2=0,
                         a=g2.bits_f32(2.5)
                         | (1 << 32)), 5002),
    "matmul-d1-cero": (con_spec(d1=0), 5002),
    "matmul-dim-grande": (con_spec(d0=4097), 5002),
    "matmul-trabajo": (con_spec(d0=4096, d1=4096,
                                d2=4096), 5002),
    "a-en-matmul": (con_spec(a=g2.bits_f32(1.0)), 5002),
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
      f"exit 9 con kernel2.lanza intacto y sin "
      f"reto (incluida la spec v1 de 56 B); entrada "
      f"ausente exit 3 READFILE")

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
assert revocacion == hf.firma_revocacion_gpu2(
    propuesta2, n_pub, d_priv)
codigo, salida, _ = caso.gate()
assert codigo == 7
assert caso.estado() == hf.estado_gpu2_de(
    propuesta2, 2)
caso.cierra()
caso = Caso(arm=True)
caso.gate()
propuesta = reto_valido(caso)
codigo, salida, aprobacion, _ = caso.firma()
assert codigo == 0 and salida == [1, 120, 376]
assert aprobacion == g2e.aprobacion_de(propuesta)
codigo, salida, _ = caso.gate()
assert codigo == 0
assert caso.kernel() == g2e.recibo_esperado(*SPEC)
caso.cierra()
print("ARM simulado: reto/firma/aprueba/replay/"
      "revocacion con copias prueba-termux byte a "
      "byte contra oraculo")

# Rechazos de compilacion sin llaves de efecto
# en los tres programas, x86+ARM gen0/gen1.
def grafo_de(prog):
    return voidc.encode(voidc.de_signos(prog.signos()))


sin_gate = lambda *fuera: [d for d in g2e.LLAVES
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
        g2e.construye(llaves=llaves))
for etiqueta, llaves in (
        ("sin-disco-leer", sin_apr("LLAVE_DISCO_LEER")),
        ("sin-archivo-leer",
         sin_apr("LLAVE_ARCHIVO_LEER")),
        ("sin-archivo-escribir",
         sin_apr("LLAVE_ARCHIVO_ESCRIBIR")),
        ("sin-tiempo", sin_apr("LLAVE_TIEMPO"))):
    casos_malos["aprueba-" + etiqueta] = grafo_de(
        hf.construye_aprueba_gpu2_efimero(llaves=llaves))
for etiqueta, llaves in (
        ("sin-disco-leer", sin_rev("LLAVE_DISCO_LEER")),
        ("sin-archivo-leer",
         sin_rev("LLAVE_ARCHIVO_LEER")),
        ("sin-archivo-escribir",
         sin_rev("LLAVE_ARCHIVO_ESCRIBIR"))):
    casos_malos["revoca-" + etiqueta] = grafo_de(
        hf.construye_revoca_gpu2_efimero(llaves=llaves))
nodos_gate = PROGRAMAS["gpu2-lanza-efimero"][1]
grafo_gate = PROGRAMAS["gpu2-lanza-efimero"][2]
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
    ruta = "/tmp/void-v115-rechazo"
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
# oraculo Python en proceso y ARM simulado. Es
# la compuerta sobre una spec matmul
# 512x512x512, no un kernel: sin GPU no hay
# kernel que cronometrar.
spec_bench = (9, 512, 256, 0, 512, 512)
tiempos_ok, tiempos_veto, tiempos_firma = [], [], []
tiempos_py = []
for _ in range(5):
    caso = Caso(spec_bench)
    codigo, salida, ms = caso.gate()
    assert codigo == 7
    tiempos_veto.append(ms)
    propuesta = reto_valido(caso, spec_bench)
    caso.pon("gpu2-efimero-aprueba.bin",
             g2e.aprobacion_de(propuesta))
    codigo, salida, ms = caso.gate()
    assert codigo == 0
    assert caso.kernel() == g2e.recibo_esperado(
        *spec_bench)
    tiempos_ok.append(ms)
    caso.cierra()
caso = Caso(spec_bench)
caso.gate()
propuesta = reto_valido(caso, spec_bench)
aprob_bench = g2e.aprobacion_de(propuesta)
for _ in range(5):
    codigo, salida, salida_bin, ms = caso.firma()
    assert codigo == 0 and salida_bin == aprob_bench
    tiempos_firma.append(ms)
caso.cierra()
for _ in range(9):
    t0 = time.perf_counter()
    assert hf.verifica_aprobacion_gpu2(
        aprob_bench, n_pub)
    tiempos_py.append((time.perf_counter() - t0) * 1000)
caso = Caso(spec_bench, arm=True)
caso.gate()
propuesta = reto_valido(caso, spec_bench)
caso.pon("gpu2-efimero-aprueba.bin",
         g2e.aprobacion_de(propuesta))
codigo, salida, ms_arm = caso.gate()
assert codigo == 0
assert caso.kernel() == g2e.recibo_esperado(*spec_bench)
caso.cierra()
print(f"bench matmul 512x512x512: void x86 "
      f"aprobado efimero v2 con RSA y consumo "
      f"proceso entero mediana "
      f"{statistics.median(tiempos_ok):.2f} ms, "
      f"veto que emite reto mediana "
      f"{statistics.median(tiempos_veto):.2f} ms, "
      f"aprueba-gpu2-efimero firmar mediana "
      f"{statistics.median(tiempos_firma):.2f} ms, "
      f"Python en proceso verificar mediana "
      f"{statistics.median(tiempos_py):.3f} ms, ARM "
      f"simulado aprobado {ms_arm:.1f} ms "
      f"(simulador, no Termux nativo; sin GPU no "
      f"hay kernel que cronometrar)")

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 125
assert cuenta["bytes_signos"] == 9028200, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); autoria "
      f"src {cuenta['bytes_src_autoria']} B, eco "
      f"{cuenta['bytes_eco_autoria']} B, pruebas "
      f"{cuenta['bytes_pruebas']} B, docs "
      f"{cuenta['bytes_docs']} B")
print("VERIFICACION v115 OK")
