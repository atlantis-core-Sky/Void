#!/usr/bin/env python3
# void v116: tiling matmul f16/bf16 en signos sin
# op nuevo de void. eco/gpu3-ptx valida la
# especificacion VOID-GPU version 3 de 72 B de
# argv[1] con disco.leer (op 12 matmul f16 y
# op 13 matmul bf16, C=A*B MxK por KxN
# fila-mayor, entradas de 16 bits, salida f32,
# bloque 256 exacto) y emite PTX sm_80 tiling
# 16x16 en kernel.ptx con archivo.escribir
# confinado: bloque 16x16, grid ceil(N/16) por
# ceil(M/16), tiles sA/sB en memoria compartida
# con relleno cero, bar.sync por tile, conversion
# exacta a f32 y acumulador f32 fma.rn en k
# ascendente. Casos exactos contra oraculo byte
# a byte, gramatica PTX revisada fuera, semantica
# de conversion exhaustiva y matmul simulada
# exacta contra formula independiente, x86 por
# cadena signos y ARM gen0/gen1 byte a byte con
# copias prueba-termux, punto fijo x86/ARM,
# errores y rechazos sin llaves, regresion v115
# de catalogo/cuenta y viejos intactos.
# Honesto: no hay GPU, driver ni ptxas aqui;
# ningun kernel se ejecuta ni se ensambla en
# esta maquina, y la compuerta v111-v115 sigue
# solo pa' spec v1/v2. Sin emojis.
import ast, hashlib, os, random, re, shutil
import statistics, struct, subprocess, sys
import tempfile, time
from fractions import Fraction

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
import hace_gpu2_efimero as g2e
import hace_gpu3 as g3
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hsignos
O = voidc.OPS
U64 = 1 << 64

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 126, len(entradas)
assert cuenta["bytes_signos"] == 9056330, cuenta
assert cuenta["programas_signos"] == 126, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
ent = por_nombre["eco/gpu3-ptx"]
assert ent["nodos"] == 2436, ent
assert ent["bytes"] == 28130, ent
assert ent["capacidades"] == (
    "archivo.escribir,disco.leer,"
    "memoria-indexada"), ent
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

# Regresion v115 de catalogo: 125 programas y
# 9028200 B siguen, gpu3-ptx suma, y los viejos
# GPU clave quedan nodo a nodo intactos.
assert len(entradas) - 1 == 125
assert cuenta["bytes_signos"] - ent["bytes"] == 9028200
for nombre, prog in (
        ("gpu2-ptx", g2.construye()),
        ("gpu2-spirv", gs.construye()),
        ("gpu2-lanza-efimero", g2e.construye()),
        ("aprueba-gpu2-efimero",
         hf.construye_aprueba_gpu2_efimero()),
        ("revoca-gpu2-efimero",
         hf.construye_revoca_gpu2_efimero())):
    assert prog.signos() + "\n" == open(
        os.path.join(ECO, nombre + ".signos"),
        encoding="utf-8").read(), nombre
lineas_cat = open(os.path.join(ECO, "catalogo.eco"),
                  encoding="utf-8").read().splitlines()
assert len(lineas_cat) == 127, len(lineas_cat)
for nombre in ("eco/gpu3-ptx|", "eco/gpu2-ptx|",
               "eco/gpu2-spirv|",
               "eco/gpu2-lanza-efimero|"):
    assert any(l.startswith(nombre) for l in lineas_cat)
print("regresion v115 catalogo: 125 programas y "
      "9028200 B de v115 + gpu3-ptx 28130 B = 126 "
      "y 9056330 B, gpu2-ptx/gpu2-spirv/"
      "gpu2-lanza-efimero/aprueba-gpu2-efimero/"
      "revoca-gpu2-efimero nodo a nodo intactos")

signos = open(os.path.join(ECO, "gpu3-ptx.signos"),
              encoding="utf-8").read()
assert signos == g3.construye().signos() + "\n"
nodos = voidc.de_signos(signos)
voidc.check_general(nodos)
ops = {op for op, a, b in nodos}
for presente in ("READFILE", "ARCHIVO",
                 "LLAVE_DISCO_LEER",
                 "LLAVE_ARCHIVO_ESCRIBIR",
                 "SIN_RED_ENVIAR", "SIN_AZAR",
                 "REGISTRO", "ARENA"):
    assert O[presente] in ops, presente
for ausente in ("WRITEFILE",
                "LLAVE_DISCO_ESCRIBIR",
                "LLAVE_ARCHIVO_LEER", "RED",
                "LLAVE_RED", "RED6", "EXTERNA",
                "EXTERNA6", "AZAR", "LLAVE_AZAR",
                "HILO", "LLAVE_HILO", "TIEMPO",
                "HUMANO_APRUEBA"):
    assert O[ausente] not in ops, ausente
grafo = voidc.encode(nodos)
print(f"eco/gpu3-ptx: {len(nodos)} nodos, "
      f"{len(signos.encode())} B signos, grafo "
      f"{len(grafo)} B, llaves disco.leer + "
      f"archivo.escribir, sin red/azar/hilos")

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
with open("/tmp/sim_arm64_v116.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v116",
                "/tmp/sim_arm64_v116.c"], check=True)
SIM = "/tmp/sim_arm64_v116"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo_):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo_,
                          capture_output=True,
                          timeout=300)


def compila_con(compilador, grafo_, nombre):
    ruta = f"/tmp/void-v116-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo_)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def compila_auto(signos_texto, destino):
    grafo_ = voidc.encode(voidc.de_signos(signos_texto))
    ruta = destino + ".grafo"
    with open(ruta, "wb") as f:
        f.write(grafo_)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, (r.returncode, r.stdout)
    elf = open(ruta, "rb").read()
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    return elf


# Punto fijo x86.
elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v116-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")

# Punto fijo ARM gen1==gen2==gen3.
datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hsignos.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v116-gen1-arm64"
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
GEN2 = "/tmp/void-v116-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()}")


def compila_arm(grafo_, nombre):
    oraculo = hv.compila_oraculo(grafo_)
    assert oraculo is not None, nombre
    r0 = compila_gen0(grafo_)
    assert r0.returncode == 0 and r0.stdout == oraculo, \
        (nombre, r0.returncode, r0.stderr)
    r1, elf1 = compila_con(GEN1, grafo_, nombre)
    assert r1.returncode == 0 and r1.stdout == b"", \
        (nombre, r1.returncode, r1.stderr)
    assert elf1 == oraculo, nombre
    assert struct.unpack_from("<H", oraculo, 18)[0] == 183
    return oraculo


# Cadena signos x86 y ARM de gpu3-ptx.
cadena = "/tmp/void-v116-gpu3-ptx"
with open(cadena, "w", encoding="utf-8") as f:
    f.write(signos)
for herramienta in ("signos", "voidc-auto"):
    r = subprocess.run(
        [os.path.join(EJ, herramienta), cadena],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, (herramienta, r.stdout)
elf_x86 = open(cadena, "rb").read()
os.chmod(cadena, 0o755)
with open(os.path.join(ECO, "gpu3-ptx"), "wb") as f:
    f.write(elf_x86)
os.chmod(os.path.join(ECO, "gpu3-ptx"), 0o755)
assert struct.unpack_from("<H", elf_x86, 18)[0] == 62
elf_arm = compila_arm(grafo, "gpu3-ptx-arm64")
for destino in (os.path.join(ECO, "gpu3-ptx-arm64"),
                os.path.join(TERMUX, "gpu3-ptx-arm64")):
    with open(destino, "wb") as f:
        f.write(elf_arm)
    os.chmod(destino, 0o755)
print(f"eco/gpu3-ptx x86: ELF {len(elf_x86)} B, "
      f"sha256 {hashlib.sha256(elf_x86).hexdigest()}, "
      f"cadena signos->grafo->voidc-auto ok")
print(f"eco/gpu3-ptx-arm64: ELF {len(elf_arm)} B "
      f"e_machine=183, sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, "
      f"gen0 == gen1 == oraculo byte a byte, "
      f"copia prueba-termux identica")
print(f"comparacion ELF gpu3-ptx: ARM "
      f"{len(elf_arm)} B contra x86 "
      f"{len(elf_x86)} B "
      f"({len(elf_arm) / len(elf_x86):.2f}x)")


def corre(datos, previo=None, arm=False, ruta=None,
          timeout=120):
    with tempfile.TemporaryDirectory() as td:
        if datos is not None:
            with open(os.path.join(td, "spec.bin"),
                      "wb") as f:
                f.write(datos)
        if previo is not None:
            with open(os.path.join(td, "kernel.ptx"),
                      "wb") as f:
                f.write(previo)
        ejecutable = ruta or os.path.join(
            ECO, "gpu3-ptx" + ("-arm64" if arm else ""))
        cmd = ([SIM, ejecutable, "spec.bin"] if arm
               else [ejecutable, "spec.bin"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        salida_bytes = None
        ruta_salida = os.path.join(td, "kernel.ptx")
        if os.path.exists(ruta_salida):
            salida_bytes = open(ruta_salida, "rb").read()
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, salida_bytes, ms


def fnv(datos):
    h = 14695981039346656037
    for byte in datos:
        h = ((h ^ byte) * 1099511628211) % U64
    return h


def revisa_ptx(ptx, op, m, n, k):
    texto = ptx.decode()
    lineas = texto.splitlines()
    assert lineas[0] == ".version 7.0"
    assert lineas[1] == ".target sm_80"
    assert lineas[2] == ".address_size 64"
    # Tiling 16x16: bloque 16x16, no 256x1.
    assert ") .maxntid 16, 16, 1" in texto
    for param in ("p_x", "p_y", "p_c"):
        assert f".param .u64 {param}" in texto
        assert f"[{param}]" in texto
    declarados = {}
    for tipo, cantidad in re.findall(
            r"\.reg \.(\w+) %\w+<(\d+)>;", texto):
        declarados[tipo] = int(cantidad)
    for prefijo, tipo in (("p", "pred"), ("r", "b32"),
                          ("rd", "b64"), ("f", "f32"),
                          ("h", "b16")):
        usados = [int(x) for x in re.findall(
            rf"%{prefijo}(\d+)\b", texto)]
        assert usados and max(usados) < \
            declarados[tipo], (prefijo, usados)
    definidas = re.findall(r"^(\$L_\w+):", texto, re.M)
    assert len(definidas) == len(set(definidas))
    for destino in re.findall(r"bra (\$L_\w+);", texto):
        assert destino in definidas, destino
    assert texto.rstrip().endswith("}")
    assert "ret;" in texto
    # Tiles compartidos y barreras del tiling.
    assert ".shared .align 2 .b16 sA[256];" in texto
    assert ".shared .align 2 .b16 sB[256];" in texto
    assert texto.count("bar.sync 0;") == 2
    assert texto.count("ld.global.b16") == 2
    assert texto.count("st.shared.b16") == 2
    assert texto.count("ld.shared.b16") == 2
    assert "st.global.f32 [%rd4], %f1;" in texto
    assert "ld.global.f32" not in texto
    assert "mov.b16 %h1, 0;" in texto  # relleno A
    assert "mov.b16 %h2, 0;" in texto  # relleno B
    for especial in ("%ctaid.x", "%ctaid.y",
                     "%tid.x", "%tid.y"):
        assert especial in texto
    assert "fma.rn.f32 %f1, %f2, %f3, %f1;" in texto
    assert "mov.f32 %f1, 0f00000000;" in texto
    # Guardas con M/N/K de la spec clavados.
    assert f"setp.lt.u32 %p2, %r5, {m};" in texto
    assert f"setp.lt.u32 %p3, %r6, {n};" in texto
    assert f"setp.ge.u32 %p1, %r8, {k};" in texto
    assert f"mul.lo.u32 %r10, %r5, {k};" in texto
    assert f"mul.lo.u32 %r10, %r11, {n};" in texto
    # Conversion exacta por op, y solo esa.
    if op == 12:
        assert "cvt.f32.f16 %f2, %h1;" in texto
        assert "cvt.f32.f16 %f3, %h2;" in texto
        assert "cvt.u32.u16" not in texto
        assert "shl.b32" not in texto
    else:
        assert "cvt.u32.u16 %r10, %h1;" in texto
        assert "shl.b32 %r10, %r10, 16;" in texto
        assert "mov.b32 %f2, %r10;" in texto
        assert "cvt.u32.u16 %r11, %h2;" in texto
        assert "shl.b32 %r11, %r11, 16;" in texto
        assert "mov.b32 %f3, %r11;" in texto
        assert "cvt.f32.f16" not in texto
    assert fnv(ptx) == g3.fnv1a64(ptx)


def caso(op, m, n, k, arm=False, ruta=None):
    datos = g3.empaqueta(op, m, n, k)
    codigo, salida, bytes_salida, _ = corre(
        datos, arm=arm, ruta=ruta)
    assert codigo == 0, (op, m, n, k, codigo, salida)
    esperado = g3.ptx_esperado(op, m, n, k)
    assert salida == g3.salida_esperada(op, m, n, k), \
        (salida, op, m, n, k)
    assert bytes_salida == esperado, \
        (len(bytes_salida or b""), len(esperado))
    revisa_ptx(bytes_salida, op, m, n, k)
    return datos


# Las 2 ops, bordes de dimensiones y tiles
# parciales (17x19x23 y 31x33x47 cruzan tile).
for op in g3.OPS:
    caso(op, 1, 1, 1)
    caso(op, 16, 16, 16)
    caso(op, 17, 19, 23)
    caso(op, 31, 33, 47)
    caso(op, 4096, 16, 16)
    caso(op, 4096, 4096, 1)
    caso(op, 128, 128, 128)
    caso(op, 1, 4096, 512)
    caso(op, 512, 1, 4096)
print("ops x86 PTX: matmul f16 y bf16 tiling "
      "16x16, 1x1x1..4096x4096x1, tiles parciales "
      "17x19x23 y 31x33x47, bloque 256 exacto, "
      "byte a byte con gramatica revisada")

# Grid contrato del lanzamiento.
assert g3.grid(1, 1) == (1, 1)
assert g3.grid(16, 16) == (1, 1)
assert g3.grid(17, 19) == (2, 2)
assert g3.grid(4096, 4096) == (256, 256)
print("grid contrato: bloque 16x16, grid "
      "ceil(N/16) x ceil(M/16) (17x19 -> 2x2, "
      "4096x4096 -> 256x256)")

# Validador oficial si la maquina lo tiene; aqui
# no hay ptxas, y se dice.
ptxas = shutil.which("ptxas")
if ptxas:
    with tempfile.TemporaryDirectory() as td:
        for op in g3.OPS:
            ruta_ptx = os.path.join(td, "kernel.ptx")
            with open(ruta_ptx, "wb") as f:
                f.write(g3.ptx_esperado(op, 128, 128, 128))
            r = subprocess.run(
                [ptxas, "-arch=sm_80", ruta_ptx, "-o",
                 os.path.join(td, "kernel.cubin")],
                capture_output=True, text=True,
                timeout=300)
            assert r.returncode == 0, r.stdout + r.stderr
    print("ptxas sm_80: PTX tiling f16/bf16 ensambla")
else:
    print("ptxas: no existe en esta maquina, sin "
          "ensamblado ni ejecucion CUDA")

# Aleatorio determinista de especificaciones.
azar = random.Random(116)
for _ in range(24):
    op = azar.choice(g3.OPS)
    m = azar.randrange(1, 513)
    n = azar.randrange(1, 513)
    k = azar.randrange(1, 513)
    caso(op, m, n, k)
print("aleatorio semilla 116 x86: 24 "
      "especificaciones exactas byte a byte")

# Conversion exacta exhaustiva: todo patron f16
# finito contra struct 'e' de Python, y todo
# patron bf16 contra el corrimiento de 16 bits
# y su valor exacto en f32.
for bits in range(65536):
    if ((bits >> 10) & 0x1F) != 0x1F:
        valor = struct.unpack(
            "<e", struct.pack("<H", bits))[0]
        esperado = struct.unpack(
            "<I", struct.pack("<f", valor))[0]
        assert g3.f16_a_f32_bits(bits) == esperado, \
            hex(bits)
        assert g3.exacto_f16(bits) == Fraction(valor)
    assert g3.bf16_a_f32_bits(bits) == bits << 16
    if ((bits >> 7) & 0xFF) != 0xFF:
        valor32 = struct.unpack(
            "<f", struct.pack("<I", bits << 16))[0]
        assert g3.exacto_bf16(bits) == \
            Fraction(valor32), hex(bits)
# Subnormales y extremos a mano.
assert g3.f16_a_f32_bits(0x0001) == 0x33800000
assert g3.f16_a_f32_bits(0x03FF) == 0x387FC000
assert g3.f16_a_f32_bits(0x7BFF) == 0x477FE000
assert g3.f16_a_f32_bits(0x8000) == 0x80000000
assert g3.bf16_a_f32_bits(0x0001) == 0x00010000
assert g3.bf16_a_f32_bits(0x007F) == 0x007F0000
assert g3.bf16_a_f32_bits(0x7F7F) == 0x7F7F0000
assert g3.bf16_a_f32_bits(0x8000) == 0x80000000
print("conversion exacta: f16 finito exhaustivo "
      "65536 patrones contra struct e (subnormal "
      "minimo 0x0001 -> f32 0x33800000), bf16 "
      "exhaustivo corrimiento 16 bits exacto")

# Semantica matmul simulada contra formula
# independiente: conversion por struct/corrimiento
# y fma redondeado a f32 en cada k ascendente,
# con datos diadicos chicos sin doble redondeo.
def f32(x):
    return struct.unpack(
        "<f", struct.pack("<f", x))[0]


def bits_de(x):
    return struct.unpack(
        "<I", struct.pack("<f", x))[0]


def valor_de(b):
    return struct.unpack(
        "<f", struct.pack("<I", b))[0]


def independiente(op, m, n, k, x, y):
    def convierte(bits):
        if op == 12:
            return Fraction(struct.unpack(
                "<e", struct.pack("<H", bits))[0])
        return Fraction(struct.unpack(
            "<f", struct.pack("<I", bits << 16))[0])
    salida = []
    for fila in range(m):
        for col in range(n):
            acc = Fraction(0)
            for kk in range(k):
                acc = Fraction(f32(float(
                    convierte(x[fila * k + kk])
                    * convierte(y[kk * n + col])
                    + acc)))
            salida.append(bits_de(float(acc)))
    return salida


# Conocido 2x2 en ambas ops.
for op, codifica in (
        (12, g3.bits_f16),
        (13, lambda v: g3.bits_bf16_de_f32(bits_de(v)))):
    assert [valor_de(b) for b in g3.simula(
        op, 2, 2, 2,
        [codifica(v) for v in (1, 2, 3, 4)],
        [codifica(v) for v in (5, 6, 7, 8)])] == \
        [19.0, 22.0, 43.0, 50.0], op
# Aleatorio chico y cruce de tiles: el orden del
# tiling (k ascendente) da lo mismo que el
# ingenuo independiente, relleno incluido.
for op in g3.OPS:
    for (m, n, k) in ((7, 5, 9), (17, 19, 23),
                      (16, 16, 16), (1, 1, 1)):
        if op == 12:
            x = [g3.bits_f16(azar.randrange(-16, 17) / 4)
                 for _ in range(m * k)]
            y = [g3.bits_f16(azar.randrange(-16, 17) / 4)
                 for _ in range(k * n)]
        else:
            x = [g3.bits_bf16_de_f32(bits_de(
                azar.randrange(-16, 17) / 4))
                 for _ in range(m * k)]
            y = [g3.bits_bf16_de_f32(bits_de(
                azar.randrange(-16, 17) / 4))
                 for _ in range(k * n)]
        assert g3.simula(op, m, n, k, x, y) == \
            independiente(op, m, n, k, x, y), \
            (op, m, n, k)
# Subnormal por subnormal y extremo finito.
assert g3.simula(12, 1, 1, 1, [0x0001], [0x3C00]) == \
    [0x33800000]
assert g3.simula(13, 1, 1, 1, [0x0001], [0x3F80]) == \
    [0x00010000]
assert valor_de(g3.simula(
    12, 1, 1, 1, [0x7BFF], [0x3C00])[0]) == 65504.0
print("semantica simulada: matmul 2x2 conocido "
      "f16/bf16, aleatorio 7x5x9 y cruce de tiles "
      "17x19x23 contra formula independiente, "
      "subnormales y maximo f16 65504 exactos")

# Errores: 0 <codigo> exit 9, salida intacta.
def con_spec(magia=g3.MAGIA, version=3, op=12,
             m=16, bloque=256, a=0, n=16, k=16,
             reservado=0):
    return struct.pack(
        "<9Q", magia, version, op, m, bloque,
        a % U64, n, k, reservado)


errores = {
    "magia": (con_spec(magia=123), 5001),
    "version-1": (con_spec(version=1), 5001),
    "version-2": (con_spec(version=2), 5001),
    "version-4": (con_spec(version=4), 5001),
    "reservado": (con_spec(reservado=1), 5001),
    "corto-v1": (hg.empaqueta(1, 10, 32), 5001),
    "largo": (g3.empaqueta(12, 16, 16, 16)
              + b"\x00" * 8, 5001),
    "op-cero": (con_spec(op=0), 5002),
    "op-v2-matmul": (con_spec(op=9), 5002),
    "op-11": (con_spec(op=11), 5002),
    "op-14": (con_spec(op=14), 5002),
    "bloque-0": (con_spec(bloque=0), 5002),
    "bloque-128": (con_spec(bloque=128), 5002),
    "bloque-255": (con_spec(bloque=255), 5002),
    "bloque-257": (con_spec(bloque=257), 5002),
    "bloque-512": (con_spec(bloque=512), 5002),
    "bloque-1024": (con_spec(op=13, bloque=1024),
                    5002),
    "a-no-cero": (con_spec(a=1), 5002),
    "a-altos": (con_spec(op=13, a=1 << 63), 5002),
    "m-cero": (con_spec(m=0), 5002),
    "n-cero": (con_spec(n=0), 5002),
    "k-cero": (con_spec(op=13, k=0), 5002),
    "m-grande": (con_spec(m=4097), 5002),
    "n-grande": (con_spec(n=4097), 5002),
    "k-grande": (con_spec(op=13, k=4097), 5002),
    "trabajo": (con_spec(m=2048, n=2048, k=512),
                5002),
    "trabajo-bf16": (con_spec(op=13, m=4096,
                              n=4096, k=128), 5002),
}
previo = b"salida-vieja-no-tocar"
for caso_error, (datos, esperado) in errores.items():
    codigo, salida, bytes_salida, _ = corre(
        datos, previo=previo)
    assert codigo == 9 and salida == [0, esperado], \
        (caso_error, codigo, salida)
    assert bytes_salida == previo, caso_error
codigo, salida, bytes_salida, _ = corre(
    None, previo=previo)
assert codigo == 3 and salida == [] and \
    bytes_salida == previo
print(f"errores x86: {len(errores)} casos "
      f"5001/5002 exit 9 con salida previa intacta; "
      f"entrada ausente exit 3 READFILE")

# ARM simulado: ambas ops, copia Termux y error.
caso(12, 17, 19, 23, arm=True)
caso(13, 128, 128, 128, arm=True,
     ruta=os.path.join(TERMUX, "gpu3-ptx-arm64"))
codigo, salida, bytes_salida, _ = corre(
    con_spec(bloque=128), previo=previo, arm=True)
assert codigo == 9 and salida == [0, 5002]
assert bytes_salida == previo
print("ARM simulado: matmul f16 17x19x23 y bf16 "
      "128x128x128 exactos byte a byte, copia "
      "prueba-termux igual, bloque malo exit 9 "
      "sin tocar la salida")

# Rechazos de compilacion sin llaves x86+ARM.
def grafo_llaves(llaves):
    return voidc.encode(voidc.de_signos(
        g3.construye(llaves=llaves).signos()))


sin = lambda *fuera: [d for d in g3.LLAVES
                      if d not in fuera]
casos_malos = {
    "sin-disco-leer": grafo_llaves(
        sin("LLAVE_DISCO_LEER")),
    "sin-archivo-escribir": grafo_llaves(
        sin("LLAVE_ARCHIVO_ESCRIBIR")),
    "sin-llaves": grafo_llaves([]),
    "con-sin-disco": voidc.encode(
        voidc.con_huella(
            [n for n in nodos if n[0] != O["HUELLA"]]
            + [(O["SIN_DISCO"], 0, 0)])),
    "huella": grafo[:-2]
        + bytes([grafo[-2] ^ 1]) + grafo[-1:],
}
for caso_malo, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, caso_malo
    ruta = "/tmp/void-v116-rechazo"
    with open(ruta, "wb") as f:
        f.write(malo)
    r = subprocess.run(
        [os.path.join(EJ, "voidc-auto"), ruta],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 9, \
        (caso_malo, r.returncode)
    assert open(ruta, "rb").read() == malo
    r0 = compila_gen0(malo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        caso_malo
    r1, final = compila_con(
        GEN1, malo, f"malo-{caso_malo}")
    assert r1.returncode == 9 and final == malo
print(f"rechazos GPU v3 x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos (sin disco.leer/"
      f"archivo.escribir, sin llaves, SIN_DISCO, "
      f"huella), exit 9, intacto")

# Bench honesto: emitir, proceso entero contra
# oraculo Python en proceso generando lo mismo.
for op in g3.OPS:
    datos_bench = g3.empaqueta(op, 512, 512, 512)
    esperado_fn = lambda op=op: g3.ptx_esperado(
        op, 512, 512, 512)
    tiempos_void, tiempos_py = [], []
    for _ in range(15):
        codigo, salida, bytes_salida, ms = corre(
            datos_bench)
        assert codigo == 0
        assert bytes_salida == esperado_fn()
        tiempos_void.append(ms)
    for _ in range(15):
        t0 = time.perf_counter()
        datos_py = esperado_fn()
        assert fnv(datos_py) == salida[-1]
        tiempos_py.append(
            (time.perf_counter() - t0) * 1000)
    codigo, salida, bytes_salida, ms_arm = corre(
        datos_bench, arm=True, timeout=600)
    assert codigo == 0 and bytes_salida == datos_py
    nombre_op = "f16" if op == 12 else "bf16"
    print(f"bench emitir gpu3-ptx matmul {nombre_op} "
          f"512x512x512: void x86 proceso entero "
          f"mediana "
          f"{statistics.median(tiempos_void):.2f} ms, "
          f"Python en proceso (oraculo+FNV, sin "
          f"spawn) mediana "
          f"{statistics.median(tiempos_py):.2f} ms, "
          f"ARM simulado {ms_arm:.1f} ms "
          f"(simulador, no Termux nativo)")

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 126
assert cuenta["bytes_signos"] == 9056330, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas "
      f"+ {cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"autoria src {cuenta['bytes_src_autoria']} B, "
      f"eco {cuenta['bytes_eco_autoria']} B, "
      f"pruebas {cuenta['bytes_pruebas']} B, docs "
      f"{cuenta['bytes_docs']} B")
print("VERIFICACION v116 OK")
