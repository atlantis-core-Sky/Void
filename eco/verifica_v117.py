#!/usr/bin/env python3
# void v117: SPIR-V v3 tiling f16/bf16 y
# compuerta de aprobacion efimera pa' la spec
# GPU v3 en signos, sin op nuevo.
# eco/gpu3-spirv (2263 nodos, 25736 B) es el
# segundo backend de la especificacion VOID-GPU
# version 3 (op 12 matmul f16 y op 13 matmul
# bf16, bloque 256 exacto): valida la spec de
# 72 B con disco.leer y emite SPIR-V 1.3
# GLCompute tiling 16x16 en kernel.spv con
# archivo.escribir confinado, buffers u32
# empaquetados (dos elementos de 16 bits por
# palabra), tiles Workgroup convertidos a f32,
# barreras uniformes, conversion entera exacta
# y Fma GLSL.std.450 en k ascendente.
# eco/gpu3-lanza-efimero (4701 nodos, 48341 B)
# aprueba esa spec v3 exacta una sola vez:
# reto VOID-G3P de 120 B (nonce 128 bits de
# AZAR, ventana monotonica exacta 300000 ms),
# estado VOID-G3E pendiente/consumida/revocada
# que rota al consumir/revocar/vencer y mata el
# replay, eco/aprueba-gpu3-efimero (3924
# nodos, 37311 B) no firma vencida ni futura y
# eco/revoca-gpu3-efimero (3979 nodos, 37937 B)
# firma el registro VOID-G3R ligado al reto,
# ambas firmas RSA-2048/SHA-256 verificadas en
# signos con publica fijada antes de escribir
# kernel3.lanza VOID-G3L de 88 B. Las magias
# G3P/G3R/G3E/G3L separan el formato del v2
# G2 y del v1 GL: cruce G2-G3 probado en ambos
# sentidos. Verifica catalogo/cuenta y
# regresion v116 de catalogo (126 programas y
# 9056330 B de v116 mas los cuatro nuevos,
# viejos gpu3-ptx/gpu2-spirv/gpu2-ptx/
# gpu2-lanza-efimero/aprueba-gpu2-efimero/
# revoca-gpu2-efimero nodo a nodo intactos),
# SPIR-V casos ambas ops bordes y aleatorio
# semilla 117 byte a byte con estructura
# revisada fuera, conversion exhaustiva 65536
# patrones, simula_paquete contra formula
# independiente, errores y rechazos sin llaves,
# compuerta flujo veto idempotente/firma void/
# OpenSSL/aprobado/replay/revocacion/vencida/
# otra llave/errores de spec y de propuesta,
# x86 por cadena signos y ARM gen0/gen1 byte a
# byte con copias prueba-termux de los cuatro,
# punto fijo x86/ARM y bench honesto. Honesto:
# no hay GPU, Vulkan, spirv-val ni driver aqui;
# ningun kernel se ejecuta y nada se lanza de
# verdad, la aprobacion prueba quien aprobo
# esa spec exacta en esa ventana una sola vez.
# El estado vive en archivos del cwd y
# restaurar una foto vieja del cwd entero
# resucita el replay. La regresion v116 aqui
# es de catalogo/cuenta y viejos intactos, no
# la suite v116 completa encadenada. Sin
# emojis.
import ast, hashlib, os, random, shutil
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
import hace_gpu_efimero as ge
import hace_gpu2_efimero as g2e
import hace_gpu3 as g3
import hace_gpu3_spirv as g3s
import hace_gpu3_efimero as g3e
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS
U64 = 1 << 64
n_pub, e_pub, d_priv = hf.lee_llave()


def ahora_ms():
    return time.clock_gettime_ns(
        time.CLOCK_MONOTONIC) // 1000000


entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 130, len(entradas)
assert cuenta["bytes_signos"] == 9205655, cuenta
assert cuenta["programas_signos"] == 130, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
ESPERADO = {
    "gpu3-spirv": (
        2263, 25736,
        "archivo.escribir,disco.leer,"
        "memoria-indexada"),
    "aprueba-gpu3-efimero": (
        3924, 37311,
        "tiempo,archivo.leer,archivo.escribir,"
        "disco.leer,memoria-indexada"),
    "revoca-gpu3-efimero": (
        3979, 37937,
        "archivo.leer,archivo.escribir,disco.leer,"
        "memoria-indexada"),
    "gpu3-lanza-efimero": (
        4701, 48341,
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

# Regresion v116 de catalogo: 126 programas y
# 9056330 B siguen, los cuatro nuevos suman, y
# los viejos clave quedan nodo a nodo intactos.
assert len(entradas) - 4 == 126
assert cuenta["bytes_signos"] - sum(
    v[1] for v in ESPERADO.values()) == 9056330
for nombre, prog in (
        ("gpu3-ptx", g3.construye()),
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
assert len(lineas_cat) == 131, len(lineas_cat)
for nombre in ("eco/gpu3-spirv|", "eco/gpu3-ptx|",
               "eco/gpu3-lanza-efimero|",
               "eco/aprueba-gpu3-efimero|",
               "eco/revoca-gpu3-efimero|",
               "eco/gpu2-lanza-efimero|",
               "eco/gpu2-spirv|"):
    assert any(l.startswith(nombre) for l in lineas_cat)
print("regresion v116 catalogo: 126 programas y "
      "9056330 B de v116 + gpu3-spirv 25736 B + "
      "gpu3-lanza-efimero 48341 B + "
      "aprueba-gpu3-efimero 37311 B + "
      "revoca-gpu3-efimero 37937 B = 130 y "
      "9205655 B, gpu3-ptx/gpu2-ptx/gpu2-spirv/"
      "gpu2-lanza-efimero/aprueba-gpu2-efimero/"
      "revoca-gpu2-efimero nodo a nodo intactos")

PROGRAMAS = {}
for nombre, prog in (
        ("gpu3-spirv", g3s.construye()),
        ("aprueba-gpu3-efimero",
         hf.construye_aprueba_gpu3_efimero()),
        ("revoca-gpu3-efimero",
         hf.construye_revoca_gpu3_efimero()),
        ("gpu3-lanza-efimero", g3e.construye())):
    signos = open(os.path.join(ECO, nombre + ".signos"),
                  encoding="utf-8").read()
    assert signos == prog.signos() + "\n", nombre
    nodos = voidc.de_signos(signos)
    voidc.check_general(nodos)
    ops = {op for op, a, b in nodos}
    for presente in ("READFILE", "ARCHIVO",
                     "LLAVE_DISCO_LEER",
                     "LLAVE_ARCHIVO_ESCRIBIR",
                     "REGISTRO", "ARENA"):
        assert O[presente] in ops, (nombre, presente)
    for ausente in ("WRITEFILE",
                    "LLAVE_DISCO_ESCRIBIR", "RED",
                    "LLAVE_RED", "RED6", "LLAVE_RED6",
                    "EXTERNA", "EXTERNA6", "HILO",
                    "LLAVE_HILO"):
        assert O[ausente] not in ops, (nombre, ausente)
    if nombre == "gpu3-spirv":
        for presente in ("SIN_RED_ENVIAR", "SIN_AZAR"):
            assert O[presente] in ops, (nombre, presente)
        for ausente in ("LLAVE_ARCHIVO_LEER", "AZAR",
                        "LLAVE_AZAR", "TIEMPO",
                        "LLAVE_TIEMPO",
                        "HUMANO_APRUEBA"):
            assert O[ausente] not in ops, \
                (nombre, ausente)
        detalle = "llaves disco.leer + " \
            "archivo.escribir, sin red/azar/hilos"
    else:
        assert O["LLAVE_ARCHIVO_LEER"] in ops, nombre
        if nombre == "gpu3-lanza-efimero":
            for presente in ("AZAR", "LLAVE_AZAR",
                             "TIEMPO", "LLAVE_TIEMPO",
                             "HUMANO_APRUEBA",
                             "SIN_RED_ENVIAR"):
                assert O[presente] in ops, \
                    (nombre, presente)
            assert O["SIN_AZAR"] not in ops
            detalle = "llaves disco.leer + archivo" \
                ".leer/escribir + humano.aprueba + " \
                "azar + tiempo, sin red/hilos"
        elif nombre == "aprueba-gpu3-efimero":
            for presente in ("TIEMPO", "LLAVE_TIEMPO"):
                assert O[presente] in ops, \
                    (nombre, presente)
            for ausente in ("AZAR", "LLAVE_AZAR"):
                assert O[ausente] not in ops, \
                    (nombre, ausente)
            detalle = "llaves disco.leer + archivo" \
                ".leer/escribir + tiempo, sin " \
                "red/azar/hilos"
        else:
            for ausente in ("AZAR", "LLAVE_AZAR",
                            "TIEMPO", "LLAVE_TIEMPO"):
                assert O[ausente] not in ops, \
                    (nombre, ausente)
            detalle = "llaves disco.leer + archivo" \
                ".leer/escribir, sin red/azar/" \
                "tiempo/hilos"
    grafo = voidc.encode(nodos)
    PROGRAMAS[nombre] = (signos, nodos, grafo)
    print(f"eco/{nombre}: {len(nodos)} nodos, "
          f"{len(signos.encode())} B signos, grafo "
          f"{len(grafo)} B, {detalle}")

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
with open("/tmp/sim_arm64_v117.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v117",
                "/tmp/sim_arm64_v117.c"], check=True)
SIM = "/tmp/sim_arm64_v117"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True,
                          timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v117-{nombre}.grafo"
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


# Punto fijo x86: 191268 B intacto.
elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v117-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
assert len(elf_fijo) == 191268, len(elf_fijo)
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")

# Cadena signos x86 de los cuatro.
ELF_X86 = {}
for nombre, (signos, nodos, grafo) in PROGRAMAS.items():
    cadena = f"/tmp/void-v117-{nombre}"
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

# Punto fijo ARM gen1==gen2==gen3: 100512 B.
datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 100512, len(gen1)
GEN1 = "/tmp/void-v117-gen1-arm64"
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
GEN2 = "/tmp/void-v117-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()}")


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
          f"gen0 == gen1 == oraculo byte a byte, "
          f"copia prueba-termux identica")
    print(f"comparacion ELF {nombre}: ARM "
          f"{len(elf_arm)} B contra x86 "
          f"{len(ELF_X86[nombre])} B "
          f"({len(elf_arm) / len(ELF_X86[nombre]):.2f}x)")

# --- SPIR-V v3: emision, estructura, semantica ---
def corre_spv(datos, previo=None, arm=False, ruta=None,
              timeout=120):
    with tempfile.TemporaryDirectory() as td:
        if datos is not None:
            with open(os.path.join(td, "spec.bin"),
                      "wb") as f:
                f.write(datos)
        if previo is not None:
            with open(os.path.join(td, "kernel.spv"),
                      "wb") as f:
                f.write(previo)
        ejecutable = ruta or os.path.join(
            ECO, "gpu3-spirv" + ("-arm64" if arm else ""))
        cmd = ([SIM, ejecutable, "spec.bin"] if arm
               else [ejecutable, "spec.bin"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        salida_bytes = None
        ruta_salida = os.path.join(td, "kernel.spv")
        if os.path.exists(ruta_salida):
            salida_bytes = open(ruta_salida, "rb").read()
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, salida_bytes, ms


def fnv(datos):
    h = 14695981039346656037
    for byte in datos:
        h = ((h ^ byte) * 1099511628211) % U64
    return h


def revisa_spv(spv, op, m, n, k):
    # Estructura SPIR-V 1.3 revisada fuera, sin
    # confiar en el oraculo de emision.
    assert len(spv) % 4 == 0 and len(spv) >= 20
    palabras = struct.unpack(
        f"<{len(spv) // 4}I", spv)
    assert palabras[0] == 0x07230203
    assert palabras[1] == 0x00010300
    assert palabras[2] == 0 and palabras[4] == 0
    bound = palabras[3]
    assert bound == 205, bound
    insts = []
    i = 5
    while i < len(palabras):
        wc = palabras[i] >> 16
        opcode = palabras[i] & 0xFFFF
        assert 1 <= wc and i + wc <= len(palabras), \
            (i, wc, opcode)
        insts.append((opcode,
                      palabras[i + 1:i + wc]))
        i += wc
    assert i == len(palabras)
    por_op = {}
    for opcode, ops_ in insts:
        por_op.setdefault(opcode, []).append(ops_)
    # Orden legal: capacidad, import, modelo,
    # entry, modo, anotaciones, declaraciones,
    # funcion.
    rango = {17: 0, 11: 1, 14: 2, 15: 3, 16: 4,
             71: 5, 72: 5}
    rangos = []
    en_funcion = False
    for opcode, ops_ in insts:
        if opcode == 54:
            en_funcion = True
        rangos.append(7 if en_funcion
                      else rango.get(opcode, 6))
    assert rangos == sorted(rangos), rangos
    # Solo capacidad Shader, sin extensiones ni
    # tipos de 16 bits: conversion entera.
    assert por_op[17] == [(1,)]
    assert por_op[14] == [(0, 1)]
    (importacion,) = por_op[11]
    ext_id = importacion[0]
    nombre_ext = struct.pack(
        f"<{len(importacion) - 1}I",
        *importacion[1:]).split(b"\x00")[0]
    assert nombre_ext == b"GLSL.std.450"
    (entrada,) = por_op[15]
    assert entrada[0] == 5  # GLCompute
    main = entrada[1]
    assert struct.pack("<2I", *entrada[2:4]) \
        .split(b"\x00")[0] == b"main"
    interfaz = entrada[4:]
    # Tiling 16x16: LocalSize 16, 16, 1.
    assert por_op[16] == [(main, 17, 16, 16, 1)]
    dec = {}
    for ops_ in por_op[71]:
        dec.setdefault(ops_[0], {})[ops_[1]] = ops_[2:]
    miembros = por_op[72]
    assert len(miembros) == 2
    for miembro in miembros:
        assert miembro[1] == 0 and miembro[2] == 35
        assert miembro[3:] == (0,)
        assert dec[miembro[0]][2] == ()  # Block
    strides = sorted(v for d in dec.values()
                     for kk, v in d.items() if kk == 6)
    assert strides == [(4,), (4,)], strides
    globales = [o for o in por_op[59]
                if o[2] in (1, 4, 12)]
    buffers = {dec[o[1]][33][0]: o[1]
               for o in globales if o[2] == 12}
    assert sorted(buffers) == [0, 1, 2], buffers
    for var in buffers.values():
        assert dec[var][34] == (0,)
    assert dec[buffers[0]][24] == ()  # NonWritable A
    assert dec[buffers[1]][24] == ()  # NonWritable B
    assert 24 not in dec[buffers[2]]  # C escribible
    builtins = {dec[o[1]][11][0]: o[1]
                for o in globales if o[2] == 1}
    assert sorted(builtins) == [26, 27], builtins
    assert sorted(interfaz) == sorted(
        builtins.values()), interfaz
    compartidas = [o for o in globales if o[2] == 4]
    assert len(compartidas) == 2  # tiles sA y sB
    # Tipos: solo f32 e enteros de 32 bits.
    assert [o[1] for o in por_op[22]] == [32]
    assert sorted((o[1], o[2]) for o in por_op[21]) \
        == [(32, 0), (32, 1)]
    constantes = {}
    for o in por_op[43]:
        constantes.setdefault((o[0], o[2]), o[1])
    id_float = por_op[22][0][0]
    id_uint = [o[0] for o in por_op[21]
               if o[2] == 0][0]
    # Constantes de la spec clavadas M/N/K y las
    # fijas del tiling/conversion.
    assert (id_uint, m) in constantes
    assert (id_uint, n) in constantes
    assert (id_uint, k) in constantes
    for valor in (0, 1, 16, 256, 2, 264, 0x8000,
                  10, 0x1F, 0x3FF, 112, 23, 13, 31,
                  0x7F800000, 0x400000, 0xFFFF):
        assert (id_uint, valor) in constantes, valor
    assert (id_float, 0) in constantes
    assert (id_float, 0x33800000) in constantes
    ids_256 = {o[1] for o in por_op[43]
               if o[0] == id_uint and o[2] == 256}
    assert any(o[2] in ids_256 for o in por_op[28])
    # Ids resultado unicos y bajo el bound (la
    # conversion bf16 deja huecos legales, por
    # eso bound no es max+1 en op 13).
    res_idx = {11: 0, 12: 1, 19: 0, 20: 0, 21: 0,
               22: 0, 23: 0, 28: 0, 29: 0, 30: 0,
               32: 0, 33: 0, 43: 1, 54: 1, 59: 1,
               61: 1, 65: 1, 81: 1, 112: 1,
               124: 1, 128: 1, 132: 1, 133: 1,
               167: 1, 169: 1, 170: 1, 171: 1,
               176: 1, 194: 1, 196: 1, 197: 1,
               199: 1, 248: 0}
    definidos = []
    for opcode, ops_ in insts:
        if opcode in res_idx:
            rid = ops_[res_idx[opcode]]
            assert 0 < rid < bound, (opcode, rid)
            definidos.append(rid)
    assert len(definidos) == len(set(definidos))
    assert max(definidos) < bound
    etiquetas = {o[0] for o in por_op[248]}
    for o in por_op.get(249, []):
        assert o[0] in etiquetas, o
    for o in por_op.get(250, []):
        assert o[1] in etiquetas
        assert o[2] in etiquetas, o
    for o in por_op.get(246, []):
        assert o[0] in etiquetas
        assert o[1] in etiquetas and o[2] == 0
    for o in por_op.get(247, []):
        assert o[0] in etiquetas and o[1] == 0
    assert len(por_op.get(246, [])) == 2  # k0 y kk
    assert len(por_op.get(247, [])) == 1  # salida
    idx_fn = [j for j, (o, _) in enumerate(insts)
              if o == 54][0]
    assert insts[idx_fn][1][1] == main
    assert insts[idx_fn + 1][0] == 248
    locales = insts[idx_fn + 2:idx_fn + 5]
    assert all(o == 59 and ops_[2] == 7
               for o, ops_ in locales), locales
    assert insts[-2][0] == 253
    assert insts[-1][0] == 56
    # Barreras Workgroup y Fma unico.
    barreras = por_op.get(224, [])
    assert len(barreras) == 2, barreras
    for o in barreras:
        assert o[0] == constantes[(id_uint, 2)]
        assert o[1] == constantes[(id_uint, 2)]
        assert o[2] == constantes[(id_uint, 264)]
    ext = [o for o in por_op.get(12, [])
           if o[2] == ext_id]
    assert len(ext) == 1 and ext[0][3] == 50  # Fma
    # Conversion por op, y solo esa: f16 entero
    # sin ramas con ConvertUToF, bf16 corrimiento.
    conteo = {o: len(v) for o, v in por_op.items()}
    if op == 12:
        assert conteo.get(112, 0) == 2
        assert conteo.get(81, 0) == 4
        assert conteo.get(169, 0) == 10
        assert conteo.get(170, 0) == 4
        assert conteo.get(171, 0) == 2
        assert conteo.get(196, 0) == 6
        assert conteo.get(197, 0) == 8
        assert conteo.get(199, 0) == 10
        assert conteo.get(124, 0) == 4
        assert conteo.get(194, 0) == 6
    else:
        assert conteo.get(112, 0) == 0
        assert conteo.get(81, 0) == 4
        assert conteo.get(169, 0) == 4
        assert conteo.get(170, 0) == 0
        assert conteo.get(171, 0) == 0
        assert conteo.get(196, 0) == 2
        assert conteo.get(197, 0) == 0
        assert conteo.get(199, 0) == 4
        assert conteo.get(124, 0) == 2
        assert conteo.get(194, 0) == 4
    assert fnv(spv) == g3s.fnv1a64(spv)


def caso_spv(op, m, n, k, arm=False, ruta=None):
    datos = g3.empaqueta(op, m, n, k)
    codigo, salida, bytes_salida, _ = corre_spv(
        datos, arm=arm, ruta=ruta)
    assert codigo == 0, (op, m, n, k, codigo, salida)
    esperado = g3s.spirv_esperado(op, m, n, k)
    assert salida == g3s.salida_esperada(op, m, n, k), \
        (salida, op, m, n, k)
    assert bytes_salida == esperado, \
        (len(bytes_salida or b""), len(esperado))
    revisa_spv(bytes_salida, op, m, n, k)
    return datos


# Las 2 ops, bordes y tiles parciales.
for op in g3.OPS:
    caso_spv(op, 1, 1, 1)
    caso_spv(op, 16, 16, 16)
    caso_spv(op, 17, 19, 23)
    caso_spv(op, 31, 33, 47)
    caso_spv(op, 4096, 16, 16)
    caso_spv(op, 4096, 4096, 1)
    caso_spv(op, 128, 128, 128)
    caso_spv(op, 1, 4096, 512)
    caso_spv(op, 512, 1, 4096)
print("ops x86 SPIR-V: matmul f16 y bf16 tiling "
      "16x16, 1x1x1..4096x4096x1, tiles parciales "
      "17x19x23 y 31x33x47, bloque 256 exacto, "
      "byte a byte con estructura revisada "
      "(Shader solo, LocalSize 16x16x1, buffers "
      "u32 empaquetados bindings 0/1/2, tiles "
      "Workgroup, 2 barreras, Fma unico)")

# Grid contrato del lanzamiento, igual que PTX.
assert g3s.grid(1, 1) == (1, 1)
assert g3s.grid(17, 19) == (2, 2)
assert g3s.grid(4096, 4096) == (256, 256)
assert g3e.grid_xy(17, 19) == (2, 2)
assert g3e.grid_de(17, 19) == 4
assert g3e.grid_de(4096, 4096) == 65536
print("grid contrato: bloque 16x16, grid "
      "ceil(N/16) x ceil(M/16) (17x19 -> 2x2, "
      "total 4; 4096x4096 -> 256x256, total 65536)")

# Validador oficial si la maquina lo tiene; aqui
# no hay spirv-val, y se dice.
spirv_val = shutil.which("spirv-val")
if spirv_val:
    with tempfile.TemporaryDirectory() as td:
        for op in g3.OPS:
            ruta_spv = os.path.join(td, "kernel.spv")
            with open(ruta_spv, "wb") as f:
                f.write(g3s.spirv_esperado(
                    op, 128, 128, 128))
            r = subprocess.run(
                [spirv_val, ruta_spv],
                capture_output=True, text=True,
                timeout=300)
            assert r.returncode == 0, r.stdout + r.stderr
    print("spirv-val: SPIR-V tiling f16/bf16 valida")
else:
    print("spirv-val: no existe en esta maquina, "
          "sin validacion oficial ni ejecucion "
          "Vulkan")

# Aleatorio determinista de especificaciones.
azar = random.Random(117)
for _ in range(24):
    op = azar.choice(g3.OPS)
    m = azar.randrange(1, 513)
    n = azar.randrange(1, 513)
    k = azar.randrange(1, 513)
    caso_spv(op, m, n, k)
print("aleatorio semilla 117 x86 SPIR-V: 24 "
      "especificaciones exactas byte a byte")

# Conversion exacta exhaustiva: la conversion
# entera del kernel contra el oraculo de
# hace_gpu3 en los 65536 patrones (inf y NaN
# incluidos), f16 finito contra struct e y
# bf16 contra el corrimiento de 16 bits.
for bits in range(65536):
    assert g3s.convierte_spirv(12, bits) == \
        g3.f16_a_f32_bits(bits), hex(bits)
    assert g3s.convierte_spirv(13, bits) == \
        bits << 16, hex(bits)
    if ((bits >> 10) & 0x1F) != 0x1F:
        valor = struct.unpack(
            "<e", struct.pack("<H", bits))[0]
        esperado = struct.unpack(
            "<I", struct.pack("<f", valor))[0]
        assert g3.f16_a_f32_bits(bits) == esperado
        assert g3.exacto_f16(bits) == Fraction(valor)
    if ((bits >> 7) & 0xFF) != 0xFF:
        valor32 = struct.unpack(
            "<f", struct.pack("<I", bits << 16))[0]
        assert g3.exacto_bf16(bits) == \
            Fraction(valor32), hex(bits)
assert g3s.convierte_spirv(12, 0x0001) == 0x33800000
assert g3s.convierte_spirv(12, 0x03FF) == 0x387FC000
assert g3s.convierte_spirv(12, 0x7BFF) == 0x477FE000
assert g3s.convierte_spirv(12, 0x8000) == 0x80000000
assert g3s.convierte_spirv(12, 0x7C00) == 0x7F800000
assert g3s.convierte_spirv(13, 0x0001) == 0x00010000
assert g3s.convierte_spirv(13, 0x7F7F) == 0x7F7F0000
print("conversion exacta: conversion entera "
      "SPIR-V exhaustiva 65536 patrones contra "
      "oraculo f16/bf16 (subnormal minimo 0x0001 "
      "-> f32 0x33800000, inf incluido), f16 "
      "finito contra struct e, bf16 corrimiento "
      "16 bits exacto")

# Semantica desde buffers empaquetados de la
# ABI contra formula independiente.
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


# Empaquetado ABI: bajos par, altos impar,
# media palabra final en cero e ignorada.
assert g3s.empaqueta_entradas([1, 2, 3]) == \
    [1 | (2 << 16), 3]
assert g3s.desempaqueta_entradas(
    [1 | (2 << 16), 3 | (0xFFFF << 16)], 3) == [1, 2, 3]
assert g3s.tamanos_buffer(3, 5, 7) == (11, 18, 15)
assert g3s.tamanos_buffer(1, 1, 1) == (1, 1, 1)
for op, codifica in (
        (12, g3.bits_f16),
        (13, lambda v: g3.bits_bf16_de_f32(bits_de(v)))):
    x = [codifica(v) for v in (1, 2, 3, 4)]
    y = [codifica(v) for v in (5, 6, 7, 8)]
    assert [valor_de(b) for b in g3s.simula_paquete(
        op, 2, 2, 2, g3s.empaqueta_entradas(x),
        g3s.empaqueta_entradas(y))] == \
        [19.0, 22.0, 43.0, 50.0], op
for op in g3.OPS:
    for (m, n, k) in ((7, 5, 9), (17, 19, 23),
                      (16, 16, 16), (1, 1, 1),
                      (3, 5, 7)):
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
        xp = g3s.empaqueta_entradas(x)
        yp = g3s.empaqueta_entradas(y)
        assert len(xp) == g3s.tamanos_buffer(m, n, k)[0]
        assert len(yp) == g3s.tamanos_buffer(m, n, k)[1]
        assert g3s.simula_paquete(op, m, n, k, xp, yp) \
            == independiente(op, m, n, k, x, y), \
            (op, m, n, k)
        assert g3s.simula_paquete(op, m, n, k, xp, yp) \
            == g3.simula(op, m, n, k, x, y)
assert g3s.simula_paquete(
    12, 1, 1, 1, [0x0001], [0x3C00]) == [0x33800000]
assert g3s.simula_paquete(
    13, 1, 1, 1, [0x0001], [0x3F80]) == [0x00010000]
assert valor_de(g3s.simula_paquete(
    12, 1, 1, 1, [0x7BFF], [0x3C00])[0]) == 65504.0
print("semantica simula_paquete: matmul 2x2 "
      "conocido f16/bf16, aleatorio 7x5x9, cruce "
      "de tiles 17x19x23 e impar 3x5x7 contra "
      "formula independiente y simula de PTX, "
      "empaquetado par/impar y tamanos de buffer "
      "exactos, subnormales y maximo f16 65504")

# Errores SPIR-V: 0 <codigo> exit 9, salida
# previa intacta; entrada ausente exit 3.
def con_spec3(magia=g3.MAGIA, version=3, op=12,
              m=16, bloque=256, a=0, n=16, k=16,
              reservado=0):
    return struct.pack(
        "<9Q", magia, version, op, m, bloque,
        a % U64, n, k, reservado)


errores_spv = {
    "magia": (con_spec3(magia=123), 5001),
    "version-1": (con_spec3(version=1), 5001),
    "version-2": (con_spec3(version=2), 5001),
    "version-4": (con_spec3(version=4), 5001),
    "reservado": (con_spec3(reservado=1), 5001),
    "corto-v1": (hg.empaqueta(1, 10, 32), 5001),
    "spec-v2": (g2.empaqueta(9, 16, 256, 0, 16, 16),
                5001),
    "largo": (g3.empaqueta(12, 16, 16, 16)
              + b"\x00" * 8, 5001),
    "op-cero": (con_spec3(op=0), 5002),
    "op-v2-matmul": (con_spec3(op=9), 5002),
    "op-11": (con_spec3(op=11), 5002),
    "op-14": (con_spec3(op=14), 5002),
    "bloque-0": (con_spec3(bloque=0), 5002),
    "bloque-128": (con_spec3(bloque=128), 5002),
    "bloque-255": (con_spec3(bloque=255), 5002),
    "bloque-257": (con_spec3(bloque=257), 5002),
    "bloque-512": (con_spec3(bloque=512), 5002),
    "bloque-1024": (con_spec3(op=13, bloque=1024),
                    5002),
    "a-no-cero": (con_spec3(a=1), 5002),
    "a-altos": (con_spec3(op=13, a=1 << 63), 5002),
    "m-cero": (con_spec3(m=0), 5002),
    "n-cero": (con_spec3(n=0), 5002),
    "k-cero": (con_spec3(op=13, k=0), 5002),
    "m-grande": (con_spec3(m=4097), 5002),
    "n-grande": (con_spec3(n=4097), 5002),
    "k-grande": (con_spec3(op=13, k=4097), 5002),
    "trabajo": (con_spec3(m=2048, n=2048, k=512),
                5002),
    "trabajo-bf16": (con_spec3(op=13, m=4096,
                               n=4096, k=128), 5002),
}
previo_spv = b"spv-viejo-no-tocar"
for caso_error, (datos, esperado) in \
        errores_spv.items():
    codigo, salida, bytes_salida, _ = corre_spv(
        datos, previo=previo_spv)
    assert codigo == 9 and salida == [0, esperado], \
        (caso_error, codigo, salida)
    assert bytes_salida == previo_spv, caso_error
codigo, salida, bytes_salida, _ = corre_spv(
    None, previo=previo_spv)
assert codigo == 3 and salida == [] and \
    bytes_salida == previo_spv
print(f"errores x86 SPIR-V: {len(errores_spv)} casos "
      f"5001/5002 exit 9 con kernel.spv previo "
      f"intacto; entrada ausente exit 3 READFILE")

# --- Compuerta v3: flujo, vetos, revocacion ---
CLAVE = open(os.path.join(ECO, "clave-privada.txt"),
             "rb").read()
PREVIO = b"lanza3-viejo-no-tocar"
# Spec v3: (op, M, bloque, a, N, K).
SPEC = (12, 128, 256, 0, 128, 128)


def spec_bytes_de(spec):
    op, m, bloque, a, n, k = spec
    return g3.empaqueta(op, m, n, k, bloque, a)


class Caso:
    # Sesion con estado en un cwd temporal: spec,
    # kernel3.lanza previo y los cuatro archivos
    # efimeros viven entre corridas, como en uso.
    def __init__(self, spec=SPEC, arm=False,
                 rutas=None, previo=PREVIO):
        self.td = tempfile.mkdtemp(
            prefix="void-v117-")
        self.spec = spec
        self.arm = arm
        base = TERMUX if rutas == "termux" else ECO
        sufijo = "-arm64" if arm else ""
        self.rutas = (
            os.path.join(base,
                         "gpu3-lanza-efimero" + sufijo),
            os.path.join(base,
                         "aprueba-gpu3-efimero" + sufijo),
            os.path.join(base,
                         "revoca-gpu3-efimero" + sufijo))
        self.pon("spec.bin",
                 spec_bytes_de(spec) if spec else None)
        if previo is not None:
            self.pon("kernel3.lanza", previo)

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
        return self.lee("gpu3-efimero-propuesta.bin")

    def estado(self):
        return self.lee("gpu3-efimero-estado.bin")

    def kernel(self):
        return self.lee("kernel3.lanza")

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
        if salida is None:
            salida = ("gpu3-efimero-aprueba.bin"
                      if cual == 1
                      else "gpu3-efimero-revoca.bin")
        cabecera = ("VOID-APRUEBA-GPU3-EFIMERO1"
                    if cual == 1 else
                    "VOID-REVOCA-GPU3-EFIMERO1")
        self.pon("clave.txt", clave)
        self.pon("config", (
            f"{cabecera}\ngpu3-efimero-propuesta.bin\n"
            f"clave.txt\n{salida}\n").encode())
        codigo, salida_nums, ms = self.corre(cual, "config")
        return codigo, salida_nums, self.lee(salida), ms

    def cierra(self):
        shutil.rmtree(self.td, ignore_errors=True)


def reto_valido(caso, spec=SPEC):
    propuesta = caso.propuesta()
    assert propuesta is not None
    assert hf.propuesta_gpu3_valida(propuesta)
    campos = struct.unpack("<15Q", propuesta)
    op, m, bloque, a, n, k = spec
    assert campos[2:10] == (
        op, m, bloque, g3e.grid_de(m, n), a, n, k,
        g3e.huella_spec(spec_bytes_de(spec))), campos
    assert campos[10] or campos[11]
    assert campos[13] - campos[12] == 300000
    assert campos[12] <= ahora_ms() <= campos[13]
    assert caso.estado() == hf.estado_gpu3_de(
        propuesta, 0)
    return propuesta


def flujo_aprobado(spec=SPEC, arm=False, rutas=None):
    caso = Caso(spec, arm=arm, rutas=rutas)
    try:
        codigo, salida, _ = caso.gate()
        assert codigo == 7, (codigo, salida)
        propuesta = reto_valido(caso, spec)
        assert salida == g3e.salida_esperada(
            *spec, propuesta, aprobado=False), salida
        assert caso.kernel() == PREVIO
        caso.pon("gpu3-efimero-aprueba.bin",
                 g3e.aprobacion_de(propuesta))
        codigo, salida, _ = caso.gate()
        assert codigo == 0, (codigo, salida)
        assert salida == g3e.salida_esperada(
            *spec, propuesta, aprobado=True), salida
        assert caso.kernel() == g3e.recibo_esperado(*spec)
        assert hf.recibo_gpu3_valido(caso.kernel())
        assert caso.estado() == hf.estado_gpu3_de(
            propuesta, 1)
        return caso, propuesta
    except Exception:
        caso.cierra()
        raise


# Flujo entero x86: veto emite reto, veto sin
# firma idempotente (mismo nonce), aprueba-gpu3-
# efimero firma en void, compuerta aprueba y
# consume, replay de la misma aprobacion rota.
caso = Caso()
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
propuesta = reto_valido(caso)
assert salida == g3e.salida_esperada(
    *SPEC, propuesta, aprobado=False)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.propuesta() == propuesta
assert caso.estado() == hf.estado_gpu3_de(propuesta, 0)
codigo, salida, aprobacion, _ = caso.firma()
assert codigo == 0 and salida == [1, 120, 376], salida
assert aprobacion == g3e.aprobacion_de(propuesta)
assert hf.verifica_aprobacion_gpu3(aprobacion, n_pub)
codigo, salida, _ = caso.gate()
assert codigo == 0, (codigo, salida)
assert salida == g3e.salida_esperada(
    *SPEC, propuesta, aprobado=True)
assert caso.kernel() == g3e.recibo_esperado(*SPEC)
assert caso.estado() == hf.estado_gpu3_de(propuesta, 1)
kernel_ok = caso.kernel()
codigo, salida, _ = caso.gate()
assert codigo == 7, "replay"
propuesta2 = reto_valido(caso)
assert propuesta2 != propuesta
assert salida == g3e.salida_esperada(
    *SPEC, propuesta2, aprobado=False)
assert caso.kernel() == kernel_ok
caso.cierra()
print("flujo x86 compuerta v3: veto emite reto "
      "VOID-G3P vigente con estado 0, veto sin "
      "firma idempotente, aprueba-gpu3-efimero "
      "firma en void (1 120 376) byte a byte "
      "contra oraculo RSA, compuerta aprueba, "
      "consume estado 1 antes de kernel3.lanza "
      "VOID-G3L y el replay de la misma "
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
    print("OpenSSL verifica la aprobacion GPU v3 "
          "efimera hecha en void: Verified OK")

# Ambas ops con bordes aprobadas con firma
# oraculo, y aleatorio determinista semilla 117.
for spec in ((12, 1, 256, 0, 1, 1),
             (13, 16, 256, 0, 16, 16),
             (12, 17, 256, 0, 19, 23),
             (13, 31, 256, 0, 33, 47),
             (12, 4096, 256, 0, 16, 16),
             (13, 4096, 256, 0, 4096, 1),
             (12, 128, 256, 0, 128, 128),
             (13, 1, 256, 0, 4096, 512),
             (12, 512, 256, 0, 1, 4096)):
    caso, _ = flujo_aprobado(spec)
    caso.cierra()
print("ops x86 aprobadas efimeras v3: matmul "
      "f16/bf16 bordes 1x1x1..4096x4096x1, tiles "
      "parciales y grid total de tiles exacto, "
      "kernel3.lanza VOID-G3L byte a byte")
for _ in range(8):
    spec = (azar.choice(g3.OPS),
            azar.randrange(1, 513), 256, 0,
            azar.randrange(1, 513),
            azar.randrange(1, 513))
    caso, _ = flujo_aprobado(spec)
    caso.cierra()
print("aleatorio semilla 117 x86 compuerta: 8 "
      "especificaciones v3 aprobadas efimeras "
      "exactas contra oraculo")

# Vetos de aprobacion: sin firma, firma de otro
# reto, alterada, propuesta torcida con FNV
# recalculado, truncada/larga/basura, aprobacion
# v2 v115 y aprobacion v1 v113. El reto
# pendiente y el estado quedan intactos.
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
buena = g3e.aprobacion_de(propuesta)
alterada = bytearray(buena)
alterada[200] ^= 1
prop_torcida = bytearray(propuesta)
struct.pack_into("<Q", prop_torcida, 80,
                 struct.unpack_from(
                     "<Q", propuesta, 80)[0] ^ 1)
struct.pack_into("<Q", prop_torcida, 112,
                 hg.fnv1a64(bytes(prop_torcida[:112])))
otro_reto = g3e.propuesta_de(
    *SPEC, 111, 222, ahora_ms())
vetos = {
    "firma-otro-reto": g3e.aprobacion_de(otro_reto),
    "firma-alterada": bytes(alterada),
    "propuesta-torcida-fnv": bytes(prop_torcida)
        + buena[120:],
    "truncada": buena[:375],
    "larga": buena + b"\0",
    "basura": b"si, lanza" * 42,
    "vacia": b"",
    "aprobacion-v115": g2e.aprobacion_de(
        g2e.propuesta_de(9, 128, 256, 0, 128, 128,
                         111, 222, ahora_ms())),
    "aprobacion-v113": ge.aprobacion_de(
        ge.propuesta2_de(2, 100000, 256, -3,
                         111, 222, ahora_ms())),
}
for nombre, aprob in vetos.items():
    caso.pon("gpu3-efimero-aprueba.bin", aprob)
    codigo, salida, _ = caso.gate()
    assert codigo == 7, (nombre, codigo, salida)
    assert salida == g3e.salida_esperada(
        *SPEC, propuesta, aprobado=False), nombre
    assert caso.kernel() == PREVIO, nombre
    assert caso.propuesta() == propuesta, nombre
    assert caso.estado() == hf.estado_gpu3_de(
        propuesta, 0), nombre
caso.pon("gpu3-efimero-aprueba.bin", None)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert caso.propuesta() == propuesta
caso.pon("gpu3-efimero-aprueba.bin", buena)
codigo, salida, _ = caso.gate()
assert codigo == 0 and caso.kernel() == \
    g3e.recibo_esperado(*SPEC)
caso.cierra()
print(f"vetos x86 compuerta v3: {len(vetos) + 1} "
      f"casos (otro reto, alterada, propuesta "
      f"torcida con FNV recalculado, truncada/"
      f"larga/basura, aprobacion v2 v115 y v1 "
      f"v113, sin firma) exit 7 con reto/estado/"
      f"kernel3.lanza intactos, y la aprobacion "
      f"buena aprueba despues")

# Cruce G2-G3 de firmantes y compuertas: el
# firmante v2 no firma la propuesta G3P, los
# firmantes v3 no firman la G2P, y la compuerta
# v2 veta la aprobacion v3 (la v3 ya veto la
# v2 arriba).
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.pon("clave.txt", CLAVE)
caso.pon("config", (
    "VOID-APRUEBA-GPU2-EFIMERO1\n"
    "gpu3-efimero-propuesta.bin\nclave.txt\n"
    "salida.bin\n").encode())
r = subprocess.run(
    [os.path.join(ECO, "aprueba-gpu2-efimero"),
     "config"], capture_output=True, text=True,
    cwd=caso.td, timeout=300)
assert r.returncode == 9, (r.returncode, r.stdout)
assert caso.lee("salida.bin") is None
caso.pon("gpu3-efimero-propuesta.bin",
         g2e.propuesta_de(9, 128, 256, 0, 128, 128,
                          111, 222, ahora_ms()))
for cual in (1, 2):
    codigo, salida, salida_bin, _ = caso.firma(
        cual=cual, salida="salida.bin")
    assert codigo == 9, (cual, codigo, salida)
    assert salida_bin is None, cual
caso.cierra()
with tempfile.TemporaryDirectory() as td:
    with open(os.path.join(td, "spec.bin"), "wb") as f:
        f.write(g2.empaqueta(9, 128, 256, 0, 128, 128))
    with open(os.path.join(td, "kernel2.lanza"),
              "wb") as f:
        f.write(PREVIO)
    prop3 = g3e.propuesta_de(*SPEC, 111, 222, ahora_ms())
    with open(os.path.join(
            td, "gpu2-efimero-aprueba.bin"), "wb") as f:
        f.write(g3e.aprobacion_de(prop3))
    r = subprocess.run(
        [os.path.join(ECO, "gpu2-lanza-efimero"),
         "spec.bin"], capture_output=True, text=True,
        cwd=td, timeout=300)
    assert r.returncode == 7, (r.returncode, r.stdout)
    assert open(os.path.join(td, "kernel2.lanza"),
                "rb").read() == PREVIO
    prop2 = open(os.path.join(
        td, "gpu2-efimero-propuesta.bin"), "rb").read()
    assert hf.propuesta_gpu2_valida(prop2)
print("cruce G2-G3 x86: aprueba-gpu2-efimero no "
      "firma la propuesta VOID-G3P, los firmantes "
      "v3 no firman la VOID-G2P (exit 9 sin "
      "salida), la compuerta v3 veta la "
      "aprobacion v2 y la compuerta v2 veta la "
      "aprobacion v3 con kernel intacto")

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
assert aprob_otra == hf.firma_propuesta_gpu3(
    propuesta, n2, d2)
assert hf.verifica_aprobacion_gpu3(aprob_otra, n2)
assert not hf.verifica_aprobacion_gpu3(aprob_otra, n_pub)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert caso.propuesta() == propuesta
caso.cierra()
print("otra llave x86: aprueba-gpu3-efimero firma "
      "exacto con ella, la compuerta veta exit 7 "
      "porque la publica fijada en el grafo no "
      "calza")

# Revocacion: valida graba estado 2 y veta sin
# rotar; borrarla no resucita; basura/otra
# propuesta/otra llave/revocacion v2 veta sin
# rotar y quitarla restaura.
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.pon("gpu3-efimero-aprueba.bin",
         g3e.aprobacion_de(propuesta))
codigo, salida, revocacion, _ = caso.firma(cual=2)
assert codigo == 0 and salida == [1, 72, 328], salida
assert revocacion == hf.firma_revocacion_gpu3(
    propuesta, n_pub, d_priv)
assert hf.verifica_revocacion_gpu3(
    revocacion, propuesta, n_pub)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert caso.propuesta() == propuesta
assert caso.estado() == hf.estado_gpu3_de(propuesta, 2)
caso.pon("gpu3-efimero-revoca.bin", None)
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
        ("otra-propuesta", hf.firma_revocacion_gpu3(
            otro_reto, n_pub, d_priv)),
        ("otra-llave", hf.firma_revocacion_gpu3(
            propuesta, n2, d2)),
        ("revocacion-v115", hf.firma_revocacion_gpu2(
            g2e.propuesta_de(9, 128, 256, 0, 128, 128,
                             111, 222, ahora_ms()),
            n_pub, d_priv)),
        ("truncada", hf.firma_revocacion_gpu3(
            propuesta, n_pub, d_priv)[:327])):
    caso.pon("gpu3-efimero-revoca.bin", rev)
    codigo, salida, _ = caso.gate()
    assert codigo == 7, (nombre, codigo, salida)
    assert caso.kernel() == PREVIO, nombre
    assert caso.propuesta() == propuesta, nombre
    assert caso.estado() == hf.estado_gpu3_de(
        propuesta, 0), nombre
caso.pon("gpu3-efimero-revoca.bin", None)
caso.pon("gpu3-efimero-aprueba.bin",
         g3e.aprobacion_de(propuesta))
codigo, salida, _ = caso.gate()
assert codigo == 0 and caso.kernel() == \
    g3e.recibo_esperado(*SPEC)
caso.cierra()
print("revocacion x86: VOID-G3R firmada en void "
      "(1 72 328) graba estado 2 y veta sin "
      "rotar, borrarla rota por estado sin "
      "resucitar; basura/otra propuesta/otra "
      "llave/revocacion v2 v115/truncada veta "
      "fail-closed sin rotar y quitarla restaura "
      "la aprobacion")

# Vencida y futura: el firmante no firma, la
# compuerta rota el pendiente fuera de ventana,
# y revocar una vencida si se firma.
ahora = ahora_ms()
vencida = g3e.propuesta_de(
    *SPEC, 333, 444, ahora - 400000)
futura = g3e.propuesta_de(
    *SPEC, 555, 666, ahora + 100000)
for nombre, prop in (("vencida", vencida),
                     ("futura", futura)):
    caso = Caso()
    caso.pon("gpu3-efimero-propuesta.bin", prop)
    codigo, salida, salida_bin, _ = caso.firma(
        salida="salida.bin")
    assert codigo == 9, (nombre, codigo, salida)
    assert salida_bin is None, nombre
    codigo, salida, revocacion, _ = caso.firma(
        cual=2, salida="salida-rev.bin")
    assert codigo == 0 and salida == [1, 72, 328], \
        (nombre, codigo, salida)
    assert revocacion == hf.firma_revocacion_gpu3(
        prop, n_pub, d_priv)
    caso.cierra()
    caso = Caso()
    caso.pon("gpu3-efimero-propuesta.bin", prop)
    caso.pon("gpu3-efimero-estado.bin",
             hf.estado_gpu3_de(prop, 0))
    caso.pon("gpu3-efimero-aprueba.bin",
             g3e.aprobacion_de(prop))
    codigo, salida, _ = caso.gate()
    assert codigo == 7, (nombre, codigo, salida)
    nueva = reto_valido(caso)
    assert nueva != prop
    assert caso.kernel() == PREVIO
    caso.cierra()
print("vencida/futura x86: aprueba-gpu3-efimero "
      "no firma exit 9 sin salida, revoca-gpu3-"
      "efimero si firma el VOID-G3R, y la "
      "compuerta rota el pendiente fuera de "
      "ventana aunque la aprobacion sea valida")

# Estado borrado/torcido y spec distinta rotan.
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.pon("gpu3-efimero-aprueba.bin",
         g3e.aprobacion_de(propuesta))
caso.pon("gpu3-efimero-estado.bin", None)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert reto_valido(caso) != propuesta
caso.cierra()
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.pon("gpu3-efimero-aprueba.bin",
         g3e.aprobacion_de(propuesta))
caso.pon("gpu3-efimero-estado.bin", b"x" * 64)
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
assert reto_valido(caso) != propuesta
caso.cierra()
caso = Caso()
caso.gate()
propuesta = reto_valido(caso)
caso.spec = (12, 128, 256, 0, 129, 128)
caso.pon("spec.bin", spec_bytes_de(caso.spec))
caso.pon("gpu3-efimero-aprueba.bin",
         g3e.aprobacion_de(propuesta))
codigo, salida, _ = caso.gate()
assert codigo == 7 and caso.kernel() == PREVIO
nueva = reto_valido(caso, caso.spec)
assert nueva != propuesta
caso.cierra()
print("estado/spec x86: estado borrado o torcido "
      "mata la aprobacion y rota, y cambiar la "
      "spec v3 (N del matmul) rota a reto nuevo")

# Firmantes no firman propuesta torcida.
base_prop = g3e.propuesta_de(
    *SPEC, 777, 888, ahora_ms())


def con_campo(base, off, valor, refix=True):
    datos = bytearray(base)
    struct.pack_into("<Q", datos, off, valor % U64)
    if refix:
        struct.pack_into("<Q", datos, 112,
                         hg.fnv1a64(bytes(datos[:112])))
    return bytes(datos)


torcidas = {
    "magia-v2": b"VOID-G2P" + base_prop[8:],
    "magia-v1": b"VOID-GL2" + base_prop[8:],
    "version-2": con_campo(base_prop, 8, 2),
    "op-v2": con_campo(base_prop, 16, 9),
    "op-11": con_campo(base_prop, 16, 11),
    "op-14": con_campo(base_prop, 16, 14),
    "m-cero": con_campo(base_prop, 24, 0),
    "bloque-128": con_campo(base_prop, 32, 128),
    "bloque-512": con_campo(base_prop, 32, 512),
    "grid-mal": con_campo(base_prop, 40, 63),
    "a-no-cero": con_campo(base_prop, 48, 1),
    "n-cero": con_campo(base_prop, 56, 0),
    "k-cero": con_campo(base_prop, 64, 0),
    "m-grande": con_campo(base_prop, 24, 4097),
    "trabajo-grande": con_campo(
        con_campo(con_campo(base_prop, 24, 4096),
                  56, 4096), 64, 128),
    "ventana": con_campo(
        base_prop, 104,
        struct.unpack_from("<Q", base_prop, 104)[0] + 1),
    "fnv-mal": con_campo(base_prop, 112, 12345,
                         refix=False),
    "corta": base_prop[:119],
    "larga": base_prop + b"\0",
}
datos = bytearray(base_prop)
struct.pack_into("<Q", datos, 80, 0)
struct.pack_into("<Q", datos, 88, 0)
struct.pack_into("<Q", datos, 112,
                 hg.fnv1a64(bytes(datos[:112])))
torcidas["nonce-cero"] = bytes(datos)
for nombre, datos in torcidas.items():
    assert not hf.propuesta_gpu3_valida(datos), nombre
    for cual in (1, 2):
        caso = Caso()
        caso.pon("gpu3-efimero-propuesta.bin", datos)
        caso.pon("salida.bin", PREVIO)
        codigo, salida, salida_bin, _ = caso.firma(
            cual=cual, salida="salida.bin")
        assert codigo == 9, (nombre, cual, codigo, salida)
        assert salida_bin == PREVIO, (nombre, cual)
        caso.cierra()
print(f"firmantes x86: {len(torcidas)} propuestas "
      f"torcidas (magia v2/v1/version/op/M/bloque/"
      f"grid/a/N/K/trabajo/nonce/ventana/FNV/"
      f"largo) exit 9 en aprueba y revoca sin "
      f"tocar salida")

# Errores de spec v3 en la compuerta: 5001/5002
# exit 9, sin tocar kernel3.lanza ni emitir reto.
errores_gate = {
    "corta": (spec_bytes_de(SPEC)[:71], 5001),
    "larga": (spec_bytes_de(SPEC) + b"\0", 5001),
    "spec-v1": (hg.empaqueta(2, 100000, 256, -3), 5001),
    "spec-v2": (g2.empaqueta(9, 128, 256, 0, 128, 128),
                5001),
    "magia": (con_spec3(magia=123), 5001),
    "version-2": (con_spec3(version=2), 5001),
    "version-4": (con_spec3(version=4), 5001),
    "reservado": (con_spec3(reservado=1), 5001),
    "op-cero": (con_spec3(op=0), 5002),
    "op-v2": (con_spec3(op=9), 5002),
    "op-11": (con_spec3(op=11), 5002),
    "op-14": (con_spec3(op=14), 5002),
    "bloque-128": (con_spec3(bloque=128), 5002),
    "bloque-512": (con_spec3(op=13, bloque=512), 5002),
    "a-no-cero": (con_spec3(a=1), 5002),
    "m-cero": (con_spec3(m=0), 5002),
    "n-cero": (con_spec3(n=0), 5002),
    "k-cero": (con_spec3(op=13, k=0), 5002),
    "m-grande": (con_spec3(m=4097), 5002),
    "n-grande": (con_spec3(n=4097), 5002),
    "k-grande": (con_spec3(op=13, k=4097), 5002),
    "trabajo": (con_spec3(m=2048, n=2048, k=512),
                5002),
}
for nombre, (datos, esperado) in errores_gate.items():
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
print(f"errores x86 compuerta v3: "
      f"{len(errores_gate)} casos 5001/5002 exit 9 "
      f"con kernel3.lanza intacto y sin reto "
      f"(incluidas spec v1 de 56 B y v2); entrada "
      f"ausente exit 3 READFILE")

# ARM simulado: SPIR-V ambas ops con copia
# Termux y error, compuerta flujo entero con
# copias prueba-termux, replay y revocacion,
# y firma en void ARM.
caso_spv(12, 17, 19, 23, arm=True)
caso_spv(13, 128, 128, 128, arm=True,
         ruta=os.path.join(TERMUX, "gpu3-spirv-arm64"))
codigo, salida, bytes_salida, _ = corre_spv(
    con_spec3(bloque=128), previo=previo_spv, arm=True)
assert codigo == 9 and salida == [0, 5002]
assert bytes_salida == previo_spv
print("ARM simulado SPIR-V: matmul f16 17x19x23 "
      "y bf16 128x128x128 exactos byte a byte, "
      "copia prueba-termux igual, bloque malo "
      "exit 9 sin tocar kernel.spv")
caso, propuesta = flujo_aprobado(arm=True,
                                 rutas="termux")
codigo, salida, _ = caso.gate()
assert codigo == 7, "replay ARM"
propuesta2 = reto_valido(caso)
assert propuesta2 != propuesta
codigo, salida, revocacion, _ = caso.firma(cual=2)
assert codigo == 0 and salida == [1, 72, 328]
assert revocacion == hf.firma_revocacion_gpu3(
    propuesta2, n_pub, d_priv)
codigo, salida, _ = caso.gate()
assert codigo == 7
assert caso.estado() == hf.estado_gpu3_de(
    propuesta2, 2)
caso.cierra()
caso = Caso(arm=True)
caso.gate()
propuesta = reto_valido(caso)
codigo, salida, aprobacion, _ = caso.firma()
assert codigo == 0 and salida == [1, 120, 376]
assert aprobacion == g3e.aprobacion_de(propuesta)
codigo, salida, _ = caso.gate()
assert codigo == 0
assert caso.kernel() == g3e.recibo_esperado(*SPEC)
caso.cierra()
print("ARM simulado compuerta v3: reto/firma en "
      "void/aprueba/replay/revocacion con copias "
      "prueba-termux byte a byte contra oraculo")

# Rechazos de compilacion sin llaves de efecto
# en los cuatro programas, x86+ARM gen0/gen1.
def grafo_de(prog):
    return voidc.encode(voidc.de_signos(prog.signos()))


sin_spv = lambda *fuera: [d for d in g3s.LLAVES
                          if d not in fuera]
sin_gate = lambda *fuera: [d for d in g3e.LLAVES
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
        ("sin-disco-leer", sin_spv("LLAVE_DISCO_LEER")),
        ("sin-archivo-escribir",
         sin_spv("LLAVE_ARCHIVO_ESCRIBIR")),
        ("sin-llaves", [])):
    casos_malos["spirv-" + etiqueta] = grafo_de(
        g3s.construye(llaves=llaves))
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
        g3e.construye(llaves=llaves))
for etiqueta, llaves in (
        ("sin-disco-leer", sin_apr("LLAVE_DISCO_LEER")),
        ("sin-archivo-leer",
         sin_apr("LLAVE_ARCHIVO_LEER")),
        ("sin-archivo-escribir",
         sin_apr("LLAVE_ARCHIVO_ESCRIBIR")),
        ("sin-tiempo", sin_apr("LLAVE_TIEMPO"))):
    casos_malos["aprueba-" + etiqueta] = grafo_de(
        hf.construye_aprueba_gpu3_efimero(llaves=llaves))
for etiqueta, llaves in (
        ("sin-disco-leer", sin_rev("LLAVE_DISCO_LEER")),
        ("sin-archivo-leer",
         sin_rev("LLAVE_ARCHIVO_LEER")),
        ("sin-archivo-escribir",
         sin_rev("LLAVE_ARCHIVO_ESCRIBIR"))):
    casos_malos["revoca-" + etiqueta] = grafo_de(
        hf.construye_revoca_gpu3_efimero(llaves=llaves))
nodos_spv = PROGRAMAS["gpu3-spirv"][1]
grafo_spv = PROGRAMAS["gpu3-spirv"][2]
casos_malos["spirv-con-sin-disco"] = voidc.encode(
    voidc.con_huella(
        [n for n in nodos_spv if n[0] != O["HUELLA"]]
        + [(O["SIN_DISCO"], 0, 0)]))
casos_malos["spirv-huella"] = grafo_spv[:-2] + bytes(
    [grafo_spv[-2] ^ 1]) + grafo_spv[-1:]
nodos_gate = PROGRAMAS["gpu3-lanza-efimero"][1]
grafo_gate = PROGRAMAS["gpu3-lanza-efimero"][2]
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
    ruta = "/tmp/void-v117-rechazo"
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
      f"{len(casos_malos)} casos (gpu3-spirv sin "
      f"disco.leer/archivo.escribir, compuerta sin "
      f"disco.leer/archivo.leer/archivo.escribir/"
      f"azar/tiempo, firmantes sin llaves de "
      f"efecto, SIN_DISCO/SIN_AZAR y huella), "
      f"exit 9, intacto")

# Bench honesto SPIR-V: emitir, proceso entero
# contra oraculo Python en proceso.
for op in g3.OPS:
    datos_bench = g3.empaqueta(op, 512, 512, 512)
    esperado_fn = lambda op=op: g3s.spirv_esperado(
        op, 512, 512, 512)
    tiempos_void, tiempos_py = [], []
    for _ in range(15):
        codigo, salida, bytes_salida, ms = corre_spv(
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
    codigo, salida, bytes_salida, ms_arm = corre_spv(
        datos_bench, arm=True, timeout=600)
    assert codigo == 0 and bytes_salida == datos_py
    nombre_op = "f16" if op == 12 else "bf16"
    print(f"bench emitir gpu3-spirv matmul "
          f"{nombre_op} 512x512x512: void x86 "
          f"proceso entero mediana "
          f"{statistics.median(tiempos_void):.2f} ms, "
          f"Python en proceso (oraculo+FNV, sin "
          f"spawn) mediana "
          f"{statistics.median(tiempos_py):.2f} ms, "
          f"ARM simulado {ms_arm:.1f} ms "
          f"(simulador, no Termux nativo; es "
          f"emision, no kernel)")

# Bench honesto compuerta: aprobado con RSA y
# consumo, veto que emite reto, firmar en void,
# oraculo Python en proceso y ARM simulado.
spec_bench = (12, 512, 256, 0, 512, 512)
tiempos_ok, tiempos_veto, tiempos_firma = [], [], []
tiempos_py = []
for _ in range(5):
    caso = Caso(spec_bench)
    codigo, salida, ms = caso.gate()
    assert codigo == 7
    tiempos_veto.append(ms)
    propuesta = reto_valido(caso, spec_bench)
    caso.pon("gpu3-efimero-aprueba.bin",
             g3e.aprobacion_de(propuesta))
    codigo, salida, ms = caso.gate()
    assert codigo == 0
    assert caso.kernel() == g3e.recibo_esperado(
        *spec_bench)
    tiempos_ok.append(ms)
    caso.cierra()
caso = Caso(spec_bench)
caso.gate()
propuesta = reto_valido(caso, spec_bench)
aprob_bench = g3e.aprobacion_de(propuesta)
for _ in range(5):
    codigo, salida, salida_bin, ms = caso.firma()
    assert codigo == 0 and salida_bin == aprob_bench
    tiempos_firma.append(ms)
caso.cierra()
for _ in range(9):
    t0 = time.perf_counter()
    assert hf.verifica_aprobacion_gpu3(
        aprob_bench, n_pub)
    tiempos_py.append((time.perf_counter() - t0) * 1000)
caso = Caso(spec_bench, arm=True)
caso.gate()
propuesta = reto_valido(caso, spec_bench)
caso.pon("gpu3-efimero-aprueba.bin",
         g3e.aprobacion_de(propuesta))
codigo, salida, ms_arm = caso.gate()
assert codigo == 0
assert caso.kernel() == g3e.recibo_esperado(*spec_bench)
caso.cierra()
print(f"bench compuerta matmul f16 512x512x512: "
      f"void x86 aprobado efimero v3 con RSA y "
      f"consumo proceso entero mediana "
      f"{statistics.median(tiempos_ok):.2f} ms, "
      f"veto que emite reto mediana "
      f"{statistics.median(tiempos_veto):.2f} ms, "
      f"aprueba-gpu3-efimero firmar mediana "
      f"{statistics.median(tiempos_firma):.2f} ms, "
      f"Python en proceso verificar mediana "
      f"{statistics.median(tiempos_py):.3f} ms, ARM "
      f"simulado aprobado {ms_arm:.1f} ms "
      f"(simulador, no Termux nativo; sin GPU no "
      f"hay kernel que cronometrar)")

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 130
assert cuenta["bytes_signos"] == 9205655, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"autoria src {cuenta['bytes_src_autoria']} B, "
      f"eco {cuenta['bytes_eco_autoria']} B, "
      f"pruebas {cuenta['bytes_pruebas']} B, docs "
      f"{cuenta['bytes_docs']} B")
print("VERIFICACION v117 OK")
