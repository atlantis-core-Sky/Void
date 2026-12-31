#!/usr/bin/env python3
# void v101: backend SPIR-V eco/gpu-spirv en
# signos sin op nuevo. Misma especificacion
# VOID-GPU de argv[1] con disco.leer que
# gpu-ptx v100 (suma/saxpy/relu/escala i32, n
# 1..16777216, bloque potencia de dos
# 32..1024, a i32 con signo), modulo SPIR-V
# 1.3 Shader/GLCompute grid-stride
# determinista en kernel.spv con
# archivo.escribir confinado, buffers
# StorageBuffer x/y/c set 0 bindings 0/1/2,
# error de especificacion exit 9 sin tocar la
# salida. Casos exactos contra oraculo Python
# byte a byte, estructura SPIR-V revisada
# fuera (cabecera, secciones en orden legal,
# ids, decoraciones, entry point, constantes
# bloque/n/a, bucle e instruccion de la op;
# spirv-val si existe en la maquina),
# semantica del kernel simulada contra la
# especificacion, x86 por cadena signos y ARM
# gen0/gen1 byte a byte con copia
# prueba-termux, punto fijo x86/ARM, rechazos
# sin llaves y regresion v100 completa.
# Honesto: no hay GPU ni Vulkan aqui y no hay
# spirv-val instalado; el modulo no se ejecuta
# en esta maquina. Sin emojis.
import ast, hashlib, os, random, shutil, statistics
import struct, subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_gpu_spirv as hs
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hsignos
O = voidc.OPS
U64 = 1 << 64

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
ent = [e for e in entradas
       if e["nombre"] == "eco/gpu-spirv"]
assert ent and ent[0]["capacidades"] == \
    ("archivo.escribir,disco.leer,"
     "memoria-indexada"), ent
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

signos = open(os.path.join(ECO, "gpu-spirv.signos"),
              encoding="utf-8").read()
assert signos == hs.construye().signos() + "\n"
nodos = voidc.de_signos(signos)
voidc.check_general(nodos)
ops = {op for op, a, b in nodos}
for presente in ("READFILE", "ARCHIVO",
                 "LLAVE_DISCO_LEER",
                 "LLAVE_ARCHIVO_ESCRIBIR",
                 "SIN_RED_ENVIAR", "SIN_AZAR",
                 "REGISTRO", "ARENA"):
    assert O[presente] in ops, presente
for ausente in ("WRITEFILE", "LLAVE_DISCO_ESCRIBIR",
                "LLAVE_ARCHIVO_LEER", "RED",
                "LLAVE_RED", "RED6", "EXTERNA",
                "EXTERNA6", "AZAR", "LLAVE_AZAR",
                "HILO", "LLAVE_HILO", "TIEMPO",
                "HUMANO_APRUEBA"):
    assert O[ausente] not in ops, ausente
grafo = voidc.encode(nodos)
print(f"eco/gpu-spirv: {len(nodos)} nodos, "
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
with open("/tmp/sim_arm64_v101.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v101",
                "/tmp/sim_arm64_v101.c"], check=True)
SIM = "/tmp/sim_arm64_v101"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v101-{nombre}.grafo"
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


# Punto fijo x86 y cadena signos del gpu-spv.
elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v101-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
cadena = "/tmp/void-v101-cadena"
with open(cadena, "w", encoding="utf-8") as f:
    f.write(signos)
for herramienta in ("signos", "voidc-auto"):
    r = subprocess.run(
        [os.path.join(EJ, herramienta), cadena],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, (herramienta, r.stdout)
elf_x86 = open(cadena, "rb").read()
os.chmod(cadena, 0o755)
with open(os.path.join(ECO, "gpu-spirv"), "wb") as f:
    f.write(elf_x86)
os.chmod(os.path.join(ECO, "gpu-spirv"), 0o755)
assert struct.unpack_from("<H", elf_x86, 18)[0] == 62
print(f"eco/gpu-spirv x86: ELF {len(elf_x86)} B, "
      f"sha256 {hashlib.sha256(elf_x86).hexdigest()}, "
      f"cadena signos->grafo->voidc-auto ok")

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
GEN1 = "/tmp/void-v101-gen1-arm64"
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
GEN2 = "/tmp/void-v101-gen2-arm64"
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


elf_arm = compila_arm(grafo, "gpu-arm64")
for destino in (os.path.join(ECO, "gpu-spirv-arm64"),
                os.path.join(TERMUX, "gpu-spirv-arm64")):
    with open(destino, "wb") as f:
        f.write(elf_arm)
    os.chmod(destino, 0o755)
print(f"eco/gpu-spirv-arm64: ELF {len(elf_arm)} B "
      f"e_machine=183, sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, gen0 == "
      f"gen1 == oraculo byte a byte, copia "
      f"prueba-termux identica")
print(f"comparacion ELF mismo grafo: ARM "
      f"{len(elf_arm)} B contra x86 {len(elf_x86)} B "
      f"({len(elf_arm) / len(elf_x86):.2f}x)")

X86 = os.path.join(ECO, "gpu-spirv")
ARM = os.path.join(ECO, "gpu-spirv-arm64")


def corre(datos, spv_previo=None, arm=False, ruta=None,
          timeout=120):
    with tempfile.TemporaryDirectory() as td:
        if datos is not None:
            with open(os.path.join(td, "spec.bin"),
                      "wb") as f:
                f.write(datos)
        if spv_previo is not None:
            with open(os.path.join(td, "kernel.spv"),
                      "wb") as f:
                f.write(spv_previo)
        cmd = ([SIM, ruta or ARM, "spec.bin"] if arm
               else [ruta or X86, "spec.bin"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        spv = None
        ruta_spv = os.path.join(td, "kernel.spv")
        if os.path.exists(ruta_spv):
            spv = open(ruta_spv, "rb").read()
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, spv, ms


def fnv(datos):
    h = 14695981039346656037
    for byte in datos:
        h = ((h ^ byte) * 1099511628211) % U64
    return h


def revisa_spv(spv, op, n, bloque, a):
    # Estructura SPIR-V revisada fuera del
    # oraculo: cabecera, instrucciones que
    # teselan exacto, secciones en orden legal,
    # capacidad/modelo/entry/modo, decoraciones
    # de buffers y builtins, constantes
    # bloque/n/a, ids definidos sin repetir y
    # bajo el bound, etiquetas y saltos,
    # grid-stride y la instruccion de la op.
    assert len(spv) % 4 == 0 and len(spv) >= 20
    palabras = struct.unpack(
        f"<{len(spv) // 4}I", spv)
    assert palabras[0] == 0x07230203, hex(palabras[0])
    assert palabras[1] == 0x00010300, hex(palabras[1])
    assert palabras[2] == 0 and palabras[4] == 0
    bound = palabras[3]
    assert bound == 48, bound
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
    # Orden legal de secciones del modulo.
    rango = {17: 0, 14: 1, 15: 2, 16: 3, 71: 4,
             72: 4, 19: 5, 20: 5, 21: 5, 23: 5,
             29: 5, 30: 5, 32: 5, 33: 5, 43: 5,
             59: 5}
    rangos = []
    en_funcion = False
    for opcode, ops_ in insts:
        if opcode == 54:
            en_funcion = True
        rangos.append(6 if en_funcion
                      else rango[opcode])
    assert rangos == sorted(rangos), rangos
    por_op = {}
    for opcode, ops_ in insts:
        por_op.setdefault(opcode, []).append(ops_)
    assert por_op[17] == [(1,)]  # Shader
    assert por_op[14] == [(0, 1)]  # Logical GLSL450
    # Entry point GLCompute "main" y su interfaz:
    # solo los Input builtins (SPIR-V 1.3).
    (entrada,) = por_op[15]
    assert entrada[0] == 5  # GLCompute
    main = entrada[1]
    nombre = struct.pack("<2I", *entrada[2:4])
    assert nombre.split(b"\x00")[0] == b"main"
    interfaz = entrada[4:]
    assert por_op[16] == [(main, 17, bloque, 1, 1)]
    # Decoraciones por id destino.
    dec = {}
    for ops_ in por_op[71]:
        dec.setdefault(ops_[0], {})[ops_[1]] = ops_[2:]
    miembro = [(o[0], o[1], o[2], o[3:])
               for o in por_op[72]]
    assert len(miembro) == 1
    struct_id, miembro_n, dec_n, dec_v = miembro[0]
    assert miembro_n == 0 and dec_n == 35  # Offset
    assert dec_v == (0,)
    assert dec[struct_id][2] == ()  # Block
    strides = [v for d in dec.values()
               for k, v in d.items() if k == 6]
    assert strides == [(4,)], strides  # ArrayStride
    # Variables globales por clase de almacen.
    globales = [o for o in por_op[59]
                if o[2] in (1, 12)]
    buffers = {dec[o[1]][33][0]: o[1]
               for o in globales if o[2] == 12}
    assert sorted(buffers) == [0, 1, 2], buffers
    for binding, var in buffers.items():
        assert dec[var][34] == (0,)  # DescriptorSet
    assert dec[buffers[0]][24] == ()  # NonWritable
    assert dec[buffers[1]][24] == ()
    assert 24 not in dec[buffers[2]]
    builtins = {dec[o[1]][11][0]: o[1]
                for o in globales if o[2] == 1}
    assert sorted(builtins) == [24, 28], builtins
    assert sorted(interfaz) == sorted(
        builtins.values()), interfaz
    tipos_int = {(o[1], o[2]) for o in por_op[21]}
    assert tipos_int == {(32, 1), (32, 0)}
    # Constantes bloque/n/a/0 con su tipo.
    id_int = [o[0] for o in por_op[21] if o[2] == 1]
    id_uint = [o[0] for o in por_op[21] if o[2] == 0]
    constantes = {(o[0], o[2]): o[1]
                  for o in por_op[43]}
    assert constantes[(id_uint[0], bloque)]
    assert constantes[(id_int[0], n)]
    assert constantes[(id_int[0], a & 0xFFFFFFFF)]
    assert constantes[(id_int[0], 0)]
    c_bloque = constantes[(id_uint[0], bloque)]
    c_n = constantes[(id_int[0], n)]
    c_a = constantes[(id_int[0], a & 0xFFFFFFFF)]
    # Ids resultado: unicos y bajo el bound.
    # Indice del id resultado por opcode usado.
    res_idx = {19: 0, 20: 0, 21: 0, 23: 0, 29: 0,
               30: 0, 32: 0, 33: 0, 43: 1, 54: 1,
               59: 1, 61: 1, 65: 1, 81: 1, 124: 1,
               128: 1, 132: 1, 169: 1, 173: 1,
               177: 1, 248: 0}
    definidos = []
    for opcode, ops_ in insts:
        if opcode in res_idx:
            rid = ops_[res_idx[opcode]]
            assert 0 < rid < bound, (opcode, rid)
            definidos.append(rid)
    assert len(definidos) == len(set(definidos)), \
        definidos
    assert main in definidos
    # Etiquetas y saltos del bucle grid-stride.
    etiquetas = {o[0] for o in por_op[248]}
    assert len(etiquetas) == 6, etiquetas
    for o in por_op[249]:
        assert o[0] in etiquetas, o
    for o in por_op[250]:
        assert o[1] in etiquetas and \
            o[2] in etiquetas, o
    (merge,) = por_op[246]
    assert merge[0] in etiquetas and \
        merge[1] in etiquetas and merge[2] == 0
    # Funcion: variable local primero tras la
    # etiqueta de entrada, Return y fin al final.
    idx_fn = [k for k, (o, _) in enumerate(insts)
              if o == 54][0]
    assert insts[idx_fn][1][1] == main
    assert insts[idx_fn + 1][0] == 248
    assert insts[idx_fn + 2][0] == 59
    assert insts[idx_fn + 2][1][2] == 7  # Function
    assert insts[-2][0] == 253  # Return
    assert insts[-1][0] == 56  # FunctionEnd
    # Grid-stride: paso = NumWorkgroups.x*bloque
    # con OpIMul uint y guarda OpSLessThan i<n.
    assert any(o[3] == c_bloque for o in por_op[132])
    assert any(o[3] == c_n for o in por_op[177])
    # Cargas de x/y y almacen en c por access
    # chain sobre el buffer de cada binding.
    cadenas = {o[1]: o[2] for o in por_op[65]}
    assert sorted(cadenas.values()) == sorted(
        buffers.values()), cadenas
    almacenes = [o for o in por_op[62]
                 if o[0] in cadenas]
    assert len(almacenes) == 1
    assert cadenas[almacenes[0][0]] == buffers[2]
    # Instruccion de la op y conteos exactos
    # (IAdd/IMul extra son i+=paso y el paso).
    conteos = {o: len(por_op.get(o, []))
               for o in (128, 132, 169, 173)}
    esperado = {1: {128: 2, 132: 1, 169: 0, 173: 0},
                2: {128: 2, 132: 2, 169: 0, 173: 0},
                3: {128: 1, 132: 1, 169: 1, 173: 1},
                4: {128: 1, 132: 2, 169: 0, 173: 0}}[op]
    assert conteos == esperado, (op, conteos)
    if op in (2, 4):
        assert any(o[2] == c_a for o in por_op[132])
    assert fnv(spv) == hs.fnv1a64(spv)


def caso(op, n, bloque, a=0, arm=False, ruta=None):
    codigo, salida, spv, _ = corre(
        hs.empaqueta(op, n, bloque, a),
        arm=arm, ruta=ruta)
    assert codigo == 0, (op, codigo, salida)
    assert salida == hs.salida_esperada(op, n, bloque, a), \
        salida
    esperado = hs.spirv_esperado(op, n, bloque, a)
    assert spv == esperado, (len(spv or b""),
                              len(esperado))
    revisa_spv(spv, op, n, bloque, a)
    return spv


# Las 4 ops, bordes de n/bloque/a.
caso(1, 1, 32)
caso(1, hs.N_MAX, 1024)
caso(2, 100000, 256, -3)
caso(2, 999, 32, 2147483647)
caso(3, 12345, 128)
caso(4, 16777216, 512, -2147483648)
caso(4, 7, 64, 1)
print("ops x86: suma/saxpy/relu/escala, n 1 y "
      "16777216, bloque 32..1024, a -2^31 y 2^31-1, "
      "SPIR-V byte a byte con estructura revisada")

# Validador oficial si la maquina lo tiene; aqui
# no hay spirv-val, y eso se dice, no se finge.
spirv_val = shutil.which("spirv-val")
if spirv_val:
    with tempfile.TemporaryDirectory() as td:
        ruta_val = os.path.join(td, "kernel.spv")
        with open(ruta_val, "wb") as f:
            f.write(hs.spirv_esperado(2, 100000, 256,
                                       -3))
        r = subprocess.run(
            [spirv_val, "--target-env", "vulkan1.1",
             ruta_val], capture_output=True,
            text=True, timeout=120)
        assert r.returncode == 0, r.stdout + r.stderr
    print("spirv-val vulkan1.1: modulo saxpy valido")
else:
    print("spirv-val: no existe en esta maquina, "
          "sin validacion oficial ni ejecucion Vulkan")

# Aleatorio determinista de especificaciones.
azar = random.Random(101)
for _ in range(40):
    op = azar.choice((1, 2, 3, 4))
    n = azar.randrange(1, hs.N_MAX + 1)
    bloque = azar.choice((32, 64, 128, 256, 512, 1024))
    a = 0
    if op in (2, 4):
        a = azar.randrange(-2147483648, 2147483648) or 1
    caso(op, n, bloque, a)
print("aleatorio semilla 101 x86: 40 especificaciones "
      "exactas contra oraculo, SPIR-V byte a byte")

# Semantica del kernel simulada: lo que la GPU
# calcularia, contra formula independiente i32.
def i32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >= (1 << 31) else v


for op, a in ((1, 0), (2, -3), (3, 0), (4, 65536)):
    n = 1000
    x = [azar.randrange(-2147483648, 2147483648)
         for _ in range(n)]
    y = [azar.randrange(-2147483648, 2147483648)
         for _ in range(n)]
    esperado = []
    for i in range(n):
        if op == 1:
            esperado.append(i32(x[i] + y[i]))
        elif op == 2:
            esperado.append(i32(a * x[i] + y[i]))
        elif op == 3:
            esperado.append(x[i] if x[i] > 0 else 0)
        else:
            esperado.append(i32(a * x[i]))
    assert hs.simula(op, n, a, x, y) == esperado, op
print("semantica simulada: 4 ops x 1000 i32 con "
      "envoltura exactas contra formula independiente")

# Errores: 0 <codigo> exit 9, kernel.spv intacto.
def con_spec(magia=hs.MAGIA, version=1, op=1, n=10,
             bloque=32, a=0, reservado=0):
    return struct.pack("<7Q", magia, version, op, n,
                       bloque, a % U64, reservado)


previo = b"spv-viejo-no-tocar"
errores = {
    "magia": (con_spec(magia=123), 5001),
    "version": (con_spec(version=2), 5001),
    "reservado": (con_spec(reservado=1), 5001),
    "corto": (b"VOID-GPU", 5001),
    "largo": (hs.empaqueta(1, 10, 32) + b"\x00" * 8,
              5001),
    "op-cero": (con_spec(op=0), 5002),
    "op-cinco": (con_spec(op=5), 5002),
    "n-cero": (con_spec(n=0), 5002),
    "n-grande": (con_spec(n=hs.N_MAX + 1), 5002),
    "bloque-16": (con_spec(bloque=16), 5002),
    "bloque-2048": (con_spec(bloque=2048), 5002),
    "bloque-no-pot2": (con_spec(bloque=96), 5002),
    "a-en-suma": (con_spec(op=1, a=1), 5002),
    "a-en-relu": (con_spec(op=3, a=-1), 5002),
    "a-cero-saxpy": (con_spec(op=2, a=0), 5002),
    "a-cero-escala": (con_spec(op=4, a=0), 5002),
    "a-fuera-i32": (con_spec(op=2, a=2147483648), 5002),
    "a-fuera-i32-neg": (
        con_spec(op=4, a=-2147483649), 5002),
}
for nombre, (datos, esperado) in errores.items():
    codigo, salida, spv, _ = corre(
        datos, spv_previo=previo)
    assert codigo == 9 and salida == [0, esperado], \
        (nombre, codigo, salida)
    assert spv == previo, nombre
codigo, salida, spv, _ = corre(None, spv_previo=previo)
assert codigo == 3 and salida == [] and spv == previo
print(f"errores x86: {len(errores)} casos 5001/5002 "
      f"exit 9 con kernel.spv previo intacto; "
      f"entrada ausente exit 3 READFILE")

# ARM simulado: ops y error, copia Termux.
caso(2, 100000, 256, -3, arm=True)
caso(3, 999, 32, arm=True,
     ruta=os.path.join(TERMUX, "gpu-spirv-arm64"))
codigo, salida, spv, _ = corre(
    con_spec(op=9), spv_previo=previo, arm=True)
assert codigo == 9 and salida == [0, 5002]
assert spv == previo
print("ARM simulado: saxpy y relu exactos con SPIR-V "
      "byte a byte, copia prueba-termux igual, "
      "op mala exit 9 sin tocar kernel.spv")

# Rechazos de compilacion sin llaves x86+ARM.
def grafo_llaves(llaves):
    return voidc.encode(voidc.de_signos(
        hs.construye(llaves=llaves).signos()))


sin = lambda *fuera: [d for d in hs.LLAVES
                      if d not in fuera]
casos_malos = {
    "sin-disco-leer": grafo_llaves(
        sin("LLAVE_DISCO_LEER")),
    "sin-archivo-escribir": grafo_llaves(
        sin("LLAVE_ARCHIVO_ESCRIBIR")),
    "sin-llaves": grafo_llaves([]),
    "con-sin-disco": voidc.encode(voidc.con_huella(
        [n for n in nodos if n[0] != O["HUELLA"]]
        + [(O["SIN_DISCO"], 0, 0)])),
    "huella": grafo[:-2]
        + bytes([grafo[-2] ^ 1]) + grafo[-1:],
}
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    ruta = "/tmp/void-v101-rechazo"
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
print(f"rechazos GPU x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos (sin disco.leer/"
      f"archivo.escribir, sin llaves, SIN_DISCO, "
      f"huella), exit 9, intacto")

# Bench honesto: emitir SPIR-V, proceso entero contra
# el oraculo Python en proceso generando lo mismo.
datos_bench = hs.empaqueta(2, 1000000, 256, -3)
tiempos_void, tiempos_py = [], []
for _ in range(15):
    codigo, salida, spv, ms = corre(datos_bench)
    assert codigo == 0
    assert spv == hs.spirv_esperado(2, 1000000, 256, -3)
    tiempos_void.append(ms)
for _ in range(15):
    t0 = time.perf_counter()
    spv_py = hs.spirv_esperado(2, 1000000, 256, -3)
    assert hs.fnv1a64(spv_py) == salida[-1]
    tiempos_py.append(
        (time.perf_counter() - t0) * 1000)
codigo, salida, spv, ms_arm = corre(
    datos_bench, arm=True, timeout=600)
assert codigo == 0 and spv == spv_py
print(f"bench emitir SPIR-V saxpy n=1000000: void x86 "
      f"proceso entero mediana "
      f"{statistics.median(tiempos_void):.2f} ms, "
      f"Python en proceso (oraculo+FNV, sin spawn) "
      f"mediana {statistics.median(tiempos_py):.2f} ms, "
      f"ARM simulado {ms_arm:.1f} ms (simulador, no "
      f"Termux nativo)")

r = subprocess.run(
    [sys.executable, os.path.join(ECO,
                                  "verifica_v100.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v100 completa verde "
      "(encadena v99..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v101 OK")
