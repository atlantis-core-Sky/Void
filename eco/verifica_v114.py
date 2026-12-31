#!/usr/bin/env python3
# void v114: GPU f32/matmul/reducciones en
# signos sin op nuevo. eco/gpu2-ptx y
# eco/gpu2-spirv validan la especificacion
# VOID-GPU version 2 de 72 B de argv[1] con
# disco.leer (op 5..8 elementwise f32, op 9
# matmul MxK por KxN, op 10/11 reducciones
# suma/max con arbol en memoria compartida) y
# emiten PTX sm_80 en kernel.ptx y SPIR-V 1.3
# en kernel.spv con archivo.escribir confinado.
# Casos exactos contra oraculo byte a byte en
# ambos backends, gramatica PTX y estructura
# SPIR-V revisadas fuera, semantica f32
# simulada exacta contra formula independiente,
# x86 por cadena signos y ARM gen0/gen1 byte a
# byte con copias prueba-termux, punto fijo
# x86/ARM, errores y rechazos sin llaves,
# regresion v113 de catalogo/cuenta y v1 viva.
# Honesto: no hay GPU, driver, ptxas ni
# spirv-val aqui; ningun kernel se ejecuta ni
# pasa validador oficial en esta maquina.
# Sin emojis.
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
import voidc, hace_eco, hace_gpu as hg
import hace_gpu2 as g2, hace_gpu2_spirv as gs
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hsignos
O = voidc.OPS
U64 = 1 << 64

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 122, len(entradas)
assert cuenta["bytes_signos"] == 8902637, cuenta
assert cuenta["programas_signos"] == 122, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
for nombre in ("eco/gpu2-ptx", "eco/gpu2-spirv"):
    ent = [e for e in entradas
           if e["nombre"] == nombre]
    assert ent and ent[0]["capacidades"] == \
        ("archivo.escribir,disco.leer,"
         "memoria-indexada"), ent
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

PROGRAMAS = {}
for nombre, modulo in (("gpu2-ptx", g2),
                       ("gpu2-spirv", gs)):
    signos = open(os.path.join(
        ECO, nombre + ".signos"),
        encoding="utf-8").read()
    assert signos == modulo.construye().signos() + "\n"
    nodos = voidc.de_signos(signos)
    voidc.check_general(nodos)
    ops = {op for op, a, b in nodos}
    for presente in ("READFILE", "ARCHIVO",
                     "LLAVE_DISCO_LEER",
                     "LLAVE_ARCHIVO_ESCRIBIR",
                     "SIN_RED_ENVIAR", "SIN_AZAR",
                     "REGISTRO", "ARENA"):
        assert O[presente] in ops, (nombre, presente)
    for ausente in ("WRITEFILE",
                    "LLAVE_DISCO_ESCRIBIR",
                    "LLAVE_ARCHIVO_LEER", "RED",
                    "LLAVE_RED", "RED6", "EXTERNA",
                    "EXTERNA6", "AZAR", "LLAVE_AZAR",
                    "HILO", "LLAVE_HILO", "TIEMPO",
                    "HUMANO_APRUEBA"):
        assert O[ausente] not in ops, (nombre, ausente)
    grafo = voidc.encode(nodos)
    PROGRAMAS[nombre] = (modulo, signos, nodos, grafo)
    print(f"eco/{nombre}: {len(nodos)} nodos, "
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
with open("/tmp/sim_arm64_v114.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v114",
                "/tmp/sim_arm64_v114.c"], check=True)
SIM = "/tmp/sim_arm64_v114"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True,
                          timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v114-{nombre}.grafo"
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


# Punto fijo x86.
elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v114-fijo")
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
GEN1 = "/tmp/void-v114-gen1-arm64"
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
GEN2 = "/tmp/void-v114-gen2-arm64"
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


# Cadena signos x86 y ARM de ambos programas.
ELF = {}
for nombre, (modulo, signos, nodos, grafo) in \
        PROGRAMAS.items():
    cadena = f"/tmp/void-v114-{nombre}"
    with open(cadena, "w", encoding="utf-8") as f:
        f.write(signos)
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), cadena],
            capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, (herramienta,
                                   r.stdout)
    elf_x86 = open(cadena, "rb").read()
    os.chmod(cadena, 0o755)
    with open(os.path.join(ECO, nombre), "wb") as f:
        f.write(elf_x86)
    os.chmod(os.path.join(ECO, nombre), 0o755)
    assert struct.unpack_from("<H", elf_x86, 18)[0] == 62
    elf_arm = compila_arm(grafo, nombre + "-arm64")
    for destino in (
            os.path.join(ECO, nombre + "-arm64"),
            os.path.join(TERMUX, nombre + "-arm64")):
        with open(destino, "wb") as f:
            f.write(elf_arm)
        os.chmod(destino, 0o755)
    ELF[nombre] = (elf_x86, elf_arm)
    print(f"eco/{nombre} x86: ELF {len(elf_x86)} B, "
          f"sha256 "
          f"{hashlib.sha256(elf_x86).hexdigest()}, "
          f"cadena signos->grafo->voidc-auto ok")
    print(f"eco/{nombre}-arm64: ELF {len(elf_arm)} B "
          f"e_machine=183, sha256 "
          f"{hashlib.sha256(elf_arm).hexdigest()}, "
          f"gen0 == gen1 == oraculo byte a byte, "
          f"copia prueba-termux identica")
    print(f"comparacion ELF {nombre}: ARM "
          f"{len(elf_arm)} B contra x86 "
          f"{len(elf_x86)} B "
          f"({len(elf_arm) / len(elf_x86):.2f}x)")

SALIDA = {"gpu2-ptx": "kernel.ptx",
          "gpu2-spirv": "kernel.spv"}


def corre(nombre, datos, previo=None, arm=False,
          ruta=None, timeout=120):
    with tempfile.TemporaryDirectory() as td:
        if datos is not None:
            with open(os.path.join(td, "spec.bin"),
                      "wb") as f:
                f.write(datos)
        if previo is not None:
            with open(os.path.join(td, SALIDA[nombre]),
                      "wb") as f:
                f.write(previo)
        ejecutable = ruta or os.path.join(
            ECO, nombre + ("-arm64" if arm else ""))
        cmd = ([SIM, ejecutable, "spec.bin"] if arm
               else [ejecutable, "spec.bin"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        salida_bytes = None
        ruta_salida = os.path.join(td, SALIDA[nombre])
        if os.path.exists(ruta_salida):
            salida_bytes = open(ruta_salida, "rb").read()
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, salida_bytes, ms


def fnv(datos):
    h = 14695981039346656037
    for byte in datos:
        h = ((h ^ byte) * 1099511628211) % U64
    return h


def revisa_ptx(ptx, op, d0, bloque, a_bits, d1, d2):
    texto = ptx.decode()
    lineas = texto.splitlines()
    assert lineas[0] == ".version 7.0"
    assert lineas[1] == ".target sm_80"
    assert lineas[2] == ".address_size 64"
    assert f") .maxntid {bloque}, 1, 1" in texto
    for param in ("p_x", "p_y", "p_c"):
        assert f".param .u64 {param}" in texto
        assert f"ld.param.u64" in texto
        assert f"[{param}]" in texto
    # Registros usados bajo lo declarado.
    declarados = {}
    for tipo, cantidad in re.findall(
            r"\.reg \.(\w+) %\w+<(\d+)>;", texto):
        declarados[tipo] = int(cantidad)
    for prefijo, tipo in (("p", "pred"), ("r", "b32"),
                          ("rd", "b64"), ("f", "f32")):
        usados = [int(x) for x in re.findall(
            rf"%{prefijo}(\d+)\b", texto)]
        assert usados and max(usados) < \
            declarados[tipo], (prefijo, usados)
    # Etiquetas definidas una vez, saltos a ellas.
    definidas = re.findall(r"^(\$L_\w+):", texto,
                           re.M)
    assert len(definidas) == len(set(definidas))
    for destino in re.findall(r"bra (\$L_\w+);",
                              texto):
        assert destino in definidas, destino
    assert texto.rstrip().endswith("}")
    assert "ret;" in texto
    # Instruccion y forma por op.
    if op == 5:
        assert "add.f32 %f3, %f1, %f2;" in texto
    elif op == 6:
        assert (f"fma.rn.f32 %f3, "
                f"0f{a_bits:08x}, %f1, %f2;") in texto
    elif op == 7:
        assert "max.f32 %f3, %f1, 0f00000000;" in texto
        assert "ld.global.f32 %f2" not in texto
    elif op == 8:
        assert (f"mul.f32 %f3, 0f{a_bits:08x}, "
                f"%f1;") in texto
        assert "ld.global.f32 %f2" not in texto
    elif op == 9:
        assert f"mov.u32 %r8, {d0 * d1};" in texto
        assert f"div.u32 %r9, %r5, {d1};" in texto
        assert f"setp.ge.u32 %p2, %r11, {d2};" in texto
        assert "fma.rn.f32 %f1, %f2, %f3, %f1;" \
            in texto
    else:
        identidad = "0f00000000" if op == 10 \
            else "0fff800000"
        combina = "add.f32" if op == 10 else "max.f32"
        assert f"mov.f32 %f1, {identidad};" in texto
        assert f"{combina} %f1, %f1, %f2;" in texto
        assert f"{combina} %f2, %f2, %f3;" in texto
        assert texto.count("bar.sync 0;") == 2
        assert ".shared .align 4 .b8 sdata[4096];" \
            in texto
        assert "st.shared.f32" in texto
        assert "ld.shared.f32" in texto
        assert "%ctaid.x" in texto
    if op not in (10, 11):
        assert "bar.sync" not in texto
    assert fnv(ptx) == g2.fnv1a64(ptx)


def revisa_spv(spv, op, d0, bloque, a_bits, d1, d2):
    assert len(spv) % 4 == 0 and len(spv) >= 20
    palabras = struct.unpack(
        f"<{len(spv) // 4}I", spv)
    assert palabras[0] == 0x07230203
    assert palabras[1] == 0x00010300
    assert palabras[2] == 0 and palabras[4] == 0
    bound = palabras[3]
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
    assert por_op[17] == [(1,)]  # Shader
    assert por_op[14] == [(0, 1)]  # Logical GLSL450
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
    assert por_op[16] == [(main, 17, bloque, 1, 1)]
    dec = {}
    for ops_ in por_op[71]:
        dec.setdefault(ops_[0], {})[ops_[1]] = ops_[2:]
    (miembro,) = por_op[72]
    assert miembro[1] == 0 and miembro[2] == 35
    assert miembro[3:] == (0,)
    assert dec[miembro[0]][2] == ()  # Block
    strides = [v for d in dec.values()
               for k, v in d.items() if k == 6]
    assert strides == [(4,)], strides
    globales = [o for o in por_op[59]
                if o[2] in (1, 4, 12)]
    buffers = {dec[o[1]][33][0]: o[1]
               for o in globales if o[2] == 12}
    assert sorted(buffers) == [0, 1, 2], buffers
    for var in buffers.values():
        assert dec[var][34] == (0,)
    assert dec[buffers[0]][24] == ()
    assert dec[buffers[1]][24] == ()
    assert 24 not in dec[buffers[2]]
    builtins = {dec[o[1]][11][0]: o[1]
                for o in globales if o[2] == 1}
    assert sorted(builtins) == [24, 26, 27, 28], \
        builtins
    assert sorted(interfaz) == sorted(
        builtins.values()), interfaz
    compartidas = [o for o in globales if o[2] == 4]
    assert len(compartidas) == 1, compartidas
    # Tipos f32 y arreglo compartido de 1024.
    assert any(o[1] == 32 for o in por_op[22])
    constantes = {}
    for o in por_op[43]:
        constantes.setdefault((o[0], o[2]), o[1])
    id_float = por_op[22][0][0]
    id_int = [o[0] for o in por_op[21]
              if o[2] == 1][0]
    id_uint = [o[0] for o in por_op[21]
               if o[2] == 0][0]
    assert (id_uint, bloque) in constantes
    assert (id_int, d0) in constantes
    assert (id_int, d1) in constantes
    assert (id_int, d2) in constantes
    assert (id_float, a_bits) in constantes
    total = d0 * d1 if op == 9 else d0
    assert (id_int, total) in constantes
    assert (id_uint, 1024) in constantes
    ids_1024 = {o[1] for o in por_op[43]
                if o[0] == id_uint and o[2] == 1024}
    assert any(o[2] in ids_1024 for o in por_op[28])
    # Ids resultado unicos y bajo el bound; todo
    # uso de id definido antes salvo etiquetas,
    # entry y merges (referencias hacia adelante
    # legales en SPIR-V).
    res_idx = {11: 0, 12: 1, 19: 0, 20: 0, 21: 0,
               22: 0, 23: 0, 28: 0, 29: 0, 30: 0,
               32: 0, 33: 0, 43: 1, 54: 1, 59: 1,
               61: 1, 65: 1, 81: 1, 124: 1,
               128: 1, 129: 1, 132: 1, 133: 1,
               134: 1, 135: 1, 137: 1, 169: 1,
               170: 1, 172: 1, 173: 1, 177: 1,
               248: 0}
    definidos = []
    for opcode, ops_ in insts:
        if opcode in res_idx:
            rid = ops_[res_idx[opcode]]
            assert 0 < rid < bound, (opcode, rid)
            definidos.append(rid)
    assert len(definidos) == len(set(definidos)), \
        definidos
    assert bound == max(definidos) + 1, \
        (bound, max(definidos))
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
    idx_fn = [k for k, (o, _) in enumerate(insts)
              if o == 54][0]
    assert insts[idx_fn][1][1] == main
    assert insts[idx_fn + 1][0] == 248
    # Variables locales primero tras la etiqueta.
    locales = insts[idx_fn + 2:idx_fn + 6]
    assert all(o == 59 and ops_[2] == 7
               for o, ops_ in locales), locales
    assert insts[-2][0] == 253
    assert insts[-1][0] == 56
    # Barreras e instruccion de la op.
    barreras = por_op.get(224, [])
    ext = [o for o in por_op.get(12, [])
           if o[2] == ext_id]
    fma = [o for o in ext if o[3] == 50]
    fmax = [o for o in ext if o[3] == 40]
    if op in (10, 11):
        assert len(barreras) == 2, barreras
        for o in barreras:
            assert o[2] == constantes[(id_uint, 264)]
    else:
        assert barreras == []
    esperado_ext = {5: (0, 0), 6: (1, 0), 7: (0, 1),
                    8: (0, 0), 9: (1, 0), 10: (0, 0),
                    11: (0, 2)}[op]
    assert (len(fma), len(fmax)) == esperado_ext, \
        (op, len(fma), len(fmax))
    if op == 5:
        assert len(por_op.get(129, [])) == 1
    if op == 8:
        assert len(por_op.get(133, [])) == 1
    if op == 9:
        assert len(por_op.get(134, [])) == 1  # UDiv
        assert len(por_op.get(137, [])) == 1  # UMod
        assert len(por_op.get(246, [])) == 2
    if op in (10, 11):
        assert len(por_op.get(246, [])) == 2
        assert len(por_op.get(247, [])) == 3
    assert fnv(spv) == gs.fnv1a64(spv)


def caso(op, d0, bloque, a_bits=0, d1=0, d2=0,
         arm=False, ruta=None, solo=None):
    datos = g2.empaqueta(op, d0, bloque, a_bits,
                         d1, d2)
    for nombre in ("gpu2-ptx", "gpu2-spirv"):
        if solo and nombre != solo:
            continue
        codigo, salida, bytes_salida, _ = corre(
            nombre, datos, arm=arm,
            ruta=ruta if solo == nombre else None)
        assert codigo == 0, (nombre, op, codigo,
                             salida)
        if nombre == "gpu2-ptx":
            esperado = g2.ptx_esperado(
                op, d0, bloque, a_bits, d1, d2)
            salida_esperada = g2.salida_esperada(
                op, d0, bloque, a_bits, d1, d2)
            revisa_ptx(bytes_salida, op, d0, bloque,
                       a_bits, d1, d2)
        else:
            esperado = gs.spirv_esperado(
                op, d0, bloque, a_bits, d1, d2)
            salida_esperada = gs.salida_esperada(
                op, d0, bloque, a_bits, d1, d2)
            revisa_spv(bytes_salida, op, d0, bloque,
                       a_bits, d1, d2)
        assert salida == salida_esperada, \
            (nombre, salida, salida_esperada)
        assert bytes_salida == esperado, \
            (nombre, len(bytes_salida or b""),
             len(esperado))
    return datos


bits = g2.bits_f32
# Las 7 ops, bordes de n/dimensiones/bloque/a.
caso(5, 1, 32)
caso(5, g2.N_MAX, 1024)
caso(6, 100000, 256, bits(2.5))
caso(6, 7, 32, bits(-1e-40))  # subnormal
caso(6, 7, 32, bits(3.4028235e38))
caso(7, 12345, 128)
caso(8, 16777216, 512, bits(-0.5))
caso(8, 7, 64, bits(1.0))
caso(9, 1, 32, 0, 1, 1)
caso(9, 3, 32, 0, 4, 5)
caso(9, 4096, 1024, 0, 16, 16)
caso(9, 128, 256, 0, 128, 128)
caso(9, 4096, 32, 0, 4096, 1)
caso(10, 1, 32)
caso(10, 100000, 256)
caso(11, 999, 32)
caso(11, g2.N_MAX, 1024)
print("ops x86 PTX+SPIR-V: suma/saxpy/relu/escala "
      "f32, matmul 1x1x1..4096x4096x1, reducciones "
      "suma/max, n 1 y 16777216, bloque 32..1024, "
      "a subnormal y maximo finito, byte a byte "
      "con gramatica/estructura revisadas")

# Validadores oficiales si la maquina los tiene;
# aqui no hay ptxas ni spirv-val, y se dice.
ptxas = shutil.which("ptxas")
spirv_val = shutil.which("spirv-val")
if ptxas:
    with tempfile.TemporaryDirectory() as td:
        ruta_ptx = os.path.join(td, "kernel.ptx")
        with open(ruta_ptx, "wb") as f:
            f.write(g2.ptx_esperado(9, 128, 256,
                                    0, 128, 128))
        r = subprocess.run(
            [ptxas, "-arch=sm_80", ruta_ptx, "-o",
             os.path.join(td, "kernel.cubin")],
            capture_output=True, text=True,
            timeout=300)
        assert r.returncode == 0, r.stdout + r.stderr
    print("ptxas sm_80: PTX matmul ensambla")
else:
    print("ptxas: no existe en esta maquina, sin "
          "ensamblado ni ejecucion CUDA")
if spirv_val:
    with tempfile.TemporaryDirectory() as td:
        for op, args in ((6, (1000, 256, bits(2.5))),
                         (9, (128, 256, 0, 128, 128)),
                         (11, (1000, 256))):
            ruta_spv = os.path.join(td, "kernel.spv")
            with open(ruta_spv, "wb") as f:
                f.write(gs.spirv_esperado(op, *args))
            r = subprocess.run(
                [spirv_val, "--target-env",
                 "vulkan1.1", ruta_spv],
                capture_output=True, text=True,
                timeout=120)
            assert r.returncode == 0, \
                (op, r.stdout + r.stderr)
    print("spirv-val vulkan1.1: saxpy/matmul/max "
          "validos")
else:
    print("spirv-val: no existe en esta maquina, "
          "sin validacion oficial ni ejecucion "
          "Vulkan")

# Aleatorio determinista de especificaciones.
azar = random.Random(114)
for _ in range(24):
    op = azar.choice(g2.OPS)
    bloque = azar.choice((32, 64, 128, 256, 512,
                          1024))
    a_bits, d1, d2 = 0, 0, 0
    if op == 9:
        d0 = azar.randrange(1, 513)
        d1 = azar.randrange(1, 513)
        d2 = azar.randrange(1, 513)
    else:
        d0 = azar.randrange(1, g2.N_MAX + 1)
        if op in (6, 8):
            while True:
                a_bits = azar.randrange(1 << 32)
                if (a_bits & 0x7FFFFFFF) and \
                        ((a_bits >> 23) & 0xFF) != 255:
                    break
    caso(op, d0, bloque, a_bits, d1, d2)
print("aleatorio semilla 114 x86: 24 "
      "especificaciones exactas en PTX y SPIR-V "
      "byte a byte")

# Semantica f32 simulada contra formula
# independiente con fracciones exactas y datos
# diadicos chicos (sin doble redondeo al pasar
# por float), mas casos a mano de orden.
def f32(x):
    return struct.unpack(
        "<f", struct.pack("<f", x))[0]


def bits_de(x):
    return struct.unpack(
        "<I", struct.pack("<f", x))[0]


def valor(b):
    return struct.unpack(
        "<f", struct.pack("<I", b))[0]


for op, a in ((5, 0.0), (6, 2.5), (7, 0.0),
              (8, -0.5)):
    n = 1000
    x = [azar.randrange(-64, 65) / 8
         for _ in range(n)]
    y = [azar.randrange(-64, 65) / 8
         for _ in range(n)]
    esperado = []
    for i in range(n):
        if op == 5:
            r = Fraction(x[i]) + Fraction(y[i])
        elif op == 6:
            r = Fraction(a) * Fraction(x[i]) \
                + Fraction(y[i])
        elif op == 7:
            esperado.append(
                bits_de(x[i]) if x[i] > 0 else 0)
            continue
        else:
            r = Fraction(a) * Fraction(x[i])
        esperado.append(bits_de(f32(float(r))))
    assert g2.simula(
        op, n, 256, bits_de(a),
        [bits_de(v) for v in x],
        [bits_de(v) for v in y]) == esperado, op
# FMA de un solo redondeo: a*x+y exacto difiere
# de redondear el producto primero en este caso.
a_, x_, y_ = 1.0000001, 1.0000001, -1.0
exacto = Fraction(f32(a_)) * Fraction(f32(x_)) \
    + Fraction(f32(y_))
assert g2.simula(6, 1, 32, bits_de(a_),
                 [bits_de(x_)],
                 [bits_de(y_)]) == \
    [bits_de(f32(float(exacto)))]
# Matmul conocido y aleatorio chico.
assert [valor(b) for b in g2.simula(
    9, 2, 32, 0,
    [bits_de(v) for v in (1, 2, 3, 4)],
    [bits_de(v) for v in (5, 6, 7, 8)],
    2, 2)] == [19.0, 22.0, 43.0, 50.0]
m, n, k = 7, 5, 9
x = [azar.randrange(-16, 17) / 4
     for _ in range(m * k)]
y = [azar.randrange(-16, 17) / 4
     for _ in range(k * n)]
esperado = []
for fila in range(m):
    for col in range(n):
        acc = Fraction(0)
        for kk in range(k):
            acc = Fraction(f32(float(
                Fraction(x[fila * k + kk])
                * Fraction(y[kk * n + col])
                + acc)))
        esperado.append(bits_de(float(acc)))
assert g2.simula(9, m, 64, 0,
                 [bits_de(v) for v in x],
                 [bits_de(v) for v in y],
                 n, k) == esperado
# Reduccion: parcial por hilo + arbol, con un
# caso donde el orden cambia el resultado.
def reduccion_independiente(op, datos, bloque):
    parcial = []
    for tid in range(bloque):
        acc = 0.0 if op == 10 else float("-inf")
        i = tid
        while i < len(datos):
            acc = f32(acc + datos[i]) if op == 10 \
                else max(acc, datos[i])
            i += bloque
        parcial.append(acc)
    stride = bloque // 2
    while stride:
        for tid in range(stride):
            parcial[tid] = f32(
                parcial[tid]
                + parcial[tid + stride]) \
                if op == 10 else max(
                    parcial[tid],
                    parcial[tid + stride])
        stride //= 2
    return bits_de(parcial[0])


for op in (10, 11):
    for bloque in (32, 64, 1024):
        datos = [azar.randrange(-64, 65) / 8
                 for _ in range(5000)]
        assert g2.simula(
            op, len(datos), bloque, 0,
            [bits_de(v) for v in datos],
            []) == [reduccion_independiente(
                op, datos, bloque)], (op, bloque)
grande = [f32(1e20), 1.0, f32(-1e20), 1.0] \
    + [0.0] * 28
assert valor(g2.simula(
    10, 32, 32, 0,
    [bits_de(v) for v in grande], [])[0]) == 2.0
secuencial = 0.0
for v in grande:
    secuencial = f32(secuencial + v)
assert secuencial == 1.0  # el orden importa
print("semantica simulada: elementwise f32 x1000, "
      "fma un solo redondeo, matmul 2x2 conocido "
      "y 7x9x5, reducciones parcial+arbol en "
      "bloque 32/64/1024 y caso de orden "
      "(arbol 2.0 contra secuencial 1.0) exactos")

# Errores: 0 <codigo> exit 9, salida intacta.
def con_spec(magia=g2.MAGIA, version=2, op=5,
             d0=10, bloque=32, a=0, d1=0, d2=0,
             reservado=0):
    return struct.pack(
        "<9Q", magia, version, op, d0, bloque,
        a % U64, d1, d2, reservado)


errores = {
    "magia": (con_spec(magia=123), 5001),
    "version-1": (con_spec(version=1), 5001),
    "version-3": (con_spec(version=3), 5001),
    "reservado": (con_spec(reservado=1), 5001),
    "corto-v1": (hg.empaqueta(1, 10, 32), 5001),
    "largo": (g2.empaqueta(5, 10, 32) + b"\x00" * 8,
              5001),
    "op-cero": (con_spec(op=0), 5002),
    "op-v1": (con_spec(op=4), 5002),
    "op-12": (con_spec(op=12), 5002),
    "n-cero": (con_spec(d0=0), 5002),
    "n-grande": (con_spec(d0=g2.N_MAX + 1), 5002),
    "bloque-16": (con_spec(bloque=16), 5002),
    "bloque-2048": (con_spec(bloque=2048), 5002),
    "bloque-no-pot2": (con_spec(bloque=96), 5002),
    "d1-en-elem": (con_spec(d1=1), 5002),
    "d2-en-red": (con_spec(op=10, d2=1), 5002),
    "a-en-suma": (con_spec(a=bits(1.0)), 5002),
    "a-en-relu": (con_spec(op=7, a=bits(-1.0)),
                  5002),
    "a-en-red": (con_spec(op=11, a=bits(1.0)),
                 5002),
    "a-en-matmul": (con_spec(op=9, d0=2, d1=2,
                             d2=2, a=bits(1.0)),
                    5002),
    "a-cero-saxpy": (con_spec(op=6, a=0), 5002),
    "a-menos-cero": (con_spec(op=8, a=0x80000000),
                     5002),
    "a-inf": (con_spec(op=6, a=0x7F800000), 5002),
    "a-nan": (con_spec(op=8, a=0x7FC00000), 5002),
    "a-altos": (con_spec(op=6,
                         a=bits(1.0) | (1 << 32)),
                5002),
    "matmul-m-cero": (con_spec(op=9, d0=0, d1=2,
                               d2=2), 5002),
    "matmul-n-grande": (con_spec(op=9, d0=2,
                                 d1=4097, d2=2),
                        5002),
    "matmul-k-cero": (con_spec(op=9, d0=2, d1=2,
                               d2=0), 5002),
    "matmul-trabajo": (con_spec(op=9, d0=2048,
                                d1=2048, d2=512),
                       5002),
}
previo = b"salida-vieja-no-tocar"
for nombre in ("gpu2-ptx", "gpu2-spirv"):
    for caso_error, (datos, esperado) in \
            errores.items():
        codigo, salida, bytes_salida, _ = corre(
            nombre, datos, previo=previo)
        assert codigo == 9 and \
            salida == [0, esperado], \
            (nombre, caso_error, codigo, salida)
        assert bytes_salida == previo, \
            (nombre, caso_error)
    codigo, salida, bytes_salida, _ = corre(
        nombre, None, previo=previo)
    assert codigo == 3 and salida == [] and \
        bytes_salida == previo
print(f"errores x86 PTX+SPIR-V: {len(errores)} "
      f"casos 5001/5002 por backend exit 9 con "
      f"salida previa intacta; entrada ausente "
      f"exit 3 READFILE")

# ARM simulado: matmul PTX, reduccion SPIR-V,
# copia Termux y error.
caso(9, 128, 256, 0, 128, 128, arm=True,
     solo="gpu2-ptx")
caso(11, 100000, 256, 0, 0, 0, arm=True,
     solo="gpu2-spirv",
     ruta=os.path.join(TERMUX, "gpu2-spirv-arm64"))
codigo, salida, bytes_salida, _ = corre(
    "gpu2-ptx", con_spec(op=12), previo=previo,
    arm=True)
assert codigo == 9 and salida == [0, 5002]
assert bytes_salida == previo
print("ARM simulado: matmul PTX y reduccion max "
      "SPIR-V exactos byte a byte, copia "
      "prueba-termux igual, op mala exit 9 sin "
      "tocar la salida")

# Rechazos de compilacion sin llaves x86+ARM.
total_rechazos = 0
for nombre, (modulo, signos, nodos, grafo) in \
        PROGRAMAS.items():
    def grafo_llaves(llaves, modulo=modulo):
        return voidc.encode(voidc.de_signos(
            modulo.construye(llaves=llaves).signos()))
    sin = lambda *fuera: [d for d in modulo.LLAVES
                          if d not in fuera]
    casos_malos = {
        "sin-disco-leer": grafo_llaves(
            sin("LLAVE_DISCO_LEER")),
        "sin-archivo-escribir": grafo_llaves(
            sin("LLAVE_ARCHIVO_ESCRIBIR")),
        "sin-llaves": grafo_llaves([]),
        "con-sin-disco": voidc.encode(
            voidc.con_huella(
                [n for n in nodos
                 if n[0] != O["HUELLA"]]
                + [(O["SIN_DISCO"], 0, 0)])),
        "huella": grafo[:-2]
            + bytes([grafo[-2] ^ 1]) + grafo[-1:],
    }
    for caso_malo, malo in casos_malos.items():
        assert hv.compila_oraculo(malo) is None, \
            (nombre, caso_malo)
        ruta = "/tmp/void-v114-rechazo"
        with open(ruta, "wb") as f:
            f.write(malo)
        r = subprocess.run(
            [os.path.join(EJ, "voidc-auto"), ruta],
            capture_output=True, text=True,
            timeout=300)
        assert r.returncode == 9, \
            (nombre, caso_malo, r.returncode)
        assert open(ruta, "rb").read() == malo
        r0 = compila_gen0(malo)
        assert r0.returncode == 9 and \
            r0.stdout == b"", (nombre, caso_malo)
        r1, final = compila_con(
            GEN1, malo, f"malo-{nombre}-{caso_malo}")
        assert r1.returncode == 9 and final == malo
        total_rechazos += 1
print(f"rechazos GPU v2 x86+ARM gen0/gen1: "
      f"{total_rechazos} casos (sin disco.leer/"
      f"archivo.escribir, sin llaves, SIN_DISCO, "
      f"huella en ambos backends), exit 9, "
      f"intacto")

# Bench honesto: emitir, proceso entero contra
# oraculo Python en proceso generando lo mismo.
datos_bench = g2.empaqueta(9, 512, 256, 0, 512, 512)
for nombre, esperado_fn in (
        ("gpu2-ptx",
         lambda: g2.ptx_esperado(9, 512, 256, 0,
                                 512, 512)),
        ("gpu2-spirv",
         lambda: gs.spirv_esperado(9, 512, 256, 0,
                                   512, 512))):
    tiempos_void, tiempos_py = [], []
    for _ in range(15):
        codigo, salida, bytes_salida, ms = corre(
            nombre, datos_bench)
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
        nombre, datos_bench, arm=True, timeout=600)
    assert codigo == 0 and bytes_salida == datos_py
    print(f"bench emitir {nombre} matmul "
          f"512x512x512: void x86 proceso entero "
          f"mediana "
          f"{statistics.median(tiempos_void):.2f} ms, "
          f"Python en proceso (oraculo+FNV, sin "
          f"spawn) mediana "
          f"{statistics.median(tiempos_py):.2f} ms, "
          f"ARM simulado {ms_arm:.1f} ms "
          f"(simulador, no Termux nativo)")

# Regresion v113 de catalogo/cuenta y v1 viva:
# 120 programas y 8816023 B de v113 mas los dos
# gpu2; gpu-ptx/gpu-spirv i32 siguen emitiendo.
bytes_gpu2 = sum(
    os.path.getsize(os.path.join(
        ECO, nombre + ".signos"))
    for nombre in PROGRAMAS)
assert cuenta["bytes_signos"] - bytes_gpu2 == \
    8816023, (cuenta, bytes_gpu2)
for nombre, bytes_v113 in (
        ("eco/gpu-ptx", 15753),
        ("eco/gpu-spirv", 14349),
        ("eco/gpu-lanza-efimero", 47843)):
    ent = [e for e in entradas
           if e["nombre"] == nombre]
    assert ent and ent[0]["bytes"] == bytes_v113, ent
with tempfile.TemporaryDirectory() as td:
    with open(os.path.join(td, "spec.bin"),
              "wb") as f:
        f.write(hg.empaqueta(2, 1000, 256, -3))
    r = subprocess.run(
        [os.path.join(ECO, "gpu-ptx"), "spec.bin"],
        capture_output=True, text=True, cwd=td,
        timeout=120)
    assert r.returncode == 0
    assert [int(x) for x in r.stdout.split()] == \
        hg.salida_esperada(2, 1000, 256, -3)
    assert open(os.path.join(td, "kernel.ptx"),
                "rb").read() == \
        hg.ptx_esperado(2, 1000, 256, -3)
print("regresion v113: catalogo/cuenta (120 "
      "programas y 8816023 B mas gpu2-ptx/"
      "gpu2-spirv = 122 y 8902637 B), "
      "gpu-ptx/gpu-spirv/gpu-lanza-efimero nodo a "
      "nodo intactos y spec v1 saxpy i32 viva; "
      "no se corrio la suite v113 completa "
      "encadenada en esta corrida")

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 122
assert cuenta["bytes_signos"] == 8902637, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas "
      f"+ {cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"autoria src {cuenta['bytes_src_autoria']} B, "
      f"eco {cuenta['bytes_eco_autoria']} B, "
      f"pruebas {cuenta['bytes_pruebas']} B, docs "
      f"{cuenta['bytes_docs']} B")
print("VERIFICACION v114 OK")
