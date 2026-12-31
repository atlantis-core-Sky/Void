#!/usr/bin/env python3
# void v100: backend GPU eco/gpu-ptx en signos
# sin op nuevo. Especificacion VOID-GPU de
# argv[1] con disco.leer (suma/saxpy/relu/escala
# i32, n 1..16777216, bloque potencia de dos
# 32..1024, a i32 con signo), PTX sm_80
# grid-stride determinista en kernel.ptx con
# archivo.escribir confinado, error de
# especificacion exit 9 sin tocar la salida.
# Casos exactos contra oraculo Python byte a
# byte, gramatica PTX revisada fuera (directivas,
# registros declarados, etiquetas, parametros,
# maxntid e inmediatos), semantica del kernel
# simulada contra la especificacion, x86 por
# cadena signos y ARM gen0/gen1 byte a byte con
# copia prueba-termux, punto fijo x86/ARM,
# rechazos sin llaves y regresion v99 completa.
# Honesto: no hay GPU en esta maquina, el PTX no
# se ejecuta aqui; ejecutarlo pide ptxas/CUDA
# con GPU NVIDIA. Sin emojis.
import ast, hashlib, os, random, re, statistics
import struct, subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_gpu as hg
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS
U64 = 1 << 64

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
ent = [e for e in entradas
       if e["nombre"] == "eco/gpu-ptx"]
assert ent and ent[0]["capacidades"] == \
    ("archivo.escribir,disco.leer,"
     "memoria-indexada"), ent
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

signos = open(os.path.join(ECO, "gpu-ptx.signos"),
              encoding="utf-8").read()
assert signos == hg.construye().signos() + "\n"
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
print(f"eco/gpu-ptx: {len(nodos)} nodos, "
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
with open("/tmp/sim_arm64_v100.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v100",
                "/tmp/sim_arm64_v100.c"], check=True)
SIM = "/tmp/sim_arm64_v100"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v100-{nombre}.grafo"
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


# Punto fijo x86 y cadena signos del gpu-ptx.
elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v100-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
cadena = "/tmp/void-v100-cadena"
with open(cadena, "w", encoding="utf-8") as f:
    f.write(signos)
for herramienta in ("signos", "voidc-auto"):
    r = subprocess.run(
        [os.path.join(EJ, herramienta), cadena],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, (herramienta, r.stdout)
elf_x86 = open(cadena, "rb").read()
os.chmod(cadena, 0o755)
with open(os.path.join(ECO, "gpu-ptx"), "wb") as f:
    f.write(elf_x86)
os.chmod(os.path.join(ECO, "gpu-ptx"), 0o755)
assert struct.unpack_from("<H", elf_x86, 18)[0] == 62
print(f"eco/gpu-ptx x86: ELF {len(elf_x86)} B, "
      f"sha256 {hashlib.sha256(elf_x86).hexdigest()}, "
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
GEN1 = "/tmp/void-v100-gen1-arm64"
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
GEN2 = "/tmp/void-v100-gen2-arm64"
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
for destino in (os.path.join(ECO, "gpu-ptx-arm64"),
                os.path.join(TERMUX, "gpu-ptx-arm64")):
    with open(destino, "wb") as f:
        f.write(elf_arm)
    os.chmod(destino, 0o755)
print(f"eco/gpu-ptx-arm64: ELF {len(elf_arm)} B "
      f"e_machine=183, sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, gen0 == "
      f"gen1 == oraculo byte a byte, copia "
      f"prueba-termux identica")
print(f"comparacion ELF mismo grafo: ARM "
      f"{len(elf_arm)} B contra x86 {len(elf_x86)} B "
      f"({len(elf_arm) / len(elf_x86):.2f}x)")

X86 = os.path.join(ECO, "gpu-ptx")
ARM = os.path.join(ECO, "gpu-ptx-arm64")


def corre(datos, ptx_previo=None, arm=False, ruta=None,
          timeout=120):
    with tempfile.TemporaryDirectory() as td:
        if datos is not None:
            with open(os.path.join(td, "spec.bin"),
                      "wb") as f:
                f.write(datos)
        if ptx_previo is not None:
            with open(os.path.join(td, "kernel.ptx"),
                      "wb") as f:
                f.write(ptx_previo)
        cmd = ([SIM, ruta or ARM, "spec.bin"] if arm
               else [ruta or X86, "spec.bin"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        ptx = None
        ruta_ptx = os.path.join(td, "kernel.ptx")
        if os.path.exists(ruta_ptx):
            ptx = open(ruta_ptx, "rb").read()
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, ptx, ms


def fnv(datos):
    h = 14695981039346656037
    for byte in datos:
        h = ((h ^ byte) * 1099511628211) % U64
    return h


def revisa_ptx(ptx, op, n, bloque, a):
    # Gramatica PTX revisada fuera del oraculo:
    # directivas, parametros, registros usados
    # dentro de lo declarado, etiquetas definidas
    # y saltos a etiquetas que existen, maxntid y
    # n clavados, instruccion de la op exacta.
    texto = ptx.decode("ascii")
    assert texto.startswith(
        ".version 7.0\n.target sm_80\n"
        ".address_size 64\n"), texto[:80]
    assert ".visible .entry void_kernel(" in texto
    for param in ("p_x", "p_y", "p_c"):
        assert f".param .u64 {param}" in texto, param
        assert f"[{param}]" in texto, param
    m = re.search(r"\.maxntid (\d+), 1, 1", texto)
    assert m and int(m.group(1)) == bloque, texto
    assert f"mov.u32 %r8, {n};" in texto
    declarados = {}
    for tipo, nombre, cuenta_r in re.findall(
            r"\.reg \.(pred|b32|b64) %(\w+)<(\d+)>;",
            texto):
        declarados[nombre] = int(cuenta_r)
    assert declarados == {"p": 2, "r": 12, "rd": 10}
    for nombre, idx in re.findall(r"%(\w+?)(\d+)\b",
                                  texto):
        if nombre in declarados:
            assert int(idx) < declarados[nombre], \
                (nombre, idx)
    etiquetas = set(re.findall(r"^(\$L_\w+):", texto,
                               re.M))
    saltos = set(re.findall(r"bra (\$L_\w+);", texto))
    assert saltos and saltos <= etiquetas, \
        (saltos, etiquetas)
    instruccion = {
        1: "add.s32 %r11, %r9, %r10;",
        2: f"mad.lo.s32 %r11, {a}, %r9, %r10;",
        3: "max.s32 %r11, %r9, 0;",
        4: f"mul.lo.s32 %r11, {a}, %r9;",
    }[op]
    assert instruccion in texto, instruccion
    assert texto.rstrip().endswith("}")
    assert fnv(ptx) == hg.fnv1a64(ptx)


def caso(op, n, bloque, a=0, arm=False, ruta=None):
    codigo, salida, ptx, _ = corre(
        hg.empaqueta(op, n, bloque, a),
        arm=arm, ruta=ruta)
    assert codigo == 0, (op, codigo, salida)
    assert salida == hg.salida_esperada(op, n, bloque, a), \
        salida
    esperado = hg.ptx_esperado(op, n, bloque, a)
    assert ptx == esperado, (len(ptx or b""),
                              len(esperado))
    revisa_ptx(ptx, op, n, bloque, a)
    return ptx


# Las 4 ops, bordes de n/bloque/a.
caso(1, 1, 32)
caso(1, hg.N_MAX, 1024)
caso(2, 100000, 256, -3)
caso(2, 999, 32, 2147483647)
caso(3, 12345, 128)
caso(4, 16777216, 512, -2147483648)
caso(4, 7, 64, 1)
print("ops x86: suma/saxpy/relu/escala, n 1 y "
      "16777216, bloque 32..1024, a -2^31 y 2^31-1, "
      "PTX byte a byte con gramatica revisada")

# Aleatorio determinista de especificaciones.
azar = random.Random(100)
for _ in range(40):
    op = azar.choice((1, 2, 3, 4))
    n = azar.randrange(1, hg.N_MAX + 1)
    bloque = azar.choice((32, 64, 128, 256, 512, 1024))
    a = 0
    if op in (2, 4):
        a = azar.randrange(-2147483648, 2147483648) or 1
    caso(op, n, bloque, a)
print("aleatorio semilla 100 x86: 40 especificaciones "
      "exactas contra oraculo, PTX byte a byte")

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
    assert hg.simula(op, n, a, x, y) == esperado, op
print("semantica simulada: 4 ops x 1000 i32 con "
      "envoltura exactas contra formula independiente")

# Errores: 0 <codigo> exit 9, kernel.ptx intacto.
def con_spec(magia=hg.MAGIA, version=1, op=1, n=10,
             bloque=32, a=0, reservado=0):
    return struct.pack("<7Q", magia, version, op, n,
                       bloque, a % U64, reservado)


previo = b"ptx-viejo-no-tocar"
errores = {
    "magia": (con_spec(magia=123), 5001),
    "version": (con_spec(version=2), 5001),
    "reservado": (con_spec(reservado=1), 5001),
    "corto": (b"VOID-GPU", 5001),
    "largo": (hg.empaqueta(1, 10, 32) + b"\x00" * 8,
              5001),
    "op-cero": (con_spec(op=0), 5002),
    "op-cinco": (con_spec(op=5), 5002),
    "n-cero": (con_spec(n=0), 5002),
    "n-grande": (con_spec(n=hg.N_MAX + 1), 5002),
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
    codigo, salida, ptx, _ = corre(
        datos, ptx_previo=previo)
    assert codigo == 9 and salida == [0, esperado], \
        (nombre, codigo, salida)
    assert ptx == previo, nombre
codigo, salida, ptx, _ = corre(None, ptx_previo=previo)
assert codigo == 3 and salida == [] and ptx == previo
print(f"errores x86: {len(errores)} casos 5001/5002 "
      f"exit 9 con kernel.ptx previo intacto; "
      f"entrada ausente exit 3 READFILE")

# ARM simulado: ops y error, copia Termux.
caso(2, 100000, 256, -3, arm=True)
caso(3, 999, 32, arm=True,
     ruta=os.path.join(TERMUX, "gpu-ptx-arm64"))
codigo, salida, ptx, _ = corre(
    con_spec(op=9), ptx_previo=previo, arm=True)
assert codigo == 9 and salida == [0, 5002]
assert ptx == previo
print("ARM simulado: saxpy y relu exactos con PTX "
      "byte a byte, copia prueba-termux igual, "
      "op mala exit 9 sin tocar kernel.ptx")

# Rechazos de compilacion sin llaves x86+ARM.
def grafo_llaves(llaves):
    return voidc.encode(voidc.de_signos(
        hg.construye(llaves=llaves).signos()))


sin = lambda *fuera: [d for d in hg.LLAVES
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
    ruta = "/tmp/void-v100-rechazo"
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

# Bench honesto: emitir PTX, proceso entero contra
# el oraculo Python en proceso generando lo mismo.
datos_bench = hg.empaqueta(2, 1000000, 256, -3)
tiempos_void, tiempos_py = [], []
for _ in range(15):
    codigo, salida, ptx, ms = corre(datos_bench)
    assert codigo == 0
    assert ptx == hg.ptx_esperado(2, 1000000, 256, -3)
    tiempos_void.append(ms)
for _ in range(15):
    t0 = time.perf_counter()
    ptx_py = hg.ptx_esperado(2, 1000000, 256, -3)
    assert hg.fnv1a64(ptx_py) == salida[-1]
    tiempos_py.append(
        (time.perf_counter() - t0) * 1000)
codigo, salida, ptx, ms_arm = corre(
    datos_bench, arm=True, timeout=600)
assert codigo == 0 and ptx == ptx_py
print(f"bench emitir PTX saxpy n=1000000: void x86 "
      f"proceso entero mediana "
      f"{statistics.median(tiempos_void):.2f} ms, "
      f"Python en proceso (plantilla+FNV, sin spawn) "
      f"mediana {statistics.median(tiempos_py):.2f} ms, "
      f"ARM simulado {ms_arm:.1f} ms (simulador, no "
      f"Termux nativo)")

r = subprocess.run(
    [sys.executable, os.path.join(ECO,
                                  "verifica_v99.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v99 completa verde "
      "(encadena v98..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v100 OK")
