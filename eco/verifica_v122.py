#!/usr/bin/env python3
# void v122: backend WASM en signos, sin op
# nuevo. eco/voidc-wasm (4117 nodos, 36260 B)
# lee grafo VOID2 FORMA=3 con disco.leer,
# valida huella canonica y subconjunto escalar
# (ops 21..54 e indexadas 58..62, PRINT exige
# REGISTRO, ALLOC exige ARENA, efectos con
# llave ajena rechazan 6002 sin tocar salida)
# y emite programa.wasm con archivo.escribir
# confinado: modulo sin importaciones, memoria
# exportada 1024 paginas, main () -> i32,
# registros en locales i64, dispatch br_table
# por nodo, PRINT amortiguado en memoria,
# pila/arena con chequeo en 64 MiB.
# Verifica catalogo/cuenta y regresion v121 de
# catalogo (130 programas y 9210979 B mas el
# nuevo), autor exacto, x86 por cadena signos
# y ARM gen0/gen1 byte a byte con copia
# prueba-termux, punto fijo x86/ARM, emision
# byte a byte contra oraculo y ejecucion en
# Node contra nativo (fib, IAM 10M, primos
# 10M, memoria/indexada/pila/llamadas,
# aritmetica y saltos con signo), programas
# aleatorios deterministas, invalidos
# fail-closed con centinela intacto, rechazos
# sin llaves de efecto x86+ARM y bench honesto
# void-WASM contra v119. Honesto: subconjunto
# escalar, dispatch por nodo sin optimizador,
# PRINT amortiguado no es salida del
# anfitrion, sin efectos con llave en WASM,
# ARM en simulador. Sin emojis.
import ast, hashlib, json, os, random, shutil
import statistics, subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_wasm as hw
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS
U64 = 1 << 64

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 131, len(entradas)
assert cuenta["bytes_signos"] == 9247239, cuenta
assert cuenta["programas_signos"] == 131, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
ent = por_nombre["eco/voidc-wasm"]
assert ent["nodos"] == 4117, ent
assert ent["bytes"] == 36260, ent
assert ent["capacidades"] == \
    "archivo.escribir,disco.leer,memoria-indexada", ent
assert len(entradas) - 1 == 130
assert cuenta["bytes_signos"] - 36260 == 9210979
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("regresion v121 catalogo: 130 programas y "
      "9210979 B de v121 + voidc-wasm 36260 B = "
      "131 y 9247239 B")

signos = open(os.path.join(ECO, "voidc-wasm.signos"),
              encoding="utf-8").read()
assert signos == hw.construye().signos() + "\n"
nodos = voidc.de_signos(signos)
voidc.check_general(nodos)
ops = {op for op, a, b in nodos}
for presente in ("READFILE", "ARCHIVO",
                 "LLAVE_DISCO_LEER",
                 "LLAVE_ARCHIVO_ESCRIBIR",
                 "REGISTRO", "ARENA",
                 "SIN_RED_ENVIAR", "SIN_AZAR"):
    assert O[presente] in ops, presente
for ausente in ("WRITEFILE", "LLAVE_DISCO_ESCRIBIR",
                "LLAVE_ARCHIVO_LEER", "RED",
                "LLAVE_RED", "RED6", "LLAVE_RED6",
                "EXTERNA", "EXTERNA6", "HILO",
                "LLAVE_HILO", "VEC", "ANCHO",
                "TIEMPO", "AZAR", "LLAVE_AZAR"):
    assert O[ausente] not in ops, ausente
print("autor exacto y llaves minimo privilegio: "
      "disco.leer + archivo.escribir, sin "
      "red/azar/hilos/SIMD/tiempo")

# Simulador ARM de verifica_v75.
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
with open("/tmp/sim_arm64_v122.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v122",
                "/tmp/sim_arm64_v122.c"], check=True)
SIM = "/tmp/sim_arm64_v122"
VOIDC = os.path.join(EJ, "voidc-auto")
SIGNOS_BIN = os.path.join(EJ, "signos")
VOIDC_ARM64 = os.path.join(ECO, "voidc-arm64")
VOIDC_ARM = os.path.join(ECO, "voidc-arm")


def grafo_de_texto(texto):
    return voidc.encode(voidc.de_signos(texto))


def compila_x86(grafo, nombre):
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, nombre)
        with open(ruta, "wb") as f:
            f.write(grafo)
        r = subprocess.run([VOIDC, ruta],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 0, (nombre, r.returncode)
        elf = open(ruta, "rb").read()
    assert elf[:4] == b"\x7fELF", nombre
    return elf


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM64],
                          input=grafo,
                          capture_output=True,
                          timeout=600)


def compila_con(compilador, grafo, nombre):
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, nombre)
        with open(ruta, "wb") as f:
            f.write(grafo)
        r = subprocess.run([SIM, compilador, ruta],
                           capture_output=True,
                           timeout=600)
        assert r.returncode == 0, (nombre, r.returncode)
        return open(ruta, "rb").read()


def compila_arm(grafo, nombre):
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 0 and r0.stdout == oraculo, \
        nombre
    elf1 = compila_con(VOIDC_ARM, grafo, nombre)
    assert elf1 == oraculo, nombre
    return oraculo


# Punto fijo x86: voidc.signos -> signos ->
# voidc-auto byte a byte, 191999 B.
with tempfile.TemporaryDirectory() as td:
    ruta = os.path.join(td, "voidc")
    shutil.copy(os.path.join(EJ, "voidc.signos"), ruta)
    r = subprocess.run([SIGNOS_BIN, ruta],
                       capture_output=True, timeout=300)
    assert r.returncode == 0, r.returncode
    r = subprocess.run([VOIDC, ruta],
                       capture_output=True, timeout=300)
    assert r.returncode == 0, r.returncode
    elf_fijo = open(ruta, "rb").read()
assert elf_fijo == open(VOIDC, "rb").read()
assert len(elf_fijo) == 191999, len(elf_fijo)
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B byte a byte")

# Punto fijo ARM gen1==gen2==gen3, 101376 B.
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.returncode
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 101376, len(gen1)
assert gen1 == open(VOIDC_ARM, "rb").read()
actual = gen1
for nombre in ("gen2", "gen3"):
    with tempfile.TemporaryDirectory() as td:
        compilador = os.path.join(td, "voidc-arm")
        with open(compilador, "wb") as f:
            f.write(actual)
        os.chmod(compilador, 0o755)
        siguiente = compila_con(
            compilador, grafo_propio, "propio.grafo")
    assert siguiente == gen1, nombre
    actual = siguiente
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()}")

# Compila el emisor x86 y ARM byte a byte.
grafo_wasm = grafo_de_texto(signos)
ELF_X86 = compila_x86(grafo_wasm, "voidc-wasm")
ELF_ARM = compila_arm(grafo_wasm, "voidc-wasm")
with open(os.path.join(TERMUX, "voidc-wasm-arm64"),
          "wb") as f:
    f.write(ELF_ARM)
print(f"eco/voidc-wasm: ELF x86 {len(ELF_X86)} B, "
      f"ARM {len(ELF_ARM)} B "
      f"({len(ELF_ARM) / len(ELF_X86):.2f}x), "
      f"gen0 == gen1 == oraculo byte a byte, "
      f"copia prueba-termux identica")

HOST_JS = """
const fs = require("fs");
(async () => {
  const bytes = fs.readFileSync(process.argv[2]);
  const reps = Number(process.argv[3] || "1");
  const {instance} =
    await WebAssembly.instantiate(bytes, {});
  const ex = instance.exports;
  let codigo, tiempos = [];
  for (let i = 0; i < reps; i++) {
    const t0 = process.hrtime.bigint();
    codigo = ex.main();
    const t1 = process.hrtime.bigint();
    tiempos.push(Number(t1 - t0) / 1e6);
  }
  const v = new DataView(ex.memory.buffer);
  const cuenta = Number(v.getBigUint64(0, true));
  const prints = [];
  for (let i = 0; i < cuenta; i++)
    prints.push(
      v.getBigUint64(4096 + i * 8, true).toString());
  console.log(JSON.stringify(
    {codigo, prints, tiempos_ms: tiempos}));
})().catch(e => {
  console.log(JSON.stringify(
    {error: String(e && e.message || e)}));
  process.exitCode = 3;
});
"""


def corre_wasm(wasm, reps=1, timeout=180):
    with tempfile.TemporaryDirectory() as td:
        ruta_wasm = os.path.join(td, "programa.wasm")
        ruta_js = os.path.join(td, "host.js")
        with open(ruta_wasm, "wb") as f:
            f.write(wasm)
        with open(ruta_js, "w") as f:
            f.write(HOST_JS)
        r = subprocess.run(
            ["node", ruta_js, ruta_wasm, str(reps)],
            capture_output=True, text=True,
            timeout=timeout)
    assert r.returncode == 0, (r.returncode, r.stdout,
                               r.stderr)
    datos = json.loads(r.stdout)
    assert "error" not in datos, datos
    return datos


def corre_compilador(grafo, previo=b"centinela",
                    arm=False, timeout=180):
    with tempfile.TemporaryDirectory() as td:
        if grafo is not None:
            with open(os.path.join(td, "in.void"),
                      "wb") as f:
                f.write(grafo)
        if previo is not None:
            with open(os.path.join(td, "programa.wasm"),
                      "wb") as f:
                f.write(previo)
        if arm:
            ejecutable = os.path.join(td, "voidc-wasm-arm64")
            with open(ejecutable, "wb") as f:
                f.write(ELF_ARM)
            cmd = [SIM, ejecutable, "in.void"]
        else:
            ejecutable = os.path.join(td, "voidc-wasm")
            with open(ejecutable, "wb") as f:
                f.write(ELF_X86)
            os.chmod(ejecutable, 0o755)
            cmd = [ejecutable, "in.void"]
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        ruta_salida = os.path.join(td, "programa.wasm")
        salida_bytes = None
        if os.path.exists(ruta_salida):
            salida_bytes = open(ruta_salida, "rb").read()
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, salida_bytes, ms


def caso_wasm(nombre, grafo, esperado_prints,
              esperado_codigo=0, arm=False):
    esperado = hw.compila(grafo)
    codigo, salida, wasm, _ = corre_compilador(
        grafo, arm=arm)
    nodos_n = len(voidc.decode(grafo))
    assert codigo == 0, (nombre, codigo, salida)
    assert salida == [1, nodos_n, len(esperado),
                      hw.fnv1a64(esperado)], \
        (nombre, salida)
    assert wasm == esperado, nombre
    datos = corre_wasm(wasm)
    assert datos["codigo"] == esperado_codigo, \
        (nombre, datos)
    assert datos["prints"] == [str(x) for x in
                               esperado_prints], \
        (nombre, datos)
    return wasm, datos


def grafo_nodos(nodos):
    return voidc.encode(voidc.con_huella(nodos))


# Programas reales del catalogo en WASM.
for nombre, esperado in (
        ("fib", [75025]),
        ("iam-general", [1979259, 9898183943636]),
        ("primos", [664579])):
    texto = open(os.path.join(
        EJ, nombre + ".signos"), encoding="utf-8").read()
    caso_wasm(nombre, grafo_de_texto(texto), esperado)
print("WASM en Node contra nativo: fib 75025, "
      "IAM 10M 1979259/9898183943636, primos 10M "
      "664579, emision byte a byte contra oraculo")
caso_wasm("fib-arm", grafo_de_texto(open(
    os.path.join(EJ, "fib.signos"),
    encoding="utf-8").read()), [75025], arm=True)
print("ARM simulado: voidc-wasm emite fib.wasm "
      "byte a byte y Node imprime 75025")

# Memoria, indexada, pila, llamadas, aritmetica
# y saltos con signo en un programa exacto.
prog = [(1, 3, 0), (20, 0, 0), (5, 0, 0),
        (21, 7, 4096), (48, 0, 7),
        (21, 1, 0), (21, 2, 100),
        (43, 1, 0),
        (22, 3, 1), (25, 3, 1),
        (61, 3, voidc.pack_x(0, 1, 8, 0)),
        (21, 7, 1), (23, 1, 7),
        (33, 1, 2), (39, 1, 0),
        (21, 4, 0), (21, 1, 0),
        (43, 2, 0),
        (60, 3, voidc.pack_x(0, 1, 8, 0)),
        (23, 4, 3),
        (21, 7, 1), (23, 1, 7),
        (33, 1, 2), (39, 2, 0),
        (53, 4, 0), (21, 4, 7), (54, 5, 0),
        (51, 3, 0), (49, 5, 0), (49, 0, 0),
        (21, 0, U64 - 5), (21, 7, 3), (33, 0, 7),
        (41, 4, 0), (21, 1, 111), (34, 5, 0),
        (43, 4, 0), (21, 1, 222),
        (43, 5, 0), (49, 1, 0),
        (21, 0, 1000000), (21, 7, 7), (26, 0, 7),
        (49, 0, 0),
        (21, 0, 1000000), (21, 7, 7), (27, 0, 7),
        (49, 0, 0),
        (21, 7, 0), (50, 7, 0),
        (43, 3, 0), (21, 0, 12345), (52, 0, 0)]
suma_cuadrados = sum(i * i for i in range(100))
caso_wasm("memoria-pila-llamada", grafo_nodos(prog),
          [suma_cuadrados, 12345, 222, 142857, 1])
print("WASM memoria/indexada/pila/llamada: suma "
      "cuadrados 328350, retorno 12345, salto "
      "con signo, div/mod exactos")

# Aleatorios deterministas: bucle aritmetico
# contra formula independiente.
rng = random.Random(122122)
for caso in range(24):
    n = rng.randrange(1, 5000)
    semilla = rng.randrange(1, 1 << 63)
    mul = rng.randrange(1, 1 << 32) | 1
    suma = rng.randrange(0, 1 << 32)
    estado = semilla
    total = 0
    for i in range(n):
        estado = (estado * mul + suma) % U64
        total = (total + (estado >> 33)) % U64
    prog = [(1, 3, 0), (20, 0, 0),
            (21, 6, n), (21, 0, 0), (21, 1, 0),
            (21, 3, semilla),
            (43, 1, 0),
            (21, 5, mul), (25, 3, 5),
            (21, 5, suma), (23, 3, 5),
            (22, 4, 3), (21, 5, 33), (32, 4, 5),
            (23, 1, 4),
            (21, 5, 1), (23, 0, 5),
            (33, 0, 6), (39, 1, 0),
            (49, 1, 0), (21, 5, 0), (50, 5, 0)]
    caso_wasm(f"aleatorio{caso}", grafo_nodos(prog),
              [total])
print("WASM aleatorio semilla 122122: 24 bucles "
      "aritmeticos exactos contra formula")

# Invalidos fail-closed: centinela intacto.
base = [(1, 3, 0), (20, 0, 0), (21, 0, 7),
        (49, 0, 0), (21, 7, 0), (50, 7, 0)]
grafo_base = grafo_nodos(base)


def con_nodo(nodos):
    return grafo_nodos(nodos)


invalidos = {
    "magia": (b"\x00\x02" + grafo_base[2:], 6001),
    "truncado": (grafo_base[:-1], 6001),
    "sobrante": (grafo_base + b"\x00", 6001),
    "huella": (grafo_base[:-1] + bytes(
        [grafo_base[-1] ^ 1]), 6001),
    "forma1": (con_nodo([(1, 1, 0)] + base[1:]), 6002),
    "readfile": (con_nodo(
        [(1, 3, 0), (20, 0, 0), (14, 0, 0),
         (55, 0, 1), (21, 7, 0), (50, 7, 0)]), 6002),
    "vec": (con_nodo(
        [(1, 3, 0), (20, 0, 0), (63, 0, 0),
         (21, 7, 0), (50, 7, 0)]), 6002),
    "red": (con_nodo(
        [(1, 3, 0), (20, 0, 0), (68, 0, 0),
         (67, 0, 0), (21, 7, 0), (50, 7, 0)]), 6002),
    "print-sin-registro": (con_nodo(
        [(1, 3, 0), (21, 0, 7), (49, 0, 0),
         (21, 7, 0), (50, 7, 0)]), 6002),
    "alloc-sin-arena": (con_nodo(
        [(1, 3, 0), (20, 0, 0), (21, 7, 64),
         (48, 0, 7), (21, 7, 0), (50, 7, 0)]), 6002),
    "etiqueta-duplicada": (con_nodo(
        base[:3] + [(43, 1, 0), (43, 1, 0)]
        + base[3:]), 6002),
    "destino-ausente": (con_nodo(
        base[:3] + [(34, 9, 0)] + base[3:]), 6002),
    "registro-imposible": (con_nodo(
        [(1, 3, 0), (20, 0, 0), (21, 8, 7),
         (21, 7, 0), (50, 7, 0)]), 6002),
    "indice-4": (con_nodo(
        [(1, 3, 0), (20, 0, 0), (5, 0, 0),
         (21, 7, 64), (48, 0, 7),
         (60, 1, voidc.pack_x(0, 0, 8, 0)
          | (4 << 3)), (21, 7, 0), (50, 7, 0)]), 6002),
    "b-ignorado": (con_nodo(
        [(1, 3, 0), (20, 0, 0), (21, 0, 7),
         (49, 0, 1), (21, 7, 0), (50, 7, 0)]), 6002),
    "sin-salida": (con_nodo(
        [(1, 3, 0), (20, 0, 0), (21, 0, 7),
         (49, 0, 0)]), 6002),
}
for nombre, (datos, esperado) in invalidos.items():
    codigo, salida, wasm, _ = corre_compilador(datos)
    assert codigo == 9 and salida == [0, esperado], \
        (nombre, codigo, salida)
    assert wasm == b"centinela", nombre
    try:
        hw.compila(datos)
        raise AssertionError((nombre, "oraculo acepto"))
    except hw.Falla as e:
        assert e.codigo == esperado, (nombre, e.codigo)
codigo, salida, wasm, _ = corre_compilador(None)
assert codigo == 3 and salida == []
assert wasm == b"centinela"
print(f"invalidos fail-closed: {len(invalidos)} "
      f"casos 6001/6002 exit 9 con programa.wasm "
      f"intacto; entrada ausente exit 3")

# Rechazos de compilacion sin llaves de efecto.
def grafo_prog(prog):
    return voidc.encode(voidc.de_signos(prog.signos()))


def rechaza_compila(nombre, grafo):
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, nombre)
        with open(ruta, "wb") as f:
            f.write(grafo)
        r = subprocess.run([VOIDC, ruta],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 9, (nombre, r.returncode)
        assert open(ruta, "rb").read() == grafo, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 9 and r0.stdout == b"", nombre
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, nombre)
        with open(ruta, "wb") as f:
            f.write(grafo)
        r = subprocess.run([SIM, VOIDC_ARM, ruta],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 9, (nombre, r.returncode)
        assert open(ruta, "rb").read() == grafo, nombre
    assert hv.compila_oraculo(grafo) is None, nombre


variantes = {
    "sin-disco-leer": [d for d in hw.LLAVES
                       if d != "LLAVE_DISCO_LEER"],
    "sin-archivo-escribir": [
        d for d in hw.LLAVES
        if d != "LLAVE_ARCHIVO_ESCRIBIR"],
    "con-sin-disco": hw.LLAVES + ["SIN_DISCO"],
}
for nombre, llaves in variantes.items():
    rechaza_compila(
        nombre, grafo_prog(hw.construye(llaves)))
print("rechazos x86+ARM gen0/gen1: sin "
      "disco.leer, sin archivo.escribir y con "
      "SIN_DISCO no compila, grafo intacto")

# Bench honesto void-WASM en Node caliente.
bench = {}
for nombre, reps in (("fib", 21), ("iam-general", 5)):
    texto = open(os.path.join(
        EJ, nombre + ".signos"), encoding="utf-8").read()
    wasm = hw.compila(grafo_de_texto(texto))
    datos = corre_wasm(wasm, reps=reps)
    bench[nombre] = statistics.median(
        datos["tiempos_ms"])
print(f"bench void-WASM Node caliente: fib "
      f"{bench['fib']:.3f} ms, IAM 10M "
      f"{bench['iam-general']:.1f} ms mediana; "
      f"v119 WASM C -O2 fib 0.240 ms e IAM "
      f"36.610 ms, void nativo fib 1.025 ms e "
      f"IAM 38.247 ms proceso entero: dispatch "
      f"por nodo no compite en bucles calientes")

print("VERIFICACION v122 OK")
