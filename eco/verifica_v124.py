#!/usr/bin/env python3
# void v124: WASM estructurado por bloques
# basicos, sin op nuevo ni programa nuevo.
# eco/voidc-wasm (4445 nodos, 39371 B de signos)
# deja el dispatch br_table por nodo de v122:
# lideres son el nodo 0, cada LABEL y el nodo
# tras salto/CALL/RET/EXIT; dentro del bloque
# los nodos van en linea como instrucciones
# WASM, caer al bloque siguiente es flujo
# natural gratis y solo hay br a un loop con
# br_table por bloque cuando el destino no es
# el siguiente. Mismo subconjunto escalar
# FORMA=3 de v122 (ops 21..54 e indexadas
# 58..62, PRINT exige REGISTRO, ALLOC exige
# ARENA, efectos con llave ajena rechazan 6002
# sin tocar salida: WASM no finge llaves que el
# anfitrion no otorgo, cero importaciones).
# Verifica catalogo/cuenta contra v123, autor
# exacto, punto fijo x86 byte a byte y ARM
# gen1==gen2==gen3 en simulador, emisor x86 y
# ARM gen0/gen1 byte a byte contra oraculo con
# copia prueba-termux, estructura del modulo
# WASM con validador independiente (secciones,
# tipos, funcion, memoria, exports, sin
# importaciones) mas WebAssembly.validate en
# Node, ejecucion exacta fib/primos/IAM y
# memoria/pila/llamada, bucles aleatorios,
# invalidos fail-closed con centinela y bench
# Node caliente contra v122 dispatch, v119
# (Python, WASM C -O2, void nativo) y nativo
# fresco. JSON bench queda fuera: bench/json
# pide disco.leer y este backend no importa
# nada del anfitrion. Honesto: bloques basicos
# no es relooper ni optimizador, PRINT
# amortiguado en memoria, ARM en simulador.
# Sin emojis.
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
assert cuenta["bytes_signos"] == 9250350, cuenta
assert cuenta["programas_signos"] == 131, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
ent = por_nombre["eco/voidc-wasm"]
assert ent["nodos"] == 4445, ent
assert ent["bytes"] == 39371, ent
assert ent["capacidades"] == \
    "archivo.escribir,disco.leer,memoria-indexada", ent
# Regresion v123: mismo catalogo, solo cambia
# voidc-wasm 36260 -> 39371 B (+3111).
assert cuenta["bytes_signos"] - 39371 + 36260 \
    == 9247239
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"regresion v123: 131 y 9247239 B, solo "
      f"voidc-wasm 36260 -> 39371 B")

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
with open("/tmp/sim_arm64_v124.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v124",
                "/tmp/sim_arm64_v124.c"], check=True)
SIM = "/tmp/sim_arm64_v124"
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
    for cmd in ([SIGNOS_BIN, ruta], [VOIDC, ruta]):
        r = subprocess.run(cmd, capture_output=True,
                           timeout=300)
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
  const valido = WebAssembly.validate(bytes);
  const mod = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(mod);
  const exports_ = WebAssembly.Module.exports(mod);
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
    {valido, imports, exports: exports_,
     codigo, prints, tiempos_ms: tiempos}));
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
    assert datos["valido"] is True, datos
    assert datos["imports"] == [], datos
    assert datos["exports"] == [
        {"name": "memory", "kind": "memory"},
        {"name": "main", "kind": "function"}], datos
    return datos


def estructura_wasm(wasm):
    # Validador estructural independiente: magia,
    # version, secciones en orden, tipo, funcion,
    # memoria, exports y codigo. No usa hace_wasm.
    assert wasm[:4] == b"\x00asm", wasm[:4]
    assert wasm[4:8] == b"\x01\x00\x00\x00"
    pos = 8
    secciones = []

    def uleb():
        nonlocal pos
        x = s = 0
        while True:
            b = wasm[pos]
            pos += 1
            x |= (b & 0x7F) << s
            s += 7
            if not b & 0x80:
                return x

    cuerpos = {}
    while pos < len(wasm):
        sid = wasm[pos]
        pos += 1
        largo = uleb()
        assert pos + largo <= len(wasm), sid
        secciones.append(sid)
        cuerpos[sid] = wasm[pos:pos + largo]
        pos += largo
    assert pos == len(wasm)
    assert secciones == [1, 3, 5, 7, 10], secciones
    # Tipo: 1 tipo, func, 0 params, 1 resultado i32.
    assert cuerpos[1] == b"\x01\x60\x00\x01\x7f"
    # Funcion: 1 funcion de tipo 0.
    assert cuerpos[3] == b"\x01\x00"
    # Memoria: 1, sin maximo, minimo 1024 paginas.
    assert cuerpos[5] == b"\x01\x00\x80\x08"
    # Exports: memory (memoria 0), main (funcion 0).
    assert cuerpos[7] == \
        b"\x02\x06memory\x02\x00\x04main\x00\x00"
    # Codigo: 1 cuerpo, locales 8xi64+1xi32+6xi64
    # +1xi32, termina en end de funcion.
    cod = cuerpos[10]
    assert cod[0] == 1
    # largo del cuerpo en uleb tras la cuenta
    x = s = 0
    i = 1
    while True:
        b = cod[i]
        i += 1
        x |= (b & 0x7F) << s
        s += 7
        if not b & 0x80:
            break
    assert i + x == len(cod), (i, x, len(cod))
    assert cod[i:i + 9] == \
        b"\x04\x08\x7e\x01\x7f\x06\x7e\x01\x7f"
    assert cod[-1] == 0x0B
    return secciones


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
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ruta_salida = os.path.join(td, "programa.wasm")
        salida_bytes = None
        if os.path.exists(ruta_salida):
            salida_bytes = open(ruta_salida, "rb").read()
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, salida_bytes


def caso_wasm(nombre, grafo, esperado_prints,
              esperado_codigo=0, arm=False):
    esperado = hw.compila(grafo)
    codigo, salida, wasm = corre_compilador(
        grafo, arm=arm)
    nodos_n = len(voidc.decode(grafo))
    assert codigo == 0, (nombre, codigo, salida)
    assert salida == [1, nodos_n, len(esperado),
                      hw.fnv1a64(esperado)], \
        (nombre, salida)
    assert wasm == esperado, nombre
    estructura_wasm(wasm)
    datos = corre_wasm(wasm)
    assert datos["codigo"] == esperado_codigo, \
        (nombre, datos)
    assert datos["prints"] == [str(x) for x in
                               esperado_prints], \
        (nombre, datos)
    return wasm, datos


def grafo_nodos(nodos):
    return voidc.encode(voidc.con_huella(nodos))


# Programas reales del catalogo en WASM, con
# bloques contra nodos (dispatch v122 era por
# nodo: un caso por nodo).
for nombre, esperado in (
        ("fib", [75025]),
        ("iam-general", [1979259, 9898183943636]),
        ("primos", [664579])):
    texto = open(os.path.join(
        EJ, nombre + ".signos"), encoding="utf-8").read()
    nodos_prog = voidc.de_signos(texto)
    _, _, bloques = hw.bloques_de(nodos_prog)
    wasm, _ = caso_wasm(nombre, grafo_de_texto(texto),
                        esperado)
    print(f"{nombre}: {len(nodos_prog)} nodos -> "
          f"{bloques} bloques basicos, modulo "
          f"{len(wasm)} B, salida exacta {esperado}")
print("WASM estructurado en Node contra nativo: "
      "fib 75025, IAM 10M 1979259/9898183943636, "
      "primos 10M 664579, emision byte a byte "
      "contra oraculo, estructura validada "
      "(secciones 1/3/5/7/10, tipo () -> i32, "
      "memoria 1024 paginas, exports memory/main, "
      "sin importaciones) y WebAssembly.validate")
caso_wasm("fib-arm", grafo_de_texto(open(
    os.path.join(EJ, "fib.signos"),
    encoding="utf-8").read()), [75025], arm=True)
print("ARM simulado: voidc-wasm emite fib.wasm "
      "estructurado byte a byte y Node imprime 75025")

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
rng = random.Random(124124)
for caso in range(12):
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
print("WASM aleatorio semilla 124124: 12 bucles "
      "aritmeticos exactos contra formula")

# Invalidos fail-closed: centinela intacto.
base = [(1, 3, 0), (20, 0, 0), (21, 0, 7),
        (49, 0, 0), (21, 7, 0), (50, 7, 0)]
grafo_base = grafo_nodos(base)
invalidos = {
    "magia": (b"\x00\x02" + grafo_base[2:], 6001),
    "truncado": (grafo_base[:-1], 6001),
    "huella": (grafo_base[:-1] + bytes(
        [grafo_base[-1] ^ 1]), 6001),
    "forma1": (grafo_nodos(
        [(1, 1, 0)] + base[1:]), 6002),
    "readfile-json": (grafo_nodos(
        [(1, 3, 0), (20, 0, 0), (14, 0, 0),
         (55, 0, 1), (21, 7, 0), (50, 7, 0)]), 6002),
    "vec": (grafo_nodos(
        [(1, 3, 0), (20, 0, 0), (63, 0, 0),
         (21, 7, 0), (50, 7, 0)]), 6002),
    "print-sin-registro": (grafo_nodos(
        [(1, 3, 0), (21, 0, 7), (49, 0, 0),
         (21, 7, 0), (50, 7, 0)]), 6002),
    "destino-ausente": (grafo_nodos(
        base[:3] + [(34, 9, 0)] + base[3:]), 6002),
    "sin-salida": (grafo_nodos(
        [(1, 3, 0), (20, 0, 0), (21, 0, 7),
         (49, 0, 0)]), 6002),
}
for nombre, (datos, esperado) in invalidos.items():
    codigo, salida, wasm = corre_compilador(datos)
    assert codigo == 9 and salida == [0, esperado], \
        (nombre, codigo, salida)
    assert wasm == b"centinela", nombre
    try:
        hw.compila(datos)
        raise AssertionError((nombre, "oraculo acepto"))
    except hw.Falla as e:
        assert e.codigo == esperado, (nombre, e.codigo)
codigo, salida, wasm = corre_compilador(None)
assert codigo == 3 and salida == []
assert wasm == b"centinela"
print(f"invalidos fail-closed: {len(invalidos)} "
      f"casos 6001/6002 exit 9 con programa.wasm "
      f"intacto (incluido READFILE tipo bench/json, "
      f"sin importaciones del anfitrion); entrada "
      f"ausente exit 3")

# Rechazos de compilacion sin llaves de efecto.
def grafo_prog(prog):
    return voidc.encode(voidc.de_signos(prog.signos()))


for nombre, llaves in (
        ("sin-disco-leer",
         [d for d in hw.LLAVES
          if d != "LLAVE_DISCO_LEER"]),
        ("sin-archivo-escribir",
         [d for d in hw.LLAVES
          if d != "LLAVE_ARCHIVO_ESCRIBIR"])):
    grafo = grafo_prog(hw.construye(llaves))
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, nombre)
        with open(ruta, "wb") as f:
            f.write(grafo)
        r = subprocess.run([VOIDC, ruta],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 9, (nombre, r.returncode)
        assert open(ruta, "rb").read() == grafo, nombre
print("rechazos x86: sin disco.leer y sin "
      "archivo.escribir no compila, grafo intacto")

# Bench honesto: void-WASM estructurado en Node
# caliente contra dispatch v122 registrado,
# v119 (Python en proceso, WASM C -O2 en Node,
# void nativo proceso entero) y nativo fresco.
V122 = {"fib": 3.360, "iam-general": 223.0}
V119 = {  # tarea: (void nativo, Python, WASM C)
    "fib": (1.025, 12.564, 0.240),
    "primos": (48.632, 90.869, 27.431),
    "iam-general": (38.247, 3074.409, 36.610),
}
bench = {}
for nombre, reps in (("fib", 31), ("primos", 5),
                     ("iam-general", 7)):
    texto = open(os.path.join(
        EJ, nombre + ".signos"), encoding="utf-8").read()
    wasm = hw.compila(grafo_de_texto(texto))
    datos = corre_wasm(wasm, reps=reps)
    bench[nombre] = statistics.median(
        datos["tiempos_ms"])
    # Nativo fresco, proceso entero.
    tiempos = []
    for _ in range(5 if nombre != "fib" else 11):
        t0 = time.perf_counter()
        r = subprocess.run(
            [os.path.join(EJ, nombre)],
            capture_output=True, text=True, timeout=60)
        tiempos.append((time.perf_counter() - t0) * 1000)
        assert r.returncode == 0, nombre
    nativo = statistics.median(tiempos)
    v119 = V119[nombre]
    extra = ""
    if nombre in V122:
        extra = (f", dispatch v122 {V122[nombre]:.3f} ms "
                 f"({V122[nombre] / bench[nombre]:.2f}x "
                 f"mas rapido ahora)")
    print(f"bench {nombre}: void-WASM estructurado "
          f"Node caliente {bench[nombre]:.3f} ms "
          f"mediana{extra}; v119 void nativo "
          f"{v119[0]:.3f} ms proceso, Python "
          f"{v119[1]:.3f} ms, WASM C -O2 "
          f"{v119[2]:.3f} ms; nativo fresco "
          f"{nativo:.3f} ms proceso entero; "
          f"estructurado/C-WASM "
          f"{bench[nombre] / v119[2]:.2f}x, "
          f"Python/estructurado "
          f"{v119[1] / bench[nombre]:.2f}x")
print("lectura honesta: bloques basicos acelera "
      "contra dispatch por nodo, gana a Python en "
      "fib/IAM y empata perdiendo leve en primos "
      "(rebanada bytearray en C), pero C -O2 a "
      "WASM sigue ganando en las tres tareas; "
      "JSON bench fuera por disco.leer sin "
      "importaciones. Una maquina, medianas, sin "
      "fijar CPU: no es promesa")

print("VERIFICACION v124 OK")
