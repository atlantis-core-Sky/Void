#!/usr/bin/env python3
# void v119: benchmark Python/JSON/WASM.
# Tareas equivalentes con salida exacta igual en
# void, Python y WASM (clang wasm32 -O2 + Node):
# fib(25), criba 10M, IAM LCG 10M y JSON de
# 50000 objetos {id,riesgo,activo}. Python usa
# json general en C; void (bench/json.signos,
# 812 nodos, llave disco.leer) y WASM escanean
# el mismo subconjunto y rechazan fuera de el
# con exit/codigo 9. Sin op nuevo ni programa de
# catalogo nuevo: catalogo sigue 130 programas y
# 9205655 B de v117/v118; bench/ va fuera del
# catalogo como ia/. Verifica catalogo/cuenta,
# regeneracion de signos, cadena x86, ARM
# gen0/gen1/oraculo + simulador, casos JSON
# validos/invalidos en las tres, corre_bench
# rapido con salidas iguales, correccion STORE
# en la especificacion y punto fijo x86/ARM.
# Honesto: WASM es C -O2, no void a WASM; void
# carga exec y Python/WASM no cargan arranque.
# Sin emojis.
import ast, hashlib, json, os, shutil, struct
import subprocess, sys, tempfile

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
BENCH = os.path.join(RAIZ, "bench")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
sys.path.insert(0, BENCH)
import voidc, hace_eco, hace_json, tareas
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

# Catalogo v117/v118 intacto: v119 no suma.
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 130, len(entradas)
assert cuenta["bytes_signos"] == 9205655, cuenta
assert cuenta["programas_signos"] == 130, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386
print(f"catalogo intacto: {len(entradas)} "
      f"programas, signos {cuenta['bytes_signos']} B "
      "+ 30 fragmentos (52386 B); bench/ fuera "
      "del catalogo")

# Correccion STORE de la especificacion v118:
# [r[a]] = r[b], direccion en a.
for ruta in (os.path.join(RAIZ, "ia",
                          "ESPECIFICACION.md"),
             os.path.join(
                 RAIZ, "ESPECIFICACION-DEEPSEEK.md")):
    texto = open(ruta, encoding="utf-8").read()
    assert "byte en r[a]=r[b]&255" in texto, ruta
    assert "u64 en r[a]=r[b]" in texto, ruta
print("especificacion: STORE8/64 corregido a "
      "[r[a]]=r[b] en ia/ y DeepSeek")

# Signos del escaner JSON regeneran exactos.
texto_signos = open(os.path.join(BENCH,
                                 "json.signos"),
                    encoding="utf-8").read()
assert hace_json.signos() == texto_signos
nodos = hace_json.construye()
assert len(nodos) == 812, len(nodos)
assert len(texto_signos.encode()) == 6039
print(f"bench/json.signos: {len(nodos)} nodos, "
      f"{len(texto_signos.encode())} B, regenera "
      "exacto desde bench/hace_json.py")

# Cadena real x86 signos -> voidc-auto.
with tempfile.TemporaryDirectory() as tmp:
    cadena = os.path.join(tmp, "json")
    with open(cadena, "w", encoding="utf-8") as f:
        f.write(texto_signos)
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), cadena],
            capture_output=True, text=True,
            timeout=300)
        assert r.returncode == 0, (herramienta,
                                   r.stdout)
    elf = open(cadena, "rb").read()
assert elf == open(os.path.join(BENCH, "json"),
                   "rb").read()
assert struct.unpack_from("<H", elf, 18)[0] == 62
print(f"bench/json x86: ELF {len(elf)} B sha256 "
      f"{hashlib.sha256(elf).hexdigest()}, cadena "
      "signos->voidc-auto byte a byte")

# Simulador ARM (mismo de verifica_v75).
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
with open("/tmp/sim_arm64_v119.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v119",
                "/tmp/sim_arm64_v119.c"], check=True)
SIM = "/tmp/sim_arm64_v119"


def compila_arm(grafo, nombre):
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    r0 = subprocess.run(
        [SIM, os.path.join(ECO, "voidc-arm64")],
        input=grafo, capture_output=True, timeout=300)
    assert r0.returncode == 0 and r0.stdout == oraculo
    with tempfile.TemporaryDirectory() as tmp:
        ruta = os.path.join(tmp, nombre + ".grafo")
        with open(ruta, "wb") as f:
            f.write(grafo)
        r1 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm"), ruta],
            capture_output=True, timeout=600)
        assert r1.returncode == 0, r1.stderr
        elf1 = open(ruta, "rb").read()
    assert elf1 == oraculo, nombre
    assert struct.unpack_from("<H", oraculo, 18)[0] \
        == 183
    return oraculo


grafo_json = voidc.encode(voidc.de_signos(texto_signos))
elf_arm = compila_arm(grafo_json, "bench-json")
assert elf_arm == open(os.path.join(
    BENCH, "json-arm64"), "rb").read()
assert elf_arm == open(os.path.join(
    TERMUX, "json-arm64"), "rb").read()
print(f"bench/json-arm64: ELF {len(elf_arm)} B "
      f"sha256 {hashlib.sha256(elf_arm).hexdigest()}, "
      "gen0==gen1==oraculo, copia prueba-termux")

# WASM real: clang wasm32 + Node.
clang, node = shutil.which("clang"), shutil.which("node")
assert clang and node, "v119 exige clang y node"
with tempfile.TemporaryDirectory() as tmp:
    ruta_wasm = os.path.join(tmp, "tareas.wasm")
    subprocess.run(
        [clang, "--target=wasm32", "-O2", "-nostdlib",
         "-Wl,--no-entry", "-Wl,--export=fib",
         "-Wl,--export=primos", "-Wl,--export=iam",
         "-Wl,--export=json_scan",
         "-Wl,--export=buf_ptr", "-Wl,--export=out_ptr",
         "-Wl,--export-memory",
         os.path.join(BENCH, "tareas.c"),
         "-o", ruta_wasm],
        check=True, capture_output=True, text=True,
        timeout=300)
    bytes_wasm = os.path.getsize(ruta_wasm)
    # Casos JSON por WASM en un solo proceso Node.
    casos = [
        '[]', '[{}]',
        '[{"id":1,"riesgo":90,"activo":true}]',
        '[ { "activo" : true , "riesgo" : 81 , '
        '"id" : 7 } , {"id":2,"riesgo":80,'
        '"activo":true} ]',
        '[{"id":1,"id":9,"riesgo":99,"activo":true}]',
        '[{"otro":1}]', '[{"id":1.5}]',
        '[{"id":-1}]', '[{"activo":1}]',
        '[{"id":true}]', '[{"id":1}]basura',
        '[{', '[{"id":1} {"id":2}]',
        '[{"id":1},]', '[{"id":1,}]', '{"id":1}',
    ]
    ruta_casos = os.path.join(tmp, "casos.json")
    with open(ruta_casos, "w") as f:
        json.dump(casos, f)
    guion = os.path.join(tmp, "casos.js")
    with open(guion, "w") as f:
        f.write(
            "const fs=require('fs');"
            "(async()=>{const {instance}=await "
            "WebAssembly.instantiate("
            "fs.readFileSync(process.argv[2]),{});"
            "const ex=instance.exports;"
            "const casos=JSON.parse(fs.readFileSync("
            "process.argv[3],'utf8'));"
            "const salida=casos.map(t=>{"
            "const doc=Buffer.from(t);"
            "new Uint8Array(ex.memory.buffer)"
            ".set(doc,ex.buf_ptr());"
            "const codigo=ex.json_scan("
            "BigInt(doc.length));"
            "const v=new DataView(ex.memory.buffer);"
            "const out=[0,1,2].map(i=>Number("
            "v.getBigUint64(ex.out_ptr()+i*8,true)));"
            "return {codigo,out};});"
            "console.log(JSON.stringify(salida));})();")
    r = subprocess.run([node, guion, ruta_wasm,
                        ruta_casos],
                       capture_output=True, text=True,
                       timeout=300)
    assert r.returncode == 0, (r.stdout, r.stderr)
    wasm_casos = json.loads(r.stdout)
print(f"WASM: modulo {bytes_wasm} B compilado con "
      "clang -O2, corre en Node sin imports")

# Casos JSON: void y WASM coinciden; Python
# coincide en los validos del subconjunto.
validos = 0
for texto, wasm in zip(casos, wasm_casos):
    with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False) as f:
        f.write(texto)
        ruta = f.name
    try:
        r = subprocess.run(
            [os.path.join(BENCH, "json"), ruta],
            capture_output=True, text=True, timeout=60)
        r_arm = subprocess.run(
            [SIM, os.path.join(BENCH, "json-arm64"),
             ruta], capture_output=True, text=True,
            timeout=300)
    finally:
        os.unlink(ruta)
    assert r.returncode == r_arm.returncode, texto
    assert r.stdout == r_arm.stdout, texto
    if wasm["codigo"] == 0:
        validos += 1
        assert r.returncode == 0, texto
        salida = [int(x) for x in r.stdout.split()]
        assert salida == wasm["out"], texto
        assert tuple(salida) == tareas.agrega_json(
            texto), texto
    else:
        assert wasm["codigo"] == 9, texto
        assert r.returncode == 9, texto
        assert r.stdout == "", texto
print(f"casos JSON: {validos} validos exactos en "
      f"void x86/ARM, Python y WASM; "
      f"{len(casos) - validos} fuera del "
      "subconjunto exit/codigo 9 en void y WASM")

# Benchmark rapido reproducible, salidas iguales.
r = subprocess.run(
    [sys.executable,
     os.path.join(BENCH, "corre_bench.py"),
     "--rapido", "--sin-escribir"],
    capture_output=True, text=True, timeout=900)
assert r.returncode == 0, (r.stdout, r.stderr)
bench = json.loads(r.stdout)
esperado = {
    "fib": [75025], "primos": [664579],
    "iam": [1979259, 9898183943636],
    "json": [50000, 164990927, 2499973]}
for nombre, salida in esperado.items():
    t = bench["tareas"][nombre]
    assert t["salida"] == salida, (nombre, t)
    assert t["void_proceso_ms"] > 0
    assert t["python_en_proceso_ms"] > 0
    assert t["wasm_en_proceso_ms"] > 0
    print(f"bench {nombre}: salida {salida} void "
          f"{t['void_proceso_ms']:.3f} ms proceso, "
          f"Python {t['python_en_proceso_ms']:.3f} ms "
          f"({t['python_sobre_void']:.2f}x), WASM "
          f"{t['wasm_en_proceso_ms']:.3f} ms "
          f"({t['wasm_sobre_void']:.2f}x)")
assert bench["json_documento"]["bytes_json"] == 1951103
print("bench rapido: salidas exactas iguales en "
      "void/Python/WASM, sin umbral de velocidad "
      "afirmado (depende de la maquina)")

# Punto fijo x86.
with tempfile.TemporaryDirectory() as tmp:
    grafo = voidc.encode(voidc.de_signos(open(
        os.path.join(EJ, "voidc.signos"),
        encoding="utf-8").read()))
    ruta = os.path.join(tmp, "fijo.grafo")
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run(
        [os.path.join(EJ, "voidc-auto"), ruta],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout
    elf_fijo = open(ruta, "rb").read()
    assert elf_fijo == open(os.path.join(
        EJ, "voidc-auto"), "rb").read()
    assert len(elf_fijo) == 191268
print("punto fijo x86 intacto: voidc-auto 191268 B "
      "se recompila byte a byte")

# Punto fijo ARM gen1==gen2==gen3 en simulador.
grafo_propio = hs.grafo()
r = subprocess.run(
    [SIM, os.path.join(ECO, "voidc-arm64")],
    input=grafo_propio, capture_output=True,
    timeout=600)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 100512
assert gen1 == open(os.path.join(
    ECO, "voidc-arm"), "rb").read()
assert gen1 == open(os.path.join(
    TERMUX, "voidc-arm"), "rb").read()
actual = gen1
for nombre in ("gen2", "gen3"):
    with tempfile.TemporaryDirectory() as tmp:
        compilador = os.path.join(tmp, "voidc-arm")
        with open(compilador, "wb") as f:
            f.write(actual)
        os.chmod(compilador, 0o755)
        ruta = os.path.join(tmp, "propio.grafo")
        with open(ruta, "wb") as f:
            f.write(grafo_propio)
        r = subprocess.run([SIM, compilador, ruta],
                           capture_output=True,
                           timeout=600)
        assert r.returncode == 0, r.stderr
        siguiente = open(ruta, "rb").read()
    assert siguiente == gen1, nombre
    actual = siguiente
print("punto fijo ARM gen1==gen2==gen3: 100512 B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()}")
print("VERIFICACION v119 OK")
