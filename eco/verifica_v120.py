#!/usr/bin/env python3
# void v120: seguridad hostil / fuzz reproducible.
# Mutaciones deterministas con semilla contra las
# superficies que aceptan bytes ajenos: conversor
# signos, voidc-auto x86 (grafo VOID2), voidc ARM
# gen0/gen1 en simulador, escaner JSON bench,
# CSV IAM, especificaciones GPU v1/v2/v3 y
# compuerta gpu-lanza, pin VOID-PIN1/2, lista de
# revocacion EXTERNA/EXTERNA6, recibo IAM firmado,
# reto efimero, enlazador y verificador DAG.
# Oraculo fail-closed en cada caso hostil: rechazo
# con el codigo esperado, sin salida parcial, sin
# tocar el archivo previo ni el centinela de
# salida, sin crash (senal) ni hang (timeout por
# caso), y ningun efecto sin su llave compila.
# La suite cazo tres envoltura silenciosas y las
# arregla en el autor: varint VOID2 en voidc x86
# (2^64+25 compilaba como 25; ARM ya era canonico
# estricto, ahora x86 igual: maximo 10 bytes,
# decimo <= 1, grupo final no cero), numero
# decimal en el conversor signos (2^64+25
# convertia a 25; ahora error 9 intacto) y numero
# JSON bench (pasar de u64, cero a la izquierda y
# suma que desborda u64 ahora exit 9, espejo en
# bench/tareas.c WASM). Espejos Python tambien:
# voidc.leer_varint/de_signos y void_ia.parsea
# rechazan pasar de u64. Sin op nuevo ni programa
# de catalogo nuevo: catalogo 130 programas,
# cuenta signos 9206289 B (voidc.signos y
# signos.signos crecen por los chequeos) + 30
# fragmentos 52386 B; punto fijo x86 nuevo
# 191382 B, ARM gen1==gen2==gen3 100512 B intacto.
# Honesto: fuzz de caja negra con semillas fijas,
# no auditoria externa ni prueba formal; ARM en
# simulador, GPU solo emision sin ejecutar.
# Sin emojis.
import ast, hashlib, json, os, random, shutil
import struct, subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
BENCH = os.path.join(RAIZ, "bench")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
sys.path.insert(0, BENCH)
import voidc, hace_eco, hace_json, hace_signos
import hace_voidc, hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

O = voidc.OPS
U64 = (1 << 64) - 1
INICIO = time.time()
CUENTA = {}
FALLOS = []


def anota(superficie, n=1):
    CUENTA[superficie] = CUENTA.get(superficie, 0) + n


def exige(cond, mensaje):
    if not cond:
        raise AssertionError(mensaje)


# --- corredor: un directorio reutilizado, se
# limpia por caso; detecta archivos nuevos.
TD = tempfile.TemporaryDirectory()
DIR = TD.name


def limpia():
    for nombre in os.listdir(DIR):
        ruta = os.path.join(DIR, nombre)
        if os.path.isdir(ruta):
            shutil.rmtree(ruta)
        else:
            os.unlink(ruta)


def corre(herramienta, datos=None, centinelas=None,
          args=None, timeout=10, stdin=None):
    """Corre herramienta en DIR. datos va a 'in'
    (argv[1] salvo args). Devuelve (rc, stdout,
    in_despues, centinelas_intactos, nuevos).
    rc None = timeout (hang), rc < 0 = senal."""
    limpia()
    ruta_in = os.path.join(DIR, "in")
    if datos is not None:
        with open(ruta_in, "wb") as f:
            f.write(datos)
    for nombre, contenido in (centinelas or {}).items():
        with open(os.path.join(DIR, nombre), "wb") as f:
            f.write(contenido)
    antes = set(os.listdir(DIR))
    argv = [herramienta] + (
        [ruta_in] if args is None else args)
    try:
        r = subprocess.run(argv, capture_output=True,
                           cwd=DIR, timeout=timeout,
                           input=stdin)
        rc, salida = r.returncode, r.stdout
    except subprocess.TimeoutExpired:
        rc, salida = None, b""
    despues = None
    if datos is not None and os.path.exists(ruta_in):
        despues = open(ruta_in, "rb").read()
    intactos = {}
    for nombre, contenido in (centinelas or {}).items():
        ruta = os.path.join(DIR, nombre)
        intactos[nombre] = (
            os.path.exists(ruta)
            and open(ruta, "rb").read() == contenido)
    nuevos = set(os.listdir(DIR)) - antes
    return rc, salida, despues, intactos, nuevos


def rechazo(superficie, herramienta, datos,
            codigos=(9,), centinelas=None, args=None,
            salida_exacta=None, timeout=10):
    rc, salida, despues, intactos, nuevos = corre(
        herramienta, datos, centinelas, args, timeout)
    anota(superficie)
    exige(rc in codigos,
          f"{superficie}: rc {rc} no en {codigos} "
          f"datos={datos[:60]!r} salida={salida[:60]!r}")
    if datos is not None and args is None:
        exige(despues == datos,
              f"{superficie}: entrada tocada en "
              f"rechazo datos={datos[:60]!r}")
    exige(all(intactos.values()),
          f"{superficie}: centinela tocado {intactos}")
    exige(not nuevos,
          f"{superficie}: archivos nuevos {nuevos}")
    if salida_exacta is not None:
        exige(salida == salida_exacta,
              f"{superficie}: salida {salida!r} != "
              f"{salida_exacta!r}")
    return rc, salida


def grafo(nodos):
    return voidc.encode(voidc.con_huella(nodos))


def fnv32(datos):
    h = 2166136261
    for byte in datos:
        h = ((h ^ byte) * 16777619) & 0xFFFFFFFF
    return h


SIGNOS = os.path.join(EJ, "signos")
VOIDC = os.path.join(EJ, "voidc-auto")
BASE = [(1, 3, 0), (20, 0, 0), (21, 0, 25),
        (49, 0, 0), (21, 7, 0), (50, 7, 0)]
FIB_SIGNOS = open(os.path.join(EJ, "fib.signos"),
                  "rb").read()
FIB_GRAFO = voidc.encode(voidc.de_signos(
    FIB_SIGNOS.decode()))

# =================================================
# Regresion: catalogo/cuenta, autores, punto fijo
# =================================================
entradas, cuenta = hace_eco.escribe_todo()
exige(len(entradas) == 130, len(entradas))
exige(cuenta["bytes_signos"] == 9206289, cuenta)
exige(cuenta["programas_signos"] == 130, cuenta)
exige(cuenta["modulos_signos"] == 30, cuenta)
exige(cuenta["bytes_modulos_signos"] == 52386,
      cuenta)
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B + 30 "
      "fragmentos (52386 B)")

for nombre, autor, ruta in (
        ("voidc", hace_voidc.construye(),
         os.path.join(EJ, "voidc.signos")),
        ("signos", hace_signos.construye(),
         os.path.join(EJ, "signos.signos"))):
    texto = open(ruta, encoding="utf-8").read()
    exige(autor.signos() + "\n" == texto, nombre)
    print(f"autor {nombre}: signos regeneran "
          f"exactos ({len(texto.encode())} B)")
texto_json = open(os.path.join(BENCH, "json.signos"),
                  encoding="utf-8").read()
exige(hace_json.signos() == texto_json, "json")
exige(len(hace_json.construye()) == 867, "json")
print(f"bench/json.signos: 867 nodos, "
      f"{len(texto_json.encode())} B, regenera "
      "exacto")

# Cadena real signos -> voidc-auto de los tres
# binarios tocados, byte a byte contra el disco.
for signos_ruta, binario in (
        (os.path.join(EJ, "voidc.signos"), VOIDC),
        (os.path.join(EJ, "signos.signos"), SIGNOS),
        (os.path.join(BENCH, "json.signos"),
         os.path.join(BENCH, "json"))):
    rc, salida, despues, _, _ = corre(
        SIGNOS, open(signos_ruta, "rb").read(),
        timeout=300)
    exige(rc == 0, (signos_ruta, rc, salida))
    grafo_bytes = despues
    rc, salida, despues, _, _ = corre(
        VOIDC, grafo_bytes, timeout=300)
    exige(rc == 0, (signos_ruta, rc, salida))
    exige(despues == open(binario, "rb").read(),
          binario)
    print(f"cadena {os.path.basename(binario)}: "
          f"{len(despues)} B byte a byte")

# Punto fijo x86: voidc-auto recompila su grafo.
grafo_voidc = voidc.encode(voidc.de_signos(open(
    os.path.join(EJ, "voidc.signos"),
    encoding="utf-8").read()))
rc, salida, despues, _, _ = corre(
    VOIDC, grafo_voidc, timeout=300)
exige(rc == 0 and despues == open(VOIDC, "rb").read()
      and len(despues) == 191382, (rc, salida))
print("punto fijo x86: voidc-auto 191382 B se "
      "recompila byte a byte, sha256 "
      + hashlib.sha256(despues).hexdigest())

# Simulador ARM (mismo de verifica_v75/v119).
fuente75 = open(os.path.join(ECO, "verifica_v75.py"),
                encoding="utf-8").read()
sim_c = None
for nodo in ast.parse(fuente75).body:
    if (isinstance(nodo, ast.Assign)
            and len(nodo.targets) == 1
            and isinstance(nodo.targets[0], ast.Name)
            and nodo.targets[0].id == "SIM_C"):
        sim_c = ast.literal_eval(nodo.value)
exige(sim_c, "SIM_C")
with open("/tmp/sim_arm64_v120.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v120",
                "/tmp/sim_arm64_v120.c"], check=True)
SIM = "/tmp/sim_arm64_v120"
VOIDC_ARM64 = os.path.join(ECO, "voidc-arm64")
VOIDC_ARM = os.path.join(ECO, "voidc-arm")


def corre_arm_gen0(datos, timeout=30):
    try:
        r = subprocess.run([SIM, VOIDC_ARM64],
                           input=datos,
                           capture_output=True,
                           timeout=timeout)
        return r.returncode, r.stdout
    except subprocess.TimeoutExpired:
        return None, b""


def corre_arm_gen1(datos, timeout=60):
    limpia()
    ruta = os.path.join(DIR, "in.grafo")
    with open(ruta, "wb") as f:
        f.write(datos)
    try:
        r = subprocess.run([SIM, VOIDC_ARM, ruta],
                           capture_output=True,
                           timeout=timeout)
        rc, salida = r.returncode, r.stdout
    except subprocess.TimeoutExpired:
        rc, salida = None, b""
    despues = open(ruta, "rb").read()
    return rc, salida, despues


# Punto fijo ARM gen1==gen2==gen3 intacto.
grafo_propio = hs.grafo()
rc, gen1 = corre_arm_gen0(grafo_propio, timeout=600)
exige(rc == 0 and len(gen1) == 100512, (rc, len(gen1)))
exige(gen1 == hv.compila_oraculo(grafo_propio), "arm")
exige(gen1 == open(VOIDC_ARM, "rb").read(), "arm")
exige(gen1 == open(os.path.join(
    TERMUX, "voidc-arm"), "rb").read(), "arm")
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
        exige(r.returncode == 0, (nombre, r.stderr))
        siguiente = open(ruta, "rb").read()
    exige(siguiente == gen1, nombre)
    actual = siguiente
print("punto fijo ARM gen1==gen2==gen3: 100512 B, "
      "sha256 " + hashlib.sha256(gen1).hexdigest())

# JSON ARM gen0==gen1==oraculo, copia termux.
grafo_json = voidc.encode(voidc.de_signos(texto_json))
oraculo_json = hv.compila_oraculo(grafo_json)
rc, salida = corre_arm_gen0(grafo_json, timeout=300)
exige(rc == 0 and salida == oraculo_json, "json arm")
rc, _, despues = corre_arm_gen1(grafo_json,
                                timeout=300)
exige(rc == 0 and despues == oraculo_json, "json arm")
exige(oraculo_json == open(os.path.join(
    BENCH, "json-arm64"), "rb").read(), "json arm")
exige(oraculo_json == open(os.path.join(
    TERMUX, "json-arm64"), "rb").read(), "json arm")
print(f"bench/json-arm64: {len(oraculo_json)} B "
      "gen0==gen1==oraculo, copia prueba-termux")

# =================================================
# Conversor signos
# =================================================
def cadena_signos(datos):
    """signos -> voidc; devuelve (rc_signos,
    rc_voidc o None, grafo o None)."""
    rc, salida, despues, _, _ = corre(SIGNOS, datos)
    if rc != 0:
        exige(despues == datos,
              f"signos toco entrada en rechazo {rc}")
        return rc, None, None
    grafo_bytes = despues
    rc2, salida2, despues2, _, _ = corre(
        VOIDC, grafo_bytes)
    if rc2 != 0:
        exige(despues2 == grafo_bytes,
              "voidc toco grafo en rechazo")
    return rc, rc2, grafo_bytes


# Validos exactos, incluido el borde u64.
for valor in (0, 25, U64):
    texto = (f"◈3·⧗·◆0:{valor}·⎙0·◆7·⏻7"
             ).encode()
    nodos = voidc.de_signos(texto.decode())
    texto_h = (texto.decode() + "·⍟"
               + str(voidc.huella_de(nodos))).encode()
    rc, rc2, grafo_bytes = cadena_signos(texto_h)
    anota("signos-validos")
    exige((rc, rc2) == (0, 0), (valor, rc, rc2))
    exige(voidc.decode(grafo_bytes)[2] == (21, 0, valor),
          valor)
print("signos validos: constante 0/25/2^64-1 "
      "exacta por la cadena")

mal_signos = [
    b"", b"basura", b"\xff\xfe", b"\xc2\xb7",
    "·◈3·⏻0".encode(), "◈3·⏻0·".encode(),
    "◈3··⏻0".encode(), "◈3 ⏻0".encode(),
    "◈3·◆0:-1·⏻0".encode(),
    "◈3·◆0:+1·⏻0".encode(),
    "◈3·◆0:1:2·⏻0".encode(),
    "◈3·◆0:·⏻0".encode(),
    "◈3·◆0:1x·⏻0".encode(),
    "◈3·◆0: 1·⏻0".encode(),
    "X3·⏻0".encode(),
    "◈3·⏻0\x00".encode(),
    "◈3·◆0:18446744073709551616·⏻0".encode(),
    "◈3·◆0:18446744073709551641·⏻0".encode(),
    "◈18446744073709551616·⏻0".encode(),
    "◈3·⍟18446744073709551616".encode(),
    ("◈3·◆0:" + "9" * 10000 + "·⏻0").encode(),
    ("◈3·◆0:" + "1" + "0" * 5000 + "·⏻0").encode(),
    FIB_SIGNOS[:-1].replace(b"\xc2\xb7", b".", 1),
    b"\xf0\x9f\x98\x80",          # emoji 4 bytes
    "◈3·⏻0".encode()[:-2],       # utf8 truncado
    b" " * 100000,
    b"\xc2\xb7" * 50000,
]
for datos in mal_signos:
    rechazo("signos-malformados", SIGNOS, datos,
            codigos=(3, 9) if not datos else (9,),
            salida_exacta=b"")
# Huella sin numero es a=0 en el conversor; la
# cadena lo rechaza en voidc por huella.
rc, rc2, _ = cadena_signos("◈3·⏻0·⍟".encode())
anota("signos-malformados")
exige(rc == 0 and rc2 == 9, (rc, rc2))
print(f"signos malformados: {len(mal_signos)} "
      "rechazos 9 (vacio 3) sin tocar entrada, "
      "incluido overflow u64 y 10000 digitos")

# Todos los prefijos de fib: la cadena entera
# rechaza (conversor o huella en voidc).
cuerpo_fib = FIB_SIGNOS.rstrip(b"\n")
for corte in range(len(cuerpo_fib)):
    rc, rc2, _ = cadena_signos(cuerpo_fib[:corte])
    anota("signos-truncados")
    exige(not (rc == 0 and rc2 == 0),
          f"prefijo signos {corte} compilo")
print(f"signos truncados: {len(cuerpo_fib)} "
      "prefijos propios de fib, ninguno compila")

# Mutaciones con semilla: un byte cambiado en
# fib (sin el salto final) nunca compila: o no
# parsea o la huella deja de calzar.
rng = random.Random(120001)
cuerpo = FIB_SIGNOS.rstrip(b"\n")
for i in range(600):
    datos = bytearray(cuerpo)
    pos = rng.randrange(len(datos))
    nuevo = rng.randrange(256)
    if nuevo == datos[pos]:
        nuevo = (nuevo + 1) % 256
    datos[pos] = nuevo
    rc, rc2, _ = cadena_signos(bytes(datos))
    anota("signos-mutaciones")
    exige(not (rc == 0 and rc2 == 0),
          f"mutacion signos semilla 120001 #{i} "
          f"pos {pos} compilo")
print("signos mutaciones: 600 flips semilla "
      "120001, ninguno compila")

# Longitud extrema: mas nodos que el cap.
muchos = ("◈3·" + "◆0·" * 200001 + "⏻0").encode()
rechazo("signos-longitud", SIGNOS, muchos,
        codigos=(9,), salida_exacta=b"", timeout=30)
print("signos longitud: 200002 nodos rechazados "
      "sin tocar entrada")

# =================================================
# voidc-auto x86: grafo VOID2 hostil
# =================================================
rc, salida, despues, _, _ = corre(VOIDC, grafo(BASE))
anota("voidc-validos")
exige(rc == 0 and despues[:4] == b"\x7fELF", rc)
for corte in range(len(FIB_GRAFO)):
    rechazo("voidc-truncados", VOIDC,
            FIB_GRAFO[:corte],
            codigos=(3, 9) if corte == 0 else (9,),
            salida_exacta=b"" if corte == 0
            else b"9\n")
print(f"voidc truncados: {len(FIB_GRAFO)} "
      "prefijos del grafo fib rechazados intactos")

# ELF de fib pa' la unica malleabilidad conocida:
# el campo b del nodo huella se ignora (no lleva
# efecto ni llave; cambiarlo compila al mismo
# ELF byte a byte). Todo flip demas rechaza.
rc, salida, elf_fib, _, _ = corre(VOIDC, FIB_GRAFO)
exige(rc == 0, rc)
rng = random.Random(120002)
malleables = 0
for i in range(800):
    datos = bytearray(FIB_GRAFO)
    pos = rng.randrange(len(datos))
    nuevo = rng.randrange(256)
    if nuevo == datos[pos]:
        nuevo = (nuevo + 1) % 256
    datos[pos] = nuevo
    if pos == len(datos) - 1 and nuevo < 128:
        rc, salida, despues, _, _ = corre(
            VOIDC, bytes(datos))
        anota("voidc-mutaciones")
        malleables += 1
        exige(rc == 0 and despues == elf_fib,
              f"malleabilidad huella b #{i}")
        continue
    rechazo("voidc-mutaciones", VOIDC, bytes(datos),
            salida_exacta=b"9\n")
print("voidc mutaciones: 800 flips semilla "
      f"120002 del grafo fib, {800 - malleables} "
      f"rechazados y {malleables} en el campo b "
      "ignorado del nodo huella con el mismo ELF")

# Varint hostil: overflow y sobre-largo, con la
# huella recalculada sobre los bytes crudos pa'
# que solo el varint pueda rechazar.
def grafo_crudo(cuerpo_bytes, n):
    prefijo = b"\xa7\x02" + voidc.varint(n - 1)
    huella = fnv32(prefijo + cuerpo_bytes)
    return (b"\xa7\x02" + voidc.varint(n)
            + cuerpo_bytes
            + voidc.varint(13) + voidc.varint(huella)
            + voidc.varint(0))


def varint_crudo(valor, largo=None):
    datos = voidc.varint(valor)
    if largo is not None:
        datos = datos[:-1] + bytes(
            [datos[-1] | 0x80]) + b"\x80" * (
                largo - len(datos) - 1) + b"\x00"
    return datos


cuerpo_base = b"".join(
    voidc.varint(op) + voidc.varint(a)
    + voidc.varint(b) for op, a, b in BASE)
casos_varint = []
# Constante que pasa de u64 (el bug v120).
for valor in (1 << 64, (1 << 64) + 25,
              (1 << 70), U64 + 2):
    nodos = [(1, 3, 0), (20, 0, 0), (21, 0, valor),
             (49, 0, 0), (21, 7, 0), (50, 7, 0)]
    casos_varint.append(voidc.encode(
        voidc.con_huella(nodos)))
# Op/a/count sobre-largos con huella cruda ok.
sobre_op = (b"\x81\x00" + voidc.varint(3)
            + voidc.varint(0) + cuerpo_base[3:])
casos_varint.append(grafo_crudo(sobre_op, 7))
sobre_a = cuerpo_base[:6] + b"\x80\x00" \
    + cuerpo_base[7:]
casos_varint.append(grafo_crudo(sobre_a, 7))
casos_varint.append(
    b"\xa7\x02\x87\x80\x00" + cuerpo_base
    + voidc.varint(13) + voidc.varint(0)
    + voidc.varint(0))
# Decimo byte > 1 y once bytes.
casos_varint.append(b"\xa7\x02" + b"\xff" * 9
                    + b"\x02")
casos_varint.append(b"\xa7\x02" + b"\x80" * 10
                    + b"\x01")
casos_varint.append(b"\xa7\x02" + voidc.varint(U64))
casos_varint.append(b"\xa7\x02" + voidc.varint(10**6)
                    + b"\x01\x03\x00" * 10)
for datos in casos_varint:
    rechazo("voidc-varint", VOIDC, datos,
            salida_exacta=b"9\n")
print(f"voidc varint: {len(casos_varint)} casos "
      "overflow/sobre-largo/count imposible, "
      "todos 9 intactos")

# Llaves: efecto sin llave no compila; prohibicion
# con llave tampoco; duplicadas/incompletas fuera.
def programa(extra, cuerpo_extra=()):
    return grafo([(1, 3, 0), (20, 0, 0)]
                 + list(extra) + list(cuerpo_extra)
                 + [(21, 7, 0), (50, 7, 0)])


sin_llave = [
    [(55, 0, 1)],                    # READFILE
    [(56, 0, 1)],                    # WRITEFILE
    [(67, 0, 0)],                    # RED escucha
    [(82, 0, 0)],                    # RED6 escucha
    [(74, 0, 0)],                    # EXTERNA
    [(79, 0, 0)],                    # EXTERNA6
    [(64, 0, voidc.pack_hilo_reg("ESPERA", 0))],
    [(69, 0, 0)],                    # TIEMPO ahora
    [(76, 0, voidc.pack_azar(0, 1))],
    [(71, 0, 0)],                    # ARCHIVO
    [(66, 0, voidc.pack_ancho_reg("ZERO", 0))],
]
for extra in sin_llave:
    rechazo("voidc-sin-llave", VOIDC, programa(extra),
            salida_exacta=b"9\n")
# PRINT sin REGISTRO y ALLOC sin ARENA.
rechazo("voidc-sin-llave", VOIDC,
        grafo([(1, 3, 0), (21, 0, 1), (49, 0, 0),
               (50, 0, 0)]), salida_exacta=b"9\n")
rechazo("voidc-sin-llave", VOIDC,
        grafo([(1, 3, 0), (21, 7, 8), (48, 0, 7),
               (50, 0, 0)]), salida_exacta=b"9\n")
print(f"voidc sin llave: {len(sin_llave) + 2} "
      "efectos sin su llave rechazados")

llave_ext = voidc.pack_llave_externa(
    "127.0.0.1", 18447, 4102444800, 80)
llave6 = sum(voidc.pack_llave_externa6(
    "::1", 18449, 4102444800, 103), ())
prohibidos = [
    [(12, 0, 0), (68, 0, 0), (67, 0, 0)],
    [(12, 0, 0), (83, 0, 0), (82, 0, 0)],
    [(78, 0, 0), (77, 0, 0),
     (76, 0, voidc.pack_azar(0, 1))],
    [(4, 0, 0), (14, 0, 0), (55, 0, 1)],
    [(4, 0, 0), (75, llave_ext[0], llave_ext[1]),
     (74, 0, 0)],
    [(12, 0, 0), (75, llave_ext[0], llave_ext[1]),
     (74, 0, 0)],
    # Llave externa duplicada e incompleta6.
    [(75, llave_ext[0], llave_ext[1]),
     (75, llave_ext[0], llave_ext[1]), (74, 0, 0)],
    [(80, llave6[0], llave6[1]), (79, 0, 0)],
    [(81, llave6[2], llave6[3]), (79, 0, 0)],
    [(80, llave6[0], llave6[1]),
     (80, llave6[0], llave6[1]),
     (81, llave6[2], llave6[3]), (79, 0, 0)],
]
for extra in prohibidos:
    rechazo("voidc-prohibiciones", VOIDC,
            programa(extra), salida_exacta=b"9\n")
print(f"voidc prohibiciones: {len(prohibidos)} "
      "llave+prohibicion/duplicada/incompleta "
      "rechazadas")

# Destinos clavados imposibles en la llave.
for ip, puerto in (("0.0.0.0", 80), ("224.0.0.1", 80),
                   ("255.255.255.255", 80),
                   ("127.0.0.1", 0)):
    octetos = [int(x) for x in ip.split(".")]
    a = (octetos[0] | (octetos[1] << 8)
         | (octetos[2] << 16) | (octetos[3] << 24)
         | (puerto << 32))
    b = 4102444800 | (80 << 32)
    rechazo("voidc-destinos", VOIDC,
            programa([(75, a, b), (74, 0, 0)]),
            salida_exacta=b"9\n")
import ipaddress
for ip, puerto in (("::", 80), ("ff02::1", 80),
                   ("fe80::1", 80),
                   ("::ffff:127.0.0.1", 80),
                   ("::1", 0)):
    direccion = int(ipaddress.IPv6Address(ip))
    hi, lo = direccion >> 64, direccion & U64
    ma, mb = puerto | (4102444800 << 16), 103
    rechazo("voidc-destinos", VOIDC,
            programa([(80, hi, lo), (81, ma, mb),
                      (79, 0, 0)]),
            salida_exacta=b"9\n")
print("voidc destinos: 9 llaves EXTERNA/6 con "
      "destino prohibido rechazadas")

# Estructura hostil con huella recalculada: solo
# la regla nombrada puede rechazar.
caza = [n for n in voidc.de_signos(open(
    os.path.join(EJ, "caza.signos")).read())
    if n[0] != 13]
estructura = [
    grafo([(op, 0 if op == 1 else a, b)
           for op, a, b in caza]),
    grafo([(op, 4 if op == 1 else a, b)
           for op, a, b in caza]),
    grafo([(op, 99 if op == 1 else a, b)
           for op, a, b in caza]),
    voidc.encode(BASE),                    # sin huella
    grafo(BASE) + voidc.varint(13),        # sobra
    grafo([(1, 3, 0), (20, 0, 0), (21, 0, 1),
           (49, 0, 0)]),                   # sin EXIT
    grafo([(1, 3, 0), (84, 0, 0), (50, 0, 0)]),
    grafo([(1, 3, 0), (0, 0, 0), (50, 0, 0)]),
    grafo([(1, 3, 0), (255, 0, 0), (50, 0, 0)]),
    grafo([(1, 3, 0), (21, 8, 1), (50, 0, 0)]),
    grafo([(1, 3, 0), (21, 0, 1), (22, 0, 8),
           (50, 0, 0)]),
    grafo([(1, 3, 0), (43, 1, 0), (43, 1, 0),
           (50, 0, 0)]),                   # etiqueta dup
    grafo([(1, 3, 0), (34, 99, 0), (50, 0, 0)]),
    grafo([(1, 3, 0), (51, 99, 0), (50, 0, 0)]),
    grafo([(1, 3, 0), (2, 0, 0), (50, 0, 0)]),
    grafo([(1, 3, 0)]),                    # vacio
    grafo(caza + [caza[1]]),               # dup forma1
]
# Huella torcida y duplicada.
bueno = bytearray(grafo(BASE))
bueno[-2] ^= 0x40
estructura.append(bytes(bueno))
nodos_h = voidc.con_huella(BASE)
estructura.append(voidc.encode(
    nodos_h[:-1] + [(13, nodos_h[-1][1], 0),
                    (13, nodos_h[-1][1], 0)]))
for datos in estructura:
    rechazo("voidc-estructura", VOIDC, datos,
            salida_exacta=b"9\n")
print(f"voidc estructura: {len(estructura)} "
      "formas/ops/registros/etiquetas/huellas "
      "hostiles rechazadas")

# Longitudes extremas y basura con semilla.
grande = grafo([(1, 3, 0), (20, 0, 0)]
               + [(21, 0, 0)] * 200001
               + [(50, 0, 0)])
rechazo("voidc-longitud", VOIDC, grande,
        salida_exacta=b"9\n", timeout=60)
rng = random.Random(120003)
for i in range(50):
    datos = b"\xa7\x02" + bytes(
        rng.randrange(256) for _ in range(4096))
    rechazo("voidc-basura", VOIDC, datos,
            salida_exacta=b"9\n")
print("voidc longitud/basura: 200003 nodos y 50 "
      "grafos basura de 4 KiB semilla 120003 "
      "rechazados")

# =================================================
# voidc ARM gen0/gen1 (simulador)
# =================================================
rc, salida = corre_arm_gen0(FIB_GRAFO)
anota("arm-validos")
exige(rc == 0 and salida == hv.compila_oraculo(
    FIB_GRAFO), (rc, len(salida)))
rc, _, despues = corre_arm_gen1(FIB_GRAFO)
anota("arm-validos")
exige(rc == 0 and despues == salida, rc)
# Forma caza no existe en ARM: solo FORMA=3.
rc, salida = corre_arm_gen0(grafo(caza))
anota("arm-estructura")
exige(rc not in (0, None) and salida == b"",
      (rc, salida[:40]))

for corte in range(0, len(FIB_GRAFO), 3):
    rc, salida = corre_arm_gen0(FIB_GRAFO[:corte])
    anota("arm-truncados")
    exige(rc not in (0, None) and salida == b"",
          f"arm prefijo {corte} rc={rc}")
print("arm truncados: prefijos del grafo fib "
      "cada 3 B rechazados sin ELF parcial")

rng = random.Random(120004)
malleables_arm = 0
for i in range(150):
    datos = bytearray(FIB_GRAFO)
    pos = rng.randrange(len(datos))
    nuevo = rng.randrange(256)
    if nuevo == datos[pos]:
        nuevo = (nuevo + 1) % 256
    datos[pos] = nuevo
    rc, salida = corre_arm_gen0(bytes(datos))
    anota("arm-mutaciones")
    if pos == len(datos) - 1 and nuevo < 128:
        malleables_arm += 1
        exige(rc == 0 and salida
              == hv.compila_oraculo(FIB_GRAFO),
              f"arm malleabilidad huella b #{i}")
        continue
    exige(rc not in (0, None) and salida == b"",
          f"arm mutacion #{i} rc={rc}")
print("arm mutaciones: 150 flips semilla 120004 "
      f"gen0, {150 - malleables_arm} rechazados "
      f"sin salida parcial y {malleables_arm} en "
      "el campo b ignorado de la huella")

casos_arm = [programa(extra) for extra in sin_llave]
casos_arm += casos_varint[:6]
casos_arm.append(bytes(bueno))       # huella torcida
for datos in casos_arm:
    rc, salida = corre_arm_gen0(datos)
    anota("arm-hostil")
    exige(rc not in (0, None) and salida == b"",
          f"arm gen0 acepto hostil rc={rc}")
    rc, salida, despues = corre_arm_gen1(datos)
    anota("arm-hostil")
    exige(rc not in (0, None) and despues == datos,
          f"arm gen1 acepto/toco hostil rc={rc}")
print(f"arm hostil: {len(casos_arm)} casos sin "
      "llave/varint/huella rechazados en gen0 y "
      "gen1, archivo intacto en gen1")

# =================================================
# JSON bench (void x86 + espejo WASM)
# =================================================
JSON_BIN = os.path.join(BENCH, "json")


class Obj(list):
    pass


class Entero(str):
    pass


def referencia_json(texto):
    """Subconjunto bench exacto o None. Espejo del
    escaner: claves id/riesgo/activo, entero u64
    canonico, bool, duplicada ultima gana, ausente
    0, sumas sin desbordar u64."""
    if "\\" in texto:
        return None      # sin escapes en el subconjunto
    def marca(_s):
        raise ValueError("fuera")
    try:
        datos = json.loads(
            texto, object_pairs_hook=Obj,
            parse_int=Entero, parse_float=marca,
            parse_constant=marca)
    except Exception:
        return None
    if not isinstance(datos, list) \
            or isinstance(datos, Obj):
        return None
    cuenta = filtrada = suma = 0
    for registro in datos:
        if not isinstance(registro, Obj):
            return None
        valores = {"id": 0, "riesgo": 0,
                   "activo": False}
        for clave, valor in registro:
            if clave not in valores:
                return None
            if clave == "activo":
                if not isinstance(valor, bool):
                    return None
            else:
                if not isinstance(valor, Entero) \
                        or not valor.isdigit():
                    return None
                valor = int(valor)
                if valor > U64:
                    return None
            valores[clave] = valor
        cuenta += 1
        suma += valores["riesgo"]
        if valores["activo"] \
                and valores["riesgo"] > 80:
            filtrada += valores["id"]
        if suma > U64 or filtrada > U64:
            return None
    return cuenta, filtrada, suma


validos_json = [
    "[]", "[{}]",
    '[{"id":1,"riesgo":90,"activo":true}]',
    '[ { "activo" : true , "riesgo" : 81 , '
    '"id" : 7 } , {"id":2,"riesgo":80,'
    '"activo":true} ]',
    '[{"id":1,"id":9,"riesgo":99,"activo":true}]',
    '[{"id":18446744073709551615,"riesgo":90,'
    '"activo":true}]',
    '[{"id":0,"riesgo":0,"activo":false}]',
]
for texto in validos_json:
    rc, salida, _, _, _ = corre(
        JSON_BIN, texto.encode())
    anota("json-validos")
    esperado = referencia_json(texto)
    exige(rc == 0 and [int(x) for x in
                       salida.split()]
          == list(esperado), (texto, rc, salida))
print(f"json validos: {len(validos_json)} exactos "
      "contra referencia, incluido u64 maximo")

invalidos_json = [
    '[{"otro":1}]', '[{"id":1.5}]', '[{"id":-1}]',
    '[{"id":-0}]', '[{"activo":1}]',
    '[{"id":true}]', '[{"id":1}]basura', '[{',
    '[{"id":1} {"id":2}]', '[{"id":1},]',
    '[{"id":1,}]', '{"id":1}',
    '[{"id":18446744073709551616}]',
    '[{"id":99999999999999999999999999}]',
    '[{"id":01}]', '[{"id":00}]', '[{"id":+1}]',
    '[{"id":1e3}]', '[{"id":.5}]',
    '[{"id":"1"}]', '[{"id":null}]',
    '[{"id":[1]}]', '[{"id":{"x":1}}]',
    '[{"activo":truex}]', '[{"activo":tru}]',
    '[{"activo":fals}]', "[{'id':1}]",
    '[{"id" 1}]', '[{"id":}]', '[{id:1}]',
    '[{"i\\u0064":1}]', '[{"id":1},,{"id":2}]',
    '[[{"id":1}]]', '[{"id":1}] ]', '[[',
    '[{"riesgo":18446744073709551615},'
    '{"riesgo":1}]',
    '[{"id":18446744073709551615,"riesgo":90,'
    '"activo":true},{"id":1,"riesgo":90,'
    '"activo":true}]',
    '\ufeff[{"id":1}]', '[{"id":1}]\x00',
    '[{"clave-demasiado-larga":1}]',
    '', ' ', 'null', '123', '"x"',
]
for texto in invalidos_json:
    exige(referencia_json(texto) is None, texto)
    rechazo("json-invalidos", JSON_BIN,
            texto.encode(),
            codigos=(3, 9) if not texto else (9,),
            salida_exacta=b"")
print(f"json invalidos: {len(invalidos_json)} "
      "fuera del subconjunto exit 9 sin imprimir, "
      "incluido overflow/cero/suma")

doc_json = ('[{"id":7,"riesgo":81,"activo":true},'
            '{"id":2,"riesgo":80,"activo":false}]')
for corte in range(len(doc_json)):
    rechazo("json-truncados", JSON_BIN,
            doc_json[:corte].encode(),
            codigos=(3, 9) if corte == 0 else (9,),
            salida_exacta=b"")
print(f"json truncados: {len(doc_json)} prefijos "
      "rechazados sin imprimir")

rng = random.Random(120005)
for i in range(500):
    datos = bytearray(doc_json.encode())
    for _ in range(rng.choice((1, 1, 2, 3))):
        pos = rng.randrange(len(datos))
        datos[pos] = rng.randrange(32, 127)
    rc, salida, _, _, nuevos = corre(
        JSON_BIN, bytes(datos))
    anota("json-mutaciones")
    exige(rc in (0, 9) and not nuevos,
          f"json mutacion #{i} rc={rc}")
    esperado = referencia_json(
        datos.decode("ascii", "replace"))
    if esperado is None:
        exige(rc == 9 and salida == b"",
              f"json mutacion #{i} aceptada: "
              f"{datos!r} -> {salida!r}")
    else:
        exige(rc == 0 and [int(x) for x in
                           salida.split()]
              == list(esperado),
              f"json mutacion #{i}: {datos!r}")
print("json mutaciones: 500 casos semilla 120005 "
      "contra referencia exacta del subconjunto")

# Espejo WASM: mismos invalidos devuelven 9 y
# validos coinciden (clang + Node, como v119).
clang, node = shutil.which("clang"), shutil.which(
    "node")
exige(clang and node, "v120 exige clang y node")
casos_wasm = validos_json + invalidos_json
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
    ruta_casos = os.path.join(tmp, "casos.json")
    with open(ruta_casos, "w") as f:
        json.dump(casos_wasm, f)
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
            "const out=[0,1,2].map(i=>String("
            "v.getBigUint64(ex.out_ptr()+i*8,true)));"
            "return {codigo,out};});"
            "console.log(JSON.stringify(salida));})();")
    r = subprocess.run([node, guion, ruta_wasm,
                        ruta_casos],
                       capture_output=True, text=True,
                       timeout=300)
    exige(r.returncode == 0, (r.stdout, r.stderr))
    wasm_casos = json.loads(r.stdout)
for texto, wasm in zip(casos_wasm, wasm_casos):
    anota("json-wasm")
    esperado = referencia_json(texto)
    if esperado is None:
        exige(wasm["codigo"] == 9, (texto, wasm))
    else:
        exige(wasm["codigo"] == 0
              and wasm["out"]
              == [str(x) for x in esperado],
              (texto, wasm))
print(f"json WASM: {len(casos_wasm)} casos "
      "validos/invalidos coinciden con void")

# =================================================
# IAM CSV: formato estricto + token humano
# =================================================
IAM_CSV = os.path.join(ECO, "iam-csv")
CAB = (b"id,nombre,riesgo,activo,privilegio,"
       b"dias_inactivo,sesiones\n")
FILA = b"1,ana,90,1,4,200,9\n"
CENT_RECIBO = {"iam-csv-recibo.bin": b"CENTINELA"}

# Sin token: veto 7, recibo intacto; con el token
# exacto que imprime el veto: ejecuta simulado.
rc, salida, _, intactos, nuevos = corre(
    IAM_CSV, CAB + FILA, CENT_RECIBO)
anota("csv-veto")
vals = [int(x) for x in salida.split()]
exige(rc == 7 and vals[0] == 7
      and intactos["iam-csv-recibo.bin"]
      and not nuevos, (rc, vals))
token = vals[10]
rc, salida, _, intactos, _ = corre(
    IAM_CSV, CAB + FILA,
    dict(CENT_RECIBO,
         **{"iam-csv-aprueba.txt":
            str(token).encode() + b"\n"}))
anota("csv-aprobado")
vals = [int(x) for x in salida.split()]
exige(rc == 0 and vals[0] == 1
      and not intactos["iam-csv-recibo.bin"],
      (rc, vals))
print("csv compuerta: sin token veto 7 recibo "
      "intacto, con token exacto ejecuta simulado")

# Token hostil: veto siempre, recibo intacto.
for token_malo in (b"", b"0", b"99999999999999999999",
                   b"18446744073709551616",
                   str(token + 1).encode(),
                   b" " + str(token).encode(),
                   str(token).encode() + b" ",
                   str(token).encode() + b"\n\n",
                   b"-" + str(token).encode(),
                   b"0" + str(token).encode()):
    rc, salida, _, intactos, nuevos = corre(
        IAM_CSV, CAB + FILA,
        dict(CENT_RECIBO,
             **{"iam-csv-aprueba.txt": token_malo}))
    anota("csv-token")
    exige(rc == 7
          and intactos["iam-csv-recibo.bin"]
          and not nuevos, (token_malo, rc, salida))
print("csv token: 10 tokens malos/overflow/otra "
      "propuesta, veto 7 recibo intacto")

invalidos_csv = [
    b"", CAB[:-2], b"ID,nombre,riesgo,activo,"
    b"privilegio,dias_inactivo,sesiones\n" + FILA,
    b"\xef\xbb\xbf" + CAB + FILA,
    CAB + b"\n", CAB + FILA + b"\n",
    CAB + b"1,ana,90,1,4,200\n",
    CAB + b"1,ana,90,1,4,200,9,extra\n",
    CAB + b"0,ana,90,1,4,200,9\n",
    CAB + b"01,ana,90,1,4,200,9\n",
    CAB + b"-1,ana,90,1,4,200,9\n",
    CAB + b"+1,ana,90,1,4,200,9\n",
    CAB + b"18446744073709551616,ana,90,1,4,200,9\n",
    CAB + b"1,ana,101,1,4,200,9\n",
    CAB + b"1,ana,90,2,4,200,9\n",
    CAB + b"1,ana,90,1,5,200,9\n",
    CAB + b"1,ana,90,1,4,36501,9\n",
    CAB + b"1,ana,90,1,4,200,10001\n",
    CAB + b"1,ana,90,1,4,200,99999999999999999999\n",
    CAB + FILA + FILA,
    CAB + b"2,ana,90,1,4,200,9\n"
    b"1,bob,1,1,0,0,0\n",
    CAB + b"1,=ana,90,1,4,200,9\n",
    CAB + b"1,+ana,90,1,4,200,9\n",
    CAB + b"1,-ana,90,1,4,200,9\n",
    CAB + b"1,@ana,90,1,4,200,9\n",
    CAB + b"1,a..b,90,1,4,200,9\n",
    CAB + b"1,.ana,90,1,4,200,9\n",
    CAB + b"1,ana.,90,1,4,200,9\n",
    CAB + b"1,,90,1,4,200,9\n",
    CAB + b"1," + b"a" * 33 + b",90,1,4,200,9\n",
    CAB + b'1,"ana",90,1,4,200,9\n',
    CAB + b"1,ana maria,90,1,4,200,9\n",
    CAB + b"1,ana\x01,90,1,4,200,9\n",
    CAB + b"1,ana,90,1,4,200,9\r",
    CAB.replace(b"\n", b"\r\n") + FILA[:-1] + b"\r",
    CAB + b" 1,ana,90,1,4,200,9\n",
    CAB + b"1,ana,90,1,4,200,9 \n",
]
for datos in invalidos_csv:
    rc, salida, _, intactos, nuevos = corre(
        IAM_CSV, datos, CENT_RECIBO)
    anota("csv-invalidos")
    exige(rc in (3, 9)
          and intactos["iam-csv-recibo.bin"]
          and not nuevos, (datos[:50], rc, salida))
print(f"csv invalidos: {len(invalidos_csv)} "
      "formatos/rangos/nombres hostiles rechazados "
      "recibo intacto")

# CRLF y sin salto final son validos (veto sin
# token, no error de formato).
for datos in (CAB.replace(b"\n", b"\r\n")
              + FILA[:-1] + b"\r\n",
              CAB + FILA[:-1]):
    rc, salida, _, intactos, _ = corre(
        IAM_CSV, datos, CENT_RECIBO)
    anota("csv-validos")
    exige(rc == 7
          and intactos["iam-csv-recibo.bin"],
          (rc, salida))
# n que pasa del cap.
muchas = CAB + b"".join(
    f"{i},u{i},1,1,0,0,0\n".encode()
    for i in range(1, 100002))
rc, salida, _, intactos, _ = corre(
    IAM_CSV, muchas, CENT_RECIBO, timeout=60)
anota("csv-longitud")
exige(rc == 9 and intactos["iam-csv-recibo.bin"],
      (rc, salida))
print("csv longitud: 100001 filas rechazadas, "
      "CRLF/sin salto final validos")

rng = random.Random(120006)
base_csv = CAB + FILA + b"2,bob,10,0,0,0,0\n"
for i in range(300):
    datos = bytearray(base_csv)
    for _ in range(rng.choice((1, 1, 2))):
        datos[rng.randrange(len(datos))] = \
            rng.randrange(32, 127)
    rc, salida, _, intactos, nuevos = corre(
        IAM_CSV, bytes(datos), CENT_RECIBO)
    anota("csv-mutaciones")
    exige(rc in (7, 9)
          and intactos["iam-csv-recibo.bin"]
          and not nuevos,
          f"csv mutacion #{i} rc={rc} {datos!r}")
print("csv mutaciones: 300 casos semilla 120006, "
      "nunca ejecuta sin token, recibo intacto")

# =================================================
# GPU: especificaciones v1/v2/v3 + compuerta
# =================================================
MAGIA_GPU = int.from_bytes(b"VOID-GPU", "little")


def spec1(op=1, n=1024, bloque=256, a=0, ver=1,
          res=0, magia=MAGIA_GPU):
    return struct.pack("<7Q", magia, ver, op, n,
                       bloque, a & U64, res)


def spec23(ver=2, op=5, d0=1024, bloque=256, a=0,
           d1=0, d2=0, res=0, magia=MAGIA_GPU):
    return struct.pack("<9Q", magia, ver, op, d0,
                       bloque, a & U64, d1, d2, res)


GPU1 = os.path.join(ECO, "gpu-ptx")
CENT_PTX = {"kernel.ptx": b"CENTINELA"}
rc, salida, _, intactos, _ = corre(
    GPU1, spec1(), CENT_PTX)
anota("gpu-validos")
exige(rc == 0 and not intactos["kernel.ptx"],
      (rc, salida))
for corte in range(len(spec1())):
    rc, salida, _, intactos, nuevos = corre(
        GPU1, spec1()[:corte], CENT_PTX)
    anota("gpu-truncados")
    exige(rc in (3, 9)
          and intactos["kernel.ptx"] and not nuevos,
          (corte, rc))
print("gpu v1: valido emite, 56 prefijos "
      "truncados rechazados kernel.ptx intacto")

invalidas_gpu = [
    spec1(op=0), spec1(op=5), spec1(n=0),
    spec1(n=16777217), spec1(bloque=0),
    spec1(bloque=100), spec1(bloque=2048),
    spec1(a=1), spec1(op=2, a=0),
    spec1(op=2, a=1 << 31),
    spec1(op=2, a=-(1 << 31) - 1),
    spec1(op=3, a=-1), spec1(ver=0), spec1(ver=2),
    spec1(res=1), spec1(magia=0),
    spec1() + b"\x00", spec1() + spec1(),
]
for datos in invalidas_gpu:
    rc, salida, _, intactos, nuevos = corre(
        GPU1, datos, CENT_PTX)
    anota("gpu-invalidas")
    exige(rc == 9 and intactos["kernel.ptx"]
          and not nuevos, (datos.hex(), rc, salida))
print(f"gpu v1 invalidas: {len(invalidas_gpu)} "
      "op/n/bloque/a/version/reservado hostiles "
      "rechazadas intactas")

rng = random.Random(120007)
for i in range(300):
    datos = bytearray(spec1(op=2, a=-3))
    for _ in range(rng.choice((1, 1, 2, 4))):
        datos[rng.randrange(len(datos))] = \
            rng.randrange(256)
    rc, salida, _, intactos, nuevos = corre(
        GPU1, bytes(datos), CENT_PTX)
    anota("gpu-mutaciones")
    exige(rc in (0, 9) and not nuevos,
          f"gpu mutacion #{i} rc={rc}")
    if rc == 9:
        exige(intactos["kernel.ptx"],
              f"gpu mutacion #{i} toco salida")
    else:
        # Determinista: misma spec, misma salida.
        rc2, salida2, _, _, _ = corre(
            GPU1, bytes(datos), CENT_PTX)
        exige(rc2 == 0 and salida2 == salida,
              f"gpu mutacion #{i} no determinista")
print("gpu mutaciones: 300 specs semilla 120007, "
      "rechazo intacto o emision determinista")

# v2 f32 y v3 tiling: bordes de cada version.
F32_1 = struct.unpack("<I", struct.pack(
    "<f", 1.5))[0]
casos_gpu23 = [
    ("gpu2-ptx", spec23(), 0),
    ("gpu2-ptx", spec23(op=4), 9),
    ("gpu2-ptx", spec23(op=12), 9),
    ("gpu2-ptx", spec23(op=6, a=0), 9),
    ("gpu2-ptx", spec23(op=6, a=F32_1), 0),
    ("gpu2-ptx", spec23(op=6, a=0x7F800000), 9),
    ("gpu2-ptx", spec23(op=6, a=0x7FC00000), 9),
    ("gpu2-ptx", spec23(op=6, a=F32_1 << 32), 9),
    ("gpu2-ptx", spec23(op=9, d0=17, d1=19,
                        d2=23), 0),
    ("gpu2-ptx", spec23(op=9, d0=4096, d1=4096,
                        d2=4096), 9),
    ("gpu2-ptx", spec23(op=9, d0=0, d1=19,
                        d2=23), 9),
    ("gpu2-ptx", spec23(d1=1), 9),
    ("gpu2-spirv", spec23(op=10), 0),
    ("gpu2-spirv", spec23(ver=3, op=10), 9),
    ("gpu3-ptx", spec23(ver=3, op=12, d0=17,
                        d1=19, d2=23), 0),
    ("gpu3-ptx", spec23(ver=3, op=13, d0=17,
                        d1=19, d2=23,
                        bloque=128), 9),
    ("gpu3-ptx", spec23(ver=3, op=11, d0=17,
                        d1=19, d2=23), 9),
    ("gpu3-spirv", spec23(ver=3, op=13, d0=17,
                          d1=19, d2=23), 0),
    ("gpu3-spirv", spec23(ver=2, op=13, d0=17,
                          d1=19, d2=23), 9),
    ("gpu3-ptx", spec23(ver=3, op=12, d0=17,
                        d1=19, d2=23, a=1), 9),
]
for herramienta, datos, esperado in casos_gpu23:
    cent = {"kernel.ptx": b"CENTINELA",
            "kernel.spv": b"CENTINELA"}
    rc, salida, _, intactos, nuevos = corre(
        os.path.join(ECO, herramienta), datos, cent)
    anota("gpu-v2v3")
    exige(rc == esperado and not nuevos,
          (herramienta, rc, esperado, salida))
    if esperado == 9:
        exige(all(intactos.values()),
              (herramienta, intactos))
print(f"gpu v2/v3: {len(casos_gpu23)} bordes "
      "f32/matmul/tiling, rechazo intacto")

# Compuerta gpu-lanza: sin token o token ajeno,
# veto 7 y kernel.lanza intacto.
GPU_LANZA = os.path.join(ECO, "gpu-lanza")
CENT_LANZA = {"kernel.lanza": b"CENTINELA"}
for cent in (CENT_LANZA,
             dict(CENT_LANZA, **{
                 "gpu-aprueba.txt": b"12345"}),
             dict(CENT_LANZA, **{
                 "gpu-aprueba.txt":
                 b"18446744073709551616"}),
             dict(CENT_LANZA, **{
                 "gpu-aprueba.txt": b"basura\n"})):
    rc, salida, _, intactos, nuevos = corre(
        GPU_LANZA, spec1(), cent)
    anota("gpu-compuerta")
    exige(rc == 7 and intactos["kernel.lanza"]
          and not nuevos, (rc, salida, intactos))
print("gpu compuerta: sin token/token ajeno/"
      "overflow/basura veto 7 kernel.lanza intacto")

# =================================================
# Pin TLS, revocacion, firma, enlazador, DAG
# =================================================
def pin1(pin_hex, modulo_hex):
    return (b"VOID-PIN1\n" + pin_hex + b"\n"
            + modulo_hex + b"\n")


PIN_OK = b"ab" * 32
MOD_OK = b"f" * 511 + b"1"   # 2048 bits, impar
males_pin1 = [
    b"", b"VOID-PIN1\n", pin1(PIN_OK, MOD_OK)[:-1],
    pin1(PIN_OK, MOD_OK) + b"\n",
    b"VOID-PIN2\n" + PIN_OK + b"\n" + MOD_OK + b"\n",
    pin1(b"00" * 32, MOD_OK),          # pin cero
    pin1(PIN_OK, b"f" * 511 + b"0"),  # modulo par
    pin1(PIN_OK, b"0" * 511 + b"1"),  # modulo chico
    pin1(b"zz" * 32, MOD_OK),          # no hex
    pin1(PIN_OK.upper(), MOD_OK),      # mayusculas
    pin1(PIN_OK[:-2], MOD_OK),
    pin1(PIN_OK, MOD_OK[:-2]),
    pin1(PIN_OK, MOD_OK) .replace(b"\n", b"\r\n"),
]
for datos in males_pin1:
    rc, salida, _, intactos, nuevos = corre(
        os.path.join(ECO, "tls-cliente-rota"), None,
        {"tls-pin-rota.txt": datos,
         "void-externa.revoca": b""}, args=[])
    anota("pin1")
    exige(rc == 9
          and [int(x) for x in salida.split()]
          == [0, 2012]
          and intactos["tls-pin-rota.txt"]
          and not nuevos, (datos[:30], rc, salida))
print(f"pin1: {len(males_pin1)} archivos malos "
      "0 2012 sin conectar, pin intacto")


def pin2(pin_a, mod_a, pin_b, mod_b):
    return (b"VOID-PIN2\n" + pin_a + b"\n" + mod_a
            + b"\n" + pin_b + b"\n" + mod_b + b"\n")


PIN_B = b"cd" * 32
MOD_B = b"e" * 511 + b"3"
males_pin2 = [
    b"", pin2(PIN_OK, MOD_OK, PIN_B, MOD_B)[:-1],
    pin2(PIN_OK, MOD_OK, PIN_OK, MOD_OK),
    pin2(PIN_OK, MOD_OK, b"00" * 32, MOD_B),
    pin2(PIN_OK, MOD_OK, PIN_B, b"e" * 511 + b"2"),
    b"VOID-PIN1\n" + PIN_OK + b"\n" + MOD_OK + b"\n",
    pin2(PIN_OK, MOD_OK, PIN_B, MOD_B) + b"x",
]
for datos in males_pin2:
    rc, salida, _, intactos, nuevos = corre(
        os.path.join(ECO, "tls-cliente-doble"), None,
        {"tls-pin-doble.txt": datos,
         "void-externa.revoca": b""}, args=[])
    anota("pin2")
    exige(rc == 9
          and [int(x) for x in salida.split()]
          == [0, 2012]
          and intactos["tls-pin-doble.txt"]
          and not nuevos, (datos[:30], rc, salida))
print(f"pin2: {len(males_pin2)} archivos malos/"
      "duplicados 0 2012 sin conectar")

# Revocacion EXTERNA (id 80) y EXTERNA6 (id 90):
# lista ausente/malformada = -1003, id en lista
# = -1002, siempre sin conectar (el destino es
# un puerto local sin servidor y el primer
# numero impreso es el codigo con signo).
for binario, id_llave in (
        (os.path.join(EJ, "externa"), 80),
        (os.path.join(EJ, "externa6"), 90)):
    casos = [(None, -1003),
             (f"{id_llave}\n".encode(), -1002),
             (f"7 {id_llave} 99\n".encode(), -1002),
             (b"basura!\n", -1003),
             (b"4294967296\n", -1003),
             (b"-1\n", -1003),
             (b"1 " * 3000, -1003),
             (b"\x00\x01\x02", -1003)]
    for lista, codigo in casos:
        cent = {} if lista is None else {
            "void-externa.revoca": lista}
        rc, salida, _, _, _ = corre(
            binario, None, cent, args=[])
        anota("revocacion")
        vals = [int(x) for x in salida.split()]
        primero = vals[0] - (1 << 64) \
            if vals and vals[0] >= (1 << 63) \
            else (vals[0] if vals else None)
        exige(rc == 0 and primero == codigo,
              (binario, lista, rc, vals[:3]))
print("revocacion: EXTERNA/6 lista ausente/"
      "malformada -1003 e id revocado -1002, "
      "sin conectar")

# Recibo IAM firmado torcido y reto efimero
# malformado: veto/rechazo sin crear archivos.
rng = random.Random(120008)
for herramienta, codigos in (
        ("verifica-iam", (1,)),
        ("aprueba-efimero", (9,)),
        ("revoca-efimero", (9,)),
        ("enlaza", (9,)),
        ("verifica-dag", (9,))):
    for i in range(40):
        datos = bytes(rng.randrange(256)
                      for _ in range(
                          rng.choice((0, 6, 64, 512))))
        rc, salida, despues, _, nuevos = corre(
            os.path.join(ECO, herramienta), datos)
        anota("formatos-" + herramienta)
        exige(rc in codigos + ((3,) if not datos
                               else ())
              and despues == datos and not nuevos,
              (herramienta, i, rc, salida[:40]))
print("formatos: verifica-iam/aprueba-efimero/"
      "revoca-efimero/enlaza/verifica-dag, 200 "
      "basuras semilla 120008 rechazadas sin "
      "crear archivos")

# =================================================
# Regresion bench rapido (partes de v119)
# =================================================
r = subprocess.run(
    [sys.executable,
     os.path.join(BENCH, "corre_bench.py"),
     "--rapido", "--sin-escribir"],
    capture_output=True, text=True, timeout=900)
exige(r.returncode == 0, (r.stdout, r.stderr))
bench = json.loads(r.stdout)
esperado = {
    "fib": [75025], "primos": [664579],
    "iam": [1979259, 9898183943636],
    "json": [50000, 164990927, 2499973]}
for nombre, salida_esperada in esperado.items():
    t = bench["tareas"][nombre]
    exige(t["salida"] == salida_esperada,
          (nombre, t))
    print(f"bench {nombre}: salida "
          f"{salida_esperada} void "
          f"{t['void_proceso_ms']:.3f} ms, Python "
          f"{t['python_en_proceso_ms']:.3f} ms, "
          f"WASM {t['wasm_en_proceso_ms']:.3f} ms")

total = sum(CUENTA.values())
print(f"fuzz total: {total} casos hostiles/"
      "validos en "
      + ", ".join(f"{k}={v}" for k, v in
                  sorted(CUENTA.items())))
print(f"tiempo suite: {time.time() - INICIO:.1f} s")
print("VERIFICACION v120 OK")
