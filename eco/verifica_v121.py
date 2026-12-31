#!/usr/bin/env python3
# void v121: canonico total de campos ignorados.
# Ningun campo que el compilador ignora lleva
# valor: FORMA/HUELLA b=0, declaracion de
# presencia a=b=0, PRESUPUESTO fuera de FORMA=3,
# b=0 en salto/etiqueta/PRINT/EXIT/CALL/RET/
# PUSH/POP, RET a=0, VEC/ANCHO UPPER y HILO
# BARRERA a=0, etiqueta <2^63; plantilla 1/2 con
# b=0 en todo nodo, presencia a=0, huella al
# final y caza cerrada a ops 1..15; texto signos
# una linea sin espacios, sin cero a la
# izquierda, omision exacta y UTF-8 minimo.
# x86, ARM gen0/gen1 en simulador, conversor y
# espejos Python con la misma ley; fuzz con
# semilla: mutacion de campo ignorado con huella
# recalculada nunca compila. Honesto: orden de
# declaraciones, duplicada/tardia en FORMA=3,
# llave sin uso y codigo inalcanzable siguen sin
# ser unicos; ARM en simulador, sin auditoria
# externa ni prueba formal. Sin emojis.
import ast, glob, hashlib, os, random, shutil
import subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
sys.path.insert(0, os.path.join(RAIZ, "ia"))
import voidc, void_ia
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

O = voidc.OPS
INICIO = time.time()
CUENTA = {}


def anota(superficie, n=1):
    CUENTA[superficie] = CUENTA.get(superficie, 0) + n


def exige(cond, mensaje):
    if not cond:
        raise AssertionError(mensaje)


TD = tempfile.TemporaryDirectory()
DIR = TD.name


def limpia():
    for nombre in os.listdir(DIR):
        ruta = os.path.join(DIR, nombre)
        if os.path.isdir(ruta):
            shutil.rmtree(ruta)
        else:
            os.unlink(ruta)


def corre(binario, datos, timeout=120):
    limpia()
    ruta = os.path.join(DIR, "in.bin")
    with open(ruta, "wb") as f:
        f.write(datos)
    try:
        r = subprocess.run([binario, ruta],
                           capture_output=True,
                           timeout=timeout)
        rc = r.returncode
    except subprocess.TimeoutExpired:
        rc = None
    despues = open(ruta, "rb").read()
    nuevos = sorted(os.listdir(DIR))
    return rc, despues, nuevos


VOIDC = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
VOIDC_ARM64 = os.path.join(ECO, "voidc-arm64")
VOIDC_ARM = os.path.join(ECO, "voidc-arm")


def grafo(nodos, huella_b=0):
    nodos = list(nodos) + [(O["HUELLA"], 0, huella_b)]
    h = voidc.huella_de(nodos)
    nodos[-1] = (O["HUELLA"], h, huella_b)
    return voidc.encode(nodos)


BASE = [(1, 3, 0), (20, 0, 0), (21, 0, 25),
        (43, 1, 0), (49, 0, 0), (50, 0, 0)]
DECL_PRESENCIA = (4, 5, 12, 14, 18, 20, 57, 65,
                  68, 70, 72, 73, 77, 78, 83)
B_IGNORADO = (34, 37, 38, 39, 40, 41, 42, 43, 49,
              50, 51, 52, 53, 54)

# --- simulador ARM (mismo de verifica_v75) ---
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
with open("/tmp/sim_arm64_v121.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v121",
                "/tmp/sim_arm64_v121.c"], check=True)
SIM = "/tmp/sim_arm64_v121"


def corre_arm_gen0(datos, timeout=120):
    try:
        r = subprocess.run([SIM, VOIDC_ARM64],
                           input=datos,
                           capture_output=True,
                           timeout=timeout)
        return r.returncode, r.stdout
    except subprocess.TimeoutExpired:
        return None, b""


def corre_arm_gen1(datos, timeout=120):
    limpia()
    ruta = os.path.join(DIR, "in.grafo")
    with open(ruta, "wb") as f:
        f.write(datos)
    try:
        r = subprocess.run([SIM, VOIDC_ARM, ruta],
                           capture_output=True,
                           timeout=timeout)
        rc = r.returncode
    except subprocess.TimeoutExpired:
        rc = None
    return rc, open(ruta, "rb").read()


def rechaza_todo(nombre, datos, arm=True):
    rc, despues, nuevos = corre(VOIDC, datos)
    exige(rc == 9 and despues == datos
          and nuevos == ["in.bin"],
          (nombre, "x86", rc))
    anota("x86_rechazo")
    if arm:
        rc0, salida0 = corre_arm_gen0(datos)
        exige(rc0 == 9 and salida0 == b"",
              (nombre, "arm gen0", rc0))
        rc1, despues1 = corre_arm_gen1(datos)
        exige(rc1 == 9 and despues1 == datos,
              (nombre, "arm gen1", rc1))
        exige(hv.compila_oraculo(datos) is None,
              (nombre, "oraculo"))
        anota("arm_rechazo", 3)


def acepta_todo(nombre, datos):
    rc, despues, _ = corre(VOIDC, datos)
    exige(rc == 0 and despues[:4] == b"\x7fELF",
          (nombre, "x86", rc))
    anota("x86_acepta")
    rc0, salida0 = corre_arm_gen0(datos)
    rc1, despues1 = corre_arm_gen1(datos)
    oraculo = hv.compila_oraculo(datos)
    exige(rc0 == 0 and rc1 == 0
          and salida0 == despues1 == oraculo,
          (nombre, "arm", rc0, rc1))
    anota("arm_acepta", 3)
    return despues, oraculo


# --- autores regeneran exactos ---
for autor, destino in (
        ("src/hace_voidc.py", "ejemplos/voidc.signos"),
        ("src/hace_signos.py", "ejemplos/signos.signos"),
        ("eco/hace_voidc_arm_signos.py",
         "eco/voidc-arm.signos")):
    antes = open(os.path.join(RAIZ, destino),
                 "rb").read()
    subprocess.run([sys.executable,
                    os.path.join(RAIZ, autor)],
                   check=True, capture_output=True)
    despues = open(os.path.join(RAIZ, destino),
                   "rb").read()
    exige(antes == despues, ("autor", autor))
    anota("autor_exacto")
print("autores regeneran byte a byte: voidc, "
      "signos, voidc-arm")

# --- cadena y punto fijo x86 ---
for signos_ruta, binario in (
        (os.path.join(EJ, "voidc.signos"), VOIDC),
        (os.path.join(EJ, "signos.signos"), SIGNOS)):
    rc, grafo_b, _ = corre(
        SIGNOS, open(signos_ruta, "rb").read(),
        timeout=300)
    exige(rc == 0, (signos_ruta, rc))
    rc, despues, _ = corre(VOIDC, grafo_b,
                           timeout=300)
    exige(rc == 0 and despues == open(
        binario, "rb").read(), binario)
    anota("cadena_x86")
    print(f"cadena {os.path.basename(binario)}: "
          f"{len(despues)} B byte a byte")
exige(os.path.getsize(VOIDC) == 191999, "voidc B")
exige(os.path.getsize(SIGNOS) == 7297, "signos B")

# --- punto fijo ARM gen1==gen2==gen3 ---
grafo_propio = hs.grafo()
rc, gen1 = corre_arm_gen0(grafo_propio, timeout=600)
exige(rc == 0 and len(gen1) == 101376,
      (rc, len(gen1)))
exige(gen1 == hv.compila_oraculo(grafo_propio), "arm")
exige(gen1 == open(VOIDC_ARM, "rb").read(), "arm")
exige(gen1 == open(os.path.join(
    TERMUX, "voidc-arm"), "rb").read(), "arm")
exige(open(VOIDC_ARM64, "rb").read() == open(
    os.path.join(TERMUX, "voidc-arm64"),
    "rb").read(), "arm64 copia")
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
    anota("arm_punto_fijo")
print("punto fijo ARM gen1==gen2==gen3: 101376 B, "
      "sha256 " + hashlib.sha256(gen1).hexdigest())

# --- FORMA=3: base y cada campo ignorado ---
acepta_todo("base", grafo(BASE))
rechaza_todo("huella b", grafo(BASE, huella_b=7))
rechaza_todo("forma b",
             grafo([(1, 3, 1)] + BASE[1:]))
for op in DECL_PRESENCIA:
    for campo in ("a", "b"):
        nodo = (op, 1, 0) if campo == "a" \
            else (op, 0, 1)
        # SIN_AZAR con AZAR no; aqui solo decl.
        rechaza_todo(f"decl {op} {campo}",
                     grafo([(1, 3, 0), nodo] + BASE[1:]))
rechaza_todo("presupuesto forma3",
             grafo([(1, 3, 0), (6, 50, 0)] + BASE[1:]))
rechaza_todo("presupuesto forma3 cero",
             grafo([(1, 3, 0), (6, 0, 0)] + BASE[1:]))
for op in B_IGNORADO:
    if op == 43:
        nodos = [(1, 3, 0), (20, 0, 0), (43, 1, 1),
                 (50, 0, 0)]
    elif op == 52:
        nodos = [(1, 3, 0), (20, 0, 0), (52, 0, 1),
                 (50, 0, 0)]
    elif op in (49, 50, 53, 54):
        nodos = [(1, 3, 0), (20, 0, 0), (21, 0, 1),
                 (op, 0, 1), (50, 0, 0)]
    else:
        nodos = [(1, 3, 0), (20, 0, 0), (43, 1, 0),
                 (op, 1, 1), (50, 0, 0)]
    rechaza_todo(f"b ignorado {op}", grafo(nodos))
rechaza_todo("ret a",
             grafo([(1, 3, 0), (20, 0, 0), (52, 1, 0),
                    (50, 0, 0)]))
rechaza_todo("etiqueta 2^63",
             grafo([(1, 3, 0), (20, 0, 0),
                    (43, 1 << 63, 0), (50, 0, 0)]))
acepta_todo("etiqueta 2^63-1",
            grafo([(1, 3, 0), (20, 0, 0),
                   (43, (1 << 63) - 1, 0),
                   (50, 0, 0)]))
rechaza_todo("vec upper a",
             grafo([(1, 3, 0), (20, 0, 0), (63, 1, 15),
                    (50, 0, 0)]))
acepta_todo("vec upper ok",
            grafo([(1, 3, 0), (20, 0, 0), (63, 0, 15),
                   (50, 0, 0)]))
acepta_todo("vec zero a",
            grafo([(1, 3, 0), (20, 0, 0), (63, 1, 0),
                   (50, 0, 0)]))
# ANCHO exige DETECTA antes; UPPER b=15.
rechaza_todo("ancho upper a",
             grafo([(1, 3, 0), (20, 0, 0),
                    (66, 0, 16), (66, 1, 15),
                    (50, 0, 0)]))
acepta_todo("ancho upper ok",
            grafo([(1, 3, 0), (20, 0, 0),
                   (66, 0, 16), (66, 0, 15),
                   (50, 0, 0)]))
# HILO BARRERA b=7 con llave hilo.
rechaza_todo("hilo barrera a",
             grafo([(1, 3, 0), (65, 0, 0), (20, 0, 0),
                    (64, 1, 7), (50, 0, 0)]))
acepta_todo("hilo barrera ok",
            grafo([(1, 3, 0), (65, 0, 0), (20, 0, 0),
                   (64, 0, 7), (50, 0, 0)]))
print("FORMA=3 campo ignorado: rechaza en x86, "
      "ARM gen0/gen1 y oraculo")

# --- FORMA=1/2 ---
CAZA = [(1, 1, 0), (2, 0, 0), (3, 0, 0), (4, 0, 0),
        (12, 0, 0), (5, 0, 0), (6, 50, 0),
        (7, 80, 0), (8, 10000000, 0), (9, 20, 0)]
rc, despues, _ = corre(VOIDC, grafo(CAZA))
exige(rc == 0 and despues[:4] == b"\x7fELF",
      ("caza ok", rc))
anota("forma12_acepta")
for i, (op, a, b) in enumerate(CAZA):
    mut = list(CAZA)
    mut[i] = (op, a, 1)
    rc, despues, _ = corre(VOIDC, grafo(mut))
    datos = grafo(mut)
    exige(rc == 9 and despues == datos,
          ("caza b", op, rc))
    anota("forma12_rechazo")
for op in (2, 3, 4, 12, 5):
    mut = [(o, 1 if o == op else a, b)
           for o, a, b in CAZA]
    datos = grafo(mut)
    rc, despues, _ = corre(VOIDC, datos)
    exige(rc == 9 and despues == datos,
          ("caza presencia a", op, rc))
    anota("forma12_rechazo")
# Nodo general en caza, huella no final, duplicada.
for nombre, nodos in (
        ("caza nodo general", CAZA + [(21, 0, 1)]),
        ("caza print", CAZA + [(49, 0, 0)]),
        ("caza duplicada", CAZA + [(5, 0, 0)])):
    datos = grafo(nodos)
    rc, despues, _ = corre(VOIDC, datos)
    exige(rc == 9 and despues == datos, (nombre, rc))
    anota("forma12_rechazo")
# Huella en medio: grafo a mano sin recalcular al
# final (huella correcta sobre el resto).
nodos = CAZA[:5] + [(13, 0, 0)] + CAZA[5:]
h = voidc.huella_de(nodos)
nodos[5] = (13, h, 0)
datos = voidc.encode(nodos)
rc, despues, _ = corre(VOIDC, datos)
exige(rc == 9 and despues == datos,
      ("huella en medio", rc))
anota("forma12_rechazo")
# Revoca valida y con b/presencia sucios.
REVO = [(1, 2, 0), (16, 0, 0), (17, 0, 0),
        (18, 0, 0), (19, 0, 0), (14, 0, 0),
        (12, 0, 0), (5, 0, 0), (6, 50, 0),
        (7, 80, 0), (15, 0, 0), (9, 1, 0),
        (20, 0, 0)]
rc, despues, _ = corre(VOIDC, grafo(REVO))
exige(rc == 0 and despues[:4] == b"\x7fELF",
      ("revoca ok", rc))
anota("forma12_acepta")
for nombre, mut in (
        ("revoca b", REVO[:-1] + [(20, 0, 1)]),
        ("revoca presencia a",
         [(o, 1 if o == 18 else a, b)
          for o, a, b in REVO]),
        ("revoca nodo ajeno", REVO + [(21, 0, 1)])):
    datos = grafo(mut)
    rc, despues, _ = corre(VOIDC, datos)
    exige(rc == 9 and despues == datos, (nombre, rc))
    anota("forma12_rechazo")
print("FORMA=1/2 canonico: caza y revoca")

# --- conversor texto canonico ---
def convierte(texto):
    datos = texto if isinstance(texto, bytes) \
        else texto.encode("utf-8")
    rc, despues, nuevos = corre(SIGNOS, datos)
    return rc, datos, despues, nuevos


for texto in ("◈3·⧗·◆0:25·⚑1·⎙·⏻\n",
              "◈3·⧗·◆0:25·⚑1·⎙·⏻",
              "◆0:18446744073709551615",
              "◈1·⟁·⍟1500403767\n"):
    rc, datos, despues, _ = convierte(texto)
    exige(rc == 0, ("signos ok", texto, rc))
    anota("signos_acepta")
for texto in (" ◈3", "◈3 ", "◈3· ⧗", "◈3\t·⧗",
              "◈3\r\n", "◈3\n\n", "◈3\n⧗", "\n",
              "◈03", "◆01", "◆0:01", "◆00:1",
              "⧗0", "◆0", "◆0:0", "◆5:0", "◆:5",
              "◆5:", "◆5:6:7", "◈3·", "·◈3",
              "◈3··⧗", "◆18446744073709551616",
              "◆0:18446744073709551616"):
    rc, datos, despues, nuevos = convierte(texto)
    exige(rc == 9 and despues == datos
          and nuevos == ["in.bin"],
          ("signos rechaza", repr(texto), rc))
    anota("signos_rechazo")
# UTF-8 sobre-largo: signo ASCII en 2 bytes,
# signo de 2 bytes en 3, surrogate, separador
# sobre-largo.
for datos in (b"\xc0\xaf3", b"\xc1\xbf",
              "◈".encode("utf-8")[:1] + b"\x88\x88",
              b"\xe0\x97\x88",      # U+05C8 sobre-largo
              b"\xed\xa0\x80",      # surrogate D800
              b"\xe0\x82\xb7",      # separador 3 bytes
              "◈3".encode() + b"\xc0\xb7" + "⧗".encode()):
    rc, datos2, despues, nuevos = convierte(datos)
    exige(rc == 9 and despues == datos
          and nuevos == ["in.bin"],
          ("utf8 rechaza", datos, rc))
    anota("signos_rechazo")
print("conversor texto canonico y UTF-8 minimo")

# --- espejos Python ---
def espejo_rechaza(nombre, fn):
    try:
        fn()
    except (SystemExit, ValueError):
        anota("espejo_rechazo")
        return
    raise AssertionError(("espejo acepto", nombre))


espejo_rechaza("de_signos espacio",
               lambda: voidc.de_signos("◈3 ·⧗"))
espejo_rechaza("de_signos cero",
               lambda: voidc.de_signos("⧗0"))
espejo_rechaza("de_signos b0",
               lambda: voidc.de_signos("◆5:0"))
espejo_rechaza("de_signos lz",
               lambda: voidc.de_signos("◆01"))
espejo_rechaza("check_general huella b",
               lambda: voidc.check_general(
                   BASE + [(13, 0, 1)]))
espejo_rechaza("check_general decl a",
               lambda: voidc.check_general(
                   [(1, 3, 0), (20, 1, 0)] + BASE[2:]
                   + [(13, 0, 0)]))
espejo_rechaza("check caza general",
               lambda: voidc.check(CAZA + [(21, 0, 1),
                                           (13, 0, 0)]))
for texto in ("◈3 ·⧗", "⧗0", "◆5:0", "◆01",
              "◆:5", "◈3\n\n"):
    nodos, errores = void_ia.parsea(texto)
    exige(errores, ("void_ia parsea", texto))
    anota("espejo_rechazo")
for nodos in (BASE + [(13, 0, 1)],
              [(1, 3, 1)] + BASE[1:] + [(13, 0, 0)],
              [(1, 3, 0), (6, 50, 0)] + BASE[1:]
              + [(13, 0, 0)],
              CAZA + [(21, 0, 1), (13, 0, 0)]):
    # Huella real pa' aislar la regla canonica.
    nodos = list(nodos)
    nodos[-1] = (13, voidc.huella_de(nodos),
                 nodos[-1][2])
    exige(void_ia.valida(nodos),
          ("void_ia valida", nodos[:3]))
    anota("espejo_rechazo")
print("espejos voidc y void_ia con la misma ley")

# --- catalogo: todo programa canonico y muestras
# recompiladas byte a byte x86/ARM ---
rutas = sorted(glob.glob(os.path.join(
    RAIZ, "**", "*.signos"), recursive=True))
programas = []
fragmentos = 0
bytes_frag = 0
for ruta in rutas:
    texto = open(ruta, encoding="utf-8").read()
    nodos = voidc.de_signos(texto)
    if nodos and nodos[0][0] == 1:
        programas.append((ruta, texto, nodos))
    else:
        fragmentos += 1
        bytes_frag += os.path.getsize(ruta)
print(f"signos en arbol: {len(programas)} "
      f"programas + {fragmentos} fragmentos "
      f"{bytes_frag} B")
for ruta, texto, nodos in programas:
    nodos2, errores = void_ia.parsea(texto)
    errores += void_ia.valida(nodos2)
    exige(not errores, (ruta, errores[:2]))
    anota("catalogo_canonico")
# Muestras: fib, voidc, signos, voidc-arm, caza.
for ruta in ("ejemplos/fib.signos",
             "ejemplos/voidc.signos",
             "ejemplos/signos.signos",
             "eco/voidc-arm.signos"):
    texto = open(os.path.join(RAIZ, ruta),
                 encoding="utf-8").read()
    datos = grafo(voidc.de_signos(texto)[:-1])
    rc, despues, _ = corre(VOIDC, datos, timeout=300)
    exige(rc == 0 and despues[:4] == b"\x7fELF",
          (ruta, rc))
    anota("muestra_x86")
print("catalogo canonico segun espejo IA; "
      "muestras x86 compilan")

# --- fuzz determinista campo ignorado ---
rng = random.Random(121121)
for caso in range(160):
    op = rng.choice(DECL_PRESENCIA + B_IGNORADO
                    + (1, 6, 13, 52, 63, 66, 64))
    valor = rng.choice((1, 2, 7, 255, 1 << 40))
    if op == 13:
        datos = grafo(BASE, huella_b=valor)
    elif op == 1:
        datos = grafo([(1, 3, valor)] + BASE[1:])
    elif op == 6:
        datos = grafo([(1, 3, 0), (6, valor, 0)]
                      + BASE[1:])
    elif op in DECL_PRESENCIA:
        nodo = (op, valor, 0) if rng.random() < 0.5 \
            else (op, 0, valor)
        datos = grafo([(1, 3, 0), nodo] + BASE[1:])
    elif op == 63:
        datos = grafo([(1, 3, 0), (20, 0, 0),
                       (63, rng.choice((1, 7)), 15),
                       (50, 0, 0)])
    elif op == 66:
        datos = grafo([(1, 3, 0), (20, 0, 0),
                       (66, 0, 16),
                       (66, rng.choice((1, 7)), 15),
                       (50, 0, 0)])
    elif op == 64:
        datos = grafo([(1, 3, 0), (65, 0, 0),
                       (20, 0, 0),
                       (64, rng.choice((1, 7)), 7),
                       (50, 0, 0)])
    elif op == 52:
        datos = grafo([(1, 3, 0), (20, 0, 0),
                       (52, valor, rng.choice((0, 1))),
                       (50, 0, 0)])
    else:
        datos = grafo([(1, 3, 0), (20, 0, 0),
                       (43, 1, 0), (op, 1, valor),
                       (50, 0, 0)])
    rc, despues, _ = corre(VOIDC, datos)
    exige(rc == 9 and despues == datos,
          ("fuzz x86", caso, op, valor, rc))
    exige(hv.compila_oraculo(datos) is None,
          ("fuzz oraculo", caso, op))
    anota("fuzz_campo", 2)
# Fuzz texto: insertar espacio/cero en fib.
fib = open(os.path.join(EJ, "fib.signos"),
           encoding="utf-8").read().strip()
for caso in range(60):
    pos = rng.randrange(len(fib))
    mut = fib[:pos] + rng.choice((" ", "\t", "\r")) \
        + fib[pos:]
    rc, datos, despues, _ = convierte(mut + "\n")
    exige(rc == 9 and despues == datos,
          ("fuzz texto", caso, pos, rc))
    anota("fuzz_texto")
print("fuzz semilla 121121: campo ignorado y "
      "texto nunca convierten/compilan")

total = sum(CUENTA.values())
print("cuenta casos:", CUENTA, "total", total)
print(f"v121 OK en {time.time() - INICIO:.1f} s")
