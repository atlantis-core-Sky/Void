#!/usr/bin/env python3
# void v93: IAM CSV con nombres eco/iam-csv en
# signos sin op nuevo. CSV humano estricto de
# argv[1] con disco.leer (cabecera exacta,
# numeros canonicos, ids crecientes, nombre
# seguro 1..32 [A-Za-z0-9._-]), mismas reglas
# v92, propuestas (id, accion, motivo,
# fnv_nombre), veto exit 7 sin token humano
# exacto ligado a la propuesta con nombre
# (iam-csv-aprueba.txt en el cwd, archivo.leer)
# y ejecucion simulada con recibo FNV en
# iam-csv-recibo.bin (archivo.escribir) solo con
# token exacto. Casos exactos contra oraculo
# Python, bordes, errores de formato, x86 por
# cadena signos y ARM gen0/gen1 byte a byte
# contra oraculo con copia prueba-termux, punto
# fijo x86/ARM, rechazos sin llaves y regresion
# v92 completa. Sin emojis.
import ast, hashlib, os, random, statistics
import struct, subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_iam as hi
import hace_iam_csv as hc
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
       if e["nombre"] == "eco/iam-csv"]
assert ent and ent[0]["capacidades"] == \
    ("archivo.leer,archivo.escribir,disco.leer,"
     "humano.aprueba,memoria-indexada"), ent
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

signos = open(os.path.join(ECO, "iam-csv.signos"),
              encoding="utf-8").read()
assert signos == hc.construye().signos() + "\n"
nodos = voidc.de_signos(signos)
voidc.check_general(nodos)
ops = {op for op, a, b in nodos}
for presente in ("READFILE", "ARCHIVO",
                 "LLAVE_DISCO_LEER",
                 "LLAVE_ARCHIVO_LEER",
                 "LLAVE_ARCHIVO_ESCRIBIR",
                 "HUMANO_APRUEBA", "SIN_RED_ENVIAR",
                 "SIN_AZAR", "REGISTRO", "ARENA"):
    assert O[presente] in ops, presente
for ausente in ("WRITEFILE", "LLAVE_DISCO_ESCRIBIR",
                "RED", "LLAVE_RED", "EXTERNA",
                "EXTERNA6", "AZAR", "LLAVE_AZAR",
                "HILO", "LLAVE_HILO", "TIEMPO"):
    assert O[ausente] not in ops, ausente
grafo = voidc.encode(nodos)
print(f"eco/iam-csv: {len(nodos)} nodos, "
      f"{len(signos.encode())} B signos, grafo "
      f"{len(grafo)} B, llaves disco.leer + "
      f"archivo.leer/escribir + humano.aprueba, "
      f"sin red/azar/hilos/disco.escribir")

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
with open("/tmp/sim_arm64_v93.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v93",
                "/tmp/sim_arm64_v93.c"], check=True)
SIM = "/tmp/sim_arm64_v93"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v93-{nombre}.grafo"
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


elf_fijo = compila_auto(
    open(os.path.join(EJ, "voidc.signos"),
         encoding="utf-8").read(), "/tmp/void-v93-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
cadena = "/tmp/void-v93-cadena"
with open(cadena, "w", encoding="utf-8") as f:
    f.write(signos)
for herramienta in ("signos", "voidc-auto"):
    r = subprocess.run(
        [os.path.join(EJ, herramienta), cadena],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, (herramienta, r.stdout)
elf_x86 = open(cadena, "rb").read()
os.chmod(cadena, 0o755)
with open(os.path.join(ECO, "iam-csv"), "wb") as f:
    f.write(elf_x86)
os.chmod(os.path.join(ECO, "iam-csv"), 0o755)
assert struct.unpack_from("<H", elf_x86, 18)[0] == 62
print(f"eco/iam-csv x86: ELF {len(elf_x86)} B, "
      f"sha256 {hashlib.sha256(elf_x86).hexdigest()}, "
      f"cadena signos->grafo->voidc-auto ok")

datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v93-gen1-arm64"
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
GEN2 = "/tmp/void-v93-gen2-arm64"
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


elf_arm = compila_arm(grafo, "iam-csv-arm64")
for destino in (os.path.join(ECO, "iam-csv-arm64"),
                os.path.join(TERMUX, "iam-csv-arm64")):
    with open(destino, "wb") as f:
        f.write(elf_arm)
    os.chmod(destino, 0o755)
print(f"eco/iam-csv-arm64: ELF {len(elf_arm)} B "
      f"e_machine=183, sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, gen0 == "
      f"gen1 == oraculo byte a byte, copia "
      f"prueba-termux identica")
print(f"comparacion ELF mismo grafo: ARM "
      f"{len(elf_arm)} B contra x86 {len(elf_x86)} B "
      f"({len(elf_arm) / len(elf_x86):.2f}x)")

X86 = os.path.join(ECO, "iam-csv")
ARM = os.path.join(ECO, "iam-csv-arm64")


def corre(datos, aprueba=None, recibo_previo=None,
          arm=False, ruta=None, timeout=120):
    with tempfile.TemporaryDirectory() as td:
        if datos is not None:
            with open(os.path.join(td, "usuarios.csv"),
                      "wb") as f:
                f.write(datos)
        if aprueba is not None:
            with open(os.path.join(
                    td, "iam-csv-aprueba.txt"), "wb") as f:
                f.write(aprueba)
        if recibo_previo is not None:
            with open(os.path.join(
                    td, "iam-csv-recibo.bin"), "wb") as f:
                f.write(recibo_previo)
        cmd = ([SIM, ruta or ARM, "usuarios.csv"] if arm
               else [ruta or X86, "usuarios.csv"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=td,
                           timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        recibo = None
        ruta_rec = os.path.join(td, "iam-csv-recibo.bin")
        if os.path.exists(ruta_rec):
            recibo = open(ruta_rec, "rb").read()
    salida = [int(x) for x in r.stdout.split()]
    return r.returncode, salida, recibo, ms


def fnv(datos):
    h = 14695981039346656037
    for byte in datos:
        h = ((h ^ byte) * 1099511628211) % U64
    return h


def caso(registros, arm=False, ruta=None,
         salto="\n", final=True):
    datos = hc.empaqueta_csv(registros, salto, final)
    token = hc.analiza(registros)["token"]
    codigo, salida, recibo, _ = corre(
        datos, arm=arm, ruta=ruta)
    assert codigo == 7, (codigo, salida)
    assert salida == hc.salida_esperada(registros,
                                        False), salida
    assert recibo is None, recibo
    codigo, salida, recibo, _ = corre(
        datos, aprueba=f"{token}\n".encode(),
        arm=arm, ruta=ruta)
    assert codigo == 0, (codigo, salida)
    assert salida == hc.salida_esperada(registros,
                                        True), salida
    esperado = hc.recibo_de(registros)
    assert recibo == esperado, (len(recibo or b""),
                                len(esperado))
    assert fnv(recibo[:-8]) == struct.unpack(
        "<Q", recibo[-8:])[0]
    return token


# Caso a mano: los 7 motivos y un usuario sano.
mano = [(1, "ana", 10, 1, 1, 0, 1),
        (2, "beto.admin", 90, 1, 3, 120, 2),
        (3, "cora-ops", 85, 1, 1, 95, 0),
        (4, "dario_9", 20, 1, 2, 200, 0),
        (5, "elena", 95, 1, 4, 0, 1),
        (6, "fabio", 88, 1, 2, 3, 7),
        (7, "gala", 10, 0, 1, 30, 3),
        (8, "hugo", 10, 0, 3, 30, 0),
        (9, "ines", 79, 1, 4, 89, 4)]
props = hc.analiza(mano)["propuestas"]
assert [(x[0], x[1], x[2]) for x in props] == [
    (2, 3, 1), (3, 3, 2), (4, 3, 5), (5, 2, 3),
    (6, 1, 4), (7, 1, 6), (8, 2, 7)]
assert all(x[3] == fnv(mano[x[0] - 1][1].encode())
           for x in props)
# Mismas reglas que v92 sobre los mismos numeros,
# pero el token CSV no es el token binario.
numericos = [(r[0], r[2], r[3], r[4], r[5], r[6])
             for r in mano]
assert hi.analiza(numericos)["propuestas"] == \
    [(x[0], x[1], x[2]) for x in props]
assert hi.analiza(numericos)["token"] != \
    hc.analiza(mano)["token"]
token_mano = caso(mano)
caso(mano, salto="\r\n")
caso(mano, final=False)
print(f"caso a mano x86: 7 propuestas motivos 1-7 "
      f"con fnv_nombre, veto 7 sin token sin "
      f"recibo, token {token_mano} ejecuta "
      f"simulado y recibo {len(hc.recibo_de(mano))} "
      f"B exacto con FNV; CRLF y sin salto final "
      f"identicos; triples = v92, token distinto")

bordes = [(1, "u1", 100, 1, 3, 89, 0),
          (2, "u2", 100, 1, 3, 90, 0),
          (3, "u3", 79, 1, 1, 90, 0),
          (4, "u4", 80, 1, 1, 90, 0),
          (5, "u5", 10, 1, 1, 179, 0),
          (6, "u6", 10, 1, 1, 180, 0),
          (7, "u7", 80, 1, 3, 0, 0),
          (8, "u8", 80, 1, 4, 0, 0),
          (9, "u9", 80, 1, 1, 0, 4),
          (10, "u10", 80, 1, 1, 0, 5),
          (11, "u11", 0, 0, 2, 0, 0),
          (12, "u12", 0, 0, 3, 0, 0),
          (13, "a" * 32, 0, 0, 4, 0, 1),
          (18446744073709551615, "max.id", 0, 1, 0,
           0, 0)]
assert [(x[0], x[1], x[2])
        for x in hc.analiza(bordes)["propuestas"]] == [
    (2, 3, 1), (4, 3, 2), (6, 3, 5), (8, 2, 3),
    (10, 1, 4), (12, 2, 7), (13, 1, 6)]
caso(bordes)
caso([])
caso([], final=False)
caso([], salto="\r\n")
caso([(1, "ana", 0, 1, 0, 0, 0),
      (2, "beto", 50, 1, 2, 10, 2)])
print("bordes x86: dias 89/90 y 179/180, riesgo "
      "79/80, privilegio 3/4, sesiones 4/5, nombre "
      "32 e id u64 maximo exactos; solo cabecera "
      "(LF/CRLF/sin salto) y sin propuestas ok")

azar = random.Random(93)
regs = [(i + 1,
         f"user-{i}" if i % 3 else f"u{i}.x_y",
         azar.randrange(101), azar.randrange(2),
         azar.randrange(5), azar.randrange(400),
         azar.randrange(9)) for i in range(1000)]
caso(regs)
print(f"aleatorio semilla 93 x86: 1000 usuarios, "
      f"{len(hc.analiza(regs)['propuestas'])} "
      f"propuestas exactas contra oraculo, recibo "
      f"byte a byte")

datos_mano = hc.empaqueta_csv(mano)
previo = b"recibo-viejo-no-tocar"
for nombre, aprueba in (
        ("basura", b"si dale\n"),
        ("token+1", f"{token_mano + 1}\n".encode()),
        ("token-v92", f"{hi.analiza(numericos)['token']}\n"
         .encode()),
        ("con-espacio", f" {token_mano}\n".encode()),
        ("vacio", b""),
        ("largo", b"9" * 100),
        ("doble-linea",
         f"{token_mano}\n{token_mano}\n".encode())):
    codigo, salida, recibo, _ = corre(
        datos_mano, aprueba=aprueba,
        recibo_previo=previo)
    assert codigo == 7, (nombre, codigo, salida)
    assert salida == hc.salida_esperada(mano, False)
    assert recibo == previo, nombre
for nombre, aprueba in (
        ("sin-newline", str(token_mano).encode()),
        ("crlf", f"{token_mano}\r\n".encode())):
    codigo, salida, recibo, _ = corre(
        datos_mano, aprueba=aprueba,
        recibo_previo=previo)
    assert codigo == 0, (nombre, codigo, salida)
    assert recibo == hc.recibo_de(mano), nombre
print("token x86: basura/+1/token-v92/espacio/"
      "vacio/largo/doble linea vetan sin tocar "
      "recibo previo; sin newline y CRLF aprueban")

# Token ligado: cambiar un nombre o un numero
# invalida la aprobacion anterior.
for nombre, cambiado in (
        ("nombre", mano[:1] +
         [(2, "beto.root", 90, 1, 3, 120, 2)] +
         mano[2:]),
        ("numero", mano[:-1] +
         [(9, "ines", 80, 1, 4, 89, 5)])):
    assert hc.analiza(cambiado)["token"] != token_mano
    codigo, salida, recibo, _ = corre(
        hc.empaqueta_csv(cambiado),
        aprueba=f"{token_mano}\n".encode(),
        recibo_previo=previo)
    assert codigo == 7 and recibo == previo, nombre
    assert salida == hc.salida_esperada(cambiado,
                                        False)
print("token ligado a la propuesta con nombre: "
      "un nombre o un numero cambiado invalida la "
      "aprobacion anterior, veto y recibo intacto")

# Errores de formato: 0 <codigo> exit 9, sin recibo.
H = hc.CABECERA
def fila(s):
    return H + b"\n" + s


errores = {
    "cabecera-mala": (b"id,nombre,riesgo\n", 4001),
    "cabecera-corta": (b"id,nom", 4001),
    "bom": (b"\xef\xbb\xbf" + datos_mano, 4001),
    "cabecera-basura": (H + b"x\n", 4001),
    "cabecera-cr": (H + b"\r1,ana,1,1,1,0,0\n",
                    4001),
    "espacio-nombre": (fila(b"1, ana,1,1,1,0,0\n"),
                       4003),
    "espacio-numero": (fila(b"1,ana, 1,1,1,0,0\n"),
                       4003),
    "comillas": (fila(b'1,"ana",1,1,1,0,0\n'), 4003),
    "formula": (fila(b"1,=ana,1,1,1,0,0\n"), 4003),
    "nombre-vacio": (fila(b"1,,1,1,1,0,0\n"), 4003),
    "nombre-largo": (fila(b"1," + b"a" * 33 +
                          b",1,1,1,0,0\n"), 4003),
    "nombre-guion": (fila(b"1,-ana,1,1,1,0,0\n"),
                     4003),
    "nombre-punto-fin": (fila(b"1,ana.,1,1,1,0,0\n"),
                         4003),
    "nombre-doble-punto": (fila(b"1,a..b,1,1,1,0,0\n"),
                           4003),
    "nombre-utf8": (fila(b"1,an\xc3\xa1,1,1,1,0,0\n"),
                    4003),
    "tab": (fila(b"1,ana\t,1,1,1,0,0\n"), 4003),
    "cero-izquierda-id": (fila(b"01,ana,1,1,1,0,0\n"),
                          4003),
    "cero-izquierda-riesgo": (
        fila(b"1,ana,01,1,1,0,0\n"), 4003),
    "signo": (fila(b"1,ana,-1,1,1,0,0\n"), 4003),
    "decimal": (fila(b"1,ana,1.5,1,1,0,0\n"), 4003),
    "campo-vacio": (fila(b"1,ana,,1,1,0,0\n"), 4003),
    "riesgo-101": (fila(b"1,ana,101,1,1,0,0\n"),
                   4003),
    "riesgo-1000": (fila(b"1,ana,1000,1,1,0,0\n"),
                    4003),
    "activo-2": (fila(b"1,ana,1,2,1,0,0\n"), 4003),
    "priv-5": (fila(b"1,ana,1,1,5,0,0\n"), 4003),
    "dias-grande": (fila(b"1,ana,1,1,1,36501,0\n"),
                    4003),
    "sesiones-grande": (fila(b"1,ana,1,1,1,0,10001\n"),
                        4003),
    "id-cero": (fila(b"0,ana,1,1,1,0,0\n"), 4003),
    "id-duplicado": (fila(
        b"1,ana,1,1,1,0,0\n1,beto,1,1,1,0,0\n"),
        4003),
    "id-desorden": (fila(
        b"5,ana,1,1,1,0,0\n4,beto,1,1,1,0,0\n"),
        4003),
    "id-overflow": (fila(
        b"18446744073709551616,ana,1,1,1,0,0\n"),
        4003),
    "campo-extra": (fila(b"1,ana,1,1,1,0,0,9\n"),
                    4003),
    "campo-falta": (fila(b"1,ana,1,1,1,0\n"), 4003),
    "linea-blanco": (H + b"\n\n1,ana,1,1,1,0,0\n",
                     4003),
    "doble-salto-final": (datos_mano + b"\n", 4003),
    "cr-suelto": (fila(
        b"1,ana,1,1,1,0,0\r2,beto,1,1,1,0,0\n"),
        4003),
    "truncado": (datos_mano[:-3], 4003),
}
for nombre, (datos, esperado) in errores.items():
    codigo, salida, recibo, _ = corre(
        datos, recibo_previo=previo)
    assert codigo == 9 and salida == [0, esperado], \
        (nombre, codigo, salida)
    assert recibo == previo, nombre
# n y tamano: 4002 sin tocar recibo previo.
muchos = [(i + 1, f"u{i}", 1, 1, 1, 0, 0)
          for i in range(hc.N_MAX + 1)]
codigo, salida, recibo, _ = corre(
    hc.empaqueta_csv(muchos), recibo_previo=previo)
assert codigo == 9 and salida == [0, 4002]
assert recibo == previo
codigo, salida, recibo, _ = corre(
    H + b"\n" + b"9" * (hc.TAM_MAX + 1),
    recibo_previo=previo)
assert codigo == 9 and salida == [0, 4002]
assert recibo == previo
codigo, salida, recibo, _ = corre(None)
assert codigo == 3 and salida == [] and recibo is None
codigo, salida, recibo, _ = corre(b"")
assert codigo == 3 and salida == [] and recibo is None
print(f"errores x86: {len(errores)} casos 4001/4003 "
      f"exit 9 sin tocar recibo, n=100001 y "
      f"tamano maximo 4002, ausente/vacio exit 3 "
      f"de la plantilla READFILE")

caso(mano, arm=True)
caso(mano, arm=True,
     ruta=os.path.join(TERMUX, "iam-csv-arm64"))
codigo, salida, recibo, _ = corre(
    datos_mano, aprueba=b"basura\n", arm=True,
    recibo_previo=previo)
assert codigo == 7 and recibo == previo
print("ARM simulado: caso a mano veto/aprobado "
      "exacto con recibo, copia prueba-termux "
      "igual, token basura veta sin tocar recibo")


def grafo_llaves(llaves):
    return voidc.encode(voidc.de_signos(
        hc.construye(llaves=llaves).signos()))


sin = lambda *fuera: [d for d in hi.LLAVES
                      if d not in fuera]
casos_malos = {
    "sin-disco-leer": grafo_llaves(
        sin("LLAVE_DISCO_LEER")),
    "sin-archivo-leer": grafo_llaves(
        sin("LLAVE_ARCHIVO_LEER")),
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
    ruta = "/tmp/void-v93-rechazo"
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
print(f"rechazos IAM-CSV x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos (sin disco.leer/"
      f"archivo.leer/archivo.escribir, sin llaves, "
      f"SIN_DISCO, huella), exit 9, intacto")
assert hv.compila_oraculo(grafo_llaves(
    sin("HUMANO_APRUEBA"))) is not None
print("honesto: humano.aprueba es nodo declaracion "
      "(sin el compila); la compuerta real es el "
      "token exacto en corrida")

# Bench honesto: 100000 usuarios CSV, 10 propuestas.
grandes = [(i + 1, f"user{i}", 10, 1, 1, 0, 1)
           for i in range(hc.N_MAX)]
for k in range(10):
    grandes[k * 10000] = (k * 10000 + 1,
                          f"admin{k}", 95, 1, 4, 200, 9)
datos_grandes = hc.empaqueta_csv(grandes)
token_grande = hc.analiza(grandes)["token"]
tiempos_veto, tiempos_ok = [], []
for _ in range(15):
    codigo, salida, recibo, ms = corre(datos_grandes)
    assert codigo == 7 and recibo is None
    assert salida == hc.salida_esperada(grandes, False)
    tiempos_veto.append(ms)
for _ in range(15):
    codigo, salida, recibo, ms = corre(
        datos_grandes,
        aprueba=f"{token_grande}\n".encode())
    assert codigo == 0
    assert recibo == hc.recibo_de(grandes)
    tiempos_ok.append(ms)
tiempos_py = []
for _ in range(15):
    t0 = time.perf_counter()
    regs_py = []
    for linea in datos_grandes.decode(
            ).splitlines()[1:]:
        c = linea.split(",")
        regs_py.append((int(c[0]), c[1], int(c[2]),
                        int(c[3]), int(c[4]),
                        int(c[5]), int(c[6])))
    a_py = hc.analiza(regs_py)
    assert a_py["token"] == token_grande
    tiempos_py.append((time.perf_counter() - t0) * 1000)
codigo, salida, recibo, ms_arm = corre(
    datos_grandes, arm=True, timeout=600)
assert codigo == 7
assert salida == hc.salida_esperada(grandes, False)
print(f"bench 100000 usuarios CSV "
      f"({len(datos_grandes)} B)/10 propuestas: "
      f"void x86 veto proceso entero mediana "
      f"{statistics.median(tiempos_veto):.2f} ms, "
      f"aprobado con recibo mediana "
      f"{statistics.median(tiempos_ok):.2f} ms, "
      f"Python en proceso (parseo+analiza, sin "
      f"spawn) mediana "
      f"{statistics.median(tiempos_py):.2f} ms, ARM "
      f"simulado veto {ms_arm:.1f} ms (simulador, "
      f"no Termux nativo)")

r = subprocess.run(
    [sys.executable, os.path.join(ECO,
                                  "verifica_v92.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v92 completa verde "
      "(encadena v91..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v93 OK")
