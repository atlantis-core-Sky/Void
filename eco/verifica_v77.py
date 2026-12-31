#!/usr/bin/env python3
# Verifica void v77 autocompilado ARM ampliado:
# eco/voidc-arm.signos (compilador EN void que
# corre en ARM64) suma indexadas 58..62, RED=67
# con LLAVE_RED (solo 127.0.0.1 en plantilla,
# epoll incluido) y ARCHIVO=71 con llaves leer/
# escribir separadas y ruta confinada al cwd, al
# subconjunto escalar v76. gen0=voidc-arm64 v75
# compila el grafo propio a gen1 byte a byte
# contra el oraculo de hace_voidc_arm; gen1 se
# compila a si mismo gen2 == gen1 y gen3 igual.
# gen1 compila programas reales indexados/
# ARCHIVO/RED byte a byte contra el oraculo y lo
# emitido corre exacto en el simulador AArch64
# de verifica_v75. Rechazos exit 9 sin stdout y
# archivo intacto. Bench honesto y regresion
# verifica_v76 completa (encadena v75..v57..).
# Sin emojis.
import ast, hashlib, os, statistics, subprocess, sys
import tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_arm, hace_eco
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113, len(entradas)
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")

datos0 = hv.construye()
assert len(datos0) == 43564 and hv.MAXN == 131072
assert datos0 == hace_arm.elf_general(hv.registros())
copia = open(os.path.join(
    RAIZ, "prueba-termux", "voidc-arm64"), "rb").read()
assert copia == datos0
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")
print(f"gen0 eco/voidc-arm64: {len(datos0)} B, "
      f"MAXN {hv.MAXN}, sha256 "
      f"{hashlib.sha256(datos0).hexdigest()[:16]}")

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
with open("/tmp/sim_arm64_v77.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v77",
                "/tmp/sim_arm64_v77.c"], check=True)
SIM = "/tmp/sim_arm64_v77"


def grafo_de(nodos):
    return voidc.encode(voidc.con_huella(
        [(O["FORMA"], 3, 0)] + nodos))


def N(op, a=0, b=0):
    return (O[op], a, b)


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v77-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def corre_emitido(elf, nombre, archivo="-", cwd=None):
    ruta = f"/tmp/void-v77-{nombre}-arm64"
    with open(ruta, "wb") as f:
        f.write(elf)
    return subprocess.run([SIM, ruta, archivo],
                          capture_output=True, timeout=600,
                          cwd=cwd)


prog = hs.construye()
ops_propias = {op for op, a, b in prog.nodes}
assert ops_propias <= set(hs.DECL) | {O["FORMA"]} | \
    set(range(21, 57)), ops_propias
signos_disco = open(os.path.join(ECO, "voidc-arm.signos"),
                    encoding="utf-8").read()
assert signos_disco == prog.signos() + "\n"
grafo_propio = hs.grafo()
assert voidc.encode(voidc.de_signos(signos_disco)) \
    == grafo_propio
print(f"voidc-arm.signos: {len(prog.nodes) + 1} nodos "
      f"con huella, {len(signos_disco.encode())} B "
      f"signos, grafo {len(grafo_propio)} B, "
      f"{len(prog.labels)} etiquetas")

r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v77-gen1-arm64"
with open(GEN1, "wb") as f:
    f.write(gen1)
for destino in (os.path.join(ECO, "voidc-arm"),
                os.path.join(RAIZ, "prueba-termux",
                             "voidc-arm")):
    with open(destino, "wb") as f:
        f.write(gen1)
    os.chmod(destino, 0o755)
sha1 = hashlib.sha256(gen1).hexdigest()
print(f"gen1: {len(gen1)} B, sha256 {sha1}")
r, gen2 = compila_con(GEN1, grafo_propio, "self")
assert r.returncode == 0 and r.stdout == b"", \
    (r.returncode, r.stdout, r.stderr)
assert gen2 == gen1, "gen2 != gen1"
GEN2 = "/tmp/void-v77-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
r, gen3 = compila_con(GEN2, grafo_propio, "self3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM: gen2 == gen1 == gen3, "
      f"{len(gen2)} B, sha256 "
      f"{hashlib.sha256(gen2).hexdigest()}")


def caso(nombre, grafo, esperado=None, cwd=None):
    r, elf = compila_con(GEN1, grafo, nombre)
    assert r.returncode == 0 and r.stdout == b"", \
        (nombre, r.returncode, r.stderr)
    assert elf == hv.compila_oraculo(grafo), nombre
    if esperado is not None:
        r = corre_emitido(elf, nombre, cwd=cwd)
        assert r.returncode == 0, (nombre, r.stderr)
        assert r.stdout == esperado, (nombre, r.stdout)
        print(f"{nombre}: gen1 compila ELF {len(elf)} B "
              f"== oraculo, corre {esperado.split()}")
    else:
        print(f"{nombre}: gen1 compila ELF {len(elf)} B "
              f"== oraculo")
    return elf


# Indexadas sinteticas: escalas, disp negativo,
# ADD64X y byte indexado, salida exacta.
idx = [
    N("REGISTRO"), N("ARENA"),
    N("CONST", 1, 4096), N("ALLOC", 0, 1),
    N("CONST", 2, 3), N("CONST", 3, 12345),
    (O["STORE64X"], 3, voidc.pack_x(0, 2, 8, 16)),
    N("CONST", 3, 0),
    (O["LOAD64X"], 4, voidc.pack_x(0, 2, 8, 16)),
    N("PRINT", 4), N("CONST", 3, 7),
    (O["ADD64X"], 3, voidc.pack_x(0, 2, 8, 16)),
    (O["LOAD64X"], 4, voidc.pack_x(0, 2, 8, 16)),
    N("PRINT", 4), N("CONST", 3, 200),
    (O["STORE8X"], 3, voidc.pack_x(0, 2, 1, -2)),
    (O["LOAD8X"], 4, voidc.pack_x(0, 2, 1, -2)),
    N("PRINT", 4), N("CONST", 7, 0), N("EXIT", 7)]
caso("indexadas", grafo_de(idx), b"12345\n12352\n200\n")

# Programas reales del ecosistema: gen1 compila
# byte a byte contra el oraculo. bordes-x y
# suma-x ademas corren exactos en el simulador.
for nombre, esperado in (
        ("bordes-x",
         b"1000\n1017\n1034\n1051\n1068\n1085\n231\n"
         b"123456789\n777\n800\n"),
        ("suma-x", b"100000050000000\n"),
        ("ordena", None), ("hash", None),
        ("matriz", None), ("bordes-archivo", None),
        ("archivo-copia", None), ("bordes-red", None),
        ("bordes-epoll", None), ("red-epoll", None),
        ("red-evento", None), ("red-servidor", None),
        ("fib", b"75025\n")):
    nodos = voidc.de_signos(open(
        os.path.join(EJ, nombre + ".signos"),
        encoding="utf-8").read())
    caso(nombre, voidc.encode(nodos), esperado)

# ARCHIVO sintetico ejecutable: escribe "void77"
# en ruta confinada, tamano neutro, lee de vuelta
# y suma bytes. Ruta y datos en arena con
# indexadas; llaves leer+escribir separadas.
arch = [N("REGISTRO"), N("ARENA"),
        N("LLAVE_ARCHIVO_LEER"),
        N("LLAVE_ARCHIVO_ESCRIBIR"),
        N("CONST", 1, 4096), N("ALLOC", 0, 1),
        N("CONST", 2, 0)]
for i, byte in enumerate(b"v77.txt\x00"):
    arch += [N("CONST", 3, byte),
             (O["STORE8X"], 3, voidc.pack_x(0, 2, 1, i))]
for i, byte in enumerate(b"void77"):
    arch += [N("CONST", 3, byte),
             (O["STORE8X"], 3,
              voidc.pack_x(0, 2, 1, 64 + i))]
arch += [
    N("MOV", 4, 0), N("CONST", 7, 64), N("ADD", 4, 7),
    N("CONST", 5, 6),
    # fd = abre-escribir(ruta r0)
    N("ARCHIVO", 1, voidc.pack_archivo_reg(
        "ABRE_ESCRIBIR", 0)),
    # n = escribe(fd r1, buf r4, largo r5)
    N("ARCHIVO", 6, voidc.pack_archivo_io(
        "ESCRIBE", 1, 4, 5)),
    N("PRINT", 6),
    N("ARCHIVO", 6, voidc.pack_archivo_reg(
        "SINCRONIZA", 1)),
    N("PRINT", 6),
    N("ARCHIVO", 6, voidc.pack_archivo_reg(
        "TAMANO", 1)),
    N("PRINT", 6),
    N("ARCHIVO", 6, voidc.pack_archivo_reg(
        "CIERRA", 1)),
    N("PRINT", 6),
    N("ARCHIVO", 1, voidc.pack_archivo_reg(
        "ABRE_LEER", 0)),
    N("MOV", 4, 0), N("CONST", 7, 128), N("ADD", 4, 7),
    N("CONST", 5, 16),
    N("ARCHIVO", 6, voidc.pack_archivo_io(
        "LEE", 1, 4, 5)),
    N("PRINT", 6),
    N("CONST", 2, 0), N("CONST", 3, 0),
    N("LABEL", 1), N("CONST", 7, 6), N("CMP", 2, 7),
    N("JAE", 2),
    (O["LOAD8X"], 6, voidc.pack_x(4, 2, 1, 0)),
    N("ADD", 3, 6), N("CONST", 7, 1), N("ADD", 2, 7),
    N("JMP", 1),
    N("LABEL", 2), N("PRINT", 3),
    N("ARCHIVO", 6, voidc.pack_archivo_reg(
        "CIERRA", 1)),
    N("PRINT", 6),
    N("CONST", 7, 0), N("EXIT", 7)]
with tempfile.TemporaryDirectory() as td:
    caso("archivo-sintetico", grafo_de(arch),
         b"6\n0\n6\n0\n6\n" +
         str(sum(b"void77")).encode() + b"\n0\n",
         cwd=td)
    assert open(os.path.join(td, "v77.txt"),
                "rb").read() == b"void77"

# RED sintetica ejecutable: escucha puerto 0,
# puerto efimero, conecta, acepta, escribe 4 B,
# lee de vuelta, epoll crea/agrega/espera0 y
# cierra. Solo 127.0.0.1 en la plantilla.
red = [N("REGISTRO"), N("ARENA"), N("LLAVE_RED"),
       N("CONST", 1, 4096), N("ALLOC", 0, 1),
       N("CONST", 2, 0),
       N("RED", 1, voidc.pack_red_reg("ESCUCHA", 2)),
       N("RED", 2, voidc.pack_red_reg("PUERTO", 1)),
       N("RED", 3, voidc.pack_red_reg("CONECTA", 2)),
       N("RED", 4, voidc.pack_red_reg("ACEPTA", 1)),
       N("CONST", 2, 0),
       N("CONST", 5, 0x34333231),
       (O["STORE64X"], 5, voidc.pack_x(0, 2, 1, 0)),
       N("CONST", 5, 4),
       N("RED", 6, voidc.pack_red_io(
           "ESCRIBE", 3, 0, 5)),
       N("PRINT", 6),
       N("MOV", 5, 0), N("CONST", 7, 64), N("ADD", 5, 7),
       N("CONST", 6, 16),
       N("RED", 6, voidc.pack_red_io("LEE", 4, 5, 6)),
       N("PRINT", 6),
       (O["LOAD8X"], 6, voidc.pack_x(5, 2, 1, 0)),
       N("PRINT", 6),
       N("RED", 5, 10),  # EPOLL_CREA, b exacto
       N("CONST", 6, 1),
       N("RED", 6, voidc.pack_red_epoll(
           "EPOLL_AGREGA", 5, 4, 6)),
       N("PRINT", 6),
       N("MOV", 6, 0), N("CONST", 7, 128), N("ADD", 6, 7),
       N("CONST", 7, 4),
       N("RED", 6, voidc.pack_red_epoll(
           "EPOLL_ESPERA0", 5, 6, 7)),
       N("PRINT", 6),
       N("RED", 6, voidc.pack_red_reg("CIERRA", 3)),
       N("PRINT", 6),
       N("RED", 6, voidc.pack_red_reg("CIERRA", 4)),
       N("PRINT", 6),
       N("RED", 6, voidc.pack_red_reg("CIERRA", 1)),
       N("PRINT", 6),
       N("CONST", 7, 0), N("EXIT", 7)]
caso("red-sintetica", grafo_de(red),
     b"4\n4\n49\n0\n0\n0\n0\n0\n")

# Rechazos: exit 9, stdout vacio, archivo intacto.
fib_grafo = voidc.encode(voidc.de_signos(open(
    os.path.join(EJ, "fib.signos"),
    encoding="utf-8").read()))
alterado = bytearray(fib_grafo)
alterado[len(alterado) // 2] ^= 1
rechazos = {
    "alterado-huella": bytes(alterado),
    "indexada-paquete-sobra": grafo_de(
        [(O["LOAD64X"], 1,
          voidc.pack_x(0, 1) | (1 << 40)),
         N("EXIT", 7)]),
    "indexada-registro-8": grafo_de(
        [(O["LOAD64X"], 8, voidc.pack_x(0, 1)),
         N("EXIT", 7)]),
    "red-sin-llave": grafo_de(
        [N("RED", 0, 10), N("EXIT", 7)]),
    "red-sin-red-enviar": grafo_de(
        [N("LLAVE_RED"), N("SIN_RED_ENVIAR"),
         N("RED", 0, 10), N("EXIT", 7)]),
    "red-paquete-sobra-crea": grafo_de(
        [N("LLAVE_RED"), N("RED", 0, 10 | (1 << 4)),
         N("EXIT", 7)]),
    "red-paquete-sobra-io": grafo_de(
        [N("LLAVE_RED"),
         N("RED", 0, voidc.pack_red_io(
             "LEE", 1, 2, 3) | (1 << 13)),
         N("EXIT", 7)]),
    "red-paquete-sobra-apaga": grafo_de(
        [N("LLAVE_RED"),
         N("RED", 0, voidc.pack_red_apaga(1, 2)
           | (1 << 10)),
         N("EXIT", 7)]),
    "red-registro-8": grafo_de(
        [N("LLAVE_RED"), N("RED", 8, 10),
         N("EXIT", 7)]),
    "archivo-sin-llave": grafo_de(
        [N("ARCHIVO", 0, 0), N("EXIT", 7)]),
    "archivo-leer-con-llave-escribir": grafo_de(
        [N("LLAVE_ARCHIVO_ESCRIBIR"),
         N("ARCHIVO", 0, voidc.pack_archivo_reg(
             "ABRE_LEER", 1)),
         N("EXIT", 7)]),
    "archivo-escribir-con-llave-leer": grafo_de(
        [N("LLAVE_ARCHIVO_LEER"),
         N("ARCHIVO", 0, voidc.pack_archivo_reg(
             "ABRE_ESCRIBIR", 1)),
         N("EXIT", 7)]),
    "archivo-neutra-sin-llave": grafo_de(
        [N("ARCHIVO", 0, voidc.pack_archivo_reg(
            "CIERRA", 1)),
         N("EXIT", 7)]),
    "archivo-sin-disco": grafo_de(
        [N("SIN_DISCO"), N("LLAVE_ARCHIVO_LEER"),
         N("ARCHIVO", 0, voidc.pack_archivo_reg(
             "ABRE_LEER", 1)),
         N("EXIT", 7)]),
    "archivo-sub-12": grafo_de(
        [N("LLAVE_ARCHIVO_LEER"), N("ARCHIVO", 0, 12),
         N("EXIT", 7)]),
    "archivo-paquete-sobra-en": grafo_de(
        [N("LLAVE_ARCHIVO_LEER"),
         N("ARCHIVO", 0, voidc.pack_archivo_en(
             "LEE_EN", 1, 2, 3, 4) | (1 << 16)),
         N("EXIT", 7)]),
    "archivo-paquete-sobra-io": grafo_de(
        [N("LLAVE_ARCHIVO_LEER"),
         N("ARCHIVO", 0, voidc.pack_archivo_io(
             "LEE", 1, 2, 3) | (1 << 13)),
         N("EXIT", 7)]),
    "archivo-paquete-sobra-trunca": grafo_de(
        [N("LLAVE_ARCHIVO_ESCRIBIR"),
         N("ARCHIVO", 0, voidc.pack_archivo_trunca(1, 2)
           | (1 << 10)),
         N("EXIT", 7)]),
    "sin-exit": grafo_de(
        [N("REGISTRO"), N("CONST", 1, 1)]),
    "nodos-sobre-maxn": grafo_de(
        [N("CONST", 7, 0)] * (hs.MAXN - 2)
        + [N("EXIT", 7)]),
}
for nombre, grafo in rechazos.items():
    # Oraculo espejo: desde v78 VEC/HILO/TIEMPO y
    # desde v79 ANCHO compilan, ya no rechazan.
    assert hv.compila_oraculo(grafo) is None, nombre
    r, final = compila_con(GEN1, grafo, "rechaza")
    assert r.returncode == 9, (nombre, r.returncode,
                               r.stderr)
    assert r.stdout == b"", nombre
    assert final == grafo, nombre
print(f"rechazos: {len(rechazos)} casos exit 9, "
      f"stdout vacio, archivo intacto")

# Bench honesto compilar el grafo propio y un
# programa RED real: gen1 simulado proceso contra
# gen0 simulado proceso y oraculo Python en
# proceso, mediana intercalada de 7. El simulador
# no es Termux.
grafo_red = voidc.encode(voidc.de_signos(open(
    os.path.join(EJ, "red-epoll.signos"),
    encoding="utf-8").read()))
for nombre, grafo in (("voidc-arm", grafo_propio),
                      ("red-epoll", grafo_red)):
    t_gen1, t_gen0, t_py = [], [], []
    esperado = hv.compila_oraculo(grafo)
    for _ in range(7):
        t0 = time.perf_counter()
        r, final = compila_con(GEN1, grafo, "bench")
        t_gen1.append((time.perf_counter() - t0) * 1000)
        assert r.returncode == 0 and final == esperado
        t0 = time.perf_counter()
        r = compila_gen0(grafo)
        t_gen0.append((time.perf_counter() - t0) * 1000)
        assert r.returncode == 0 and r.stdout == esperado
        t0 = time.perf_counter()
        assert hv.compila_oraculo(grafo) == esperado
        t_py.append((time.perf_counter() - t0) * 1000)
    print(f"bench compilar {nombre}: gen1 simulado "
          f"{statistics.median(t_gen1):.2f} ms proceso, "
          f"gen0 simulado "
          f"{statistics.median(t_gen0):.2f} ms proceso, "
          f"oraculo Python "
          f"{statistics.median(t_py):.2f} ms en proceso, "
          f"mediana intercalada de 7")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v76.py")],
               check=True, timeout=3600)
print("regresion verifica_v76 completa verde "
      "(encadena v75..v57..)")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v77 OK")
