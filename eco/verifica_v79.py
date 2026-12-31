#!/usr/bin/env python3
# Verifica void v79 ANCHO=66 en ARM con NEON:
# gen0 eco/voidc-arm64 (oraculo en
# hace_voidc_arm.py) y gen1 autocompilado en
# signos (hace_voidc_arm_signos.py) compilan
# ANCHO sub-ops 0..16 sin llave, 64 B en 4 q
# por registro ancho (ancho r = q2r, q2r+1,
# q16+2r, q17+2r; mitad baja = vec r),
# DETECTA=1 siempre y obligatorio antes del
# primer nodo ancho no-DETECTA, UPPER ceroa
# bytes 16..63, ADDQM derrama un q ajeno en
# pila y lo restaura. gen1 se compila a si
# mismo gen2 == gen1 y gen3 igual; programas
# reales bordes-ancho/suma-ancha/matriz-ancha/
# pool-lote-ancho byte a byte contra el oraculo
# y lo emitido corre exacto en el simulador
# AArch64 de verifica_v75. Rechazos exit 9 sin
# stdout y archivo intacto en gen1, sin salida
# en gen0, oraculo espejo. Bench honesto y
# regresion verifica_v78 completa (encadena
# v77..v57..). Sin emojis.
import ast, hashlib, os, statistics, struct
import subprocess, sys, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_arm, hace_eco, hace_todo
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
with open("/tmp/sim_arm64_v79.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v79",
                "/tmp/sim_arm64_v79.c"], check=True)
SIM = "/tmp/sim_arm64_v79"


def grafo_de(nodos):
    return voidc.encode(voidc.con_huella(
        [(O["FORMA"], 3, 0)] + nodos))


def N(op, a=0, b=0):
    return (O[op], a, b)


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v79-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def corre_emitido(elf, nombre, archivo="-", cwd=None):
    ruta = f"/tmp/void-v79-{nombre}-arm64"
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
GEN1 = "/tmp/void-v79-gen1-arm64"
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
GEN2 = "/tmp/void-v79-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
r, gen3 = compila_con(GEN2, grafo_propio, "self3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM: gen2 == gen1 == gen3, "
      f"{len(gen2)} B, sha256 "
      f"{hashlib.sha256(gen2).hexdigest()}")


def caso(nombre, grafo, esperado=None, cwd=None):
    # gen0 y gen1 byte a byte contra el oraculo;
    # lo emitido corre exacto si hay esperado.
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 0 and r0.stdout == oraculo, \
        (nombre, r0.returncode, r0.stderr)
    r, elf = compila_con(GEN1, grafo, nombre)
    assert r.returncode == 0 and r.stdout == b"", \
        (nombre, r.returncode, r.stderr)
    assert elf == oraculo, nombre
    if esperado is not None:
        r = corre_emitido(elf, nombre, cwd=cwd)
        assert r.returncode == 0, (nombre, r.stderr)
        assert r.stdout == esperado, (nombre, r.stdout)
        print(f"{nombre}: gen0/gen1 ELF {len(elf)} B "
              f"== oraculo, corre {esperado.split()}")
    else:
        print(f"{nombre}: gen0/gen1 ELF {len(elf)} B "
              f"== oraculo")
    return elf


def grafo_signos(nombre, base=EJ):
    return voidc.encode(voidc.de_signos(open(
        os.path.join(base, nombre + ".signos"),
        encoding="utf-8").read()))


# Programas reales ANCHO: DETECTA=1 en ARM elige
# la ruta ancha de 64 B en los cuatro.
datos = bytes(range(64)) + bytes(8)
sin_alinear = sum(struct.unpack_from("<8Q", datos, 3)) \
    & (2**64 - 1)
esperado_bordes = [1, 360, sin_alinear, 360, 360, 360,
                   360, 360, 360, 720, 784, 560,
                   8 * 0x0F00, 8 * 0xF000, 0xF000,
                   0xF000, 1, 12345, 10]
for nombre, esperado in (
        ("bordes-ancho",
         ("\n".join(map(str, esperado_bordes))
          + "\n").encode()),
        ("suma-ancha", b"100000050000000\n"),
        ("matriz-ancha",
         b"36969635356\n519254\n549278\n525401\n"),
        ("pool-lote-ancho",
         b"100000050000000\n512\n4\n1\n"),
        ("suma-ancha-par", None),
        ("bordes-vec",
         b"100\n6364800461941522492\n100\n100\n100\n"
         b"100\n100\n100\n200\n392\n280\n15360\n"
         b"245760\n61440\n10\n"),
        ("fib", b"75025\n")):
    caso(nombre, grafo_signos(nombre), esperado)

# Sintetico ANCHO: todas las sub-ops, ADDQM con
# derrame que preserva el ancho ajeno (destino 7
# derrama q16 de ancho 0, destino 0 derrama q18
# de ancho 1), mezcla VEC/ANCHO documentada
# (mitad baja compartida, escritura VEC no ceroa
# la alta, VEC UPPER no toca q16..31, ANCHO
# UPPER ceroa 16..63) y REDD con lanes u32
# distintas.
p = hace_todo.P(); p.arena(8192)
p.adetecta(2).n("PRINT", 2)                    # 1
p.const(1, 12345).adetecta(2).n("PRINT", 2)    # 1
p.n("PRINT", 1)                                # 12345
p.const(3, 7).abcastq(0, 3).aaddq(0, 0)
p.aredq(2, 0).n("PRINT", 2)                    # 112
p.const(3, 3).abcastd(1, 3).aaddd(1, 1)
p.amulld(1, 1).aredd(2, 1).n("PRINT", 2)       # 576
p.amov(2, 0).const(3, 30).abcastq(3, 3)
p.asubq(2, 3).aredq(2, 2).n("PRINT", 2)        # -128
p.const(3, 0xFF00).abcastq(2, 3)
p.const(3, 0x0FF0).abcastq(3, 3).aand(2, 3)
p.aredq(2, 2).n("PRINT", 2)                    # 30720
p.axor(2, 3).aredq(2, 2).n("PRINT", 2)         # 1920
p.const(1, 0).astore(2, 0, 1, 8, 512)
p.aload(4, 0, 1, 8, 512).aredq(2, 4)
p.n("PRINT", 2)                                # 1920
p.loadx(2, 0, 1, 8, 512 + 56).n("PRINT", 2)    # 240
p.const(3, 100).abcastq(0, 3)
p.const(3, 5).abcastq(7, 3)
p.const(3, 9).abcastq(1, 3)
p.const(3, 2).abcastq(3, 3).astore(3, 0, 1, 8, 1024)
p.aaddqm(7, 0, 1, 8, 1024).aredq(2, 7)
p.n("PRINT", 2)                                # 56
p.aredq(2, 0).n("PRINT", 2)                    # 800
p.aaddqm(0, 0, 1, 8, 1024).aredq(2, 0)
p.n("PRINT", 2)                                # 816
p.aredq(2, 1).n("PRINT", 2)                    # 72
p.azero(5).aredq(2, 5).n("PRINT", 2)           # 0
for i in range(8):
    p.const(1, i).const(3, (i + 1) | ((i + 9) << 32))
    p.storex(3, 0, 1, 8, 2048)
p.const(1, 0).aload(5, 0, 1, 8, 2048)
p.aredq(2, 5).n("PRINT", 2)
p.aredd(2, 5).n("PRINT", 2)                    # 136
# Mezcla: vec 1 es la mitad baja de ancho 1.
p.const(3, 11).vbcastq(1, 3).aredq(2, 1)
p.n("PRINT", 2)                                # 44+36
p.vupper().aredq(2, 1).n("PRINT", 2)           # 22+36
p.aredq(2, 0).n("PRINT", 2)                    # 612
p.const(3, 5).abcastq(6, 3).aupper()
p.aredq(2, 6).n("PRINT", 2)                    # 10
p.aredq(2, 0).n("PRINT", 2)                    # 204
p.aredq(2, 1).n("PRINT", 2)                    # 22
p.salir()
esperado_sint = [1, 1, 12345, 112, 576, 2**64 - 128,
                 30720, 1920, 1920, 240, 56, 800, 816,
                 72, 0,
                 sum((i + 1) | ((i + 9) << 32)
                     for i in range(8)) % 2**64,
                 136, 80, 58, 612, 10, 204, 22]
caso("ancho-sintetico",
     voidc.encode(voidc.con_huella(p.nodes)),
     ("\n".join(map(str, esperado_sint))
      + "\n").encode())

# Hilo + ANCHO: el hijo suma con ADDQM sobre su
# pila de hilo (derrame incluido) y el ancho del
# padre queda intacto.
p = hace_todo.P(); p.llave_hilo().arena(8192)
p.adetecta(2).const(3, 3).abcastq(0, 3)
p.const(3, 2).abcastq(2, 3)
p.const(1, 0).astore(2, 0, 1, 8, 512)
p.lanza(4, "hijo").espera(5, 4).n("PRINT", 5)  # 32
p.aredq(2, 0).n("PRINT", 2)                    # 24
p.salir()
p.etiqueta("hijo").azero(1)
p.const(1, 0).aaddqm(1, 0, 1, 8, 512)
p.aaddqm(1, 0, 1, 8, 512).aredq(3, 1).salida(3)
caso("ancho-hilo",
     voidc.encode(voidc.con_huella(p.nodes)),
     b"32\n24\n")

# Rechazos: exit 9 sin stdout y archivo intacto
# en gen1, exit 9 sin salida en gen0, oraculo
# espejo en todos.
fib_grafo = grafo_signos("fib")
alterado = bytearray(fib_grafo)
alterado[len(alterado) // 2] ^= 1
det = N("ANCHO", 2, 16)
rechazos = {
    "alterado-huella": bytes(alterado),
    "ancho-sin-detecta": grafo_de(
        [N("ANCHO", 0, 0), N("EXIT", 7)]),
    "ancho-detecta-tarde": grafo_de(
        [N("ANCHO", 0, voidc.pack_ancho_reg(
            "BCASTQ", 1)), det, N("EXIT", 7)]),
    "ancho-upper-sin-detecta": grafo_de(
        [N("ANCHO", 0, 15), N("EXIT", 7)]),
    "ancho-sub-17": grafo_de(
        [det, N("ANCHO", 0, 17), N("EXIT", 7)]),
    "ancho-sub-31": grafo_de(
        [det, N("ANCHO", 0, 31), N("EXIT", 7)]),
    "ancho-detecta-basura": grafo_de(
        [N("ANCHO", 2, 16 | 32), N("EXIT", 7)]),
    "ancho-zero-basura": grafo_de(
        [det, N("ANCHO", 0, 1 << 5), N("EXIT", 7)]),
    "ancho-upper-basura": grafo_de(
        [det, N("ANCHO", 0, 15 | (1 << 5)),
         N("EXIT", 7)]),
    "ancho-reg-paquete-sobra": grafo_de(
        [det, N("ANCHO", 0, voidc.pack_ancho_reg(
            "ADDQ", 1) | 256), N("EXIT", 7)]),
    "ancho-bcast-paquete-sobra": grafo_de(
        [det, N("ANCHO", 0, voidc.pack_ancho_reg(
            "BCASTQ", 1) | 256), N("EXIT", 7)]),
    "ancho-red-paquete-sobra": grafo_de(
        [det, N("ANCHO", 2, voidc.pack_ancho_reg(
            "REDQ", 0) | 256), N("EXIT", 7)]),
    "ancho-mem-indice-4": grafo_de(
        [det, N("ANCHO", 0, voidc.pack_ancho_mem(
            "LOAD", 0, 4)), N("EXIT", 7)]),
    "ancho-mem-paquete-sobra": grafo_de(
        [det, N("ANCHO", 0, voidc.pack_ancho_mem(
            "LOAD", 0, 1) | (1 << 45)), N("EXIT", 7)]),
    "ancho-addqm-indice-4": grafo_de(
        [det, N("ANCHO", 0, voidc.pack_ancho_mem(
            "ADDQM", 0, 4)), N("EXIT", 7)]),
    "ancho-registro-8": grafo_de(
        [N("ANCHO", 8, 16), N("EXIT", 7)]),
    "ancho-registro-8-tras-detecta": grafo_de(
        [det, N("ANCHO", 8, 0), N("EXIT", 7)]),
    "vec-paquete-sobra-reg": grafo_de(
        [N("VEC", 0, voidc.pack_vec_reg("ADDQ", 1)
           | 128), N("EXIT", 7)]),
    "sin-exit": grafo_de(
        [det, N("REGISTRO"), N("CONST", 1, 1)]),
    "nodos-sobre-maxn": grafo_de(
        [N("CONST", 7, 0)] * (hs.MAXN - 2)
        + [N("EXIT", 7)]),
}
for nombre, grafo in rechazos.items():
    assert hv.compila_oraculo(grafo) is None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode, r0.stdout[:32])
    r, final = compila_con(GEN1, grafo, "rechaza")
    assert r.returncode == 9, (nombre, r.returncode,
                               r.stderr)
    assert r.stdout == b"", nombre
    assert final == grafo, nombre
print(f"rechazos: {len(rechazos)} casos exit 9 en "
      f"gen0/gen1, stdout vacio, archivo intacto")

# Bench honesto compilar el grafo propio y un
# programa ANCHO real: gen1 simulado proceso
# contra gen0 simulado proceso y oraculo Python
# en proceso, mediana intercalada de 7. El
# simulador no es Termux.
grafo_sa = grafo_signos("suma-ancha")
for nombre, grafo in (("voidc-arm", grafo_propio),
                      ("suma-ancha", grafo_sa)):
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
                os.path.join(ECO, "verifica_v78.py")],
               check=True, timeout=3600)
print("regresion verifica_v78 completa verde "
      "(encadena v77..v57..)")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v79 OK")
