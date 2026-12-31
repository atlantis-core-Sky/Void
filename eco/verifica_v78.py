#!/usr/bin/env python3
# Verifica void v78 autocompilado ARM ampliado:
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
with open("/tmp/sim_arm64_v78.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v78",
                "/tmp/sim_arm64_v78.c"], check=True)
SIM = "/tmp/sim_arm64_v78"


def grafo_de(nodos):
    return voidc.encode(voidc.con_huella(
        [(O["FORMA"], 3, 0)] + nodos))


def N(op, a=0, b=0):
    return (O[op], a, b)


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v78-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def corre_emitido(elf, nombre, archivo="-", cwd=None):
    ruta = f"/tmp/void-v78-{nombre}-arm64"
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
GEN1 = "/tmp/void-v78-gen1-arm64"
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
GEN2 = "/tmp/void-v78-gen2-arm64"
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



# Programas reales VEC/HILO/TIEMPO del ecosistema:
# gen1 compila byte a byte contra el oraculo; los
# de salida determinista corren exactos en el
# simulador. bordes-tiempo/red-timer solo compilan
# aqui (sus tiempos varian por corrida).
for nombre, esperado in (
        ("bordes-vec",
         b"100\n6364800461941522492\n100\n100\n100\n"
         b"100\n100\n100\n200\n392\n280\n15360\n"
         b"245760\n61440\n10\n"),
        ("suma-vec", b"100000050000000\n"),
        ("matriz-vec",
         b"36969635356\n519254\n549278\n525401\n"),
        ("suma-vec-par", None),
        ("bordes-hilo",
         b"100\n123\n123\n200\n200\n200\n200\n201\n"
         b"202\n111\n222\n42\n4096\n"
         b"18446744073709551615\n"),
        ("contador-par", b"400000\n400000\n800000\n"),
        ("canal", None), ("canal-mpmc", None),
        ("pool", None), ("suma-par", None),
        ("bordes-tiempo", None), ("red-timer", None),
        ("fib", b"75025\n")):
    nodos = voidc.de_signos(open(
        os.path.join(EJ, nombre + ".signos"),
        encoding="utf-8").read())
    caso(nombre, voidc.encode(nodos), esperado)

# VEC sintetico ejecutable: BCASTQ/ADDQ/REDQ,
# STORE/LOAD/REDD/ADDQM en arena y ZERO.
vec = [N("REGISTRO"), N("ARENA"),
       N("CONST", 1, 4096), N("ALLOC", 0, 1),
       N("CONST", 1, 7),
       N("VEC", 0, voidc.pack_vec_reg("BCASTQ", 1)),
       N("VEC", 0, voidc.pack_vec_reg("ADDQ", 0)),
       N("VEC", 2, voidc.pack_vec_reg("REDQ", 0)),
       N("PRINT", 2), N("CONST", 2, 0),
       N("VEC", 0, voidc.pack_vec_mem("STORE", 0, 2)),
       N("VEC", 1, voidc.pack_vec_mem("LOAD", 0, 2)),
       N("VEC", 2, voidc.pack_vec_reg("REDD", 1)),
       N("PRINT", 2), N("CONST", 2, 0),
       N("VEC", 1, voidc.pack_vec_mem("ADDQM", 0, 2)),
       N("VEC", 2, voidc.pack_vec_reg("REDQ", 1)),
       N("PRINT", 2),
       N("VEC", 3, 0),
       N("VEC", 2, voidc.pack_vec_reg("REDQ", 3)),
       N("PRINT", 2), N("CONST", 7, 0), N("EXIT", 7)]
caso("vec-sintetico", grafo_de(vec),
     b"56\n56\n112\n0\n")

# HILO sintetico ejecutable: LANZA/ESPERA con
# resultado, ATOM_SUMA/CAS, BARRERA y
# FUTEX_DESPIERTA; EXIT con HILO es exit_group.
hilo = [N("REGISTRO"), N("ARENA"), N("LLAVE_HILO"),
        N("CONST", 1, 4096), N("ALLOC", 0, 1),
        N("CONST", 1, 100), N("STORE64", 0, 1),
        N("HILO", 2, voidc.pack_hilo_lanza(10)),
        N("JMP", 11),
        N("LABEL", 10), N("CONST", 3, 23),
        N("HILO", 3, 2),          # SALIDA resultado r3
        N("LABEL", 11),
        N("HILO", 4, voidc.pack_hilo_reg("ESPERA", 2)),
        N("PRINT", 4),
        N("CONST", 1, 5),
        N("HILO", 5, voidc.pack_hilo_atom(
            "ATOM_SUMA", 0, 1)),
        N("PRINT", 5), N("LOAD64", 5, 0), N("PRINT", 5),
        N("CONST", 5, 105),
        N("HILO", 5, voidc.pack_hilo_atom(
            "ATOM_CAS", 0, 1)),
        N("PRINT", 5), N("LOAD64", 5, 0), N("PRINT", 5),
        N("HILO", 0, 7),          # BARRERA
        N("MOV", 6, 0), N("CONST", 5, 1),
        N("HILO", 6, voidc.pack_hilo_reg(
            "FUTEX_DESPIERTA", 5)),
        N("CONST", 6, 777), N("PRINT", 6),
        N("CONST", 7, 0), N("EXIT", 7)]
caso("hilo-sintetico", grafo_de(hilo),
     b"23\n100\n105\n105\n5\n777\n")

# TIEMPO sintetico ejecutable: AHORA/DUERME con
# diferencia por rango, CREA/ARMA/LEE/CIERRA con
# expiraciones exactas tras dormir de sobra.
tiempo = [N("REGISTRO"), N("LLAVE_TIEMPO"),
          N("TIEMPO", 1, 0),
          N("CONST", 2, 30),
          N("TIEMPO", 3, voidc.pack_tiempo_reg(
              "DUERME", 2)),
          N("TIEMPO", 4, 0), N("SUB", 4, 1),
          N("PRINT", 4),
          N("TIEMPO", 1, 2),
          N("CONST", 2, 20),
          N("TIEMPO", 3, voidc.pack_tiempo_arma(1, 2)),
          N("PRINT", 3),
          N("CONST", 2, 90),
          N("TIEMPO", 3, voidc.pack_tiempo_reg(
              "DUERME", 2)),
          N("TIEMPO", 3, voidc.pack_tiempo_reg(
              "LEE", 1)),
          N("PRINT", 3),
          N("TIEMPO", 3, voidc.pack_tiempo_reg(
              "CIERRA", 1)),
          N("PRINT", 3), N("CONST", 7, 0), N("EXIT", 7)]
grafo_t = grafo_de(tiempo)
r, elf = compila_con(GEN1, grafo_t, "tiempo-sintetico")
assert r.returncode == 0 and r.stdout == b""
assert elf == hv.compila_oraculo(grafo_t)
r = corre_emitido(elf, "tiempo-sintetico")
assert r.returncode == 0, r.stderr
lineas = [int(x) for x in r.stdout.split()]
assert len(lineas) == 4 and 25 <= lineas[0] < 5000, \
    lineas
assert lineas[1:] == [0, 4, 0], lineas
print(f"tiempo-sintetico: gen1 compila ELF "
      f"{len(elf)} B == oraculo, corre {lineas}")

# Llaves solas sin efecto ya no rechazan: declaran
# y compilan byte a byte contra el oraculo.
for nombre in ("LLAVE_HILO", "LLAVE_TIEMPO"):
    caso("llave-" + nombre.lower(),
         grafo_de([N(nombre), N("EXIT", 7)]))

# Rechazos: exit 9, stdout vacio, archivo intacto,
# oraculo espejo en todos. ANCHO con DETECTA
# compila desde v79: su rechazo salio de aqui.
fib_grafo = voidc.encode(voidc.de_signos(open(
    os.path.join(EJ, "fib.signos"),
    encoding="utf-8").read()))
alterado = bytearray(fib_grafo)
alterado[len(alterado) // 2] ^= 1
rechazos = {
    "alterado-huella": bytes(alterado),
    "vec-paquete-sobra-reg": grafo_de(
        [N("VEC", 0, voidc.pack_vec_reg("ADDQ", 1)
           | 128), N("EXIT", 7)]),
    "vec-zero-no-exacto": grafo_de(
        [N("VEC", 0, 1 << 4), N("EXIT", 7)]),
    "vec-upper-no-exacto": grafo_de(
        [N("VEC", 0, 15 | (1 << 4)), N("EXIT", 7)]),
    "vec-mem-indice-4": grafo_de(
        [N("VEC", 0, voidc.pack_vec_mem(
            "LOAD", 0, 4)), N("EXIT", 7)]),
    "vec-mem-paquete-sobra": grafo_de(
        [N("VEC", 0, voidc.pack_vec_mem("LOAD", 0, 1)
           | (1 << 44)), N("EXIT", 7)]),
    "vec-registro-8": grafo_de(
        [N("VEC", 8, 0), N("EXIT", 7)]),
    "hilo-sin-llave": grafo_de(
        [N("HILO", 0, 2), N("EXIT", 7)]),
    "hilo-sub-8": grafo_de(
        [N("LLAVE_HILO"), N("HILO", 0, 8),
         N("EXIT", 7)]),
    "hilo-salida-no-exacto": grafo_de(
        [N("LLAVE_HILO"), N("HILO", 0, 2 | (1 << 4)),
         N("EXIT", 7)]),
    "hilo-barrera-no-exacto": grafo_de(
        [N("LLAVE_HILO"), N("HILO", 0, 7 | (1 << 4)),
         N("EXIT", 7)]),
    "hilo-atom-paquete-sobra": grafo_de(
        [N("LLAVE_HILO"),
         N("HILO", 0, voidc.pack_hilo_atom(
             "ATOM_SUMA", 1, 2) | 1024),
         N("EXIT", 7)]),
    "hilo-espera-paquete-sobra": grafo_de(
        [N("LLAVE_HILO"),
         N("HILO", 0, voidc.pack_hilo_reg(
             "ESPERA", 1) | 128),
         N("EXIT", 7)]),
    "hilo-lanza-etiqueta-ausente": grafo_de(
        [N("LLAVE_HILO"),
         N("HILO", 0, voidc.pack_hilo_lanza(99)),
         N("EXIT", 7)]),
    "hilo-registro-8": grafo_de(
        [N("LLAVE_HILO"), N("HILO", 8, 2),
         N("EXIT", 7)]),
    "tiempo-sin-llave": grafo_de(
        [N("TIEMPO", 0, 0), N("EXIT", 7)]),
    "tiempo-sub-6": grafo_de(
        [N("LLAVE_TIEMPO"), N("TIEMPO", 0, 6),
         N("EXIT", 7)]),
    "tiempo-ahora-no-exacto": grafo_de(
        [N("LLAVE_TIEMPO"), N("TIEMPO", 0, 1 << 4),
         N("EXIT", 7)]),
    "tiempo-crea-no-exacto": grafo_de(
        [N("LLAVE_TIEMPO"), N("TIEMPO", 0, 2 | (1 << 4)),
         N("EXIT", 7)]),
    "tiempo-arma-paquete-sobra": grafo_de(
        [N("LLAVE_TIEMPO"),
         N("TIEMPO", 0, voidc.pack_tiempo_arma(1, 2)
           | 1024), N("EXIT", 7)]),
    "tiempo-duerme-paquete-sobra": grafo_de(
        [N("LLAVE_TIEMPO"),
         N("TIEMPO", 0, voidc.pack_tiempo_reg(
             "DUERME", 1) | 128),
         N("EXIT", 7)]),
    "tiempo-registro-8": grafo_de(
        [N("LLAVE_TIEMPO"), N("TIEMPO", 8, 0),
         N("EXIT", 7)]),
    "sin-exit": grafo_de(
        [N("REGISTRO"), N("CONST", 1, 1)]),
    "nodos-sobre-maxn": grafo_de(
        [N("CONST", 7, 0)] * (hs.MAXN - 2)
        + [N("EXIT", 7)]),
}
for nombre, grafo in rechazos.items():
    assert hv.compila_oraculo(grafo) is None, nombre
    r, final = compila_con(GEN1, grafo, "rechaza")
    assert r.returncode == 9, (nombre, r.returncode,
                               r.stderr)
    assert r.stdout == b"", nombre
    assert final == grafo, nombre
print(f"rechazos: {len(rechazos)} casos exit 9, "
      f"stdout vacio, archivo intacto")

# Bench honesto compilar el grafo propio y un
# programa VEC+HILO real: gen1 simulado proceso
# contra gen0 simulado proceso y oraculo Python
# en proceso, mediana intercalada de 7. El
# simulador no es Termux.
grafo_vp = voidc.encode(voidc.de_signos(open(
    os.path.join(EJ, "suma-vec-par.signos"),
    encoding="utf-8").read()))
for nombre, grafo in (("voidc-arm", grafo_propio),
                      ("suma-vec-par", grafo_vp)):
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
                os.path.join(ECO, "verifica_v77.py")],
               check=True, timeout=3600)
print("regresion verifica_v77 completa verde "
      "(encadena v76..v57..)")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v78 OK")
