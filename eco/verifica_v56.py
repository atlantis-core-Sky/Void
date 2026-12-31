#!/usr/bin/env python3
# Verifica void v56 alcance ARM64: ensamblador cruzado
# en signos (eco/arm64) que emite ELF64 AArch64 fib(N).
# Oraculo byte a byte, simulador AArch64 independiente
# del subconjunto emitido, punto fijo doble, rechazos
# y regresion v55. Sin emojis.
import hashlib, os, statistics, struct, subprocess, sys
import tempfile, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_arm

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")


def corre(cmd, ok=True, cwd=None, timeout=300):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=timeout, cwd=cwd)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout[-2000:],
                                   r.stderr[-2000:])
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113, len(entradas)
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v56-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta])
    os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


for nombre in ("voidc", "signos"):
    gen1_ruta, gen1 = bootstrap(nombre, SIGNOS, AUTO)
    if nombre == "voidc":
        _, gen2 = bootstrap(nombre, SIGNOS, gen1_ruta, "2")
    else:
        _, gen2 = bootstrap(nombre, gen1_ruta, AUTO, "2")
    assert gen1 == gen2, nombre
    destinos = ([AUTO, os.path.join(EJ, "voidc")]
                if nombre == "voidc" else [SIGNOS])
    for destino in destinos:
        escribe(destino, gen2)
        os.chmod(destino, 0o755)
    print(f"punto fijo doble {nombre}: {len(gen2)} B, "
          f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")


def compila_signos(nombre, texto):
    ruta = f"/tmp/void-v56-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    corre([AUTO, ruta])
    os.chmod(ruta, 0o755)
    return ruta


txt_arm = open(os.path.join(ECO, "arm64.signos"),
               encoding="utf-8").read()
arm64 = compila_signos("arm64", txt_arm)
nodos = txt_arm.count("·") + 1
print(f"eco/arm64 compila signos->grafo->voidc-auto: "
      f"{nodos} nodos, {len(txt_arm.encode())} B signos")

# Codificaciones conocidas AArch64, duras contra el
# oraculo: si la tabla de campos miente, esto cae.
pal = hace_arm.palabras(25)
assert pal[3] == 0xD2800323, hex(pal[3])    # movz x3, #25
assert pal[16] == 0x39000146, hex(pal[16])  # strb w6, [x10]
assert pal[18] == 0x9AC70805, hex(pal[18])  # udiv x5, x0, x7
assert pal[19] == 0x9B0780A6, hex(pal[19])  # msub x6,x5,x7,x0
assert pal[30] == 0xD4000001                # svc #0
print("codificaciones AArch64 conocidas exactas")


def simula(datos):
    # Simulador independiente del subconjunto emitido:
    # decodifica las palabras del ELF, no la tabla de
    # autoria. Devuelve (salida write, codigo exit).
    assert datos[:4] == b"\x7fELF" and datos[4] == 2
    (tipo, maquina, _ver, entrada, phoff) = struct.unpack(
        "<HHIQQ", datos[16:40])
    assert (tipo, maquina) == (2, 183), (tipo, maquina)
    (ptipo, pflags, poff, pvaddr, _pp, pfilesz,
     pmemsz, palign) = struct.unpack(
        "<IIQQQQQQ", datos[phoff:phoff + 56])
    assert (ptipo, pflags, poff) == (1, 5, 0)
    assert pvaddr == 0x400000 and palign == 0x1000
    assert pfilesz == pmemsz == len(datos)
    assert entrada == pvaddr + 120
    codigo = [struct.unpack("<I", datos[120 + 4 * i:
                                        124 + 4 * i])[0]
              for i in range((len(datos) - 120) // 4)]
    regs = [0] * 32
    regs[31] = 0x10000
    mem = bytearray(0x20000)
    salida = bytearray()
    cmp_par = (0, 0)
    pc = 0
    pasos = 0
    M = (1 << 64) - 1

    def con_signo(v):
        return v - (1 << 64) if v >> 63 else v

    while True:
        pasos += 1
        assert pasos < 100000, "simulador no termina"
        w = codigo[pc]
        rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
        if w == 0xD4000001:                    # svc #0
            if regs[8] == 64:
                assert regs[0] == 1
                salida += mem[regs[1]:regs[1] + regs[2]]
                regs[0] = regs[2]
            elif regs[8] == 93:
                return bytes(salida), regs[0]
            else:
                raise AssertionError(f"svc x8={regs[8]}")
            pc += 1
        elif (w >> 23) == 0x1A5:               # movz
            regs[rd] = (((w >> 5) & 0xFFFF)
                        << (16 * ((w >> 21) & 3))) & M
            pc += 1
        elif (w & 0xFFE0FFE0) == 0xAA0003E0:   # mov reg
            regs[rd] = regs[rm]
            pc += 1
        elif (w >> 24) == 0x8B:               # add reg
            regs[rd] = (regs[rn] + regs[rm]) & M
            pc += 1
        elif (w >> 24) == 0xCB:               # sub reg
            regs[rd] = (regs[rn] - regs[rm]) & M
            pc += 1
        elif (w >> 24) == 0x91:               # add imm
            regs[rd] = (regs[rn]
                        + ((w >> 10) & 0xFFF)) & M
            pc += 1
        elif (w >> 24) == 0xD1:               # sub imm
            regs[rd] = (regs[rn]
                        - ((w >> 10) & 0xFFF)) & M
            pc += 1
        elif (w >> 24) == 0xEB:               # cmp reg
            cmp_par = (regs[rn], regs[rm])
            pc += 1
        elif (w >> 24) == 0xF1:               # cmp imm
            cmp_par = (regs[rn], (w >> 10) & 0xFFF)
            pc += 1
        elif (w >> 24) == 0x54:               # b.cond
            desp = (w >> 5) & 0x7FFFF
            if desp >> 18:
                desp -= 1 << 19
            a, b = con_signo(cmp_par[0]), con_signo(cmp_par[1])
            cond = w & 15
            toma = {1: a != b, 10: a >= b}[cond]
            pc += desp if toma else 1
        elif (w >> 26) == 0x05:               # b
            desp = w & 0x3FFFFFF
            if desp >> 25:
                desp -= 1 << 26
            pc += desp
        elif (w >> 24) == 0x39:               # strb imm
            mem[regs[rn] + ((w >> 10) & 0xFFF)] = regs[rd] & 255
            pc += 1
        elif (w & 0xFFE0FC00) == 0x9AC00800:   # udiv
            regs[rd] = regs[rn] // regs[rm]
            pc += 1
        elif (w & 0xFFE08000) == 0x9B008000:   # msub
            ra = (w >> 10) & 31
            regs[rd] = (regs[ra]
                        - regs[rn] * regs[rm]) & M
            pc += 1
        else:
            raise AssertionError(f"palabra {w:#010x} pc={pc}")


def fib(n):
    a, b = 0, 1
    for _ in range(n):
        a, b = b, a + b
    return a


with tempfile.TemporaryDirectory() as td:
    for n in (0, 1, 2, 3, 10, 25, 50, 90, 93):
        escribe(os.path.join(td, "cfg"),
                f"VOID-ARM64-1\n{n}\nfib-arm64\n".encode())
        r = corre([arm64, "cfg"], cwd=td)
        assert r.stdout.split() == [str(n), "256"], r.stdout
        datos = open(os.path.join(td, "fib-arm64"),
                     "rb").read()
        assert datos == hace_arm.elf_esperado(n), n
        salida, codigo = simula(datos)
        assert codigo == 0, (n, codigo)
        assert salida == f"{fib(n)}\n".encode(), (n, salida)
        print(f"fib({n}) ELF AArch64 exacto, simulado "
              f"imprime {salida.decode().strip()}")

    # Rechazos: salida centinela intacta, exit 9.
    centinela = b"centinela"
    escribe(os.path.join(td, "fib-arm64"), centinela)
    for nombre, cfg in (
            ("n94", "VOID-ARM64-1\n94\nfib-arm64\n"),
            ("magia", "VOID-ARM64-2\n25\nfib-arm64\n"),
            ("sin-n", "VOID-ARM64-1\n\nfib-arm64\n"),
            ("letra", "VOID-ARM64-1\n2x\nfib-arm64\n")):
        escribe(os.path.join(td, "cfg"), cfg.encode())
        r = corre([arm64, "cfg"], ok=False, cwd=td)
        assert r.returncode == 9, (nombre, r.returncode)
        assert open(os.path.join(td, "fib-arm64"),
                    "rb").read() == centinela, nombre
    # Ruta que sale del cwd: ARCHIVO confinado la rechaza.
    escribe(os.path.join(td, "cfg"),
            b"VOID-ARM64-1\n25\n../fuera-arm64\n")
    r = corre([arm64, "cfg"], ok=False, cwd=td)
    assert r.returncode == 9, r.returncode
    assert not os.path.exists(
        os.path.join(os.path.dirname(td), "fuera-arm64"))
    print("rechazos exit 9 con salida intacta en 5 casos")

# Sin llaves o con huella alterada no compila, exit 9.
sin_disco = hace_arm.construye(
    ["LLAVE_ARCHIVO_ESCRIBIR"]).signos()
sin_escribir = hace_arm.construye(
    ["LLAVE_DISCO_LEER"]).signos()
txt = txt_arm.strip()
huella_mala = txt[:-1] + str((int(txt[-1]) + 1) % 10)
for nombre, texto in (("sin-disco", sin_disco),
                      ("sin-escribir", sin_escribir),
                      ("huella", huella_mala)):
    ruta = f"/tmp/void-v56-{nombre}"
    escribe(ruta, (texto + "\n").encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    grafo = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert open(ruta, "rb").read() == grafo, nombre
print("sin llaves y huella alterada: exit 9, grafo intacto "
      "en 3 casos")

# Bench honesto: emitir ELF fib(93) proceso entero void
# contra oraculo Python en proceso escribiendo el mismo
# archivo. El golpe es alcance, no velocidad.
with tempfile.TemporaryDirectory() as td:
    escribe(os.path.join(td, "cfg"),
            b"VOID-ARM64-1\n93\nfib-arm64\n")
    tiempos_void, tiempos_py = [], []
    for _ in range(11):
        t0 = time.perf_counter()
        corre([arm64, "cfg"], cwd=td)
        tiempos_void.append(time.perf_counter() - t0)
        t0 = time.perf_counter()
        escribe(os.path.join(td, "fib-py"),
                hace_arm.elf_esperado(93))
        tiempos_py.append(time.perf_counter() - t0)
    med_void = statistics.median(tiempos_void) * 1000
    med_py = statistics.median(tiempos_py) * 1000
    print(f"bench emitir ELF ARM64: void {med_void:.2f} ms "
          f"proceso entero contra Python {med_py:.2f} ms "
          f"en proceso, mediana de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v55.py")],
      timeout=1800)
print("regresion verifica_v55 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
