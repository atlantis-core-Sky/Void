#!/usr/bin/env python3
# Verifica void v57 backend ARM64 general: IR numerica
# con etiquetas, dos pasadas y saltos resueltos en
# signos. Oraculo byte a byte, simulador AArch64
# independiente, punto fijo, rechazos y regresion v56.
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
    ruta = f"/tmp/void-v57-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v57-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    corre([AUTO, ruta])
    os.chmod(ruta, 0o755)
    return ruta


txt = open(os.path.join(ECO, "arm64-general.signos"),
           encoding="utf-8").read()
armgen = compila_signos("arm64-general", txt)
print(f"eco/arm64-general compila: {txt.count(chr(183)) + 1} "
      f"nodos, {len(txt.encode())} B signos")


def simula(datos):
    assert datos[:4] == b"\x7fELF" and datos[4] == 2
    tipo, maquina = struct.unpack("<HH", datos[16:20])
    assert (tipo, maquina) == (2, 183)
    codigo = [struct.unpack("<I", datos[120 + 4 * i:
                                        124 + 4 * i])[0]
              for i in range((len(datos) - 120) // 4)]
    regs = [0] * 32
    regs[31] = 0x10000
    mem = bytearray(0x20000)
    cmp_par = (0, 0)
    pc = pasos = 0
    M = (1 << 64) - 1

    def con_signo(v):
        return v - (1 << 64) if v >> 63 else v

    def desp19(w):
        d = (w >> 5) & 0x7FFFF
        return d - (1 << 19) if d >> 18 else d

    while True:
        pasos += 1
        assert pasos < 1000000
        w = codigo[pc]
        rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
        if w == 0xD4000001:
            assert regs[8] == 93
            return regs[0]
        elif (w >> 23) == 0x1A5:               # movz
            regs[rd] = (((w >> 5) & 0xFFFF)
                        << (16 * ((w >> 21) & 3))) & M
            pc += 1
        elif (w >> 23) == 0x1E5:               # movk
            sh = 16 * ((w >> 21) & 3)
            regs[rd] = ((regs[rd] & ~(0xFFFF << sh))
                        | (((w >> 5) & 0xFFFF) << sh)) & M
            pc += 1
        elif (w & 0xFFE0FFE0) == 0xAA0003E0:   # mov
            regs[rd] = regs[rm]; pc += 1
        elif (w >> 24) == 0x8B:
            regs[rd] = (regs[rn] + regs[rm]) & M; pc += 1
        elif (w >> 24) == 0xCB:
            regs[rd] = (regs[rn] - regs[rm]) & M; pc += 1
        elif (w & 0xFFE0FC00) == 0x9B007C00:   # mul
            regs[rd] = (regs[rn] * regs[rm]) & M; pc += 1
        elif (w >> 24) == 0x91:
            regs[rd] = (regs[rn] + ((w >> 10) & 0xFFF)) & M
            pc += 1
        elif (w >> 24) == 0xD1:
            regs[rd] = (regs[rn] - ((w >> 10) & 0xFFF)) & M
            pc += 1
        elif (w >> 24) == 0xEB:
            cmp_par = (regs[rn], regs[rm]); pc += 1
        elif (w >> 24) == 0xF1:
            cmp_par = (regs[rn], (w >> 10) & 0xFFF); pc += 1
        elif (w >> 26) == 0x05:               # b
            d = w & 0x3FFFFFF
            pc += d - (1 << 26) if d >> 25 else d
        elif (w >> 24) == 0x54:               # b.cond
            a, b = con_signo(cmp_par[0]), con_signo(cmp_par[1])
            toma = {1: a != b, 10: a >= b, 11: a < b,
                    13: a <= b}[w & 15]
            pc += desp19(w) if toma else 1
        elif (w >> 26) == 0x25:               # bl
            d = w & 0x3FFFFFF
            regs[30] = pc + 1
            pc += d - (1 << 26) if d >> 25 else d
        elif (w & 0xFFFFFC1F) == 0xD65F0000:   # ret
            pc = regs[rn]
        elif (w >> 24) == 0xF9 and (w >> 22) & 3 == 1:
            regs[rd] = struct.unpack(
                "<Q", mem[regs[rn] + 8 * ((w >> 10) & 0xFFF):
                          regs[rn] + 8 * ((w >> 10) & 0xFFF) + 8])[0]
            pc += 1
        elif (w >> 24) == 0xF9:
            struct.pack_into(
                "<Q", mem, regs[rn] + 8 * ((w >> 10) & 0xFFF),
                regs[rd])
            pc += 1
        elif (w >> 24) == 0x39 and (w >> 22) & 3 == 1:
            regs[rd] = mem[regs[rn] + ((w >> 10) & 0xFFF)]
            pc += 1
        elif (w >> 24) == 0x39:
            mem[regs[rn] + ((w >> 10) & 0xFFF)] = regs[rd] & 255
            pc += 1
        elif (w & 0xFFE0FC00) == 0x9AC00800:
            regs[rd] = regs[rn] // regs[rm]; pc += 1
        elif (w & 0xFFE08000) == 0x9B008000:
            ra = (w >> 10) & 31
            regs[rd] = (regs[ra] - regs[rn] * regs[rm]) & M
            pc += 1
        elif (w >> 24) == 0x8A:
            regs[rd] = regs[rn] & regs[rm]; pc += 1
        elif (w >> 24) == 0xAA:
            regs[rd] = regs[rn] | regs[rm]; pc += 1
        elif (w >> 24) == 0xCA:
            regs[rd] = regs[rn] ^ regs[rm]; pc += 1
        elif (w >> 24) == 0x10:               # adr
            desp = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if desp >> 20:
                desp -= 1 << 21
            regs[rd] = (0x400000 + 120 + 4 * pc + desp) & M
            pc += 1
        elif (w >> 24) == 0xB4:               # cbz
            pc += desp19(w) if regs[rd] == 0 else 1
        elif (w >> 24) == 0xB5:               # cbnz
            pc += desp19(w) if regs[rd] != 0 else 1
        else:
            raise AssertionError(f"palabra {w:#010x} pc={pc}")


def cfg_de(registros, salida="salida"):
    return ("VOID-ARM64-GEN-1\n" + salida + "\n"
            + "\n".join(" ".join(map(str, r))
                        for r in registros) + "\n").encode()


FACTORIAL = [
    (1, 0, 10, 0, 0), (13, 1, 0, 0, 0), (1, 8, 93, 0, 0),
    (21, 0, 0, 0, 0), (0, 1, 0, 0, 0), (10, 0, 1, 0, 0),
    (12, 13, 2, 0, 0), (8, 31, 31, 16, 0),
    (16, 30, 31, 0, 0), (16, 0, 31, 8, 0),
    (8, 0, 0, 1, 0), (13, 1, 0, 0, 0),
    (15, 1, 31, 8, 0), (6, 0, 0, 1, 0),
    (15, 30, 31, 0, 0), (7, 31, 31, 16, 0),
    (14, 30, 0, 0, 0), (0, 2, 0, 0, 0),
    (1, 0, 1, 0, 0), (14, 30, 0, 0, 0)]
SUMA = [
    (1, 0, 0, 0, 0), (1, 1, 1, 0, 0), (0, 1, 0, 0, 0),
    (10, 1, 101, 0, 0), (12, 10, 2, 0, 0),
    (4, 0, 0, 1, 0), (7, 1, 1, 1, 0), (11, 1, 0, 0, 0),
    (0, 2, 0, 0, 0), (1, 8, 93, 0, 0), (21, 0, 0, 0, 0)]
MEMORIA = [
    (1, 0, 0x1234, 0, 0), (2, 0, 0x5678, 1, 0),
    (1, 1, 255, 0, 0), (22, 2, 0, 1, 0),
    (23, 2, 2, 1, 0), (24, 2, 2, 1, 0),
    (26, 2, 1, 0, 0), (1, 0, 99, 0, 0), (11, 3, 0, 0, 0),
    (0, 1, 0, 0, 0), (8, 31, 31, 16, 0),
    (16, 0, 31, 0, 0), (15, 3, 31, 0, 0),
    (18, 3, 31, 8, 0), (17, 4, 31, 8, 0),
    (25, 6, 4, 0, 0), (5, 6, 6, 6, 0),
    (27, 6, 3, 0, 0), (3, 0, 4, 0, 0),
    (19, 5, 0, 1, 0), (20, 7, 0, 5, 1, 0) if False else
    (20, 7, 5, 1, 0), (4, 0, 7, 7, 0),
    (7, 31, 31, 16, 0), (0, 3, 0, 0, 0),
    (1, 8, 93, 0, 0), (21, 0, 0, 0, 0),
    (0, 4, 0, 0, 0), (1, 0, 7, 0, 0), (11, 3, 0, 0, 0)]
# msub x7, x5, x1, x0 en la forma (op,a,b,c,d):
MEMORIA[20] = (20, 7, 5, 1, 0)

with tempfile.TemporaryDirectory() as td:
    for nombre, registros, esperado in (
            ("factorial", FACTORIAL, 3628800),
            ("suma", SUMA, 5050),
            ("memoria", MEMORIA, 104)):
        escribe(os.path.join(td, "cfg"), cfg_de(registros))
        r = corre([armgen, "cfg"], cwd=td)
        datos = open(os.path.join(td, "salida"), "rb").read()
        assert datos == hace_arm.elf_general(registros), nombre
        codigo = simula(datos)
        assert codigo == esperado, (nombre, codigo, esperado)
        print(f"{nombre}: ELF general exacto, simulado "
              f"exit {codigo}, {len(datos)} B")

    centinela = b"centinela"
    escribe(os.path.join(td, "salida"), centinela)
    malos = {
        "op": [(99, 0, 0, 0, 0)],
        "reg": [(1, 32, 1, 0, 0)],
        "dup": [(0, 1, 0, 0, 0), (0, 1, 0, 0, 0),
                (21, 0, 0, 0, 0)],
        "falta": [(11, 9, 0, 0, 0)],
        "imm": [(7, 0, 0, 4096, 0)],
        "shift": [(1, 0, 1, 4, 0)],
        "lab": [(0, 512, 0, 0, 0), (21, 0, 0, 0, 0)],
        "vacio": [],
    }
    for nombre, registros in malos.items():
        escribe(os.path.join(td, "cfg"), cfg_de(registros))
        r = corre([armgen, "cfg"], ok=False, cwd=td)
        assert r.returncode == 9, (nombre, r.returncode)
        assert open(os.path.join(td, "salida"),
                    "rb").read() == centinela, nombre
    escribe(os.path.join(td, "cfg"),
            b"VOID-ARM64-GEN-1\nsalida\n1 0 1 0\n")
    r = corre([armgen, "cfg"], ok=False, cwd=td)
    assert r.returncode == 9
    escribe(os.path.join(td, "cfg"),
            cfg_de(FACTORIAL, "../fuera-armgen"))
    r = corre([armgen, "cfg"], ok=False, cwd=td)
    assert r.returncode == 9
    assert not os.path.exists(
        os.path.join(os.path.dirname(td), "fuera-armgen"))
    print("rechazos exit 9 con salida intacta en 10 casos")

sin_disco = hace_arm.construye_general(
    ["LLAVE_ARCHIVO_ESCRIBIR"]).signos()
sin_escribir = hace_arm.construye_general(
    ["LLAVE_DISCO_LEER"]).signos()
txt_s = txt.strip()
huella_mala = txt_s[:-1] + str((int(txt_s[-1]) + 1) % 10)
for nombre, texto in (("sin-disco", sin_disco),
                      ("sin-escribir", sin_escribir),
                      ("huella", huella_mala)):
    ruta = f"/tmp/void-v57-{nombre}"
    escribe(ruta, (texto + "\n").encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    grafo = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == grafo, nombre
print("sin llaves y huella alterada: exit 9 en 3 casos")

with tempfile.TemporaryDirectory() as td:
    escribe(os.path.join(td, "cfg"), cfg_de(FACTORIAL))
    tv, tp = [], []
    for _ in range(11):
        t0 = time.perf_counter()
        corre([armgen, "cfg"], cwd=td)
        tv.append(time.perf_counter() - t0)
        t0 = time.perf_counter()
        escribe(os.path.join(td, "salida-py"),
                hace_arm.elf_general(FACTORIAL))
        tp.append(time.perf_counter() - t0)
    print(f"bench emitir ELF general: void "
          f"{statistics.median(tv) * 1000:.2f} ms proceso "
          f"entero contra Python "
          f"{statistics.median(tp) * 1000:.2f} ms en proceso")

corre([sys.executable, os.path.join(ECO, "verifica_v56.py")],
      timeout=1800)
print("regresion verifica_v56 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
