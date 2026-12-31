#!/usr/bin/env python3
# Verifica void v35 biblioteca SIMD tipada: matriz-vec
# (C=A*B u32 por descriptor, i-k-j 2 ymm) y hash-vec
# (cubetas u32x8 SIMD + inserta/busca sondeo lineal) como
# modulos firmados con firma vectorial, apps compuestas en
# el catalogo, variantes nunca vistas exactas contra Python,
# rechazos codigo 28 y bench contra el mismo API escalar.
# Sin emojis.
import hashlib, os, shutil, statistics, subprocess, sys
import tempfile, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_enlazador, modulos, voidc

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
ENLAZA = os.path.join(ECO, "enlaza")
DIRECTO = os.path.join(ECO, "enlaza-directo")
MASCARA32 = 0xFFFFFFFF
SIG_MATRIZ = "0p>3s!124567~>!01234567#0R4:c3*c4/1R4:c3*c4/2W4:c3*c4/3U0-*/4U16-*%16>=c3"
SIG_CUBETAS = "0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1"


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


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v35-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    corre([AUTO, ruta])
    os.chmod(ruta, 0o755)
    if destino:
        shutil.copyfile(ruta, destino)
        os.chmod(destino, 0o755)
        return destino
    return ruta


entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113
print(f"catalogo: {len(entradas)} programas, "
      f"signos {cuenta['bytes_signos']} B")

for nombre, directo in (("enlaza", False),
                        ("enlaza-directo", True)):
    prog = hace_enlazador.construye(directo)
    txt = open(os.path.join(ECO, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == prog.signos(), nombre
    compila_signos(nombre, txt, os.path.join(ECO, nombre))
    print(f"{nombre}: {len(prog.nodes) + 1} nodos, "
          f"{len(prog.signos().encode())} B signos, "
          f"{os.path.getsize(os.path.join(ECO, nombre))} B ELF")


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v35-{nombre}{sufijo}"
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


def enlaza(datos, nombre="paquete"):
    ruta = f"/tmp/void-v35-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


for nombre in ("audita", "resumen", "suma-vec",
               "matriz-vec", "hash-vec"):
    datos = hace_enlazador.paquete_desde_disco(nombre)
    r, salida = enlaza(datos, nombre)
    esperado, elegidos = modulos.compone(modulos.lee_app(nombre))
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    print(f"{nombre}: enlaza byte a byte vs oraculo")

for nombre in ("matriz-vec", "hash-vec"):
    with tempfile.TemporaryDirectory() as td:
        shutil.copytree(modulos.MOD, os.path.join(td, "mod"))
        cfg = os.path.join(td, "directo.cfg")
        escribe(cfg, (
            "VOID-ENLACE-DIRECTO1\n"
            f"mod/{nombre}.app\n"
            f"mod/{nombre}.main.signos\n"
            "mod/manifiesto.eco\nmod/\ncompuesto.signos\n"
        ).encode())
        r = corre([DIRECTO, cfg], ok=False, cwd=td)
        assert r.returncode == 0, (nombre, r.stdout)
        assert open(os.path.join(td, "compuesto.signos"),
                    "rb").read() == open(
                        os.path.join(ECO, nombre + ".signos"),
                        "rb").read(), nombre
    print(f"enlaza-directo v35: {nombre} byte a byte")


def esperado_matriz(m, stride, patron="app"):
    total = m * stride
    A = [0] * total
    B = [0] * total
    for i in range(m):
        for j in range(m):
            idx = i * stride + j
            if patron == "app":
                plano = i * m + j
                A[idx] = plano % 97 + 1
                B[idx] = plano % 89 + 1
            else:
                A[idx] = (idx * 37 + 11) % 100003
                B[idx] = (idx * 91 + 7) % 99991
    C = [0] * total
    for i in range(m):
        for k in range(m):
            a = A[i * stride + k]
            for j in range(m):
                C[i * stride + j] = (
                    C[i * stride + j] +
                    a * B[k * stride + j]) & MASCARA32
    return C


app_matriz = compila_signos(
    "matriz-vec-app",
    open(os.path.join(ECO, "matriz-vec.signos"),
         encoding="utf-8").read())
C = esperado_matriz(256, 256)
esperado = [str(sum(C)), str(C[0]),
            str(C[128 * 256 + 128]), str(C[-1])]
salida = corre([app_matriz]).stdout.split()
assert salida == esperado, (salida, esperado)
print(f"matriz-vec app exacta m=256: suma {esperado[0]}")


def cubeta(clave, mascara):
    x = (clave * modulos.HASH_MUL1) & MASCARA32
    x ^= modulos.HASH_XOR
    x = (x * modulos.HASH_MUL2) & MASCARA32
    return x & mascara


def esperado_hash(claves, cap):
    mascara = cap - 1
    cubetas = [cubeta(k, mascara) for k in claves]
    tabla = [0] * cap
    colisiones = 0
    for i, (clave, slot) in enumerate(zip(claves, cubetas)):
        while tabla[slot] and (tabla[slot] & MASCARA32) != clave:
            colisiones += 1
            slot = (slot + 1) & mascara
        tabla[slot] = clave | (i << 32)
    hallados = sondeos = 0
    for i, (clave, slot) in enumerate(zip(claves, cubetas)):
        while True:
            entrada = tabla[slot]
            if not entrada:
                break
            if (entrada & MASCARA32) == clave:
                if entrada >> 32 == i:
                    hallados += 1
                break
            sondeos += 1
            slot = (slot + 1) & mascara
    return [str(len(claves)), str(colisiones),
            str(hallados), str(sondeos)]


def claves_app(n):
    estado = 1442695040888963407
    claves = []
    for _ in range(n):
        estado = (estado * 6364136223846793005 +
                  1442695040888963407) & ((1 << 64) - 1)
        claves.append((estado >> 32) or 1)
    return claves


app_hash = compila_signos(
    "hash-vec-app",
    open(os.path.join(ECO, "hash-vec.signos"),
         encoding="utf-8").read())
esperado = esperado_hash(claves_app(1000000), 2097152)
salida = corre([app_hash]).stdout.split()
assert salida == esperado, (salida, esperado)
print(f"hash-vec app exacta n=1000000: {esperado}")


def paquete_custom(app_linea, main):
    mods = []
    for linea in open(os.path.join(modulos.MOD, "manifiesto.eco"),
                      encoding="utf-8").read().splitlines():
        if not linea or linea.startswith("#"):
            continue
        archivo = linea.split("|")[2]
        mods.append((linea, open(
            os.path.join(modulos.MOD, archivo), "rb").read()))
    return hace_enlazador.paquete(
        app_linea, (main.signos() + "\n").encode("utf-8"), mods)


def variante(nombre, app_linea, main, esperado):
    campos = app_linea.split("|")
    app = dict(nombre=campos[0], version=campos[1],
               llaves=campos[2], dependencias=campos[3],
               externos=campos[4], nodos_main=main.nodes)
    compuesto, elegidos = modulos.compone(app)
    r, salida = enlaza(paquete_custom(app_linea, main), nombre)
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (compuesto + "\n").encode(), nombre
    ruta = compila_signos(nombre, salida.decode("utf-8"))
    salida = corre([ruta]).stdout.split()
    assert salida == esperado, (nombre, salida, esperado)
    print(f"variante {nombre}: byte a byte y exacta {esperado}")


def main_matriz(m, stride):
    total = m * stride
    a_off, b_off, c_off = 64, 64 + total * 4, 64 + 2 * total * 4
    p = modulos.F()
    p.n("ARENA", 0, 0)
    p.const(7, c_off + total * 4 + 64).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, total)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.n("MOV", 5, 1)
    p.const(7, stride).n("MOD", 5, 7)
    p.const(7, m).n("CMP", 5, 7).salto("JAE", "sig")
    p.n("MOV", 5, 1)
    p.const(7, 37).n("MUL", 5, 7)
    p.const(7, 11).n("ADD", 5, 7)
    p.const(7, 100003).n("MOD", 5, 7)
    for byte in range(4):
        p.n("MOV", 6, 5)
        p.n("STORE8X", 6, voidc.pack_x(0, 1, 4, a_off + byte))
        if byte < 3:
            p.const(7, 8).n("SHR", 5, 7)
    p.n("MOV", 5, 1)
    p.const(7, 91).n("MUL", 5, 7)
    p.const(7, 7).n("ADD", 5, 7)
    p.const(7, 99991).n("MOD", 5, 7)
    for byte in range(4):
        p.n("MOV", 6, 5)
        p.n("STORE8X", 6, voidc.pack_x(0, 1, 4, b_off + byte))
        if byte < 3:
            p.const(7, 8).n("SHR", 5, 7)
    p.etiqueta("sig")
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    modulos._campo_ptr(p, 0, a_off)
    modulos._campo_ptr(p, 8, b_off)
    modulos._campo_ptr(p, 16, c_off)
    modulos._campo_val(p, 24, m)
    modulos._campo_val(p, 32, stride)
    p.llama_externo(0).n("PRINT", 3)
    p.const(7, 16).n("ADD", 7, 0).n("LOAD64", 2, 7)
    indices = [0, total - 1] if total else []
    if m:
        indices.insert(1, (m // 2) * stride + m // 2)
    for indice in indices:
        p.const(1, indice)
        p.n("LOAD64X", 5, voidc.pack_x(2, 1, 4, 0))
        p.const(7, MASCARA32).n("AND", 5, 7).n("PRINT", 5)
    p.const(7, 0).n("EXIT", 7)
    return p


for m, stride in ((0, 16), (1, 16), (3, 16), (16, 16),
                  (17, 32), (63, 64)):
    C = esperado_matriz(m, stride, "variante")
    esperado = [str(sum(C))]
    if C:
        esperado += [str(C[0]),
                     str(C[(m // 2) * stride + m // 2]),
                     str(C[-1])]
    variante(
        f"matriz-{m}-{stride}",
        "app1|1.0.0|-|matriz-vec>=1.0.0,<2.0.0|"
        f"matriz-vec.multiplica@{SIG_MATRIZ}",
        main_matriz(m, stride), esperado)


def main_hash(n, cap):
    claves_off = 64
    cubetas_off = claves_off + n * 4
    tabla_off = cubetas_off + n * 4
    p = modulos.F()
    p.n("ARENA", 0, 0)
    p.const(7, tabla_off + cap * 8 + 64).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, n)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.n("MOV", 5, 1)
    p.const(7, 37).n("MUL", 5, 7)
    p.const(7, 251).n("MOD", 5, 7)
    p.const(7, 1).n("ADD", 5, 7)
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 4, claves_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    modulos._campo_ptr(p, 0, claves_off)
    modulos._campo_ptr(p, 8, cubetas_off)
    modulos._campo_ptr(p, 16, tabla_off)
    modulos._campo_val(p, 24, n)
    modulos._campo_val(p, 32, cap)
    modulos._campo_val(p, 40, cap - 1)
    p.llama_externo(0).n("PRINT", 3)
    p.llama_externo(1).n("PRINT", 3)
    p.llama_externo(2).n("PRINT", 3).n("PRINT", 6)
    p.const(7, 0).n("EXIT", 7)
    return p


for n, cap in ((0, 16), (1, 16), (7, 16), (8, 16), (9, 32),
               (1000, 2048)):
    claves = [(i * 37) % 251 + 1 for i in range(n)]
    variante(
        f"hash-{n}-{cap}",
        "app1|1.0.0|-|hash-vec>=1.0.0,<2.0.0|"
        f"hash-vec.cubetas@{SIG_CUBETAS},"
        "hash-vec.inserta@0p>3c!124567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
        "hash-vec.busca@0p>3c6c!12457#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1",
        main_hash(n, cap), esperado_hash(claves, cap))


def linea_modulo(nombre, frag, exporta):
    datos = (frag.signos() + "\n").encode("utf-8")
    contrato = ";".join(
        e.split("=", 1)[0] + "@" + e.split("@", 1)[1]
        for e in exporta.split(","))
    return "|".join([
        nombre, "1.0.0", f"{nombre}-1.0.0.mod.signos", str(
            len(frag.nodes)), str(len(datos)),
        f"{modulos.fnv1a64(datos):016x}", "-", "-",
        exporta, "-", contrato]), datos


def paquete_sintetico(mods, deps, externos, main):
    app = f"app1|1.0.0|-|{deps}|{externos}"
    return hace_enlazador.paquete(
        app, (main.signos() + "\n").encode("utf-8"), mods)


def main_llama():
    p = modulos.F()
    p.const(0, 0).llama_externo(0)
    p.n("PRINT", 3).const(7, 0).n("EXIT", 7)
    return p


casos = {}
# SIMD en el cuerpo sin parte vectorial en la firma.
casos["matriz-sin-vector"] = paquete_sintetico(
    [linea_modulo("matriz-vec", modulos.mod_matriz_vec(),
                  "multiplica=1@0p>3s!124567")],
    "matriz-vec>=1.0.0,<2.0.0",
    "matriz-vec.multiplica@0p>3s!124567", main_llama())
casos["cubetas-sin-vector"] = paquete_sintetico(
    [linea_modulo("hash-vec", modulos.mod_hash_vec(),
                  "cubetas=1@0p>3c!124567,"
                  "inserta=2@0p>3c!124567,"
                  "busca=3@0p>3c6c!12457")],
    "hash-vec>=1.0.0,<2.0.0",
    "hash-vec.cubetas@0p>3c!124567", main_llama())
# Importador espera pisa vectorial menor que la exportada.
casos["firma-no-calza"] = paquete_sintetico(
    [linea_modulo("matriz-vec", modulos.mod_matriz_vec(),
                  f"multiplica=1@{SIG_MATRIZ}")],
    "matriz-vec>=1.0.0,<2.0.0",
    "matriz-vec.multiplica@0p>3s!124567~>!0123", main_llama())
# Cuerpo que pisa el descriptor preservado r0.
p = modulos.F()
p.etiqueta("multiplica").const(0, 1).const(3, 42).n("RET")
casos["pisa-descriptor"] = paquete_sintetico(
    [linea_modulo("matriz-vec", p,
                  f"multiplica=1@{SIG_MATRIZ}")],
    "matriz-vec>=1.0.0,<2.0.0",
    f"matriz-vec.multiplica@{SIG_MATRIZ}", main_llama())

for nombre, datos in casos.items():
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split() == ["28"], (nombre, r.stdout)
    assert salida == datos, nombre
print(f"rechazos biblioteca v35 codigo 28 archivo intacto "
      f"en {len(casos)} casos")


def frag_matriz_escalar():
    # Mismo descriptor y salida que matriz-vec, i-k-j u32
    # escalar: rival honesto del bench, sin parte vectorial.
    p = modulos.F()
    p.etiqueta("multiplica")
    p.const(1, 0)
    modulos._carga_desc(p, 4, 24)
    modulos._carga_desc(p, 5, 32)
    p.n("MOV", 6, 4).n("MUL", 6, 5)
    modulos._carga_desc(p, 2, 16)
    p.etiqueta("cero").n("CMP", 1, 6).salto("JAE", "i_ini")
    p.const(7, 0)
    p.n("STORE64X", 7, voidc.pack_x(2, 1, 4, 0))
    p.const(7, 2).n("ADD", 1, 7).salto("JMP", "cero")
    p.etiqueta("i_ini").const(1, 0)
    p.etiqueta("i")
    modulos._carga_desc(p, 7, 24).n("CMP", 1, 7)
    p.salto("JAE", "suma_ini")
    p.const(2, 0)
    p.etiqueta("k")
    modulos._carga_desc(p, 7, 24).n("CMP", 2, 7)
    p.salto("JAE", "i_sig")
    modulos._carga_desc(p, 7, 32)
    p.n("MOV", 6, 1).n("MUL", 6, 7).n("ADD", 6, 2)
    modulos._carga_desc(p, 7, 0)
    p.n("LOAD64X", 6, voidc.pack_x(7, 6, 4, 0))
    p.const(7, MASCARA32).n("AND", 6, 7)
    p.const(3, 0)
    p.etiqueta("j")
    modulos._carga_desc(p, 7, 24).n("CMP", 3, 7)
    p.salto("JAE", "k_sig")
    modulos._carga_desc(p, 7, 32)
    p.n("MOV", 5, 2).n("MUL", 5, 7).n("ADD", 5, 3)
    modulos._carga_desc(p, 7, 8)
    p.n("LOAD64X", 4, voidc.pack_x(7, 5, 4, 0))
    p.const(7, MASCARA32).n("AND", 4, 7).n("MUL", 4, 6)
    modulos._carga_desc(p, 7, 32)
    p.n("MOV", 5, 1).n("MUL", 5, 7).n("ADD", 5, 3)
    modulos._carga_desc(p, 7, 16)
    p.n("LOAD64X", 7, voidc.pack_x(7, 5, 4, 0))
    p.n("ADD", 4, 7)
    p.const(7, MASCARA32).n("AND", 4, 7)
    modulos._carga_desc(p, 7, 16)
    p.n("PUSH", 6)              # A[i,k] vive en r6
    for byte in range(4):
        p.n("MOV", 6, 4)
        p.n("STORE8X", 6, voidc.pack_x(7, 5, 4, byte))
        if byte < 3:
            p.const(7, 8).n("SHR", 4, 7)
            modulos._carga_desc(p, 7, 16)
    p.n("POP", 6)
    p.const(7, 1).n("ADD", 3, 7).salto("JMP", "j")
    p.etiqueta("k_sig")
    p.const(7, 1).n("ADD", 2, 7).salto("JMP", "k")
    p.etiqueta("i_sig")
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "i")
    p.etiqueta("suma_ini").const(3, 0).const(1, 0)
    modulos._carga_desc(p, 4, 24)
    modulos._carga_desc(p, 5, 32)
    p.n("MOV", 6, 4).n("MUL", 6, 5)
    modulos._carga_desc(p, 2, 16)
    p.etiqueta("suma").n("CMP", 1, 6).salto("JAE", "fin")
    p.n("LOAD64X", 7, voidc.pack_x(2, 1, 4, 0))
    p.const(4, MASCARA32).n("AND", 7, 4).n("ADD", 3, 7)
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "suma")
    p.etiqueta("fin").n("RET")
    return p


datos_esc = paquete_sintetico(
    [linea_modulo("matriz-vec", frag_matriz_escalar(),
                  "multiplica=1@0p>3s!124567")],
    "matriz-vec>=1.0.0,<2.0.0",
    "matriz-vec.multiplica@0p>3s!124567",
    modulos.app_matriz_vec())
r, salida_esc = enlaza(datos_esc, "matriz-escalar")
assert r.returncode == 0, r.stdout
app_matriz_esc = compila_signos(
    "matriz-escalar-app", salida_esc.decode("utf-8"))
esperado = [str(sum(esperado_matriz(256, 256))),
            str(esperado_matriz(256, 256)[0]),
            str(esperado_matriz(256, 256)[128 * 256 + 128]),
            str(esperado_matriz(256, 256)[-1])]
tiempos_vec, tiempos_esc = [], []
for _ in range(11):
    t0 = time.perf_counter()
    salida = corre([app_matriz]).stdout.split()
    tiempos_vec.append((time.perf_counter() - t0) * 1000)
    assert salida == esperado, salida
    t0 = time.perf_counter()
    salida = corre([app_matriz_esc]).stdout.split()
    tiempos_esc.append((time.perf_counter() - t0) * 1000)
    assert salida == esperado, salida
med_vec = statistics.median(tiempos_vec)
med_esc = statistics.median(tiempos_esc)
print(f"bench matriz 256 app compuesta: SIMD {med_vec:.2f} ms "
      f"contra escalar mismo API {med_esc:.2f} ms proceso "
      f"entero, {med_esc / med_vec:.2f}x, mediana "
      f"intercalada de 11")

# Bench hash completo contra Python mismo algoritmo: el
# proceso void incluye llenar claves LCG e insertar/buscar.
t0 = time.perf_counter()
esperado_py = esperado_hash(claves_app(1000000), 2097152)
ms_py = (time.perf_counter() - t0) * 1000
tiempos_hash = []
for _ in range(11):
    t0 = time.perf_counter()
    salida = corre([app_hash]).stdout.split()
    tiempos_hash.append((time.perf_counter() - t0) * 1000)
    assert salida == esperado_py, salida
med_hash = statistics.median(tiempos_hash)
print(f"bench hash 1M app compuesta: void {med_hash:.2f} ms "
      f"proceso entero contra Python {ms_py:.2f} ms en "
      f"proceso, {ms_py / med_hash:.2f}x")

corre([sys.executable, os.path.join(ECO, "verifica_v34.py")], timeout=1800)
print("regresion verifica_v34 completa verde")
entradas, cuenta = hace_eco.escribe_todo()
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v35 biblioteca SIMD tipada: todo verde")
