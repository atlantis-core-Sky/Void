#!/usr/bin/env python3
# Verifica void v34 firma vectorial SIMD tipada: la firma
# declara ~ventrada>vsalida!vpisa con tipos y ymm / z zmm y
# el enlazador EN void prueba pisa vectorial, salida
# vectorial definida en todo RET y lectura vectorial
# definida (op=, STORE, RED, CALL externo). Sin parte ~ un
# VEC/ANCHO alcanzable no enlaza; vzeroupper pisa los 8.
# Modulo suma-vec y app compuesta en el registro firmado.
# Codigo 28, archivo intacto. Oraculo espeja. Sin emojis.
import hashlib, os, shutil, statistics, struct, subprocess
import sys, tempfile, time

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
SIG = "0u>3u!457"
SIGV = "0u>3u!457~0y>1y!2"
SIGZ = "0u>3u!457~0z>1z!2"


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
    ruta = f"/tmp/void-v34-{nombre}"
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
    ruta = f"/tmp/void-v34-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v34-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


for nombre in ("audita", "resumen", "suma-vec"):
    datos = hace_enlazador.paquete_desde_disco(nombre)
    r, salida = enlaza(datos, nombre)
    esperado, elegidos = modulos.compone(modulos.lee_app(nombre))
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    print(f"{nombre}: enlaza byte a byte vs oraculo")
with tempfile.TemporaryDirectory() as td:
    shutil.copytree(modulos.MOD, os.path.join(td, "mod"))
    cfg = os.path.join(td, "directo.cfg")
    escribe(cfg, b"VOID-ENLACE-DIRECTO1\nmod/suma-vec.app\n"
                 b"mod/suma-vec.main.signos\n"
                 b"mod/manifiesto.eco\nmod/\ncompuesto.signos\n")
    r = corre([DIRECTO, cfg], ok=False, cwd=td)
    assert r.returncode == 0, r.stdout
    assert open(os.path.join(td, "compuesto.signos"),
                "rb").read() == open(
                    os.path.join(ECO, "suma-vec.signos"),
                    "rb").read()
print("enlaza-directo v34: suma-vec byte a byte")

# App suma-vec compuesta corre exacta en tamanos borde.
app_vec = compila_signos(
    "suma-vec-app",
    open(os.path.join(ECO, "suma-vec.signos"),
         encoding="utf-8").read())
for n in (1, 3, 4, 5, 10, 1000, 100003):
    valores = [(i * 2654435761) % 1000003 for i in range(n)]
    ruta = f"/tmp/void-v34-datos-{n}"
    escribe(ruta, struct.pack(f"<{n}Q", *valores) + b"xyz")
    salida = corre([app_vec, ruta]).stdout.split()
    assert salida == [str(n), str(sum(valores))], (n, salida)
print("suma-vec app exacta: n=1,3,4,5,10,1000,100003 + resto")


def linea_modulo(nombre, version, frag, deps="-",
                 exporta=f"f=1@{SIG}", externos="-", caps="-"):
    datos = (frag.signos() + "\n").encode("utf-8")
    contrato = ";".join(
        e.split("=", 1)[0] + "@" + e.split("@", 1)[1]
        for e in exporta.split(",") if "@" in e) \
        or "contrato sintetico v34"
    linea = "|".join([
        nombre, version, f"{nombre}-{version}.mod.signos",
        str(len(frag.nodes)), str(len(datos)),
        f"{modulos.fnv1a64(datos):016x}", caps, deps, exporta,
        externos, contrato])
    return linea, datos


def main_llama(firma=SIG, ancho=False):
    p = modulos.F()
    if ancho:
        p.n("ANCHO", 4, voidc.pack_ancho_reg("DETECTA", 0))
    p.const(0, 7)
    if firma == SIGV:
        p.n("VEC", 0, voidc.pack_vec_reg("BCASTQ", 0))
    if firma == SIGZ:
        p.n("ANCHO", 0, voidc.pack_ancho_reg("BCASTQ", 0))
    p.llama_externo(0)
    p.n("PRINT", 3).const(7, 0).n("EXIT", 7)
    return p


def paquete(mods, deps="m>=1.0.0,<2.0.0", llaves="-",
            externos=f"m.f@{SIG}", main=None):
    app = f"app1|1.0.0|{llaves}|{deps}|{externos}"
    main = main or main_llama()
    return app, hace_enlazador.paquete(
        app, (main.signos() + "\n").encode("utf-8"), mods)


def oraculo(app_linea, main, mods):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifiesto.eco"), "w") as f:
            for linea, datos in mods:
                f.write(linea + "\n")
                escribe(os.path.join(d, linea.split("|")[2]), datos)
        c = app_linea.split("|")
        app = dict(nombre=c[0], version=c[1], llaves=c[2],
                   dependencias=c[3], externos=c[4],
                   nodos_main=main.nodes)
        return modulos.compone(app, d)


def variante(nombre, mods, deps="m>=1.0.0,<2.0.0", llaves="-",
             externos=f"m.f@{SIG}", main=None, corre_esperado=None):
    main = main or main_llama()
    app, datos = paquete(mods, deps, llaves, externos, main)
    esperado, elegidos = oraculo(app, main, mods)
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    if corre_esperado is not None:
        ruta = compila_signos(nombre, salida.decode("utf-8"))
        assert corre([ruta]).stdout.strip() == corre_esperado, nombre
    print(f"variante {nombre}: byte a byte vs oraculo")
    return salida


def frag(*pasos):
    p = modulos.F()
    p.etiqueta("f")
    for paso in pasos:
        paso(p)
    return p


# Entrada/salida ymm: MOV v1=v0, RED a escalar.
variante("ymm-entrada-salida", [linea_modulo(
    "m", "1.0.0", frag(
        lambda q: q.n("VEC", 1, voidc.pack_vec_reg("MOV", 0))
        .n("VEC", 3, voidc.pack_vec_reg("REDQ", 1)).n("RET")),
    exporta=f"f=1@{SIGV}")],
    externos=f"m.f@{SIGV}", main=main_llama(SIGV),
    corre_esperado="28")
# Entrada/salida zmm con DETECTA dentro del fragmento.
variante("zmm-entrada-salida", [linea_modulo(
    "m", "1.0.0", frag(
        lambda q: q.n("ANCHO", 4,
                      voidc.pack_ancho_reg("DETECTA", 0))
        .n("ANCHO", 1, voidc.pack_ancho_reg("MOV", 0))
        .n("ANCHO", 3, voidc.pack_ancho_reg("REDQ", 1))
        .n("RET")),
    exporta=f"f=1@{SIGZ}")],
    externos=f"m.f@{SIGZ}", main=main_llama(SIGZ, ancho=True),
    corre_esperado="56")
# Solo vpisa, sin entrada/salida vectorial.
variante("solo-vpisa", [linea_modulo(
    "m", "1.0.0", frag(
        lambda q: q.n("VEC", 0, voidc.pack_vec_reg("ZERO", 0))
        .n("VEC", 1, voidc.pack_vec_reg("BCASTQ", 0))
        .n("VEC", 0, voidc.pack_vec_reg("ADDQ", 1))
        .n("VEC", 3, voidc.pack_vec_reg("REDQ", 0)).n("RET")),
    exporta="f=1@0u>3u!457~>!01")],
    externos="m.f@0u>3u!457~>!01", corre_esperado="28")
# Vsalida definida en ambas ramas.
p = modulos.F()
p.etiqueta("f").n("JZ", 0, p.lab("cero"))
p.n("VEC", 1, voidc.pack_vec_reg("BCASTQ", 0))
p.salto("JMP", "fin")
p.etiqueta("cero").n("VEC", 1, voidc.pack_vec_reg("ZERO", 0))
p.etiqueta("fin")
p.n("VEC", 3, voidc.pack_vec_reg("REDQ", 1)).n("RET")
variante("vsalida-ambas-ramas", [linea_modulo(
    "m", "1.0.0", p, exporta="f=1@0u>3u!457~>1y!")],
    externos="m.f@0u>3u!457~>1y!", corre_esperado="28")
# Externo vectorial: n define v1, m lo reduce.
firma_ext = "0u>3u!457~>1y!2"
variante("externo-vectorial", [
    linea_modulo("m", "1.0.0", frag(
        lambda q: q.llama_externo(0)
        .n("VEC", 3, voidc.pack_vec_reg("REDQ", 1)).n("RET")),
        deps="n>=1.0.0,<2.0.0",
        exporta=f"f=1@{firma_ext}",
        externos=f"n.g@{firma_ext}"),
    linea_modulo("n", "1.0.0", frag(
        lambda q: q.n("VEC", 1, voidc.pack_vec_reg("BCASTQ", 0))
        .const(3, 42).n("RET")),
        exporta=f"g=1@{firma_ext}")],
    externos=f"m.f@{firma_ext}", corre_esperado="28")

# Rechazos codigo 28, archivo intacto.
casos = {}


def caso(nombre, mods, deps="m>=1.0.0,<2.0.0", llaves="-",
         externos=f"m.f@{SIG}", main=None):
    casos[nombre] = paquete(mods, deps, llaves, externos, main)


caso("simd-sin-parte", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.n("VEC", 0, 0).const(3, 42).n("RET")))])
caso("vpisa-no-declara", [linea_modulo(
    "m", "1.0.0", frag(
        lambda q: q.n("VEC", 1, voidc.pack_vec_reg("ZERO", 0))
        .const(3, 42).n("RET")),
    exporta="f=1@0u>3u!457~>!0")],
    externos="m.f@0u>3u!457~>!0")
caso("upper-sin-todos", [linea_modulo(
    "m", "1.0.0", frag(
        lambda q: q.n("VEC", 0, voidc.pack_vec_reg("ZERO", 0))
        .n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
        .const(3, 42).n("RET")),
    exporta="f=1@0u>3u!457~>!01")],
    externos="m.f@0u>3u!457~>!01")
p = modulos.F()
p.etiqueta("f").n("JZ", 0, p.lab("fin"))
p.n("VEC", 1, voidc.pack_vec_reg("ZERO", 0))
p.etiqueta("fin").const(3, 42).n("RET")
caso("vsalida-condicional", [linea_modulo(
    "m", "1.0.0", p, exporta="f=1@0u>3u!457~>1y!")],
    externos="m.f@0u>3u!457~>1y!")
caso("vsalida-nunca", [linea_modulo(
    "m", "1.0.0", frag(lambda q: q.const(3, 42).n("RET")),
    exporta="f=1@0u>3u!457~>1y!")],
    externos="m.f@0u>3u!457~>1y!")
caso("lectura-sin-definir", [linea_modulo(
    "m", "1.0.0", frag(
        lambda q: q.n("VEC", 3, voidc.pack_vec_reg("REDQ", 0))
        .n("RET")),
    exporta="f=1@0u>3u!457~>!0")],
    externos="m.f@0u>3u!457~>!0")
caso("op-destino-sin-definir", [linea_modulo(
    "m", "1.0.0", frag(
        lambda q: q.n("VEC", 0, voidc.pack_vec_reg("ADDQ", 1))
        .n("VEC", 3, voidc.pack_vec_reg("REDQ", 0)).n("RET")),
    exporta="f=1@0u>3u!457~1y>0y!")],
    externos="m.f@0u>3u!457~1y>0y!")
caso("ancho-desde-ymm", [linea_modulo(
    "m", "1.0.0", frag(
        lambda q: q.n("ANCHO", 4,
                      voidc.pack_ancho_reg("DETECTA", 0))
        .n("ANCHO", 1, voidc.pack_ancho_reg("MOV", 0))
        .n("ANCHO", 3, voidc.pack_ancho_reg("REDQ", 1))
        .n("RET")),
    exporta="f=1@0u>3u!457~0y>1z!2")],
    externos="m.f@0u>3u!457~0y>1z!2")
caso("externo-vpisa-mas", [
    linea_modulo("m", "1.0.0", frag(
        lambda q: q.llama_externo(0).n("RET")),
        deps="n>=1.0.0,<2.0.0",
        exporta="f=1@0u>3u!457~>!0",
        externos="n.g@0u>3u!457~>!01"),
    linea_modulo("n", "1.0.0", frag(
        lambda q: q.n("VEC", 1, voidc.pack_vec_reg("ZERO", 0))
        .const(3, 42).n("RET")),
        exporta="g=1@0u>3u!457~>!01")],
    externos="m.f@0u>3u!457~>!0")
caso("externo-ventrada-sin-definir", [
    linea_modulo("m", "1.0.0", frag(
        lambda q: q.llama_externo(0).n("RET")),
        deps="n>=1.0.0,<2.0.0",
        externos="n.g@0u>3u!457~0y>1y!2"),
    linea_modulo("n", "1.0.0", frag(
        lambda q: q.n("VEC", 1, voidc.pack_vec_reg("MOV", 0))
        .const(3, 42).n("RET")),
        exporta="g=1@0u>3u!457~0y>1y!2")])
caso("paquete-simd-imposible", [linea_modulo(
    "m", "1.0.0", frag(
        lambda q: q.n("VEC", 0, 999).const(3, 42).n("RET")),
    exporta="f=1@0u>3u!457~>!0")],
    externos="m.f@0u>3u!457~>!0")
for nombre, firma in (
        ("tipo-vector-imposible", "0u>3u!457~0x>1y!2"),
        ("registro-vector-repetido", "0u>3u!457~0y>0y!2"),
        ("parte-vectorial-vacia", "0u>3u!457~>!"),
        ("separador-vectorial-mal", "0u>3u!457~0y!1y>2")):
    caso(nombre, [linea_modulo(
        "m", "1.0.0", frag(lambda q: q.const(3, 42).n("RET")),
        exporta=f"f=1@{firma}")], externos=f"m.f@{firma}")

for nombre, (app, datos) in casos.items():
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split() == ["28"], (nombre, r.stdout)
    assert salida == datos, nombre
print(f"rechazos firma vectorial codigo 28 archivo intacto "
      f"en {len(casos)} casos")

# Oraculo espeja rechazos clave directamente.
for nombre, nodos, firma in (
        ("vpisa", frag(
            lambda q: q.n("VEC", 1, 0).const(3, 42)
            .n("RET")).nodes, "0u>3u!457~>!0"),
        ("lectura", frag(
            lambda q: q.n("VEC", 3,
                          voidc.pack_vec_reg("REDQ", 0))
            .n("RET")).nodes, "0u>3u!457~>!0"),
        ("ancho", frag(
            lambda q: q.n("ANCHO", 4,
                          voidc.pack_ancho_reg("DETECTA", 0))
            .n("ANCHO", 1, voidc.pack_ancho_reg("MOV", 0))
            .const(3, 42).n("RET")).nodes,
         "0u>3u!457~0y>1z!2")):
    try:
        modulos.verifica_cuerpo(nodos, 1, firma, [], nombre)
        raise AssertionError(nombre)
    except modulos.ErrorModulo:
        pass
for firma in ("0u>3u!457~0x>1y!2", "0u>3u!457~>!"):
    try:
        modulos.valida_firma(firma)
        raise AssertionError(firma)
    except modulos.ErrorModulo:
        pass
print("oraculo Python espeja rechazos vectoriales")

# Bench honesto: app suma-vec compuesta contra el mismo
# modulo en escalar, archivo de 4M u64, proceso entero.
def frag_suma_escalar():
    q = modulos.F()
    q.etiqueta("suma").const(3, 0).const(2, 0)
    q.etiqueta("lee").n("CMP", 2, 1).salto("JAE", "fin")
    q.n("LOAD64X", 5, voidc.pack_x(0, 2, 8, 0))
    q.n("ADD", 3, 5)
    q.const(7, 1).n("ADD", 2, 7).salto("JMP", "lee")
    q.etiqueta("fin").n("RET")
    return q


mods_esc = [linea_modulo(
    "suma-vec", "1.0.0", frag_suma_escalar(),
    exporta="suma=1@0p1u>3s!2457")]
main_vec = modulos.app_suma_vec()
app_esc, datos_esc = paquete(
    mods_esc, deps="suma-vec>=1.0.0,<2.0.0", llaves="disco.leer",
    externos="suma-vec.suma@0p1u>3s!2457", main=main_vec)
r, salida_esc = enlaza(datos_esc, "suma-escalar")
assert r.returncode == 0, r.stdout
app_esc_bin = compila_signos("suma-escalar-app",
                             salida_esc.decode("utf-8"))
n = 4000000
valores = [(i * 2654435761) % 1000003 for i in range(n)]
ruta_datos = "/tmp/void-v34-datos-bench"
escribe(ruta_datos, struct.pack(f"<{n}Q", *valores))
esperado = [str(n), str(sum(valores))]
tiempos_vec, tiempos_esc = [], []
for _ in range(11):
    t0 = time.perf_counter()
    salida = corre([app_vec, ruta_datos]).stdout.split()
    tiempos_vec.append((time.perf_counter() - t0) * 1000)
    assert salida == esperado, salida
    t0 = time.perf_counter()
    salida = corre([app_esc_bin, ruta_datos]).stdout.split()
    tiempos_esc.append((time.perf_counter() - t0) * 1000)
    assert salida == esperado, salida
med_vec = statistics.median(tiempos_vec)
med_esc = statistics.median(tiempos_esc)
print(f"bench suma 4M u64 app compuesta: SIMD {med_vec:.2f} ms "
      f"contra escalar {med_esc:.2f} ms proceso entero, "
      f"{med_esc / med_vec:.2f}x, mediana intercalada de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v33.py")], timeout=1800)
print("regresion verifica_v33 completa verde")
entradas, cuenta = hace_eco.escribe_todo()
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v34 firma vectorial SIMD tipada: todo verde")
