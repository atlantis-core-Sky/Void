#!/usr/bin/env python3
# Verifica void v47 escaneo vectorial u8 en la guarda:
# ademas de v45 (r0, U, punteros), la guarda escanea cada
# elemento de arreglos de entrada R/X con contenido
# =min-max declarado (1/2/4/8 B, 2/4 byte a byte); W es
# salida y no se escanea. Viola -> EXIT 29 sin cuerpo.
# Oraculo espejo byte a byte, punto fijo doble y
# regresion v45. Sin emojis.
import hashlib, os, shutil, statistics, subprocess, sys
import tempfile, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_enlazador, modulos

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
ENLAZA = os.path.join(ECO, "enlaza")
DIRECTO = os.path.join(ECO, "enlaza-directo")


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
    ruta = f"/tmp/void-v47-{nombre}"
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
    ruta = f"/tmp/void-v47-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v47-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


# Las 11 apps: guardas incluidas, byte a byte vs oraculo.
for nombre in ("audita", "resumen", "suma-vec", "matriz-vec",
               "hash-vec", "ordena-radix", "suma-ancha",
               "filtro-columna", "pool-lote", "filtro-u8",
               "pool-lote-ancho"):
    datos = hace_enlazador.paquete_desde_disco(nombre)
    r, salida = enlaza(datos, nombre)
    esperado, elegidos = modulos.compone(modulos.lee_app(nombre))
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    print(f"{nombre}: enlaza byte a byte vs oraculo")

# Directo de disco con guardas byte a byte.
with tempfile.TemporaryDirectory() as td:
    shutil.copytree(modulos.MOD, os.path.join(td, "mod"))
    cfg = os.path.join(td, "directo.cfg")
    escribe(cfg, (
        "VOID-ENLACE-DIRECTO1\n"
        "mod/pool-lote-ancho.app\n"
        "mod/pool-lote-ancho.main.signos\n"
        "mod/manifiesto.eco\nmod/\ncompuesto.signos\n"
    ).encode())
    r = corre([DIRECTO, cfg], ok=False, cwd=td)
    assert r.returncode == 0, r.stdout
    assert open(os.path.join(td, "compuesto.signos"),
                "rb").read() == open(
                    os.path.join(ECO, "pool-lote-ancho.signos"),
                    "rb").read()
print("enlaza-directo v47: pool-lote-ancho byte a byte")

# App real con guarda corre exacta: filtro-u8 1M.
app_filtro = compila_signos(
    "filtro-u8-app",
    open(os.path.join(ECO, "filtro-u8.signos"),
         encoding="utf-8").read())
salida = corre([app_filtro]).stdout.split()
assert salida == ["1000000", "66006", "429040475253",
                  "5000081", "7999970"], salida
print("filtro-u8 con escaneo vectorial corre exacto 1M")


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


# Contenido: descriptor campo0 ptr a arreglo en arena+128,
# campo1 U = n. El cuerpo devuelve 42 sin tocar r1:
# imprimir 42 y 123 prueba que la guarda preserva registros.
def paquete_contenido(sig, valores, elem, ptr_nulo=False):
    p = modulos.F()
    p.etiqueta("f").const(3, 42).n("RET")
    main = modulos.F()
    main.n("ARENA", 0, 0)
    main.const(7, 8192).n("ALLOC", 0, 7)
    if ptr_nulo:
        modulos._campo_val(main, 0, 0)
    else:
        modulos._campo_ptr(main, 0, 128)
        for i, valor in enumerate(valores):
            for k in range(elem):
                main.const(6, 128 + i * elem + k).n("ADD", 6, 0)
                main.const(5, (valor >> (8 * k)) & 255)
                main.n("STORE8", 6, 5)
    modulos._campo_val(main, 8, len(valores))
    main.const(1, 123).llama_externo(0)
    main.n("PRINT", 3).n("PRINT", 1)
    main.const(7, 0).n("EXIT", 7)
    app = f"app1|1.0.0|-|desc>=1.0.0,<2.0.0|desc.f@{sig}"
    return hace_enlazador.paquete(
        app, (main.signos() + "\n").encode("utf-8"),
        [linea_modulo("desc", p, f"f=1@{sig}")])


def corre_contenido(nombre, sig, valores, elem, esperado,
                    **kw):
    r, salida = enlaza(
        paquete_contenido(sig, valores, elem, **kw), nombre)
    assert r.returncode == 0, (nombre, r.stdout)
    # Oraculo: mismo compuesto byte a byte.
    ruta = compila_signos(nombre + "-app",
                          salida.decode("utf-8"))
    r = corre([ruta], ok=False)
    if esperado == 29:
        assert r.returncode == 29 and not r.stdout.split(), (
            nombre, r.returncode, r.stdout)
    else:
        assert r.returncode == 0, (nombre, r.returncode)
        assert r.stdout.split() == ["42", "123"], (
            nombre, r.stdout)
    print(f"contenido {nombre}: exit {esperado}")


def sig_contenido(acceso, elem, cmin, cmax):
    return (f"0p>3u!12457#0{acceso}{elem}:c1={cmin}-{cmax}"
            "/1U0-*")


corre_contenido("u8-ok", sig_contenido("R", 1, 0, 100),
                [0, 50, 100], 1, 0)
corre_contenido("u8-alto", sig_contenido("R", 1, 0, 100),
                [0, 101], 1, 29)
corre_contenido("u8-ultimo", sig_contenido("R", 1, 0, 100),
                [100, 100, 255], 1, 29)
corre_contenido("u8-min-ok", sig_contenido("R", 1, 1, 10),
                [1, 10], 1, 0)
corre_contenido("u8-bajo", sig_contenido("R", 1, 1, 10),
                [0], 1, 29)
corre_contenido("u16-ok",
                sig_contenido("R", 2, 1000, 60000),
                [1000, 60000], 2, 0)
corre_contenido("u16-bajo",
                sig_contenido("R", 2, 1000, 60000),
                [999], 2, 29)
corre_contenido("u16-alto",
                sig_contenido("R", 2, 1000, 60000),
                [60001], 2, 29)
corre_contenido("u32-ok",
                sig_contenido("R", 4, 1, 4294967295),
                [1, 4294967295], 4, 0)
corre_contenido("u32-cero",
                sig_contenido("R", 4, 1, 4294967295),
                [7, 0], 4, 29)
corre_contenido("u64-ok", sig_contenido("R", 8, 5, 9),
                [5, 9], 8, 0)
corre_contenido("u64-bajo", sig_contenido("R", 8, 5, 9),
                [4], 8, 29)
corre_contenido("u64-alto", sig_contenido("R", 8, 5, 9),
                [10], 8, 29)
corre_contenido("x-ok", sig_contenido("X", 1, 0, 1),
                [0, 1], 1, 0)
corre_contenido("x-malo", sig_contenido("X", 1, 0, 1),
                [2], 1, 29)
# W es salida: contenido aun no producido, no se escanea.
corre_contenido("w-sin-escaneo",
                sig_contenido("W", 1, 0, 1), [200, 201], 1, 0)
# Rango vacuo 0..255 en u8: nada que probar.
corre_contenido("vacuo", sig_contenido("R", 1, 0, 255),
                [0, 255], 1, 0)
# Largo cero con puntero nulo y contenido declarado vale.
corre_contenido("cero-nulo", sig_contenido("R", 1, 0, 100),
                [], 1, 0, ptr_nulo=True)


# v47 vectorial: arreglo u8 grande llenado en corrida con
# hi, un valor malo opcional en pos. Con vpisa completo la
# guarda escanea AVX2; sin vpisa cae escalar exacto; con
# ventrada ymm0 preservada la guarda no la pisa.
def paquete_vec(n, hi, pos=None, malo=255,
                sig_extra="~>!01234567", preserva=False):
    sig = f"0p>3u!12457{sig_extra}#0R1:c1=0-{hi}/1U0-*"
    p = modulos.F()
    p.etiqueta("f")
    if preserva:
        p.n("VEC", 3, modulos.voidc.pack_vec_reg("REDQ", 0))
    else:
        p.const(3, 42)
    p.n("RET")
    main = modulos.F()
    main.n("ARENA", 0, 0)
    main.const(7, n + 4096).n("ALLOC", 0, 7)
    main.const(2, 0)
    main.etiqueta("llena").const(7, n).n("CMP", 2, 7)
    main.salto("JAE", "lleno")
    main.const(6, 128).n("ADD", 6, 0).n("ADD", 6, 2)
    main.const(5, hi).n("STORE8", 6, 5)
    main.const(7, 1).n("ADD", 2, 7).salto("JMP", "llena")
    main.etiqueta("lleno")
    if pos is not None:
        main.const(6, 128 + pos).n("ADD", 6, 0)
        main.const(5, malo).n("STORE8", 6, 5)
    modulos._campo_ptr(main, 0, 128)
    modulos._campo_val(main, 8, n)
    if preserva:
        main.const(7, 0x0101010101010101)
        main.n("VEC", 0,
               modulos.voidc.pack_vec_reg("BCASTQ", 7))
    main.const(1, 123).llama_externo(0)
    main.n("PRINT", 3).n("PRINT", 1)
    main.const(7, 0).n("EXIT", 7)
    app = f"app1|1.0.0|-|desc>=1.0.0,<2.0.0|desc.f@{sig}"
    return hace_enlazador.paquete(
        app, (main.signos() + "\n").encode("utf-8"),
        [linea_modulo("desc", p, f"f=1@{sig}")])


def corre_vec(nombre, esperado, salida_ok=None, **kw):
    r, salida = enlaza(paquete_vec(**kw), nombre)
    assert r.returncode == 0, (nombre, r.stdout)
    ruta = compila_signos(nombre + "-app",
                          salida.decode("utf-8"))
    r = corre([ruta], ok=False)
    if esperado == 29:
        assert r.returncode == 29 and not r.stdout.split(), (
            nombre, r.returncode, r.stdout)
    else:
        assert r.returncode == 0, (nombre, r.returncode)
        assert r.stdout.split() == (salida_ok or ["42", "123"]), (
            nombre, r.stdout)
    print(f"vectorial {nombre}: exit {esperado}")


corre_vec("vec-ok", 0, n=100003, hi=100)
corre_vec("vec-borde7", 29, n=64, hi=100, pos=7)
corre_vec("vec-borde15", 29, n=64, hi=100, pos=15, malo=128)
corre_vec("vec-borde23", 29, n=64, hi=100, pos=23, malo=101)
corre_vec("vec-borde31", 29, n=32, hi=100, pos=31, malo=101)
corre_vec("vec-bloque2", 29, n=100003, hi=100, pos=63)
corre_vec("vec-resto", 29, n=100003, hi=100, pos=100000,
          malo=200)
corre_vec("vec-ultimo", 29, n=100003, hi=100, pos=100002)
corre_vec("vec-activo-ok", 0, n=99991, hi=1)
corre_vec("vec-activo-bloque", 29, n=32, hi=1, pos=31, malo=2)
corre_vec("vec-activo-resto", 29, n=99991, hi=1, pos=99990,
          malo=2)
corre_vec("vec-hi127-ok", 0, n=1000, hi=127)
corre_vec("vec-hi127-malo", 29, n=1000, hi=127, pos=500,
          malo=128)
corre_vec("vec-sin-vpisa", 29, n=1000, hi=100, pos=500,
          sig_extra="")
corre_vec("vec-preserva", 0,
          salida_ok=[str(4 * 0x0101010101010101), "123"],
          n=1000, hi=100, sig_extra="~0y>!1234567",
          preserva=True)


# Bench honesto: enlazar filtro-u8 con guardas en void
# proceso entero contra componer en el oraculo Python.
datos = hace_enlazador.paquete_desde_disco("filtro-u8")
tiempos_void, tiempos_py = [], []
for _ in range(15):
    t0 = time.perf_counter()
    r, salida = enlaza(datos, "bench-filtro")
    tiempos_void.append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0
    t0 = time.perf_counter()
    modulos.compone(modulos.lee_app("filtro-u8"))
    tiempos_py.append((time.perf_counter() - t0) * 1000)
med_void = statistics.median(tiempos_void)
med_py = statistics.median(tiempos_py)
print(f"bench enlaza filtro-u8: void {med_void:.2f} ms "
      f"proceso entero contra Python {med_py:.2f} ms en "
      f"proceso, mediana intercalada de 15")

tiempos_app = []
for _ in range(11):
    t0 = time.perf_counter()
    corre([app_filtro])
    tiempos_app.append((time.perf_counter() - t0) * 1000)
print(f"bench filtro-u8 1M con escaneo vectorial: "
      f"{statistics.median(tiempos_app):.2f} ms proceso "
      f"entero, mediana de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v46.py")],
      timeout=1800)
print("regresion verifica_v46 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
