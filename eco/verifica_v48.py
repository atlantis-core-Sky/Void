#!/usr/bin/env python3
# Verifica void v48 escaneo vectorial u32/u64 en la
# guarda: columnas de rango completo con vpisa completo
# y descriptor de al menos 4 campos se escanean AVX2 por
# bloques de 32 B con acarreo por carril; extraccion por
# scratch de 32 B del descriptor restaurado. Oraculo
# espejo byte a byte, punto fijo doble y regresion v47.
# Sin emojis.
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
    ruta = f"/tmp/void-v48-{nombre}"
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
    ruta = f"/tmp/void-v48-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v48-{nombre}"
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
print("enlaza-directo v48: pool-lote-ancho byte a byte")

# App real con guarda corre exacta: filtro-u8 1M.
app_filtro = compila_signos(
    "filtro-u8-app",
    open(os.path.join(ECO, "filtro-u8.signos"),
         encoding="utf-8").read())
salida = corre([app_filtro]).stdout.split()
assert salida == ["1000000", "66006", "429040475253",
                  "5000081", "7999970"], salida
print("filtro-u8 con escaneo vectorial corre exacto 1M")

for nombre_app, esperado in (
        ("hash-vec", ["1000000", "452916", "999870",
                      "452916"]),
        ("filtro-columna", ["1000000", "66006",
                            "429040475253", "5000081",
                            "7999970"])):
    ruta_app = compila_signos(
        nombre_app + "-app",
        open(os.path.join(ECO, nombre_app + ".signos"),
             encoding="utf-8").read())
    salida = corre([ruta_app]).stdout.split()
    assert salida == esperado, (nombre_app, salida)
    print(f"{nombre_app} con escaneo u32/u64 corre exacto")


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


# v48 vectorial ancho: descriptor de 4 campos (scratch
# de extraccion restaurado: campos 2/3 salen 111/222),
# arreglo u32/u64 llenado en corrida con base valida y
# malos opcionales. Sin vpisa o con descriptor de 2
# campos cae escalar exacto; ventrada preservada no se
# pisa porque vpisa no es completo.
def paquete_ancho(n, elem, lo, hi, base, malos=(),
                  malo=0, sig_extra="~>!01234567",
                  campos_extra=True, preserva=False):
    sig = (f"0p>3u!12457{sig_extra}#0R{elem}:c1={lo}-{hi}"
           f"/1U0-*")
    if campos_extra:
        sig += "/2U111-111/3U222-222"
    p = modulos.F()
    p.etiqueta("f")
    if preserva:
        p.n("VEC", 3, modulos.voidc.pack_vec_reg("REDQ", 0))
    else:
        p.const(3, 42)
    p.n("RET")
    main = modulos.F()
    main.n("ARENA", 0, 0)
    main.const(7, 128 + n * elem + 4096).n("ALLOC", 0, 7)
    main.const(6, 128).n("ADD", 6, 0)
    main.const(2, 0)
    main.etiqueta("llena").const(7, n).n("CMP", 2, 7)
    main.salto("JAE", "lleno")
    main.const(5, base)
    main.n("STORE64X", 5,
               modulos.voidc.pack_x(6, 2, elem, 0))
    main.const(7, 1).n("ADD", 2, 7).salto("JMP", "llena")
    main.etiqueta("lleno")
    for pos in malos:
        main.const(2, pos).const(5, malo)
        main.n("STORE64X", 5,
               modulos.voidc.pack_x(6, 2, elem, 0))
    modulos._campo_ptr(main, 0, 128)
    modulos._campo_val(main, 8, n)
    modulos._campo_val(main, 16, 111)
    modulos._campo_val(main, 24, 222)
    if preserva:
        main.const(7, 0x0101010101010101)
        main.n("VEC", 0,
               modulos.voidc.pack_vec_reg("BCASTQ", 7))
    main.const(1, 123).llama_externo(0)
    main.n("PRINT", 3).n("PRINT", 1)
    main.const(6, 16).n("ADD", 6, 0).n("LOAD64", 6, 6)
    main.n("PRINT", 6)
    main.const(6, 24).n("ADD", 6, 0).n("LOAD64", 6, 6)
    main.n("PRINT", 6)
    main.const(7, 0).n("EXIT", 7)
    app = f"app1|1.0.0|-|desc>=1.0.0,<2.0.0|desc.f@{sig}"
    return hace_enlazador.paquete(
        app, (main.signos() + "\n").encode("utf-8"),
        [linea_modulo("desc", p, f"f=1@{sig}")])


def corre_ancho(nombre, esperado, salida_ok=None, **kw):
    r, salida = enlaza(paquete_ancho(**kw), nombre)
    assert r.returncode == 0, (nombre, r.stdout)
    ruta = compila_signos(nombre + "-app",
                          salida.decode("utf-8"))
    r = corre([ruta], ok=False)
    if esperado == 29:
        assert r.returncode == 29 and not r.stdout.split(), (
            nombre, r.returncode, r.stdout)
    else:
        assert r.returncode == 0, (nombre, r.returncode)
        assert r.stdout.split() == (
            salida_ok or ["42", "123", "111", "222"]), (
            nombre, r.stdout)
    print(f"ancho {nombre}: exit {esperado}")
    return ruta


corre_ancho("u32-ok", 0, n=100003, elem=4, lo=1,
            hi=4294967295, base=7)
corre_ancho("u32-cero0", 29, n=64, elem=4, lo=1,
            hi=4294967295, base=7, malos=(0,))
corre_ancho("u32-cero7", 29, n=64, elem=4, lo=1,
            hi=4294967295, base=7, malos=(7,))
corre_ancho("u32-par01", 29, n=64, elem=4, lo=1,
            hi=4294967295, base=7, malos=(0, 1))
corre_ancho("u32-par02", 29, n=64, elem=4, lo=1,
            hi=4294967295, base=7, malos=(0, 2))
corre_ancho("u32-cuatro", 29, n=64, elem=4, lo=1,
            hi=4294967295, base=7, malos=(0, 1, 2, 3))
corre_ancho("u32-resto", 29, n=100003, elem=4, lo=1,
            hi=4294967295, base=7, malos=(100002,))
corre_ancho("u32-ultimo-bloque", 29, n=100003, elem=4,
            lo=1, hi=4294967295, base=7, malos=(99999,))
corre_ancho("u32-rango-ok", 0, n=1000, elem=4, lo=1000,
            hi=60000, base=60000)
corre_ancho("u32-bajo", 29, n=1000, elem=4, lo=1000,
            hi=60000, base=1000, malos=(500,), malo=999)
corre_ancho("u32-alto", 29, n=1000, elem=4, lo=1000,
            hi=60000, base=1000, malos=(501,), malo=60001)
corre_ancho("u64-ok", 0, n=100003, elem=8, lo=5, hi=9,
            base=5)
corre_ancho("u64-bajo", 29, n=64, elem=8, lo=5, hi=9,
            base=9, malos=(3,), malo=4)
corre_ancho("u64-alto", 29, n=64, elem=8, lo=5, hi=9,
            base=9, malos=(4,), malo=10)
corre_ancho("u64-par01", 29, n=64, elem=8, lo=5, hi=9,
            base=9, malos=(0, 1), malo=10)
corre_ancho("u64-resto", 29, n=100003, elem=8, lo=5,
            hi=9, base=9, malos=(100002,), malo=10)
corre_ancho("u64-hi100", 29, n=1000, elem=8, lo=0,
            hi=100, base=100, malos=(63,), malo=101)
corre_ancho("u64-lo-grande", 29, n=1000, elem=8,
            lo=99999999999999999,
            hi=100000000000000000,
            base=99999999999999999, malos=(2,),
            malo=99999999999999998)
corre_ancho("ancho-sin-vpisa", 29, n=1000, elem=4, lo=1,
            hi=4294967295, base=7, malos=(500,),
            sig_extra="")
corre_ancho("ancho-desc-corto", 29, n=1000, elem=4,
            lo=1, hi=4294967295, base=7, malos=(500,),
            campos_extra=False)
corre_ancho("ancho-desc-corto-ok", 0, n=1000, elem=8,
            lo=5, hi=9, base=7, campos_extra=False)
corre_ancho("ancho-preserva", 0,
            salida_ok=[str(4 * 0x0101010101010101), "123",
                       "111", "222"],
            n=1000, elem=4, lo=1, hi=4294967295, base=7,
            sig_extra="~0y>!1234567", preserva=True)
app_ancho_vec = corre_ancho(
    "u32-1m-vec", 0, n=1000000, elem=4, lo=1,
    hi=4294967295, base=7)
app_ancho_esc = corre_ancho(
    "u32-1m-esc", 0, n=1000000, elem=4, lo=1,
    hi=4294967295, base=7, sig_extra="")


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

for nombre_app in ("hash-vec", "filtro-columna"):
    ruta_app = f"/tmp/void-v48-{nombre_app}-app"
    tiempos_app = []
    for _ in range(11):
        t0 = time.perf_counter()
        corre([ruta_app])
        tiempos_app.append((time.perf_counter() - t0) * 1000)
    print(f"bench {nombre_app} 1M con escaneo vectorial "
          f"u32/u64: {statistics.median(tiempos_app):.2f} "
          f"ms proceso entero, mediana de 11")

for nombre_app, ruta_app in (("u32-1m-vec", app_ancho_vec),
                             ("u32-1m-esc", app_ancho_esc)):
    tiempos_app = []
    for _ in range(11):
        t0 = time.perf_counter()
        corre([ruta_app])
        tiempos_app.append((time.perf_counter() - t0) * 1000)
    print(f"bench {nombre_app}: "
          f"{statistics.median(tiempos_app):.2f} ms proceso "
          f"entero, mediana de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v47.py")],
      timeout=1800)
print("regresion verifica_v47 completa verde")
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
