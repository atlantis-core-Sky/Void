#!/usr/bin/env python3
# Verifica void v32 tipos/contratos entre modulos: exporta
# lleva nombre=etiqueta@firma y externos modulo.exporta@firma,
# firma densa entrada>salida!pisa (0p1u>3h6s!2457). El
# enlazador EN void valida gramatica (registros crecientes
# sin repetir entre secciones, tipos p/u/b/h/s/m/c) y exige
# calce exacto esperado/exportado; tipado contra legado sin
# @ rechaza codigo 28 con archivo intacto. Oraculo Python
# espeja. Sin emojis en codigo.
import hashlib, os, shutil, statistics, subprocess, sys
import tempfile, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_enlazador, hace_signos, hace_voidc
import modulos

AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
ENLAZA = os.path.join(ECO, "enlaza")
DIRECTO = os.path.join(ECO, "enlaza-directo")
SIG = "0u>3u!457"
SIG2 = "0u>3h!457"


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
    ruta = f"/tmp/void-v32-{nombre}"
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
    ruta = f"/tmp/void-v32-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v32-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


# Apps reales tipadas: byte a byte contra oraculo y directo.
for nombre in ("audita", "resumen"):
    datos = hace_enlazador.paquete_desde_disco(nombre)
    r, salida = enlaza(datos, nombre)
    esperado, elegidos = modulos.compone(modulos.lee_app(nombre))
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    print(f"{nombre}: contratos tipados enlazan byte a byte, "
          f"elegidos " + ", ".join(
              f"{n} {e['version']}" for n, e in elegidos.items()))
with tempfile.TemporaryDirectory() as td:
    shutil.copytree(modulos.MOD, os.path.join(td, "mod"))
    cfg = os.path.join(td, "directo.cfg")
    escribe(cfg, b"VOID-ENLACE-DIRECTO1\nmod/audita.app\n"
                 b"mod/audita.main.signos\n"
                 b"mod/manifiesto.eco\nmod/\ncompuesto.signos\n")
    r = corre([DIRECTO, cfg], ok=False, cwd=td)
    assert r.returncode == 0, r.stdout
    assert open(os.path.join(td, "compuesto.signos"),
                "rb").read() == open(
                    os.path.join(ECO, "audita.signos"), "rb").read()
print("enlaza-directo tipado: audita byte a byte")


def linea_modulo(nombre, version, frag, deps="-",
                 exporta=f"f=1@{SIG}", externos="-",
                 contrato=None):
    datos = (frag.signos() + "\n").encode("utf-8")
    if contrato is None:
        contrato = ";".join(
            e.split("=", 1)[0] + "@" + e.split("@", 1)[1]
            for e in exporta.split(",") if "@" in e) \
            or "contrato sintetico v32"
    linea = "|".join([
        nombre, version, f"{nombre}-{version}.mod.signos",
        str(len(frag.nodes)), str(len(datos)),
        f"{modulos.fnv1a64(datos):016x}", "-", deps, exporta,
        externos, contrato])
    return linea, datos


def frag_const(valor=42):
    p = modulos.F()
    p.etiqueta("f").const(3, valor).n("RET")
    return p


def frag_llama(suma=1):
    p = modulos.F()
    p.etiqueta("f").llama_externo(0)
    p.const(7, suma).n("ADD", 3, 7).n("RET")
    return p


def main_llama():
    p = modulos.F()
    p.const(0, 0).llama_externo(0)
    p.n("PRINT", 3).const(7, 0).n("EXIT", 7)
    return p


def paquete(app_externos, mods, deps="m>=1.0.0,<2.0.0",
            main=None):
    app = f"app1|1.0.0|-|{deps}|{app_externos}"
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


def variante(nombre, app_externos, mods, deps="m>=1.0.0,<2.0.0",
             main=None):
    main = main or main_llama()
    app, datos = paquete(app_externos, mods, deps, main)
    esperado, elegidos = oraculo(app, main, mods)
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    print(f"variante {nombre}: byte a byte vs oraculo")
    return salida


# Multi-export tipado y cadena tipada de 40 modulos.
p = modulos.F()
p.etiqueta("f").const(3, 10).n("RET")
p.etiqueta("g").const(3, 32).n("RET")
main2 = modulos.F()
main2.const(0, 0).llama_externo(0).n("PUSH", 3)
main2.const(0, 0).llama_externo(1).n("POP", 4)
main2.n("ADD", 3, 4).n("PRINT", 3).const(7, 0).n("EXIT", 7)
salida = variante(
    "multi-export", f"m.f@{SIG},m.g@{SIG2}",
    [linea_modulo("m", "1.0.0", p,
                  exporta=f"f=1@{SIG},g=2@{SIG2}")], main=main2)
ruta = compila_signos("multi-export", salida.decode("utf-8"))
assert corre([ruta]).stdout.strip() == "42"

mods_cadena = []
for i in range(40):
    if i == 39:
        mods_cadena.append(linea_modulo(f"m{i}", "1.0.0", frag_const(2)))
    else:
        mods_cadena.append(linea_modulo(
            f"m{i}", "1.0.0", frag_llama(1),
            deps=f"m{i + 1}>=1.0.0,<2.0.0",
            externos=f"m{i + 1}.f@{SIG}"))
salida = variante("cadena40", f"m0.f@{SIG}", mods_cadena,
                  deps="m0>=1.0.0,<2.0.0")
ruta = compila_signos("cadena40", salida.decode("utf-8"))
assert corre([ruta]).stdout.strip() == "41"
print("cadena tipada 40 modulos corre exacta: 41")

# Legado sin @ sigue enlazando (paquetes viejos).
variante("legado", "m.f",
         [linea_modulo("m", "1.0.0", frag_const(), exporta="f=1")])

# Rechazos contrato codigo 28, archivo intacto, oraculo igual.
casos = {}
def caso(nombre, app_externos, mods, deps="m>=1.0.0,<2.0.0"):
    casos[nombre] = paquete(app_externos, mods, deps)

caso("tipo-distinto", f"m.f@{SIG2}", [linea_modulo("m", "1.0.0", frag_const())])
caso("pisa-distinto", "m.f@0u>3u!45", [linea_modulo("m", "1.0.0", frag_const())])
caso("entrada-distinta", "m.f@0p>3u!457", [linea_modulo("m", "1.0.0", frag_const())])
caso("tipado-contra-legado", f"m.f@{SIG}",
     [linea_modulo("m", "1.0.0", frag_const(), exporta="f=1")])
caso("legado-contra-tipado", "m.f", [linea_modulo("m", "1.0.0", frag_const())])
for nombre, firma in (
        ("registro-repetido", "0u>0u!457"),
        ("registro-desordenado", "1u0p>3u!457"),
        ("tipo-imposible", "0x>3u!457"),
        ("sin-salida", "0u>!457"),
        ("sin-separadores", "0u3u457"),
        ("pisa-entrada", "0u>3u!0457"),
        ("registro-8", "8u>3u!457")):
    caso("export-" + nombre, f"m.f@{firma}",
         [linea_modulo("m", "1.0.0", frag_const(),
                       exporta=f"f=1@{firma}")])
    caso("import-" + nombre, f"m.f@{firma}",
         [linea_modulo("m", "1.0.0", frag_const())])
# Semantica de version: espera suma (6s) pero resuelve 1.1.0
# que exporta 6u; el contrato lo caza antes de componer.
mods_sem = [
    linea_modulo("huella64", "1.1.0", frag_const(),
                 exporta="huella=1@0p1u>3h6u!2457"),
    linea_modulo("mezcla", "2.0.0", frag_llama(),
                 deps="huella64>=1.1.0,<1.2.0",
                 exporta="mezcla=1@0p1u>3m6s!2457",
                 externos="huella64.huella@0p1u>3h6s!2457")]
caso("suma-contra-version-vieja", "mezcla.mezcla@0p1u>3m6s!2457",
     mods_sem, deps="mezcla>=2.0.0,<3.0.0")

for nombre, (app, datos) in casos.items():
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split() == ["28"], (nombre, r.stdout)
    assert salida == datos, nombre
print(f"rechazos contrato codigo 28 archivo intacto en "
      f"{len(casos)} casos")

# Oraculo espeja rechazos clave.
for nombre, app_externos, mods in (
        ("tipo", f"m.f@{SIG2}",
         [linea_modulo("m", "1.0.0", frag_const())]),
        ("legado", "m.f", [linea_modulo("m", "1.0.0", frag_const())]),
        ("gramatica", "m.f@0u>0u!457",
         [linea_modulo("m", "1.0.0", frag_const(),
                       exporta="f=1@0u>0u!457")])):
    app, _ = paquete(app_externos, mods)
    try:
        oraculo(app, main_llama(), mods)
        raise AssertionError(nombre)
    except modulos.ErrorModulo:
        pass
print("oraculo Python espeja rechazos de contrato")

# Bench honesto: enlazar cadena40 tipada en void (proceso)
# contra componer en Python en proceso.
app, datos = paquete(f"m0.f@{SIG}", mods_cadena,
                     deps="m0>=1.0.0,<2.0.0")
tiempos_void, tiempos_py = [], []
for _ in range(11):
    t0 = time.perf_counter()
    r, salida = enlaza(datos, "bench-cadena40")
    tiempos_void.append((time.perf_counter() - t0) * 1000)
    assert r.returncode == 0, r.stdout
    t0 = time.perf_counter()
    esperado, _ = oraculo(app, main_llama(), mods_cadena)
    tiempos_py.append((time.perf_counter() - t0) * 1000)
    assert salida == (esperado + "\n").encode()
print(f"bench cadena40 tipada: void "
      f"{statistics.median(tiempos_void):.2f} ms proceso "
      f"contra Python {statistics.median(tiempos_py):.2f} ms "
      f"en proceso, mediana intercalada de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v31.py")], timeout=1800)
print("regresion verifica_v31 completa verde")
entradas, cuenta = hace_eco.escribe_todo()
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v32 tipos/contratos entre modulos: todo verde")
