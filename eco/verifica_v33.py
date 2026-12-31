#!/usr/bin/env python3
# Verifica void v33 pisa/preserva dentro del fragmento: el
# enlazador EN void verifica cada exporta tipado contra su
# firma por dentro (CFG alcanzable, escribe subset
# salida|pisa, salida definida en todo RET, pila de usuario
# balanceada, CALL externo con firma, declaracion escondida
# rechaza en todo el fragmento). Codigo 28, archivo intacto.
# Oraculo Python espeja. Sin emojis en codigo.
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
SIG = "0u>3u!457"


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
    ruta = f"/tmp/void-v33-{nombre}"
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
    ruta = f"/tmp/void-v33-{nombre}{sufijo}"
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
    ruta = f"/tmp/void-v33-{nombre}"
    escribe(ruta, datos)
    r = corre([ENLAZA, ruta], ok=False)
    return r, open(ruta, "rb").read()


for nombre in ("audita", "resumen"):
    datos = hace_enlazador.paquete_desde_disco(nombre)
    r, salida = enlaza(datos, nombre)
    esperado, elegidos = modulos.compone(modulos.lee_app(nombre))
    assert r.returncode == 0, (nombre, r.stdout)
    assert salida == (esperado + "\n").encode(), nombre
    print(f"{nombre}: cuerpo verificado enlaza byte a byte")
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
print("enlaza-directo v33: audita byte a byte")


def linea_modulo(nombre, version, frag, deps="-",
                 exporta=f"f=1@{SIG}", externos="-", caps="-"):
    datos = (frag.signos() + "\n").encode("utf-8")
    contrato = ";".join(
        e.split("=", 1)[0] + "@" + e.split("@", 1)[1]
        for e in exporta.split(",") if "@" in e) \
        or "contrato sintetico v33"
    linea = "|".join([
        nombre, version, f"{nombre}-{version}.mod.signos",
        str(len(frag.nodes)), str(len(datos)),
        f"{modulos.fnv1a64(datos):016x}", caps, deps, exporta,
        externos, contrato])
    return linea, datos


def main_llama():
    p = modulos.F()
    p.const(0, 0).llama_externo(0)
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


def const_ret(p):
    p.const(3, 42).n("RET")


# Variantes buenas nunca vistas.
variante("bueno", [linea_modulo("m", "1.0.0", frag(const_ret))],
         corre_esperado="42")
p = modulos.F()
p.etiqueta("f").salto("CALL", "h").n("RET")
p.etiqueta("h").const(4, 40).const(7, 2).n("MOV", 3, 4)
p.n("ADD", 3, 7).n("RET")
variante("helper-interno", [linea_modulo("m", "1.0.0", p)],
         corre_esperado="42")
p = modulos.F()
p.etiqueta("f").n("JZ", 0, p.lab("fin")).salto("CALL", "f")
p.etiqueta("fin").const(3, 42).n("RET")
variante("recursion", [linea_modulo("m", "1.0.0", p)],
         corre_esperado="42")
variante("push-pop", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.n("PUSH", 0).const(3, 42).n("POP", 4).n("RET")))],
    corre_esperado="42")
variante("loop-salida-antes", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.const(3, 42).etiqueta("lee")
    .n("JZ", 0, q.lab("fin")).salto("JMP", "lee")
    .etiqueta("fin").n("RET")))], corre_esperado="42")
# Inalcanzable que pisa preservado no cuenta; declaracion si.
variante("inalcanzable", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.const(3, 42).n("RET").const(2, 1).n("RET")))],
    corre_esperado="42")
# HILO LANZA: el hijo escribe r2 en su copia, el padre no.
p = modulos.F()
p.etiqueta("f").n("HILO", 4, p.lab("hijo") << 4)
p.const(3, 42).n("RET")
p.etiqueta("hijo").const(2, 7).n("HILO", 2, 2)
variante("hilo-lanza", [linea_modulo(
    "m", "1.0.0", p, caps="hilos")], llaves="hilos",
    corre_esperado="42")
# Externo exacto y cadena tipada de 40 con cuerpo verificado.
def frag_llama():
    q = modulos.F()
    q.etiqueta("f").llama_externo(0)
    q.const(7, 1).n("ADD", 3, 7).n("RET")
    return q


mods_cadena = []
for i in range(40):
    if i == 39:
        mods_cadena.append(linea_modulo(
            f"m{i}", "1.0.0", frag(lambda q: q.const(3, 2).n("RET"))))
    else:
        mods_cadena.append(linea_modulo(
            f"m{i}", "1.0.0", frag_llama(),
            deps=f"m{i + 1}>=1.0.0,<2.0.0",
            externos=f"m{i + 1}.f@{SIG}"))
variante("cadena40", mods_cadena, deps="m0>=1.0.0,<2.0.0",
         externos=f"m0.f@{SIG}", corre_esperado="41")
print("cadena40 con cuerpo verificado corre exacta: 41")

# Rechazos codigo 28, archivo intacto, oraculo espeja.
casos = {}


def caso(nombre, mods, deps="m>=1.0.0,<2.0.0", llaves="-",
         externos=f"m.f@{SIG}"):
    casos[nombre] = (paquete(mods, deps, llaves, externos),
                     main_llama())


caso("pisa-entrada", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.const(0, 1).const(3, 42).n("RET")))])
caso("pisa-preservado", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.const(2, 1).const(3, 42).n("RET")))])
caso("salida-condicional", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.n("JZ", 0, q.lab("fin")).const(3, 42)
    .etiqueta("fin").n("RET")))])
caso("salida-nunca", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.n("RET")))])
p = modulos.F()
p.etiqueta("f").salto("CALL", "h").n("RET")
p.etiqueta("h").const(2, 1).const(3, 42).n("RET")
caso("helper-malo", [linea_modulo("m", "1.0.0", p)])
caso("externo-pisa-mas", [
    linea_modulo("m", "1.0.0", frag(
        lambda q: q.llama_externo(0).n("RET")),
        deps="n>=1.0.0,<2.0.0", externos="n.g@0u>3u!2457"),
    linea_modulo("n", "1.0.0", frag(const_ret),
                 exporta="g=1@0u>3u!2457")])
caso("externo-sin-firma", [
    linea_modulo("m", "1.0.0", frag(
        lambda q: q.llama_externo(0).n("RET")),
        deps="n>=1.0.0,<2.0.0", externos="n.g"),
    linea_modulo("n", "1.0.0", frag(const_ret), exporta="g=1")])
caso("push-sin-pop", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.n("PUSH", 0).const(3, 42).n("RET")))])
caso("pop-sin-push", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.n("POP", 4).const(3, 42).n("RET")))])
caso("pila-merge", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.n("JZ", 0, q.lab("fin")).n("PUSH", 0)
    .etiqueta("fin").const(3, 42).n("RET")))])
caso("llave-escondida", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.n("LLAVE_RED").const(3, 42).n("RET")))])
caso("llave-inalcanzable", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.const(3, 42).n("RET").n("LLAVE_RED").n("RET")))])
caso("cae-fuera", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.const(3, 42)))])
p = modulos.F()
p.etiqueta("f").salto("JMP", "fantasma").const(3, 42).n("RET")
p.labels["fantasma"] = 77
caso("salto-fantasma", [linea_modulo("m", "1.0.0", p)])
p = modulos.F()
p.etiqueta("f").const(3, 42).n("RET")
p.n("LABEL", 1).n("RET")
caso("etiqueta-duplicada", [linea_modulo("m", "1.0.0", p)])
caso("exporta-ausente", [linea_modulo(
    "m", "1.0.0", frag(const_ret), exporta=f"f=9@{SIG}")])
caso("simd", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.n("VEC", 0, 0).const(3, 42).n("RET")))],
    llaves="-")
caso("exit", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.const(3, 42).n("EXIT", 7)))])
caso("hilo-salida", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.const(3, 42).n("HILO", 3, 2)), caps="hilos")],
    llaves="hilos")
caso("readfile-preservado", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.n("READFILE", 2, 5).const(3, 42).n("RET")),
    caps="disco.leer")], llaves="disco.leer")
caso("registro-imposible", [linea_modulo("m", "1.0.0", frag(
    lambda q: q.const(8, 1).const(3, 42).n("RET")))])

for nombre, ((app, datos), main) in casos.items():
    r, salida = enlaza(datos, nombre)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert r.stdout.split() == ["28"], (nombre, r.stdout)
    assert salida == datos, nombre
print(f"rechazos cuerpo codigo 28 archivo intacto en "
      f"{len(casos)} casos")

# Oraculo espeja rechazos clave directamente.
for nombre, nodos, firma, externos in (
        ("pisa", frag(lambda q: q.const(2, 1).const(3, 42)
                      .n("RET")).nodes, SIG, []),
        ("salida", frag(lambda q: q.n("RET")).nodes, SIG, []),
        ("externo", frag(lambda q: q.llama_externo(0)
                         .n("RET")).nodes, SIG, [None])):
    try:
        modulos.verifica_cuerpo(nodos, 1, firma, externos, nombre)
        raise AssertionError(nombre)
    except modulos.ErrorModulo:
        pass
print("oraculo Python espeja rechazos de cuerpo")

# Bench honesto: enlazar cadena40 con cuerpo verificado en
# void (proceso) contra componer en Python en proceso.
app, datos = paquete(mods_cadena, deps="m0>=1.0.0,<2.0.0",
                     externos=f"m0.f@{SIG}")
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
print(f"bench cadena40 cuerpo verificado: void "
      f"{statistics.median(tiempos_void):.2f} ms proceso "
      f"contra Python {statistics.median(tiempos_py):.2f} ms "
      f"en proceso, mediana intercalada de 11")

corre([sys.executable, os.path.join(ECO, "verifica_v32.py")], timeout=1800)
print("regresion verifica_v32 completa verde")
entradas, cuenta = hace_eco.escribe_todo()
print(f"cuenta: signos {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"src {cuenta['bytes_src_autoria']} B; "
      f"eco {cuenta['bytes_eco_autoria']} B; "
      f"pruebas {cuenta['bytes_pruebas']} B; "
      f"docs {cuenta['bytes_docs']} B")
print("void v33 pisa/preserva dentro del fragmento: todo verde")
