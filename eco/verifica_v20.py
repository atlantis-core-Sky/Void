#!/usr/bin/env python3
# Verifica void v20: modulos componibles en signos con
# manifiesto de version y dependencias verificadas por huella.
# Resolucion de versiones (incluida transitiva y fijar vieja),
# enlace con reetiquetado, apps compuestas exactas contra
# Python en entradas nunca vistas, rechazo duro de huella
# alterada/conflicto/ciclo/falta/capacidad no otorgada, huella
# de cada modulo recalculada EN void con eco/paquete, punto
# fijo doble intacto y regresion fib/iam. Sin emojis en codigo.
import hashlib, os, random, shutil, statistics, subprocess
import sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, ECO)
sys.path.insert(0, os.path.join(RAIZ, "src"))
import hace_eco, modulos, voidc

SIGNOS = "/tmp/v20-signos"
AUTO = "/tmp/v20-voidc-auto"
for origen, copia in ((os.path.join(EJ, "signos"), SIGNOS),
                      (os.path.join(EJ, "voidc-auto"), AUTO)):
    shutil.copyfile(origen, copia)
    os.chmod(copia, 0o755)


def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r


def compila(nombre, texto, destino=None):
    ruta = f"/tmp/v20-{nombre}"
    with open(ruta, "wb") as f:
        f.write(texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 0, (nombre, r.stdout, r.stderr)
    if destino:
        shutil.copyfile(ruta, destino)
        os.chmod(destino, 0o755)
        return destino
    return ruta


def esperado_audita(datos, umbral=200):
    h = modulos.fnv1a64(datos)
    s = sum(datos)
    mezcla = h ^ ((s * 0x9E3779B97F4A7C15) & modulos.MASCARA)
    return [str(len(datos)), str(mezcla), str(s),
            str(sum(1 for b in datos if b > umbral))]


# Registro y catalogo regenerados calzan con disco.
entradas, cuenta = hace_eco.escribe_todo()
print(f"catalogo: {len(entradas)} programas, "
      f"{cuenta['bytes_signos']} bytes de signos, "
      f"{cuenta['modulos_signos']} fragmentos de modulo/app")

# Resolucion: audita arrastra huella64 1.2.0 via mezcla
# (transitiva), resumen fija la vieja 1.1.0.
audita_app = modulos.lee_app("audita")
signos_audita, elegidos = modulos.compone(audita_app)
versiones = {n: e["version"] for n, e in elegidos.items()}
assert versiones == {"conteo": "1.0.0", "huella64": "1.2.0",
                     "mezcla": "2.0.0"}, versiones
print(f"audita resuelve {versiones} (huella64 transitiva via mezcla)")
signos_resumen, elegidos_r = modulos.compone(modulos.lee_app("resumen"))
assert elegidos_r["huella64"]["version"] == "1.1.0"
print("resumen fija huella64 1.1.0, no la mas nueva")
assert signos_audita + "\n" == open(
    os.path.join(ECO, "audita.signos"), encoding="utf-8").read()
assert signos_resumen + "\n" == open(
    os.path.join(ECO, "resumen.signos"), encoding="utf-8").read()

# Apps compuestas compilan por signos -> grafo -> voidc-auto.
audita = compila("audita", signos_audita + "\n",
                 os.path.join(ECO, "audita"))
resumen = compila("resumen", signos_resumen + "\n",
                  os.path.join(ECO, "resumen"))
print(f"audita: {signos_audita.count('·') + 1} nodos, "
      f"{os.path.getsize(audita)} B ELF; resumen: "
      f"{signos_resumen.count('·') + 1} nodos, "
      f"{os.path.getsize(resumen)} B ELF")

# Exacto en entradas reales y nunca vistas (vacio, 1 byte,
# aleatorio con semilla, todo 255, el compilador entero).
random.seed(20261222)
# Borde honesto previo a v20: READFILE con archivo vacio sale
# exit 3 (igual en paquete); los modulos no lo esconden.
open("/tmp/v20-vacio", "wb").write(b"")
assert corre([audita, "/tmp/v20-vacio"], ok=False).returncode == 3
print("archivo vacio: exit 3 de READFILE, borde conocido")
casos = [b"\x00", b"\xff" * 999,
         bytes(random.randrange(256) for _ in range(100000)),
         open(os.path.join(EJ, "voidc.signos"), "rb").read(),
         open(os.path.join(EJ, "red-evento.signos"), "rb").read()]
for i, datos in enumerate(casos):
    ruta = f"/tmp/v20-entrada-{i}"
    open(ruta, "wb").write(datos)
    salida = corre([audita, ruta]).stdout.splitlines()
    assert salida == esperado_audita(datos), (i, salida)
    salida_r = corre([resumen, ruta]).stdout.splitlines()
    assert salida_r == [str(len(datos)),
                        str(modulos.fnv1a64(datos)), "0"], (i, salida_r)
print(f"audita/resumen exactos en {len(casos)} entradas "
      f"(1 a {max(len(c) for c in casos)} bytes); resumen suma=0 "
      f"prueba huella64 1.1.0 enlazado")

# Variante nunca vista: otro umbral y subconjunto de modulos,
# compuesta desde una copia del registro en /tmp.
tmp_mod = "/tmp/v20-mod"
if os.path.exists(tmp_mod):
    shutil.rmtree(tmp_mod)
shutil.copytree(modulos.MOD, tmp_mod)
app_var = dict(nombre="audita-0", version="0.1.0",
               llaves="disco.leer",
               dependencias="mezcla>=2.0.0,<3.0.0;conteo==1.0.0",
               externos="mezcla.mezcla@0p1u>3m6s!2457,"
                         "conteo.cuenta_mayores@0p1u2u>3c!457",
               nodos_main=modulos.app_audita(umbral=0).nodes)
signos_var, elegidos_var = modulos.compone(app_var, tmp_mod)
audita0 = compila("audita-0", signos_var + "\n")
for i, datos in enumerate(casos[:4]):
    ruta = f"/tmp/v20-entrada-{i}"
    salida = corre([audita0, ruta]).stdout.splitlines()
    assert salida == esperado_audita(datos, umbral=0), (i, salida)
print("variante umbral=0 compuesta desde registro copia: exacta")

# Rechazos duros del enlazador, sin emitir programa.
def rechaza(nombre, fn, trozo):
    try:
        fn()
    except modulos.ErrorModulo as e:
        assert trozo in str(e), (nombre, e)
        print(f"rechaza {nombre}: {e}")
        return
    raise AssertionError(f"no rechazo: {nombre}")


# Huella alterada: un byte del modulo en la copia.
ruta_mod = os.path.join(tmp_mod, "conteo-1.0.0.mod.signos")
datos = bytearray(open(ruta_mod, "rb").read())
datos[5] ^= 1
open(ruta_mod, "wb").write(datos)
rechaza("huella alterada",
        lambda: modulos.compone(audita_app, tmp_mod), "huella no calza")
shutil.copyfile(os.path.join(modulos.MOD, "conteo-1.0.0.mod.signos"),
                ruta_mod)

# Conflicto: mezcla exige huella64>=1.2.0 y la app fija <1.2.0.
app_conflicto = dict(audita_app,
                     dependencias="mezcla>=2.0.0,<3.0.0;"
                                  "huella64>=1.1.0,<1.2.0")
rechaza("conflicto de version",
        lambda: modulos.compone(app_conflicto), "conflicto")
# Falta: dependencia que no existe en el registro.
rechaza("dependencia ausente",
        lambda: modulos.resuelve("gpu>=1.0.0"), "no existe")
# Ciclo: manifiesto falso a -> b -> a en la copia.
with open(os.path.join(tmp_mod, "manifiesto.eco"), "a",
          encoding="utf-8") as f:
    for nombre, dep in (("alfa", "beta>=1.0.0"), ("beta", "alfa>=1.0.0")):
        frag = modulos.F().etiqueta("x").n("RET")
        archivo = f"{nombre}-1.0.0.mod.signos"
        datos_f = (frag.signos() + "\n").encode("utf-8")
        open(os.path.join(tmp_mod, archivo), "wb").write(datos_f)
        f.write("|".join([nombre, "1.0.0", archivo, "2",
                          str(len(datos_f)),
                          f"{modulos.fnv1a64(datos_f):016x}", "-",
                          dep, "x=1", "-", "puro"]) + "\n")
rechaza("ciclo", lambda: modulos.resuelve("alfa>=1.0.0", tmp_mod),
        "ciclo")
# Capacidad no otorgada: modulo que pide red, app sin llave red.
with open(os.path.join(tmp_mod, "manifiesto.eco"), "a",
          encoding="utf-8") as f:
    frag = modulos.F().etiqueta("x").n("RET")
    datos_f = (frag.signos() + "\n").encode("utf-8")
    open(os.path.join(tmp_mod, "redfalso-1.0.0.mod.signos"),
         "wb").write(datos_f)
    f.write("|".join(["redfalso", "1.0.0", "redfalso-1.0.0.mod.signos",
                      "2", str(len(datos_f)),
                      f"{modulos.fnv1a64(datos_f):016x}", "red", "-",
                      "x=1", "-", "pide red"]) + "\n")
app_red = dict(nombre="x", version="0.1.0", llaves="disco.leer",
               dependencias="redfalso>=1.0.0", externos="redfalso.x",
               nodos_main=modulos.app_resumen().nodes)
rechaza("capacidad no otorgada",
        lambda: modulos.compone(app_red, tmp_mod), "no otorgada")
# Minimo privilegio en el grafo compuesto: solo disco.leer,
# ni red ni hilos ni disco.escribir aparecen.
ops = [op for op, a, b in voidc.de_signos(signos_audita)]
for prohibida in ("LLAVE_RED", "LLAVE_HILO", "LLAVE_DISCO_ESCRIBIR"):
    assert voidc.OPS[prohibida] not in ops, prohibida
assert ops.count(voidc.OPS["LLAVE_DISCO_LEER"]) == 1
print("minimo privilegio: audita solo lleva llave disco.leer")

# Huella de cada modulo recalculada EN void con eco/paquete.
paquete = os.path.join(ECO, "paquete")
if not os.path.exists(paquete):
    compila("paquete", open(os.path.join(ECO, "paquete.signos"),
                            encoding="utf-8").read(), paquete)
for e in modulos.lee_manifiesto():
    salida = corre([paquete, os.path.join(
        modulos.MOD, e["archivo"])]).stdout.splitlines()
    assert int(salida[0]) == e["bytes"], e["nombre"]
    assert int(salida[1]) == e["fnv"], e["nombre"]
print("paquete (en void) verifica la huella de los 4 modulos")

# Punto fijo doble intacto: el compilador no cambio en v20.
def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/v20-pf-{nombre}{sufijo}"
    with open(ruta, "wb") as f:
        f.write(open(os.path.join(EJ, nombre + ".signos"), "rb").read())
    corre([conversor, ruta])
    os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


gen1_ruta, gen1 = bootstrap("voidc", SIGNOS, AUTO)
_, gen2 = bootstrap("voidc", SIGNOS, gen1_ruta, "2")
assert gen1 == gen2, "voidc gen1 != gen2"
n_voidc = len(gen2)
sha_voidc = hashlib.sha256(gen2).hexdigest()[:16]
gen1_ruta, gen1 = bootstrap("signos", SIGNOS, AUTO)
_, gen2 = bootstrap("signos", gen1_ruta, AUTO, "2")
assert gen1 == gen2, "signos gen1 != gen2"
n_signos = len(gen2)
sha_signos = hashlib.sha256(gen2).hexdigest()[:16]
print(f"punto fijo doble intacto: voidc {n_voidc} B sha256 "
      f"{sha_voidc}, signos {n_signos} B sha256 {sha_signos}")

# Medido: audita sobre voidc.signos entero contra Python.
datos = open(os.path.join(EJ, "voidc.signos"), "rb").read()
tiempos_void, tiempos_py = [], []
for _ in range(15):
    t0 = time.perf_counter()
    corre([audita, os.path.join(EJ, "voidc.signos")])
    tiempos_void.append((time.perf_counter() - t0) * 1000)
    t0 = time.perf_counter()
    esperado_audita(datos)
    tiempos_py.append((time.perf_counter() - t0) * 1000)
med_void = statistics.median(tiempos_void)
med_py = statistics.median(tiempos_py)
print(f"audita voidc.signos ({len(datos)} B): void {med_void:.2f} ms, "
      f"Python {med_py:.2f} ms, void {med_py / med_void:.1f}x "
      f"(proceso incluido)")

# Regresion rapida.
assert corre([os.path.join(EJ, "fib")]).stdout.strip() == "75025"
salida_iam = corre([os.path.join(EJ, "iam-general")]).stdout.splitlines()
assert salida_iam == ["1979259", "9898183943636"], salida_iam
print("regresion fib/iam exacta")
print(f"cuenta codigo: signos {cuenta['bytes_signos']} B / "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos, src "
      f"{cuenta['bytes_src_autoria']} B, pruebas "
      f"{cuenta['bytes_pruebas']} B, docs {cuenta['bytes_docs']} B")
print("v20 verde")
