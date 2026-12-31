#!/usr/bin/env python3
# Verifica ecosistema void v2: catalogo calza con disco,
# herramienta paquete (escrita en void, compilada por
# signos+voidc-auto) calcula bytes/huella/suma exactos,
# detecta un byte alterado y sin llave disco.leer no compila.
# Sin emojis en codigo.
import os, shutil, statistics, subprocess, sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, ECO)
import hace_eco

# Copias estables del conversor y compilador en void.
SIGNOS = "/tmp/eco-signos"
AUTO = "/tmp/eco-voidc-auto"
for origen, copia in ((os.path.join(EJ, "signos"), SIGNOS),
                      (os.path.join(EJ, "voidc-auto"), AUTO)):
    shutil.copyfile(origen, copia)
    os.chmod(copia, 0o755)


def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=120)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r


def compila(nombre, texto, destino=None):
    ruta = f"/tmp/eco-{nombre}"
    with open(ruta, "wb") as f:
        f.write(texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    r = corre([AUTO, ruta], ok=False)
    if destino and r.returncode == 0:
        shutil.copyfile(ruta, destino)
        os.chmod(destino, 0o755)
        return destino, r
    return ruta, r


entradas, cuenta = hace_eco.escribe_todo()
print(f"catalogo: {len(entradas)} programas, "
      f"{cuenta['bytes_signos']} bytes de signos")

# El catalogo en disco calza entrada por entrada.
lineas = [l for l in open(os.path.join(ECO, "catalogo.eco"),
                          encoding="utf-8").read().splitlines()
          if l and not l.startswith("#")]
assert len(lineas) == len(entradas)
por_nombre = {e["nombre"]: e for e in entradas}
for linea in lineas:
    nombre, forma, nodos, nbytes, fnv, sha, caps = linea.split("|")
    e = por_nombre[nombre]
    assert (forma, int(nodos), int(nbytes)) == \
        (e["forma"], e["nodos"], e["bytes"]), nombre
    assert fnv == f"{e['fnv']:016x}" and sha == e["sha"], nombre
    assert caps == e["capacidades"], nombre
print("catalogo.eco calza con disco, entrada por entrada")

# paquete compila por el camino sin idioma humano.
texto = open(os.path.join(ECO, "paquete.signos"),
             encoding="utf-8").read()
destino = os.path.join(ECO, "paquete")
ruta, r = compila("paquete", texto, destino)
assert r.returncode == 0, r.stderr
print(f"paquete: {len(hace_eco.paquete().nodes) + 1} nodos, "
      f"{os.path.getsize(destino)} B ELF")

# Exacto contra Python en paquetes reales, incluido el
# compilador entero y paquete verificandose a si mismo.
for nombre, archivo in (
        ("fib", os.path.join(EJ, "fib.signos")),
        ("caza", os.path.join(EJ, "caza.signos")),
        ("red-pool", os.path.join(EJ, "red-pool.signos")),
        ("voidc", os.path.join(EJ, "voidc.signos")),
        ("paquete", os.path.join(ECO, "paquete.signos"))):
    datos = open(archivo, "rb").read()
    esperado = [str(len(datos)), str(hace_eco.fnv1a64(datos)),
                str(sum(datos))]
    salida = corre([destino, archivo]).stdout.splitlines()
    assert salida == esperado, (nombre, salida, esperado)
    print(f"paquete {nombre}: bytes/huella/suma exactos")

# Un byte alterado: la huella ya no calza con el catalogo.
datos = bytearray(open(os.path.join(EJ, "fib.signos"), "rb").read())
datos[10] ^= 1
open("/tmp/eco-fib-alterado.signos", "wb").write(datos)
salida = corre([destino, "/tmp/eco-fib-alterado.signos"]) \
    .stdout.splitlines()
assert int(salida[1]) != por_nombre["fib"]["fnv"]
print("byte alterado detectado: huella distinta al catalogo")

# Sin llave disco.leer, paquete no compila.
sin_llave = hace_eco.paquete(con_llave=False).signos() + "\n"
_, r = compila("paquete-sin-llave", sin_llave)
assert r.returncode == 9, (r.returncode, r.stdout, r.stderr)
print("sin llave disco.leer: no compila, exit 9")

# Tiempo: verificar el compilador entero.
tiempos = []
for _ in range(21):
    t0 = time.perf_counter()
    corre([destino, os.path.join(EJ, "voidc.signos")])
    tiempos.append((time.perf_counter() - t0) * 1000)
print(f"paquete voidc.signos mediana "
      f"{statistics.median(tiempos):.2f} ms")

# Regresion rapida: fib sigue corriendo exacto.
salida = corre([os.path.join(EJ, "fib")]).stdout.strip()
assert salida == "75025", salida
print("regresion fib 75025 exacta")
print(f"cuenta codigo: signos {cuenta['bytes_signos']} B / "
      f"{cuenta['programas_signos']} programas, src "
      f"{cuenta['bytes_src_autoria']} B, pruebas "
      f"{cuenta['bytes_pruebas']} B, docs "
      f"{cuenta['bytes_docs']} B")
print("eco v2 verde")
