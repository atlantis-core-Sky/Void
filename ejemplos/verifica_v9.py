#!/usr/bin/env python3
# Verifica void v9: conversion de signos dentro de void.
# Camino completo sin partera: programa.signos -> [binario signos]
# -> grafo .void -> [voidc-auto] -> ELF. La partera solo codifica
# el grafo de arranque de signos una vez (autoria); despues signos
# se convierte a si mismo y a voidc hasta punto fijo byte a byte.
# Sin emojis en codigo.
import hashlib, os, statistics, subprocess, sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc, hace_signos
EJ = os.path.join(RAIZ, "ejemplos")
AUTO = os.path.join(EJ, "voidc-auto")


def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r


def escribe(ruta, datos):
    mode = "wb" if isinstance(datos, bytes) else "w"
    kw = {} if isinstance(datos, bytes) else {"encoding": "utf-8"}
    with open(ruta, mode, **kw) as f:
        f.write(datos)


# Autor calza con el signos en disco.
signos_txt = open(os.path.join(EJ, "signos.signos"),
                  encoding="utf-8").read()
assert signos_txt.strip() == hace_signos.construye().signos()
nodos_signos = voidc.de_signos(signos_txt)
print(f"signos.signos: {len(nodos_signos)} nodos, autor calza")

# Arranque unico: grafo de signos codificado por autoria, compilado
# por voidc-auto. De aqui en adelante ningun idioma humano toca.
signos_bin = os.path.join(EJ, "signos")
escribe(signos_bin, voidc.encode(nodos_signos))
os.chmod(signos_bin, 0o755)
corre([AUTO, signos_bin])
print(f"binario signos: {os.path.getsize(signos_bin)} B "
      "(compilado por voidc-auto)")

# 1. Todo signos en disco convierte a grafo identico al de la
# partera, incluidas FORMA=1/2 (caza/datos/revoca): la conversion
# ya no vive en Python, aunque voidc-auto aun no compile FORMA=1/2.
for nombre in ("fib", "primos", "iam-general", "lector", "emisor",
               "caza", "datos", "revoca", "signos", "voidc"):
    txt = open(os.path.join(EJ, nombre + ".signos"),
               encoding="utf-8").read()
    esperado = voidc.encode(voidc.de_signos(txt))
    ruta = f"/tmp/void-v9-{nombre}"
    escribe(ruta, txt)
    r = corre([signos_bin, ruta])
    assert int(r.stdout.strip()) == len(voidc.de_signos(txt)), nombre
    assert open(ruta, "rb").read() == esperado, nombre
print("signos->grafo identico a partera en 10 programas "
      "(FORMA=1/2/3)")

# 2. Pipeline completo sin partera hasta ELF que corre.
for nombre, salida in (("fib", "75025"), ("primos", "664579"),
                       ("iam-general", "1979259\n9898183943636")):
    ruta = f"/tmp/void-v9-pipe-{nombre}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read())
    corre([signos_bin, ruta])
    os.chmod(ruta, 0o755)
    corre([AUTO, ruta])
    assert corre([ruta]).stdout.strip() == salida, nombre
print("pipeline signos->voidc-auto->ELF exacto: fib/primos/iam")

# 3. Punto fijo doble: signos se convierte a si mismo y voidc
# entero pasa por signos+voidc-auto y calza byte a byte.
for nombre, referencia in (("signos", signos_bin), ("voidc", AUTO)):
    ruta = f"/tmp/void-v9-fijo-{nombre}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read())
    corre([signos_bin, ruta])
    os.chmod(ruta, 0o755)
    corre([AUTO, ruta])
    assert open(ruta, "rb").read() == open(referencia, "rb").read(), \
        nombre
    print(f"punto fijo {nombre}: {os.path.getsize(ruta)} B, "
          f"sha256 {hashlib.sha256(open(ruta, 'rb').read()).hexdigest()[:16]}")

# 4. Errores duros: exit 9 y archivo intacto, sin escritura parcial.
casos = {
    "desconocido": "◈3·☃·⍟1\n".encode("utf-8"),
    "sep-final": "◈3·\n".encode("utf-8"),
    "doble-sep": "◈3··⍟1\n".encode("utf-8"),
    "colon-sin-b": b"\xe2\x97\x863\xc2\xb7\xe2\x97\x861:\n",
    "truncado": b"\xe2\x97",
    "vacio": b"\n",
    "basura": b"hola\n",
}
for nombre, datos in casos.items():
    ruta = f"/tmp/void-v9-err-{nombre}"
    escribe(ruta, datos)
    r = corre([signos_bin, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == datos, nombre
print("errores signos: exit 9, archivo intacto en 7 casos")

# 5. Medido: convertir voidc.signos entero (11588 nodos).
ts = []
for i in range(15):
    ruta = "/tmp/void-v9-bench"
    escribe(ruta, open(os.path.join(EJ, "voidc.signos"),
                       encoding="utf-8").read())
    t = time.perf_counter()
    corre([signos_bin, ruta])
    ts.append((time.perf_counter() - t) * 1000)
print(f"convierte voidc.signos: mediana {statistics.median(ts):.2f} ms")
print("void v9 signos-en-void verificado")
