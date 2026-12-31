#!/usr/bin/env python3
# Verifica void v10: FORMA=1/2 dentro de voidc-en-void.
# caza/datos/revoca ya compilan sin partera: signos -> grafo ->
# voidc-auto -> ELF byte a byte identico al de la partera.
# Sin emojis en codigo.
import hashlib, os, statistics, subprocess, sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc, hace_voidc
EJ = os.path.join(RAIZ, "ejemplos")
AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
O = voidc.OPS


def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


# Autor calza con el signos en disco.
txt = open(os.path.join(EJ, "voidc.signos"), encoding="utf-8").read()
assert txt.strip() == hace_voidc.construye().signos()
nodos = voidc.de_signos(txt)
print(f"voidc.signos: {len(nodos)} nodos, autor calza")

# Bootstrap sin partera: signos convierte, voidc-auto compila gen1,
# gen1 se compila a si mismo gen2 y calza byte a byte.
ruta = "/tmp/void-v10-voidc"
escribe(ruta, txt.encode("utf-8"))
corre([SIGNOS, ruta])
os.chmod(ruta, 0o755)
corre([AUTO, ruta])
gen1 = open(ruta, "rb").read()
ruta2 = "/tmp/void-v10-voidc2"
escribe(ruta2, voidc.encode(nodos))
os.chmod(ruta2, 0o755)
corre([ruta, ruta2])
gen2 = open(ruta2, "rb").read()
assert gen1 == gen2, "gen1 != gen2"
escribe(AUTO, gen2)
os.chmod(AUTO, 0o755)
print(f"punto fijo voidc: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")


def compila(nodes, nombre):
    ruta = f"/tmp/void-v10-{nombre}"
    escribe(ruta, voidc.encode(nodes))
    os.chmod(ruta, 0o755)
    corre([AUTO, ruta])
    return ruta, open(ruta, "rb").read()


def de(nombre):
    return voidc.de_signos(open(os.path.join(EJ, nombre + ".signos"),
                                encoding="utf-8").read())


# 1. Los tres FORMA=1/2 en disco: byte identico a la partera y corre.
for nombre in ("caza", "datos", "revoca"):
    ruta, binario = compila(de(nombre), nombre)
    partera = open(os.path.join(EJ, nombre), "rb").read()
    assert binario == partera, nombre
    print(f"{nombre}: {len(binario)} B identico a partera, "
          "compilado por voidc-auto")
assert corre(["/tmp/void-v10-caza"]).stdout.strip() == \
    "void cuenta=660066 suma=3300335709573"
assert corre(["/tmp/void-v10-datos",
              os.path.join(EJ, "datos.vcol")]).stdout.strip() == \
    "void cuenta=3987 suma=198431496"
r = corre(["/tmp/void-v10-revoca", os.path.join(EJ, "sesiones.vcol")],
          ok=False)
assert r.returncode == 7 and "ejecutadas=0" in r.stdout, r.stdout
r = corre(["/tmp/void-v10-revoca", os.path.join(EJ, "sesiones.vcol"),
           "⍰1168074219"])
assert "void ejecutada cuenta=15936" in r.stdout, r.stdout
print("caza/datos/revoca corren exactos; revoca sombra veto 7, "
      "aprobada ejecuta simulado")

# 2. Variantes nunca vistas: byte identico a partera y exacto.
base = [n for n in de("caza") if n[0] != O["HUELLA"]]
for n, reps, umb in ((1, 1, 0), (303, 7, 100), (304, 3, 55),
                     (1234567, 2, 81)):
    nodes = [(op, {"N": n, "REPS": reps, "PRUEBA_RIESGO": umb}.get(
        [k for k, v in O.items() if v == op][0], a), b)
        for op, a, b in base]
    ruta, binario = compila(voidc.con_huella(nodes), f"caza-{n}")
    assert binario == voidc.elf(voidc.codegen(n, reps, umb, False)), n
    cuenta = suma = 0
    riesgo = 11
    for i in range(n):
        if i % 3 == 0 and riesgo > umb:
            cuenta += 1
            suma += i
        riesgo = (riesgo + 37) % 101
    assert corre([ruta]).stdout.strip() == \
        f"void cuenta={cuenta} suma={suma}", n
print("variantes caza n=1/303/304/1234567 byte identicas y exactas")

base = [n for n in de("datos") if n[0] != O["HUELLA"]]
nodes = [(op, 3 if op == O["REPS"] else 0 if op == O["PRUEBA_RIESGO"]
          else a, b) for op, a, b in base]
ruta, binario = compila(voidc.con_huella(nodes), "datos-var")
assert binario == voidc.elf(voidc.codegen(0, 3, 0, True))
print("variante datos reps=3 umbral=0 byte identica")

base = [n for n in de("revoca") if n[0] != O["HUELLA"]]
nodes = [(op, 0 if op == O["PRUEBA_RIESGO"] else a, b)
         for op, a, b in base]
nodes = voidc.con_huella(nodes)
huella = nodes[-1][1]
ruta, binario = compila(nodes, "revoca-var")
assert binario == voidc.elf(voidc.codegen_iam(0, huella))
r = corre([ruta, os.path.join(EJ, "sesiones.vcol")], ok=False)
assert r.returncode == 7 and f"huella={huella}" in r.stdout
r = corre([ruta, os.path.join(EJ, "sesiones.vcol"), f"⍰{huella}"])
assert "void ejecutada" in r.stdout
print(f"variante revoca umbral=0 huella={huella} byte identica, "
      "token nuevo manda")

# 3. Errores duros: exit 9 y archivo intacto.
def sin(nodes, nombre):
    return [n for n in nodes if n[0] != O[nombre]]


def cambia(nodes, nombre, valor):
    return [(op, valor if op == O[nombre] else a, b)
            for op, a, b in nodes]


caza = [n for n in de("caza") if n[0] != O["HUELLA"]]
datos = [n for n in de("datos") if n[0] != O["HUELLA"]]
revoca = [n for n in de("revoca") if n[0] != O["HUELLA"]]
casos = {
    "sin-humano": voidc.con_huella(sin(revoca, "HUMANO_APRUEBA")),
    "revoca-reps2": voidc.con_huella(cambia(revoca, "REPS", 2)),
    "revoca-sobrante": voidc.con_huella(
        revoca + [(O["LLAVE_RED_LEER"], 0, 0)]),
    "sin-disco-efecto": voidc.con_huella(
        caza + [(O["EFECTO_DISCO"], 0, 0)]),
    "duplicado": voidc.con_huella(caza + [(O["ARENA"], 0, 0)]),
    "datos-sin-llave": voidc.con_huella(sin(datos, "LLAVE_DISCO_LEER")),
    "umbral-101": voidc.con_huella(cambia(caza, "PRUEBA_RIESGO", 101)),
    "n-cero": voidc.con_huella(cambia(caza, "N", 0)),
    "humano-sin-accion": voidc.con_huella(
        caza + [(O["HUMANO_APRUEBA"], 0, 0)]),
    "huella-alterada": voidc.con_huella(caza)[:-1]
        + [(O["HUELLA"], 12345, 0)],
}
for nombre, nodes in casos.items():
    ruta = f"/tmp/void-v10-err-{nombre}"
    datos_bin = voidc.encode(nodes)
    escribe(ruta, datos_bin)
    os.chmod(ruta, 0o755)
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode, r.stdout)
    assert open(ruta, "rb").read() == datos_bin, nombre
print(f"errores FORMA=1/2: exit 9, archivo intacto en {len(casos)} casos")

# 4. Medido: compilar caza entero con voidc-auto.
ts = []
for i in range(15):
    ruta = "/tmp/void-v10-bench"
    escribe(ruta, voidc.encode(de("caza")))
    os.chmod(ruta, 0o755)
    t = time.perf_counter()
    corre([AUTO, ruta])
    ts.append((time.perf_counter() - t) * 1000)
print(f"compila caza FORMA=1: mediana {statistics.median(ts):.2f} ms")
print("void v10 FORMA=1/2-en-void verificado")
