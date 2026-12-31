#!/usr/bin/env python3
# Verificacion independiente void v4: esperado calculado fuera del
# binario, bordes chicos, veto, aprobacion y fallos a proposito.
import struct, subprocess, sys, tempfile, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import voidc

RAIZ = os.path.join(os.path.dirname(__file__), "..")
fallos = []

def corre(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()

def espera(nombre, cond, detalle=""):
    print(("ok  " if cond else "MAL ") + nombre + (" " + detalle if detalle else ""))
    if not cond:
        fallos.append(nombre)

def registro(huella, n, cuenta, suma, modo):
    h = 14695981039346656037
    for w in (huella, n, cuenta, suma, modo):
        h = ((h ^ w) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h

def esperado(path, umbral=80):
    d = open(path, "rb").read()
    assert d[:8] == b"VOIDSES4"
    n, = struct.unpack_from("<Q", d, 8)
    col = ((n + 63) // 64) * 64
    riesgo, viva = d[16:16 + n], d[16 + col:16 + col + n]
    ids = [i for i in range(n) if viva[i] and riesgo[i] > umbral]
    return n, len(ids), sum(ids)

signos = open(os.path.join(RAIZ, "ejemplos/revoca.signos"), encoding="utf-8").read()
huella = int(signos.strip().rsplit("⍟", 1)[1])
token = "⍰" + str(huella)
ses = os.path.join(RAIZ, "ejemplos/sesiones.vcol")
binario = os.path.join(RAIZ, "ejemplos/revoca")
n, cuenta, suma = esperado(ses)

rc, out = corre([binario, ses])
espera("veto sin aprobacion exit 7", rc == 7 and "ejecutadas=0" in out, out)
espera("veto impacto exacto", f"impacto_cuenta={cuenta}" in out and f"impacto_suma={suma}" in out)
espera("veto registro verificable", f"registro={registro(huella, n, cuenta, suma, 0)}" in out)

rc, out = corre([binario, ses, "⍰1"])
espera("veto token malo exit 7", rc == 7 and "ejecutadas=0" in out, out)
rc, out = corre([binario, ses, token + "x"])
espera("veto token con sobra exit 7", rc == 7 and "ejecutadas=0" in out, out)

rc, out = corre([binario, ses, token])
espera("aprobado exit 0 cuenta/suma exactas",
       rc == 0 and f"cuenta={cuenta}" in out and f"suma={suma}" in out, out)
espera("aprobado registro verificable",
       f"registro={registro(huella, n, cuenta, suma, 1)}" in out)

rc, out = corre([binario, os.path.join(RAIZ, "ejemplos/no-existe.vcol"), token])
espera("archivo ausente exit 3", rc == 3, out)

# Bordes chicos: riesgo 80 no cuenta, 81 si; viva manda; tamanos raros.
with tempfile.TemporaryDirectory() as td:
    for n_chico, riesgos, vivas in (
            (1, [81], [0xFF]), (1, [80], [0xFF]), (1, [100], [0]),
            (5, [0, 80, 81, 100, 81], [0xFF, 0xFF, 0xFF, 0, 0xFF]),
            (33, [(i * 37) % 101 for i in range(33)],
             [0xFF if i % 3 else 0 for i in range(33)])):
        col = ((n_chico + 63) // 64) * 64
        r = bytearray(col); v = bytearray(col)
        r[:n_chico] = bytes(riesgos); v[:n_chico] = bytes(vivas)
        path = os.path.join(td, "chico.vcol")
        open(path, "wb").write(b"VOIDSES4" + struct.pack("<Q", n_chico) + r + v)
        _, c, s = esperado(path)
        rc, out = corre([binario, path, token])
        espera(f"borde n={n_chico} cuenta={c} suma={s}",
               rc == 0 and f"cuenta={c}" in out and f"suma={s}" in out, out)

    # Fallos de compilacion a proposito, todos exit 1.
    def no_compila(nombre, texto):
        path = os.path.join(td, "malo.signos")
        open(path, "w", encoding="utf-8").write(texto + "\n")
        rc, out = corre([sys.executable, os.path.join(RAIZ, "src/voidc.py"),
                         path, "-o", os.path.join(td, "malo")])
        espera(nombre + " no compila exit 1", rc == 1, out)

    sin_humano = open(os.path.join(RAIZ, "ejemplos/revoca-sin-humano.signos"),
                      encoding="utf-8").read().strip()
    no_compila("sin humano.aprueba", sin_humano)
    no_compila("huella alterada", signos.strip().replace(str(huella), str(huella + 1)))
    no_compila("signo desconocido", signos.strip().replace("⦸", "☃"))
    # Sin llave sesion.revocar pero con huella recalculada: la logica
    # de llaves, no la huella, es la que lo tumba.
    nodos = [x for x in voidc.de_signos(signos)
             if x[0] not in (voidc.OPS["LLAVE_SESION_REVOCAR"], voidc.OPS["HUELLA"])]
    no_compila("sin llave sesion.revocar", voidc.a_signos(voidc.con_huella(nodos)))
    nodos = [x for x in voidc.de_signos(signos)
             if x[0] not in (voidc.OPS["SOMBRA"], voidc.OPS["HUELLA"])]
    no_compila("sin sombra", voidc.a_signos(voidc.con_huella(nodos)))

    # Regresion v2/v3: recompila identico byte a byte y resultado exacto.
    for nombre, args, salida in (
            ("caza", [], "void cuenta=660066 suma=3300335709573"),
            ("datos", [os.path.join(RAIZ, "ejemplos/datos.vcol")],
             "void cuenta=3987 suma=198431496")):
        nuevo = os.path.join(td, nombre)
        rc, out = corre([sys.executable, os.path.join(RAIZ, "src/voidc.py"),
                         os.path.join(RAIZ, f"ejemplos/{nombre}.signos"), "-o", nuevo])
        viejo = open(os.path.join(RAIZ, f"ejemplos/{nombre}"), "rb").read()
        espera(f"regresion {nombre} binario identico",
               rc == 0 and open(nuevo, "rb").read() == viejo)
        rc, out = corre([nuevo] + args)
        espera(f"regresion {nombre} resultado exacto", rc == 0 and out == salida, out)

print("FALLOS:", fallos if fallos else "ninguno")
sys.exit(1 if fallos else 0)
