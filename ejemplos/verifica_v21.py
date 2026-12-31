#!/usr/bin/env python3
# Verifica void v21 pool por lote con despacho AVX-512 en el
# rango: main DETECTA una vez y deja la bandera en arena, cada
# obrero suma el rango contiguo de su lote con zmm (bloques de
# 64 u64) si hay AVX-512 o ymm (bloques de 32) si no, mismo
# binario, mismo reclamo por lote de v16, reduccion una sola
# vez al final y resto escalar exacto en ambas rutas. La
# bandera impresa prueba la ruta tomada. Sin opcode nuevo:
# punto fijo doble identico a v19/v20 y pool-lote v16 intacto
# byte a byte en signos. Sin emojis en codigo.
import hashlib, os, shutil, statistics, subprocess, sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import hace_voidc, hace_signos, hace_todo
EJ = os.path.join(RAIZ, "ejemplos")
AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")


def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def mediana_grupo(cmds, reps=11):
    ts = {i: [] for i in range(len(cmds))}
    salidas = [None] * len(cmds)
    for _ in range(reps):
        for i, cmd in enumerate(cmds):
            t = time.perf_counter()
            salidas[i] = corre(cmd).stdout.strip()
            ts[i].append((time.perf_counter() - t) * 1000)
    return [(salidas[i], statistics.median(ts[i]))
            for i in range(len(cmds))]


for nombre, autor in (("voidc", hace_voidc.construye()),
                      ("signos", hace_signos.construye())):
    txt = open(os.path.join(EJ, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == autor.signos(), nombre
    print(f"{nombre}.signos: {len(autor.nodes) + 1} nodos, autor calza")


def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v21-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta]); os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


gen1_ruta, gen1 = bootstrap("voidc", SIGNOS, AUTO)
_, gen2 = bootstrap("voidc", SIGNOS, gen1_ruta, "2")
assert gen1 == gen2, "voidc gen1 != gen2"
escribe(AUTO, gen2); os.chmod(AUTO, 0o755)
print(f"punto fijo voidc: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")

gen1_ruta, gen1 = bootstrap("signos", SIGNOS, AUTO)
_, gen2 = bootstrap("signos", gen1_ruta, AUTO, "2")
assert gen1 == gen2, "signos gen1 != gen2"
escribe(SIGNOS, gen2); os.chmod(SIGNOS, 0o755)
print(f"punto fijo signos: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v21-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta]); os.chmod(ruta, 0o755)
    corre([AUTO, ruta]); os.chmod(ruta, 0o755)
    if destino:
        shutil.copyfile(ruta, destino); os.chmod(destino, 0o755)
        return destino
    return ruta


def compila_disco(nombre, destino=None):
    texto = open(os.path.join(EJ, nombre + ".signos"),
                 encoding="utf-8").read()
    return compila_signos(nombre, texto, destino)


# pool-lote v16 intacto: el autor sin ancho emite los mismos
# signos que ya vivian en disco.
viejo = open(os.path.join(EJ, "pool-lote.signos"),
             encoding="utf-8").read().strip()
assert viejo == hace_todo.pool_lote().signos(), "pool-lote cambio"
print("pool-lote v16 signos identicos, sin tocar")

prog = hace_todo.pool_lote(ancho=True)
escribe(os.path.join(EJ, "pool-lote-ancho.signos"),
        (prog.signos() + "\n").encode("utf-8"))
ruta_ancho = compila_disco(
    "pool-lote-ancho", os.path.join(EJ, "pool-lote-ancho"))
print(f"pool-lote-ancho: {len(prog.nodes) + 1} nodos, "
      f"{os.path.getsize(ruta_ancho)} B ELF")

# Exacto en bordes en las tres rutas: despacho, ymm forzado y
# zmm forzado. La bandera impresa tiene que calzar con la ruta.
for fuerza in (0, 1, 2):
    for n, reps_t, tareas, hilos in (
            (0, 3, 0, 4), (1000, 2, 1, 4), (100003, 3, 37, 3),
            (50000, 2, 1000, 4), (99991, 2, 128, 2),
            (10, 3, 100, 4), (12345, 3, 7, 3)):
        esperado_total = reps_t * n * (n + 1) // 2
        for lote in (None, 1, 4, 16, 64, 100000):
            prog = hace_todo.pool_lote(
                n=n, reps=reps_t, tareas=tareas, hilos=hilos,
                lote=lote, ancho=True, fuerza=fuerza)
            ruta = compila_signos(
                f"ancho-{fuerza}-{n}-{tareas}-{hilos}-{lote}",
                prog.signos())
            for _ in range(5):
                lineas = corre([ruta]).stdout.strip().split("\n")
                assert lineas[:3] == [str(esperado_total),
                                      str(tareas), str(hilos)], \
                    (fuerza, n, tareas, hilos, lote, lineas)
                if fuerza == 1:
                    assert lineas[3] == "0", lineas
                if fuerza == 2:
                    assert lineas[3] == "1", lineas
    print(f"pool-lote-ancho fuerza={fuerza}: bordes exactos 5/5")

# Bench intercalado: v16 ymm contra v21 despacho contra v21
# ymm forzado (mismo binario ancho, bandera 0), pa' aislar el
# efecto del ancho de registro del costo del despacho.
esperado = 50 * 2000000 * 2000001 // 2
for tareas in (512, 8192, 32768):
    rutas = []
    for nombre, prog in (
            ("v16", hace_todo.pool_lote(tareas=tareas)),
            ("despacho", hace_todo.pool_lote(tareas=tareas,
                                             ancho=True)),
            ("ymm", hace_todo.pool_lote(tareas=tareas, ancho=True,
                                        fuerza=1)),
            ("zmm", hace_todo.pool_lote(tareas=tareas, ancho=True,
                                        fuerza=2))):
        rutas.append(compila_signos(f"bench-{nombre}-{tareas}",
                                    prog.signos()))
    res = mediana_grupo([[r] for r in rutas], reps=11)
    for i, (out, _ms) in enumerate(res):
        lineas = out.split("\n")
        assert lineas[:3] == [str(esperado), str(tareas), "4"], \
            (tareas, i, out)
    assert res[2][0].split("\n")[3] == "0"
    assert res[3][0].split("\n")[3] == "1"
    bandera = res[1][0].split("\n")[3]
    ms = [m for _o, m in res]
    print(f"tareas={tareas}: v16 ymm {ms[0]:.1f} ms, "
          f"v21 despacho(bandera={bandera}) {ms[1]:.1f} ms, "
          f"v21 ymm forzado {ms[2]:.1f} ms, "
          f"v21 zmm forzado {ms[3]:.1f} ms; "
          f"despacho/v16 {ms[0] / ms[1]:.2f}x, "
          f"zmm/ymm {ms[2] / ms[3]:.2f}x")

# Regresion por el camino void.
regresion = {
    "fib": "75025",
    "iam-general": "1979259\n9898183943636",
    "suma-vec": str(esperado),
    "suma-ancha": f"{esperado}",
    "pool": f"{esperado}\n512\n4",
    "pool-lote": f"{esperado}\n512\n4",
}
for nombre, esperado_out in regresion.items():
    ruta = compila_disco(nombre)
    out = corre([ruta]).stdout.strip()
    if nombre == "suma-ancha":
        assert out.split("\n")[0] == esperado_out, (nombre, out)
    else:
        assert out == esperado_out, (nombre, out)
ruta = compila_disco("revoca")
r = corre([ruta, os.path.join(EJ, "sesiones.vcol")], ok=False)
assert r.returncode == 7 and "ejecutadas=0" in r.stdout, r.stdout
print("regresion fib/iam/suma-vec/suma-ancha/pool/pool-lote/"
      "revoca exacta")
print("verifica_v21 OK")
