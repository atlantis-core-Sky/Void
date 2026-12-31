#!/usr/bin/env python3
# void v125: confianza sobre cantidad, sin op
# nuevo ni programa de catalogo nuevo. Paquete
# ligero confianza/ (README + MANIFIESTO.json +
# valida.py solo biblioteca estandar, UTF-8, sin
# PDF) que sin confiar en RECIBO.md comprueba
# hashes de archivos clave, compila fib por la
# cadena signos -> voidc-auto y lo corre (75025),
# rechaza invalido y efecto sin llave sin tocar
# centinela, verifica punto fijo x86 byte a byte
# y corre la insignia IAM efimera real
# (iam-efimero + aprueba-efimero: veto ->
# aprobacion firmada -> ejecucion simulada ->
# replay rechazado, recibo VOID-IAC) y la
# insignia IdP TLS real (idp-tls + iam-idp-tls
# + aprueba-efimero en 127.0.0.1:18447: TCP en
# claro vetado, revocacion EXTERNA, consulta,
# veto, firma, ejecucion real en el directorio
# del servidor con foto VOID-IDS aplicada,
# replay codigo 3 y recibo VOID-IDR firmado por
# el IdP verificado en valida.py) en temporal
# con salida JSON. Esta verificacion corre el
# paquete tres veces (mediana), prueba que un
# archivo clave alterado en una copia del arbol
# hace fallar valida.py, y mantiene catalogo/
# cuenta y punto fijo x86/ARM (ARM en simulador,
# patron verifica_v122). Honesto: manifiesto sin
# firma (autenticidad exige hash por canal
# aparte), ejecucion IAM simulada con estado en
# el cwd, IdP solo loopback puerto fijo 18447,
# claves privadas locales sin HSM, sin
# auditoria externa. Sin emojis.
import ast, hashlib, json, os, shutil, statistics
import subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 131, len(entradas)
assert cuenta["bytes_signos"] == 9250350, cuenta
assert cuenta["programas_signos"] == 131, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
assert por_nombre["eco/voidc-wasm"]["bytes"] == 39371
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("regresion v124: mismo catalogo y misma "
      "cuenta, v125 no agrega programa ni signos")

# Paquete ligero: tres archivos UTF-8, sin PDF,
# valida.py solo biblioteca estandar y sin
# importar el proyecto que valida.
nombres = sorted(os.listdir(CONF))
assert nombres == ["MANIFIESTO.json", "README.md",
                   "valida.py"], nombres
total_conf = 0
for nombre in nombres:
    datos = open(os.path.join(CONF, nombre),
                 "rb").read()
    datos.decode("utf-8")
    assert not datos.startswith(b"%PDF"), nombre
    total_conf += len(datos)
assert total_conf < 65536, total_conf
fuente = open(os.path.join(CONF, "valida.py"),
              encoding="utf-8").read()
importados = set()
for nodo in ast.walk(ast.parse(fuente)):
    if isinstance(nodo, ast.Import):
        importados.update(a.name.split(".")[0]
                          for a in nodo.names)
    elif isinstance(nodo, ast.ImportFrom):
        importados.add((nodo.module or "").split(".")[0])
assert importados <= {"hashlib", "json", "os",
                      "shutil", "socket", "struct",
                      "subprocess", "sys",
                      "tempfile", "time"}, importados
print(f"confianza/: {nombres}, {total_conf} B en "
      f"total, UTF-8 sin PDF; valida.py importa "
      f"solo {sorted(importados)}")

# Manifiesto: hashes recalculados aqui, rutas
# clave presentes, recibo y privada fuera.
manifiesto = json.load(open(
    os.path.join(CONF, "MANIFIESTO.json"),
    encoding="utf-8"))
assert manifiesto["version"] == 125
assert manifiesto["algoritmo"] == "sha256"
rutas = [e["ruta"] for e in manifiesto["archivos"]]
for clave in ("ejemplos/signos",
              "ejemplos/voidc-auto",
              "ejemplos/voidc.signos",
              "ejemplos/fib.signos",
              "eco/iam-efimero",
              "eco/aprueba-efimero",
              "eco/idp-tls",
              "eco/iam-idp-tls",
              "eco/idp-tls.signos",
              "eco/iam-idp-tls.signos",
              "eco/clave-idp-publica.txt",
              "confianza/valida.py",
              "confianza/README.md",
              "eco/verifica_v125.py"):
    assert clave in rutas, clave
assert "RECIBO.md" not in rutas
assert not any("privada" in r for r in rutas), rutas
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
print(f"manifiesto: {len(rutas)} archivos clave con "
      f"sha256/tamano exactos; RECIBO.md y clave "
      f"privada fuera a proposito")


def corre_valida(raiz):
    t0 = time.perf_counter()
    r = subprocess.run(
        [sys.executable,
         os.path.join(raiz, "confianza", "valida.py")],
        capture_output=True, text=True, timeout=600)
    ms = (time.perf_counter() - t0) * 1000
    return r, json.loads(r.stdout), ms


# El paquete entero, tres veces: mismo resultado
# determinista salvo nonce/tiempos, mediana real.
corridas = []
for i in range(3):
    r, datos, ms = corre_valida(RAIZ)
    assert r.returncode == 0, (r.returncode, datos)
    assert datos["ok"] is True and datos["version"] == 125
    assert datos["manifiesto"]["archivos"] == len(rutas)
    assert datos["cadena"]["fib"] == 75025
    assert datos["cadena"]["invalido_rechazado"] is True
    assert datos["cadena"][
        "efecto_sin_llave_rechazado"] is True
    assert datos["cadena"]["centinela_intacto"] is True
    fijo = datos["punto_fijo_x86"]
    assert fijo["byte_a_byte"] is True
    assert fijo["bytes"] == 191999, fijo
    assert fijo["sha256"] == hashlib.sha256(open(
        os.path.join(EJ, "voidc-auto"), "rb").read()
    ).hexdigest()
    ins = datos["insignia_iam"]
    assert ins["usuarios"] == 9
    assert ins["propuestas"] == 7
    assert ins["acciones"] == [2, 2, 3]
    assert ins["ventana_ms"] == 300000
    assert ins["veto_exit"] == 7
    assert ins["aprobacion_bytes"] == 576
    assert ins["ejecucion_exit"] == 0
    assert ins["ejecucion"] == "simulada"
    assert ins["recibo_bytes"] == 320
    assert ins["replay_exit"] == 7
    assert ins["recibo_intacto_tras_replay"] is True
    idp = datos["insignia_idp_tls"]
    assert idp["tcp_en_claro_vetado"] is True
    assert idp["revocacion_externa_exit"] == 9
    assert idp["usuarios"] == 9
    assert idp["propuestas"] == 7
    assert idp["acciones"] == [2, 2, 3]
    assert idp["veto_exit"] == 7
    assert idp["aprobacion_bytes"] == 576
    assert idp["ejecucion_exit"] == 0
    assert idp["ejecucion"].startswith("real")
    assert idp["recibo_bytes"] == 752
    assert idp["recibo_firma_idp_verificada"] is True
    assert idp["foto_aplicada_firma_verificada"] is True
    assert idp["replay_codigo"] == 3
    assert idp["recibo_intacto_tras_replay"] is True
    assert idp["resumen_servidor"] == [7, 7, 3, 2, 9]
    corridas.append((datos, ms))
tokens = {d["insignia_iam"]["token"]
          for d, _ in corridas}
recibos = {d["insignia_iam"]["recibo_sha256"]
           for d, _ in corridas}
assert len(tokens) == 1 and len(recibos) == 1, \
    (tokens, recibos)
mediana = statistics.median(ms for _, ms in corridas)
ins = corridas[0][0]["insignia_iam"]
print(f"valida.py x3 ok: fib 75025, invalido y "
      f"efecto sin llave rechazados con centinela "
      f"intacto, punto fijo x86 191999 B byte a "
      f"byte, insignia IAM veto 7 -> aprobacion "
      f"576 B -> ejecucion 0 (simulada, recibo "
      f"VOID-IAC 320 B sha256 "
      f"{ins['recibo_sha256'][:16]}...) -> replay 7 "
      f"con recibo intacto; token/recibo "
      f"deterministas entre corridas")
idp = corridas[0][0]["insignia_idp_tls"]
print(f"insignia IdP TLS real: TCP en claro vetado, "
      f"revocacion EXTERNA exit 9 sin conectar, "
      f"consulta foto VOID-IDS, veto 7 reto VOID-AI2, "
      f"firma 576 B, ejecucion real 0 recibo "
      f"VOID-IDR 752 B firma IdP verificada, foto "
      f"aplicada (desactivar/privilegio/sesiones), "
      f"replay codigo 3, resumen servidor "
      f"{idp['resumen_servidor']}; etapa ms "
      f"{idp['tiempos_ms']}")
print(f"tiempos valida.py proceso entero: "
      f"{[round(ms, 1) for _, ms in corridas]} ms, "
      f"mediana {mediana:.1f} ms; insignia etapa "
      f"ms {ins['tiempos_ms']}; punto fijo "
      f"{corridas[0][0]['punto_fijo_x86']['ms']} ms")

# Un archivo clave alterado en una copia del
# arbol hace fallar el paquete: el manifiesto
# detecta deriva sin leer el recibo.
with tempfile.TemporaryDirectory() as td:
    for rel in rutas + ["eco/clave-privada.txt",
                        "eco/clave-idp-privada.txt",
                        "eco/tls-clave.pem"]:
        destino = os.path.join(td, rel)
        os.makedirs(os.path.dirname(destino),
                    exist_ok=True)
        shutil.copy(os.path.join(RAIZ, rel), destino)
    shutil.copy(os.path.join(CONF, "MANIFIESTO.json"),
                os.path.join(td, "confianza",
                             "MANIFIESTO.json"))
    r, datos, _ = corre_valida(td)
    assert r.returncode == 0 and datos["ok"] is True, \
        datos
    ruta_fib = os.path.join(td, "ejemplos",
                            "fib.signos")
    datos_fib = bytearray(open(ruta_fib, "rb").read())
    datos_fib[10] ^= 1
    with open(ruta_fib, "wb") as f:
        f.write(datos_fib)
    r, datos, _ = corre_valida(td)
    assert r.returncode == 1 and datos["ok"] is False
    assert "fib.signos" in datos["error"], datos
print("copia del arbol: valida ok sin tocar nada; "
      "un byte alterado en fib.signos -> exit 1 "
      "nombrando el archivo, sin leer RECIBO.md")

# Punto fijo x86 directo, patron verifica_v122.
SIGNOS_BIN = os.path.join(EJ, "signos")
VOIDC = os.path.join(EJ, "voidc-auto")
with tempfile.TemporaryDirectory() as td:
    ruta = os.path.join(td, "voidc")
    shutil.copy(os.path.join(EJ, "voidc.signos"), ruta)
    for herramienta in (SIGNOS_BIN, VOIDC):
        r = subprocess.run([herramienta, ruta],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 0, herramienta
    elf_fijo = open(ruta, "rb").read()
assert elf_fijo == open(VOIDC, "rb").read()
assert len(elf_fijo) == 191999, len(elf_fijo)
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B byte a byte")

# Punto fijo ARM gen1==gen2==gen3 en simulador,
# patron verifica_v122 (simulador de verifica_v75).
fuente75 = open(os.path.join(ECO, "verifica_v75.py"),
                encoding="utf-8").read()
sim_c = None
for nodo in ast.parse(fuente75).body:
    if (isinstance(nodo, ast.Assign)
            and len(nodo.targets) == 1
            and isinstance(nodo.targets[0], ast.Name)
            and nodo.targets[0].id == "SIM_C"):
        sim_c = ast.literal_eval(nodo.value)
assert sim_c
with open("/tmp/sim_arm64_v125.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v125",
                "/tmp/sim_arm64_v125.c"], check=True)
SIM = "/tmp/sim_arm64_v125"
VOIDC_ARM64 = os.path.join(ECO, "voidc-arm64")
VOIDC_ARM = os.path.join(ECO, "voidc-arm")


def compila_con(compilador, grafo, nombre):
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, nombre)
        with open(ruta, "wb") as f:
            f.write(grafo)
        r = subprocess.run([SIM, compilador, ruta],
                           capture_output=True,
                           timeout=600)
        assert r.returncode == 0, (nombre, r.returncode)
        return open(ruta, "rb").read()


grafo_propio = hs.grafo()
r = subprocess.run([SIM, VOIDC_ARM64],
                   input=grafo_propio,
                   capture_output=True, timeout=600)
assert r.returncode == 0, r.returncode
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 101376, len(gen1)
assert gen1 == open(VOIDC_ARM, "rb").read()
actual = gen1
for nombre in ("gen2", "gen3"):
    with tempfile.TemporaryDirectory() as td:
        compilador = os.path.join(td, "voidc-arm")
        with open(compilador, "wb") as f:
            f.write(actual)
        os.chmod(compilador, 0o755)
        siguiente = compila_con(
            compilador, grafo_propio, "propio.grafo")
    assert siguiente == gen1, nombre
    actual = siguiente
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()} "
      f"(simulador, no hardware)")

print("VERIFICACION v125 OK")
