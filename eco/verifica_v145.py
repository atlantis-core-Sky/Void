#!/usr/bin/env python3
# void v145: paquete ARM nativo pa' Termux.
# Sin TPM ni otra maquina aqui y sin fingir
# ARM nativo: zip determinista con binarios
# ARM64, manifiesto de hashes y corredor que
# solo declara nativo en aarch64/arm64 real;
# en x86 sale 9 y con simulador declara
# nativo=false. C07 se cierra solo con el
# recibo-arm.json de hardware real. Sin
# programa signos nuevo: catalogo igual que
# v144.
# Sin emojis.
import ast, hashlib, json, os, shutil
import statistics, subprocess, sys, tempfile
import threading, time, urllib.request, zipfile
from http.server import BaseHTTPRequestHandler
from http.server import HTTPServer

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
ARMN = os.path.join(RAIZ, "arm-nativo")
PUBLICO = sys.argv[1:] == ["--publico"]
assert not sys.argv[1:] or PUBLICO, sys.argv
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco
import hace_paquete_arm as hpa
import hace_paquete_publico as hpp
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

BLOQUEOS = ["C07", "C08", "C09", "C10",
            "C11", "C12", "C13"]

if not PUBLICO:
    entradas, cuenta = hace_eco.escribe_todo()
else:
    entradas = hace_eco.catalogo()
    cuenta = hace_eco.cuenta_codigo()
assert len(entradas) == 143, len(entradas)
assert cuenta["programas_signos"] == 143, cuenta
assert cuenta["bytes_signos"] == 13176532, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      "sin programa signos nuevo en v145, igual "
      "que v144")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 145
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 103, rutas
for clave in ("arm-nativo/corre-arm.py",
              "arm-nativo/README.md",
              "arm-nativo/MANIFIESTO-ARM.json",
              "eco/hace_paquete_arm.py",
              "eco/verifica_v145.py"):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
print("manifiesto v145: 103 archivos clave, hashes "
      "recalculados, sin privadas")


def corre(cmd, timeout=300, **kw):
    return subprocess.run(cmd, capture_output=True,
                          text=True, timeout=timeout,
                          **kw)


# Simulador ARM con flock (patron v129-v143).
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
sim_c = sim_c.replace(
    "#include <sys/syscall.h>",
    "#include <sys/syscall.h>\n#include <sys/file.h>")
sim_c = sim_c.replace(
    "      else { fprintf(stderr,\"svc %llu\\n\"",
    "      else if(e->R[8]==32){ /* flock v129 */\n"
    "        int k=flock((int)e->R[0],(int)e->R[1]);\n"
    "        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;\n"
    "      }\n"
    "      else { fprintf(stderr,\"svc %llu\\n\"")
assert "flock v129" in sim_c
with open("/tmp/sim_arm64_v145.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v145",
                "/tmp/sim_arm64_v145.c"], check=True)
SIM = "/tmp/sim_arm64_v145"


# --- paquete ARM nativo pa' Termux ---
with tempfile.TemporaryDirectory() as td:
    zip1 = os.path.join(td, "void-arm-v145.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpa.construye(zip1)
    res2 = hpa.construye(zip2)
    assert res1["version"] == 145
    assert res1["sha256_zip"] == res2["sha256_zip"]
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert nombres == sorted(nombres), nombres
        assert not any(hpp.es_privada(
            n[len("void-arm/"):]) for n in nombres)
        z.extractall(td)
        for info in z.infolist():
            modo = info.external_attr >> 16
            if modo:
                os.chmod(os.path.join(td, info.filename),
                         modo)
    raiz_arm = os.path.join(td, "void-arm")
    # x86 sin ejecutor: fail-closed, no finge nativo.
    r = corre([sys.executable,
               os.path.join(raiz_arm, "corre-arm.py")])
    datos = json.loads(r.stdout)
    assert r.returncode == 9 and not datos["ok"]
    assert datos["nativo"] is False
    # Con simulador declarado: flujo completo exacto,
    # recibo nativo=false (no cierra C07 aqui).
    t0 = time.perf_counter()
    r = corre([sys.executable,
               os.path.join(raiz_arm, "corre-arm.py"),
               "--ejecutor", SIM], timeout=600)
    ms_arm = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], r.stdout
    assert datos["nativo"] is False
    assert datos["fib"] == "75025"
    assert datos["demo"]["IAM_N"] == "197834"
    assert datos["compilado_en_sitio"]["salida"] == "75025"
    recibo = json.load(open(os.path.join(
        raiz_arm, "recibo-arm.json"), encoding="utf-8"))
    assert recibo == datos
    # Hash alterado: veto 9 sin correr.
    fib = os.path.join(raiz_arm, "bin", "void-fib-arm64")
    datos_fib = open(fib, "rb").read()
    with open(fib, "ab") as f:
        f.write(b"x")
    r = corre([sys.executable,
               os.path.join(raiz_arm, "corre-arm.py"),
               "--ejecutor", SIM])
    assert r.returncode == 9
    assert "hash no calza" in r.stdout
    with open(fib, "wb") as f:
        f.write(datos_fib)
    print(f"paquete ARM v145: {res1['archivos']} archivos, "
          f"zip {res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          "privadas; x86 sin ejecutor exit 9, con "
          "simulador fib/demo/compila-en-sitio exactos "
          f"nativo=false, {ms_arm:.1f} ms proceso entero; "
          "C07 sigue no_cumple sin recibo de hardware")

# --- punto fijo x86 y ARM ---
with tempfile.TemporaryDirectory() as td:
    ruta = os.path.join(td, "voidc")
    shutil.copy(os.path.join(EJ, "voidc.signos"), ruta)
    for herramienta in (os.path.join(EJ, "signos"),
                        os.path.join(EJ, "voidc-auto")):
        r = subprocess.run([herramienta, ruta],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 0, herramienta
    elf_fijo = open(ruta, "rb").read()
assert elf_fijo == open(os.path.join(
    EJ, "voidc-auto"), "rb").read()
assert len(elf_fijo) == 192604, len(elf_fijo)
print(f"punto fijo x86: voidc-auto {len(elf_fijo)} B "
      "byte a byte")

grafo_propio = hs.grafo()
r = subprocess.run(
    [SIM, os.path.join(ECO, "voidc-arm64")],
    input=grafo_propio, capture_output=True,
    timeout=600)
assert r.returncode == 0
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 101980, len(gen1)
assert gen1 == open(os.path.join(
    ECO, "voidc-arm"), "rb").read()
actual = gen1
for nombre in ("gen2", "gen3"):
    with tempfile.TemporaryDirectory() as td:
        compilador = os.path.join(td, "voidc-arm")
        with open(compilador, "wb") as f:
            f.write(actual)
        os.chmod(compilador, 0o755)
        ruta = os.path.join(td, "grafo")
        with open(ruta, "wb") as f:
            f.write(grafo_propio)
        r = subprocess.run([SIM, compilador, ruta],
                           capture_output=True,
                           timeout=600)
        assert r.returncode == 0, nombre
        siguiente = open(ruta, "rb").read()
    assert siguiente == gen1, nombre
    actual = siguiente
print(f"punto fijo ARM gen1==gen2==gen3: {len(gen1)} B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()} "
      "en simulador")

# --- valida publico y completo ---
r = corre([sys.executable,
           os.path.join(CONF, "valida.py"),
           "--publico"], timeout=900)
datos = json.loads(r.stdout)
assert r.returncode == 0 and datos["ok"], r.stdout
assert datos["version"] == 145
assert datos["iam_scim"]["ok"], datos["iam_scim"]
assert datos["iam_es256"]["ok"]
assert datos["tls_cadena_ec"]["ok"]
assert len(datos["insignias_omitidas"]) == 5
print("valida --publico ok v145 con insignia "
      "iam_scim de claves frescas")
if not PUBLICO:
    t0 = time.perf_counter()
    r = corre([sys.executable,
               os.path.join(CONF, "valida.py")],
              timeout=1200)
    ms = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], \
        r.stdout[-2000:]
    assert datos["version"] == 145
    assert datos["iam_scim"]["ok"]
    assert datos["aislamiento_ia"]["estado"] == \
        "medido"
    print(f"valida completo ok v145, {ms:.1f} ms "
          "proceso entero")

# --- paquete publico, auditoria, despliegue ---
def corre_audita(raiz, *extra):
    r = subprocess.run(
        [sys.executable,
         os.path.join(raiz, "auditoria", "audita.py"),
         "--raiz", raiz, *extra],
        capture_output=True, text=True, timeout=1800)
    return r, json.loads(r.stdout)


with tempfile.TemporaryDirectory() as td:
    zip1 = os.path.join(td, "void-publico-v145.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 145
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 145
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for nombre in (
                "void/arm-nativo/corre-arm.py",
                "void/arm-nativo/README.md",
                "void/arm-nativo/MANIFIESTO-ARM.json",
                "void/eco/hace_paquete_arm.py",
                "void/eco/verifica_v145.py"):
            assert nombre in nombres, nombre
        z.extractall(td)
        for info in z.infolist():
            modo = info.external_attr >> 16
            if modo:
                os.chmod(os.path.join(td, info.filename),
                         modo)
    extraido = os.path.join(td, "void")
    t0 = time.perf_counter()
    r, datos = corre_audita(extraido, "--publico",
                            "--con-despliegue")
    ms_audita = (time.perf_counter() - t0) * 1000
    assert r.returncode == 0, r.stdout + r.stderr
    assert datos["ok_prep"] and datos["version"] == 145
    assert datos["listo_para_1_0"] is False
    assert datos["bloqueos_1_0"] == BLOQUEOS, datos
    estados = {c["id"]: c["estado"]
               for c in datos["criterios_1_0"]}
    assert [estados[f"C{i:02d}"] for i in range(1, 6)] \
        == ["cumple"] * 5, estados
    assert estados["C06"] == "no_verificado_aqui"
    assert estados["C14"] == "cumple", estados
    assert estados["C15"] == "cumple", estados
    assert estados["C16"] == "cumple", estados
    assert all(estados[c] == "no_cumple"
               for c in BLOQUEOS)
    assert estados["C07"] == "no_cumple"
    assert estados["C08"] == "no_cumple"
    desp = datos["despliegue_c14"]
    assert desp["ok"] and len(desp["insignias_ok"]) == 5
    assert desp["privadas_en_origen"] == []
    assert desp["aislamiento_ia"]["cumple_c16"]
    assert datos["inventario"]["privadas_excluidas"] == []
    assert datos["valida_publico"]["ok"]
    print(f"paquete publico v145: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          "privadas; audita --publico "
          "--con-despliegue extraido ok_prep, C14, "
          "C15 y C16 cumplen medidos, C07/C08 siguen "
          "no_cumple sin hardware/proveedor real, "
          "listo_para_1_0 falso, "
          f"bloqueos {','.join(BLOQUEOS)}")
    print(f"bench honesto: audita --publico "
          f"--con-despliegue extraido {ms_audita:.1f} "
          "ms proceso entero")

    r, datos = corre_audita(
        extraido, "--publico", "--sin-valida",
        "--estricto-1.0")
    assert r.returncode == 1, r.stdout
    assert datos["ok_prep"] \
        and not datos["listo_para_1_0"]
    assert datos["bloqueos_1_0"] == \
        ["C02", "C03", "C04"] + BLOQUEOS \
        + ["C14", "C15", "C16"]
    print("compuerta --estricto-1.0: exit 1 honesto, "
          "1.0 bloqueado")

print("VERIFICACION v145 OK")
