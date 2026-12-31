#!/usr/bin/env python3
# void v132: paquete publico sin privadas,
# claves demo regeneradas. El zip completo v131
# llevaba las privadas demo del operador; se
# trataron como compartidas. Aprobador, IdP,
# testigo y TLS se regeneraron y los signos/ELF
# que fijan sus publicas se recompilaron x86 y
# ARM; el manifiesto roto a epoca 2 con la
# epoca 1 revocada. El paquete publico se
# construye con eco/hace_paquete_publico.py:
# determinista, excluye privadas por nombre y
# audita contenido incluido fail-closed, con
# PUBLICO.json de hashes. Modo --publico corre
# sobre el arbol extraido sin privadas y no
# escribe signos ni genera claves: valida
# --publico prueba rotacion/firma/hashes/
# cadena/rechazos/punto fijo y declara las
# insignias omitidas. Sin modo, ademas corre
# la valida completa del operador con sus
# privadas locales 0600. Sin emojis.
import ast, hashlib, json, os, shutil, subprocess
import sys, tempfile, time, zipfile

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
PUBLICO = sys.argv[1:] == ["--publico"]
assert not sys.argv[1:] or PUBLICO, sys.argv
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco
import hace_paquete_publico as hpp
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

# Publicas v131 compartidas en el zip completo:
# ninguna puede seguir vigente en v132.
PUBLICAS_V131 = {
    "eco/clave-publica.txt":
        "368b7658dff525af090bd5bdcfbdf9a06601c52a0"
        "cac06a187627ccca5d1888d",
    "eco/clave-idp-publica.txt":
        "62c321d24ef1e8a639b6a5abc237263505434e9d"
        "967387e3f5191dfbd95607c8",
    "eco/clave-testigo-publica.txt":
        "5a7226b411a6a9b54703ac6e902067d4f44f91c2"
        "3fb461806b1b42577a1ea48d",
    "eco/tls-cert.pem":
        "301d5b4269e0a0bea552e505ae41bf0f89a7ad7e0"
        "d0cc85925eda9872a6a5f10",
    "eco/clave-manifiesto-publica.txt":
        "5b037337227a01af48804642f509f9a676da8042d"
        "0946b0f46c5dec76253eaea",
}
for rel, vieja in PUBLICAS_V131.items():
    actual = hashlib.sha256(open(
        os.path.join(RAIZ, rel), "rb").read()).hexdigest()
    assert actual != vieja, f"publica sin regenerar: {rel}"
print("claves regeneradas: aprobador, IdP, testigo, "
      "TLS y manifiesto ya no calzan con las "
      "publicas del zip v131")

if not PUBLICO:
    entradas, cuenta = hace_eco.escribe_todo()
else:
    entradas = hace_eco.catalogo()
    cuenta = hace_eco.cuenta_codigo()
assert len(entradas) == 133, len(entradas)
assert cuenta["programas_signos"] == 133, cuenta
assert cuenta["bytes_signos"] == 9588916, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 132
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 36, rutas
for clave in ("eco/hace_paquete_publico.py",
              "eco/verifica_v132.py",
              "publico/README.md"):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]), "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
rotacion = json.load(open(os.path.join(
    CONF, "ROTACION.json"), encoding="utf-8"))
assert [e["epoca"] for e in rotacion["cadena"]] == [1, 2]
revocadas = json.load(open(os.path.join(
    CONF, "REVOCADAS.json"), encoding="utf-8"))
assert revocadas["epoca"] == 2
assert len(revocadas["revocadas"]) == 2, revocadas
print("manifiesto v132: 36 archivos clave, hashes "
      "recalculados, rotacion epoca 2 y 2 revocadas, "
      "sin privadas")


def escribe(ruta, datos, modo=None):
    with open(ruta, "wb") as f:
        f.write(datos)
    if modo:
        os.chmod(ruta, modo)


# Punto fijo x86 intacto.
with tempfile.TemporaryDirectory() as td:
    ruta = os.path.join(td, "voidc")
    shutil.copy(os.path.join(EJ, "voidc.signos"), ruta)
    for herramienta in (os.path.join(EJ, "signos"),
                        os.path.join(EJ, "voidc-auto")):
        r = subprocess.run([herramienta, ruta],
                           capture_output=True, timeout=300)
        assert r.returncode == 0, herramienta
    elf_fijo = open(ruta, "rb").read()
assert elf_fijo == open(os.path.join(
    EJ, "voidc-auto"), "rb").read()
assert len(elf_fijo) == 192237, len(elf_fijo)
print(f"punto fijo x86: voidc-auto {len(elf_fijo)} B "
      "byte a byte")

# Punto fijo ARM en simulador (patron v131).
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
with open("/tmp/sim_arm64_v132.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v132",
                "/tmp/sim_arm64_v132.c"], check=True)
SIM = "/tmp/sim_arm64_v132"
grafo_propio = hs.grafo()
r = subprocess.run([SIM, os.path.join(ECO, "voidc-arm64")],
                   input=grafo_propio,
                   capture_output=True, timeout=600)
assert r.returncode == 0
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 101624, len(gen1)
assert gen1 == open(os.path.join(
    ECO, "voidc-arm"), "rb").read()
actual = gen1
for nombre in ("gen2", "gen3"):
    with tempfile.TemporaryDirectory() as td:
        compilador = os.path.join(td, "voidc-arm")
        escribe(compilador, actual, 0o755)
        ruta = os.path.join(td, "grafo")
        escribe(ruta, grafo_propio)
        r = subprocess.run([SIM, compilador, ruta],
                           capture_output=True, timeout=600)
        assert r.returncode == 0, nombre
        siguiente = open(ruta, "rb").read()
    assert siguiente == gen1, nombre
    actual = siguiente
print(f"punto fijo ARM gen1==gen2==gen3: {len(gen1)} B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()} "
      "en simulador")

# Paquete publico determinista y auditado.
with tempfile.TemporaryDirectory() as td:
    zip1 = os.path.join(td, "void-publico-v132.zip")
    zip2 = os.path.join(td, "otra.zip")
    t0 = time.perf_counter()
    res1 = hpp.construye(zip1)
    ms_zip = (time.perf_counter() - t0) * 1000
    res2 = hpp.construye(zip2)
    assert res1["sha256_zip"] == res2["sha256_zip"]
    assert open(zip1, "rb").read() == open(zip2, "rb").read()
    mani = hpp.audita_zip(zip1)
    assert mani["privadas_excluidas"] == \
        res1["privadas_excluidas"]
    if not PUBLICO:
        for rel in hpp.PRIVADAS_CONOCIDAS:
            if os.path.exists(os.path.join(RAIZ, rel)):
                assert rel in res1["privadas_excluidas"], rel
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        assert "void/PUBLICO.json" in nombres
        assert "void/publico/README.md" in nombres
        z.extractall(td)
        # zipfile.extractall no restaura permisos
        # Unix; unzip si. Se restauran del zip.
        for info in z.infolist():
            modo = info.external_attr >> 16
            if modo:
                os.chmod(os.path.join(td, info.filename),
                         modo)
    extraido = os.path.join(td, "void")
    for carpeta, _, archivos in os.walk(extraido):
        for nombre in archivos:
            rel = os.path.relpath(
                os.path.join(carpeta, nombre), extraido)
            assert not hpp.es_privada(rel), rel
            datos = open(os.path.join(
                carpeta, nombre), "rb").read()
            assert not hpp.contenido_privado(datos), rel
    t0 = time.perf_counter()
    r = subprocess.run(
        [sys.executable,
         os.path.join(extraido, "confianza", "valida.py"),
         "--publico"],
        capture_output=True, text=True, timeout=300)
    ms_publico = (time.perf_counter() - t0) * 1000
    assert r.returncode == 0, r.stdout + r.stderr
    datos = json.loads(r.stdout)
    assert datos["ok"] and datos["version"] == 132
    assert datos["modo"] == "publico-sin-privadas"
    assert datos["rotacion_clave"]["epoca_vigente"] == 2
    assert len(datos["insignias_omitidas"]) == 5
    print(f"paquete publico: {res1['archivos_incluidos']} "
          f"archivos, zip {res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista en dos "
          f"construcciones, privadas excluidas "
          f"{len(res1['privadas_excluidas'])}, extraido "
          f"valida --publico ok epoca 2")
    print(f"bench honesto: construir+auditar zip "
          f"{ms_zip:.1f} ms, valida --publico extraido "
          f"{ms_publico:.1f} ms proceso entero; sin "
          "ventaja inventada")

if not PUBLICO:
    t0 = time.perf_counter()
    r = subprocess.run(
        [sys.executable,
         os.path.join(CONF, "valida.py")],
        capture_output=True, text=True, timeout=600)
    ms_full = (time.perf_counter() - t0) * 1000
    assert r.returncode == 0, r.stdout + r.stderr
    datos = json.loads(r.stdout)
    assert datos["ok"] and datos["version"] == 132
    assert datos["rotacion_clave"]["epoca_vigente"] == 2
    print(f"valida completa operador: ok epoca 2 en "
          f"{ms_full:.1f} ms con privadas locales "
          "regeneradas")

print("verifica_v132 verde" + (" publico" if PUBLICO else ""))
