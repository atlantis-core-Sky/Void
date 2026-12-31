#!/usr/bin/env python3
# void v134: despliegue reproducible desde el
# paquete publico, cierre C14. Sin op nuevo ni
# programa de catalogo nuevo: construye el zip
# publico determinista sin privadas, lo extrae
# a un temporal, corre publico/despliega.py
# desde el extraido (claves propias frescas,
# signos/ELF x86 y ARM recompilados que fijan
# esas publicas, cadena de manifiesto propia
# epoca 1) y exige valida completa ok con las
# 5 insignias IAM/IdP en la copia. audita.py
# --publico --con-despliegue sobre el extraido
# marca C14 cumple medido en esa corrida; sin
# despliegue, C14 queda no_verificado_aqui y
# los bloqueos C07..C13 siguen no_cumple sin
# maquillar (IAM real sin credenciales no se
# finge). Modo --publico corre sobre el arbol
# extraido sin privadas. Sin emojis.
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

BLOQUEOS = ["C07", "C08", "C09", "C10",
            "C11", "C12", "C13"]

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
assert manifiesto["version"] == 134
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 43, rutas
for clave in ("auditoria/audita.py",
              "auditoria/README.md",
              "auditoria/CRITERIOS-1.0.md",
              "auditoria/MODELO-AMENAZAS.md",
              "eco/verifica_v133.py",
              "publico/despliega.py",
              "eco/verifica_v134.py"):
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
print("manifiesto v134: 43 archivos clave, hashes "
      "recalculados, rotacion epoca 2, sin privadas, "
      "con auditoria/ adentro")

# Criterios documentados = criterios medidos.
doc = open(os.path.join(
    RAIZ, "auditoria", "CRITERIOS-1.0.md"),
    encoding="utf-8").read()
for cid in [f"C{i:02d}" for i in range(1, 15)]:
    assert cid in doc, cid
print("criterios 1.0: C01..C14 documentados")


def escribe(ruta, datos, modo=None):
    with open(ruta, "wb") as f:
        f.write(datos)
    if modo:
        os.chmod(ruta, modo)


def corre_audita(raiz, *extra):
    r = subprocess.run(
        [sys.executable,
         os.path.join(raiz, "auditoria", "audita.py"),
         "--raiz", raiz, *extra],
        capture_output=True, text=True, timeout=300)
    return r, json.loads(r.stdout)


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

# Punto fijo ARM en simulador (patron v132).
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
with open("/tmp/sim_arm64_v134.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v134",
                "/tmp/sim_arm64_v134.c"], check=True)
SIM = "/tmp/sim_arm64_v134"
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

# Paquete publico + auditoria sobre el extraido.
with tempfile.TemporaryDirectory() as td:
    zip1 = os.path.join(td, "void-publico-v134.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 134
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 134
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for nombre in ("void/auditoria/audita.py",
                       "void/auditoria/CRITERIOS-1.0.md",
                       "void/auditoria/MODELO-AMENAZAS.md",
                       "void/eco/verifica_v133.py",
                       "void/publico/despliega.py",
                       "void/eco/verifica_v134.py"):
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
    assert datos["ok_prep"] and datos["version"] == 134
    assert datos["listo_para_1_0"] is False
    assert datos["bloqueos_1_0"] == BLOQUEOS, datos
    estados = {c["id"]: c["estado"]
               for c in datos["criterios_1_0"]}
    assert [estados[f"C{i:02d}"] for i in range(1, 6)] \
        == ["cumple"] * 5, estados
    assert estados["C06"] == "no_verificado_aqui"
    assert estados["C14"] == "cumple", estados
    assert all(estados[c] == "no_cumple" for c in BLOQUEOS)
    desp = datos["despliegue_c14"]
    assert desp["ok"] and len(desp["insignias_ok"]) == 5
    assert desp["privadas_en_origen"] == []
    assert desp["signos_cambiados"] > 0
    assert desp["elf_x86"] > 0 and desp["elf_arm64"] > 0
    assert datos["catalogo"] == {
        "programas": 133, "bytes_signos": 9536530}
    assert datos["inventario"]["privadas_excluidas"] == []
    assert datos["valida_publico"]["ok"]
    assert datos["valida_publico"]["epoca_vigente"] == 2
    print(f"paquete publico v134: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista; "
          f"audita --publico --con-despliegue "
          f"extraido ok_prep, C14 cumple medido, "
          f"listo_para_1_0 falso, bloqueos "
          f"{','.join(BLOQUEOS)}")
    print(f"bench honesto: audita --publico "
          f"--con-despliegue extraido "
          f"{ms_audita:.1f} ms proceso entero "
          f"(incluye valida --publico); huella arbol "
          f"{datos['inventario']['huella_arbol_publico']}")

    # Compuerta estricta: falla mientras haya bloqueos.
    r, datos = corre_audita(
        extraido, "--publico", "--sin-valida",
        "--estricto-1.0")
    assert r.returncode == 1, r.stdout
    assert datos["ok_prep"] and not datos["listo_para_1_0"]
    # --sin-valida: C02..C04 quedan no verificados
    # aqui y tambien bloquean la compuerta.
    assert datos["bloqueos_1_0"] == \
        ["C02", "C03", "C04"] + BLOQUEOS + ["C14"]
    estados = {c["id"]: c["estado"]
               for c in datos["criterios_1_0"]}
    assert estados["C14"] == "no_verificado_aqui"
    print("compuerta --estricto-1.0: exit 1 honesto, "
          "ok_prep verdadero y 1.0 bloqueado")

    # Despliegue directo desde el extraido: claves
    # propias frescas 0600 solo en la copia, signos
    # y ELF recompilados, cadena propia epoca 1 y
    # las 5 insignias completas en valida.
    destino = os.path.join(td, "despliegue")
    t0 = time.perf_counter()
    r = subprocess.run(
        [sys.executable,
         os.path.join(extraido, "publico",
                      "despliega.py"),
         destino],
        capture_output=True, text=True, timeout=1200)
    ms_desp = (time.perf_counter() - t0) * 1000
    assert r.returncode == 0, r.stdout + r.stderr
    desp = json.loads(r.stdout)
    assert desp["ok"] and desp["version"] == 134
    assert desp["origen"]["privadas_en_origen_excluidas"] == []
    assert desp["claves_propias"]["distintas_del_origen"]
    assert desp["insignias_ok"] == [
        "insignia_iam", "insignia_idp_tls",
        "antireplay_persistente",
        "insignia_idp_tls_externo",
        "ancla_monotona_signos"]
    rec = desp["recompilacion"]
    assert len(rec["signos_cambiados"]) > 0
    assert rec["elf_x86_recompilados"] == \
        len(rec["signos_cambiados"])
    assert rec["elf_arm64_recompilados"] > 0
    assert rec["catalogo"]["programas"] == 133
    assert desp["manifiesto_propio"]["epoca"] == 1
    assert desp["valida_completa"]["ok"]
    privadas = desp["claves_propias"][
        "privadas_solo_en_destino_0600"]
    assert len(privadas) == 5, privadas
    for rel in privadas:
        ruta = os.path.join(destino, rel)
        assert os.path.isfile(ruta), rel
        assert os.stat(ruta).st_mode & 0o777 == 0o600, rel
        assert not os.path.exists(
            os.path.join(extraido, rel)), rel
    assert os.path.isfile(
        os.path.join(destino, "DESPLIEGUE.json"))
    print(f"despliegue desde zip: "
          f"{len(rec['signos_cambiados'])} signos, "
          f"{rec['elf_x86_recompilados']} ELF x86, "
          f"{rec['elf_arm64_recompilados']} ARM64 y "
          f"{rec['copias_termux_actualizadas']} "
          f"termux recompilados, catalogo despliegue "
          f"{rec['catalogo']['bytes_signos']} B, "
          f"huella raiz propia "
          f"{desp['manifiesto_propio']['huella_raiz_propia']}, "
          f"5 insignias ok en {ms_desp:.1f} ms")

    # Tamper sobre copia del extraido, fail-closed.
    copia = os.path.join(td, "tamper")
    shutil.copytree(extraido, copia)

    def tamper_falla(fragmento):
        r, datos = corre_audita(
            copia, "--publico", "--sin-valida")
        assert r.returncode == 1, (fragmento, r.stdout)
        assert not datos["ok_prep"]
        assert fragmento in datos["error"], datos

    inocente = os.path.join(copia, "inocente.txt")
    escribe(inocente, b"d=" + b"a" * 300 + b"\n")
    tamper_falla("contenido privado incluido")
    os.remove(inocente)

    readme = os.path.join(copia, "auditoria", "README.md")
    original = open(readme, "rb").read()
    escribe(readme, original + b"tocado\n")
    tamper_falla("hash no calza")
    escribe(readme, original)

    enlace = os.path.join(copia, "enlace")
    os.symlink(os.path.join("ejemplos", "fib.signos"),
               enlace)
    tamper_falla("enlace simbolico")
    os.remove(enlace)

    falsa = os.path.join(
        copia, "eco", "clave-falsa-privada.txt")
    escribe(falsa, b"n=1\n", 0o600)
    tamper_falla("privadas presentes")
    os.remove(falsa)
    print("tamper fail-closed: contenido privado, "
          "hash tocado, enlace simbolico y privada "
          "en modo publico rechazados")

if not PUBLICO:
    r, datos = corre_audita(RAIZ)
    assert r.returncode == 0, r.stdout + r.stderr
    assert datos["ok_prep"] and not datos["listo_para_1_0"]
    # Sin --con-despliegue, C14 no se mide aqui y
    # bloquea como no_verificado_aqui; el cierre
    # medido es la corrida desde el zip de arriba.
    assert datos["bloqueos_1_0"] == BLOQUEOS + ["C14"]
    estados = {c["id"]: c["estado"]
               for c in datos["criterios_1_0"]}
    assert estados["C14"] == "no_verificado_aqui"
    assert all(estados[c] == "no_cumple" for c in BLOQUEOS)
    assert len(datos["inventario"]["privadas_excluidas"]) >= 7
    assert set(datos["inventario"]["permisos_privadas"]
               .values()) == {"0o600"}
    print("audita operador: ok_prep, privadas locales "
          "excluidas en 0600, bloqueos C07..C13 y C14 "
          "no verificado sin despliegue")
    t0 = time.perf_counter()
    r = subprocess.run(
        [sys.executable, os.path.join(CONF, "valida.py")],
        capture_output=True, text=True, timeout=600)
    ms_full = (time.perf_counter() - t0) * 1000
    assert r.returncode == 0, r.stdout + r.stderr
    datos = json.loads(r.stdout)
    assert datos["ok"] and datos["version"] == 134
    assert datos["rotacion_clave"]["epoca_vigente"] == 2
    print(f"valida completa operador: ok v134 epoca 2 "
          f"en {ms_full:.1f} ms")

print("verifica_v134 verde" + (" publico" if PUBLICO else ""))
