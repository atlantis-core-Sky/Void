#!/usr/bin/env python3
# void v136: politica externa de capacidades.
# La llave declarada en el grafo no autoriza:
# una IA que escribe el grafo entero declara
# LLAVE_ARCHIVO_ESCRIBIR y el compilador solo
# la acepta (reproducido aqui: void_ia compila
# el adversarial). Quien autoriza es el operador
# firmando la politica fuera del programa;
# politica/compuerta.py verifica la firma y veta
# exit 7 capacidad/destino/agente no otorgado
# sin tocar la salida, exit 9 politica alterada,
# vencida o de otra clave. Modo --publico corre
# sobre el arbol extraido sin privadas: omite
# firmar con la del operador y lo declara.
# Sin emojis.
import ast, hashlib, json, os, shutil, statistics
import subprocess, sys, tempfile, time, zipfile

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
PUBLICO = sys.argv[1:] == ["--publico"]
assert not sys.argv[1:] or PUBLICO, sys.argv
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
sys.path.insert(0, os.path.join(RAIZ, "ia"))
import hace_eco
import hace_paquete_publico as hpp
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
import void_ia

BLOQUEOS = ["C07", "C08", "C09", "C10",
            "C11", "C12", "C13"]
CENTINELA = b"salida-vieja-no-tocar"
COMPUERTA = os.path.join(RAIZ, "politica",
                         "compuerta.py")

if not PUBLICO:
    entradas, cuenta = hace_eco.escribe_todo()
else:
    entradas = hace_eco.catalogo()
    cuenta = hace_eco.cuenta_codigo()
assert len(entradas) == 133, len(entradas)
assert cuenta["programas_signos"] == 133, cuenta
assert cuenta["bytes_signos"] == 9622792, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      "sin op ni programa nuevo en v136")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 136
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 50, rutas
for clave in ("politica/compuerta.py",
              "politica/README.md",
              "politica/ejemplo.json",
              "eco/verifica_v136.py",
              "eco/clave-publica.txt"):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
print("manifiesto v136: 50 archivos clave, hashes "
      "recalculados, sin privadas")


def corre(cmd, timeout=300):
    return subprocess.run(cmd, capture_output=True,
                          text=True, timeout=timeout)


def programa(nodos_sin_huella):
    nodos = list(nodos_sin_huella)
    nodos.append((13, void_ia.huella_de(nodos), 0))
    return void_ia.a_signos(nodos) + "\n"


def politica(caps, destinos=(), destinos6=(),
             agente="ia-externa", max_nodos=1000,
             vence=None):
    return {
        "version": 1, "agente": agente,
        "capacidades": list(caps),
        "externa_destinos": list(destinos),
        "externa6_destinos": list(destinos6),
        "max_nodos": max_nodos,
        "vence_unix": vence
        if vence is not None
        else int(time.time()) + 3600,
    }


# --- compuerta: adversarial y permitidos ---
if not PUBLICO:
    with tempfile.TemporaryDirectory() as td:
        def pon(nombre, texto):
            ruta = os.path.join(td, nombre)
            with open(ruta, "w", encoding="utf-8") as f:
                f.write(texto)
            return ruta

        def firma(pol, nombre="firmada.json",
                  privada=None):
            ruta = pon("pol-" + nombre,
                       json.dumps(pol))
            salida = os.path.join(td, nombre)
            cmd = [sys.executable, COMPUERTA, "firma",
                   ruta, salida]
            if privada:
                cmd += ["--privada", privada]
            r = corre(cmd)
            assert r.returncode == 0, r.stdout
            return salida

        def compuerta(*args):
            r = corre([sys.executable, COMPUERTA,
                       *args])
            return r, json.loads(r.stdout)

        firmada = firma(politica(["arena", "registro"]))
        fib = os.path.join(RAIZ, "ia", "ejemplos",
                           "fib.signos")
        tiempos = []
        for _ in range(5):
            t0 = time.perf_counter()
            r, datos = compuerta(
                "corre", fib, "--politica", firmada)
            tiempos.append(
                (time.perf_counter() - t0) * 1000)
            assert r.returncode == 0
            assert datos["decision"] == "permite"
            assert datos["salida_programa"] == "75025\n"
        print("permitido: fib corre 75025 con "
              "politica arena+registro firmada")

        # Adversarial: declara su propia llave de
        # escritura. El compilador solo lo acepta;
        # la compuerta lo veta sin tocar la salida.
        adv = pon("adv.signos", programa(
            [(1, 3, 0), (73, 0, 0), (20, 0, 0),
             (21, 0, 0), (50, 0, 0)]))
        elf_solo = os.path.join(td, "solo.elf")
        codigo, _ = void_ia.compila(adv, elf_solo)
        assert codigo == 0, "compilador solo debia "\
            "aceptar la llave declarada"
        salida = os.path.join(td, "adv.elf")
        with open(salida, "wb") as f:
            f.write(CENTINELA)
        r, datos = compuerta(
            "compila", adv, salida,
            "--politica", firmada)
        assert r.returncode == 7, r.stdout
        assert datos["decision"] == "veto"
        assert "archivo.escribir" in \
            datos["capacidades_pedidas"]
        assert open(salida, "rb").read() == CENTINELA
        print("adversarial: declarar "
              "LLAVE_ARCHIVO_ESCRIBIR compila solo, "
              "compuerta veta exit 7 salida intacta")

        # Efecto sin declarar capacidad en politica:
        # archivo.signos pide disco.leer.
        archivo = os.path.join(
            RAIZ, "ia", "ejemplos", "archivo.signos")
        r, datos = compuerta(
            "revisa", archivo, "--politica", firmada)
        assert r.returncode == 7
        assert "disco.leer" in \
            datos["capacidades_pedidas"]
        # Agente equivocado y max_nodos.
        r, datos = compuerta(
            "revisa", fib, "--politica", firmada,
            "--agente", "otra-ia")
        assert r.returncode == 7
        chica = firma(politica(["registro"],
                               max_nodos=10),
                      "chica.json")
        r, datos = compuerta(
            "revisa", fib, "--politica", chica)
        assert r.returncode == 7
        print("vetos: disco.leer no otorgada, agente "
              "ajeno y max_nodos, exit 7")

        # Externa: otorgar la capacidad no basta,
        # el destino exacto tiene que estar listado.
        ip = (127 << 0) | (0 << 8) | (0 << 16) \
            | (1 << 24)
        llave = (75, ip | (18447 << 32),
                 1798761600 | (99 << 32))
        ext = pon("ext.signos", programa(
            [(1, 3, 0), llave, (20, 0, 0),
             (21, 0, 0), (50, 0, 0)]))
        sin_destino = firma(
            politica(["registro", "externa"]),
            "sin-destino.json")
        r, datos = compuerta(
            "revisa", ext, "--politica", sin_destino)
        assert r.returncode == 7, r.stdout
        assert datos["externa_destino"] == \
            "127.0.0.1:18447:99"
        con_destino = firma(
            politica(["registro", "externa"],
                     ["127.0.0.1:18447:99"]),
            "con-destino.json")
        r, datos = compuerta(
            "revisa", ext, "--politica", con_destino)
        assert r.returncode == 0, r.stdout
        assert datos["decision"] == "permite"
        otro_destino = firma(
            politica(["registro", "externa"],
                     ["127.0.0.1:18448:99"]),
            "otro-destino.json")
        r, datos = compuerta(
            "revisa", ext, "--politica", otro_destino)
        assert r.returncode == 7
        print("externa: capacidad sin destino exacto "
              "veta, destino listado permite, "
              "puerto ajeno veta")

        # Politica alterada, vencida y otra clave.
        sobre = json.load(open(firmada,
                               encoding="utf-8"))
        sobre["politica"]["capacidades"].append(
            "archivo.escribir")
        alterada = pon("alterada.json",
                       json.dumps(sobre))
        r, datos = compuerta(
            "revisa", adv, "--politica", alterada)
        assert r.returncode == 9, r.stdout
        vencida = firma(
            politica(["registro"],
                     vence=int(time.time()) + 2),
            "vencida.json")
        time.sleep(2.2)
        r, datos = compuerta(
            "revisa", fib, "--politica", vencida)
        assert r.returncode == 9, r.stdout
        otra = firma(
            politica(["arena", "registro",
                      "archivo.escribir"]),
            "otra-clave.json",
            privada=os.path.join(
                ECO, "clave-idp-privada.txt"))
        r, datos = compuerta(
            "compila", adv, salida,
            "--politica", otra)
        assert r.returncode == 9, r.stdout
        assert open(salida, "rb").read() == CENTINELA
        print("politica alterada, vencida y firmada "
              "con otra clave: exit 9 sin tocar salida")
        print(f"bench honesto: compuerta corre fib "
              f"mediana {statistics.median(tiempos):.1f} "
              "ms proceso entero (firma verificada, "
              "compila y corre); sin ventaja inventada")

# --- punto fijo x86 y ARM intactos ---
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
assert len(elf_fijo) == 192237, len(elf_fijo)
print(f"punto fijo x86: voidc-auto {len(elf_fijo)} B "
      "byte a byte")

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
with open("/tmp/sim_arm64_v136.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v136",
                "/tmp/sim_arm64_v136.c"], check=True)
SIM = "/tmp/sim_arm64_v136"
grafo_propio = hs.grafo()
r = subprocess.run(
    [SIM, os.path.join(ECO, "voidc-arm64")],
    input=grafo_propio, capture_output=True,
    timeout=600)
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
           "--publico"], timeout=600)
datos = json.loads(r.stdout)
assert r.returncode == 0 and datos["ok"], r.stdout
assert datos["version"] == 136
assert len(datos["insignias_omitidas"]) == 5
assert "politica_externa_omitida" in datos
print("valida --publico ok v136, politica "
      "declarada omitida sin privada")
if not PUBLICO:
    t0 = time.perf_counter()
    r = corre([sys.executable,
               os.path.join(CONF, "valida.py")],
              timeout=900)
    ms = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], \
        r.stdout[-2000:]
    assert datos["version"] == 136
    assert isinstance(datos["politica_externa"], dict)
    print(f"valida completo ok v136 con politica "
          f"externa, {ms:.1f} ms proceso entero")

# --- paquete publico, auditoria, despliegue ---
def corre_audita(raiz, *extra):
    r = subprocess.run(
        [sys.executable,
         os.path.join(raiz, "auditoria", "audita.py"),
         "--raiz", raiz, *extra],
        capture_output=True, text=True, timeout=1200)
    return r, json.loads(r.stdout)


with tempfile.TemporaryDirectory() as td:
    zip1 = os.path.join(td, "void-publico-v136.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 136
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 136
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for nombre in ("void/politica/compuerta.py",
                       "void/politica/README.md",
                       "void/politica/ejemplo.json",
                       "void/eco/verifica_v136.py"):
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
    assert datos["ok_prep"] and datos["version"] == 136
    assert datos["listo_para_1_0"] is False
    assert datos["bloqueos_1_0"] == BLOQUEOS, datos
    estados = {c["id"]: c["estado"]
               for c in datos["criterios_1_0"]}
    assert [estados[f"C{i:02d}"] for i in range(1, 6)] \
        == ["cumple"] * 5, estados
    assert estados["C06"] == "no_verificado_aqui"
    assert estados["C14"] == "cumple", estados
    assert estados["C15"] == "cumple", estados
    assert all(estados[c] == "no_cumple"
               for c in BLOQUEOS)
    desp = datos["despliegue_c14"]
    assert desp["ok"] and len(desp["insignias_ok"]) == 5
    assert desp["politica_externa"]
    assert desp["privadas_en_origen"] == []
    assert datos["inventario"]["privadas_excluidas"] \
        == []
    assert datos["valida_publico"]["ok"]
    print(f"paquete publico v136: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          "privadas; audita --publico "
          "--con-despliegue extraido ok_prep, "
          "C14 y C15 cumplen medidos, "
          "listo_para_1_0 falso, bloqueos "
          f"{','.join(BLOQUEOS)}")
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
        + ["C14", "C15"]
    print("compuerta --estricto-1.0: exit 1 honesto, "
          "1.0 bloqueado")

print("VERIFICACION v136 OK")
