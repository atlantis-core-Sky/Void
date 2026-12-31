#!/usr/bin/env python3
# void v144: IAM real ligero SCIM 2.0.
# Adaptador iam-real/scim.py listo pa'
# Entra/Okta (base URL + token del operador)
# con propuesta -> aprobacion/politica
# firmada -> GET -> reserva anti-replay ->
# PATCH -> GET verificacion -> recibo
# firmado, probado contra el servidor SCIM
# de referencia iam-real/
# servidor_referencia.py (subset RFC 7644
# declarado, proceso separado, estado en
# temporal). Honesto: referencia local no es
# proveedor real; sin tenant/credenciales
# C08 sigue no_cumple. Sin programa signos
# nuevo: catalogo igual que v143. Modo
# --publico: claves SCIM frescas propias en
# ambas corridas, sin privada del operador.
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
IAM = os.path.join(RAIZ, "iam-real")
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
      "sin programa signos nuevo en v144, igual "
      "que v143")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 144
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 98, rutas
for clave in ("iam-real/scim.py",
              "iam-real/servidor_referencia.py",
              "iam-real/README.md",
              "eco/verifica_v144.py"):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
print("manifiesto v144: 98 archivos clave, hashes "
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
with open("/tmp/sim_arm64_v144.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v144",
                "/tmp/sim_arm64_v144.c"], check=True)
SIM = "/tmp/sim_arm64_v144"

# --- SCIM: servidor de referencia + adaptador ---
SCIM = os.path.join(IAM, "scim.py")
SERVIDOR = os.path.join(IAM, "servidor_referencia.py")
tiempos_flujo = []

with tempfile.TemporaryDirectory() as td:
    def ruta(nombre):
        return os.path.join(td, nombre)

    def escribe(nombre, datos, modo=0o600):
        with open(ruta(nombre), "w",
                  encoding="utf-8") as f:
            if isinstance(datos, str):
                f.write(datos)
            else:
                json.dump(datos, f)
        os.chmod(ruta(nombre), modo)
        return ruta(nombre)

    token = escribe("token.txt", "token-prueba-v144\n")
    token_malo = escribe("token-malo.txt",
                        "token-malo-v144-x\n")
    token_abierto = escribe("token-abierto.txt",
                            "token-prueba-v144\n", 0o644)
    semilla = escribe("semilla.json", {
        "users": [
            {"id": "u-1",
             "userName": "ana@ejemplo.com",
             "active": True},
            {"id": "u-2",
             "userName": "beto@ejemplo.com",
             "active": True}],
        "groups": [
            {"id": "g-1", "displayName": "ops",
             "members": [{"value": "u-2"}]}]})
    estado = ruta("estado.json")
    srv = subprocess.Popen(
        [sys.executable, SERVIDOR, "--puerto", "0",
         "--estado", estado, "--semilla", semilla,
         "--token-archivo", token],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True)
    try:
        linea = srv.stdout.readline()
        puerto = json.loads(linea)["puerto"]
        base = f"http://127.0.0.1:{puerto}"

        def meta():
            return json.load(open(estado))["_meta"]

        def scim(*args, esperado=0):
            r = corre([sys.executable, SCIM, *args],
                      timeout=60)
            assert r.returncode == esperado, \
                (args, r.returncode, r.stdout, r.stderr)
            return r

        def propuesta(nombre, operacion, usuario,
                      grupo=None, segundos=None,
                      base_url=None):
            args = ["propuesta", "--base-url",
                    base_url or base, "--operacion",
                    operacion, "--usuario-id", usuario,
                    "--salida", ruta(nombre)]
            if grupo:
                args += ["--grupo-id", grupo]
            if segundos:
                args += ["--segundos", str(segundos)]
            scim(*args)
            return ruta(nombre)

        def aprueba(prop, nombre):
            scim("aprueba", "--propuesta", prop,
                 "--clave-privada", ruta("privada.txt"),
                 "--salida", ruta(nombre))
            return ruta(nombre)

        def ejecuta(prop, aprob, esperado=0,
                    token_archivo=None, politica=None,
                    recibo=None):
            args = ["ejecuta", "--propuesta", prop,
                    "--aprobacion", aprob,
                    "--clave-publica",
                    ruta("publica.txt"),
                    "--clave-recibo-privada",
                    ruta("privada.txt"),
                    "--token-archivo",
                    token_archivo or token,
                    "--registro", ruta("usados.json")]
            if politica:
                args += ["--politica", politica]
            if recibo:
                args += ["--recibo", ruta(recibo)]
            t0 = time.perf_counter()
            r = scim(*args, esperado=esperado)
            ms = (time.perf_counter() - t0) * 1000
            return r, ms

        def leer(*args, esperado=0, base_url=None,
                 token_archivo=None):
            r = scim("leer", "--base-url",
                     base_url or base,
                     "--token-archivo",
                     token_archivo or token, *args,
                     esperado=esperado)
            return json.loads(r.stdout) \
                if esperado == 0 else r

        # claves frescas propias, privada 0600
        scim("genera-claves", "--privada",
             ruta("privada.txt"), "--publica",
             ruta("publica.txt"))
        assert (os.stat(ruta("privada.txt")).st_mode
                & 0o777) == 0o600

        # lectura por id, filtro userName y grupo
        assert leer("--usuario-id", "u-1")["active"] \
            is True
        assert leer("--user-name",
                    "ana@ejemplo.com")["id"] == "u-1"
        assert leer("--grupo-id", "g-1")["members"] \
            == ["u-2"]
        req = urllib.request.Request(
            base + "/ServiceProviderConfig",
            headers={"Authorization":
                     "Bearer token-prueba-v144"})
        with urllib.request.urlopen(req,
                                    timeout=10) as resp:
            config = json.loads(resp.read())
        assert config["patch"]["supported"] is True
        print("scim leer id/filtro/grupo + "
              "ServiceProviderConfig ok")

        # HTTPS fuera de loopback, token 0644 y
        # base con credenciales: veto sin conectar
        antes = meta()
        t0 = time.perf_counter()
        leer("--usuario-id", "u-1", esperado=7,
             base_url="http://10.255.255.1:9/scim")
        assert time.perf_counter() - t0 < 5
        leer("--usuario-id", "u-1", esperado=7,
             token_archivo=token_abierto)
        leer("--usuario-id", "u-1", esperado=7,
             base_url="https://u:p@ejemplo.com/scim")
        assert meta() == antes
        print("scim https no-loopback/token 0644/"
              "credenciales en URL: veto sin tocar")

        # propuesta desactivar + politica firmada
        prop = propuesta("p-desactivar.json",
                         "desactivar", "u-1")
        aprob = aprueba(prop, "a-desactivar.json")
        scim("firma-politica", "--base-url", base,
             "--operaciones",
             "desactivar,reactivar,grupo_agregar,"
             "grupo_quitar",
             "--clave-privada", ruta("privada.txt"),
             "--salida", ruta("politica.json"))
        scim("firma-politica", "--base-url", base,
             "--operaciones", "reactivar",
             "--clave-privada", ruta("privada.txt"),
             "--salida", ruta("politica-niega.json"))

        # sin aprobacion y con otra: veto, sin tocar
        vacia = escribe("a-vacia.json", {})
        antes = meta()
        ejecuta(prop, vacia, esperado=7)
        prop_otra = propuesta("p-otra.json",
                              "desactivar", "u-2")
        aprob_otra = aprueba(prop_otra, "a-otra.json")
        ejecuta(prop, aprob_otra, esperado=7)
        assert meta() == antes
        assert leer("--usuario-id", "u-1")["active"] \
            is True
        print("scim sin aprobacion/otra aprobacion: "
              "veto exit 7, proveedor intacto")

        # politica que niega: veto aunque aprueben
        antes = meta()
        ejecuta(prop, aprob, esperado=7,
                politica=ruta("politica-niega.json"))
        assert meta() == antes
        print("scim politica externa niega: veto "
              "sin tocar proveedor")

        # token malo 401: sin cambio y sin quemar
        antes = meta()
        r, _ = ejecuta(prop, aprob, esperado=3,
                       token_archivo=token_malo,
                       politica=ruta("politica.json"))
        assert "401" in r.stderr, r.stderr
        assert meta()["patch"] == antes["patch"]
        assert leer("--usuario-id", "u-1")["active"] \
            is True
        print("scim token malo 401: sin cambio, "
              "aprobacion no quemada")

        # flujo feliz desactivar + recibo firmado
        r, ms = ejecuta(prop, aprob,
                        politica=ruta("politica.json"),
                        recibo="recibo.json")
        tiempos_flujo.append(ms)
        recibo = json.loads(r.stdout)
        assert recibo["resultado"] == "ok"
        assert recibo["antes"]["usuario"]["active"] \
            is True
        assert recibo["despues"]["usuario"]["active"] \
            is False
        assert leer("--usuario-id", "u-1")["active"] \
            is False
        scim("verifica-recibo", "--recibo",
             ruta("recibo.json"), "--clave-publica",
             ruta("publica.txt"))
        print(f"scim desactivar feliz: PATCH+GET "
              f"verificado, recibo firmado ok, "
              f"proceso entero {ms:.1f} ms, "
              f"patch interno "
              f"{recibo['ms_patch_y_verificacion']} ms")

        # replay: veto sin tocar proveedor
        antes = meta()
        ejecuta(prop, aprob, esperado=7,
                politica=ruta("politica.json"))
        assert meta() == antes
        print("scim replay: veto exit 7, get/patch "
              "del proveedor sin mover")

        # recibo alterado rechazado
        alterado = json.load(open(ruta("recibo.json")))
        alterado["despues"]["usuario"]["active"] = True
        escribe("recibo-alterado.json", alterado)
        scim("verifica-recibo", "--recibo",
             ruta("recibo-alterado.json"),
             "--clave-publica", ruta("publica.txt"),
             esperado=7)
        print("scim recibo alterado: rechazado")

        # expirada: se firma viva, se ejecuta muerta
        prop_exp = propuesta("p-expira.json",
                             "reactivar", "u-1",
                             segundos=2)
        aprob_exp = aprueba(prop_exp, "a-expira.json")
        time.sleep(3)
        antes = meta()
        ejecuta(prop_exp, aprob_exp, esperado=7)
        assert meta() == antes
        assert leer("--usuario-id", "u-1")["active"] \
            is False
        print("scim aprobacion expirada: veto sin "
              "tocar proveedor")

        # reactivar feliz
        prop_re = propuesta("p-reactivar.json",
                            "reactivar", "u-1")
        aprob_re = aprueba(prop_re, "a-reactivar.json")
        r, ms = ejecuta(prop_re, aprob_re,
                        recibo="recibo-reactivar.json")
        tiempos_flujo.append(ms)
        assert leer("--usuario-id", "u-1")["active"] \
            is True
        print(f"scim reactivar feliz ok, {ms:.1f} ms")

        # grupo agregar/quitar + precondicion
        prop_g = propuesta("p-grupo.json",
                           "grupo_agregar", "u-1",
                           grupo="g-1")
        aprob_g = aprueba(prop_g, "a-grupo.json")
        ejecuta(prop_g, aprob_g)
        assert leer("--grupo-id", "g-1")["members"] \
            == ["u-1", "u-2"]
        prop_g2 = propuesta("p-grupo2.json",
                            "grupo_agregar", "u-2",
                            grupo="g-1")
        aprob_g2 = aprueba(prop_g2, "a-grupo2.json")
        antes = meta()
        ejecuta(prop_g2, aprob_g2, esperado=7)
        assert meta()["patch"] == antes["patch"]
        prop_g3 = propuesta("p-grupo3.json",
                            "grupo_quitar", "u-1",
                            grupo="g-1")
        aprob_g3 = aprueba(prop_g3, "a-grupo3.json")
        ejecuta(prop_g3, aprob_g3)
        assert leer("--grupo-id", "g-1")["members"] \
            == ["u-2"]
        print("scim grupo agregar/quitar ok, "
              "precondicion veta sin PATCH")

        # usuario inexistente: sin PATCH
        prop_no = propuesta("p-no.json", "desactivar",
                            "u-404")
        aprob_no = aprueba(prop_no, "a-no.json")
        antes = meta()
        r, _ = ejecuta(prop_no, aprob_no, esperado=3)
        assert "404" in r.stderr, r.stderr
        assert meta()["patch"] == antes["patch"]
        leer("--usuario-id", "u-404", esperado=3)
        print("scim usuario inexistente 404: sin "
              "PATCH")

        # operacion no listada: CLI y archivo a mano
        r = corre([sys.executable, SCIM, "propuesta",
                   "--base-url", base, "--operacion",
                   "borrar", "--usuario-id", "u-1",
                   "--salida", ruta("p-borrar.json")])
        assert r.returncode == 2, r.returncode
        mala = json.load(open(prop))
        mala["operacion"] = "borrar"
        escribe("p-borrar.json", mala)
        antes = meta()
        ejecuta(ruta("p-borrar.json"), aprob,
                esperado=7)
        assert meta() == antes
        print("scim operacion no listada: denegada "
              "por defecto sin tocar proveedor")
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=10)
        except subprocess.TimeoutExpired:
            srv.kill()

    # proveedor canalla: malformado y enorme
    conteo = {"patch": 0}

    class Canalla(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _responde(self, datos):
            self.send_response(200)
            self.send_header(
                "Content-Type", "application/scim+json")
            self.send_header("Content-Length",
                             str(len(datos)))
            self.end_headers()
            self.wfile.write(datos)

        def do_GET(self):
            if self.path.startswith("/enorme/"):
                self._responde(b"x" * 300000)
            elif self.path.startswith("/duplicado/"):
                self._responde(
                    b'{"id":"u-1","id":"u-1",'
                    b'"userName":"a","active":true}')
            else:
                self._responde(b"esto no es json")

        def do_PATCH(self):
            conteo["patch"] += 1
            self._responde(b"{}")

    canalla = HTTPServer(("127.0.0.1", 0), Canalla)
    hilo = threading.Thread(
        target=canalla.serve_forever, daemon=True)
    hilo.start()
    try:
        puerto_c = canalla.server_address[1]
        for modo in ("malformado", "enorme",
                     "duplicado"):
            base_c = f"http://127.0.0.1:{puerto_c}/{modo}"
            r = corre([sys.executable, SCIM, "leer",
                       "--base-url", base_c,
                       "--token-archivo", token,
                       "--usuario-id", "u-1"],
                      timeout=60)
            assert r.returncode == 3, (modo, r.stdout,
                                       r.stderr)
            prop_c = propuesta(f"p-{modo}.json",
                               "desactivar", "u-1",
                               base_url=base_c)
            aprob_c = aprueba(prop_c, f"a-{modo}.json")
            ejecuta(prop_c, aprob_c, esperado=3)
        assert conteo["patch"] == 0, conteo
        print("scim respuesta malformada/enorme/"
              "duplicada: fail-closed, cero PATCH")
    finally:
        canalla.shutdown()

print(f"bench honesto scim: flujo local ejecuta "
      f"mediana {statistics.median(tiempos_flujo):.1f} "
      f"ms proceso entero (desactivar/reactivar "
      f"contra referencia loopback)")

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
assert datos["version"] == 144
assert datos["iam_scim"]["ok"], datos["iam_scim"]
assert datos["iam_es256"]["ok"]
assert datos["tls_cadena_ec"]["ok"]
assert len(datos["insignias_omitidas"]) == 5
print("valida --publico ok v144 con insignia "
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
    assert datos["version"] == 144
    assert datos["iam_scim"]["ok"]
    assert datos["aislamiento_ia"]["estado"] == \
        "medido"
    print(f"valida completo ok v144, {ms:.1f} ms "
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
    zip1 = os.path.join(td, "void-publico-v144.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 144
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 144
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for nombre in (
                "void/iam-real/scim.py",
                "void/iam-real/servidor_referencia.py",
                "void/iam-real/README.md",
                "void/eco/verifica_v144.py"):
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
    assert datos["ok_prep"] and datos["version"] == 144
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
    assert estados["C08"] == "no_cumple"
    desp = datos["despliegue_c14"]
    assert desp["ok"] and len(desp["insignias_ok"]) == 5
    assert desp["privadas_en_origen"] == []
    assert desp["aislamiento_ia"]["cumple_c16"]
    assert datos["inventario"]["privadas_excluidas"] == []
    assert datos["valida_publico"]["ok"]
    print(f"paquete publico v144: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          "privadas; audita --publico "
          "--con-despliegue extraido ok_prep, C14, "
          "C15 y C16 cumplen medidos, C08 sigue "
          "no_cumple sin proveedor real, "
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

print("VERIFICACION v144 OK")
