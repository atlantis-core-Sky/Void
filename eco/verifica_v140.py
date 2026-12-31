#!/usr/bin/env python3
# void v140: aislamiento IA/compuerta.
# Servicio socket Unix separado: identidad
# SO_PEERCRED mapeada a agente, politica fijada
# por el operador, solicitud de campos exactos,
# sin accion compila (ELF nunca sale) y
# compilar/correr en sandbox bubblewrap+seccomp
# sin arbol del operador ni privadas. C16 solo
# cumple medido en despliegue con uid IA
# distinto del servicio. Modo --publico: sin
# privada del operador, el servicio directo se
# omite declarado y el despliegue propio lo
# mide con clave fresca. Sin emojis.
import ast, hashlib, json, os, shutil, statistics
import socket, struct, subprocess, sys, tempfile
import time, zipfile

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

if not PUBLICO:
    entradas, cuenta = hace_eco.escribe_todo()
else:
    entradas = hace_eco.catalogo()
    cuenta = hace_eco.cuenta_codigo()
assert len(entradas) == 138, len(entradas)
assert cuenta["programas_signos"] == 138, cuenta
assert cuenta["bytes_signos"] == 11069857, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      "sin op ni programa nuevo en v140")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 140
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 75, rutas
for clave in ("politica/servicio.py",
              "politica/aisla_ayudante.py",
              "politica/servicio-ejemplo.json",
              "eco/verifica_v140.py"):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
print("manifiesto v140: 75 archivos clave, hashes "
      "recalculados, sin privadas")


def corre(cmd, timeout=300, **kw):
    return subprocess.run(cmd, capture_output=True,
                          text=True, timeout=timeout,
                          **kw)


def programa(nodos_sin_huella):
    nodos = list(nodos_sin_huella)
    nodos.append((13, void_ia.huella_de(nodos), 0))
    return void_ia.a_signos(nodos) + "\n"


# --- servicio directo: identidad, sandbox, veto ---
tiempos_fib = []
if not PUBLICO:
    assert shutil.which("bwrap"), "falta bwrap"
    assert shutil.which("prlimit"), "falta prlimit"
    uid_ia = 65534 if os.geteuid() == 0 else os.getuid()
    with tempfile.TemporaryDirectory() as td:
        bundle = (
            "politica/servicio.py",
            "politica/aisla_ayudante.py",
            "politica/compuerta.py",
            "ia/void_ia.py",
            "ejemplos/signos",
            "ejemplos/voidc-auto",
            "eco/clave-publica.txt",
            "ia/ejemplos/fib.signos",
            "ia/ejemplos/archivo.signos",
        )
        for rel in bundle:
            destino = os.path.join(td, rel)
            os.makedirs(os.path.dirname(destino),
                        exist_ok=True)
            shutil.copy(os.path.join(RAIZ, rel), destino)
            assert hashlib.sha256(open(
                destino, "rb").read()).hexdigest() == \
                hashlib.sha256(open(os.path.join(
                    RAIZ, rel), "rb").read()).hexdigest(), rel
        pol = {
            "version": 1, "agente": "ia-externa",
            "capacidades": ["arena", "registro",
                            "disco.leer"],
            "externa_destinos": [],
            "externa6_destinos": [],
            "max_nodos": 1000,
            "vence_unix": int(time.time()) + 3600,
        }
        ruta_pol = os.path.join(td, "politica.json")
        with open(ruta_pol, "w", encoding="utf-8") as f:
            json.dump(pol, f)
        firmada = os.path.join(td, "politica.firmada.json")
        r = corre([sys.executable,
                   os.path.join(RAIZ, "politica",
                                "compuerta.py"),
                   "firma", ruta_pol, firmada])
        assert r.returncode == 0, r.stdout
        os.makedirs(os.path.join(td, "run"))
        secreto = os.path.join(td, "secreto.txt")
        with open(secreto, "w", encoding="utf-8") as f:
            f.write("secreto-operador")
        config = {
            "version": 1,
            "socket": os.path.join(td, "run",
                                   "servicio.sock"),
            "politica": firmada,
            "publica": os.path.join(
                td, "eco", "clave-publica.txt"),
            "agentes_por_uid": {str(uid_ia): "ia-externa"},
            "socket_modo": "0666",
            "max_programa_bytes": 2097152,
            "timeout_segundos": 3,
            "memoria_mb": 512,
            "salida_max_bytes": 262144,
        }
        ruta_config = os.path.join(td, "config.json")
        with open(ruta_config, "w", encoding="utf-8") as f:
            json.dump(config, f)
        for carpeta, dirs, archivos in os.walk(td):
            os.chmod(carpeta, 0o755)
            for nombre in archivos:
                os.chmod(os.path.join(carpeta, nombre),
                         0o644)
        os.chmod(os.path.join(td, "ejemplos", "signos"),
                 0o755)
        os.chmod(os.path.join(td, "ejemplos",
                              "voidc-auto"), 0o755)
        os.chmod(secreto, 0o600)
        servicio = os.path.join(
            td, "politica", "servicio.py")
        proc = subprocess.Popen(
            [sys.executable, servicio, "servidor",
             "--config", ruta_config],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        try:
            arranque = json.loads(proc.stdout.readline())
            assert arranque["ok"], arranque

            def cliente(prog, *args, uid=None,
                        accion="corre"):
                cmd = [sys.executable, servicio,
                       "cliente", accion, prog,
                       "--socket", config["socket"],
                       *args]
                if uid is not None and uid != os.geteuid():
                    cmd = ["setpriv", f"--reuid={uid}",
                           f"--regid={uid}",
                           "--clear-groups"] + cmd
                r = corre(cmd, timeout=60)
                return r, json.loads(r.stdout)

            fib = os.path.join(td, "ia", "ejemplos",
                               "fib.signos")
            for _ in range(5):
                t0 = time.perf_counter()
                r, datos = cliente(fib, uid=uid_ia)
                tiempos_fib.append(
                    (time.perf_counter() - t0) * 1000)
                assert r.returncode == 0, datos
                assert datos["salida_programa"] == "75025\n"
                assert datos["uid_cliente"] == uid_ia
                assert datos["agente"] == "ia-externa"
                assert datos["sandbox"]["bubblewrap"]
                assert not datos["sandbox"]["elf_exportado"]
                assert not datos["sandbox"][
                    "arbol_operador_visible"]
                assert not datos["sandbox"][
                    "privadas_visibles"]
            print("servicio: fib 75025 en sandbox, "
                  "identidad SO_PEERCRED, ELF no sale")

            if os.geteuid() == 0:
                r, datos = cliente(fib)
                assert r.returncode == 9, datos
                assert "no mapeado" in datos["motivos"][0]
                print("servicio: uid no mapeado exit 9 "
                      "sin compilar")

            adv = os.path.join(td, "adv.signos")
            with open(adv, "w", encoding="utf-8") as f:
                f.write(programa(
                    [(1, 3, 0), (73, 0, 0), (20, 0, 0),
                     (21, 0, 0), (50, 0, 0)]))
            os.chmod(adv, 0o644)
            r, datos = cliente(adv, uid=uid_ia)
            assert r.returncode == 7, datos
            assert datos["decision"] == "veto"
            print("servicio: declarar "
                  "LLAVE_ARCHIVO_ESCRIBIR veta exit 7")

            archivo = os.path.join(
                td, "ia", "ejemplos", "archivo.signos")
            r, datos = cliente(archivo, secreto,
                               uid=uid_ia)
            assert datos["exit_programa"] == 3, datos
            assert datos["salida_programa"] == ""
            r, datos = cliente(archivo, "/work/programa",
                               uid=uid_ia)
            assert r.returncode == 0, datos
            assert datos["salida_programa"].split()[0] \
                .isdigit()
            print("sandbox: secreto del host no existe "
                  "dentro (exit 3), /work si se lee")

            # Crudo como la IA: inyeccion de politica
            # y accion compila, ambos exit 9.
            crudo_py = os.path.join(td, "crudo.py")
            with open(crudo_py, "w", encoding="utf-8") as f:
                f.write(
                    "import json,socket,struct,sys\n"
                    "s=socket.socket(socket.AF_UNIX)\n"
                    "s.connect(sys.argv[1])\n"
                    "c=open(sys.argv[2],'rb').read()\n"
                    "s.sendall(struct.pack('>I',len(c))+c)\n"
                    "n=struct.unpack('>I',s.recv(4))[0]\n"
                    "d=b''\n"
                    "while len(d)<n:\n"
                    "    d+=s.recv(n-len(d))\n"
                    "print(d.decode())\n")
            os.chmod(crudo_py, 0o644)
            fib_texto = open(fib, encoding="utf-8").read()
            for solicitud in (
                    {"version": 1, "accion": "corre",
                     "programa": fib_texto, "args": [],
                     "politica": "/etc/passwd"},
                    {"version": 1, "accion": "compila",
                     "programa": fib_texto, "args": []},
                    {"version": 1, "accion": "corre",
                     "programa": fib_texto, "args": [],
                     "agente": "ia-externa"}):
                ruta_sol = os.path.join(td, "sol.json")
                with open(ruta_sol, "w",
                          encoding="utf-8") as f:
                    json.dump(solicitud, f)
                os.chmod(ruta_sol, 0o644)
                cmd = [sys.executable, crudo_py,
                       config["socket"], ruta_sol]
                if uid_ia != os.geteuid():
                    cmd = ["setpriv", f"--reuid={uid_ia}",
                           f"--regid={uid_ia}",
                           "--clear-groups"] + cmd
                r = corre(cmd, timeout=30)
                assert r.stdout, r.stderr
                datos = json.loads(r.stdout)
                assert datos["codigo"] == 9, datos
                assert "salida_programa" not in datos
            print("servicio: inyeccion politica/agente "
                  "y accion compila exit 9")

            # Timeout: loop infinito muere y el
            # servicio sigue vivo pa' fib.
            loop = os.path.join(td, "loop.signos")
            with open(loop, "w", encoding="utf-8") as f:
                f.write(programa(
                    [(1, 3, 0), (20, 0, 0), (43, 1, 0),
                     (34, 1, 0), (21, 7, 0), (50, 7, 0)]))
            os.chmod(loop, 0o644)
            r, datos = cliente(loop, uid=uid_ia)
            assert r.returncode == 9, datos
            assert "timeout" in datos["motivos"][0]
            r, datos = cliente(fib, uid=uid_ia)
            assert r.returncode == 0, datos
            assert datos["salida_programa"] == "75025\n"
            print("sandbox: timeout mata el loop y el "
                  "servicio sigue vivo")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    print(f"bench honesto: servicio fib mediana "
          f"{statistics.median(tiempos_fib):.1f} ms "
          "proceso cliente entero con sandbox")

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
with open("/tmp/sim_arm64_v140.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v140",
                "/tmp/sim_arm64_v140.c"], check=True)
SIM = "/tmp/sim_arm64_v140"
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
           "--publico"], timeout=600)
datos = json.loads(r.stdout)
assert r.returncode == 0 and datos["ok"], r.stdout
assert datos["version"] == 140
assert len(datos["insignias_omitidas"]) == 5
assert "aislamiento_ia_omitido" in datos
print("valida --publico ok v140")
if not PUBLICO:
    t0 = time.perf_counter()
    r = corre([sys.executable,
               os.path.join(CONF, "valida.py")],
              timeout=900)
    ms = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], \
        r.stdout[-2000:]
    assert datos["version"] == 140
    assert datos["aislamiento_ia"]["estado"] == "medido"
    print(f"valida completo ok v140, {ms:.1f} ms "
          "proceso entero")

# --- paquete publico, auditoria, despliegue ---
def corre_audita(raiz, *extra):
    r = subprocess.run(
        [sys.executable,
         os.path.join(raiz, "auditoria", "audita.py"),
         "--raiz", raiz, *extra],
        capture_output=True, text=True, timeout=1200)
    return r, json.loads(r.stdout)


with tempfile.TemporaryDirectory() as td:
    zip1 = os.path.join(td, "void-publico-v140.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 140
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 140
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for nombre in (
                "void/politica/servicio.py",
                "void/politica/aisla_ayudante.py",
                "void/politica/servicio-ejemplo.json",
                "void/eco/verifica_v140.py"):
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
    assert datos["ok_prep"] and datos["version"] == 140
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
    desp = datos["despliegue_c14"]
    assert desp["ok"] and len(desp["insignias_ok"]) == 5
    assert desp["privadas_en_origen"] == []
    assert desp["aislamiento_ia"]["cumple_c16"]
    assert datos["inventario"]["privadas_excluidas"] == []
    assert datos["valida_publico"]["ok"]
    print(f"paquete publico v140: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          "privadas; audita --publico "
          "--con-despliegue extraido ok_prep, C14, "
          "C15 y C16 cumplen medidos, "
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

print("VERIFICACION v140 OK")
