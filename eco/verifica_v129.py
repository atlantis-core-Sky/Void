#!/usr/bin/env python3
# void v129: candado multiproceso en signos.
# ARCHIVO=71 sub 12 CANDADO (flock LOCK_EX
# bloqueante sobre fd, llave archivo.escribir,
# SIN_DISCO lo prohibe, sub 13+ no existe) en
# semilla src/voidc.py, voidc en signos
# (voidc-auto), ARM gen0 (voidc-arm64/oraculo)
# y ARM gen1 en signos (voidc-arm), espejos
# ia/void_ia.py y especificacion.
# eco/iam-efimero abre iam-efimero-candado.bin
# con ABRE_AGREGAR y toma CANDADO al inicio,
# antes de leer CSV/estado/propuesta/
# aprobacion, retenido hasta salir (el kernel
# lo suelta al salir o kill -9); abrir/flock
# fallido = 0 4008 exit 9 sin tocar recibo/
# estado. Cierra el hueco de v128: directo
# multiproceso mismo cwd ya ejecuta una vez.
# Honesto: flock es advisory (quien no lo toma
# puede saltarlo, demostrado), restaurar todo
# el cwd resucita el replay sin ancla externa
# (demostrado, v128), ARM en simulador con
# flock del anfitrion parcheado en el sim.
# Sin emojis.
import ast, fcntl, hashlib, json, os, shutil
import statistics, subprocess, sys, tempfile
import time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
sys.path.insert(0, os.path.join(RAIZ, "ia"))
import hace_eco
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
import voidc
import void_ia
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 131, len(entradas)
assert cuenta["bytes_signos"] == 9251826, cuenta
assert cuenta["programas_signos"] == 131, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

# Manifiesto v129: hashes recalculados aqui,
# iam-efimero/voidc/verifica_v129 dentro.
manifiesto = json.load(open(
    os.path.join(CONF, "MANIFIESTO.json"),
    encoding="utf-8"))
assert manifiesto["version"] == 129
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 26, rutas
for clave in ("ejemplos/voidc-auto",
              "ejemplos/voidc.signos",
              "eco/iam-efimero",
              "eco/iam-efimero.signos",
              "eco/verifica_v129.py"):
    assert clave in rutas, clave
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
print("manifiesto v129: 26 archivos clave, hashes "
      "recalculados aqui calzan")

CSV = (b"id,nombre,riesgo,activo,privilegio,"
       b"dias_inactivo,sesiones\n"
       b"1,ana,10,1,1,0,1\n"
       b"2,beto.admin,90,1,3,120,2\n"
       b"3,cora-ops,85,1,1,95,0\n"
       b"4,dario_9,20,1,2,200,0\n"
       b"5,elena,95,1,4,0,1\n"
       b"6,fabio,88,1,2,3,7\n"
       b"7,gala,10,0,1,30,3\n"
       b"8,hugo,10,0,3,30,0\n"
       b"9,ines,79,1,4,89,4\n")
CENTINELA = b"recibo-viejo-no-tocar"
IAM = os.path.join(ECO, "iam-efimero")
APRUEBA = os.path.join(ECO, "aprueba-efimero")


def escribe(ruta, datos, modo=None):
    with open(ruta, "wb") as f:
        f.write(datos)
    if modo:
        os.chmod(ruta, modo)


def sesion_firmada(td):
    # veto -> firma; deja aprobacion lista en td.
    escribe(os.path.join(td, "usuarios.csv"), CSV)
    escribe(os.path.join(
        td, "iam-efimero-recibo.bin"), CENTINELA)
    r = subprocess.run(
        [IAM, os.path.join(td, "usuarios.csv")],
        cwd=td, capture_output=True, text=True,
        timeout=120)
    assert r.returncode == 7, r.stdout
    assert os.path.exists(os.path.join(
        td, "iam-efimero-candado.bin"))
    escribe(os.path.join(td, "clave.txt"),
            open(os.path.join(
                ECO, "clave-privada.txt"),
                "rb").read(), 0o600)
    escribe(os.path.join(td, "firma.cfg"),
            b"VOID-APRUEBA-EFIMERO1\n"
            b"iam-efimero-propuesta.bin\nclave.txt\n"
            b"iam-efimero-aprueba.bin\n")
    r = subprocess.run([APRUEBA, "firma.cfg"],
                       cwd=td, capture_output=True,
                       text=True, timeout=120)
    assert r.returncode == 0, r.stdout


def corre_iam(td):
    r = subprocess.run(
        [IAM, os.path.join(td, "usuarios.csv")],
        cwd=td, capture_output=True, text=True,
        timeout=120)
    return r.returncode, [int(x)
                           for x in r.stdout.split()]


# Flujo normal intacto: veto -> firma -> ejecuta
# -> replay veto con recibo intacto.
with tempfile.TemporaryDirectory() as td:
    sesion_firmada(td)
    codigo, salida = corre_iam(td)
    assert codigo == 0 and salida[0] == 1, salida
    recibo = open(os.path.join(
        td, "iam-efimero-recibo.bin"), "rb").read()
    assert recibo[:8] == b"VOID-IAC"
    codigo, _ = corre_iam(td)
    assert codigo == 7
    assert open(os.path.join(
        td, "iam-efimero-recibo.bin"),
        "rb").read() == recibo
print("flujo normal: veto exit 7 -> firma -> "
      "ejecuta exit 0 recibo VOID-IAC -> replay "
      "exit 7 recibo intacto, candado creado")

# Concurrencia directa: 8 procesos, misma
# aprobacion, exactamente 1 ejecuta. 5 rondas.
for ronda in range(5):
    with tempfile.TemporaryDirectory() as td:
        sesion_firmada(td)
        procs = [subprocess.Popen(
            [IAM, os.path.join(td, "usuarios.csv")],
            cwd=td, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
            for _ in range(8)]
        codigos = sorted(
            p.communicate(timeout=120)
            and p.returncode for p in procs)
        assert codigos == [0] + [7] * 7, \
            (ronda, codigos)
print("concurrencia directa x8 misma aprobacion: "
      "5 rondas, cada una 1 exit 0 y 7 exit 7")

# Fail-closed: candado es directorio, abrir
# falla -> 0 4008 exit 9, recibo/estado intactos,
# sin propuesta emitida.
with tempfile.TemporaryDirectory() as td:
    escribe(os.path.join(td, "usuarios.csv"), CSV)
    escribe(os.path.join(
        td, "iam-efimero-recibo.bin"), CENTINELA)
    escribe(os.path.join(
        td, "iam-efimero-estado.bin"), CENTINELA)
    os.makedirs(os.path.join(
        td, "iam-efimero-candado.bin"))
    codigo, salida = corre_iam(td)
    assert codigo == 9 and salida == [0, 4008], \
        (codigo, salida)
    for nombre in ("iam-efimero-recibo.bin",
                   "iam-efimero-estado.bin"):
        assert open(os.path.join(td, nombre),
                    "rb").read() == CENTINELA
    assert not os.path.exists(os.path.join(
        td, "iam-efimero-propuesta.bin"))
print("fail-closed candado: directorio en la ruta "
      "-> 0 4008 exit 9, recibo/estado intactos, "
      "sin propuesta")

# Programa retenedor en signos: abre_agregar +
# candado + duerme; pa' contencion signos-signos
# y kill -9. Ruta en arena con pon_bytes de
# hace_iam (mismo patron que iam-efimero).
from hace_iam import pon_bytes


def grafo_retenedor(duerme_ms=30000):
    import hace_firma as hf
    p = hf.P(declaraciones=[
        "LLAVE_ARCHIVO_ESCRIBIR", "LLAVE_TIEMPO"])
    p.const(7, 65536).n("ALLOC", 0, 7)
    pon_bytes(p, 512, b"iam-efimero-candado.bin\x00")
    p.n("MOV", 4, 0).const(7, 512).n("ADD", 4, 7)
    p.archivo_abre_agregar(1, 4)
    p.archivo_candado(2, 1)
    p.n("PRINT", 2)
    p.const(3, duerme_ms)
    p.n("TIEMPO", 2, voidc.pack_tiempo_reg(
        "DUERME", 3))
    p.const(7, 0).n("EXIT", 7)
    return p


with tempfile.TemporaryDirectory() as td:
    ruta = os.path.join(td, "retenedor")
    escribe(ruta, grafo_retenedor().signos()
            .encode("utf-8") + b"\n")
    for herramienta in (os.path.join(EJ, "signos"),
                        os.path.join(EJ, "voidc-auto")):
        r = subprocess.run([herramienta, ruta],
                           capture_output=True,
                           timeout=120)
        assert r.returncode == 0, herramienta
    os.chmod(ruta, 0o755)
    escribe(os.path.join(td, "usuarios.csv"), CSV)
    escribe(os.path.join(
        td, "iam-efimero-recibo.bin"), CENTINELA)
    retenedor = subprocess.Popen(
        [ruta], cwd=td, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True)
    linea = retenedor.stdout.readline()
    assert linea.strip() == "0", linea
    # Advisory demostrado: sin tomar el candado,
    # otro proceso escribe el archivo igual.
    escribe(os.path.join(
        td, "iam-efimero-candado.bin"), b"salto")
    # Contencion real: iam-efimero bloquea.
    iam_proc = subprocess.Popen(
        [IAM, os.path.join(td, "usuarios.csv")],
        cwd=td, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True)
    time.sleep(0.7)
    assert iam_proc.poll() is None, \
        "iam no bloqueo con candado retenido"
    # kill -9 del retenedor suelta el candado.
    retenedor.kill()
    retenedor.communicate(timeout=30)
    assert retenedor.returncode == -9
    out, _ = iam_proc.communicate(timeout=60)
    assert iam_proc.returncode == 7, out
print("contencion signos-signos: retenedor con "
      "CANDADO bloquea a iam-efimero, escritura "
      "sin candado salta el flock (advisory), "
      "kill -9 suelta y iam entra veto exit 7")

# Rollback de todo el cwd: sin ancla externa el
# replay resucita (limite honesto, no fingido).
with tempfile.TemporaryDirectory() as td:
    sesion_firmada(td)
    foto = {}
    for nombre in os.listdir(td):
        ruta = os.path.join(td, nombre)
        if os.path.isfile(ruta):
            foto[nombre] = open(ruta, "rb").read()
    codigo, _ = corre_iam(td)
    assert codigo == 0
    for nombre, datos in foto.items():
        escribe(os.path.join(td, nombre), datos)
    codigo, _ = corre_iam(td)
    assert codigo == 0, codigo
print("limite demostrado: restaurar todo el cwd "
      "resucita el replay exit 0; sin ancla "
      "monotona externa no se resiste (v128)")

# Rechazos y aceptacion de CANDADO en todas las
# rutas que compilan ARCHIVO.
def grafo_candado(llaves, sub=12, b_extra=0):
    nodos = [(O["FORMA"], 3, 0),
             (O["REGISTRO"], 0, 0),
             (O["ARENA"], 0, 0)]
    nodos += [(O[k], 0, 0) for k in llaves]
    nodos += [(O["CONST"], 1, 0),
              (O["ARCHIVO"], 2,
               sub | (1 << 4) | b_extra),
              (O["CONST"], 7, 0),
              (O["EXIT"], 7, 0)]
    return voidc.con_huella(nodos)


casos = [
    ("ok escribir", ["LLAVE_ARCHIVO_ESCRIBIR"],
     12, 0, True),
    ("sin llave", [], 12, 0, False),
    ("solo leer", ["LLAVE_ARCHIVO_LEER"],
     12, 0, False),
    ("SIN_DISCO", ["LLAVE_ARCHIVO_ESCRIBIR",
                   "SIN_DISCO"], 12, 0, False),
    ("sub 13", ["LLAVE_ARCHIVO_ESCRIBIR"],
     13, 0, False),
    ("bits sobrantes", ["LLAVE_ARCHIVO_ESCRIBIR"],
     12, 128, False),
]

# Simulador ARM con flock del anfitrion.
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
    "#include <sys/syscall.h>\n"
    "#include <sys/file.h>")
sim_c = sim_c.replace(
    "      else { fprintf(stderr,\"svc %llu\\n\"",
    "      else if(e->R[8]==32){ /* flock v129 */\n"
    "        int k=flock((int)e->R[0],(int)e->R[1]);\n"
    "        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;\n"
    "      }\n"
    "      else { fprintf(stderr,\"svc %llu\\n\"")
assert "flock v129" in sim_c
with open("/tmp/sim_arm64_v129.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v129",
                "/tmp/sim_arm64_v129.c"], check=True)
SIM = "/tmp/sim_arm64_v129"
VOIDC_ARM64 = os.path.join(ECO, "voidc-arm64")
VOIDC_ARM = os.path.join(ECO, "voidc-arm")

for nombre, llaves, sub, b_extra, ok in casos:
    nodos = grafo_candado(llaves, sub, b_extra)
    grafo = voidc.encode(nodos)
    # Oraculo ARM gen0 (Python) y espejo ia.
    assert (hv.compila_oraculo(grafo) is not None) \
        == ok, ("oraculo", nombre)
    errores = void_ia.valida(nodos)
    assert (not errores) == ok, \
        ("void_ia", nombre, errores)
    with tempfile.TemporaryDirectory() as td:
        # Semilla Python x86.
        ruta = os.path.join(td, "g")
        escribe(ruta, grafo)
        r = subprocess.run(
            [sys.executable,
             os.path.join(RAIZ, "src", "voidc.py"),
             ruta, "-o", os.path.join(td, "out")],
            capture_output=True, timeout=120)
        assert (r.returncode == 0) == ok, \
            ("semilla", nombre, r.returncode)
        # voidc-auto x86 en signos, in-place.
        escribe(ruta, grafo)
        r = subprocess.run(
            [os.path.join(EJ, "voidc-auto"), ruta],
            capture_output=True, timeout=120)
        if ok:
            assert r.returncode == 0, ("auto", nombre)
            elf_auto = open(ruta, "rb").read()
            elf_semilla = open(
                os.path.join(td, "out"), "rb").read()
            assert elf_auto[:4] == b"\x7fELF"
            assert elf_semilla[:4] == b"\x7fELF"
        else:
            assert r.returncode == 9, \
                ("auto", nombre, r.returncode)
            assert open(ruta, "rb").read() == grafo
        # ARM gen0 en simulador: grafo por stdin,
        # ELF por stdout.
        r = subprocess.run([SIM, VOIDC_ARM64],
                           input=grafo,
                           capture_output=True,
                           timeout=300)
        if ok:
            assert r.returncode == 0, ("gen0", nombre)
            assert r.stdout == \
                hv.compila_oraculo(grafo)
        else:
            assert r.returncode == 9 \
                and r.stdout == b"", \
                ("gen0", nombre, r.returncode)
        # ARM gen1 en signos, in-place.
        escribe(ruta, grafo)
        r = subprocess.run([SIM, VOIDC_ARM, ruta],
                           capture_output=True,
                           timeout=300)
        if ok:
            assert r.returncode == 0, ("gen1", nombre)
            assert open(ruta, "rb").read() == \
                hv.compila_oraculo(grafo)
        else:
            assert r.returncode == 9, \
                ("gen1", nombre, r.returncode)
            assert open(ruta, "rb").read() == grafo
print("CANDADO en todas las rutas: ok con llave "
      "escribir; sin llave, solo leer, SIN_DISCO, "
      "sub 13 y bits sobrantes rechazan en semilla, "
      "voidc-auto, ARM gen0, ARM gen1, oraculo y "
      "void_ia; gen0==gen1==oraculo byte a byte")

# iam-efimero ARM: ELF == oraculo == gen0/gen1
# compilando su grafo, copia termux identica, y
# flujo veto en simulador (flock anfitrion).
import hace_iam_efimero as he
grafo_iam = voidc.encode(voidc.con_huella(
    he.construye().nodes))
elf_arm = hv.compila_oraculo(grafo_iam)
assert elf_arm == open(os.path.join(
    ECO, "iam-efimero-arm64"), "rb").read()
assert elf_arm == open(os.path.join(
    RAIZ, "prueba-termux",
    "iam-efimero-arm64"), "rb").read()
for compilador, nombre in ((VOIDC_ARM64, "gen0"),
                           (VOIDC_ARM, "gen1")):
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, "iam")
        if nombre == "gen0":
            r = subprocess.run(
                [SIM, compilador], input=grafo_iam,
                capture_output=True, timeout=600)
            assert r.returncode == 0
            assert r.stdout == elf_arm, nombre
        else:
            escribe(ruta, grafo_iam)
            r = subprocess.run(
                [SIM, compilador, ruta],
                capture_output=True, timeout=600)
            assert r.returncode == 0
            assert open(ruta, "rb").read() == elf_arm
with tempfile.TemporaryDirectory() as td:
    escribe(os.path.join(td, "usuarios.csv"), CSV)
    escribe(os.path.join(
        td, "iam-efimero-recibo.bin"), CENTINELA)
    r = subprocess.run(
        [SIM, os.path.join(ECO, "iam-efimero-arm64"),
         "usuarios.csv"],
        cwd=td, capture_output=True, text=True,
        timeout=600)
    assert r.returncode == 7, (r.returncode,
                               r.stdout, r.stderr)
    assert os.path.exists(os.path.join(
        td, "iam-efimero-candado.bin"))
print(f"iam-efimero ARM {len(elf_arm)} B: "
      "gen0==gen1==oraculo byte a byte, copia "
      "prueba-termux identica, veto exit 7 en "
      "simulador con candado creado")

# Punto fijo x86 byte a byte.
with tempfile.TemporaryDirectory() as td:
    ruta = os.path.join(td, "voidc")
    shutil.copy(os.path.join(EJ, "voidc.signos"),
                ruta)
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
print(f"punto fijo x86: voidc-auto "
      f"{len(elf_fijo)} B byte a byte")

# Punto fijo ARM gen1==gen2==gen3 en simulador.
grafo_propio = hs.grafo()
r = subprocess.run([SIM, VOIDC_ARM64],
                   input=grafo_propio,
                   capture_output=True, timeout=600)
assert r.returncode == 0, r.returncode
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 101624, len(gen1)
assert gen1 == open(VOIDC_ARM, "rb").read()
assert gen1 == open(os.path.join(
    RAIZ, "prueba-termux", "voidc-arm"),
    "rb").read()
actual = gen1
for nombre in ("gen2", "gen3"):
    with tempfile.TemporaryDirectory() as td:
        compilador = os.path.join(td, "voidc-arm")
        escribe(compilador, actual, 0o755)
        ruta = os.path.join(td, "grafo")
        escribe(ruta, grafo_propio)
        r = subprocess.run([SIM, compilador, ruta],
                           capture_output=True,
                           timeout=600)
        assert r.returncode == 0, nombre
        siguiente = open(ruta, "rb").read()
    assert siguiente == gen1, nombre
    actual = siguiente
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()} "
      "en simulador")

# Bench honesto: costo del candado sin
# contencion, proceso entero, mediana de 101
# corridas de programa minimo abre+salir contra
# abre+candado+salir.
def programa_minimo(con_candado):
    import hace_firma as hf
    p = hf.P(declaraciones=[
        "LLAVE_ARCHIVO_ESCRIBIR"])
    p.const(7, 65536).n("ALLOC", 0, 7)
    pon_bytes(p, 512, b"candado-bench.bin\x00")
    p.n("MOV", 4, 0).const(7, 512).n("ADD", 4, 7)
    p.archivo_abre_agregar(1, 4)
    if con_candado:
        p.archivo_candado(2, 1)
    p.const(7, 0).n("EXIT", 7)
    return p


tiempos = {}
with tempfile.TemporaryDirectory() as td:
    for con in (False, True):
        ruta = os.path.join(
            td, "con" if con else "sin")
        escribe(ruta, programa_minimo(con).signos()
                .encode("utf-8") + b"\n")
        for herramienta in (
                os.path.join(EJ, "signos"),
                os.path.join(EJ, "voidc-auto")):
            r = subprocess.run(
                [herramienta, ruta],
                capture_output=True, timeout=120)
            assert r.returncode == 0
        os.chmod(ruta, 0o755)
        muestras = []
        for _ in range(101):
            t0 = time.perf_counter()
            r = subprocess.run([ruta], cwd=td,
                               capture_output=True,
                               timeout=30)
            muestras.append(
                (time.perf_counter() - t0) * 1000)
            assert r.returncode == 0
        tiempos[con] = statistics.median(muestras)
print(f"bench candado sin contencion, proceso "
      f"entero mediana 101: sin "
      f"{tiempos[False]:.3f} ms, con "
      f"{tiempos[True]:.3f} ms, delta "
      f"{tiempos[True] - tiempos[False]:+.3f} ms")

# valida.py de confianza entero (manifiesto
# firmado, insignias efimera x8, IdP TLS y
# anti-replay v128).
t0 = time.perf_counter()
r = subprocess.run(
    [sys.executable,
     os.path.join(CONF, "valida.py")],
    capture_output=True, text=True, timeout=600)
ms_valida = (time.perf_counter() - t0) * 1000
assert r.returncode == 0, (r.stdout, r.stderr)
salida_valida = json.loads(r.stdout)
assert salida_valida["version"] == 129
assert salida_valida["ok"] is True
insignia = salida_valida["insignia_iam"]
assert insignia["concurrencia_directa_x8"] == \
    [0] + [7] * 7, insignia
print(f"valida.py v129 ok en {ms_valida:.0f} ms: "
      "manifiesto firmado, insignia efimera x8 "
      "directa 1 ejecuta, IdP TLS y anti-replay")

print("verifica_v129 verde")
