#!/usr/bin/env python3
# void v135: ancla remota autenticada con
# reserva atomica. Cierra los dos hallazgos
# GPT de la auditoria v131, reproducidos
# contra v134 antes de tocar nada:
# (1) sin autenticar, tipo 1 foto_seq
# 2^64-2 anclo codigo 0 seq 3 y el legitimo
# foto 6 veto rollback codigo 7;
# (2) dos intenciones tipo 1 identicas del
# mismo reto anclaron codigo 0 seq 1 y 2.
# Ahora cada peticion VOID-TAQ v2 va firmada
# RSA-2048/SHA-256 por el cliente 1/2
# (publica fijada en el grafo, privada 0600
# solo en la compuerta) con nonce creciente
# anti-replay, verificada en signos: sin
# autenticar codigo 11, nonce replay 13,
# respuesta en cero sin anclar ni firmar. La
# intencion reserva el reto atomicamente
# (entrada tipo 5, ttl monotonico): segunda
# reserva codigo 12 anotado tipo 6,
# ejecucion solo contra reserva valida del
# mismo cliente/reto/foto, libera
# autenticada o expiracion pa' recuperarse
# sin resucitar replay. Regresion relevante
# v131-v134 aqui dentro: flujo ancla v131
# adaptado a v2, paquete sin privadas v132,
# criterios/audita v133, despliegue desde
# zip y valida completa v134. Modo --publico
# corre sobre el arbol extraido sin privadas
# y omite el flujo directo/compuerta. Sin
# emojis.
import ast, hashlib, json, os, shutil, socket
import statistics, struct, subprocess, sys
import tempfile, threading, time, zipfile

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
TERMUX = os.path.join(RAIZ, "prueba-termux")
PUBLICO = sys.argv[1:] == ["--publico"]
assert not sys.argv[1:] or PUBLICO, sys.argv
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco
import hace_paquete_publico as hpp
import hace_testigo_ancla as hta
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
import voidc
O = voidc.OPS

BLOQUEOS = ["C07", "C08", "C09", "C10",
            "C11", "C12", "C13"]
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
por_nombre = {e["nombre"]: e for e in entradas}
tes = por_nombre["eco/testigo-ancla"]
assert tes["nodos"] == 10012, tes
assert tes["bytes"] == 106320, tes
assert "tiempo" in tes["capacidades"], tes
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"testigo-ancla {tes['nodos']} nodos "
      f"{tes['bytes']} B")

generado = (hta.construye().signos() + "\n").encode()
assert generado == open(os.path.join(
    ECO, "testigo-ancla.signos"), "rb").read()
print("generador: testigo-ancla regenera exacto "
      "con publicas de cliente 1/2 fijadas")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 135
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 46, rutas
for clave in ("eco/testigo-ancla",
              "eco/testigo-ancla.signos",
              "eco/clave-testigo-publica.txt",
              "eco/clave-cliente-testigo-publica.txt",
              "eco/clave-cliente2-testigo-publica.txt",
              "eco/verifica_v135.py",
              "publico/despliega.py",
              "auditoria/audita.py"):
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
print("manifiesto v135: 46 archivos clave, hashes "
      "recalculados, rotacion epoca 2, sin privadas")
if not PUBLICO:
    for nombre in ("clave-cliente-testigo-privada.txt",
                   "clave-cliente2-testigo-privada.txt"):
        ruta = os.path.join(ECO, nombre)
        assert os.stat(ruta).st_mode & 0o777 == 0o600, nombre
    print("privadas de cliente 1/2: 0600 locales, "
          "fuera de manifiesto y paquete")


def escribe(ruta, datos, modo=None):
    with open(ruta, "wb") as f:
        f.write(datos)
    if modo:
        os.chmod(ruta, modo)


def palabras(datos):
    return list(struct.unpack(
        "<%dQ" % (len(datos) // 8), datos))


def lee_clave(nombre):
    texto = open(os.path.join(ECO, nombre),
                 encoding="utf-8").read()
    campos = dict(linea.split("=", 1)
                  for linea in texto.splitlines()
                  if "=" in linea
                  and not linea.startswith("#"))
    return campos


# x86 por cadena signos -> grafo -> voidc-auto.
with tempfile.TemporaryDirectory() as td:
    cadena = os.path.join(td, "testigo-ancla")
    shutil.copy(os.path.join(
        ECO, "testigo-ancla.signos"), cadena)
    for herramienta in (os.path.join(EJ, "signos"),
                        os.path.join(EJ, "voidc-auto")):
        r = subprocess.run([herramienta, cadena],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 0, herramienta
    elf_x86 = open(cadena, "rb").read()
assert elf_x86 == open(os.path.join(
    ECO, "testigo-ancla"), "rb").read()
assert len(elf_x86) == 60577, len(elf_x86)
print(f"x86: ELF {len(elf_x86)} B sha256 "
      f"{hashlib.sha256(elf_x86).hexdigest()}, "
      "cadena signos->grafo->voidc-auto exacta")

# Simulador ARM (patron v131, flock anfitrion).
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
with open("/tmp/sim_arm64_v135.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v135",
                "/tmp/sim_arm64_v135.c"], check=True)
SIM = "/tmp/sim_arm64_v135"
VOIDC_ARM64 = os.path.join(ECO, "voidc-arm64")
VOIDC_ARM = os.path.join(ECO, "voidc-arm")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM64],
                          input=grafo,
                          capture_output=True,
                          timeout=600)


def compila_gen1(grafo, nombre):
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, nombre)
        escribe(ruta, grafo)
        r = subprocess.run([SIM, VOIDC_ARM, ruta],
                           capture_output=True,
                           timeout=600)
        return r, open(ruta, "rb").read()


prog = hta.construye()
grafo = voidc.encode(voidc.con_huella(prog.nodes))
elf_arm = hv.compila_oraculo(grafo)
assert elf_arm is not None
r0 = compila_gen0(grafo)
assert r0.returncode == 0 and r0.stdout == elf_arm
r1, elf_gen1 = compila_gen1(grafo, "testigo-ancla")
assert r1.returncode == 0 and elf_gen1 == elf_arm
assert elf_arm == open(os.path.join(
    ECO, "testigo-ancla-arm64"), "rb").read()
assert elf_arm == open(os.path.join(
    TERMUX, "testigo-ancla-arm64"), "rb").read()
assert len(elf_arm) == 108124, len(elf_arm)
print(f"ARM: ELF {len(elf_arm)} B sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, "
      "gen0==gen1==oraculo byte a byte, copia "
      "prueba-termux identica")

# Rechazos sin llaves: x86, ARM gen0/gen1, oraculo.
def sin_llave(*fuera):
    nodos = [x for x in prog.nodes
             if x[0] not in {O[f] for f in fuera}]
    return voidc.encode(voidc.con_huella(nodos))


def con_prohibicion(prohibicion):
    nodos = voidc.de_signos(prog.signos())
    return voidc.encode(voidc.con_huella(
        [x for x in nodos if x[0] != O["HUELLA"]]
        + [(O[prohibicion], 0, 0)]))


casos_malos = {}
for fuera in ("LLAVE_DISCO_LEER",
              "LLAVE_ARCHIVO_LEER",
              "LLAVE_ARCHIVO_ESCRIBIR", "LLAVE_RED",
              "LLAVE_TIEMPO"):
    casos_malos[f"sin-{fuera}"] = sin_llave(fuera)
casos_malos["sin-llaves"] = sin_llave(
    "LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
    "LLAVE_ARCHIVO_ESCRIBIR", "LLAVE_RED",
    "LLAVE_TIEMPO")
for prohibicion in ("SIN_DISCO", "SIN_RED_ENVIAR"):
    casos_malos[prohibicion] = con_prohibicion(
        prohibicion)
casos_malos["huella"] = grafo[:-2] + \
    bytes([grafo[-2] ^ 1]) + grafo[-1:]
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, "malo")
        escribe(ruta, malo)
        r = subprocess.run(
            [os.path.join(EJ, "voidc-auto"), ruta],
            capture_output=True, timeout=300)
        assert r.returncode == 9, (nombre,
                                   r.returncode)
        assert open(ruta, "rb").read() == malo, nombre
    r0 = compila_gen0(malo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        nombre
    r1, final = compila_gen1(malo, "malo")
    assert r1.returncode == 9 and final == malo, nombre
print(f"rechazos compilacion x86+ARM gen0/gen1+"
      f"oraculo: {len(casos_malos)} casos sin "
      "llaves/prohibiciones/huella, exit 9 intacto")

# Punto fijo x86 y ARM intactos.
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
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 101624, len(gen1)
assert gen1 == open(VOIDC_ARM, "rb").read()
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
print(f"punto fijo ARM gen1==gen2==gen3: {len(gen1)} B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()} "
      "en simulador")


# --- flujo directo autenticado + reserva ---
if not PUBLICO:
    campos_tes = lee_clave("clave-testigo-publica.txt")
    N_TES = int(campos_tes["n"], 16)
    E_TES = int(campos_tes["e"])
    CLAVES_CLI = {}
    for cli, nombre in (
            (1, "clave-cliente-testigo-privada.txt"),
            (2, "clave-cliente2-testigo-privada.txt")):
        campos = lee_clave(nombre)
        CLAVES_CLI[cli] = (int(campos["n"], 16),
                           int(campos["d"], 16))

    def firma_cli(cabecera, cliente):
        n_cli, d_cli = CLAVES_CLI[cliente]
        sufijo = bytes.fromhex(
            "003031300d060960864801650304020105000420")
        em = (b"\x00\x01"
              + b"\xff" * (256 - 2 - len(sufijo) - 32)
              + sufijo
              + hashlib.sha256(cabecera).digest())
        return pow(int.from_bytes(em, "big"),
                   d_cli, n_cli).to_bytes(256, "big")

    def verifica_firma(cuerpo, firma, n, e):
        em = pow(int.from_bytes(firma, "big"), e, n)
        em = em.to_bytes(256, "big")
        sufijo = bytes.fromhex(
            "003031300d060960864801650304020105000420")
        relleno = em[2:-len(sufijo) - 32]
        assert em[:2] == b"\x00\x01" \
            and em.endswith(sufijo + hashlib.sha256(
                cuerpo).digest()) \
            and set(relleno) == {255}
        return True

    def audita_cadena(datos):
        assert len(datos) % 432 == 0 and datos
        prev = b"\0" * 32
        tipos = []
        nonces = {1: 0, 2: 0}
        for i in range(len(datos) // 432):
            reg = datos[i * 432:(i + 1) * 432]
            cuerpo, firma = reg[:176], reg[176:]
            assert cuerpo[:8] == b"VOID-TAE"
            w = palabras(cuerpo[:40])
            assert w[1] == 2 and w[2] == i, (i, w)
            assert cuerpo[144:176] == prev, i
            verifica_firma(cuerpo, firma, N_TES, E_TES)
            extra = palabras(cuerpo[104:144])
            if i:
                assert extra[0] in (1, 2), (i, extra)
                assert extra[1] > nonces[extra[0]], \
                    (i, extra, nonces)
                nonces[extra[0]] = extra[1]
            prev = firma[:32]
            tipos.append(w[3])
        return tipos

    class Testigo:
        def __init__(self, td, clientes):
            self.td = td
            os.makedirs(td, exist_ok=True)
            escribe(os.path.join(td, "clave-testigo.txt"),
                    open(os.path.join(
                        ECO, "clave-testigo-privada.txt"),
                        "rb").read(), 0o600)
            escribe(os.path.join(td, "ta.cfg"),
                    b"VOID-TESTIGO-ANCLA1\n"
                    + str(clientes).encode()
                    + b"\nclave-testigo.txt\ncadena.bin\n")
            self.proc = subprocess.Popen(
                [os.path.join(ECO, "testigo-ancla"),
                 "ta.cfg"], cwd=td,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True)
            linea = self.proc.stdout.readline()
            assert linea.strip().isdigit(), linea
            self.puerto = int(linea)
            self.nonces = {1: 100000, 2: 200000}

        def peticion(self, tipo, foto_seq, foto_h,
                     reto_h=b"\0" * 32, cliente=1,
                     reserva=0, ttl=0, fres_seq=0,
                     fres_h=b"\0" * 32, firmar=True,
                     firma_cliente=None, cruda=None):
            if cruda is not None:
                pet = cruda
            else:
                self.nonces[cliente] += 1
                cab = struct.pack(
                    "<4Q",
                    int.from_bytes(b"VOID-TAQ",
                                   "little"),
                    2, tipo, foto_seq) + foto_h + reto_h \
                    + struct.pack(
                        "<5Q", cliente,
                        self.nonces[cliente], reserva,
                        ttl, fres_seq) + fres_h
                assert len(cab) == 168
                if firmar:
                    firma = firma_cli(
                        cab, firma_cliente or cliente)
                else:
                    firma = b"\0" * 256
                pet = cab + firma
            with socket.create_connection(
                    ("127.0.0.1", self.puerto),
                    timeout=30) as s:
                s.sendall(pet)
                resp = b""
                while len(resp) < 440:
                    trozo = s.recv(440 - len(resp))
                    assert trozo, "respuesta corta"
                    resp += trozo
            cod = struct.unpack("<Q", resp[:8])[0]
            if cod in (10, 11, 13):
                assert not any(resp[8:]), cod
                return cod, None, pet
            entrada, firma = resp[8:184], resp[184:]
            assert entrada[:8] == b"VOID-TAE"
            verifica_firma(entrada, firma, N_TES, E_TES)
            w = palabras(entrada[:40])
            extra = palabras(entrada[104:144])
            datos = {"seq": w[2], "tipo": w[3],
                     "foto_seq": w[4],
                     "cliente": extra[0],
                     "nonce": extra[1],
                     "reserva_seq": extra[2],
                     "expira_ms": extra[3],
                     "ahora_ms": extra[4]}
            return cod, datos, pet

        def cierra(self):
            out, err = self.proc.communicate(timeout=120)
            assert self.proc.returncode == 0, err
            return [int(x) for x in out.split()]

    H = lambda x: hashlib.sha256(x).digest()
    foto5, foto6, foto7 = H(b"foto5"), H(b"foto6"), \
        H(b"foto7")
    reto_x, reto_y = H(b"retoX"), H(b"retoY")

    with tempfile.TemporaryDirectory() as td:
        tes = Testigo(os.path.join(td, "tes"), 19)
        # Ataque 1: sin autenticar y con firma de
        # otro cliente, foto enorme. Nada ancla.
        cod, _, _ = tes.peticion(
            1, (1 << 64) - 2, H(b"mal"), reto_x,
            ttl=60000, firmar=False)
        assert cod == 11, cod
        cod, _, _ = tes.peticion(
            1, (1 << 64) - 2, H(b"mal"), reto_x,
            ttl=60000, firma_cliente=2)
        assert cod == 11, cod
        # Reserva legitima cli1.
        cod, datos, pet_reserva = tes.peticion(
            1, 5, foto5, reto_x, ttl=60000)
        assert cod == 0 and datos["seq"] == 1 \
            and datos["tipo"] == 5 \
            and datos["reserva_seq"] == 1 \
            and datos["expira_ms"] > datos["ahora_ms"], \
            datos
        # Ataque 2: segunda reserva mismo reto.
        cod, datos, _ = tes.peticion(
            1, 5, foto5, reto_x, cliente=2, ttl=60000)
        assert cod == 12 and datos["tipo"] == 6 \
            and datos["reserva_seq"] == 1, datos
        # Ejecucion ajena y sin reserva.
        cod, datos, _ = tes.peticion(
            2, 6, foto6, reto_x, cliente=2, reserva=1,
            fres_seq=5, fres_h=foto5)
        assert cod == 12 and datos["tipo"] == 6, datos
        cod, datos, _ = tes.peticion(
            2, 6, foto6, reto_y, reserva=0,
            fres_seq=5, fres_h=foto5)
        assert cod == 12, datos
        # Replay exacto de la peticion de reserva.
        cod, _, _ = tes.peticion(
            0, 0, b"\0" * 32, cruda=pet_reserva)
        assert cod == 13, cod
        # Libera ajena no, del dueno si.
        cod, _, _ = tes.peticion(
            3, 5, foto5, reto_x, cliente=2, reserva=1)
        assert cod == 12, cod
        cod, datos, _ = tes.peticion(
            3, 5, foto5, reto_x, reserva=1)
        assert cod == 0 and datos["tipo"] == 7, datos
        # Re-reserva cli2 y ejecucion una vez.
        cod, datos, _ = tes.peticion(
            1, 5, foto5, reto_x, cliente=2, ttl=60000)
        assert cod == 0 and datos["tipo"] == 5, datos
        reserva2 = datos["seq"]
        cod, datos, _ = tes.peticion(
            2, 6, foto6, reto_x, cliente=2,
            reserva=reserva2, fres_seq=5, fres_h=foto5)
        assert cod == 0 and datos["tipo"] == 2, datos
        # Reto ejecutado: ni reserva nueva.
        cod, datos, _ = tes.peticion(
            1, 6, foto6, reto_x, ttl=60000)
        assert cod == 7 and datos["tipo"] == 4, datos
        # Expiracion: reserva ttl 60 ms, ejecucion
        # tarde veta 12, re-reserva tras expirar ok.
        cod, datos, _ = tes.peticion(
            1, 6, foto6, reto_y, ttl=60)
        assert cod == 0 and datos["tipo"] == 5, datos
        reserva_y = datos["seq"]
        time.sleep(0.15)
        cod, datos, _ = tes.peticion(
            2, 7, foto7, reto_y, reserva=reserva_y,
            fres_seq=6, fres_h=foto6)
        assert cod == 12 and datos["tipo"] == 6, datos
        cod, datos, _ = tes.peticion(
            1, 6, foto6, reto_y, cliente=2, ttl=60000)
        assert cod == 0 and datos["tipo"] == 5, datos
        reserva_y2 = datos["seq"]
        cod, datos, _ = tes.peticion(
            2, 7, foto7, reto_y, cliente=2,
            reserva=reserva_y2, fres_seq=6,
            fres_h=foto6)
        assert cod == 0 and datos["tipo"] == 2, datos
        # Cabeza autenticada sin anclar, consulta
        # sin reto y rollback anotado.
        cod, datos, _ = tes.peticion(0, 0, b"\0" * 32)
        assert cod == 0 and datos["foto_seq"] == 7, datos
        cabeza_seq = datos["seq"]
        cod, datos, _ = tes.peticion(1, 7, foto7)
        assert cod == 0 and datos["tipo"] == 1 \
            and datos["seq"] == cabeza_seq + 1, datos
        cod, datos, _ = tes.peticion(1, 3, H(b"foto3"))
        assert cod == 7 and datos["tipo"] == 3, datos
        resumen = tes.cierra()
        assert resumen == [19, 8, 10, 16, 15, 7], resumen
        cadena = open(os.path.join(
            td, "tes", "cadena.bin"), "rb").read()
        tipos = audita_cadena(cadena)
        assert tipos == [0, 5, 6, 6, 6, 6, 7, 5, 2,
                         4, 5, 6, 5, 2, 1, 3], tipos
    print("flujo directo: ataque sin autenticar 11 "
          "sin anclar, reserva atomica, doble/ajena/"
          "sin reserva/expirada 12, replay nonce 13, "
          "libera y expiracion recuperan, replay "
          "reto 7, rollback 7, cadena v2 auditada")

    # Concurrencia: dos clientes reservan el
    # mismo reto a la vez, exactamente uno gana
    # y solo ese ejecuta.
    with tempfile.TemporaryDirectory() as td:
        tes = Testigo(os.path.join(td, "tes"), 4)
        barrera = threading.Barrier(2)
        resultados = {}

        def reserva_concurrente(cliente):
            barrera.wait(timeout=30)
            resultados[cliente] = tes.peticion(
                1, 5, foto5, reto_x, cliente=cliente,
                ttl=60000)

        hilos = [threading.Thread(
            target=reserva_concurrente, args=(cli,))
            for cli in (1, 2)]
        for hilo in hilos:
            hilo.start()
        for hilo in hilos:
            hilo.join(timeout=60)
        codigos = sorted(r[0] for r in
                         resultados.values())
        assert codigos == [0, 12], resultados
        ganador = next(cli for cli, r in
                       resultados.items() if r[0] == 0)
        perdedor = 3 - ganador
        reserva_g = resultados[ganador][1]["seq"]
        cod, datos, _ = tes.peticion(
            2, 6, foto6, reto_x, cliente=ganador,
            reserva=reserva_g, fres_seq=5,
            fres_h=foto5)
        assert cod == 0 and datos["tipo"] == 2, datos
        cod, datos, _ = tes.peticion(
            2, 6, foto6, reto_x, cliente=perdedor,
            reserva=reserva_g, fres_seq=5,
            fres_h=foto5)
        # El reto ya quedo ejecutado por el
        # ganador: la ejecucion del perdedor es
        # veto replay codigo 7 tipo 4.
        assert cod == 7 and datos["tipo"] == 4, datos
        resumen = tes.cierra()
        assert resumen == [4, 2, 2, 5, 4, 6], resumen
    print("concurrencia reserva: dos clientes a la "
          "vez, exactamente una reserva (perdedor "
          "12) y una ejecucion (perdedor replay 7)")

    # Kill -9 tras reservar: la reserva sobrevive
    # en la cadena y sigue bloqueando/ejecutando
    # tras reinicio. Cadena alterada, cola
    # rasgada, llave ajena y cadena v1 no
    # arrancan.
    with tempfile.TemporaryDirectory() as td:
        dir_tes = os.path.join(td, "tes")
        tes = Testigo(dir_tes, 10)
        cod, datos, _ = tes.peticion(
            1, 5, foto5, reto_x, ttl=600000)
        assert cod == 0, datos
        reserva_k = datos["seq"]
        tes.proc.kill()
        tes.proc.communicate(timeout=30)
        tes2 = Testigo(dir_tes, 2)
        tes2.nonces = {1: 300000, 2: 400000}
        cod, datos, _ = tes2.peticion(
            1, 5, foto5, reto_x, cliente=2, ttl=60000)
        assert cod == 12, datos
        cod, datos, _ = tes2.peticion(
            2, 6, foto6, reto_x, reserva=reserva_k,
            fres_seq=5, fres_h=foto5)
        assert cod == 0 and datos["tipo"] == 2, datos
        resumen = tes2.cierra()
        assert resumen == [2, 1, 1, 4, 3, 6], resumen
        cadena_ok = open(os.path.join(
            dir_tes, "cadena.bin"), "rb").read()
        tipos = audita_cadena(cadena_ok)
        assert tipos == [0, 5, 6, 2], tipos

        def no_arranca(nombre, cadena_datos,
                        llave="clave-testigo-privada.txt"):
            dir_mal = os.path.join(td, nombre)
            os.makedirs(dir_mal)
            escribe(os.path.join(
                dir_mal, "clave-testigo.txt"),
                open(os.path.join(ECO, llave),
                     "rb").read(), 0o600)
            escribe(os.path.join(dir_mal, "cadena.bin"),
                    cadena_datos)
            escribe(os.path.join(dir_mal, "ta.cfg"),
                    b"VOID-TESTIGO-ANCLA1\n1\n"
                    b"clave-testigo.txt\ncadena.bin\n")
            r = subprocess.run(
                [os.path.join(ECO, "testigo-ancla"),
                 "ta.cfg"], cwd=dir_mal,
                capture_output=True, text=True,
                timeout=60)
            assert r.returncode == 9, (nombre, r.stdout)
            assert r.stdout.split() == ["0", "4007"], \
                (nombre, r.stdout)

        alterada = bytearray(cadena_ok)
        alterada[100] ^= 1
        no_arranca("alterada", bytes(alterada))
        no_arranca("rasgada", cadena_ok[:-10])
        no_arranca("ajena", cadena_ok,
                   llave="clave-idp-privada.txt")
        # Cadena v1 genesis firmada de verdad: v135
        # la rechaza por version, migracion es
        # cadena nueva.
        campos_priv = lee_clave(
            "clave-testigo-privada.txt")
        n_priv = int(campos_priv["n"], 16)
        d_priv = int(campos_priv["d"], 16)
        cuerpo_v1 = struct.pack(
            "<5Q", int.from_bytes(b"VOID-TAE",
                                  "little"),
            1, 0, 0, (1 << 64) - 1) + b"\0" * 96
        assert len(cuerpo_v1) == 136
        sufijo = bytes.fromhex(
            "003031300d060960864801650304020105000420")
        em = (b"\x00\x01"
              + b"\xff" * (256 - 2 - len(sufijo) - 32)
              + sufijo
              + hashlib.sha256(cuerpo_v1).digest())
        firma_v1 = pow(int.from_bytes(em, "big"),
                       d_priv, n_priv).to_bytes(256,
                                                 "big")
        no_arranca("v1", cuerpo_v1 + firma_v1)
    print("kill-9: reserva sobrevive reinicio y "
          "ejecuta una vez; cadena alterada/rasgada, "
          "llave ajena y cadena v1 no arrancan "
          "(0 4007 exit 9)")

    # Bench honesto: cabeza autenticada contra
    # reserva con dos firmas RSA + fsync.
    with tempfile.TemporaryDirectory() as td:
        tes = Testigo(os.path.join(td, "tes"), 26)
        tiempos_cabeza = []
        for _i in range(21):
            t0 = time.perf_counter()
            cod, _, _ = tes.peticion(0, 0, b"\0" * 32)
            tiempos_cabeza.append(
                (time.perf_counter() - t0) * 1000)
            assert cod == 0
        tiempos_reserva = []
        for i in range(5):
            t0 = time.perf_counter()
            cod, _, _ = tes.peticion(
                1, 5, foto5, H(b"reto-bench-%d" % i),
                ttl=60000)
            tiempos_reserva.append(
                (time.perf_counter() - t0) * 1000)
            assert cod == 0
        tes.cierra()
    print(f"bench honesto: cabeza autenticada "
          f"mediana {statistics.median(tiempos_cabeza):.3f} ms "
          f"(21), reserva firmada+fsync mediana "
          f"{statistics.median(tiempos_reserva):.3f} ms "
          f"(5); la firma manda")

    # Dos compuertas de verdad contra el mismo
    # IdP y testigo: misma aprobacion, clientes
    # 1/2 y anclas locales distintas. Exactamente
    # una reserva y ejecuta; la otra veta en la
    # reserva sin mandar la aprobacion.
    with tempfile.TemporaryDirectory() as td:
        srv = os.path.join(td, "srv")
        cli1 = os.path.join(td, "cli1")
        apr = os.path.join(td, "apr")
        for d in (srv, cli1, apr):
            os.makedirs(d)

        def pon(ddir, nombre, datos, modo=None):
            escribe(os.path.join(ddir, nombre), datos,
                    modo)

        def lee(ddir, nombre):
            ruta = os.path.join(ddir, nombre)
            return open(ruta, "rb").read() \
                if os.path.exists(ruta) else None

        servidor = os.path.join(ECO, "idp-tls")
        cliente = os.path.join(ECO, "iam-idp-tls")
        aprueba = os.path.join(ECO, "aprueba-efimero")
        testigo_py = os.path.join(CONF, "testigo.py")

        def corre_cliente(cwd, modo):
            pon(cwd, "iam.cfg",
                b"VOID-IAM-IDP-TLS1\n"
                + str(modo).encode()
                + b"\nusuarios.csv\npropuesta.bin\n"
                  b"aprueba.bin\nrevoca.bin\n"
                  b"recibo.bin\nestado.bin\n")
            r = subprocess.run(
                [cliente, "iam.cfg"], cwd=cwd,
                capture_output=True, text=True,
                timeout=120)
            return r.returncode, [int(x) for x in
                                  r.stdout.split()]

        def arranca_idp(conexiones):
            pon(srv, "idp.cfg",
                b"VOID-IDP-TLS1\n"
                + str(conexiones).encode()
                + b"\n18447\nusuarios.csv\n"
                  b"clave-idp.txt\nidp-estado.bin\n"
                  b"tls-clave.pem\n")
            proc = subprocess.Popen(
                [servidor, "idp.cfg"], cwd=srv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True)
            linea = proc.stdout.readline()
            assert linea.strip() == "18447", linea
            return proc

        def cierra_idp(proc):
            out, err = proc.communicate(timeout=120)
            assert proc.returncode == 0, err
            return [int(x) for x in out.split()]

        pon(srv, "usuarios.csv", CSV)
        pon(cli1, "usuarios.csv", CSV)
        pon(cli1, "recibo.bin", b"recibo-viejo-no-tocar")
        pon(cli1, "void-externa.revoca", b"")
        pon(srv, "tls-clave.pem", open(os.path.join(
            ECO, "tls-clave.pem"), "rb").read(), 0o600)
        pon(srv, "clave-idp.txt", open(os.path.join(
            ECO, "clave-idp-privada.txt"),
            "rb").read(), 0o600)
        proc = arranca_idp(2)
        try:
            cod, salida = corre_cliente(cli1, 2)
            assert cod == 0, salida
            cod, salida = corre_cliente(cli1, 1)
            assert cod == 7 and salida[1] == 1, salida
            reto = lee(cli1, "propuesta.bin")
            assert reto[:8] == b"VOID-AI2"
        finally:
            cierra_idp(proc)
        pon(apr, "propuesta.bin", reto)
        pon(apr, "clave.txt", open(os.path.join(
            ECO, "clave-privada.txt"), "rb").read(),
            0o600)
        pon(apr, "firma.cfg",
            b"VOID-APRUEBA-EFIMERO1\n"
            b"propuesta.bin\nclave.txt\naprueba.bin\n")
        r = subprocess.run([aprueba, "firma.cfg"],
                           cwd=apr, capture_output=True,
                           timeout=120)
        assert r.returncode == 0
        pon(cli1, "aprueba.bin", lee(apr, "aprueba.bin"))
        cli2 = os.path.join(td, "cli2")
        shutil.copytree(cli1, cli2)
        anclas = {}
        for cli_n, cwd in ((1, cli1), (2, cli2)):
            ancla = os.path.join(td, f"ancla{cli_n}")
            r = subprocess.run(
                [sys.executable, testigo_py, "init",
                 "--ancla", ancla],
                capture_output=True, text=True,
                timeout=60)
            assert r.returncode == 0, r.stdout
            anclas[cli_n] = ancla
        tes = Testigo(os.path.join(td, "tes"), 3)
        proc = arranca_idp(4)
        resultados = {}

        def compuerta(cli_n, cwd):
            r = subprocess.run(
                [sys.executable, testigo_py,
                 "ejecuta-idp", "--ancla", anclas[cli_n],
                 "--cwd", cwd, "--cliente", cliente,
                 "--ancla-remota", str(tes.puerto),
                 "--cliente-testigo", str(cli_n)],
                capture_output=True, text=True,
                timeout=180)
            resultados[cli_n] = (
                r.returncode, json.loads(r.stdout))

        try:
            hilos = [threading.Thread(
                target=compuerta, args=(1, cli1)),
                threading.Thread(
                    target=compuerta, args=(2, cli2))]
            for hilo in hilos:
                hilo.start()
            for hilo in hilos:
                hilo.join(timeout=240)
        finally:
            cierra_idp(proc)
        resumen_tes = tes.cierra()
        assert resumen_tes == [3, 2, 1, 4, 3, 2], \
            resumen_tes
        codigos = sorted(r[0] for r in
                         resultados.values())
        assert codigos == [0, 7], resultados
        ganador = next(k for k, r in
                       resultados.items() if r[0] == 0)
        perdedor = 3 - ganador
        datos_g = resultados[ganador][1]
        assert datos_g["ok"] \
            and datos_g["foto_secuencia"] == 2 \
            and datos_g["ancla_remota_reserva"]["tipo"] \
            == 5 \
            and datos_g["ancla_remota"]["tipo"] == 2, \
            datos_g
        datos_p = resultados[perdedor][1]
        assert not datos_p["ok"] \
            and "veto reserva" in datos_p["error"], \
            datos_p
        cwd_p = cli1 if perdedor == 1 else cli2
        cwd_g = cli1 if ganador == 1 else cli2
        assert lee(cwd_p, "recibo.bin") == \
            b"recibo-viejo-no-tocar"
        assert lee(cwd_g, "recibo.bin")[:8] == \
            b"VOID-IDR"
    print("concurrencia compuertas: dos ejecuta-idp "
          "con la misma aprobacion, exactamente una "
          "reserva/ejecuta, la otra veta reserva "
          "sin tocar su recibo")


# --- paquete publico, auditoria, despliegue ---
def corre_audita(raiz, *extra):
    r = subprocess.run(
        [sys.executable,
         os.path.join(raiz, "auditoria", "audita.py"),
         "--raiz", raiz, *extra],
        capture_output=True, text=True, timeout=1200)
    return r, json.loads(r.stdout)


with tempfile.TemporaryDirectory() as td:
    zip1 = os.path.join(td, "void-publico-v135.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 135
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 135
    for privada in (
            "eco/clave-cliente-testigo-privada.txt",
            "eco/clave-cliente2-testigo-privada.txt"):
        if not PUBLICO:
            assert privada in mani["privadas_excluidas"], \
                mani["privadas_excluidas"]
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for nombre in ("void/auditoria/audita.py",
                       "void/publico/despliega.py",
                       "void/eco/verifica_v135.py",
                       "void/eco/clave-cliente-testigo-"
                       "publica.txt",
                       "void/eco/clave-cliente2-testigo-"
                       "publica.txt"):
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
    assert datos["ok_prep"] and datos["version"] == 135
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
        "programas": 133, "bytes_signos": 9570406}
    assert datos["inventario"]["privadas_excluidas"] == []
    assert datos["valida_publico"]["ok"]
    assert datos["valida_publico"]["epoca_vigente"] == 2
    print(f"paquete publico v135: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          f"privadas de cliente; audita --publico "
          f"--con-despliegue extraido ok_prep, C14 "
          f"cumple medido, listo_para_1_0 falso, "
          f"bloqueos {','.join(BLOQUEOS)}")
    print(f"bench honesto: audita --publico "
          f"--con-despliegue extraido "
          f"{ms_audita:.1f} ms proceso entero "
          f"(incluye valida --publico y despliegue); "
          f"huella arbol "
          f"{datos['inventario']['huella_arbol_publico']}")

    r, datos = corre_audita(
        extraido, "--publico", "--sin-valida",
        "--estricto-1.0")
    assert r.returncode == 1, r.stdout
    assert datos["ok_prep"] and not datos["listo_para_1_0"]
    assert datos["bloqueos_1_0"] == \
        ["C02", "C03", "C04"] + BLOQUEOS + ["C14"]
    estados = {c["id"]: c["estado"]
               for c in datos["criterios_1_0"]}
    assert estados["C14"] == "no_verificado_aqui"
    print("compuerta --estricto-1.0: exit 1 honesto, "
          "ok_prep verdadero y 1.0 bloqueado")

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
    assert desp["ok"] and desp["version"] == 135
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
    assert len(privadas) == 7, privadas
    for rel in privadas:
        ruta = os.path.join(destino, rel)
        assert os.path.isfile(ruta), rel
        assert os.stat(ruta).st_mode & 0o777 == 0o600, rel
        assert not os.path.exists(
            os.path.join(extraido, rel)), rel
    for rel in ("eco/clave-cliente-testigo-privada.txt",
                "eco/clave-cliente2-testigo-privada.txt"):
        assert rel in privadas, privadas
    assert os.path.isfile(
        os.path.join(destino, "DESPLIEGUE.json"))
    print(f"despliegue desde zip: "
          f"{len(rec['signos_cambiados'])} signos, "
          f"{rec['elf_x86_recompilados']} ELF x86, "
          f"{rec['elf_arm64_recompilados']} ARM64 y "
          f"{rec['copias_termux_actualizadas']} "
          f"termux recompilados, catalogo despliegue "
          f"{rec['catalogo']['bytes_signos']} B, "
          f"7 privadas 0600 solo en destino "
          f"(clientes incluidos), 5 insignias ok "
          f"en {ms_desp:.1f} ms")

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
    assert datos["bloqueos_1_0"] == BLOQUEOS + ["C14"]
    estados = {c["id"]: c["estado"]
               for c in datos["criterios_1_0"]}
    assert estados["C14"] == "no_verificado_aqui"
    assert all(estados[c] == "no_cumple" for c in BLOQUEOS)
    assert len(datos["inventario"]["privadas_excluidas"]) >= 9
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
    assert datos["ok"] and datos["version"] == 135
    assert datos["rotacion_clave"]["epoca_vigente"] == 2
    insignia = datos["ancla_monotona_signos"]
    assert insignia["autenticacion_y_reserva"][
        "ataque_sin_autenticar_codigo"] == 11
    assert insignia["autenticacion_y_reserva"][
        "doble_reserva_codigo"] == 12
    print(f"valida completa operador: ok v135 epoca 2 "
          f"en {ms_full:.1f} ms, insignia ancla con "
          f"autenticacion y reserva")

print("verifica_v135 verde" + (" publico" if PUBLICO else ""))
