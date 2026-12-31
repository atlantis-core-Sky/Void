#!/usr/bin/env python3
# void v99: IdP sobre TLS 1.3 en signos, sin op
# nuevo. eco/idp-tls y eco/iam-idp-tls componen el
# IdP v98 entero (directorio, estado VOID-IDE
# firmado, reto efimero v97, aprobacion/
# revocacion firmada, recibo VOID-IDR y foto
# VOID-IDS firmados) con el TLS v84/v89 de
# hace_tls: X25519, ChaCha20-Poly1305, SHA-256,
# firma PSS, pin SPKI/modulo fijados, destino
# 127.0.0.1:18447 id 99 clavado en la llave
# EXTERNA con revocacion fail-closed, servidor
# solo 127.0.0.1 con llave RED y clave TLS PEM
# del cwd validada contra el modulo fijado.
# Peticion/respuesta v98 exacta fragmentada en
# registros de aplicacion de hasta 4000 B con
# sobrante entre cabecera y payload; handshake
# fresco por conexion, error TLS por conexion
# cuenta veto sin tumbar el servidor y en el
# cliente sale 0 <codigo TLS> exit 9 con recibo
# intacto. Interop OpenSSL en ambas direcciones
# (cliente Python TLS contra idp-tls y servidor
# Python TLS contra iam-idp-tls), x86 por cadena
# signos, ARM gen0/gen1 byte a byte contra
# oraculo con copias prueba-termux y flujo ARM
# simulado con sockets reales, punto fijo x86/
# ARM, rechazos sin llaves y regresion v98
# completa. Honesto: un suite/grupo/firma,
# certificado unico sin cadena/SNI/ALPN/PSK/
# HRR/KeyUpdate, maximo 10000 usuarios, una
# conexion a la vez, conexiones acotadas por
# config, privadas en archivo 0600 sin HSM,
# estado no atomico, reloj monotonico, ARM
# simulador no Termux nativo. Sin emojis.
import ast, hashlib, os, random, shutil, socket
import ssl, threading
import statistics, struct, subprocess, sys
import tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_firma as hf
import hace_iam_csv as hc
import hace_iam_idp as hi
import hace_tls as ht
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
assert por_nombre["eco/idp-tls"]["capacidades"] == \
    "azar,red,tiempo,archivo.leer," \
    "archivo.escribir,disco.leer,humano.aprueba," \
    "memoria-indexada"
assert por_nombre["eco/iam-idp-tls"]["capacidades"] == \
    "azar,red-externa,archivo.leer," \
    "archivo.escribir,disco.leer,humano.aprueba," \
    "memoria-indexada"
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

n, e, d = hf.lee_llave()
n_idp, e_idp, d_idp = hi.lee_llave_idp()
assert n != n_idp and e == e_idp == hf.EXPONENTE
clave_txt = open(hf.RUTA_PRIVADA, "rb").read()
clave_idp_txt = open(hi.RUTA_PRIVADA_IDP, "rb").read()
progs = {}
for nombre, prog in (
        ("idp-tls", hi.construye_servidor(tls=True)),
        ("iam-idp-tls", hi.construye_cliente(tls=True))):
    texto = open(os.path.join(ECO, nombre + ".signos"),
                 encoding="utf-8").read()
    assert texto == prog.signos() + "\n", nombre
    nodos = voidc.de_signos(texto)
    voidc.check_general(nodos)
    progs[nombre] = (prog, texto, voidc.encode(nodos))
    print(f"eco/{nombre}: {len(nodos)} nodos, "
          f"{len(texto.encode())} B signos, grafo "
          f"{len(progs[nombre][2])} B")
catalogo = open(os.path.join(ECO, "catalogo.eco"),
                encoding="utf-8").read()
for texto in [progs[k][1] for k in progs] + [catalogo]:
    assert f"{d:0512x}" not in texto
    assert f"{d_idp:0512x}" not in texto
    assert "clave-privada" not in texto
    assert "clave-idp-privada" not in texto
    assert "tls-clave" not in texto
    for linea in open(os.path.join(
            ECO, "tls-clave.pem"),
            encoding="utf-8").read().splitlines():
        if len(linea) > 20:
            assert linea not in texto
print("privadas del aprobador, del IdP y TLS "
      "fuera de signos y catalogo")

# Simulador AArch64 de verifica_v75.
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
with open("/tmp/sim_arm64_v99.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v99",
                "/tmp/sim_arm64_v99.c"], check=True)
SIM = "/tmp/sim_arm64_v99"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True,
                          timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v99-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def compila_auto(signos_texto, destino):
    grafo = voidc.encode(voidc.de_signos(signos_texto))
    ruta = destino + ".grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, (r.returncode, r.stdout)
    elf = open(ruta, "rb").read()
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    return elf


auto = open(os.path.join(EJ, "voidc-auto"), "rb").read()
for gen in (2, 3):
    elf = compila_auto(
        open(os.path.join(EJ, "voidc.signos"),
             encoding="utf-8").read(),
        f"/tmp/void-v99-fijo{gen}")
    assert elf == auto, gen
print(f"punto fijo x86: voidc-auto {len(auto)} B "
      f"sha256 {hashlib.sha256(auto).hexdigest()} "
      f"se recompila byte a byte (gen2 y gen3)")

elf_x86 = {}
for nombre in progs:
    cadena = f"/tmp/void-v99-{nombre}-cadena"
    with open(cadena, "w", encoding="utf-8") as f:
        f.write(progs[nombre][1])
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), cadena],
            capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, (nombre, herramienta,
                                   r.stdout)
    elf = open(cadena, "rb").read()
    destino = os.path.join(ECO, nombre)
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    assert struct.unpack_from("<H", elf, 18)[0] == 62
    elf_x86[nombre] = elf
    print(f"eco/{nombre} x86: ELF {len(elf)} B, "
          f"sha256 {hashlib.sha256(elf).hexdigest()}, "
          f"cadena signos->grafo->voidc-auto ok")

datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v99-gen1-arm64"
with open(GEN1, "wb") as f:
    f.write(gen1)
os.chmod(GEN1, 0o755)
for destino in (os.path.join(ECO, "voidc-arm"),
                os.path.join(TERMUX, "voidc-arm")):
    with open(destino, "wb") as f:
        f.write(gen1)
    os.chmod(destino, 0o755)
r, gen2 = compila_con(GEN1, grafo_propio, "gen2")
assert r.returncode == 0 and gen2 == gen1
GEN2 = "/tmp/void-v99-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()}")


def compila_arm(grafo, nombre):
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 0 and r0.stdout == oraculo, \
        (nombre, r0.returncode, r0.stderr)
    r1, elf1 = compila_con(GEN1, grafo, nombre)
    assert r1.returncode == 0 and r1.stdout == b"", \
        (nombre, r1.returncode, r1.stderr)
    assert elf1 == oraculo, nombre
    assert struct.unpack_from("<H", oraculo, 18)[0] == 183
    return oraculo


elf_arm = {}
for nombre in progs:
    elf = compila_arm(progs[nombre][2],
                      nombre + "-arm64")
    elf_arm[nombre] = elf
    for destino in (os.path.join(ECO, nombre + "-arm64"),
                    os.path.join(TERMUX,
                                 nombre + "-arm64")):
        with open(destino, "wb") as f:
            f.write(elf)
        os.chmod(destino, 0o755)
    print(f"eco/{nombre}-arm64: ELF {len(elf)} B "
          f"e_machine=183, sha256 "
          f"{hashlib.sha256(elf).hexdigest()}, gen0 "
          f"== gen1 == oraculo byte a byte, copia "
          f"prueba-termux identica")
    print(f"comparacion ELF {nombre}: ARM "
          f"{len(elf)} B contra x86 "
          f"{len(elf_x86[nombre])} B "
          f"({len(elf) / len(elf_x86[nombre]):.2f}x)")

SERVIDOR = os.path.join(ECO, "idp-tls")
CLIENTE = os.path.join(ECO, "iam-idp-tls")
SERVIDOR_ARM = os.path.join(ECO, "idp-tls-arm64")
CLIENTE_ARM = os.path.join(ECO, "iam-idp-tls-arm64")
APRUEBA = os.path.join(ECO, "aprueba-efimero")
REVOCA = os.path.join(ECO, "revoca-efimero")
APRUEBA_ARM = os.path.join(ECO, "aprueba-efimero-arm64")
CENTINELA = b"recibo-viejo-no-tocar"


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def ahora_ms():
    return int(time.clock_gettime(
        time.CLOCK_MONOTONIC) * 1000)


def palabras(datos):
    return [int.from_bytes(datos[i:i + 8], "little")
            for i in range(0, len(datos), 8)]


def reto_valido(reto, registros):
    if not hf.propuesta2_iam_valida(reto):
        return False
    p = palabras(reto)
    a = hc.analiza(registros)
    return (p[2] == a["n"] and
            p[3] == len(a["propuestas"]) and
            p[4:7] == a["acc"] and p[7] == a["token"] and
            (p[8] or p[9]) and
            p[11] - p[10] == hf.VENTANA_IAM_MS and
            p[10] <= ahora_ms() <= p[11])


class Sesion:
    # Servidor en cwd propio (solo privada IdP +
    # semilla/estado), cliente en otro (sin ninguna
    # privada), aprobador en otro (solo su privada).
    def __init__(self, registros, clientes,
                 registros_srv=None, arm=False,
                 estado=None, clave_srv=None,
                 puerto_srv=ht.PUERTO_IDP_TLS):
        self.td = tempfile.TemporaryDirectory()
        self.srv = os.path.join(self.td.name, "srv")
        self.cli = os.path.join(self.td.name, "cli")
        self.apr = os.path.join(self.td.name, "apr")
        for ddir in (self.srv, self.cli, self.apr):
            os.makedirs(ddir)
        self.registros = registros
        self.arm = arm
        self.puerto_srv = puerto_srv
        self.clientes = clientes
        self.hechas = 0
        escribe(os.path.join(self.srv, "usuarios.csv"),
                hc.empaqueta_csv(
                    registros if registros_srv is None
                    else registros_srv))
        escribe(os.path.join(self.cli, "usuarios.csv"),
                hc.empaqueta_csv(registros))
        escribe(os.path.join(self.cli, "recibo.bin"),
                CENTINELA)
        escribe(os.path.join(
            self.cli, "void-externa.revoca"), b"")
        ruta_tls = os.path.join(self.srv,
                                "tls-clave.pem")
        escribe(ruta_tls, open(os.path.join(
            ECO, "tls-clave.pem"), "rb").read())
        os.chmod(ruta_tls, 0o600)
        ruta_clave = os.path.join(self.srv,
                                  "clave-idp.txt")
        escribe(ruta_clave, clave_srv or clave_idp_txt)
        os.chmod(ruta_clave, 0o600)
        if estado is not None:
            escribe(os.path.join(self.srv,
                                 "idp-estado.bin"),
                    estado)
        self.arranca(clientes)

    def arranca(self, clientes):
        self.clientes = clientes
        self.hechas = 0
        escribe(os.path.join(self.srv, "idp.cfg"),
                f"VOID-IDP-TLS1\n{clientes}\n"
                f"{self.puerto_srv}\nusuarios.csv\n"
                f"clave-idp.txt\nidp-estado.bin\n"
                f"tls-clave.pem\n".encode())
        cmd = ([SIM, SERVIDOR_ARM, "idp.cfg"] if self.arm
               else [SERVIDOR, "idp.cfg"])
        self.proc = subprocess.Popen(
            cmd, cwd=self.srv, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        linea = self.proc.stdout.readline()
        assert linea.strip().isdigit(), linea
        self.puerto = int(linea)
        assert self.puerto == self.puerto_srv, linea

    def pon_cli(self, nombre, datos):
        ruta = os.path.join(self.cli, nombre)
        if datos is None:
            if os.path.exists(ruta):
                os.remove(ruta)
        else:
            escribe(ruta, datos)

    def lee_cli(self, nombre):
        ruta = os.path.join(self.cli, nombre)
        return (open(ruta, "rb").read()
                if os.path.exists(ruta) else None)

    def estado_srv(self):
        ruta = os.path.join(self.srv, "idp-estado.bin")
        datos = (open(ruta, "rb").read()
                 if os.path.exists(ruta) else None)
        return hi.valida_estado(datos) if datos else None

    def cliente(self, modo):
        escribe(os.path.join(self.cli, "iam.cfg"),
                f"VOID-IAM-IDP-TLS1\n{modo}\n"
                f"usuarios.csv\npropuesta.bin\n"
                f"aprueba.bin\nrevoca.bin\nrecibo.bin\n"
                f"estado.bin\n".encode())
        cmd = ([SIM, CLIENTE_ARM, "iam.cfg"] if self.arm
               else [CLIENTE, "iam.cfg"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=self.cli,
                           timeout=600)
        ms = (time.perf_counter() - t0) * 1000
        self.hechas += 1
        return (r.returncode,
                [int(x) for x in r.stdout.split()], ms)

    def directo(self, op, contenido=b"", aprobacion=b"",
                revocacion=b"", crudo=None):
        # Cliente OpenSSL TLS 1.3 real contra
        # idp-tls: mismo suite que ofrece void.
        datos = crudo if crudo is not None else \
            hi.peticion(op, contenido, aprobacion,
                        revocacion)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        crudo_s = socket.create_connection(
            ("127.0.0.1", self.puerto), timeout=30)
        s = ctx.wrap_socket(crudo_s,
                            server_hostname="void")
        assert s.version() == "TLSv1.3", s.version()
        assert "CHACHA20" in s.cipher()[0], s.cipher()
        s.sendall(datos)
        resp = b""
        while len(resp) < 96:
            trozo = s.recv(65536)
            assert trozo, "EOF en cabecera respuesta"
            resp += trozo
        total = 96 + palabras(resp[:96])[3]
        while len(resp) < total:
            trozo = s.recv(65536)
            assert trozo, "EOF en payload respuesta"
            resp += trozo
        assert len(resp) == total, (len(resp), total)
        try:
            s.unwrap()
        except (ssl.SSLError, OSError):
            pass
        s.close()
        self.hechas += 1
        return hi.respuesta(resp)

    def firma(self, cual, clave=clave_txt):
        # cual: 1 aprueba-efimero, 2 revoca-efimero.
        salida = ("aprueba.bin" if cual == 1
                  else "revoca.bin")
        escribe(os.path.join(self.apr, "propuesta.bin"),
                self.lee_cli("propuesta.bin"))
        ruta_clave = os.path.join(self.apr, "clave.txt")
        escribe(ruta_clave, clave)
        os.chmod(ruta_clave, 0o600)
        magia = (b"VOID-APRUEBA-EFIMERO1\n" if cual == 1
                 else b"VOID-REVOCA-EFIMERO1\n")
        escribe(os.path.join(self.apr, "firma.cfg"),
                magia + b"propuesta.bin\nclave.txt\n" +
                salida.encode() + b"\n")
        ruta = APRUEBA if cual == 1 else REVOCA
        if self.arm and cual == 1:
            cmd = [SIM, APRUEBA_ARM, "firma.cfg"]
        else:
            cmd = [ruta, "firma.cfg"]
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=self.apr,
                           timeout=600)
        ms = (time.perf_counter() - t0) * 1000
        datos = open(os.path.join(self.apr, salida),
                     "rb").read()
        self.pon_cli(salida, datos)
        return r.returncode, r.stdout.split(), datos, ms

    def cierra(self, resumen=None):
        assert self.hechas == self.clientes, \
            (self.hechas, self.clientes)
        out, err = self.proc.communicate(timeout=120)
        assert self.proc.returncode == 0, \
            (self.proc.returncode, out, err)
        lineas = [int(x) for x in out.split()]
        assert len(lineas) == 5, lineas
        assert lineas[0] == self.clientes, lineas
        if resumen is not None:
            assert lineas[1:] == resumen, \
                (lineas, resumen)
        estado = self.estado_srv()
        self.td.cleanup()
        return lineas, estado


def salida_esperada(modo, codigo, registros,
                    ejecutadas, reto, payload_len):
    p = palabras(reto) if reto else [0] * 12
    return hi.salida_cliente(
        modo, codigo, registros, ejecutadas,
        p[8], p[9], p[10], p[11], payload_len)


def salida_consulta(registros, secuencia):
    foto = hi.foto_de(registros, secuencia)
    return [9, 9, len(registros), 0, 0, 0, 0,
            palabras(foto)[7], 0, secuencia, 0, 0, 0,
            len(foto)], foto


mano = [(1, "ana", 10, 1, 1, 0, 1),
        (2, "beto.admin", 90, 1, 3, 120, 2),
        (3, "cora-ops", 85, 1, 1, 95, 0),
        (4, "dario_9", 20, 1, 2, 200, 0),
        (5, "elena", 95, 1, 4, 0, 1),
        (6, "fabio", 88, 1, 2, 3, 7),
        (7, "gala", 10, 0, 1, 30, 3),
        (8, "hugo", 10, 0, 3, 30, 0),
        (9, "ines", 79, 1, 4, 89, 4)]
aplicados, post = hi.aplica(
    mano, hc.analiza(mano)["propuestas"])
assert len(post) == 7
assert {x[2] for x in post} == set(range(1, 8))

# Flujo completo mano: consulta, veto con reto,
# firma, ejecucion real, consulta aplicada,
# replay. 6 conexiones.
s = Sesion(mano, 6)
codigo, salida, _ = s.cliente(2)
esperada, foto0 = salida_consulta(mano, 0)
assert codigo == 0 and salida == esperada, salida
assert s.lee_cli("estado.bin") == foto0
assert hi.valida_foto(foto0)["filas"][1] == \
    (2, hc.fnv1a64(b"beto.admin"), 1, 3, 2)
codigo, salida, _ = s.cliente(1)
assert codigo == 7, (codigo, salida)
reto = s.lee_cli("propuesta.bin")
assert reto_valido(reto, mano)
assert salida == salida_esperada(
    7, hi.COD_RETO, mano, 0, reto, len(reto))
assert s.lee_cli("recibo.bin") == CENTINELA
est = s.estado_srv()
assert est["pendiente_estado"] == 1
assert est["secuencia"] == 1 and est["reto"] == reto
codigo, salida_a, aprobacion, _ = s.firma(1)
assert codigo == 0 and salida_a == [
    "1", str(len(reto)), str(len(reto) + 256)]
assert aprobacion == hf.firma_propuesta2_iam(reto, n, d)
codigo, salida, _ = s.cliente(1)
assert codigo == 0, (codigo, salida)
recibo = s.lee_cli("recibo.bin")
assert recibo == hi.recibo_de(mano, reto)
assert hi.valida_recibo(recibo)["post"] == \
    [tuple(x) for x in post]
assert salida == salida_esperada(
    1, hi.COD_EJECUTADO, mano, 7, reto, len(recibo))
est = s.estado_srv()
assert est["pendiente_estado"] == 3
assert est["secuencia"] == 2
codigo, salida, _ = s.cliente(2)
esperada, foto2 = salida_consulta(aplicados, 2)
assert codigo == 0 and salida == esperada
assert s.lee_cli("estado.bin") == foto2
filas = {x[0]: x for x in hi.valida_foto(foto2)["filas"]}
assert filas[2][2:] == (0, 3, 0)   # desactivado
assert filas[5][2:] == (1, 1, 1)   # privilegio a 1
assert filas[6][2:] == (1, 2, 0)   # sesiones a 0
assert filas[7][2:] == (0, 1, 0)
assert filas[8][2:] == (0, 1, 0)
codigo, salida, _ = s.cliente(1)
assert codigo == 7, (codigo, salida)
assert salida == salida_esperada(
    7, hi.COD_REPLAY, mano, 0, reto, 0)
assert s.lee_cli("recibo.bin") == recibo
codigo, salida, _ = s.cliente(2)
assert codigo == 0 and salida == esperada
assert s.lee_cli("estado.bin") == foto2
lineas, est = s.cierra(resumen=[7, 2, 2, 9])
print(f"flujo mano 7 motivos: foto inicial exacta, "
      f"veto reto {len(reto)} B estado pendiente "
      f"firmado, aprueba-efimero firma exacta, "
      f"ejecucion real recibo {len(recibo)} B exacto "
      f"contra oraculo, foto aplicada prueba "
      f"desactivar/privilegio/sesiones, replay "
      f"codigo 3 sin segundo cambio, resumen "
      f"servidor {lineas}")

# OpenSSL verifica el recibo del IdP hecho en void.
openssl = shutil.which("openssl")
if openssl:
    def der_len(x):
        if x < 128:
            return bytes([x])
        b = x.to_bytes((x.bit_length() + 7) // 8, "big")
        return bytes([128 | len(b)]) + b

    def der(tag, cuerpo):
        return bytes([tag]) + der_len(len(cuerpo)) + cuerpo

    def der_int(x):
        b = x.to_bytes((x.bit_length() + 7) // 8 or 1,
                       "big")
        if b[0] & 128:
            b = b"\0" + b
        return der(2, b)

    rsa_pub = der(0x30, der_int(n_idp) + der_int(e_idp))
    spki = der(0x30, der(0x30, bytes.fromhex(
        "06092a864886f70d0101010500"))
        + der(3, b"\0" + rsa_pub))
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "pub.der"), spki)
        escribe(os.path.join(td, "cuerpo.bin"),
                recibo[:-256])
        escribe(os.path.join(td, "firma.bin"),
                recibo[-256:])
        r = subprocess.run(
            [openssl, "dgst", "-sha256", "-verify",
             os.path.join(td, "pub.der"), "-keyform",
             "DER", "-signature",
             os.path.join(td, "firma.bin"),
             os.path.join(td, "cuerpo.bin")],
            capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and \
            "Verified OK" in r.stdout, (r.stdout,
                                        r.stderr)
    print("OpenSSL verifica el recibo VOID-IDR del "
          "IdP hecho en void: Verified OK")

# Veto repetido mismo reto, firma mala, revocacion
# basura y luego ejecucion valida. 6 conexiones:
# propone, propone, firma-mala, revoca-basura,
# ejecuta, consulta.
s = Sesion(mano, 6)
codigo, salida, _ = s.cliente(1)
reto = s.lee_cli("propuesta.bin")
assert codigo == 7 and reto_valido(reto, mano)
codigo, salida, _ = s.cliente(1)
assert codigo == 7
assert s.lee_cli("propuesta.bin") == reto
assert salida == salida_esperada(
    7, hi.COD_RETO, mano, 0, reto, len(reto))
aprob = hf.firma_propuesta2_iam(reto, n, d)
s.pon_cli("aprueba.bin",
          aprob[:-1] + bytes([aprob[-1] ^ 1]))
codigo, salida, _ = s.cliente(1)
assert codigo == 7
assert salida == salida_esperada(
    7, hi.COD_FIRMA, mano, 0, None, 0)
assert s.lee_cli("recibo.bin") == CENTINELA
assert s.estado_srv()["pendiente_estado"] == 1
s.pon_cli("aprueba.bin", None)
s.pon_cli("revoca.bin", bytes(320))
codigo, salida, _ = s.cliente(1)
assert codigo == 7
assert salida == salida_esperada(
    7, hi.COD_REVOCA_BASURA, mano, 0, reto, 0)
assert s.lee_cli("propuesta.bin") == reto
assert s.estado_srv()["pendiente_estado"] == 1
s.pon_cli("revoca.bin", None)
s.pon_cli("aprueba.bin", aprob)
codigo, salida, _ = s.cliente(1)
assert codigo == 0
assert s.lee_cli("recibo.bin") == \
    hi.recibo_de(mano, reto)
codigo, salida, _ = s.cliente(2)
esperada, foto = salida_consulta(aplicados, 2)
assert codigo == 0 and salida == esperada
s.cierra(resumen=[7, 4, 2, 9])
print("veto sin aprobacion repetido devuelve el "
      "mismo reto byte a byte sin cambiar estado; "
      "firma alterada codigo 6 y revocacion basura "
      "codigo 8 dejan pendiente intacto y luego la "
      "aprobacion valida ejecuta exacto")

# Revocacion valida con aprobacion presente:
# codigo 4 y estado revocado; al intentar
# ejecutar despues, codigo 4 con reto fresco.
# 4 conexiones.
s = Sesion(mano, 4)
codigo, _, _ = s.cliente(1)
reto = s.lee_cli("propuesta.bin")
assert codigo == 7
s.firma(1)
s.firma(2)
codigo, salida, _ = s.cliente(1)
assert codigo == 7
assert salida == salida_esperada(
    7, hi.COD_REVOCADA, mano, 0, reto, 0)
assert s.lee_cli("propuesta.bin") == reto
assert s.lee_cli("recibo.bin") == CENTINELA
est = s.estado_srv()
assert est["pendiente_estado"] == 2
assert est["reto"] == reto
s.pon_cli("revoca.bin", None)
codigo, salida, _ = s.cliente(1)
assert codigo == 7
reto2 = s.lee_cli("propuesta.bin")
assert reto2 != reto and reto_valido(reto2, mano)
assert salida == salida_esperada(
    7, hi.COD_REVOCADA, mano, 0, reto2, len(reto2))
assert s.lee_cli("recibo.bin") == CENTINELA
codigo, salida, _ = s.cliente(2)
esperada, foto = salida_consulta(mano, 4)
assert codigo == 0 and salida == esperada
s.cierra(resumen=[0, 3, 4, 9])
print("revocacion valida con aprobacion presente: "
      "codigo 4 y estado revocado firmado; borrar "
      "la revocacion no resucita la aprobacion "
      "(ejecutar despues codigo 4 con reto fresco) "
      "y el directorio no cambio")

# Revocacion por op propia: codigo 4, repetir 4,
# ejecutar tras revocar 4 con reto fresco.
# 5 conexiones.
s = Sesion(mano, 5)
codigo, _, _ = s.cliente(1)
reto = s.lee_cli("propuesta.bin")
assert codigo == 7
s.firma(2)
codigo, salida, _ = s.cliente(1)
assert codigo == 7
assert salida == salida_esperada(
    7, hi.COD_REVOCADA, mano, 0, reto, 0)
assert s.lee_cli("propuesta.bin") == reto
assert s.estado_srv()["pendiente_estado"] == 2
codigo, salida, _ = s.cliente(1)
assert codigo == 7 and salida[1] == hi.COD_REVOCADA
s.pon_cli("revoca.bin", None)
s.pon_cli("aprueba.bin",
          hf.firma_propuesta2_iam(reto, n, d))
codigo, salida, _ = s.cliente(1)
assert codigo == 7
reto2 = s.lee_cli("propuesta.bin")
assert reto2 != reto and reto_valido(reto2, mano)
assert salida == salida_esperada(
    7, hi.COD_REVOCADA, mano, 0, reto2, len(reto2))
assert s.lee_cli("recibo.bin") == CENTINELA
codigo, salida, _ = s.cliente(2)
esperada, foto = salida_consulta(mano, 4)
assert codigo == 0 and salida == esperada
s.cierra(resumen=[0, 4, 4, 9])
print("op revoca: revocacion valida codigo 4 "
      "persiste estado revocado, repetirla sigue "
      "4 y ejecutar despues codigo 4 con reto "
      "fresco, sin tocar directorio")

# Directo por protocolo: expiracion, futura, otra
# llave, contenido que no calza y formato.
# 7 conexiones.
import hace_iam_efimero as hef
s = Sesion(mano, 7)
cont = hi.contenido_de(mano)
for nombre, delta in (("vencida", -400000),
                      ("futura", 100000)):
    reto_x = hef.propuesta2_de(
        mano, 111, 222, ahora_ms() + delta)
    resp = s.directo(
        2, cont, hf.firma_propuesta2_iam(reto_x, n, d))
    assert resp["codigo"] == hi.COD_EXPIRACION, \
        (nombre, resp)
    assert resp["payload"] == b""
resp = s.directo(1, cont)
assert resp["codigo"] == hi.COD_RETO
reto = resp["payload"]
assert reto_valido(reto, mano)
resp = s.directo(
    2, cont, hf.firma_propuesta2_iam(reto, n_idp,
                                     d_idp))
assert resp["codigo"] == hi.COD_FIRMA, resp
otros = [(1, "ana", 90, 1, 4, 100, 9),
         (2, "bob", 10, 1, 1, 0, 0)]
resp = s.directo(1, hi.contenido_de(otros))
assert resp["codigo"] == hi.COD_NO_CALZA, resp
resp = s.directo(9)
assert resp["codigo"] == hi.COD_FORMATO, resp
resp = s.directo(4)
assert resp["codigo"] == hi.COD_CONSULTA
assert resp["payload"] == hi.foto_de(mano, 1)
s.cierra(resumen=[0, 6, 1, 9])
print("directo: aprobacion firmada vencida o "
      "futura codigo 5, firmada con la llave del "
      "IdP codigo 6, propuesta de otro directorio "
      "codigo 7 y op invalida codigo 10, todo sin "
      "cambiar el directorio")

# Nombre cambiado tras el reto: la aprobacion
# vieja no calza el contenido nuevo. 3 conexiones.
s = Sesion(mano, 3)
codigo, _, _ = s.cliente(1)
reto = s.lee_cli("propuesta.bin")
assert codigo == 7
s.firma(1)
cambiados = mano[:1] + [(2, "beto.admin2", 90, 1, 3,
                         120, 2)] + mano[2:]
escribe(os.path.join(s.cli, "usuarios.csv"),
        hc.empaqueta_csv(cambiados))
codigo, salida, _ = s.cliente(1)
assert codigo == 7
assert salida[1] == hi.COD_NO_CALZA, salida
assert s.lee_cli("recibo.bin") == CENTINELA
codigo, salida, _ = s.cliente(2)
esperada, foto = salida_consulta(mano, 1)
assert codigo == 0 and salida == esperada
s.cierra(resumen=[0, 2, 1, 9])
print("nombre cambiado tras firmar: codigo 7, "
      "recibo intacto y directorio sin cambio")

# Servidor falso TLS con el certificado correcto
# pero recibo firmado con la llave del aprobador:
# el cliente void lo rechaza tras el handshake.
# Y servidor OpenSSL bueno con recibo firmado por
# el IdP: el cliente lo acepta exacto. Interop
# servidor OpenSSL -> iam-idp-tls en el puerto
# clavado 18447.
def servidor_openssl(recibo_resp, reto_resp):
    td = tempfile.TemporaryDirectory()
    escribe(os.path.join(td.name, "usuarios.csv"),
            hc.empaqueta_csv(mano))
    escribe(os.path.join(td.name, "recibo.bin"),
            CENTINELA)
    escribe(os.path.join(td.name, "void-externa.revoca"),
            b"")
    escribe(os.path.join(td.name, "propuesta.bin"),
            reto_resp)
    escribe(os.path.join(td.name, "aprueba.bin"),
            hf.firma_propuesta2_iam(reto_resp, n, d))
    escribe(os.path.join(td.name, "iam.cfg"),
            b"VOID-IAM-IDP-TLS1\n1\nusuarios.csv\n"
            b"propuesta.bin\naprueba.bin\nrevoca.bin\n"
            b"recibo.bin\nestado.bin\n")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(
        os.path.join(ECO, "tls-cert.pem"),
        os.path.join(ECO, "tls-clave.pem"))
    escucha = socket.socket()
    escucha.setsockopt(socket.SOL_SOCKET,
                       socket.SO_REUSEADDR, 1)
    escucha.bind(("127.0.0.1", ht.PUERTO_IDP_TLS))
    escucha.listen(1)
    proc = subprocess.Popen(
        [CLIENTE, "iam.cfg"], cwd=td.name,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True)
    conn, _ = escucha.accept()
    s = ctx.wrap_socket(conn, server_side=True)
    assert s.version() == "TLSv1.3", s.version()
    assert "CHACHA20" in s.cipher()[0], s.cipher()
    datos = b""
    while len(datos) < 64:
        datos += s.recv(65536)
    w = palabras(datos[:64])
    total = 64 + w[3] + w[4] + w[5]
    while len(datos) < total:
        datos += s.recv(65536)
    assert len(datos) == total
    assert palabras(datos[:64])[2] == 2
    a = hc.analiza(mano)
    resp_cab = struct.pack(
        "<12Q", hi.MAGIA_RESP, 1, hi.COD_EJECUTADO,
        len(recibo_resp), 7, a["n"],
        len(a["propuestas"]), a["token"],
        palabras(reto_resp)[8], palabras(reto_resp)[9],
        palabras(reto_resp)[10], palabras(reto_resp)[11])
    s.sendall(resp_cab + recibo_resp)
    try:
        s.unwrap()
    except (ssl.SSLError, OSError):
        pass
    s.close()
    escucha.close()
    out, err = proc.communicate(timeout=60)
    recibo_cli = open(os.path.join(td.name, "recibo.bin"),
                      "rb").read()
    td.cleanup()
    return proc.returncode, out, recibo_cli


reto_f = hef.propuesta2_de(mano, 333, 444, ahora_ms())
recibo_bueno = hi.recibo_de(mano, reto_f)
recibo_falso = recibo_bueno[:-256] + hi._firma_bloque(
    recibo_bueno[:-256], n, d)
rc, out, recibo_cli = servidor_openssl(recibo_falso,
                                       reto_f)
assert rc == 9, (rc, out)
assert [int(x) for x in out.split()] == \
    [0, hi.ERR_RESPUESTA], out
assert recibo_cli == CENTINELA
print("servidor falso TLS con certificado "
      "correcto: recibo firmado con la llave del "
      "aprobador rechazado exit 9 sin escribir "
      "recibo")
rc, out, recibo_cli = servidor_openssl(recibo_bueno,
                                       reto_f)
assert rc == 0, (rc, out)
assert recibo_cli == recibo_bueno
print("interop servidor OpenSSL TLS 1.3 -> "
      "iam-idp-tls en 18447: peticion exacta, "
      "recibo del IdP aceptado byte a byte")

# Vacia y sin propuestas: reto, firma, ejecuta,
# replay vetado. 4 conexiones cada una.
for nombre, registros in (
        ("vacia", []),
        ("sin-propuestas",
         [(1, "ana", 10, 1, 1, 0, 1),
          (2, "bob", 0, 0, 0, 999, 0)])):
    s = Sesion(registros, 4)
    codigo, salida, _ = s.cliente(1)
    reto = s.lee_cli("propuesta.bin")
    assert codigo == 7 and len(reto) == 96
    assert reto_valido(reto, registros)
    s.firma(1)
    codigo, salida, _ = s.cliente(1)
    assert codigo == 0
    assert s.lee_cli("recibo.bin") == \
        hi.recibo_de(registros, reto)
    codigo, salida, _ = s.cliente(1)
    assert codigo == 7 and salida[1] == hi.COD_REPLAY
    reto2 = s.lee_cli("propuesta.bin")
    assert reto2 != reto
    assert reto_valido(reto2, registros)
    codigo, salida, _ = s.cliente(2)
    esperada, foto = salida_consulta(registros, 3)
    assert codigo == 0 and salida == esperada
    s.cierra(resumen=[0, 2, 3, len(registros)])
    print(f"{nombre}: reto 96 B, ejecutado exacto, "
          f"replay codigo 3 con reto fresco y foto "
          f"exacta")

# Aleatorio determinista 1000 usuarios.
rng = random.Random(20261224)
regs = []
for i in range(1000):
    regs.append((i + 1, f"user{i}", rng.randrange(101),
                 rng.randrange(2), rng.randrange(5),
                 rng.randrange(400), rng.randrange(11)))
s = Sesion(regs, 4)
codigo, salida, ms_propone = s.cliente(1)
reto = s.lee_cli("propuesta.bin")
assert codigo == 7 and reto_valido(reto, regs)
assert salida == salida_esperada(
    7, hi.COD_RETO, regs, 0, reto, len(reto))
s.firma(1)
codigo, salida, ms_ejecuta = s.cliente(1)
a = hc.analiza(regs)
assert codigo == 0
assert s.lee_cli("recibo.bin") == hi.recibo_de(regs,
                                               reto)
aplicados_r, _ = hi.aplica(regs, a["propuestas"])
codigo, salida, _ = s.cliente(2)
esperada, foto = salida_consulta(aplicados_r, 2)
assert codigo == 0 and salida == esperada
assert s.lee_cli("estado.bin") == foto
codigo, salida, _ = s.cliente(1)
assert codigo == 7 and salida[1] == hi.COD_REPLAY
s.cierra(resumen=[len(a["propuestas"]), 2, 2, 1000])
print(f"aleatorio 1000 usuarios: "
      f"{len(a['propuestas'])} propuestas, propone "
      f"{ms_propone:.1f} ms, ejecuta con firmas RSA "
      f"{ms_ejecuta:.1f} ms proceso cliente entero, "
      f"recibo/foto exactos y replay codigo 3")

# Maximo 10000 usuarios, todos propuestos.
regs_max = [(i + 1, f"user{i}", 90, 1, 4, 100, 9)
            for i in range(10000)]
s = Sesion(regs_max, 3)
codigo, salida, ms_propone = s.cliente(1)
reto = s.lee_cli("propuesta.bin")
assert codigo == 7 and reto_valido(reto, regs_max)
assert len(reto) == 96 + 32 * 10000
s.firma(1)
codigo, salida, ms_ejecuta = s.cliente(1)
assert codigo == 0
assert s.lee_cli("recibo.bin") == \
    hi.recibo_de(regs_max, reto)
aplicados_max, _ = hi.aplica(
    regs_max, hc.analiza(regs_max)["propuestas"])
codigo, salida, ms_consulta = s.cliente(2)
esperada, foto = salida_consulta(aplicados_max, 2)
assert codigo == 0 and salida == esperada
assert s.lee_cli("estado.bin") == foto
s.cierra(resumen=[10000, 1, 2, 10000])
print(f"maximo 10000 usuarios/propuestas: reto "
      f"{len(reto)} B, propone {ms_propone:.1f} ms, "
      f"ejecuta {ms_ejecuta:.1f} ms, consulta "
      f"{ms_consulta:.1f} ms proceso cliente entero, "
      f"recibo/foto exactos")

# Reinicio con el mismo estado: cambios y consumo
# sobreviven, semilla distinta se ignora.
s = Sesion(mano, 2)
codigo, _, _ = s.cliente(1)
reto = s.lee_cli("propuesta.bin")
assert codigo == 7
s.firma(1)
codigo, _, _ = s.cliente(1)
assert codigo == 0
recibo = s.lee_cli("recibo.bin")
assert s.hechas == s.clientes
out, err = s.proc.communicate(timeout=120)
assert s.proc.returncode == 0
estado_guardado = open(
    os.path.join(s.srv, "idp-estado.bin"), "rb").read()
assert hi.valida_estado(estado_guardado)[
    "pendiente_estado"] == 3
escribe(os.path.join(s.srv, "usuarios.csv"),
        hc.empaqueta_csv(
            [(1, "otro", 0, 1, 0, 0, 0)]))
s.arranca(2)
codigo, salida, _ = s.cliente(2)
esperada, foto = salida_consulta(aplicados, 2)
assert codigo == 0 and salida == esperada
codigo, salida, _ = s.cliente(1)
assert codigo == 7 and salida[1] == hi.COD_REPLAY
assert s.lee_cli("recibo.bin") == recibo
s.cierra(resumen=[0, 1, 2, 9])
print("reinicio: estado firmado manda sobre la "
      "semilla distinta, foto conserva la ejecucion "
      "y el replay de la aprobacion consumida sigue "
      "codigo 3 tras reiniciar")

# Estado corrupto o de otra llave: no arranca y
# no cae a semilla.
def arranque_falla(estado, clave=None):
    td = tempfile.TemporaryDirectory()
    escribe(os.path.join(td.name, "usuarios.csv"),
            hc.empaqueta_csv(mano))
    ruta_clave = os.path.join(td.name, "clave-idp.txt")
    escribe(ruta_clave, clave or clave_idp_txt)
    os.chmod(ruta_clave, 0o600)
    escribe(os.path.join(td.name, "idp-estado.bin"),
            estado)
    ruta_tls = os.path.join(td.name, "tls-clave.pem")
    escribe(ruta_tls, open(os.path.join(
        ECO, "tls-clave.pem"), "rb").read())
    os.chmod(ruta_tls, 0o600)
    escribe(os.path.join(td.name, "idp.cfg"),
            b"VOID-IDP-TLS1\n1\n18447\nusuarios.csv\n"
            b"clave-idp.txt\nidp-estado.bin\n"
            b"tls-clave.pem\n")
    r = subprocess.run([SERVIDOR, "idp.cfg"],
                       capture_output=True, text=True,
                       cwd=td.name, timeout=120)
    intacto = open(os.path.join(td.name,
                                "idp-estado.bin"),
                   "rb").read() == estado
    td.cleanup()
    return r, intacto


r, intacto = arranque_falla(
    estado_guardado[:-1] +
    bytes([estado_guardado[-1] ^ 1]))
assert r.returncode == 9 and intacto, \
    (r.returncode, r.stdout, intacto)
assert [int(x) for x in r.stdout.split()] == \
    [0, hi.ERR_ESTADO], r.stdout
r, intacto = arranque_falla(b"basura")
assert r.returncode == 9 and intacto, \
    (r.returncode, r.stdout, intacto)
r, intacto = arranque_falla(estado_guardado,
                            clave=clave_txt)
assert r.returncode == 9 and intacto, \
    (r.returncode, r.stdout, intacto)
print("estado con firma alterada, basura o llave "
      "del aprobador en vez de la del IdP: servidor "
      "exit 9 sin caer a semilla y estado intacto")

# ARM simulado con sockets reales: servidor ARM,
# cliente ARM, aprueba-efimero ARM, replay.
for rutas_arm in (False, True):
    s = Sesion(mano, 4, arm=True)
    if rutas_arm:
        # Copias prueba-termux identicas ya
        # asertadas al compilar; se corren esas.
        globals()["SERVIDOR_ARM"] = os.path.join(
            TERMUX, "idp-tls-arm64")
        globals()["CLIENTE_ARM"] = os.path.join(
            TERMUX, "iam-idp-tls-arm64")
        globals()["APRUEBA_ARM"] = os.path.join(
            TERMUX, "aprueba-efimero-arm64")
        s.proc.kill()
        s.proc.wait()
        s.arranca(4)
    codigo, salida, _ = s.cliente(1)
    reto = s.lee_cli("propuesta.bin")
    assert codigo == 7 and reto_valido(reto, mano)
    codigo, _, aprobacion, _ = s.firma(1)
    assert codigo == 0
    assert aprobacion == hf.firma_propuesta2_iam(
        reto, n, d)
    codigo, salida, _ = s.cliente(1)
    assert codigo == 0
    assert s.lee_cli("recibo.bin") == \
        hi.recibo_de(mano, reto)
    codigo, salida, _ = s.cliente(2)
    esperada, foto = salida_consulta(aplicados, 2)
    assert codigo == 0 and salida == esperada
    codigo, salida, _ = s.cliente(1)
    assert codigo == 7 and salida[1] == hi.COD_REPLAY
    s.cierra(resumen=[7, 2, 2, 9])
print("ARM simulado con sockets reales del host: "
      "servidor/cliente/aprueba-efimero ARM reto, "
      "ejecucion real, foto aplicada y replay "
      "exactos, copias prueba-termux iguales")

# Rechazos de compilacion sin llaves, x86 y ARM.
def grafo_de(prog):
    return voidc.encode(voidc.con_huella(prog.nodes))


def sin_llave(prog, *fuera):
    nodos = [x for x in prog.nodes
             if x[0] not in {O[f] for f in fuera}]
    return voidc.encode(voidc.con_huella(nodos))


def con_prohibicion(prog, prohibicion):
    nodos = voidc.de_signos(prog.signos())
    return voidc.encode(voidc.con_huella(
        [x for x in nodos if x[0] != O["HUELLA"]]
        + [(O[prohibicion], 0, 0)]))


llaves_efecto = {
    "idp-tls": ("LLAVE_DISCO_LEER",
                "LLAVE_ARCHIVO_LEER",
                "LLAVE_ARCHIVO_ESCRIBIR",
                "LLAVE_RED", "LLAVE_AZAR",
                "LLAVE_TIEMPO"),
    "iam-idp-tls": ("LLAVE_DISCO_LEER",
                    "LLAVE_ARCHIVO_LEER",
                    "LLAVE_ARCHIVO_ESCRIBIR",
                    "LLAVE_AZAR", "LLAVE_EXTERNA"),
}
casos_malos = {}
for nombre, llaves in llaves_efecto.items():
    prog = progs[nombre][0]
    for fuera in llaves:
        casos_malos[f"{nombre}-sin-{fuera}"] = \
            sin_llave(prog, fuera)
    casos_malos[f"{nombre}-sin-llaves"] = \
        sin_llave(prog, *llaves)
    casos_malos[f"{nombre}-sin-disco-decl"] = \
        con_prohibicion(prog, "SIN_DISCO")
    casos_malos[f"{nombre}-sin-red-enviar"] = \
        con_prohibicion(prog, "SIN_RED_ENVIAR")
    casos_malos[f"{nombre}-sin-azar-decl"] = \
        con_prohibicion(prog, "SIN_AZAR")
    grafo = progs[nombre][2]
    casos_malos[f"{nombre}-huella"] = grafo[:-2] + \
        bytes([grafo[-2] ^ 1]) + grafo[-1:]
# Ambos usan AZAR pa' el handshake: SIN_AZAR
# rechaza en los dos (casos de arriba).
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    ruta = "/tmp/void-v99-rechazo"
    escribe(ruta, malo)
    r = subprocess.run(
        [os.path.join(EJ, "voidc-auto"), ruta],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == malo, nombre
    r0 = compila_gen0(malo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode, len(r0.stdout))
    r1, final = compila_con(GEN1, malo, f"malo-{nombre}")
    assert r1.returncode == 9 and final == malo, nombre
print(f"rechazos compilacion x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos sin llaves de "
      f"efecto/SIN_DISCO/SIN_RED_ENVIAR/SIN_AZAR/"
      f"huella, exit 9, intacto")

# Rechazos TLS medidos.
# a) TCP en claro/basura contra idp-tls: sin
# respuesta, cuenta veto, estado intacto y la
# siguiente conexion TLS valida funciona.
s = Sesion(mano, 3)
crudo = socket.create_connection(
    ("127.0.0.1", s.puerto), timeout=30)
crudo.sendall(b"GET / HTTP/1.1\r\n\r\nbasura")
crudo.close()
s.hechas += 1
codigo, salida, _ = s.cliente(2)
esperada, foto = salida_consulta(mano, 0)
assert codigo == 0 and salida == esperada, salida
codigo, salida, _ = s.cliente(1)
assert codigo == 7
assert reto_valido(s.lee_cli("propuesta.bin"), mano)
s.cierra(resumen=[0, 2, 1, 9])
print("TCP en claro contra idp-tls: sin respuesta "
      "util, veto contado, directorio intacto y "
      "siguiente conexion TLS valida ok")

# b) Revocacion EXTERNA fail-closed: sin lista
# 1003, con id 99 en la lista 1002, sin conectar
# (el servidor no cuenta esas conexiones).
s = Sesion(mano, 2)
os.remove(os.path.join(s.cli, "void-externa.revoca"))
codigo, salida, _ = s.cliente(2)
s.hechas -= 1
assert codigo == 9 and salida == [0, 1003], salida
escribe(os.path.join(s.cli, "void-externa.revoca"),
        b"99\n")
codigo, salida, _ = s.cliente(2)
s.hechas -= 1
assert codigo == 9 and salida == [0, 1002], salida
assert s.lee_cli("recibo.bin") == CENTINELA
escribe(os.path.join(s.cli, "void-externa.revoca"),
        b"")
codigo, salida, _ = s.cliente(2)
esperada, foto = salida_consulta(mano, 0)
assert codigo == 0 and salida == esperada
codigo, salida, _ = s.cliente(1)
assert codigo == 7
s.cierra(resumen=[0, 1, 1, 9])
print("revocacion EXTERNA: sin lista codigo 1003 "
      "y con 99 codigo 1002, exit 9 sin conectar "
      "ni escribir; lista vacia conecta")

# c) Pin SPKI malo en el cliente: codigo 2001,
# servidor cuenta veto y sigue vivo.
def compila_cadena(prog, nombre):
    ruta = f"/tmp/void-v99-{nombre}"
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), ruta],
            capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, (herramienta,
                                   r.stdout)
    os.chmod(ruta, 0o755)
    return ruta


cliente_pin_malo = compila_cadena(
    hi.construye_cliente(tls=True, pin=bytes(32)),
    "iam-idp-tls-pin-malo")
s = Sesion(mano, 2)
escribe(os.path.join(s.cli, "iam.cfg"),
        b"VOID-IAM-IDP-TLS1\n2\nusuarios.csv\n"
        b"propuesta.bin\naprueba.bin\nrevoca.bin\n"
        b"recibo.bin\nestado.bin\n")
r = subprocess.run([cliente_pin_malo, "iam.cfg"],
                   capture_output=True, text=True,
                   cwd=s.cli, timeout=120)
s.hechas += 1
assert r.returncode == 9, (r.returncode, r.stdout)
assert [int(x) for x in r.stdout.split()] == \
    [0, 2001], r.stdout
assert s.lee_cli("recibo.bin") == CENTINELA
codigo, salida, _ = s.cliente(2)
esperada, foto = salida_consulta(mano, 0)
assert codigo == 0 and salida == esperada
s.cierra(resumen=[0, 1, 0, 9])
print("pin SPKI malo: cliente exit 9 codigo 2001 "
      "con recibo intacto, servidor cuenta veto y "
      "sigue vivo")

# d) Certificado distinto de OpenSSL: el pin no
# calza y el cliente rechaza codigo 2001.
with tempfile.TemporaryDirectory() as td:
    r = subprocess.run(
        [openssl, "req", "-x509", "-newkey",
         "rsa:2048", "-keyout",
         os.path.join(td, "otra-clave.pem"), "-out",
         os.path.join(td, "otro-cert.pem"), "-days",
         "1", "-nodes", "-subj", "/CN=void-otro"],
        capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    escribe(os.path.join(td, "usuarios.csv"),
            hc.empaqueta_csv(mano))
    escribe(os.path.join(td, "recibo.bin"), CENTINELA)
    escribe(os.path.join(td, "void-externa.revoca"),
            b"")
    escribe(os.path.join(td, "iam.cfg"),
            b"VOID-IAM-IDP-TLS1\n2\nusuarios.csv\n"
            b"propuesta.bin\naprueba.bin\n"
            b"revoca.bin\nrecibo.bin\nestado.bin\n")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(
        os.path.join(td, "otro-cert.pem"),
        os.path.join(td, "otra-clave.pem"))
    escucha = socket.socket()
    escucha.setsockopt(socket.SOL_SOCKET,
                       socket.SO_REUSEADDR, 1)
    escucha.bind(("127.0.0.1", ht.PUERTO_IDP_TLS))
    escucha.listen(1)
    proc = subprocess.Popen(
        [CLIENTE, "iam.cfg"], cwd=td,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True)
    conn, _ = escucha.accept()
    try:
        s_ssl = ctx.wrap_socket(conn, server_side=True)
        s_ssl.close()
    except (ssl.SSLError, OSError):
        pass
    escucha.close()
    out, err = proc.communicate(timeout=60)
    assert proc.returncode == 9, (proc.returncode, out)
    assert [int(x) for x in out.split()] == \
        [0, 2001], out
    assert open(os.path.join(td, "recibo.bin"),
                "rb").read() == CENTINELA
print("certificado OpenSSL distinto: pin SPKI no "
      "calza, cliente exit 9 codigo 2001 con "
      "recibo intacto")

# e) Clave TLS ausente/basura/otra llave: el
# servidor no arranca, exit 9 codigo 2011.
def arranque_tls_falla(clave_tls):
    td = tempfile.TemporaryDirectory()
    escribe(os.path.join(td.name, "usuarios.csv"),
            hc.empaqueta_csv(mano))
    ruta_clave = os.path.join(td.name, "clave-idp.txt")
    escribe(ruta_clave, clave_idp_txt)
    os.chmod(ruta_clave, 0o600)
    if clave_tls is not None:
        ruta_tls = os.path.join(td.name, "tls-clave.pem")
        escribe(ruta_tls, clave_tls)
        os.chmod(ruta_tls, 0o600)
    escribe(os.path.join(td.name, "idp.cfg"),
            b"VOID-IDP-TLS1\n1\n18447\nusuarios.csv\n"
            b"clave-idp.txt\nidp-estado.bin\n"
            b"tls-clave.pem\n")
    r = subprocess.run([SERVIDOR, "idp.cfg"],
                       capture_output=True, text=True,
                       cwd=td.name, timeout=120)
    td.cleanup()
    return r


for nombre, clave_tls in (
        ("ausente", None),
        ("basura", b"-----BEGIN PRIVATE KEY-----\n"
                   b"basura\n-----END PRIVATE KEY-----\n")):
    r = arranque_tls_falla(clave_tls)
    assert r.returncode == 9, (nombre, r.stdout)
    assert [int(x) for x in r.stdout.split()] == \
        [0, 2011], (nombre, r.stdout)
with tempfile.TemporaryDirectory() as td:
    r = subprocess.run(
        [openssl, "genpkey", "-algorithm", "RSA",
         "-pkeyopt", "rsa_keygen_bits:2048", "-out",
         os.path.join(td, "otra.pem")],
        capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    otra = open(os.path.join(td, "otra.pem"),
                "rb").read()
r = arranque_tls_falla(otra)
assert r.returncode == 9
assert [int(x) for x in r.stdout.split()] == \
    [0, 2011], r.stdout
print("clave TLS ausente, basura o de otra llave: "
      "servidor exit 9 codigo 2011 sin escuchar")

# f) Sobrante en el registro tras la peticion
# exacta: formato sin ejecutar, luego consulta
# valida por OpenSSL.
s = Sesion(mano, 2)
resp = s.directo(
    0, crudo=hi.peticion(4) + b"X")
assert resp["codigo"] == hi.COD_FORMATO, resp
resp = s.directo(4)
assert resp["codigo"] == hi.COD_CONSULTA
assert resp["payload"] == hi.foto_de(mano, 0)
s.cierra(resumen=[0, 1, 0, 9])
print("sobrante tras peticion exacta en el "
      "registro: codigo 10 sin ejecutar y la "
      "consulta siguiente exacta")

# g) Tag AEAD alterado por proxy TCP en el vuelo
# cifrado del servidor: cliente codigo 2004,
# servidor cuenta veto y sigue vivo.
s = Sesion(mano, 2, puerto_srv=18448)
escucha = socket.socket()
escucha.setsockopt(socket.SOL_SOCKET,
                   socket.SO_REUSEADDR, 1)
escucha.bind(("127.0.0.1", ht.PUERTO_IDP_TLS))
escucha.listen(1)


def proxy_tag():
    cliente_s, _ = escucha.accept()
    servidor_s = socket.create_connection(
        ("127.0.0.1", 18448), timeout=30)

    def cliente_a_servidor():
        try:
            while True:
                datos = cliente_s.recv(65536)
                if not datos:
                    break
                servidor_s.sendall(datos)
        except OSError:
            pass
        try:
            servidor_s.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    hilo = threading.Thread(
        target=cliente_a_servidor, daemon=True)
    hilo.start()
    buf = b""
    registros = 0
    try:
        while True:
            while len(buf) < 5:
                datos = servidor_s.recv(65536)
                if not datos:
                    raise OSError("eof")
                buf += datos
            largo = int.from_bytes(buf[3:5], "big")
            while len(buf) < 5 + largo:
                datos = servidor_s.recv(65536)
                if not datos:
                    raise OSError("eof")
                buf += datos
            registro = bytearray(buf[:5 + largo])
            buf = buf[5 + largo:]
            registros += 1
            if registro[0] == 23:
                registro[-1] ^= 1
            cliente_s.sendall(bytes(registro))
            if registro[0] == 23:
                break
    except OSError:
        pass
    for sock in (cliente_s, servidor_s):
        try:
            sock.close()
        except OSError:
            pass


hilo_proxy = threading.Thread(target=proxy_tag,
                              daemon=True)
hilo_proxy.start()
codigo, salida, _ = s.cliente(2)
s.hechas += 0
assert codigo == 9 and salida == [0, 2004], salida
assert s.lee_cli("recibo.bin") == CENTINELA
hilo_proxy.join(timeout=30)
escucha.close()
resp = s.directo(4)
assert resp["codigo"] == hi.COD_CONSULTA
assert resp["payload"] == hi.foto_de(mano, 0)
s.cierra(resumen=[0, 1, 0, 9])
print("tag AEAD alterado en el vuelo cifrado: "
      "cliente exit 9 codigo 2004 con recibo "
      "intacto, servidor cuenta veto y sigue vivo")

# Bench honesto proceso cliente entero + Python.
tiempos = {k: [] for k in
           ("propone", "ejecuta", "consulta",
            "replay", "py")}
for _ in range(7):
    s = Sesion(mano, 4)
    codigo, _, ms = s.cliente(1)
    assert codigo == 7
    tiempos["propone"].append(ms)
    reto_b = s.lee_cli("propuesta.bin")
    s.firma(1)
    codigo, _, ms = s.cliente(1)
    assert codigo == 0
    tiempos["ejecuta"].append(ms)
    codigo, _, ms = s.cliente(2)
    assert codigo == 0
    tiempos["consulta"].append(ms)
    codigo, _, ms = s.cliente(1)
    assert codigo == 7
    tiempos["replay"].append(ms)
    s.cierra()
    t0 = time.perf_counter()
    assert hf.verifica_aprobacion2_iam(
        hf.firma_propuesta2_iam(reto_b, n, d), n)
    tiempos["py"].append(
        (time.perf_counter() - t0) * 1000)
print(f"bench mano reto {len(reto_b)} B cliente "
      f"void x86 proceso entero mediana: propone "
      f"{statistics.median(tiempos['propone']):.1f} "
      f"ms, ejecuta con verificaciones RSA "
      f"{statistics.median(tiempos['ejecuta']):.1f} "
      f"ms, consulta firmada "
      f"{statistics.median(tiempos['consulta']):.1f} "
      f"ms, replay "
      f"{statistics.median(tiempos['replay']):.1f} "
      f"ms, Python hashlib+pow firmar+verificar en "
      f"proceso mediana "
      f"{statistics.median(tiempos['py']):.1f} ms")

r = subprocess.run(
    [sys.executable, os.path.join(ECO,
                                  "verifica_v98.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v98 completa verde "
      "(encadena v96..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v99 OK")
