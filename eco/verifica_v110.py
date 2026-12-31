#!/usr/bin/env python3
# void v110: retiro automatico del pin viejo,
# sin op nuevo. eco/iam-idp-tls-retira6 es el
# cliente doble pin v109 contra el IdP
# caliente6 v109 (::1:18456, sin servidor
# nuevo) con id 110 en la llave EXTERNA6 en
# dos nodos y revocacion fail-closed. Lee
# tls-pin-doble.txt del cwd en VOID-PIN2 de
# 1166 B (par1 viejo, par2 nuevo, el orden
# es el contrato) o VOID-PIN1 de 588 B ya
# retirado, validado antes de conectar. Solo
# si el handshake entero calza con el par2
# nuevo reescribe el mismo archivo como
# VOID-PIN1 con solo el par2 (trunca,
# escribe, fsync, cierra, relee byte a byte)
# antes de mandar aplicacion; si el retiro
# falla sale 0 2014 exit 9 sin aplicacion.
# Con par1 viejo, tercero/cruzado 2001, pin
# malo 2012 o revocacion el archivo queda
# intacto; ya en VOID-PIN1 el cert viejo
# rechaza 2001 y no se reescribe nada.
# Verifica catalogo/cuenta, viejos intactos,
# secretos fuera, punto fijo x86/ARM, cadena
# signos y ARM gen0/gen1, flujo A propone sin
# retirar y B ejecuta retirando en el mismo
# proceso caliente, replay/consulta en
# VOID-PIN1, cert viejo tras retiro 2001,
# orden invertido no retira, tercero/cruzado
# intacto, pin malo/rasgado y revocacion sin
# consumir, retiro que falla 2014 como nobody
# sin aplicacion, VOID-PIN1 directo sin
# reescribir, ARM simulado con retiro,
# rechazos sin llaves, bench y regresion
# v109 (encadena v108..).
# Honesto: sin rename un corte a mitad de
# reescritura deja archivo rasgado que
# rechaza 2012 (fail-closed, redistribuir el
# pin), orden par1/par2 contrato del
# operador, un cliente por cwd (sin carrera
# de retiro entre procesos), solo ::1, ARM
# simulador. Sin emojis.
import ast, hashlib, os, socket, ssl, statistics
import struct, subprocess, sys, tempfile, time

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
assert por_nombre["eco/iam-idp-tls-retira6"][
    "capacidades"] == \
    "azar,red-externa6,archivo.leer," \
    "archivo.escribir,disco.leer,humano.aprueba," \
    "memoria-indexada"
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

n, e, d = hf.lee_llave()
n_idp, e_idp, d_idp = hi.lee_llave_idp()
clave_txt = open(hf.RUTA_PRIVADA, "rb").read()
clave_idp_txt = open(hi.RUTA_PRIVADA_IDP, "rb").read()
prog_cli = hi.construye_cliente(ipv6=True,
                                retira=True)
texto_cli = open(os.path.join(
    ECO, "iam-idp-tls-retira6.signos"),
    encoding="utf-8").read()
assert texto_cli == prog_cli.signos() + "\n"
nodos_cli = voidc.de_signos(texto_cli)
voidc.check_general(nodos_cli)
grafo_cli = voidc.encode(nodos_cli)
print(f"eco/iam-idp-tls-retira6: {len(nodos_cli)} "
      f"nodos, {len(texto_cli.encode())} B signos, "
      f"grafo {len(grafo_cli)} B")
# Servidor caliente6 v109 y demas viejos
# nodo a nodo intactos.
for nombre, prog in (
        ("idp-tls-caliente6",
         hi.construye_servidor(caliente=True,
                               ipv6=True)),
        ("iam-idp-tls-caliente6",
         hi.construye_cliente(caliente=True,
                              ipv6=True)),
        ("idp-tls-caliente",
         hi.construye_servidor(caliente=True)),
        ("iam-idp-tls-caliente",
         hi.construye_cliente(caliente=True)),
        ("idp-tls-rota6",
         hi.construye_servidor(rota=True,
                               ipv6=True)),
        ("iam-idp-tls-doble6",
         hi.construye_cliente(doble=True,
                              ipv6=True)),
        ("tls-cliente-doble", ht.construye_doble())):
    assert prog.signos() + "\n" == open(os.path.join(
        ECO, nombre + ".signos"),
        encoding="utf-8").read(), nombre
print("viejos intactos: caliente6 servidor/cliente, "
      "caliente, rota6/doble6 y tls-cliente-doble "
      "nodo a nodo")

TD = tempfile.TemporaryDirectory()


def genera_cert(nombre):
    cert = os.path.join(TD.name, nombre + ".pem")
    clave = os.path.join(TD.name, nombre + "-clave.pem")
    t0 = time.perf_counter()
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", clave, "-out", cert, "-days",
         "3650", "-nodes", "-subj",
         "/CN=void-idp-retira6", "-addext",
         "subjectAltName=IP:::1,IP:127.0.0.1"],
        check=True, capture_output=True)
    ms = (time.perf_counter() - t0) * 1000
    os.chmod(clave, 0o600)
    return cert, clave, ms


CERT_A = os.path.join(ECO, "tls-cert.pem")
CLAVE_A = os.path.join(ECO, "tls-clave.pem")
CERT_B, CLAVE_B, ms_genera_b = genera_cert("certB")
CERT_C, CLAVE_C, _ = genera_cert("certC")
cert_a, _, pin_a, n_a = ht.lee_cert()
cert_b, _, pin_b, n_b = ht.lee_cert_archivo(CERT_B)
cert_c, _, pin_c, n_c = ht.lee_cert_archivo(CERT_C)
assert len({pin_a, pin_b, pin_c}) == 3
assert len({n_a, n_b, n_c}) == 3
_, _, d_a = ht.lee_clave_privada()
_, _, d_b = ht.lee_clave_privada(CLAVE_B)
_, _, d_c = ht.lee_clave_privada(CLAVE_C)
doble_ab = ht.pin_doble_archivo(pin_a, n_a, pin_b, n_b)
pin1_b = ht.pin_archivo(pin_b, n_b)
assert len(doble_ab) == 1166 and len(pin1_b) == 588
print(f"cert A pin {pin_a.hex()[:16]}.. cert B pin "
      f"{pin_b.hex()[:16]}.. cert C pin "
      f"{pin_c.hex()[:16]}.. generar B con OpenSSL "
      f"{ms_genera_b:.0f} ms")
catalogo_txt = open(os.path.join(
    ECO, "catalogo.eco"), encoding="utf-8").read()
for datos in (texto_cli, catalogo_txt):
    for secreto in (d, d_idp, d_a, d_b, d_c):
        assert f"{secreto:0512x}" not in datos
    for pin in (pin_a, pin_b, pin_c):
        assert pin.hex() not in datos
    for modulo in (n_a, n_b, n_c):
        assert f"{modulo:0512x}" not in datos
    assert "clave-privada" not in datos
    assert "clave-idp-privada" not in datos
    assert "tls-clave" not in datos
    assert "tls-cert" not in datos
print("privadas/pines/modulos/certs fuera de signos "
      "retira6 y catalogo")

# Simulador AArch64 de verifica_v75, 256 MiB.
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
sim_c = sim_c.replace("mem[64*1024*1024]",
                      "mem[256*1024*1024]")
assert "mem[256*1024*1024]" in sim_c
sim_c = sim_c.replace("cap=4000000000LL",
                      "cap=60000000000LL")
with open("/tmp/sim_arm64_v110.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v110",
                "/tmp/sim_arm64_v110.c"], check=True)
SIM = "/tmp/sim_arm64_v110"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(g):
    return subprocess.run([SIM, VOIDC_ARM], input=g,
                          capture_output=True,
                          timeout=300)


def compila_con(compilador, g, nombre):
    ruta = f"/tmp/void-v110-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(g)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    final = open(ruta, "rb").read()
    return r, final


def compila_auto(signos_texto, destino):
    g = voidc.encode(voidc.de_signos(signos_texto))
    ruta = destino + ".grafo"
    with open(ruta, "wb") as f:
        f.write(g)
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
        f"/tmp/void-v110-fijo{gen}")
    assert elf == auto, gen
print(f"punto fijo x86: voidc-auto {len(auto)} B "
      f"sha256 {hashlib.sha256(auto).hexdigest()} "
      f"gen2 y gen3 byte a byte")

SERVIDOR = os.path.join(ECO, "idp-tls-caliente6")
CLIENTE = os.path.join(ECO, "iam-idp-tls-retira6")
# Servidor v109 recompilado por la cadena:
# tiene que salir el mismo ELF de v109.
texto_srv = open(os.path.join(
    ECO, "idp-tls-caliente6.signos"),
    encoding="utf-8").read()
elfs_x86 = {}
for nombre, texto, destino in (
        ("idp-tls-caliente6", texto_srv, SERVIDOR),
        ("iam-idp-tls-retira6", texto_cli, CLIENTE)):
    cadena = f"/tmp/void-v110-{nombre}-cadena"
    with open(cadena, "w", encoding="utf-8") as f:
        f.write(texto)
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), cadena],
            capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, (herramienta, r.stdout)
    elf = open(cadena, "rb").read()
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    assert struct.unpack_from("<H", elf, 18)[0] == 62
    elfs_x86[nombre] = elf
    print(f"eco/{nombre} x86: ELF {len(elf)} B, "
          f"sha256 {hashlib.sha256(elf).hexdigest()}, "
          f"cadena signos->grafo->voidc-auto ok")
assert hashlib.sha256(
    elfs_x86["idp-tls-caliente6"]).hexdigest() == \
    "619ea144eb5f14411f82c2133afb0e0953570e2edfd8" \
    "0205e46b6e9f9fbfdbb6"
print("servidor caliente6: mismo ELF sha256 de v109")

datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v110-gen1-arm64"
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
GEN2 = "/tmp/void-v110-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()}")

SERVIDOR_ARM = os.path.join(
    ECO, "idp-tls-caliente6-arm64")
CLIENTE_ARM = os.path.join(
    ECO, "iam-idp-tls-retira6-arm64")
assert os.path.exists(SERVIDOR_ARM)
oraculo = hv.compila_oraculo(grafo_cli)
assert oraculo is not None
r0 = compila_gen0(grafo_cli)
assert r0.returncode == 0 and r0.stdout == oraculo
r1, elf_arm = compila_con(GEN1, grafo_cli, "retira6")
assert r1.returncode == 0 and r1.stdout == b""
assert elf_arm == oraculo
assert struct.unpack_from("<H", elf_arm, 18)[0] == 183
for dest in (CLIENTE_ARM, os.path.join(
        TERMUX, "iam-idp-tls-retira6-arm64")):
    with open(dest, "wb") as f:
        f.write(elf_arm)
    os.chmod(dest, 0o755)
print(f"eco/iam-idp-tls-retira6-arm64: ELF "
      f"{len(elf_arm)} B, sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, "
      f"gen0 == gen1 == oraculo byte a byte, copia "
      f"prueba-termux identica "
      f"({len(elf_arm) / len(elfs_x86['iam-idp-tls-retira6']):.2f}x x86)")

APRUEBA = os.path.join(ECO, "aprueba-efimero")
CENTINELA = b"recibo-viejo-no-tocar"
PUERTO = ht.PUERTO_IDP_TLS_CALIENTE6


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def palabras(datos):
    return [int.from_bytes(datos[i:i + 8], "little")
            for i in range(0, len(datos), 8)]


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
contenido = hi.contenido_de(mano)


class Sesion:
    # Servidor caliente6 v109 en cwd propio,
    # cliente retira6 en otro con el pin en
    # tls-pin-doble.txt, aprobador en otro.
    # Puerto clavado 18456 en ::1.
    def __init__(self, clientes, obreros=4,
                 cert=CERT_A, clave=CLAVE_A,
                 pin=doble_ab, arm=False):
        self.td = tempfile.TemporaryDirectory()
        self.srv = os.path.join(self.td.name, "srv")
        self.cli = os.path.join(self.td.name, "cli")
        self.apr = os.path.join(self.td.name, "apr")
        for ddir in (self.srv, self.cli, self.apr):
            os.makedirs(ddir)
        self.clientes = clientes
        self.obreros = obreros
        self.arm = arm
        escribe(os.path.join(self.srv, "usuarios.csv"),
                hc.empaqueta_csv(mano))
        escribe(os.path.join(self.cli, "usuarios.csv"),
                hc.empaqueta_csv(mano))
        escribe(os.path.join(self.cli, "recibo.bin"),
                CENTINELA)
        escribe(os.path.join(
            self.cli, "void-externa.revoca"), b"")
        if pin is not None:
            escribe(os.path.join(
                self.cli, "tls-pin-doble.txt"), pin)
        for nombre, origen in (
                ("tls-cert.pem", cert),
                ("tls-clave.pem", clave)):
            if origen is None:
                continue
            datos = (origen if isinstance(origen, bytes)
                     else open(origen, "rb").read())
            ruta = os.path.join(self.srv, nombre)
            escribe(ruta, datos)
            os.chmod(ruta, 0o600)
        ruta_clave = os.path.join(self.srv,
                                  "clave-idp.txt")
        escribe(ruta_clave, clave_idp_txt)
        os.chmod(ruta_clave, 0o600)
        cfg = (f"VOID-IDP-TLS-CALIENTE6-PAR1\n{clientes}\n"
               f"{obreros}\n{PUERTO}\nusuarios.csv\n"
               f"clave-idp.txt\nidp-estado.bin\n"
               f"tls-clave.pem\ntls-cert.pem\n")
        escribe(os.path.join(self.srv, "idp.cfg"),
                cfg.encode())
        binario = SERVIDOR_ARM if arm else SERVIDOR
        cmd = ([SIM, binario, "idp.cfg"] if arm
               else [binario, "idp.cfg"])
        self.proc = subprocess.Popen(
            cmd, cwd=self.srv, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        linea = self.proc.stdout.readline()
        assert linea.strip().isdigit(), linea
        assert int(linea) == PUERTO, linea

    def pon_cli(self, nombre, datos):
        ruta = os.path.join(self.cli, nombre)
        if datos is None:
            if os.path.exists(ruta):
                os.remove(ruta)
        else:
            escribe(ruta, datos)

    def pon_srv(self, cert, clave):
        for nombre, origen in (
                ("tls-cert.pem", cert),
                ("tls-clave.pem", clave)):
            ruta = os.path.join(self.srv, nombre)
            if origen is None:
                if os.path.exists(ruta):
                    os.remove(ruta)
                continue
            datos = (origen if isinstance(origen, bytes)
                     else open(origen, "rb").read())
            escribe(ruta, datos)
            os.chmod(ruta, 0o600)

    def lee_cli(self, nombre):
        ruta = os.path.join(self.cli, nombre)
        return (open(ruta, "rb").read()
                if os.path.exists(ruta) else None)

    def pin_cli(self):
        return self.lee_cli("tls-pin-doble.txt")

    def estado_srv(self):
        datos = open(os.path.join(
            self.srv, "idp-estado.bin"), "rb").read()
        return hi.valida_estado(datos)

    def cliente(self, modo, nobody=False):
        escribe(os.path.join(self.cli, "iam.cfg"),
                f"VOID-IAM-IDP-TLS-RETIRA6-1\n{modo}\n"
                f"usuarios.csv\npropuesta.bin\n"
                f"aprueba.bin\nrevoca.bin\nrecibo.bin\n"
                f"estado.bin\n".encode())
        if nobody:
            # Copia en /tmp: nobody no atraviesa el
            # workspace, y el pin de root 0644 no
            # lo puede reescribir: retiro falla.
            copia = "/tmp/void-v110-retira6-nobody"
            escribe(copia, elfs_x86["iam-idp-tls-retira6"])
            os.chmod(copia, 0o755)
            os.chmod(self.td.name, 0o777)
            os.chmod(self.cli, 0o777)
            for nombre in os.listdir(self.cli):
                os.chmod(os.path.join(self.cli, nombre),
                         0o644 if nombre ==
                         "tls-pin-doble.txt" else 0o666)
            cmd = ["setpriv", "--reuid=65534",
                   "--regid=65534", "--clear-groups",
                   copia, "iam.cfg"]
        else:
            cmd = ([SIM, CLIENTE_ARM, "iam.cfg"]
                   if self.arm else [CLIENTE, "iam.cfg"])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=self.cli,
                           timeout=900)
        ms = (time.perf_counter() - t0) * 1000
        return (r.returncode,
                [int(x) for x in r.stdout.split()], ms)

    def directo(self, op, contenido_req=b"",
                aprobacion=b"", timeout=60):
        datos = hi.peticion(op, contenido_req,
                            aprobacion)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        crudo = socket.socket(socket.AF_INET6,
                              socket.SOCK_STREAM)
        crudo.settimeout(timeout)
        crudo.connect(("::1", PUERTO, 0, 0))
        s = ctx.wrap_socket(crudo,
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
        return hi.respuesta(resp)

    def firma(self):
        escribe(os.path.join(self.apr, "propuesta.bin"),
                self.lee_cli("propuesta.bin"))
        ruta_clave = os.path.join(self.apr, "clave.txt")
        escribe(ruta_clave, clave_txt)
        os.chmod(ruta_clave, 0o600)
        escribe(os.path.join(self.apr, "firma.cfg"),
                b"VOID-APRUEBA-EFIMERO1\n"
                b"propuesta.bin\nclave.txt\n"
                b"aprueba.bin\n")
        r = subprocess.run([APRUEBA, "firma.cfg"],
                           capture_output=True,
                           text=True, cwd=self.apr,
                           timeout=600)
        assert r.returncode == 0, (r.returncode,
                                   r.stdout)
        datos = open(os.path.join(
            self.apr, "aprueba.bin"), "rb").read()
        self.pon_cli("aprueba.bin", datos)
        return datos

    def cierra(self):
        out, err = self.proc.communicate(timeout=300)
        assert self.proc.returncode == 0, \
            (self.proc.returncode, out, err)
        lineas = [int(x) for x in out.split()]
        assert len(lineas) == 8, lineas
        assert lineas[0] == self.clientes, lineas
        assert lineas[7] == self.obreros, lineas
        estado = self.estado_srv()
        self.td.cleanup()
        return lineas, estado


# 1) Flujo entero en un solo proceso
# caliente: propone con cert A (par1 viejo)
# sin retirar, se reemplazan cert/clave por
# B y ejecuta retirando a VOID-PIN1 solo B;
# replay y consulta ya en VOID-PIN1 sin
# reescribir; cert A de vuelta rechaza 2001
# con pin y recibo intactos; B consulta.
s = Sesion(6, obreros=4, cert=CERT_A, clave=CLAVE_A)
codigo, salida, _ = s.cliente(1)
assert codigo == 7, (codigo, salida)
assert s.pin_cli() == doble_ab
reto = s.lee_cli("propuesta.bin")
assert hf.propuesta2_iam_valida(reto)
s.pon_srv(CERT_B, CLAVE_B)
s.firma()
codigo, salida, _ = s.cliente(1)
assert codigo == 0, (codigo, salida)
assert s.pin_cli() == pin1_b, s.pin_cli()[:20]
recibo = s.lee_cli("recibo.bin")
assert recibo == hi.recibo_de(mano, reto)
codigo, salida, _ = s.cliente(1)
assert codigo == 7, (codigo, salida)
assert s.pin_cli() == pin1_b
assert s.lee_cli("recibo.bin") == recibo
codigo, salida, _ = s.cliente(2)
assert codigo == 0, (codigo, salida)
assert s.pin_cli() == pin1_b
foto = s.lee_cli("estado.bin")
assert hi.valida_foto(foto)["secuencia"] == 2
s.pon_srv(CERT_A, CLAVE_A)
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 2001], salida
assert s.pin_cli() == pin1_b
assert s.lee_cli("recibo.bin") == recibo
s.pon_srv(CERT_B, CLAVE_B)
codigo, salida, _ = s.cliente(2)
assert codigo == 0, (codigo, salida)
assert s.pin_cli() == pin1_b
lineas, est = s.cierra()
assert est["pendiente_estado"] == 3
assert est["secuencia"] == 2
print(f"flujo retiro mismo proceso: propone cert A "
      f"sin retirar (VOID-PIN2 intacto), ejecuta "
      f"cert B y el archivo queda VOID-PIN1 de "
      f"{len(pin1_b)} B solo con B, replay/consulta "
      f"exactos, cert A tras retiro 0 2001 con pin "
      f"y recibo intactos, B consulta, recibo "
      f"{len(recibo)} B, resumen {lineas}")

# 2) Orden invertido B+A contra cert B: calza
# el par1, no retira. El orden es contrato.
s = Sesion(1, obreros=2, cert=CERT_B, clave=CLAVE_B,
           pin=ht.pin_doble_archivo(pin_b, n_b,
                                    pin_a, n_a))
codigo, salida, _ = s.cliente(2)
assert codigo == 0, (codigo, salida)
assert s.pin_cli() == ht.pin_doble_archivo(
    pin_b, n_b, pin_a, n_a)
lineas, est = s.cierra()
print(f"orden invertido B+A contra cert B: consulta "
      f"exacta sin retirar (par1 manda), "
      f"resumen {lineas}")

# 3) Tercer cert C y par cruzado: 2001 sin
# aplicacion, pin y recibo intactos.
s = Sesion(2, obreros=2, cert=CERT_C, clave=CLAVE_C)
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 2001], salida
assert s.pin_cli() == doble_ab
assert s.lee_cli("recibo.bin") == CENTINELA
r = s.directo(4)
assert r["codigo"] == hi.COD_CONSULTA
lineas, est = s.cierra()
assert lineas[2] == 1, lineas
print(f"tercer cert C: cliente 0 2001 exit 9, pin "
      f"VOID-PIN2 y recibo intactos, resumen {lineas}")
cruzado = ht.pin_doble_archivo(pin_a, n_b, pin_b, n_a)
s = Sesion(1, obreros=2, cert=CERT_A, clave=CLAVE_A,
           pin=cruzado)
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 2001], salida
assert s.pin_cli() == cruzado
assert s.lee_cli("recibo.bin") == CENTINELA
lineas, est = s.cierra()
print(f"par cruzado contra cert A: 0 2001 exit 9, "
      f"pin intacto, resumen {lineas}")

# 4) Pin malo/rasgado/ausente y revocacion id
# 110: 2012/1002/1003 sin consumir conexion
# ni tocar el archivo; el bueno despues
# contra cert B retira. IPv4 no entra en ::1.
s = Sesion(2, obreros=2, cert=CERT_B, clave=CLAVE_B)
pin_cero = (b"VOID-PIN1\n" + b"0" * 64 + b"\n"
            + pin1_b[75:])
for nombre, pin_malo in (
        ("duplicado",
         ht.pin_doble_archivo(pin_a, n_a, pin_a, n_a)),
        ("corto", doble_ab[:-1]),
        ("rasgado-pin2", doble_ab[:700]),
        ("rasgado-pin1", pin1_b[:300]),
        ("magia", b"VOID-PIN9\n" + doble_ab[10:]),
        ("magia-pin1", b"VOID-PIN2\n" + pin1_b[10:]),
        ("pin-cero", pin_cero),
        ("mayusculas", doble_ab[:10] +
         doble_ab[10:74].upper() + doble_ab[74:]),
        ("ausente", None)):
    s.pon_cli("tls-pin-doble.txt", pin_malo)
    codigo, salida, _ = s.cliente(2)
    assert codigo == 9 and salida == [0, 2012], \
        (nombre, codigo, salida)
    assert s.pin_cli() == pin_malo, nombre
s.pon_cli("tls-pin-doble.txt", doble_ab)
s.pon_cli("void-externa.revoca", b"110\n")
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 1002], salida
assert s.pin_cli() == doble_ab
s.pon_cli("void-externa.revoca", None)
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 1003], salida
assert s.pin_cli() == doble_ab
s.pon_cli("void-externa.revoca", b"")
codigo, salida, _ = s.cliente(2)
assert codigo == 0, (codigo, salida)
assert s.pin_cli() == pin1_b
try:
    socket.create_connection(("127.0.0.1", PUERTO),
                             timeout=5)
    raise AssertionError("IPv4 aceptado en ::1")
except OSError:
    pass
r = s.directo(4)
assert r["codigo"] == hi.COD_CONSULTA
lineas, est = s.cierra()
print(f"pin duplicado/corto/rasgado PIN2 y PIN1/"
      f"magia/pin-cero/mayusculas/ausente 2012 y "
      f"revocacion id 110 1002/1003 no consumieron "
      f"conexion ni tocaron el archivo; el bueno "
      f"retiro a VOID-PIN1; IPv4 rechazado en "
      f"::1:{PUERTO}; resumen {lineas}")

# 5) Retiro que falla: cliente como nobody,
# pin de root no escribible. Handshake con B
# calza el par2 pero reescribir falla:
# 0 2014 exit 9, pin intacto, sin estado ni
# aplicacion; el servidor cuenta el veto.
s = Sesion(2, obreros=2, cert=CERT_B, clave=CLAVE_B)
codigo, salida, _ = s.cliente(2, nobody=True)
assert codigo == 9 and salida == [0, 2014], \
    (codigo, salida)
assert s.pin_cli() == doble_ab
assert s.lee_cli("estado.bin") is None
assert s.lee_cli("recibo.bin") == CENTINELA
r = s.directo(4)
assert r["codigo"] == hi.COD_CONSULTA
lineas, est = s.cierra()
assert lineas[2] == 1, lineas
print(f"retiro que falla (nobody, pin no "
      f"escribible): 0 2014 exit 9 sin aplicacion, "
      f"pin VOID-PIN2 intacto, sin estado, veto "
      f"contado, resumen {lineas}")

# 6) VOID-PIN1 directo: solo B manda, no se
# reescribe (bytes y mtime intactos), A 2001.
s = Sesion(3, obreros=2, cert=CERT_B, clave=CLAVE_B,
           pin=pin1_b)
ruta_pin = os.path.join(s.cli, "tls-pin-doble.txt")
mtime = os.stat(ruta_pin).st_mtime_ns
codigo, salida, _ = s.cliente(2)
assert codigo == 0, (codigo, salida)
assert s.pin_cli() == pin1_b
assert os.stat(ruta_pin).st_mtime_ns == mtime
s.pon_srv(CERT_A, CLAVE_A)
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 2001], salida
assert s.pin_cli() == pin1_b
s.pon_srv(CERT_B, CLAVE_B)
codigo, salida, _ = s.cliente(2)
assert codigo == 0, (codigo, salida)
assert os.stat(ruta_pin).st_mtime_ns == mtime
lineas, est = s.cierra()
print(f"VOID-PIN1 directo: B consulta sin reescribir "
      f"(mtime intacto), A 0 2001, B consulta, "
      f"resumen {lineas}")

# 7) ARM simulado: propone A sin retirar,
# ejecuta B retirando, consulta B, A 2001.
s = Sesion(4, obreros=2, cert=CERT_A, clave=CLAVE_A,
           arm=True)
codigo, salida, _ = s.cliente(1)
assert codigo == 7, (codigo, salida)
assert s.pin_cli() == doble_ab
reto = s.lee_cli("propuesta.bin")
s.pon_srv(CERT_B, CLAVE_B)
s.pon_cli("aprueba.bin",
          reto + hi._firma_bloque(reto, n, d))
codigo, salida, _ = s.cliente(1)
assert codigo == 0, (codigo, salida)
assert s.pin_cli() == pin1_b
assert s.lee_cli("recibo.bin") == \
    hi.recibo_de(mano, reto)
codigo, salida, _ = s.cliente(2)
assert codigo == 0, (codigo, salida)
assert s.pin_cli() == pin1_b
s.pon_srv(CERT_A, CLAVE_A)
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 2001], salida
assert s.pin_cli() == pin1_b
lineas, est = s.cierra()
print(f"ARM simulado retiro: propone A sin retirar, "
      f"ejecuta B y queda VOID-PIN1, consulta B, "
      f"A 0 2001, resumen {lineas}")

# 8) Rechazos de compilacion sin llaves.
def sin_llave(fuera, base):
    nodos_m = [x for x in base.nodes
               if x[0] != O[fuera]]
    return voidc.encode(voidc.con_huella(nodos_m))


def con_prohibicion(prohibicion, texto_base):
    nodos_m = voidc.de_signos(texto_base)
    return voidc.encode(voidc.con_huella(
        [x for x in nodos_m if x[0] != O["HUELLA"]]
        + [(O[prohibicion], 0, 0)]))


casos_malos = {}
for fuera in ("LLAVE_EXTERNA6", "LLAVE_EXTERNA6B",
              "LLAVE_AZAR", "LLAVE_ARCHIVO_LEER",
              "LLAVE_ARCHIVO_ESCRIBIR",
              "LLAVE_DISCO_LEER"):
    casos_malos[f"cli-sin-{fuera}"] = \
        sin_llave(fuera, prog_cli)
for prohibicion in ("SIN_DISCO", "SIN_RED_ENVIAR",
                    "SIN_AZAR"):
    casos_malos[f"cli-{prohibicion}"] = \
        con_prohibicion(prohibicion, texto_cli)
casos_malos["cli-huella"] = grafo_cli[:-2] + \
    bytes([grafo_cli[-2] ^ 1]) + grafo_cli[-1:]
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    ruta = "/tmp/void-v110-rechazo"
    escribe(ruta, malo)
    r = subprocess.run(
        [os.path.join(EJ, "voidc-auto"), ruta],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == malo, nombre
    r0 = compila_gen0(malo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode)
    r1, final = compila_con(GEN1, malo,
                            f"malo-{nombre}")
    assert r1.returncode == 9 and final == malo, nombre
print(f"rechazos compilacion x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos sin llaves de "
      f"efecto/SIN_DISCO/SIN_RED_ENVIAR/SIN_AZAR/"
      f"huella, exit 9, intacto")

# 9) Bench honesto: consulta proceso entero
# con VOID-PIN2+cert A (no retira), con
# VOID-PIN2+cert B (retira: reescritura con
# fsync y relectura incluidas) y ya en
# VOID-PIN1+cert B (sin reescribir).
tiempos = {"A": [], "retira": [], "pin1": []}
s = Sesion(9, obreros=2, cert=CERT_A, clave=CLAVE_A)
for _ in range(3):
    s.pon_cli("tls-pin-doble.txt", doble_ab)
    codigo, salida, ms = s.cliente(2)
    assert codigo == 0 and s.pin_cli() == doble_ab
    tiempos["A"].append(ms)
s.pon_srv(CERT_B, CLAVE_B)
for _ in range(3):
    s.pon_cli("tls-pin-doble.txt", doble_ab)
    codigo, salida, ms = s.cliente(2)
    assert codigo == 0 and s.pin_cli() == pin1_b
    tiempos["retira"].append(ms)
for _ in range(3):
    codigo, salida, ms = s.cliente(2)
    assert codigo == 0 and s.pin_cli() == pin1_b
    tiempos["pin1"].append(ms)
s.cierra()
med = {k: statistics.median(v)
       for k, v in tiempos.items()}
print(f"bench consulta cliente retira6 proceso "
      f"entero: VOID-PIN2+cert A sin retirar "
      f"mediana {med['A']:.0f} ms, VOID-PIN2+cert "
      f"B retirando (reescritura+fsync+relectura) "
      f"mediana {med['retira']:.0f} ms, ya "
      f"VOID-PIN1+cert B mediana {med['pin1']:.0f} "
      f"ms (retira/pin1 "
      f"{med['retira'] / med['pin1']:.2f}x; manda el "
      f"handshake, sin ventaja afirmada, generar "
      f"cert B costo {ms_genera_b:.0f} ms una vez)")

TD.cleanup()
r = subprocess.run(
    [sys.executable, os.path.join(
        ECO, "verifica_v109.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v109 completa verde "
      "(encadena v108..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v110 OK")
