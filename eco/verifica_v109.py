#!/usr/bin/env python3
# void v109: recarga certificado en caliente
# IPv6, sin op nuevo. eco/idp-tls-caliente6 es
# el caliente v109 sobre RED6 ::1 (llave red6,
# V6ONLY): relee y valida cert+clave TLS de
# config VOID-IDP-TLS-CALIENTE6-PAR1 en signos
# antes de cada handshake, en la replica de
# cada obrero; rotar A->B sin reiniciar el
# proceso ni recompilar, cert/clave malo a
# mitad de corrida veta solo esa conexion y
# el pool sigue. eco/iam-idp-tls-caliente6 es
# el cliente doble pin destino ::1:18456
# id 109 clavado en la llave EXTERNA6 en dos
# nodos con revocacion fail-closed. Verifica
# catalogo/cuenta, viejos intactos, secretos
# fuera, punto fijo x86/ARM, cadena signos y
# ARM gen0/gen1, flujo cert A, recarga en
# caliente a B en el MISMO proceso, cert
# basura y clave que no calza a mitad de
# corrida con recuperacion, orden invertido,
# tercero, cruzado, pin malo y revocacion sin
# consumir, IPv4 rechazado en el puerto ::1,
# arranque malo sin escuchar, paralelo, ARM
# simulado con recarga, rechazos sin llaves,
# bench y regresion v109 (encadena v107..).
# Honesto: recarga por conexion, ventana
# doble pin, reemplazo no atomico puede vetar
# en el interin, solo ::1, ARM simulador.
# Sin emojis.
import ast, hashlib, os, socket, ssl, statistics
import struct, subprocess, sys, tempfile
import threading, time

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
assert por_nombre["eco/idp-tls-caliente6"][
    "capacidades"] == \
    "azar,red6,hilos,tiempo,archivo.leer," \
    "archivo.escribir,disco.leer,humano.aprueba," \
    "memoria-indexada"
assert por_nombre["eco/iam-idp-tls-caliente6"][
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
prog_srv = hi.construye_servidor(caliente=True,
                                 ipv6=True)
texto_srv = open(os.path.join(
    ECO, "idp-tls-caliente6.signos"), encoding="utf-8").read()
assert texto_srv == prog_srv.signos() + "\n"
prog_cli = hi.construye_cliente(caliente=True,
                                ipv6=True)
texto_cli = open(os.path.join(
    ECO, "iam-idp-tls-caliente6.signos"),
    encoding="utf-8").read()
assert texto_cli == prog_cli.signos() + "\n"
nodos_srv = voidc.de_signos(texto_srv)
nodos_cli = voidc.de_signos(texto_cli)
voidc.check_general(nodos_srv)
voidc.check_general(nodos_cli)
grafo_srv = voidc.encode(nodos_srv)
grafo_cli = voidc.encode(nodos_cli)
print(f"eco/idp-tls-caliente6: {len(nodos_srv)} nodos, "
      f"{len(texto_srv.encode())} B signos, grafo "
      f"{len(grafo_srv)} B")
print(f"eco/iam-idp-tls-caliente6: {len(nodos_cli)} nodos, "
      f"{len(texto_cli.encode())} B signos, grafo "
      f"{len(grafo_cli)} B")
# Los IdP viejos y el doble pin v105 intactos.
for nombre, prog in (
        ("idp-tls-par", hi.construye_servidor(par=True)),
        ("idp-tls-par6",
         hi.construye_servidor(ipv6=True)),
        ("iam-idp-tls", hi.construye_cliente(tls=True)),
        ("iam-idp-tls6",
         hi.construye_cliente(ipv6=True)),
        ("tls-cliente-doble", ht.construye_doble()),
        ("tls-servidor-doble",
         ht.construye_servidor_doble()),
        ("idp-tls-rota",
         hi.construye_servidor(rota=True)),
        ("iam-idp-tls-doble",
         hi.construye_cliente(doble=True)),
        ("idp-tls-rota6",
         hi.construye_servidor(rota=True,
                               ipv6=True)),
        ("iam-idp-tls-doble6",
         hi.construye_cliente(doble=True,
                              ipv6=True)),
        ("idp-tls-caliente",
         hi.construye_servidor(caliente=True)),
        ("iam-idp-tls-caliente",
         hi.construye_cliente(caliente=True))):
    assert prog.signos() + "\n" == open(os.path.join(
        ECO, nombre + ".signos"),
        encoding="utf-8").read(), nombre
print("viejos intactos: idp-tls-par/par6, "
      "iam-idp-tls/tls6, tls-*-doble, "
      "idp-tls-rota/iam-idp-tls-doble, "
      "rota6/doble6 y caliente nodo a nodo")

# Cert B de rotacion y cert C tercero en temp.
TD = tempfile.TemporaryDirectory()


def genera_cert(nombre):
    cert = os.path.join(TD.name, nombre + ".pem")
    clave = os.path.join(TD.name, nombre + "-clave.pem")
    t0 = time.perf_counter()
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", clave, "-out", cert, "-days",
         "3650", "-nodes", "-subj",
         "/CN=void-idp-caliente6", "-addext",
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
assert len(doble_ab) == 1166
print(f"cert A {len(cert_a)} B pin {pin_a.hex()[:16]}.. "
      f"cert B {len(cert_b)} B pin {pin_b.hex()[:16]}.. "
      f"cert C {len(cert_c)} B pin {pin_c.hex()[:16]}.. "
      f"generar B con OpenSSL {ms_genera_b:.0f} ms")
catalogo_txt = open(os.path.join(
    ECO, "catalogo.eco"), encoding="utf-8").read()
for datos in (texto_srv, texto_cli, catalogo_txt):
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
      "caliente6 y catalogo")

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
with open("/tmp/sim_arm64_v109.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v109",
                "/tmp/sim_arm64_v109.c"], check=True)
SIM = "/tmp/sim_arm64_v109"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(g):
    return subprocess.run([SIM, VOIDC_ARM], input=g,
                          capture_output=True,
                          timeout=300)


def compila_con(compilador, g, nombre):
    ruta = f"/tmp/void-v109-{nombre}.grafo"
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
        f"/tmp/void-v109-fijo{gen}")
    assert elf == auto, gen
print(f"punto fijo x86: voidc-auto {len(auto)} B "
      f"sha256 {hashlib.sha256(auto).hexdigest()} "
      f"gen2 y gen3 byte a byte")

SERVIDOR = os.path.join(ECO, "idp-tls-caliente6")
CLIENTE = os.path.join(ECO, "iam-idp-tls-caliente6")
elfs_x86 = {}
for nombre, texto, destino in (
        ("idp-tls-caliente6", texto_srv, SERVIDOR),
        ("iam-idp-tls-caliente6", texto_cli, CLIENTE)):
    cadena = f"/tmp/void-v109-{nombre}-cadena"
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
hash_cli = hashlib.sha256(
    elfs_x86["iam-idp-tls-caliente6"]).hexdigest()

datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v109-gen1-arm64"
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
GEN2 = "/tmp/void-v109-gen2-arm64"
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
    ECO, "iam-idp-tls-caliente6-arm64")
for nombre, grafo, destino in (
        ("idp-tls-caliente6", grafo_srv, SERVIDOR_ARM),
        ("iam-idp-tls-caliente6", grafo_cli, CLIENTE_ARM)):
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None
    r0 = compila_gen0(grafo)
    assert r0.returncode == 0 and r0.stdout == oraculo
    r1, elf_arm = compila_con(GEN1, grafo, nombre)
    assert r1.returncode == 0 and r1.stdout == b""
    assert elf_arm == oraculo
    assert struct.unpack_from("<H", elf_arm, 18)[0] == 183
    for dest in (destino, os.path.join(
            TERMUX, nombre + "-arm64")):
        with open(dest, "wb") as f:
            f.write(elf_arm)
        os.chmod(dest, 0o755)
    print(f"eco/{nombre}-arm64: ELF {len(elf_arm)} B, "
          f"sha256 {hashlib.sha256(elf_arm).hexdigest()}, "
          f"gen0 == gen1 == oraculo byte a byte, copia "
          f"prueba-termux identica "
          f"({len(elf_arm) / len(elfs_x86[nombre]):.2f}x x86)")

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
    # Servidor caliente6 en cwd propio con
    # cert/clave de config, cliente caliente6
    # en otro con el VOID-PIN2, aprobador en
    # otro. Puerto clavado 18456 en ::1.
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
        # Reemplaza cert/clave TLS en caliente:
        # el proceso servidor sigue vivo.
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

    def estado_srv(self):
        datos = open(os.path.join(
            self.srv, "idp-estado.bin"), "rb").read()
        return hi.valida_estado(datos)

    def cliente(self, modo):
        escribe(os.path.join(self.cli, "iam.cfg"),
                f"VOID-IAM-IDP-TLS-DOBLE6-1\n{modo}\n"
                f"usuarios.csv\npropuesta.bin\n"
                f"aprueba.bin\nrevoca.bin\nrecibo.bin\n"
                f"estado.bin\n".encode())
        cmd = ([SIM, CLIENTE_ARM, "iam.cfg"] if self.arm
               else [CLIENTE, "iam.cfg"])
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


def flujo(s, etiqueta):
    codigo, salida, _ = s.cliente(1)
    assert codigo == 7, (etiqueta, codigo, salida)
    reto = s.lee_cli("propuesta.bin")
    assert hf.propuesta2_iam_valida(reto)
    s.firma()
    codigo, salida, _ = s.cliente(1)
    assert codigo == 0, (etiqueta, codigo, salida)
    recibo = s.lee_cli("recibo.bin")
    assert recibo == hi.recibo_de(mano, reto)
    codigo, salida, _ = s.cliente(1)
    assert codigo == 7, (etiqueta, codigo, salida)
    assert s.lee_cli("recibo.bin") == recibo
    codigo, salida, _ = s.cliente(2)
    assert codigo == 0, (etiqueta, codigo, salida)
    foto = s.lee_cli("estado.bin")
    assert hi.valida_foto(foto)["secuencia"] == 2
    lineas, est = s.cierra()
    assert lineas[1:5] == [7, 2, 2, 9], lineas
    assert est["pendiente_estado"] == 3
    assert est["secuencia"] == 2
    print(f"flujo {etiqueta}: propone/ejecuta/replay/"
          f"consulta exactos, recibo {len(recibo)} B, "
          f"resumen {lineas}")
    return recibo


# 1) Recarga en caliente: UN solo proceso.
# Propone con cert A, se reemplazan los
# archivos por B sin reiniciar y ejecuta con
# B; cert basura y clave que no calza a mitad
# de corrida vetan solo esa conexion y el
# pool sigue; al restaurar B, replay y
# consulta exactos. Mismo ELF y doble pin.
assert hashlib.sha256(open(
    CLIENTE, "rb").read()).hexdigest() == hash_cli
s = Sesion(6, obreros=4, cert=CERT_A, clave=CLAVE_A)
codigo, salida, _ = s.cliente(1)
assert codigo == 7, (codigo, salida)
reto = s.lee_cli("propuesta.bin")
assert hf.propuesta2_iam_valida(reto)
s.pon_srv(CERT_B, CLAVE_B)
s.firma()
codigo, salida, _ = s.cliente(1)
assert codigo == 0, (codigo, salida)
recibo = s.lee_cli("recibo.bin")
assert recibo == hi.recibo_de(mano, reto)
s.pon_srv(b"no es un pem\n", CLAVE_B)
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida[0] == 0, (codigo, salida)
assert s.lee_cli("recibo.bin") == recibo
s.pon_srv(CERT_B, CLAVE_A)
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida[0] == 0, (codigo, salida)
assert s.lee_cli("recibo.bin") == recibo
s.pon_srv(CERT_B, CLAVE_B)
codigo, salida, _ = s.cliente(1)
assert codigo == 7, (codigo, salida)
assert s.lee_cli("recibo.bin") == recibo
codigo, salida, _ = s.cliente(2)
assert codigo == 0, (codigo, salida)
foto = s.lee_cli("estado.bin")
assert hi.valida_foto(foto)["secuencia"] == 2
lineas, est = s.cierra()
assert lineas[1:5] == [7, 4, 2, 9], lineas
assert est["pendiente_estado"] == 3
assert est["secuencia"] == 2
print(f"recarga en caliente mismo proceso: propone "
      f"cert A, ejecuta cert B sin reiniciar, cert "
      f"basura y clave ajena vetaron solo su "
      f"conexion, restaura B y replay/consulta "
      f"exactos, recibo {len(recibo)} B, "
      f"resumen {lineas}")

# 3) Orden de pares invertido contra cert B.
s = Sesion(1, obreros=2, cert=CERT_B, clave=CLAVE_B,
           pin=ht.pin_doble_archivo(pin_b, n_b,
                                    pin_a, n_a))
codigo, salida, _ = s.cliente(2)
assert codigo == 0, (codigo, salida)
lineas, est = s.cierra()
print(f"orden invertido B+A contra cert B: consulta "
      f"exacta, resumen {lineas}")

# 4) Tercer cert C: 2001 sin aplicacion, recibo
# intacto, cuenta veto y el servidor sigue.
s = Sesion(2, obreros=2, cert=CERT_C, clave=CLAVE_C)
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 2001], salida
assert s.lee_cli("recibo.bin") == CENTINELA
r = s.directo(4)
assert r["codigo"] == hi.COD_CONSULTA
lineas, est = s.cierra()
assert lineas[2] == 1, lineas
print(f"tercer cert C: cliente 0 2001 exit 9, recibo "
      f"intacto, veto contado, resumen {lineas}")

# 5) Par cruzado (pin A/modulo B, pin B/modulo A)
# contra cert A: 2001 igual que un tercero.
s = Sesion(1, obreros=2, cert=CERT_A, clave=CLAVE_A,
           pin=ht.pin_doble_archivo(pin_a, n_b,
                                    pin_b, n_a))
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 2001], salida
assert s.lee_cli("recibo.bin") == CENTINELA
lineas, est = s.cierra()
print(f"par cruzado contra cert A: 0 2001 exit 9, "
      f"resumen {lineas}")

# 6) Pin malo/ausente/duplicado y revocacion:
# 2012/1002/1003 sin consumir conexion; el bueno
# despues acepta en la misma sesion.
s = Sesion(2, obreros=2, cert=CERT_B, clave=CLAVE_B)
for nombre, pin_malo in (
        ("duplicado",
         ht.pin_doble_archivo(pin_a, n_a, pin_a, n_a)),
        ("corto", doble_ab[:-1]),
        ("magia", b"VOID-PIN9\n" + doble_ab[10:]),
        ("mayusculas", doble_ab[:10] +
         doble_ab[10:74].upper() + doble_ab[74:]),
        ("ausente", None)):
    s.pon_cli("tls-pin-doble.txt", pin_malo)
    codigo, salida, _ = s.cliente(2)
    assert codigo == 9 and salida == [0, 2012], \
        (nombre, codigo, salida)
s.pon_cli("tls-pin-doble.txt", doble_ab)
s.pon_cli("void-externa.revoca", b"109\n")
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 1002], salida
s.pon_cli("void-externa.revoca", None)
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 1003], salida
s.pon_cli("void-externa.revoca", b"")
codigo, salida, _ = s.cliente(2)
assert codigo == 0, (codigo, salida)
# V6ONLY: IPv4 en el mismo puerto no entra y
# no consume la conexion ::1 siguiente.
try:
    socket.create_connection(("127.0.0.1", PUERTO),
                             timeout=5)
    raise AssertionError("IPv4 aceptado en ::1")
except OSError:
    pass
r = s.directo(4)
assert r["codigo"] == hi.COD_CONSULTA
lineas, est = s.cierra()
assert lineas[2] == 0, lineas
print(f"pin duplicado/corto/magia/mayusculas/ausente "
      f"2012 y revocacion id 109 1002/1003 no "
      f"consumieron conexion; IPv4 rechazado en "
      f"::1:{PUERTO}; el bueno acepto, "
      f"resumen {lineas}")

# 7) Cert/clave malos al arrancar: sin escuchar.
for nombre, cert, clave, esperado in (
        ("cert ausente", None, CLAVE_B, 2013),
        ("cert basura", b"no es un pem\n", CLAVE_B,
         2013),
        ("clave de otro cert", CERT_B, CLAVE_A, 2011),
        ("clave ausente", CERT_B, None, 2011)):
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "usuarios.csv"),
                hc.empaqueta_csv(mano))
        for nom, origen in (("tls-cert.pem", cert),
                            ("tls-clave.pem", clave)):
            if origen is None:
                continue
            datos = (origen if isinstance(origen, bytes)
                     else open(origen, "rb").read())
            ruta = os.path.join(td, nom)
            escribe(ruta, datos)
            os.chmod(ruta, 0o600)
        ruta_clave = os.path.join(td, "clave-idp.txt")
        escribe(ruta_clave, clave_idp_txt)
        os.chmod(ruta_clave, 0o600)
        escribe(os.path.join(td, "idp.cfg"),
                f"VOID-IDP-TLS-CALIENTE6-PAR1\n1\n2\n"
                f"{PUERTO}\nusuarios.csv\n"
                f"clave-idp.txt\nidp-estado.bin\n"
                f"tls-clave.pem\ntls-cert.pem\n".encode())
        r = subprocess.run([SERVIDOR, "idp.cfg"],
                           capture_output=True,
                           text=True, cwd=td, timeout=120)
        assert r.returncode == 9, (nombre,
                                   r.returncode,
                                   r.stdout)
        assert [int(x) for x in r.stdout.split()] == \
            [0, esperado], (nombre, r.stdout)
print("cert ausente/basura 0 2013 y clave que no "
      "calza/ausente 0 2011: exit 9 sin escuchar")

# 8) Consulta x4 en paralelo contra cert B.
def en_paralelo(funciones):
    resultados = [None] * len(funciones)
    errores = []

    def corre(i, f):
        try:
            resultados[i] = f()
        except Exception as ex:
            errores.append((i, ex))
    hilos = [threading.Thread(target=corre,
                              args=(i, f))
             for i, f in enumerate(funciones)]
    t0 = time.perf_counter()
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    ms = (time.perf_counter() - t0) * 1000
    assert not errores, errores
    return resultados, ms


s = Sesion(4, obreros=4, cert=CERT_B, clave=CLAVE_B)
res, ms = en_paralelo(
    [lambda: s.directo(4) for _ in range(4)])
assert all(r["codigo"] == hi.COD_CONSULTA
           for r in res), res
assert len({r["payload"] for r in res}) == 1
lineas, est = s.cierra()
assert lineas[5] >= 2, lineas
print(f"consulta x4 paralelo cert B: foto identica, "
      f"maximo simultaneo {lineas[5]}, {ms:.0f} ms")

# 9) ARM simulado: flujo cert B cliente doble ARM
# y pin duplicado fail-closed sin conectar.
s = Sesion(3, obreros=2, cert=CERT_A, clave=CLAVE_A,
           arm=True)
codigo, salida, _ = s.cliente(1)
assert codigo == 7, (codigo, salida)
reto = s.lee_cli("propuesta.bin")
s.pon_srv(CERT_B, CLAVE_B)
aprobacion = reto + hi._firma_bloque(reto, n, d)
s.pon_cli("aprueba.bin", aprobacion)
codigo, salida, _ = s.cliente(1)
assert codigo == 0, (codigo, salida)
assert s.lee_cli("recibo.bin") == \
    hi.recibo_de(mano, reto)
codigo, salida, _ = s.cliente(2)
assert codigo == 0, (codigo, salida)
lineas, est = s.cierra()
assert lineas[1:5] == [7, 1, 2, 9], lineas
print(f"ARM simulado recarga en caliente A->B "
      f"mismo proceso, resumen {lineas}")
s = Sesion(1, obreros=2, cert=CERT_B, clave=CLAVE_B,
           pin=ht.pin_doble_archivo(pin_a, n_a,
                                    pin_a, n_a),
           arm=True)
codigo, salida, _ = s.cliente(2)
assert codigo == 9 and salida == [0, 2012], salida
r = s.directo(4, timeout=900)
assert r["codigo"] == hi.COD_CONSULTA
lineas, est = s.cierra()
print(f"ARM simulado pin duplicado 0 2012 sin "
      f"consumir conexion, resumen {lineas}")

# 10) Rechazos de compilacion sin llaves.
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
for fuera in ("LLAVE_RED6", "LLAVE_HILO",
              "LLAVE_AZAR", "LLAVE_ARCHIVO_LEER",
              "LLAVE_ARCHIVO_ESCRIBIR",
              "LLAVE_DISCO_LEER", "LLAVE_TIEMPO"):
    casos_malos[f"srv-sin-{fuera}"] = \
        sin_llave(fuera, prog_srv)
for prohibicion in ("SIN_DISCO", "SIN_RED_ENVIAR",
                    "SIN_AZAR"):
    casos_malos[f"srv-{prohibicion}"] = \
        con_prohibicion(prohibicion, texto_srv)
casos_malos["srv-huella"] = grafo_srv[:-2] + \
    bytes([grafo_srv[-2] ^ 1]) + grafo_srv[-1:]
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
    ruta = "/tmp/void-v109-rechazo"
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

# 11) Bench honesto: consulta cliente caliente6
# cert A contra B recargado en el mismo
# proceso, mismo ELF y mismo doble pin. La
# recarga por conexion va incluida.
tiempos = {}
s = Sesion(6, obreros=2, cert=CERT_A, clave=CLAVE_A)
for etiqueta in ("A", "B"):
    if etiqueta == "B":
        s.pon_srv(CERT_B, CLAVE_B)
    tiempos[etiqueta] = []
    for _ in range(3):
        codigo, salida, ms = s.cliente(2)
        assert codigo == 0, (etiqueta, codigo, salida)
        tiempos[etiqueta].append(ms)
s.cierra()
med_a = statistics.median(tiempos["A"])
med_b = statistics.median(tiempos["B"])
print(f"bench consulta cliente caliente6 proceso "
      f"entero con recarga por conexion: cert A "
      f"mediana {med_a:.0f} ms, cert B en caliente "
      f"mediana {med_b:.0f} ms "
      f"({med_a / med_b:.2f}x; sin ventaja afirmada, "
      f"generar cert B costo {ms_genera_b:.0f} ms "
      f"una vez, reiniciar y recompilar cero)")

TD.cleanup()
r = subprocess.run(
    [sys.executable, os.path.join(
        ECO, "verifica_v108.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v108 completa verde "
      "(encadena v107..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v109 OK")
