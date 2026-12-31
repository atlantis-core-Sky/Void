#!/usr/bin/env python3
# Verifica void v88 DNS AAAA con llave sobre
# EXTERNA, sin op nuevo: eco/dns-aaaa (nombre
# example.com qtype AAAA y resolver
# 127.0.0.1:18053 clavados, llave externa id
# 88 separada de la de A id 87, TXID fresco de
# AZAR, sin disco propio) resuelve AAAA sobre
# TCP con prefijo de 2 B contra un servidor DNS
# local en Python. Los signos de v87 quedan
# byte a byte intactos. Validacion en signos:
# TXID exacto, QR=1, rcode=0, qdcount=1, eco de
# pregunta byte a byte, ancount>=1, parseo con
# compresion segura (puntero solo a destino
# menor que su offset y dentro del mensaje, sin
# bucles, tambien puntero encadenado y nombre
# sin comprimir) y solo AAAA/IN cuenta; un
# AAAA/IN con rdlen != 16 sale 3003, no se
# salta. Salida exito 1 <n> <hi> <lo>... con
# hi/lo u64 big-endian, IPv6 exacta
# (hi<<64)|lo reconstruida con ipaddress.
# Exito x86 por signos+voidc-auto de ejemplos/,
# exito ARM gen0/gen1 byte a byte contra el
# oraculo hace_voidc_arm.compila_oraculo y
# corrida en el simulador de verifica_v75,
# copias dns-aaaa-arm64 identicas en eco/ y
# prueba-termux/. TXID distinto entre corridas
# capturando la consulta qtype 28; TXID malo y
# QR=0 salen 3001, pregunta alterada 3002,
# puntero en bucle o fuera, respuesta truncada
# y rdlen 15/17 salen 3003, solo A o solo CNAME
# 3004, NXDOMAIN 3005, revocacion id 88 sale
# 0 1002 sin conectar, revocar solo id 87 no
# bloquea id 88 y sin lista 0 1003. Sin llave
# externa/azar, sin llaves, con SIN_AZAR, con
# SIN_DISCO y huella alterada no compila exit 9
# en x86 voidc-auto ni en ARM gen0/gen1, y el
# oraculo tambien rechaza. Punto fijo x86 y ARM
# gen1 == gen2 == gen3. Bench honesto mediana
# contra Python socket DNS TCP al mismo
# servidor. Regresion verifica_v87 completa
# (encadena v86..). Sin emojis.
import ast, hashlib, ipaddress, os, socket
import statistics
import struct, subprocess, sys, tempfile
import threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_dns
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

signos_dns = open(os.path.join(ECO, "dns-aaaa.signos"),
                  encoding="utf-8").read()
assert signos_dns == hace_dns.construye_aaaa().signos() + "\n"
# v87 intacto: sus signos no cambiaron con v88.
assert open(os.path.join(ECO, "dns-cliente.signos"),
            encoding="utf-8").read() == \
    hace_dns.construye().signos() + "\n"
nodos_dns = voidc.de_signos(signos_dns)
voidc.check_general(nodos_dns)
ops_dns = {op for op, a, b in nodos_dns}
assert O["AZAR"] in ops_dns and O["LLAVE_AZAR"] in ops_dns
assert O["EXTERNA"] in ops_dns
assert O["LLAVE_EXTERNA"] in ops_dns
for prohibido in ("READFILE", "WRITEFILE",
                  "LLAVE_DISCO_LEER",
                  "LLAVE_DISCO_ESCRIBIR", "ARCHIVO",
                  "RED", "LLAVE_RED"):
    assert O[prohibido] not in ops_dns, prohibido
llaves_ext = [(a, b) for op, a, b in nodos_dns
              if op == O["LLAVE_EXTERNA"]]
assert len(llaves_ext) == 1
a_llave, b_llave = llaves_ext[0]
assert a_llave == (127 | (1 << 24)
                   | (hace_dns.PUERTO_CATALOGO << 32))
assert b_llave == (hace_dns.CADUCIDAD
                   | (hace_dns.ID_LLAVE_AAAA << 32))
grafo_dns = voidc.encode(nodos_dns)
print(f"eco/dns-aaaa: {len(nodos_dns)} nodos, "
      f"{len(signos_dns.encode())} B signos, grafo "
      f"{len(grafo_dns)} B, llaves azar + externa "
      f"id {hace_dns.ID_LLAVE_AAAA} a 127.0.0.1:"
      f"{hace_dns.PUERTO_CATALOGO}, sin disco")

# Simulador AArch64 de verifica_v75, mismo que
# v81/v83/v85/v86: syscalls reales del host.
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
with open("/tmp/sim_arm64_v88.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v88",
                "/tmp/sim_arm64_v88.c"], check=True)
SIM = "/tmp/sim_arm64_v88"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v88-{nombre}.grafo"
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


# Punto fijo x86 y ELF x86 por signos+voidc-auto
# de ejemplos/, el camino sin Python.
signos_voidc = open(os.path.join(EJ, "voidc.signos"),
                    encoding="utf-8").read()
elf_fijo = compila_auto(signos_voidc, "/tmp/void-v88-fijo")
assert elf_fijo == open(os.path.join(EJ, "voidc-auto"),
                        "rb").read()
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B se recompila byte a byte")
ruta_x86 = "/tmp/void-v88-dns-x86"
with open(ruta_x86, "w", encoding="utf-8") as f:
    f.write(signos_dns)
r = subprocess.run([os.path.join(EJ, "signos"), ruta_x86],
                   capture_output=True, text=True,
                   timeout=300)
assert r.returncode == 0, (r.returncode, r.stdout)
assert open(ruta_x86, "rb").read() == grafo_dns
r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                    ruta_x86], capture_output=True,
                   text=True, timeout=300)
assert r.returncode == 0, (r.returncode, r.stdout)
elf_x86 = open(ruta_x86, "rb").read()
os.chmod(ruta_x86, 0o755)
assert elf_x86 == compila_auto(signos_dns,
                               "/tmp/void-v88-dns-auto")
assert struct.unpack_from("<H", elf_x86, 18)[0] == 62
with open(os.path.join(ECO, "dns-aaaa"), "wb") as f:
    f.write(elf_x86)
os.chmod(os.path.join(ECO, "dns-aaaa"), 0o755)
print(f"eco/dns-aaaa x86: ELF {len(elf_x86)} B, "
      f"sha256 {hashlib.sha256(elf_x86).hexdigest()}, "
      f"signos+voidc-auto de ejemplos/")

# Punto fijo ARM: gen0 -> gen1 -> gen2 -> gen3.
datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
print(f"gen0 eco/voidc-arm64: {len(datos0)} B, sha256 "
      f"{hashlib.sha256(datos0).hexdigest()}, copia "
      f"prueba-termux identica")
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v88-gen1-arm64"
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
GEN2 = "/tmp/void-v88-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: {len(gen1)} B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()}, "
      f"copias eco/voidc-arm y prueba-termux")


def compila_arm(grafo, nombre):
    # Oraculo, gen0 y gen1 byte a byte entre si.
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 0 and r0.stdout == oraculo, \
        (nombre, r0.returncode, r0.stderr)
    r1, elf1 = compila_con(GEN1, grafo, nombre)
    assert r1.returncode == 0 and r1.stdout == b"", \
        (nombre, r1.returncode, r1.stderr)
    assert elf1 == oraculo, nombre
    assert oraculo[:4] == b"\x7fELF" and oraculo[4] == 2
    assert struct.unpack_from("<H", oraculo, 18)[0] == 183
    return oraculo


elf_arm = compila_arm(grafo_dns, "dns-aaaa-arm64")
for destino in (os.path.join(ECO, "dns-aaaa-arm64"),
                os.path.join(TERMUX, "dns-aaaa-arm64")):
    with open(destino, "wb") as f:
        f.write(elf_arm)
    os.chmod(destino, 0o755)
assert open(os.path.join(ECO, "dns-aaaa-arm64"),
            "rb").read() == elf_arm
assert open(os.path.join(TERMUX, "dns-aaaa-arm64"),
            "rb").read() == elf_arm
print(f"eco/dns-aaaa-arm64: ELF {len(elf_arm)} B "
      f"e_machine=183, sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, gen0 == "
      f"gen1 == oraculo byte a byte, copia "
      f"prueba-termux identica")
print(f"comparacion ELF mismo grafo: ARM "
      f"{len(elf_arm)} B contra x86 {len(elf_x86)} B "
      f"({len(elf_arm) / len(elf_x86):.2f}x)")


# Servidor DNS TCP local: responde AAAA con
# nombre comprimido y modos de rechazo.
# v196 rebinding: fixtures globales reales
# (antes db8/::1/fe80 contaban como exito).
IP6 = tuple(ipaddress.IPv6Address(x) for x in (
    "2606:2800:220:1:248:1893:25c8:1946",
    "2001:4860:4860::8888",
    "2606:4700:4700::1111"))


def salida_de(direcciones):
    salida = ["1", str(len(direcciones))]
    for ip in direcciones:
        salida += [str(int(ip) >> 64),
                   str(int(ip) & ((1 << 64) - 1))]
    return salida


def direcciones_de(salida):
    # Reconstruye la IPv6 exacta desde hi/lo.
    assert salida[0] == "1"
    n = int(salida[1])
    assert len(salida) == 2 + 2 * n, salida
    return [ipaddress.IPv6Address(
        (int(salida[2 + 2 * i]) << 64)
        | int(salida[3 + 2 * i])) for i in range(n)]


SALIDA_OK = salida_de(IP6[:2])
assert direcciones_de(SALIDA_OK) == list(IP6[:2])
SALIDA_MIXTA = salida_de((IP6[0], IP6[2], IP6[1]))


def rr(nombre, tipo, clase, rdata):
    return (nombre
            + struct.pack(">HHIH", tipo, clase, 60,
                          len(rdata)) + rdata)


def respuesta_dns(consulta, modo):
    txid = consulta[:2]
    pregunta = consulta[12:]
    flags = 0x8180
    registros = [rr(b"\xc0\x0c", 28, 1, ip.packed)
                 for ip in IP6[:2]]
    if modo == "mixto":
        # CNAME, A, AAAA clase CH y TXT se saltan;
        # cuentan AAAA comprimido, AAAA con nombre
        # sin comprimir y AAAA con puntero encadenado
        # al nombre del primer AAAA que cuenta.
        registros = [
            rr(b"\xc0\x0c", 5, 1, b"\x05alias\xc0\x0c"),
            rr(b"\xc0\x0c", 1, 1, b"\x01\x02\x03\x04"),
            rr(b"\xc0\x0c", 28, 3,
               ipaddress.IPv6Address("dead::beef").packed),
            rr(b"\xc0\x0c", 28, 1, IP6[0].packed),
            rr(b"\xc0\x0c", 16, 1, b"\x04void"),
            rr(hace_dns.NOMBRE, 28, 1, IP6[2].packed),
        ]
        offset_primero = 29 + sum(
            len(r) for r in registros[:3])
        registros.append(rr(
            struct.pack(">H", 0xC000 | offset_primero),
            28, 1, IP6[1].packed))
    elif modo == "txid":
        txid = bytes([txid[0] ^ 1, txid[1]])
    elif modo == "qr":
        flags = 0x0100
    elif modo == "pregunta":
        pregunta = pregunta[:3] + b"X" + pregunta[4:]
    elif modo == "bucle":
        # Puntero a su propio offset (29): destino
        # no menor que el offset, bucle clasico.
        registros = [rr(b"\xc0\x1d", 28, 1,
                        IP6[0].packed)]
    elif modo == "fuera":
        registros = [rr(b"\xc0\xff", 28, 1,
                        IP6[0].packed)]
    elif modo == "rdlen15":
        registros = [rr(b"\xc0\x0c", 28, 1,
                        IP6[0].packed[:15])]
    elif modo == "rdlen17":
        registros = [rr(b"\xc0\x0c", 28, 1,
                        IP6[0].packed + b"\x00")]
    elif modo == "solo-a":
        registros = [rr(b"\xc0\x0c", 1, 1,
                        b"\x01\x02\x03\x04")]
    elif modo == "cname":
        registros = [rr(b"\xc0\x0c", 5, 1,
                        b"\x05alias\xc0\x0c")]
    elif modo == "sin-respuestas":
        registros = []
    elif modo == "nxdomain":
        flags, registros = 0x8183, []
    return (txid
            + struct.pack(">HHHHH", flags, 1,
                          len(registros), 0, 0)
            + pregunta + b"".join(registros))


class ServidorDNS:
    def __init__(self):
        self.modo = "ok"
        self.consultas = []
        self.conexiones = 0
        self.parar = threading.Event()
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET,
                            socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1",
                       hace_dns.PUERTO_CATALOGO))
        self.srv.listen(16)
        self.srv.settimeout(0.2)
        self.hilo = threading.Thread(target=self._sirve,
                                     daemon=True)
        self.hilo.start()
        time.sleep(0.2)

    def _lee_exact(self, conn, n):
        datos = b""
        while len(datos) < n:
            trozo = conn.recv(n - len(datos))
            if not trozo:
                raise EOFError
            datos += trozo
        return datos

    def _sirve(self):
        while not self.parar.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.conexiones += 1
            try:
                conn.settimeout(10)
                largo = int.from_bytes(
                    self._lee_exact(conn, 2), "big")
                consulta = self._lee_exact(conn, largo)
                self.consultas.append(consulta)
                resp = respuesta_dns(consulta, self.modo)
                if self.modo == "truncada":
                    conn.sendall(
                        (len(resp) + 10).to_bytes(2, "big")
                        + resp[:10])
                else:
                    conn.sendall(
                        len(resp).to_bytes(2, "big") + resp)
            except (EOFError, OSError):
                pass
            finally:
                conn.close()

    def cierra(self):
        self.parar.set()
        self.srv.close()
        self.hilo.join(5)


def corre_x86(revoca=b"", timeout=30):
    with tempfile.TemporaryDirectory() as td:
        if revoca is not None:
            with open(os.path.join(
                    td, "void-externa.revoca"), "wb") as f:
                f.write(revoca)
        t0 = time.perf_counter()
        r = subprocess.run(
            [os.path.join(ECO, "dns-aaaa")],
            capture_output=True, text=True, cwd=td,
            timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
    return r.returncode, r.stdout.split(), ms


def corre_arm(elf_ruta, revoca=b"", timeout=120):
    with tempfile.TemporaryDirectory() as td:
        if revoca is not None:
            with open(os.path.join(
                    td, "void-externa.revoca"), "wb") as f:
                f.write(revoca)
        t0 = time.perf_counter()
        r = subprocess.run([SIM, elf_ruta],
                           capture_output=True, text=True,
                           cwd=td, timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
    return r.returncode, r.stdout.split(), ms, r.stderr


servidor = ServidorDNS()
try:
    # Exito x86 tres veces: salida exacta y TXID
    # fresco capturado en la consulta.
    servidor.modo = "ok"
    antes = len(servidor.consultas)
    for corrida in range(3):
        codigo, salida, ms = corre_x86()
        assert codigo == 0 and salida == SALIDA_OK, \
            (codigo, salida)
        print(f"DNS AAAA x86 corrida {corrida}: "
              f"{' '.join(salida)} en {ms:.1f} ms "
              f"proceso entero")
    consultas = servidor.consultas[antes:]
    assert len(consultas) == 3
    txids = []
    for consulta in consultas:
        assert len(consulta) == 29, consulta.hex()
        txids.append(consulta[:2])
        assert consulta[2:4] == b"\x01\x00"   # RD
        assert consulta[4:12] == \
            b"\x00\x01\x00\x00\x00\x00\x00\x00"
        assert consulta[12:] == hace_dns.PREGUNTA_AAAA
    assert len(set(txids)) >= 2, txids
    print(f"TXID fresco entre corridas: "
          f"{[t.hex() for t in txids]}, consulta "
          f"RD qdcount=1 example.com AAAA/IN exacta")

    # Exito ARM en simulador, eco/ y prueba-termux/.
    tiempos_arm = []
    for ruta in (os.path.join(ECO, "dns-aaaa-arm64"),
                 os.path.join(TERMUX,
                              "dns-aaaa-arm64")):
        codigo, salida, ms, err = corre_arm(ruta)
        assert codigo == 0 and salida == SALIDA_OK, \
            (codigo, salida, err)
        tiempos_arm.append(ms)
        print(f"DNS AAAA ARM simulado {os.path.basename(os.path.dirname(ruta))}/"
              f"{os.path.basename(ruta)}: "
              f"{' '.join(salida)} en {ms:.1f} ms de "
              f"simulador")

    # Mixto: solo cuentan AAAA/IN/rdlen 16, en
    # orden, con nombre comprimido, sin comprimir
    # y puntero encadenado; CNAME/A/CH/TXT saltan.
    servidor.modo = "mixto"
    codigo, salida, _ = corre_x86()
    assert codigo == 0 and salida == SALIDA_MIXTA, \
        (codigo, salida)
    assert direcciones_de(salida) == \
        [IP6[0], IP6[2], IP6[1]]
    print("mixto x86 exacto: "
          + ", ".join(str(ip)
                      for ip in direcciones_de(salida))
          + " (CNAME/A/AAAA-CH/TXT saltados, "
          "puntero encadenado y nombre entero)")
    codigo, salida, _, err = corre_arm(
        os.path.join(ECO, "dns-aaaa-arm64"))
    assert codigo == 0 and salida == SALIDA_MIXTA, \
        (codigo, salida, err)
    print("mixto ARM simulado exacto, misma salida")

    # Rechazos de respuesta en x86, codigo exacto.
    for modo, esperado in (
            ("txid", "3001"), ("qr", "3001"),
            ("pregunta", "3002"), ("bucle", "3003"),
            ("fuera", "3003"), ("truncada", "3003"),
            ("rdlen15", "3003"), ("rdlen17", "3003"),
            ("solo-a", "3004"), ("cname", "3004"),
            ("sin-respuestas", "3004"),
            ("nxdomain", "3005")):
        servidor.modo = modo
        codigo, salida, _ = corre_x86()
        assert codigo == 9, (modo, codigo, salida)
        assert salida == ["0", esperado], \
            (modo, salida)
        print(f"respuesta {modo} rechazada: "
              f"0 {esperado}, exit 9")
    # El parseo seguro tambien en ARM.
    servidor.modo = "bucle"
    codigo, salida, _, err = corre_arm(
        os.path.join(ECO, "dns-aaaa-arm64"))
    assert codigo == 9 and salida == ["0", "3003"], \
        (codigo, salida, err)
    print("puntero en bucle en ARM rechazado: 0 3003")
    servidor.modo = "rdlen15"
    codigo, salida, _, err = corre_arm(
        os.path.join(ECO, "dns-aaaa-arm64"))
    assert codigo == 9 and salida == ["0", "3003"], \
        (codigo, salida, err)
    print("rdlen 15 en ARM rechazado: 0 3003")

    # Revocacion y sin lista: fail-closed, el
    # servidor no ve conexion nueva.
    servidor.modo = "ok"
    conexiones = servidor.conexiones
    codigo, salida, _ = corre_x86(revoca=b"88\n")
    assert codigo == 9 and salida == ["0", "1002"], \
        (codigo, salida)
    codigo, salida, _, _ = corre_arm(
        os.path.join(ECO, "dns-aaaa-arm64"),
        revoca=b"88\n")
    assert codigo == 9 and salida == ["0", "1002"], \
        (codigo, salida)
    assert servidor.conexiones == conexiones
    print("revocacion id 88 x86 y ARM: 0 1002, "
          "exit 9, sin conectar")
    # Revocar solo la llave A id 87 no bloquea
    # la llave AAAA id 88: minimo privilegio.
    codigo, salida, _ = corre_x86(revoca=b"87\n")
    assert codigo == 0 and salida == SALIDA_OK, \
        (codigo, salida)
    print("revocar solo id 87 no bloquea id 88: "
          "exito exacto")
    conexiones = servidor.conexiones
    codigo, salida, _ = corre_x86(revoca=None)
    assert codigo == 9 and salida == ["0", "1003"], \
        (codigo, salida)
    codigo, salida, _, _ = corre_arm(
        os.path.join(ECO, "dns-aaaa-arm64"),
        revoca=None)
    assert codigo == 9 and salida == ["0", "1003"], \
        (codigo, salida)
    assert servidor.conexiones == conexiones
    print("sin lista de revocacion x86 y ARM: "
          "0 1003, exit 9, fail-closed sin conectar")

    # Bench honesto al mismo servidor: void x86
    # proceso entero contra Python socket en
    # proceso (sin spawn) con la misma consulta y
    # parseo minimo de las AAAA comprimidas.
    servidor.modo = "ok"
    tiempos_x86 = []
    for _ in range(15):
        codigo, salida, ms = corre_x86()
        assert codigo == 0 and salida == SALIDA_OK
        tiempos_x86.append(ms)
    consulta_py = (b"\x12\x34\x01\x00\x00\x01\x00\x00"
                   b"\x00\x00\x00\x00" + hace_dns.PREGUNTA_AAAA)
    tiempos_py = []
    for _ in range(15):
        t0 = time.perf_counter()
        with socket.create_connection(
                ("127.0.0.1", hace_dns.PUERTO_CATALOGO),
                timeout=10) as conn:
            conn.sendall(len(consulta_py).to_bytes(2, "big")
                         + consulta_py)
            cab = b""
            while len(cab) < 2:
                cab += conn.recv(2 - len(cab))
            largo = int.from_bytes(cab, "big")
            resp = b""
            while len(resp) < largo:
                resp += conn.recv(largo - len(resp))
        assert resp[:2] == b"\x12\x34"
        assert struct.unpack_from(">H", resp, 2)[0] \
            & 0x8000
        ips_py = []
        pos = 12 + len(hace_dns.PREGUNTA_AAAA)
        for _ in range(struct.unpack_from(">H", resp,
                                          6)[0]):
            assert resp[pos] & 0xC0 == 0xC0
            assert struct.unpack_from(
                ">H", resp, pos + 2)[0] == 28
            rdlen = struct.unpack_from(">H", resp,
                                       pos + 10)[0]
            assert rdlen == 16
            valor = int.from_bytes(
                resp[pos + 12:pos + 12 + rdlen], "big")
            ips_py += [valor >> 64,
                       valor & ((1 << 64) - 1)]
            pos += 12 + rdlen
        assert ips_py == [int(x) for x in SALIDA_OK[2:]]
        tiempos_py.append(
            (time.perf_counter() - t0) * 1000)
    for _ in range(3):
        codigo, salida, ms, _ = corre_arm(
            os.path.join(ECO, "dns-aaaa-arm64"))
        assert codigo == 0 and salida == SALIDA_OK
        tiempos_arm.append(ms)
    print(f"bench DNS AAAA TCP mismo servidor: void x86 "
          f"proceso entero mediana "
          f"{statistics.median(tiempos_x86):.2f} ms "
          f"contra Python socket en proceso mediana "
          f"{statistics.median(tiempos_py):.2f} ms; "
          f"ARM simulado mediana "
          f"{statistics.median(tiempos_arm):.1f} ms "
          f"(simulador, no Termux nativo)")
finally:
    servidor.cierra()

# Rechazos de compilacion: x86 voidc-auto y ARM
# gen0/gen1 exit 9 sin tocar el grafo, oraculo
# tambien rechaza.
def grafo_con(extra):
    base = [n for n in nodos_dns if n[0] != O["HUELLA"]]
    return voidc.encode(voidc.con_huella(base + extra))


casos_malos = {
    "sin-externa": voidc.encode(voidc.de_signos(
        hace_dns.construye_aaaa(
            llaves=["LLAVE_AZAR"]).signos())),
    "sin-azar": voidc.encode(voidc.de_signos(
        hace_dns.construye_aaaa(
            llaves=["LLAVE_EXTERNA"]).signos())),
    "sin-llaves": voidc.encode(voidc.de_signos(
        hace_dns.construye_aaaa(llaves=[]).signos())),
    "con-sin-azar": grafo_con([(O["SIN_AZAR"], 0, 0)]),
    "con-sin-disco": grafo_con([(O["SIN_DISCO"], 0, 0)]),
    "huella": grafo_dns[:-2]
        + bytes([grafo_dns[-2] ^ 1]) + grafo_dns[-1:],
}
for nombre, grafo in casos_malos.items():
    assert hv.compila_oraculo(grafo) is None, nombre
    ruta = f"/tmp/void-v88-malo-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == grafo, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode, len(r0.stdout))
    r1, final = compila_con(GEN1, grafo, f"malo-{nombre}")
    assert r1.returncode == 9 and final == grafo, nombre
print("rechazos DNS AAAA x86 voidc-auto y ARM gen0/gen1: "
      "sin llave externa, sin llave azar, sin "
      "llaves, SIN_AZAR, SIN_DISCO y huella "
      "alterada, exit 9 sin tocar el grafo")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v87.py")],
               check=True, timeout=3600)
print("regresion verifica_v87 completa verde "
      "(encadena v86..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v88 OK")
