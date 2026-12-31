#!/usr/bin/env python3
# void v103: IdP TLS IPv6 en paralelo en signos,
# sin op nuevo. eco/idp-tls-par6 es el paralelo
# v103 espejo sobre RED6 de v95: escucha solo ::1
# con llave red6 (V6ONLY, no acepta IPv4), mismo
# pool de obreros 1..8 con llave hilo, replica de
# arena, foto seqlock y confirmacion optimista;
# eco/iam-idp-tls6 es el cliente v99 espejo sobre
# EXTERNA6 con destino ::1:18449 id 103 clavado
# en la llave en dos nodos, revocacion
# fail-closed y pin SPKI/modulo fijados. Verifica
# flujo cliente void, IPv4 rechazado en el mismo
# puerto, consulta/propone/ejecuta en paralelo,
# cliente lento que no bloquea, obreros=1, config
# mala, revocacion EXTERNA6 y pin malo, ARM
# gen0/gen1 con flujo simulado, rechazos sin
# llaves, bench paralelo IPv6 contra IPv4 y
# regresion v102. Honesto: solo ::1, no
# dual-stack ni servidor publico, certificado con
# SAN solo 127.0.0.1 (el pin manda), replica de
# arena por obrero, reintentos bajo contencion,
# limites TLS de v99 heredados, ARM en simulador
# no Termux nativo. Sin emojis.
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
assert por_nombre["eco/idp-tls-par6"]["capacidades"] == \
    "azar,red6,hilos,tiempo,archivo.leer," \
    "archivo.escribir,disco.leer,humano.aprueba," \
    "memoria-indexada"
assert por_nombre["eco/iam-idp-tls6"]["capacidades"] == \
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
prog = hi.construye_servidor(ipv6=True)
texto = open(os.path.join(ECO, "idp-tls-par6.signos"),
             encoding="utf-8").read()
assert texto == prog.signos() + "\n"
nodos = voidc.de_signos(texto)
voidc.check_general(nodos)
grafo = voidc.encode(nodos)
print(f"eco/idp-tls-par6: {len(nodos)} nodos, "
      f"{len(texto.encode())} B signos, grafo "
      f"{len(grafo)} B")
prog_cli = hi.construye_cliente(ipv6=True)
texto_cli = open(os.path.join(
    ECO, "iam-idp-tls6.signos"),
    encoding="utf-8").read()
assert texto_cli == prog_cli.signos() + "\n"
nodos_cli = voidc.de_signos(texto_cli)
voidc.check_general(nodos_cli)
grafo_cli = voidc.encode(nodos_cli)
print(f"eco/iam-idp-tls6: {len(nodos_cli)} nodos, "
      f"{len(texto_cli.encode())} B signos, grafo "
      f"{len(grafo_cli)} B")
# Espejo IPv6: sin RED ni EXTERNA IPv4 en ninguno.
for ns in (nodos, nodos_cli):
    ops = {x[0] for x in ns}
    assert O["RED"] not in ops
    assert O["EXTERNA"] not in ops
    assert O["LLAVE_RED"] not in ops
    assert O["LLAVE_EXTERNA"] not in ops
assert O["RED6"] in {x[0] for x in nodos}
assert O["EXTERNA6"] in {x[0] for x in nodos_cli}
# El secuencial v99 y el paralelo IPv4 v102
# quedan nodo a nodo intactos.
assert hi.construye_servidor(tls=True).signos() + \
    "\n" == open(os.path.join(
        ECO, "idp-tls.signos"), encoding="utf-8").read()
assert hi.construye_cliente(tls=True).signos() + \
    "\n" == open(os.path.join(
        ECO, "iam-idp-tls.signos"),
        encoding="utf-8").read()
assert hi.construye_servidor(par=True).signos() + \
    "\n" == open(os.path.join(
        ECO, "idp-tls-par.signos"),
        encoding="utf-8").read()
for datos in (texto, texto_cli, open(os.path.join(
        ECO, "catalogo.eco"), encoding="utf-8").read()):
    assert f"{d:0512x}" not in datos
    assert f"{d_idp:0512x}" not in datos
    assert "clave-privada" not in datos
    assert "clave-idp-privada" not in datos
    assert "tls-clave" not in datos
print("privadas fuera de signos y catalogo; "
      "v99 y paralelo IPv4 v102 intactos")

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
# La arena replica del paralelo pasa de 64 MiB del
# simulador original: memoria de prueba 256 MiB.
sim_c = sim_c.replace("mem[64*1024*1024]",
                      "mem[256*1024*1024]")
assert "mem[256*1024*1024]" in sim_c
sim_c = sim_c.replace("cap=4000000000LL",
                      "cap=60000000000LL")
with open("/tmp/sim_arm64_v103.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v103",
                "/tmp/sim_arm64_v103.c"], check=True)
SIM = "/tmp/sim_arm64_v103"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(g):
    return subprocess.run([SIM, VOIDC_ARM], input=g,
                          capture_output=True,
                          timeout=300)


def compila_con(compilador, g, nombre):
    ruta = f"/tmp/void-v103-{nombre}.grafo"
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
        f"/tmp/void-v103-fijo{gen}")
    assert elf == auto, gen
print(f"punto fijo x86: voidc-auto {len(auto)} B "
      f"sha256 {hashlib.sha256(auto).hexdigest()} "
      f"gen2 y gen3 byte a byte")

def compila_cadena(signos_texto, nombre, destino):
    cadena = f"/tmp/void-v103-{nombre}-cadena"
    with open(cadena, "w", encoding="utf-8") as f:
        f.write(signos_texto)
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), cadena],
            capture_output=True, text=True,
            timeout=300)
        assert r.returncode == 0, \
            (herramienta, r.stdout)
    elf = open(cadena, "rb").read()
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    assert struct.unpack_from("<H", elf, 18)[0] == 62
    print(f"eco/{nombre} x86: ELF {len(elf)} B, "
          f"sha256 {hashlib.sha256(elf).hexdigest()}, "
          f"cadena signos->grafo->voidc-auto ok")
    return elf


SERVIDOR = os.path.join(ECO, "idp-tls-par6")
elf_x86 = compila_cadena(texto, "idp-tls-par6",
                         SERVIDOR)
CLIENTE = os.path.join(ECO, "iam-idp-tls6")
elf_x86_cli = compila_cadena(texto_cli,
                             "iam-idp-tls6", CLIENTE)

datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v103-gen1-arm64"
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
GEN2 = "/tmp/void-v103-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()}")

def compila_arm(g, nombre, destino):
    oraculo = hv.compila_oraculo(g)
    assert oraculo is not None, nombre
    r0 = compila_gen0(g)
    assert r0.returncode == 0 and \
        r0.stdout == oraculo, nombre
    r1, elf = compila_con(GEN1, g, nombre)
    assert r1.returncode == 0 and r1.stdout == b"", \
        nombre
    assert elf == oraculo, nombre
    assert struct.unpack_from("<H", elf, 18)[0] == 183
    for dest in (destino, os.path.join(
            TERMUX, os.path.basename(destino))):
        with open(dest, "wb") as f:
            f.write(elf)
        os.chmod(dest, 0o755)
    print(f"eco/{nombre}-arm64: ELF {len(elf)} B, "
          f"sha256 {hashlib.sha256(elf).hexdigest()}, "
          f"gen0 == gen1 == oraculo byte a byte, "
          f"copia prueba-termux identica")
    return elf


SERVIDOR_ARM = os.path.join(ECO, "idp-tls-par6-arm64")
elf_arm = compila_arm(grafo, "idp-tls-par6",
                      SERVIDOR_ARM)
CLIENTE_ARM = os.path.join(ECO, "iam-idp-tls6-arm64")
elf_arm_cli = compila_arm(grafo_cli, "iam-idp-tls6",
                          CLIENTE_ARM)
print(f"comparacion ELF idp-tls-par6: ARM "
      f"{len(elf_arm)} B contra x86 {len(elf_x86)} B "
      f"({len(elf_arm) / len(elf_x86):.2f}x); "
      f"iam-idp-tls6: ARM {len(elf_arm_cli)} B "
      f"contra x86 {len(elf_x86_cli)} B "
      f"({len(elf_arm_cli) / len(elf_x86_cli):.2f}x)")
APRUEBA = os.path.join(ECO, "aprueba-efimero")
CENTINELA = b"recibo-viejo-no-tocar"
PUERTO = 18450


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


class Sesion:
    # Servidor paralelo IPv6 en cwd propio, cliente
    # void en otro, aprobador en otro. Puerto
    # 18449 pa' el cliente void (destino clavado
    # ::1) u otro pa' directo OpenSSL. ipv4=True
    # solo pa' el bench contra el paralelo v102.
    def __init__(self, clientes, obreros=4,
                 puerto=PUERTO, arm=False,
                 ipv4=False):
        self.td = tempfile.TemporaryDirectory()
        self.srv = os.path.join(self.td.name, "srv")
        self.cli = os.path.join(self.td.name, "cli")
        self.apr = os.path.join(self.td.name, "apr")
        for ddir in (self.srv, self.cli, self.apr):
            os.makedirs(ddir)
        self.clientes = clientes
        self.obreros = obreros
        self.puerto = puerto
        self.arm = arm
        self.ipv4 = ipv4
        self.hechas = 0
        escribe(os.path.join(self.srv, "usuarios.csv"),
                hc.empaqueta_csv(mano))
        escribe(os.path.join(self.cli, "usuarios.csv"),
                hc.empaqueta_csv(mano))
        escribe(os.path.join(self.cli, "recibo.bin"),
                CENTINELA)
        escribe(os.path.join(
            self.cli, "void-externa.revoca"), b"")
        ruta_tls = os.path.join(self.srv, "tls-clave.pem")
        escribe(ruta_tls, open(os.path.join(
            ECO, "tls-clave.pem"), "rb").read())
        os.chmod(ruta_tls, 0o600)
        ruta_clave = os.path.join(self.srv,
                                  "clave-idp.txt")
        escribe(ruta_clave, clave_idp_txt)
        os.chmod(ruta_clave, 0o600)
        if ipv4:
            cfg = (f"VOID-IDP-TLS-PAR1\n{clientes}\n"
                   f"{obreros}\n{puerto}\n"
                   f"usuarios.csv\nclave-idp.txt\n"
                   f"idp-estado.bin\ntls-clave.pem\n")
            binario = os.path.join(ECO, "idp-tls-par")
        else:
            cfg = (f"VOID-IDP-TLS6-PAR1\n{clientes}\n"
                   f"{obreros}\n{puerto}\n"
                   f"usuarios.csv\nclave-idp.txt\n"
                   f"idp-estado.bin\ntls-clave.pem\n")
            binario = SERVIDOR_ARM if arm else SERVIDOR
        escribe(os.path.join(self.srv, "idp.cfg"),
                cfg.encode())
        cmd = ([SIM, binario, "idp.cfg"] if arm
               else [binario, "idp.cfg"])
        self.proc = subprocess.Popen(
            cmd, cwd=self.srv, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        linea = self.proc.stdout.readline()
        assert linea.strip().isdigit(), linea
        assert int(linea) == puerto, linea

    def pon_cli(self, nombre, datos):
        escribe(os.path.join(self.cli, nombre), datos)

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
                f"VOID-IAM-IDP-TLS6-1\n{modo}\n"
                f"usuarios.csv\npropuesta.bin\n"
                f"aprueba.bin\nrevoca.bin\nrecibo.bin\n"
                f"estado.bin\n".encode())
        cmd = ([SIM, CLIENTE_ARM, "iam.cfg"] if self.arm
               else [CLIENTE, "iam.cfg"])
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=self.cli,
                           timeout=600)
        self.hechas += 1
        return (r.returncode,
                [int(x) for x in r.stdout.split()])

    def directo(self, op, contenido=b"",
                aprobacion=b"", timeout=60):
        datos = hi.peticion(op, contenido, aprobacion)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if self.ipv4:
            crudo = socket.create_connection(
                ("127.0.0.1", self.puerto),
                timeout=timeout)
        else:
            crudo = socket.socket(
                socket.AF_INET6, socket.SOCK_STREAM)
            crudo.settimeout(timeout)
            crudo.connect(("::1", self.puerto, 0, 0))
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
        out, err = self.proc.communicate(timeout=180)
        assert self.proc.returncode == 0, \
            (self.proc.returncode, out, err)
        lineas = [int(x) for x in out.split()]
        assert len(lineas) == 8, lineas
        assert lineas[0] == self.clientes, lineas
        assert lineas[7] == self.obreros, lineas
        estado = self.estado_srv()
        self.td.cleanup()
        return lineas, estado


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


contenido = hi.contenido_de(mano)

# 1) Flujo cliente void contra el paralelo IPv6
# en el puerto clavado 18449: propone, ejecuta,
# replay, consulta. Mismo protocolo, obreros=4.
s = Sesion(4, obreros=4, puerto=ht.PUERTO_IDP_TLS6)
codigo, salida = s.cliente(1)
assert codigo == 7, (codigo, salida)
reto = s.lee_cli("propuesta.bin")
assert hf.propuesta2_iam_valida(reto)
s.firma()
codigo, salida = s.cliente(1)
assert codigo == 0, (codigo, salida)
recibo = s.lee_cli("recibo.bin")
assert recibo == hi.recibo_de(mano, reto)
codigo, salida = s.cliente(1)
assert codigo == 7, (codigo, salida)
assert s.lee_cli("recibo.bin") == recibo
codigo, salida = s.cliente(2)
assert codigo == 0, (codigo, salida)
foto = s.lee_cli("estado.bin")
assert hi.valida_foto(foto)["secuencia"] == 2
lineas, est = s.cierra()
assert lineas[1:5] == [7, 2, 2, 9], lineas
assert est["pendiente_estado"] == 3
assert est["secuencia"] == 2
print(f"flujo cliente void contra idp-tls-par6: "
      f"propone/ejecuta/replay/consulta exactos, "
      f"recibo {len(recibo)} B, resumen {lineas}")

# 2) Consulta x8 en paralelo, obreros=4: foto
# firmada identica y maximo simultaneo >= 2.
s = Sesion(8, obreros=4)
res, ms = en_paralelo(
    [lambda: s.directo(4) for _ in range(8)])
assert all(r["codigo"] == hi.COD_CONSULTA
           for r in res), res
fotos = {r["payload"] for r in res}
assert len(fotos) == 1
assert hi.valida_foto(fotos.pop())["secuencia"] == 0
lineas, est = s.cierra()
assert lineas[1:5] == [0, 0, 0, 9], lineas
assert lineas[5] >= 2, lineas
assert lineas[6] == 0, lineas
print(f"consulta x8 paralelo: foto identica, "
      f"maximo simultaneo {lineas[5]}, "
      f"{ms:.0f} ms pared")

# 3) Propone x6 en paralelo mismo contenido: un
# solo reto vigente, todos reciben el mismo.
s = Sesion(6, obreros=4)
res, ms = en_paralelo(
    [lambda: s.directo(1, contenido)
     for _ in range(6)])
assert all(r["codigo"] == hi.COD_RETO for r in res)
retos = {r["payload"] for r in res}
assert len(retos) == 1, len(retos)
lineas, est = s.cierra()
assert lineas[3] == 1, lineas
assert est["secuencia"] == 1
assert est["pendiente_estado"] == 1
print(f"propone x6 paralelo: un solo reto "
      f"vigente identico pa' todos, reintentos "
      f"{lineas[6]}, {ms:.0f} ms pared")

# 4) Ejecuta x6 en paralelo misma aprobacion:
# exactamente uno ejecuta, cinco ven replay.
s = Sesion(8, obreros=4)
r = s.directo(1, contenido)
assert r["codigo"] == hi.COD_RETO
reto = r["payload"]
aprobacion = reto + hi._firma_bloque(reto, n, d)
res, ms = en_paralelo(
    [lambda: s.directo(2, contenido, aprobacion)
     for _ in range(6)])
codigos = sorted((x["codigo"], x["ejecutadas"])
                 for x in res)
assert codigos == [(0, 7)] + [(3, 0)] * 5, codigos
ganador = [x for x in res if x["codigo"] == 0][0]
assert ganador["payload"] == hi.recibo_de(mano, reto)
r = s.directo(4)
assert r["codigo"] == hi.COD_CONSULTA
assert hi.valida_foto(r["payload"])["secuencia"] == 2
lineas, est = s.cierra()
assert lineas[1:5] == [7, 6, 2, 9], lineas
assert est["secuencia"] == 2
assert est["pendiente_estado"] == 3
print(f"ejecuta x6 misma aprobacion: uno ejecuta "
      f"7, cinco replay codigo 3, reintentos "
      f"{lineas[6]}, maximo {lineas[5]}, "
      f"{ms:.0f} ms pared")


# 5) Cliente lento (TCP abierto sin handshake) no
# bloquea: 4 consultas completan con el lento
# ocupando un obrero; al cerrarlo cuenta veto y
# el servidor sigue.
s = Sesion(6, obreros=4)
lento = socket.socket(socket.AF_INET6,
                      socket.SOCK_STREAM)
lento.settimeout(30)
lento.connect(("::1", s.puerto, 0, 0))
time.sleep(0.3)
res, ms = en_paralelo(
    [lambda: s.directo(4) for _ in range(4)])
assert all(r["codigo"] == hi.COD_CONSULTA
           for r in res)
lento.close()
r = s.directo(4)
assert r["codigo"] == hi.COD_CONSULTA
lineas, est = s.cierra()
assert lineas[2] == 1, lineas
assert lineas[5] >= 2, lineas
print(f"cliente lento sin handshake no bloquea: "
      f"4 consultas en {ms:.0f} ms con el lento "
      f"abierto, veto contado, maximo {lineas[5]}")

# 6) obreros=1: mismo flujo, maximo 1.
s = Sesion(2, obreros=1)
r = s.directo(1, contenido)
assert r["codigo"] == hi.COD_RETO
r = s.directo(4)
assert r["codigo"] == hi.COD_CONSULTA
lineas, est = s.cierra()
assert lineas[5] == 1, lineas
print(f"obreros=1: propone/consulta exactos, "
      f"maximo {lineas[5]}, resumen {lineas}")

# 7) Config mala: obreros 0 y 9 no arrancan.
for obreros_mal in (0, 9):
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "usuarios.csv"),
                hc.empaqueta_csv(mano))
        ruta_tls = os.path.join(td, "tls-clave.pem")
        escribe(ruta_tls, open(os.path.join(
            ECO, "tls-clave.pem"), "rb").read())
        os.chmod(ruta_tls, 0o600)
        ruta_clave = os.path.join(td, "clave-idp.txt")
        escribe(ruta_clave, clave_idp_txt)
        os.chmod(ruta_clave, 0o600)
        escribe(os.path.join(td, "idp.cfg"),
                f"VOID-IDP-TLS6-PAR1\n1\n{obreros_mal}\n"
                f"{PUERTO}\nusuarios.csv\n"
                f"clave-idp.txt\nidp-estado.bin\n"
                f"tls-clave.pem\n".encode())
        r = subprocess.run([SERVIDOR, "idp.cfg"],
                           capture_output=True,
                           text=True, cwd=td, timeout=60)
        assert r.returncode == 9, (obreros_mal,
                                   r.returncode,
                                   r.stdout)
print("config obreros 0 y 9: exit 9 sin escuchar")

# 7b) IPv4 rechazado en el mismo puerto (V6ONLY)
# sin consumir cliente, y revocacion EXTERNA6
# fail-closed + pin SPKI malo en el cliente.
s = Sesion(2, obreros=2)
try:
    socket.create_connection(("127.0.0.1", s.puerto),
                             timeout=5).close()
    raise AssertionError("IPv4 aceptado en ::1")
except ConnectionRefusedError:
    pass
r = s.directo(4)
assert r["codigo"] == hi.COD_CONSULTA
r = s.directo(4)
assert r["codigo"] == hi.COD_CONSULTA
lineas, est = s.cierra()
assert lineas[1:5] == [0, 0, 0, 9], lineas
print("IPv4 rechazado en el puerto ::1 sin "
      "consumir cliente; IPv6 sigue exacto")
s = Sesion(2, obreros=2,
           puerto=ht.PUERTO_IDP_TLS6)
os.remove(os.path.join(s.cli,
                       "void-externa.revoca"))
codigo, salida = s.cliente(2)
assert codigo == 9 and salida == [0, 1003], salida
escribe(os.path.join(s.cli, "void-externa.revoca"),
        b"103\n")
codigo, salida = s.cliente(2)
assert codigo == 9 and salida == [0, 1002], salida
assert s.lee_cli("recibo.bin") == CENTINELA
escribe(os.path.join(s.cli, "void-externa.revoca"),
        b"")
codigo, salida = s.cliente(2)
assert codigo == 0, (codigo, salida)
codigo, salida = s.cliente(1)
assert codigo == 7, (codigo, salida)
lineas, est = s.cierra()
assert lineas[1:5] == [0, 1, 1, 9], lineas
print("revocacion EXTERNA6: sin lista 1003 y con "
      "103 codigo 1002, exit 9 sin conectar ni "
      "escribir; lista vacia conecta")
cliente_pin_malo = "/tmp/void-v103-pin-malo"
compila_cadena(
    hi.construye_cliente(ipv6=True,
                         pin=bytes(32)).signos()
    + "\n", "iam-idp-tls6-pin-malo",
    cliente_pin_malo)
s = Sesion(2, obreros=2,
           puerto=ht.PUERTO_IDP_TLS6)
escribe(os.path.join(s.cli, "iam.cfg"),
        b"VOID-IAM-IDP-TLS6-1\n2\nusuarios.csv\n"
        b"propuesta.bin\naprueba.bin\nrevoca.bin\n"
        b"recibo.bin\nestado.bin\n")
r = subprocess.run([cliente_pin_malo, "iam.cfg"],
                   capture_output=True, text=True,
                   cwd=s.cli, timeout=120)
assert r.returncode == 9, (r.returncode, r.stdout)
assert [int(x) for x in r.stdout.split()] == \
    [0, 2001], r.stdout
assert s.lee_cli("recibo.bin") == CENTINELA
codigo, salida = s.cliente(2)
assert codigo == 0, (codigo, salida)
lineas, est = s.cierra()
assert lineas[2] == 1, lineas
print("pin SPKI malo IPv6: cliente exit 9 codigo "
      "2001 con recibo intacto, servidor cuenta "
      "veto y sigue vivo")

# 8) ARM simulado: servidor paralelo + cliente
# void ARM en el puerto clavado, y consulta x4
# OpenSSL en paralelo contra el servidor ARM.
s = Sesion(3, obreros=2, puerto=ht.PUERTO_IDP_TLS6,
           arm=True)
codigo, salida = s.cliente(1)
assert codigo == 7, (codigo, salida)
reto = s.lee_cli("propuesta.bin")
aprobacion = reto + hi._firma_bloque(reto, n, d)
s.pon_cli("aprueba.bin", aprobacion)
codigo, salida = s.cliente(1)
assert codigo == 0, (codigo, salida)
assert s.lee_cli("recibo.bin") == \
    hi.recibo_de(mano, reto)
codigo, salida = s.cliente(2)
assert codigo == 0, (codigo, salida)
lineas, est = s.cierra()
assert lineas[1:5] == [7, 1, 2, 9], lineas
print(f"ARM simulado flujo void completo contra "
      f"idp-tls-par6-arm64 obreros=2, resumen "
      f"{lineas}")
s = Sesion(4, obreros=4, arm=True)
res, ms = en_paralelo(
    [lambda: s.directo(4, timeout=900)
     for _ in range(4)])
assert all(r["codigo"] == hi.COD_CONSULTA
           for r in res)
lineas, est = s.cierra()
assert lineas[5] >= 2, lineas
print(f"ARM simulado consulta x4 paralelo: "
      f"maximo {lineas[5]}, {ms:.0f} ms pared")

# 9) Rechazos de compilacion sin llaves de
# efecto (incluida hilo) y prohibiciones.
def sin_llave(fuera, base=None):
    nodos_m = [x for x in (base or prog).nodes
               if x[0] != O[fuera]]
    return voidc.encode(voidc.con_huella(nodos_m))


def con_prohibicion(prohibicion, texto_base=None):
    nodos_m = voidc.de_signos(texto_base or texto)
    return voidc.encode(voidc.con_huella(
        [x for x in nodos_m if x[0] != O["HUELLA"]]
        + [(O[prohibicion], 0, 0)]))


casos_malos = {}
for fuera in ("LLAVE_DISCO_LEER",
              "LLAVE_ARCHIVO_LEER",
              "LLAVE_ARCHIVO_ESCRIBIR", "LLAVE_RED6",
              "LLAVE_AZAR", "LLAVE_TIEMPO",
              "LLAVE_HILO"):
    casos_malos[f"srv-sin-{fuera}"] = sin_llave(fuera)
for prohibicion in ("SIN_DISCO", "SIN_RED_ENVIAR",
                    "SIN_AZAR"):
    casos_malos[f"srv-{prohibicion}"] = \
        con_prohibicion(prohibicion)
casos_malos["srv-huella"] = grafo[:-2] + \
    bytes([grafo[-2] ^ 1]) + grafo[-1:]
for fuera in ("LLAVE_EXTERNA6", "LLAVE_EXTERNA6B",
              "LLAVE_AZAR", "LLAVE_DISCO_LEER"):
    casos_malos[f"cli-sin-{fuera}"] = \
        sin_llave(fuera, base=prog_cli)
for prohibicion in ("SIN_DISCO", "SIN_RED_ENVIAR",
                    "SIN_AZAR"):
    casos_malos[f"cli-{prohibicion}"] = \
        con_prohibicion(prohibicion,
                        texto_base=texto_cli)
casos_malos["cli-huella"] = grafo_cli[:-2] + \
    bytes([grafo_cli[-2] ^ 1]) + grafo_cli[-1:]
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    ruta = "/tmp/void-v103-rechazo"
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

# 10) Bench honesto: 8 consultas OpenSSL en
# paralelo contra el paralelo IPv4 v102 y
# contra el paralelo IPv6 obreros=4, mediana
# de 3 rondas. Sin afirmar ventaja IPv6.
def ronda_consultas(ipv4):
    s = Sesion(8, obreros=4, ipv4=ipv4)
    res, ms = en_paralelo(
        [lambda: s.directo(4) for _ in range(8)])
    assert all(r["codigo"] == hi.COD_CONSULTA
               for r in res)
    s.cierra()
    return ms


v4_ms = [ronda_consultas(True) for _ in range(3)]
v6_ms = [ronda_consultas(False) for _ in range(3)]
med_v4 = statistics.median(v4_ms)
med_v6 = statistics.median(v6_ms)
print(f"bench consulta x8 OpenSSL en paralelo "
      f"obreros=4: IPv4 v102 mediana {med_v4:.0f} "
      f"ms, IPv6 v103 mediana {med_v6:.0f} ms "
      f"({med_v4 / med_v6:.2f}x IPv6/IPv4; manda "
      f"el handshake, sin ventaja afirmada)")

r = subprocess.run(
    [sys.executable, os.path.join(
        ECO, "verifica_v102.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v102 completa verde "
      "(encadena v101..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B "
      f"en {cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v103 OK")
