#!/usr/bin/env python3
# void v95: servidor TLS IPv6 en signos.
# Capacidad nueva RED6=82 signo ⬤ con llave
# LLAVE_RED6=83 signo ⬥: escucha solo ::1
# (sockaddr_in6 e IPV6_V6ONLY en la plantilla,
# la direccion no viaja en el grafo ni se
# expresa otra, ni :: ni externa), puerto en
# registro (0 efimero, PUERTO lo lee) y solo
# sub-ops servidor escucha/acepta/lee/escribe/
# cierra/puerto/apaga/suelta con el paquete de
# RED; conecta, espera/poll y epoll no existen
# en RED6 y su paquete no compila. Sin llave
# red6 no compila y SIN_RED_ENVIAR lo prohibe
# aunque haya llave, en semilla, voidc-auto
# x86 y ARM gen0/gen1 byte a byte contra el
# oraculo, con punto fijo x86 y ARM.
# eco/tls-servidor6 es el servidor TLS 1.3 de
# v89 espejo nodo a nodo sobre RED6 (mismo
# alcance minimo: un suite ChaCha20-Poly1305,
# X25519, rsa_pss_rsae_sha256, certificado
# unico en el grafo, clave privada del cwd con
# archivo.leer, eco hasta close_notify, un
# cliente por corrida) y ejemplos/red6-servidor
# prueba el eco TCP claro ::1 sin TLS. Eco
# cifrado contra Python ssl/OpenSSL en ::1
# (cadena verificada contra eco/tls-cert.pem;
# el SAN es solo 127.0.0.1, el nombre ::1 no
# calza y se dice), contra el cliente void
# tls-cliente6 y en ARM simulado; rechazos sin
# llave, SIN_RED_ENVIAR, huella alterada y
# paquete imposible; regresion v94 completa.
# Sin emojis.
import ast, hashlib, os, shutil, socket, ssl
import statistics, struct, subprocess, sys
import tempfile, threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_firma as hf, hace_tls
import hace_todo, hace_voidc, hace_signos
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS

assert O["RED6"] == 82 and O["LLAVE_RED6"] == 83
assert voidc.SIGNOS[82] == "⬤"
assert voidc.SIGNOS[83] == "⬥"
assert [voidc.red6_valido(1, s) for s in range(16)] == [
    True, True, False, True, True, True, True, False,
    True, True, False, False, False, False, False,
    False]

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
assert por_nombre["eco/tls-servidor6"]["capacidades"] == \
    "azar,red6,archivo.leer,memoria-indexada"
assert por_nombre["red6-servidor"]["capacidades"] == \
    "red6"
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

srv = hace_tls.construye_servidor()
srv6 = hace_tls.construye_servidor6()
# Espejo exacto: RED->RED6 y LLAVE_RED->LLAVE_RED6.
assert [({67: 82, 68: 83}.get(op, op), a, b)
        for op, a, b in srv.nodes] == srv6.nodes
for nombre, prog, ruta in (
        ("tls-servidor6", srv6,
         os.path.join(ECO, "tls-servidor6.signos")),
        ("red6-servidor", hace_todo.red6_servidor(),
         os.path.join(EJ, "red6-servidor.signos"))):
    texto = open(ruta, encoding="utf-8").read()
    assert texto == prog.signos() + "\n", nombre
    nodos = voidc.de_signos(texto)
    voidc.check_general(nodos)
    print(f"{nombre}: {len(nodos)} nodos, "
          f"{len(texto.encode())} B signos, grafo "
          f"{len(voidc.encode(nodos))} B")
assert open(os.path.join(EJ, "voidc.signos"),
            encoding="utf-8").read() == \
    hace_voidc.construye().signos() + "\n"
assert open(os.path.join(EJ, "signos.signos"),
            encoding="utf-8").read() == \
    hace_signos.construye().signos() + "\n"
assert open(os.path.join(ECO, "voidc-arm.signos"),
            encoding="utf-8").read() == \
    hs.construye().signos() + "\n"
print("voidc.signos, signos.signos y voidc-arm.signos "
      "iguales a sus constructores (signos ⬤/⬥ "
      "aprendidos)")
n, e, d = hf.lee_llave()
catalogo = open(os.path.join(ECO, "catalogo.eco"),
                encoding="utf-8").read()
for texto in (srv6.signos(), catalogo):
    assert f"{d:0512x}" not in texto
    assert "clave-privada" not in texto
print("clave privada fuera de signos y catalogo")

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
with open("/tmp/sim_arm64_v95.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v95",
                "/tmp/sim_arm64_v95.c"], check=True)
SIM = "/tmp/sim_arm64_v95"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v95-{nombre}.grafo"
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


# Punto fijo x86: voidc-auto se recompila byte a
# byte dos veces seguidas.
auto = open(os.path.join(EJ, "voidc-auto"), "rb").read()
for gen in (2, 3):
    elf = compila_auto(
        open(os.path.join(EJ, "voidc.signos"),
             encoding="utf-8").read(),
        f"/tmp/void-v95-fijo{gen}")
    assert elf == auto, gen
print(f"punto fijo x86: voidc-auto {len(auto)} B "
      f"sha256 {hashlib.sha256(auto).hexdigest()} "
      f"se recompila byte a byte (gen2 y gen3)")

# Cadena signos -> grafo -> voidc-auto x86.
elf_x86 = {}
for nombre, ruta_signos, destino in (
        ("tls-servidor6",
         os.path.join(ECO, "tls-servidor6.signos"),
         os.path.join(ECO, "tls-servidor6")),
        ("red6-servidor",
         os.path.join(EJ, "red6-servidor.signos"),
         os.path.join(EJ, "red6-servidor"))):
    cadena = f"/tmp/void-v95-{nombre}-cadena"
    shutil.copy(ruta_signos, cadena)
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), cadena],
            capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, (nombre, herramienta,
                                   r.stdout)
    elf = open(cadena, "rb").read()
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    assert struct.unpack_from("<H", elf, 18)[0] == 62
    elf_x86[nombre] = elf
    print(f"{nombre} x86: ELF {len(elf)} B, sha256 "
          f"{hashlib.sha256(elf).hexdigest()}, cadena "
          f"signos->grafo->voidc-auto ok")
SRV6_X86 = os.path.join(ECO, "tls-servidor6")
RED6_X86 = os.path.join(EJ, "red6-servidor")

# ARM gen0/gen1 y punto fijo.
datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v95-gen1-arm64"
with open(GEN1, "wb") as f:
    f.write(gen1)
os.chmod(GEN1, 0o755)
for destino in (os.path.join(ECO, "voidc-arm"),
                os.path.join(TERMUX, "voidc-arm")):
    with open(destino, "wb") as f:
        f.write(gen1)
    os.chmod(destino, 0o755)
compilador = GEN1
for gen in (2, 3):
    r, elf_gen = compila_con(compilador, grafo_propio,
                             f"gen{gen}")
    assert r.returncode == 0 and elf_gen == gen1, gen
    compilador = f"/tmp/void-v95-gen{gen}-arm64"
    with open(compilador, "wb") as f:
        f.write(elf_gen)
    os.chmod(compilador, 0o755)
print(f"ARM gen0 voidc-arm64 {len(datos0)} B sha256 "
      f"{hashlib.sha256(datos0).hexdigest()}; punto "
      f"fijo ARM gen1==gen2==gen3: {len(gen1)} B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()}")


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
for nombre, prog in (("tls-servidor6", srv6),
                     ("red6-servidor",
                      hace_todo.red6_servidor())):
    grafo = voidc.encode(voidc.de_signos(prog.signos()))
    elf = compila_arm(grafo, nombre + "-arm64")
    elf_arm[nombre] = elf
    for destino in (os.path.join(ECO, nombre + "-arm64"),
                    os.path.join(TERMUX,
                                 nombre + "-arm64")):
        with open(destino, "wb") as f:
            f.write(elf)
        os.chmod(destino, 0o755)
    print(f"eco/{nombre}-arm64: ELF {len(elf)} B "
          f"e_machine=183, sha256 "
          f"{hashlib.sha256(elf).hexdigest()}, gen0 == "
          f"gen1 == oraculo byte a byte, copia "
          f"prueba-termux identica; x86 "
          f"{len(elf_x86[nombre])} B "
          f"({len(elf) / len(elf_x86[nombre]):.2f}x)")
SRV6_ARM = os.path.join(ECO, "tls-servidor6-arm64")
RED6_ARM = os.path.join(ECO, "red6-servidor-arm64")


def eco_claro(comando, etiqueta):
    proc = subprocess.Popen(comando,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True)
    puerto = int(proc.stdout.readline())
    # V6ONLY: por 127.0.0.1 no hay nadie en ese
    # puerto, la conexion se rechaza.
    v4 = socket.socket()
    v4.settimeout(2)
    assert v4.connect_ex(("127.0.0.1", puerto)) != 0
    v4.close()
    datos = bytes(i % 251 for i in range(5000))
    with socket.create_connection(("::1", puerto),
                                  timeout=10) as s:
        assert s.getpeername()[0] == "::1"
        s.sendall(datos)
        rec = b""
        while len(rec) < len(datos):
            trozo = s.recv(len(datos) - len(rec))
            assert trozo
            rec += trozo
        assert rec == datos
    proc.wait(timeout=60)
    salida = proc.stdout.read().strip().splitlines()
    assert proc.returncode == 0 and salida == ["5000"], \
        (proc.returncode, salida)
    print(f"eco claro ::1 {etiqueta}: 5000 B exactos, "
          f"puerto {puerto}, IPv4 rechazado (V6ONLY), "
          f"salida {puerto}/5000")


eco_claro([RED6_X86], "x86")
eco_claro([SIM, RED6_ARM], "ARM simulado")

# SUELTA + APAGA: acepta, suelta (O_NONBLOCK),
# lee sin datos da -EAGAIN, apaga escritura y
# cierra; el cliente ve EOF.
p = hace_todo.P()
p.llave_red6().arena(4096)
p.const(4, 0).red6_escucha(1, 4).red6_puerto(4, 1)
p.n("PRINT", 4).red6_acepta(2, 1).red6_suelta(3, 2)
p.n("PRINT", 3).mov(6, 0).const(7, 16)
p.red6_lee(4, 2, 6, 7).n("PRINT", 4)
p.const(7, 2).red6_apaga(5, 2, 7).n("PRINT", 5)
p.red6_cierra(5, 2).red6_cierra(5, 1)
p.const(7, 0).n("EXIT", 7)
grafo_sa = voidc.encode(voidc.de_signos(p.signos()))
compila_arm(grafo_sa, "suelta-apaga-arm64")
elf_sa = compila_auto(p.signos() + "\n",
                      "/tmp/void-v95-suelta-apaga")
proc = subprocess.Popen(["/tmp/void-v95-suelta-apaga"],
                        stdout=subprocess.PIPE, text=True)
puerto = int(proc.stdout.readline())
with socket.create_connection(("::1", puerto),
                              timeout=10) as s:
    assert s.recv(16) == b""
proc.wait(timeout=60)
salida = proc.stdout.read().strip().splitlines()
assert proc.returncode == 0, proc.returncode
assert salida[1] == str((1 << 64) - 11), salida
assert salida[2] == "0", salida
print(f"suelta/apaga x86: suelta -> {salida[0]}, lee "
      f"sin datos -EAGAIN, apaga -> 0, cliente ve EOF")

# Puerto ocupado: escucha da -EADDRINUSE exacto.
ocupado = socket.socket(socket.AF_INET6)
ocupado.bind(("::1", 0))
ocupado.listen(1)
puerto_ocupado = ocupado.getsockname()[1]
p = hace_todo.P()
p.llave_red6().arena(4096)
p.const(4, puerto_ocupado).red6_escucha(1, 4)
p.n("PRINT", 1).const(7, 0).n("EXIT", 7)
compila_auto(p.signos() + "\n", "/tmp/void-v95-ocupado")
r = subprocess.run(["/tmp/void-v95-ocupado"],
                   capture_output=True, text=True,
                   timeout=30)
ocupado.close()
assert r.returncode == 0
assert r.stdout.strip() == str((1 << 64) - 98), r.stdout
print(f"escucha en puerto ocupado ::1:{puerto_ocupado} "
      f"da -EADDRINUSE exacto")


def ctx_cliente():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(
        os.path.join(ECO, "tls-cert.pem"))
    # SAN solo 127.0.0.1: cadena si, nombre ::1 no.
    ctx.check_hostname = False
    return ctx


def lanza_servidor(comando, clave=None):
    td = tempfile.mkdtemp()
    if clave is None:
        clave = open(os.path.join(ECO, "tls-clave.pem"),
                     "rb").read()
    if clave:
        ruta = os.path.join(td, "tls-clave.pem")
        with open(ruta, "wb") as f:
            f.write(clave)
        os.chmod(ruta, 0o600)
    proc = subprocess.Popen(comando, cwd=td,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True)
    linea = proc.stdout.readline()
    assert linea.strip().isdigit(), linea
    return proc, td, int(linea)


def cierra_servidor(proc, td):
    proc.wait(timeout=120)
    out = proc.stdout.read()
    err = proc.stderr.read()
    shutil.rmtree(td, ignore_errors=True)
    return proc.returncode, out.strip().splitlines(), err


def eco_python_ssl(puerto, cargas, timeout=10,
                   exigir_chacha=True):
    ctx = ctx_cliente()
    with socket.create_connection(("::1", puerto),
                                  timeout=timeout) as raw:
        assert raw.getpeername()[0] == "::1"
        with ctx.wrap_socket(
                raw, server_hostname="127.0.0.1") as s:
            assert s.version() == "TLSv1.3", s.version()
            if exigir_chacha:
                assert s.cipher()[0] == \
                    "TLS_CHACHA20_POLY1305_SHA256", \
                    s.cipher()
            for datos in cargas:
                s.sendall(datos)
                rec = b""
                while len(rec) < len(datos):
                    trozo = s.recv(len(datos) - len(rec))
                    assert trozo
                    rec += trozo
                assert rec == datos
            s.unwrap()


t0 = time.perf_counter()
proc, td, puerto = lanza_servidor([SRV6_X86])
eco_python_ssl(puerto, [b"void",
                        bytes(i % 251
                              for i in range(5000))])
codigo, salida, err = cierra_servidor(proc, td)
ms = (time.perf_counter() - t0) * 1000
assert codigo == 0 and salida == ["1", "5004"], \
    (codigo, salida, err)
print(f"servidor TLS ::1 x86 contra Python ssl/"
      f"OpenSSL: TLSv1.3 ChaCha20-Poly1305 cadena "
      f"verificada (nombre no, SAN 127.0.0.1), eco "
      f"void y 5000 B, salida {puerto}/1/5004 en "
      f"{ms:.1f} ms proceso entero")

# Sin clave en el cwd: 0 2011 sin escuchar.
proc, td, puerto = lanza_servidor([SRV6_X86], clave=b"")
codigo, salida, err = cierra_servidor(proc, td)
assert codigo == 9 and salida == ["2011"], \
    (codigo, puerto, salida, err)
print("sin tls-clave.pem en el cwd: salida 0 2011, "
      "exit 9, sin escuchar")

# Interop void-void IPv6: tls-cliente6 (EXTERNA6)
# contra tls-servidor6 (RED6), revocacion vacia.
proc, td, puerto = lanza_servidor([SRV6_X86])
cliente_vv = "/tmp/void-v95-tls-cliente6"
compila_auto(hace_tls.construye6(puerto=puerto).signos()
             + "\n", cliente_vv)
with tempfile.TemporaryDirectory() as td_cli:
    open(os.path.join(td_cli, "void-externa.revoca"),
         "w").close()
    t0 = time.perf_counter()
    r = subprocess.run([cliente_vv], cwd=td_cli,
                       capture_output=True, text=True,
                       timeout=60)
    ms_vv = (time.perf_counter() - t0) * 1000
codigo, salida, err = cierra_servidor(proc, td)
assert r.returncode == 0, (r.returncode, r.stdout)
assert r.stdout.strip().splitlines()[:2] == ["1", "4"], \
    r.stdout
assert codigo == 0 and salida == ["1", "4"], \
    (codigo, salida, err)
print(f"interop void-void IPv6: tls-cliente6 y "
      f"tls-servidor6 eco void verde en {ms_vv:.1f} "
      f"ms, servidor {puerto}/1/4")

# TLS ARM simulado contra Python ssl.
t0 = time.perf_counter()
proc, td, puerto = lanza_servidor([SIM, SRV6_ARM])
eco_python_ssl(puerto, [b"void"], timeout=60)
codigo, salida, err = cierra_servidor(proc, td)
ms_arm = (time.perf_counter() - t0) * 1000
assert codigo == 0 and salida == ["1", "4"], \
    (codigo, salida, err)
print(f"servidor TLS ::1 ARM simulado contra Python "
      f"ssl: eco void verde, salida {puerto}/1/4 en "
      f"{ms_arm:.1f} ms ({err.strip()})")

# Rechazos: sin llave, SIN_RED_ENVIAR, huella y
# paquete imposible, en x86 auto, ARM gen0/gen1
# y oraculo (exit 9, sin salida, archivo intacto).
nodos6 = voidc.de_signos(srv6.signos())[:-1]


def grafo_de(nodos):
    return voidc.encode(voidc.con_huella(nodos))


variantes = {}
variantes["sin llave red6"] = grafo_de(
    [n for n in nodos6 if n[0] != O["LLAVE_RED6"]])
variantes["sin llaves"] = grafo_de(
    [n for n in nodos6 if n[0] not in
     (O["LLAVE_RED6"], O["LLAVE_AZAR"],
      O["LLAVE_ARCHIVO_LEER"])])
variantes["con SIN_RED_ENVIAR"] = grafo_de(
    nodos6[:6] + [(O["SIN_RED_ENVIAR"], 0, 0)]
    + nodos6[6:])
bueno = grafo_de(nodos6)
alterado = bytearray(bueno)
alterado[len(alterado) // 2] ^= 1
variantes["huella alterada"] = bytes(alterado)
idx_escucha = next(i for i, n in enumerate(nodos6)
                   if n[0] == O["RED6"])
for nombre, a_nuevo, b_nuevo in (
        ("paquete conecta sub 2", 1, 2 | (4 << 4)),
        ("paquete espera sub 7", 1, 7 | (4 << 4)),
        ("paquete epoll sub 10", 1, 10),
        ("paquete epoll sub 15", 1, 15 | (4 << 4)),
        ("paquete lee bits sobrantes", 1, 8192 | 3),
        ("paquete apaga bits sobrantes", 1, 1024 | 8),
        ("paquete escucha bits sobrantes", 1, 128),
        ("destino a=8", 8, 64)):
    copia = list(nodos6)
    copia[idx_escucha] = (O["RED6"], a_nuevo, b_nuevo)
    variantes[nombre] = grafo_de(copia)

for nombre, grafo in variantes.items():
    assert hv.compila_oraculo(grafo) is None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode)
    r1, intacto1 = compila_con(GEN1, grafo, "rechazo")
    assert r1.returncode == 9 and intacto1 == grafo, \
        nombre
    ruta = "/tmp/void-v95-rechazo.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == grafo, nombre
    print(f"rechazo {nombre}: oraculo None, ARM "
          f"gen0/gen1 y voidc-auto exit 9 intacto")

# Llave red6 sola sin efecto compila y no cambia
# los bytes (como las demas llaves).
mini = [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0),
        (O["ARENA"], 0, 0), (O["CONST"], 7, 0),
        (O["EXIT"], 7, 0)]
con_llave = mini[:3] + [(O["LLAVE_RED6"], 0, 0)] \
    + mini[3:]
elf_sin = hv.compila_oraculo(grafo_de(mini))
elf_con = hv.compila_oraculo(grafo_de(con_llave))
assert elf_sin is not None and elf_sin == elf_con
print("llave red6 sola sin efecto compila y no "
      "cambia los bytes ARM")

# Bench honesto: handshake + eco void, proceso
# entero void contra Python ssl, y servidor
# Python ssl ::1 en proceso como referencia.
tiempos_void = []
for _ in range(7):
    t0 = time.perf_counter()
    proc, td, puerto = lanza_servidor([SRV6_X86])
    eco_python_ssl(puerto, [b"void"])
    codigo, salida, err = cierra_servidor(proc, td)
    assert codigo == 0 and salida == ["1", "4"]
    tiempos_void.append(
        (time.perf_counter() - t0) * 1000)


def servidor_python_ssl():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(
        os.path.join(ECO, "tls-cert.pem"),
        os.path.join(ECO, "tls-clave.pem"))
    escucha = socket.socket(socket.AF_INET6)
    escucha.bind(("::1", 0))
    escucha.listen(1)
    puerto_py = escucha.getsockname()[1]

    def sirve():
        conn, _ = escucha.accept()
        with ctx.wrap_socket(conn, server_side=True) \
                as s:
            datos = s.recv(64)
            s.sendall(datos)
            try:
                s.unwrap()
            except ssl.SSLError:
                pass
        escucha.close()

    hilo = threading.Thread(target=sirve, daemon=True)
    hilo.start()
    return puerto_py, hilo


tiempos_py = []
for _ in range(7):
    puerto_py, hilo = servidor_python_ssl()
    t0 = time.perf_counter()
    eco_python_ssl(puerto_py, [b"void"],
                   exigir_chacha=False)
    tiempos_py.append((time.perf_counter() - t0) * 1000)
    hilo.join(timeout=10)
print(f"bench handshake+eco void ::1: servidor void "
      f"x86 proceso entero mediana "
      f"{statistics.median(tiempos_void):.1f} ms, "
      f"servidor Python ssl/OpenSSL en proceso "
      f"mediana {statistics.median(tiempos_py):.1f} ms")

r = subprocess.run(
    [sys.executable, os.path.join(ECO,
                                  "verifica_v94.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v94 completa verde "
      "(encadena v93..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v95 OK")
