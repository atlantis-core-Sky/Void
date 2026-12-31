#!/usr/bin/env python3
# void v130: IAM fuera de loopback en entorno
# de prueba, sin op nuevo. eco/iam-idp-tls-
# externo es el cliente v99 con destino
# 198.19.0.2:18460 id 130 clavado en la llave
# EXTERNA con revocacion fail-closed y pin
# SPKI/modulo fijados, config
# VOID-IAM-IDP-TLS-EXTERNO1, contra
# eco/proxy-externo.py (TCP passthrough sin
# descifrar TLS) hacia eco/idp-tls en
# 127.0.0.1:18447. Honesto: el servidor sigue
# loopback detras del proxy, la IP es la
# no-loopback de esta maquina y proveedor IAM
# real (Entra/Okta/Keycloak) sigue pendiente
# sin credenciales, no se finge. Pa otra IP:
# cambiar IP_IDP_TLS_EXTERNO en hace_tls.py y
# regenerar signos/ELF/ARM.
# Limite del sandbox demostrado aqui: el
# gateway intercepta todo connect TCP a IP
# no-loopback (peer pasa a ser el gateway
# :3128 con banner de politica, incluso a la
# propia IP con listener local), asi que la
# entrega literal a 198.19.0.2 no ocurre en
# esta maquina. El flujo completo corre con
# un shim ptrace solo de prueba que ve el
# connect exacto a 198.19.0.2:18460 en el
# syscall del cliente y lo entrega a
# 127.0.0.2:18460, donde el mismo proxy
# escucha; el proxy tambien escucha en
# 198.19.0.2:18460 de verdad (bind probado)
# y en una maquina sin intercept el mismo
# flujo va directo sin shim. TLS 1.3 de
# extremo a extremo cliente-servidor en
# ambos casos, proxy sin claves.
# Sin emojis.
import ast, ctypes, hashlib, json, os, shutil
import socket, statistics, struct, subprocess
import sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco
import hace_iam_idp as hi
import hace_tls as ht
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
import voidc
O = voidc.OPS

IP_EXT = ht.IP_IDP_TLS_EXTERNO
PUERTO_EXT = ht.PUERTO_IDP_TLS_EXTERNO
ID_EXT = ht.ID_LLAVE_IDP_TLS_EXTERNO
assert (IP_EXT, PUERTO_EXT, ID_EXT) == \
    ("198.19.0.2", 18460, 130)

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 132, len(entradas)
assert cuenta["bytes_signos"] == 9510408, cuenta
assert cuenta["programas_signos"] == 132, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
ext = por_nombre["eco/iam-idp-tls-externo"]
assert ext["nodos"] == 24300, ext
assert ext["bytes"] == 258582, ext
viejo = por_nombre["eco/iam-idp-tls"]
assert viejo["nodos"] == 24228, viejo
assert viejo["bytes"] == 257935, viejo
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"externo {ext['nodos']} nodos {ext['bytes']} B")

# Generador regenera exacto y viejo intacto.
for kw, nombre in ((dict(externo=True),
                    "iam-idp-tls-externo"),
                   (dict(tls=True), "iam-idp-tls")):
    generado = (hi.construye_cliente(**kw).signos()
                + "\n").encode("utf-8")
    en_disco = open(os.path.join(
        ECO, nombre + ".signos"), "rb").read()
    assert generado == en_disco, nombre
print("generador: externo regenera exacto y "
      "iam-idp-tls v99 queda byte a byte intacto")

# Manifiesto v130: hashes recalculados aqui.
manifiesto = json.load(open(
    os.path.join(CONF, "MANIFIESTO.json"),
    encoding="utf-8"))
assert manifiesto["version"] == 130
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 29, rutas
for clave in ("eco/iam-idp-tls-externo",
              "eco/iam-idp-tls-externo.signos",
              "eco/proxy-externo.py",
              "eco/verifica_v130.py"):
    assert clave in rutas, clave
assert not any("privada" in r for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
print("manifiesto v130: 29 archivos clave, hashes "
      "recalculados aqui calzan, sin privadas")


def escribe(ruta, datos, modo=None):
    with open(ruta, "wb") as f:
        f.write(datos)
    if modo:
        os.chmod(ruta, modo)


# x86 por cadena signos -> grafo -> voidc-auto.
with tempfile.TemporaryDirectory() as td:
    cadena = os.path.join(td, "externo")
    shutil.copy(os.path.join(
        ECO, "iam-idp-tls-externo.signos"), cadena)
    for herramienta in (os.path.join(EJ, "signos"),
                        os.path.join(EJ, "voidc-auto")):
        r = subprocess.run([herramienta, cadena],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 0, herramienta
    elf_x86 = open(cadena, "rb").read()
assert elf_x86 == open(os.path.join(
    ECO, "iam-idp-tls-externo"), "rb").read()
assert len(elf_x86) == 145127, len(elf_x86)
print(f"x86: ELF {len(elf_x86)} B sha256 "
      f"{hashlib.sha256(elf_x86).hexdigest()}, "
      "cadena signos->grafo->voidc-auto exacta")

# Simulador ARM (patron v129, flock anfitrion).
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
with open("/tmp/sim_arm64_v130.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v130",
                "/tmp/sim_arm64_v130.c"], check=True)
SIM = "/tmp/sim_arm64_v130"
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


prog_ext = hi.construye_cliente(externo=True)
grafo_ext = voidc.encode(
    voidc.con_huella(prog_ext.nodes))
elf_arm = hv.compila_oraculo(grafo_ext)
assert elf_arm is not None
r0 = compila_gen0(grafo_ext)
assert r0.returncode == 0 and r0.stdout == elf_arm
r1, elf_gen1 = compila_gen1(grafo_ext, "externo")
assert r1.returncode == 0 and elf_gen1 == elf_arm
assert elf_arm == open(os.path.join(
    ECO, "iam-idp-tls-externo-arm64"), "rb").read()
assert elf_arm == open(os.path.join(
    TERMUX, "iam-idp-tls-externo-arm64"), "rb").read()
assert len(elf_arm) == 268792, len(elf_arm)
print(f"ARM: ELF {len(elf_arm)} B sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, "
      "gen0==gen1==oraculo byte a byte, copia "
      "prueba-termux identica")

# Rechazos sin llaves: x86, ARM gen0/gen1, oraculo.
def sin_llave(prog, *fuera):
    nodos = [x for x in prog.nodes
             if x[0] not in {O[f] for f in fuera}]
    return voidc.encode(voidc.con_huella(nodos))


def con_prohibicion(prog, prohibicion):
    nodos = voidc.de_signos(prog.signos())
    return voidc.encode(voidc.con_huella(
        [x for x in nodos if x[0] != O["HUELLA"]]
        + [(O[prohibicion], 0, 0)]))


casos_malos = {}
for fuera in ("LLAVE_EXTERNA", "LLAVE_AZAR",
              "LLAVE_DISCO_LEER",
              "LLAVE_ARCHIVO_LEER",
              "LLAVE_ARCHIVO_ESCRIBIR"):
    casos_malos[f"sin-{fuera}"] = sin_llave(
        prog_ext, fuera)
casos_malos["sin-llaves"] = sin_llave(
    prog_ext, "LLAVE_EXTERNA", "LLAVE_AZAR",
    "LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
    "LLAVE_ARCHIVO_ESCRIBIR")
for prohibicion in ("SIN_DISCO", "SIN_RED_ENVIAR",
                    "SIN_AZAR"):
    casos_malos[prohibicion] = con_prohibicion(
        prog_ext, prohibicion)
casos_malos["huella"] = grafo_ext[:-2] + \
    bytes([grafo_ext[-2] ^ 1]) + grafo_ext[-1:]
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
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()} "
      "en simulador")

# --- Shim ptrace solo de prueba (ver cabecera) ---
_libc = ctypes.CDLL("libc.so.6", use_errno=True)
_libc.ptrace.restype = ctypes.c_long


class _Regs(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in
                "r15 r14 r13 r12 rbp rbx r11 r10 r9 "
                "r8 rax rcx rdx rsi rdi orig_rax rip "
                "cs eflags rsp ss fs_base gs_base ds "
                "es fs gs".split()]


def _ptrace(req, pid, addr=0, data=0):
    ctypes.set_errno(0)
    r = _libc.ptrace(req, pid, ctypes.c_void_p(addr),
                     ctypes.c_void_p(data))
    e = ctypes.get_errno()
    if r == -1 and e:
        raise OSError(e, f"ptrace {req}")
    return r


def corre_cliente_externo(cmd, cwd):
    # Corre el cliente trazado: registra el
    # connect exacto del syscall y entrega ese
    # destino a 127.0.0.2 (intercept del
    # sandbox, ver cabecera). Devuelve
    # (exit, stdout, [(ip, puerto), ...]).
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.chdir(cwd)
        os.dup2(wfd, 1)
        os.close(rfd)
        os.close(wfd)
        _ptrace(0, 0)
        os.kill(os.getpid(), 19)
        os.execv(cmd[0], cmd)
        os._exit(127)
    os.close(wfd)
    os.waitpid(pid, 0)
    _ptrace(0x4200, pid, 0, 1)
    destinos = []
    inyecta = 0
    while True:
        _ptrace(24, pid, 0, inyecta)
        inyecta = 0
        _, st = os.waitpid(pid, 0)
        if os.WIFEXITED(st):
            codigo = os.WEXITSTATUS(st)
            break
        if os.WIFSIGNALED(st):
            codigo = -os.WTERMSIG(st)
            break
        sig = os.WSTOPSIG(st)
        if sig == 0x85:
            regs = _Regs()
            _libc.ptrace(12, pid, 0, ctypes.byref(regs))
            if regs.rax == (1 << 64) - 38 \
                    and regs.orig_rax == 42:
                datos = struct.pack(
                    "<q", _ptrace(2, pid, regs.rsi))
                ip = socket.inet_ntoa(datos[4:8])
                puerto = socket.ntohs(struct.unpack(
                    "<H", datos[2:4])[0])
                destinos.append((ip, puerto))
                if (ip, puerto) == (IP_EXT, PUERTO_EXT):
                    nueva = datos[:4] + \
                        socket.inet_aton("127.0.0.2")
                    _ptrace(5, pid, regs.rsi,
                            struct.unpack(
                                "<q", nueva)[0])
        elif sig == 5:
            pass
        else:
            inyecta = sig
    salida = b""
    while True:
        trozo = os.read(rfd, 65536)
        if not trozo:
            break
        salida += trozo
    os.close(rfd)
    return codigo, salida.decode(), destinos


def palabras(datos):
    return list(struct.unpack(
        "<%dQ" % (len(datos) // 8), datos))


def verifica_firma_idp(datos):
    texto = open(os.path.join(
        ECO, "clave-idp-publica.txt"),
        encoding="utf-8").read()
    campos = dict(linea.split("=", 1)
                  for linea in texto.splitlines()
                  if "=" in linea)
    n = int(campos["n"], 16)
    e = int(campos["e"])
    cuerpo, firma = datos[:-256], datos[-256:]
    m = pow(int.from_bytes(firma, "big"), e, n)
    em = m.to_bytes(256, "big")
    digest = hashlib.sha256(cuerpo).digest()
    sufijo = bytes.fromhex(
        "003031300d060960864801650304020105000420")
    relleno = em[2:-len(sufijo) - 32]
    assert em[:2] == b"\x00\x01" \
        and em.endswith(sufijo + digest) \
        and set(relleno) == {255}
    return True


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
tiempos_consulta = []

with tempfile.TemporaryDirectory() as td:
    srv = os.path.join(td, "srv")
    cli = os.path.join(td, "cli")
    apr = os.path.join(td, "apr")
    for d in (srv, cli, apr):
        os.makedirs(d)

    def pon(ddir, nombre, datos, modo=None):
        escribe(os.path.join(ddir, nombre), datos, modo)

    def lee(ddir, nombre):
        ruta = os.path.join(ddir, nombre)
        return (open(ruta, "rb").read()
                if os.path.exists(ruta) else None)

    pon(srv, "usuarios.csv", CSV)
    pon(cli, "usuarios.csv", CSV)
    pon(cli, "recibo.bin", CENTINELA)
    pon(cli, "void-externa.revoca", b"130\n")
    # Cliente sin ninguna privada: solo CSV,
    # config, revocacion y salidas.
    assert not any("clave" in n
                   for n in os.listdir(cli))
    pon(srv, "tls-clave.pem", open(os.path.join(
        ECO, "tls-clave.pem"), "rb").read(), 0o600)
    pon(srv, "clave-idp.txt", open(os.path.join(
        ECO, "clave-idp-privada.txt"), "rb").read(),
        0o600)
    pon(srv, "idp.cfg",
        b"VOID-IDP-TLS1\n7\n18447\nusuarios.csv\n"
        b"clave-idp.txt\nidp-estado.bin\n"
        b"tls-clave.pem\n")
    servidor = subprocess.Popen(
        [os.path.join(ECO, "idp-tls"), "idp.cfg"],
        cwd=srv, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True)
    proxy = None
    proxy_ext = None
    completo = False
    try:
        linea = servidor.stdout.readline()
        assert linea.strip() == "18447", linea
        # Proxy de entrega local del shim.
        proxy = subprocess.Popen(
            [sys.executable,
             os.path.join(ECO, "proxy-externo.py"),
             "7", "127.0.0.2", str(PUERTO_EXT)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        linea = proxy.stdout.readline()
        assert linea.strip() == \
            f"escucha 127.0.0.2:{PUERTO_EXT} " \
            "-> 127.0.0.1:18447", linea
        # Proxy en la IP no-loopback de verdad:
        # bind/escucha probados en 198.19.0.2.
        proxy_ext = subprocess.Popen(
            [sys.executable,
             os.path.join(ECO, "proxy-externo.py"),
             "1", IP_EXT, str(PUERTO_EXT)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        linea = proxy_ext.stdout.readline()
        assert linea.strip() == \
            f"escucha {IP_EXT}:{PUERTO_EXT} " \
            "-> 127.0.0.1:18447", linea
        # Intercept del sandbox demostrado: un
        # connect directo a la IP externa no
        # llega al listener local; el peer pasa
        # a ser el gateway con banner. Si algun
        # dia llega directo, tambien vale y se
        # reporta tal cual.
        crudo = socket.create_connection(
            (IP_EXT, PUERTO_EXT), timeout=10)
        peer_directo = crudo.getpeername()
        crudo.settimeout(3)
        try:
            banner = crudo.recv(80)
        except OSError:
            banner = b""
        crudo.close()
        interceptado = peer_directo[0] != IP_EXT
        print(f"escucha externa real: proxy en "
              f"{IP_EXT}:{PUERTO_EXT} (no loopback); "
              f"connect directo peer "
              f"{peer_directo} banner {banner[:40]!r} "
              f"interceptado={interceptado}")

        def cliente(modo, etapa):
            pon(cli, "iam.cfg",
                b"VOID-IAM-IDP-TLS-EXTERNO1\n"
                + str(modo).encode()
                + b"\nusuarios.csv\npropuesta.bin\n"
                  b"aprueba.bin\nrevoca.bin\n"
                  b"recibo.bin\nestado.bin\n")
            t0 = time.perf_counter()
            codigo, salida, destinos = \
                corre_cliente_externo(
                    [os.path.join(
                        ECO, "iam-idp-tls-externo"),
                     "iam.cfg"], cli)
            ms = (time.perf_counter() - t0) * 1000
            if etapa == "consulta":
                tiempos_consulta.append(ms)
            numeros = [int(x) for x in salida.split()]
            return codigo, numeros, destinos

        # Revocacion id 130: veta sin conectar
        # (ningun connect en el syscall).
        codigo, salida, destinos = cliente(
            2, "revocacion")
        assert codigo == 9 and salida == [0, 1002], \
            (codigo, salida)
        assert destinos == [], destinos
        pon(cli, "void-externa.revoca", b"")
        print("revocacion id 130: exit 9 codigo "
              "1002, cero connect en el syscall")

        # TCP en claro contra el proxy: cuenta
        # veto en el servidor, no cambia nada.
        crudo = socket.create_connection(
            ("127.0.0.2", PUERTO_EXT), timeout=30)
        assert crudo.getpeername() == \
            ("127.0.0.2", PUERTO_EXT)
        crudo.sendall(b"GET / HTTP/1.1\r\n\r\n")
        crudo.close()

        # Consulta inicial: foto firmada seq 0.
        codigo, salida, destinos = cliente(
            2, "consulta")
        assert codigo == 0 and salida[:3] == [9, 9, 9] \
            and salida[9] == 0, salida
        assert destinos == [(IP_EXT, PUERTO_EXT)], \
            destinos
        foto0 = lee(cli, "estado.bin")
        assert foto0[:8] == b"VOID-IDS"
        verifica_firma_idp(foto0)

        # Veto: reto VOID-AI2, recibo intacto.
        codigo, salida, destinos = cliente(1, "veto")
        assert codigo == 7 and salida[0] == 7 \
            and salida[1] == 1 \
            and salida[2:7] == [9, 7, 2, 2, 3], salida
        assert destinos == [(IP_EXT, PUERTO_EXT)]
        reto = lee(cli, "propuesta.bin")
        assert len(reto) == 320 \
            and reto[:8] == b"VOID-AI2"
        p = palabras(reto)
        assert p[2] == 9 and p[3] == 7 \
            and p[4:7] == [2, 2, 3] \
            and (p[8] or p[9]) and p[11] - p[10] == 300000
        assert lee(cli, "recibo.bin") == CENTINELA

        # Firma en cwd separado, solo su privada.
        pon(apr, "propuesta.bin", reto)
        pon(apr, "clave.txt", open(os.path.join(
            ECO, "clave-privada.txt"), "rb").read(),
            0o600)
        pon(apr, "firma.cfg",
            b"VOID-APRUEBA-EFIMERO1\npropuesta.bin\n"
            b"clave.txt\naprueba.bin\n")
        r = subprocess.run(
            [os.path.join(ECO, "aprueba-efimero"),
             "firma.cfg"], cwd=apr,
            capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, r.stdout
        assert [int(x) for x in r.stdout.split()] == \
            [1, 320, 576]
        pon(cli, "aprueba.bin", lee(apr, "aprueba.bin"))

        # Ejecucion real via proxy: recibo firmado.
        codigo, salida, destinos = cliente(
            1, "ejecucion")
        assert codigo == 0 and salida[0] == 1 \
            and salida[1] == 0, (codigo, salida)
        assert destinos == [(IP_EXT, PUERTO_EXT)]
        recibo = lee(cli, "recibo.bin")
        assert len(recibo) == 752 \
            and recibo[:8] == b"VOID-IDR"
        verifica_firma_idp(recibo)

        # Foto aplicada seq 2: cambio real.
        codigo, salida, destinos = cliente(
            2, "consulta")
        assert codigo == 0 and salida[9] == 2, salida
        foto = lee(cli, "estado.bin")
        assert foto != foto0 and foto[:8] == b"VOID-IDS"
        verifica_firma_idp(foto)
        w = palabras(foto[:-256])
        filas = {w[8 + 5 * i]: w[8 + 5 * i:13 + 5 * i]
                 for i in range(9)}
        assert filas[2][2:] == [0, 3, 0], filas[2]
        assert filas[5][2:] == [1, 1, 1], filas[5]
        assert filas[6][2:] == [1, 2, 0], filas[6]

        # Replay: codigo 3, recibo intacto.
        codigo, salida, destinos = cliente(1, "replay")
        assert codigo == 7 and salida[1] == 3, salida
        assert lee(cli, "recibo.bin") == recibo

        # Consulta final sin cambio.
        codigo, salida, destinos = cliente(
            2, "consulta")
        assert codigo == 0 \
            and lee(cli, "estado.bin") == foto
        completo = True
    finally:
        if proxy_ext is not None:
            proxy_ext.kill()
            proxy_ext.communicate()
        if completo:
            out_srv, err_srv = servidor.communicate(
                timeout=120)
            out_proxy, _ = proxy.communicate(
                timeout=120)
        else:
            servidor.kill()
            servidor.communicate()
            if proxy is not None:
                proxy.kill()
                proxy.communicate()
            raise
    assert servidor.returncode == 0, err_srv
    resumen = [int(x) for x in out_srv.split()]
    assert resumen == [7, 7, 3, 2, 9], resumen
    registro = json.loads(out_proxy)
    assert registro["escucha"] == \
        f"127.0.0.2:{PUERTO_EXT}"
    assert registro["destino"] == "127.0.0.1:18447"
    assert len(registro["conexiones"]) == 7
    for c in registro["conexiones"]:
        assert c["local"] == f"127.0.0.2:{PUERTO_EXT}"
        assert c["destino"] == "127.0.0.1:18447"
    # El proxy solo vio bytes cifrados: la
    # primera conexion TLS lleva ClientHello
    # (registro 0x16) y ninguna lleva VOID-IDQ
    # en claro por construccion del passthrough.
    assert registro["conexiones"][0][
        "cliente_a_servidor"] == 18
    print("flujo externo completo: claro vetado, "
          "consulta foto firmada seq 0, veto reto "
          "VOID-AI2, firma cwd separado, ejecucion "
          "real recibo VOID-IDR 752 B firma IdP "
          "verificada, foto aplicada seq 2 "
          "(beto desactivado, elena privilegio 1, "
          "fabio sesiones 0), replay codigo 3, "
          f"resumen servidor {resumen}, proxy 7 "
          "conexiones passthrough sin descifrar, "
          "cliente sin privadas, cada connect del "
          f"syscall a {IP_EXT}:{PUERTO_EXT}")

# Bench honesto: consulta externa proceso
# entero con shim ptrace (costo del trazado
# incluido, no comparable a directo) contra
# consulta loopback v99 sin shim. Sin ventaja
# inventada: se reportan medianas tal cual.
print(f"bench consulta: externo con shim ptrace "
      f"muestras {[round(x, 1) for x in tiempos_consulta]}"
      f" ms mediana "
      f"{statistics.median(tiempos_consulta):.1f} ms "
      "(proceso entero, trazado incluido)")

# valida.py entero con insignia externa.
t0 = time.perf_counter()
r = subprocess.run(
    [sys.executable, os.path.join(CONF, "valida.py")],
    capture_output=True, text=True, timeout=600)
ms_valida = (time.perf_counter() - t0) * 1000
assert r.returncode == 0, (r.stdout, r.stderr)
salida_valida = json.loads(r.stdout)
assert salida_valida["version"] == 130
assert salida_valida["ok"] is True
ins_ext = salida_valida["insignia_idp_tls_externo"]
assert ins_ext["destino_syscall"] == \
    f"{IP_EXT}:{PUERTO_EXT}", ins_ext
assert ins_ext["escucha_externa"] == \
    f"{IP_EXT}:{PUERTO_EXT}", ins_ext
assert ins_ext["revocacion_externa_exit"] == 9
assert ins_ext["replay_codigo"] == 3
assert ins_ext["resumen_servidor"] == [7, 7, 3, 2, 9]
print(f"valida.py v130 ok en {ms_valida:.0f} ms: "
      "manifiesto firmado, insignias efimera, "
      "IdP TLS, anti-replay y externa")

print("verifica_v130 verde")
