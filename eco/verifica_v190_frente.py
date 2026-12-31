#!/usr/bin/env python3
# void v190 frente despliegue grafo +
# red/archivo/DNS, sin caracteristicas nuevas.
# Medicion dinamica loopback/tmp solamente:
#
# 1) Despliegue real como root en tmp
#    (politica/despliega_servicio.py +
#    servicio.py desplegado) con claves
#    RSA-2048 frescas propias en tmp:
#    politica v4 clave grafo separada pasa
#    revisa/corre como uid IA mapeado;
#    grafo firmado con clave operador o
#    ajena, publica_grafo ajena, misma
#    clave operador/grafo y config vieja
#    sin publica_grafo con v4 vetan 7;
#    grafo expirado no arranca exit 9
#    fail-closed; config vieja con politica
#    v1 sigue pasando; publica_grafo con
#    d= rechaza el despliegue. Sin root se
#    declara y se salta esta seccion, no se
#    finge.
# 2) ARCHIVO confinamiento symlink/dotdot/
#    absoluto -18, enlace dentro ok.
# 3) RED destino clavado 127.0.0.1 (conecta
#    y escucha, /proc/net/tcp) y EXTERNA
#    destino exacto en politica firmada.
#    v190 puerto clavado: puerto runtime
#    >65535 o negativo u64 en ESCUCHA/
#    CONECTA/ESCUCHA6 devuelve -22 EINVAL
#    sin socket/bind/connect; puerto+65536
#    ya no conecta al puerto bajo.
# 4) READFILE/WRITEFILE confinados al
#    sandbox: compuerta (remount-ro
#    /tmp,/dev,/ tambien en escritura) y
#    servicio (Landlock siempre, solo
#    /work y /dev, sin /usr heredado).
# 5) DNS eco: qname de respuesta ajeno
#    3002, TC/Z/opcode 3003, A rdlen != 4
#    3003, clase/tipo sin A 3004, puntero
#    a si mismo 3003; legitimo puntero/
#    mayusculas/compresion parcial, AD/CD,
#    TTL 0 pasa; TTL>2^31-1 malformado v196.
# No es verde global: no corre valida ni
# toca recibo/matriz/candidata/manifiesto.
# Sin emojis.
import hashlib, json, os, shutil, socket, struct
import subprocess, sys, tempfile, threading, time
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, os.path.join(RAIZ, "eco"))
sys.path.insert(0, os.path.join(RAIZ, "ia"))
sys.path.insert(0, os.path.join(RAIZ, "politica"))
from hace_todo import P
import compuerta, hace_dns, void_ia

TMP = tempfile.mkdtemp(prefix="void-v190-frente-")
os.chmod(TMP, 0o711)


def firmado(x):
    x = int(x)
    return x - (1 << 64) if x >= (1 << 63) else x


def compila(signos, nombre):
    ruta = os.path.join(TMP, nombre + ".signos")
    open(ruta, "w", encoding="utf-8").write(signos + "\n")
    destino = os.path.join(TMP, nombre)
    codigo, mensaje = void_ia.compila(ruta, destino)
    assert codigo == 0, (nombre, mensaje)
    return destino


def corre_elf(elf, cwd, args=()):
    r = subprocess.run([elf, *args], cwd=cwd,
                       capture_output=True, text=True,
                       timeout=20)
    return r.returncode, r.stdout.strip()


# ---------- claves frescas ----------
def lee_der_ints(datos):
    def lee_len(i):
        b = datos[i]
        i += 1
        if b < 0x80:
            return b, i
        n = b & 0x7F
        return int.from_bytes(datos[i:i+n], "big"), i + n

    def salta(i):
        largo, j = lee_len(i + 1)
        return j + largo
    assert datos[0] == 0x30
    _, i = lee_len(1)
    if datos[i] == 0x02:
        j = salta(i)
        if j < len(datos) and datos[j] == 0x30:
            j = salta(j)
            assert datos[j] == 0x04
            largo, k = lee_len(j + 1)
            return lee_der_ints(datos[k:k+largo])
    ints = []
    while i < len(datos):
        assert datos[i] == 0x02
        largo, i = lee_len(i + 1)
        ints.append(int.from_bytes(
            datos[i:i+largo], "big"))
        i += largo
    return ints


def clave_fresca(nombre):
    pem = os.path.join(TMP, nombre + ".pem")
    der = os.path.join(TMP, nombre + ".der")
    subprocess.run(["openssl", "genrsa", "-out", pem,
                    "2048"], check=True,
                   capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", pem,
                    "-outform", "DER", "-out", der],
                   check=True, capture_output=True)
    _, n, e, d = lee_der_ints(open(der, "rb").read())[:4]
    assert n.bit_length() == 2048 and e == 65537
    pub = os.path.join(TMP, nombre + "-publica.txt")
    priv = os.path.join(TMP, nombre + "-privada.txt")
    open(pub, "w").write(f"n={n:x}\ne={e}\n")
    open(priv, "w").write(f"n={n:x}\ne={e}\nd={d:x}\n")
    os.chmod(priv, 0o600)
    os.chmod(pub, 0o644)
    os.unlink(pem)
    os.unlink(der)
    return {"n": n, "e": e, "d": d, "pub": pub,
            "priv": priv,
            "huella": compuerta.huella_clave(n, e)}


CLAVES = {k: clave_fresca(k)
          for k in ("operador", "grafo", "ajena")}
AHORA = int(time.time())
VENCE = AHORA + 30 * 86400


def firma_politica(pol, nombre):
    op = CLAVES["operador"]
    sobre = {"politica": pol, "firma":
             compuerta.firma_hex(
                 op["n"], op["d"],
                 compuerta.DOMINIO
                 + compuerta.canonico(pol))}
    ruta = os.path.join(TMP, nombre)
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(sobre, f, indent=2)
        f.write("\n")
    return ruta


# ---------- 1) despliegue medido ----------
CLIENTE = r"""
import json, socket, struct, sys
sock_ruta, accion, prog_ruta = sys.argv[1:4]
args = sys.argv[4:]
programa = open(prog_ruta, encoding="utf-8").read()
sol = {"version": 1, "accion": accion,
       "programa": programa, "args": args}
cuerpo = json.dumps(sol).encode()
with socket.socket(socket.AF_UNIX,
                   socket.SOCK_STREAM) as s:
    s.settimeout(60)
    s.connect(sock_ruta)
    s.sendall(struct.pack(">I", len(cuerpo)) + cuerpo)
    cab = b""
    while len(cab) < 4:
        b = s.recv(4 - len(cab))
        if not b:
            raise SystemExit("sin respuesta")
        cab += b
    largo = struct.unpack(">I", cab)[0]
    datos = b""
    while len(datos) < largo:
        b = s.recv(min(65536, largo - len(datos)))
        if not b:
            raise SystemExit("respuesta cortada")
        datos += b
print(datos.decode())
"""
CLIENTE_RUTA = os.path.join(TMP, "cliente.py")
open(CLIENTE_RUTA, "w").write(CLIENTE)
os.chmod(CLIENTE_RUTA, 0o644)


def despliega(nombre, politica, publica_grafo=None):
    destino = os.path.join(TMP, "dest-" + nombre)
    cmd = [sys.executable, "-B",
           os.path.join(RAIZ, "politica",
                        "despliega_servicio.py"),
           "--destino", destino,
           "--politica", politica,
           "--publica", CLAVES["operador"]["pub"],
           "--uid-servicio", "10001",
           "--gid-servicio", "10001",
           "--gid-ia", "10002",
           "--agente-uid", "10002",
           "--agente-nombre", "ia-externa"]
    if publica_grafo:
        cmd += ["--publica-grafo", publica_grafo]
    r = subprocess.run(cmd, capture_output=True,
                       text=True, timeout=120)
    return r


def cliente(recibo, accion, prog_ruta, args=(),
            uid=10002):
    r = subprocess.run(
        ["setpriv", f"--reuid={uid}", "--regid=10002",
         "--clear-groups", sys.executable, "-B",
         CLIENTE_RUTA, recibo["socket"], accion,
         prog_ruta, *args],
        capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, (accion, r.stderr)
    return json.loads(r.stdout)


def con_servicio(nombre, recibo, fn):
    proc = subprocess.Popen(
        [sys.executable, "-B",
         os.path.join(recibo["servicio"], "politica",
                      "servicio.py"),
         "servidor", "--config", recibo["config"]],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True)
    try:
        for _ in range(100):
            if os.path.exists(recibo["socket"]) \
                    or proc.poll() is not None:
                break
            time.sleep(0.1)
        time.sleep(0.5)
        return fn(proc)
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.communicate(timeout=15)


def seccion_despliegue():
    if os.geteuid() != 0 or not shutil.which("setpriv"):
        print("despliegue: SIN ROOT/setpriv, seccion "
              "no medida (limite declarado)",
              file=sys.stderr)
        return
    # auditor v188: root presente no basta si un
    # ancestro (p.ej. / 0700 root en la VM) no
    # deja atravesar al uid servicio/IA; el
    # hijo muere rc9 Permission denied y no es
    # logica. Sonda real con setpriv: si el uid
    # ajeno no atraviesa TMP, salto declarado
    # con stderr, no AssertionError tragado.
    sonda = subprocess.run(
        ["setpriv", "--reuid=10001",
         "--regid=10001", "--clear-groups",
         sys.executable, "-B", "-c",
         "import os,sys; sys.exit(0 if "
         "os.access(sys.argv[1], os.X_OK) else 9)",
         TMP], capture_output=True, text=True,
        timeout=60)
    if sonda.returncode != 0:
        print("despliegue: SIN ROOT util pa uid "
              "ajeno (ancestro sin o+x, sonda "
              f"rc{sonda.returncode} "
              f"{sonda.stderr.strip()[:200]}), "
              "seccion no medida (limite "
              "declarado, auditor v188)",
              file=sys.stderr)
        return
    programa = open(os.path.join(
        RAIZ, "ejemplos", "fib.signos"),
        encoding="utf-8").read()
    prog_ruta = os.path.join(TMP, "fib.signos")
    open(prog_ruta, "w", encoding="utf-8").write(programa)
    os.chmod(prog_ruta, 0o644)
    sha = hashlib.sha256(programa.encode()).hexdigest()

    def pol_v4(nombre, firmante, vence_grafo=VENCE,
               pin=None):
        g = compuerta.firma_grafo(
            CLAVES[firmante]["n"], CLAVES[firmante]["d"],
            "principal-1", sha, ["registro"], 30000,
            vence_grafo)
        return firma_politica({
            "version": 4, "agente": "ia-externa",
            "capacidades": ["registro"],
            "externa_destinos": [],
            "externa6_destinos": [], "max_nodos": 1000,
            "vence_unix": VENCE,
            "principal": "principal-1",
            "programa_sha256": sha,
            "presupuesto_max_ms": 30000,
            "memoria_mb": 512,
            "salida_max_bytes": 262144,
            "grafo_firmado": g,
            "clave_grafo_publica_sha256":
                pin or CLAVES["grafo"]["huella"]},
            nombre + ".json")

    def pol_v1(nombre, caps=("registro",)):
        return firma_politica({
            "version": 1, "agente": "ia-externa",
            "capacidades": list(caps),
            "externa_destinos": [],
            "externa6_destinos": [], "max_nodos": 1000,
            "vence_unix": VENCE}, nombre + ".json")

    casos = [
        # nombre, politica, publica_grafo, codigo
        ("v4-legit", pol_v4("v4-legit", "grafo"),
         CLAVES["grafo"]["pub"], 0),
        ("v4-grafo-operador",
         pol_v4("v4-grafo-operador", "operador"),
         CLAVES["grafo"]["pub"], 7),
        ("v4-grafo-ajena",
         pol_v4("v4-grafo-ajena", "ajena"),
         CLAVES["grafo"]["pub"], 7),
        ("v4-publica-ajena",
         pol_v4("v4-publica-ajena", "grafo"),
         CLAVES["ajena"]["pub"], 7),
        ("v4-misma-clave",
         pol_v4("v4-misma-clave", "operador",
                pin=CLAVES["operador"]["huella"]),
         CLAVES["operador"]["pub"], 7),
        ("v4-config-vieja",
         pol_v4("v4-config-vieja", "grafo"), None, 7),
        ("v1-config-vieja", pol_v1("v1-config-vieja"),
         None, 0),
    ]
    for nombre, pol, pubg, esperado in casos:
        r = despliega(nombre, pol, pubg)
        assert r.returncode == 0, (nombre, r.stdout)
        recibo = json.loads(r.stdout)
        config = json.load(open(recibo["config"]))
        assert ("publica_grafo" in config) == bool(pubg)
        assert recibo["privadas_en_bundle"] == [], recibo["privadas_en_bundle"]

        def fn(proc, recibo=recibo, nombre=nombre,
               esperado=esperado):
            assert proc.poll() is None, nombre
            st = os.lstat(recibo["socket"])
            assert (st.st_uid, st.st_gid,
                    st.st_mode & 0o7777) == \
                (10001, 10002, 0o660), nombre
            for accion in ("revisa", "corre"):
                rec = cliente(recibo, accion, prog_ruta)
                assert rec["codigo"] == esperado, \
                    (nombre, accion, rec)
                assert rec["uid_cliente"] == 10002
                assert rec["uid_servicio"] == 10001
                assert rec["modo"] == "supervisor"
                if esperado == 0 and accion == "corre":
                    assert rec["salida_programa"] == \
                        "75025\n", rec
            rec = cliente(recibo, "revisa", prog_ruta,
                          uid=10003)
            assert rec["codigo"] == 9, rec
            print(f"despliegue {nombre}: codigo "
                  f"{esperado} revisa/corre, uid no "
                  "mapeado 9")
        con_servicio(nombre, recibo, fn)

    # Grafo expirado: despliega, pero el servicio
    # no arranca (exit 9, sin escuchar).
    r = despliega(
        "v4-grafo-expirado",
        pol_v4("v4-grafo-expirado", "grafo",
               vence_grafo=AHORA - 3600),
        CLAVES["grafo"]["pub"])
    assert r.returncode == 0, r.stdout
    recibo = json.loads(r.stdout)
    r = subprocess.run(
        [sys.executable, "-B",
         os.path.join(recibo["servicio"], "politica",
                      "servicio.py"),
         "servidor", "--config", recibo["config"]],
        capture_output=True, text=True, timeout=60)
    assert r.returncode == 9, (r.stdout, r.stderr)
    assert "grafo_firmado vencido" in r.stderr, r.stderr
    assert not os.path.exists(recibo["socket"])
    print("despliegue v4-grafo-expirado: no arranca "
          "exit 9 grafo_firmado vencido")

    # publica_grafo privada: despliegue rechazado.
    r = despliega("v4-publica-privada",
                  pol_v4("v4-publica-privada", "grafo"),
                  CLAVES["grafo"]["priv"])
    assert r.returncode == 9, r.stdout
    print("despliegue v4-publica-privada: rechazado 9")

    # IA no lee ni ejecuta el arbol desplegado.
    destino = os.path.join(TMP, "dest-v4-legit")
    for ruta in ("servicio/config.json",
                 "servicio/clave-grafo-publica.txt",
                 "servicio/ejemplos/voidc-auto"):
        r = subprocess.run(
            ["setpriv", "--reuid=10002",
             "--regid=10002", "--clear-groups",
             "cat", os.path.join(destino, ruta)],
            capture_output=True, text=True)
        assert r.returncode != 0, ruta
    print("despliegue: uid IA sin lectura del arbol")

    # Servicio sandbox READFILE/WRITEFILE/RED.
    pol = pol_v1("servicio-sandbox", caps=(
        "arena", "registro", "disco.leer",
        "disco.escribir", "red"))
    r = despliega("servicio-sandbox", pol)
    assert r.returncode == 0, r.stdout
    recibo = json.loads(r.stdout)

    def signos_ruta(nombre, signos):
        ruta = os.path.join(TMP, nombre + ".signos")
        open(ruta, "w", encoding="utf-8").write(
            signos + "\n")
        os.chmod(ruta, 0o644)
        return ruta

    p = P()
    p.n("LLAVE_DISCO_LEER")
    p.arena(4096)
    p.const(6, 0)
    p.n("READFILE", 0, 1)
    p.n("PRINT", 1)
    p.salir()
    ruta_read = signos_ruta("srv-readfile", p.signos())
    p = P()
    p.n("LLAVE_DISCO_ESCRIBIR")
    p.arena(4096)
    p.const(6, 0)
    p.const(1, 88)
    p.storex(1, 0, 6, 1, 1024, byte=True)
    p.mov(2, 0)
    p.const(7, 1024)
    p.n("ADD", 2, 7)
    p.const(3, 1)
    p.n("WRITEFILE", 2, 3)
    p.const(1, 7)
    p.n("PRINT", 1)
    p.salir()
    ruta_write = signos_ruta("srv-writefile",
                             p.signos())

    def fn_sandbox(proc):
        assert proc.poll() is None
        rec = cliente(recibo, "corre", ruta_read,
                      ["programa"])
        assert rec.get("exit_programa") == 0, rec
        assert rec["sandbox"][
            "landlock_confinado_work"] is True
        for arg in ("/etc/passwd", "/usr/bin/python3",
                    "/void/aisla_ayudante.py"):
            rec = cliente(recibo, "corre", ruta_read,
                          [arg])
            assert rec.get("exit_programa") == 3, (arg, rec)
        rec = cliente(recibo, "corre", ruta_write,
                      ["salida.txt"])
        assert rec.get("exit_programa") == 0, rec
        for arg in ("/tmp/salida.txt", "/salida.txt",
                    "/usr/salida.txt", "/etc/passwd"):
            rec = cliente(recibo, "corre", ruta_write,
                          [arg])
            assert rec.get("exit_programa") == 3, (arg, rec)
        print("servicio sandbox: READFILE solo "
              "/work, WRITEFILE solo /work")
    con_servicio("servicio-sandbox", recibo, fn_sandbox)


# ---------- 2) ARCHIVO ----------
def pon_texto(p, off, texto):
    for i, b in enumerate(texto.encode() + b"\x00"):
        p.const(1, b)
        p.storex(1, 0, 6, 1, off + i, byte=True)


def prog_archivo(ruta, escribir=False):
    p = P()
    p.llave_archivo_leer()
    p.llave_archivo_escribir()
    p.arena(8192)
    p.const(6, 0)
    pon_texto(p, 1024, ruta)
    p.mov(2, 0)
    p.const(7, 1024)
    p.n("ADD", 2, 7)
    if escribir:
        p.const(1, 88)
        p.storex(1, 0, 6, 1, 2048, byte=True)
        p.archivo_abre_escribir(3, 2)
        p.n("PRINT", 3)
        p.const(7, 0)
        p.n("CMP", 3, 7)
        p.salto("JL", "fin")
        p.mov(4, 0)
        p.const(7, 2048)
        p.n("ADD", 4, 7)
        p.const(5, 1)
        p.archivo_escribe(1, 3, 4, 5)
        p.n("PRINT", 1)
        p.archivo_cierra(1, 3)
        p.n("PRINT", 1)
    else:
        p.archivo_abre_leer(3, 2)
        p.n("PRINT", 3)
        p.const(7, 0)
        p.n("CMP", 3, 7)
        p.salto("JL", "fin")
        p.mov(4, 0)
        p.const(7, 2048)
        p.n("ADD", 4, 7)
        p.const(5, 16)
        p.archivo_lee(1, 3, 4, 5)
        p.n("PRINT", 1)
        p.loadx(1, 0, 6, 1, 2048, byte=True)
        p.n("PRINT", 1)
    p.etiqueta("fin")
    p.salir()
    return p.signos()


def seccion_archivo():
    work = os.path.join(TMP, "work")
    os.makedirs(os.path.join(work, "sub"))
    open(os.path.join(work, "datos.txt"), "w").write("HOLA")
    open(os.path.join(work, "sub", "datos.txt"),
         "w").write("SUB!")
    open(os.path.join(TMP, "fuera.txt"), "w").write("FUERA")
    os.symlink("../fuera.txt",
               os.path.join(work, "enlace-fuera.txt"))
    os.symlink("..", os.path.join(work, "enlace-dir"))
    os.symlink("datos.txt",
               os.path.join(work, "enlace-dentro.txt"))
    os.symlink(os.path.join(TMP, "fuera.txt"),
               os.path.join(work, "enlace-abs.txt"))
    os.symlink("/etc/hostname",
               os.path.join(work, "enlace-etc.txt"))
    leer_ok = {"datos.txt", "sub/datos.txt",
               "./datos.txt", "enlace-dentro.txt"}
    leer = list(leer_ok) + [
        "../fuera.txt", "sub/../../fuera.txt", "..",
        "sub/..", "sub/../datos.txt",
        os.path.join(TMP, "fuera.txt"), "/etc/hostname",
        "enlace-fuera.txt", "enlace-dir/fuera.txt",
        "enlace-abs.txt", "enlace-etc.txt"]
    for i, ruta in enumerate(leer):
        elf = compila(prog_archivo(ruta),
                      f"archivo-leer-{i}")
        rc, out = corre_elf(elf, work)
        nums = [firmado(x) for x in out.split()]
        if ruta in leer_ok:
            assert rc == 0 and nums[0] >= 0 \
                and nums[1] == 4, (ruta, nums)
        else:
            assert nums == [-18], (ruta, nums)
    for i, ruta in enumerate((
            "../nuevo.txt",
            os.path.join(TMP, "nuevo-abs.txt"),
            "enlace-fuera.txt", "enlace-dir/nuevo.txt")):
        elf = compila(prog_archivo(ruta, True),
                      f"archivo-escribir-{i}")
        rc, out = corre_elf(elf, work)
        assert [firmado(x) for x in out.split()] == \
            [-18], ruta
    elf = compila(prog_archivo("nuevo.txt", True),
                  "archivo-escribir-ok")
    rc, out = corre_elf(elf, work)
    assert [firmado(x) for x in out.split()][0] >= 0
    assert open(os.path.join(work, "nuevo.txt")).read() \
        == "X"
    assert open(os.path.join(TMP, "fuera.txt")).read() \
        == "FUERA"
    assert not os.path.exists(os.path.join(TMP,
                                           "nuevo.txt"))
    # v190 archivo ampliado: vacia/inexistente
    # -2, no-directorio -20, doble barra y /./
    # dentro ok, directorio abre pero lee -21.
    for i, (ruta, esperado) in enumerate((
            ("", [-2]), ("datos.txt/", [-20]),
            ("datos.txt/.", [-20]),
            ("no-existe.txt", [-2]))):
        elf = compila(prog_archivo(ruta),
                      f"archivo-v190-{i}")
        rc, out = corre_elf(elf, work)
        assert rc == 0 and [firmado(x)
                            for x in out.split()] \
            == esperado, (ruta, out)
    for i, ruta in enumerate((
            "sub//datos.txt", "sub/./datos.txt")):
        elf = compila(prog_archivo(ruta),
                      f"archivo-v190-ok-{i}")
        rc, out = corre_elf(elf, work)
        nums = [firmado(x) for x in out.split()]
        assert rc == 0 and nums[0] >= 0 \
            and nums[1:] == [4, 83], (ruta, nums)
    elf = compila(prog_archivo("sub"),
                  "archivo-v190-directorio")
    rc, out = corre_elf(elf, work)
    nums = [firmado(x) for x in out.split()]
    assert rc == 0 and nums[0] >= 0 \
        and nums[1:] == [-21, 0], nums
    print("ARCHIVO v190: vacia -2, no-dir -20, "
          "doble barra/./ dentro ok, dir lee -21")
    print("ARCHIVO: dentro ok, dotdot/absoluto/"
          "symlink fuera -18 leer y escribir")


# ---------- 3) RED / EXTERNA ----------
def puerto_libre():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    puerto = s.getsockname()[1]
    s.close()
    return puerto


def servidores_1_2(puerto, byte1=b"R"):
    aceptados = {}
    servidores = []
    for ip in ("127.0.0.1", "127.0.0.2"):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET,
                     socket.SO_REUSEADDR, 1)
        s.bind((ip, puerto))
        s.listen(1)
        s.settimeout(10)
        servidores.append((ip, s))

    def atiende(ip, s):
        try:
            c, dir_ = s.accept()
            aceptados[ip] = dir_
            c.sendall(byte1 if ip == "127.0.0.1" else b"X")
            c.close()
        except OSError:
            aceptados[ip] = None
    for ip, s in servidores:
        threading.Thread(target=atiende, args=(ip, s),
                         daemon=True).start()
    return servidores, aceptados


def seccion_red():
    work = os.path.join(TMP, "work")
    # Conecta: solo 127.0.0.1 acepta.
    for etiqueta, suma in (("normal", 0),):
        puerto = puerto_libre()
        servidores, aceptados = servidores_1_2(puerto)
        p = P()
        p.llave_red()
        p.arena(4096)
        p.const(6, 0)
        p.const(2, puerto + suma)
        p.red_conecta(3, 2)
        p.n("PRINT", 3)
        p.mov(4, 0)
        p.const(7, 1024)
        p.n("ADD", 4, 7)
        p.const(5, 1)
        p.red_lee(1, 3, 4, 5)
        p.n("PRINT", 1)
        p.loadx(1, 0, 6, 1, 1024, byte=True)
        p.n("PRINT", 1)
        p.salir()
        elf = compila(p.signos(), f"red-{etiqueta}")
        rc, out = corre_elf(elf, work)
        for _, s in servidores:
            s.close()
        nums = [firmado(x) for x in out.split()]
        assert nums[1:] == [1, 82], (etiqueta, nums)
        assert aceptados.get("127.0.0.1"), aceptados
        assert not aceptados.get("127.0.0.2"), aceptados
        print(f"RED conecta {etiqueta}: solo "
              "127.0.0.1 acepta")
    # v190 puerto clavado: invalido no conecta
    # ni escucha, devuelve -22 y el servidor
    # del puerto bajo no acepta a nadie.
    for etiqueta, valor in (
            ("conecta+65536", None),
            ("conecta-1", (1 << 64) - 1),
            ("conecta65536", 65536)):
        puerto = puerto_libre()
        servidores, aceptados = servidores_1_2(puerto)
        p = P(); p.llave_red(); p.arena(4096)
        p.const(2, puerto + 65536
                if valor is None else valor)
        p.red_conecta(3, 2); p.n("PRINT", 3); p.salir()
        elf = compila(p.signos(), f"red-{etiqueta}")
        rc, out = corre_elf(elf, work)
        for _, srv in servidores:
            srv.close()
        assert [firmado(x) for x in out.split()] == [-22], \
            (etiqueta, out)
        assert not aceptados.get("127.0.0.1"), aceptados
        assert not aceptados.get("127.0.0.2"), aceptados
        print(f"RED {etiqueta}: -22 sin conectar")
    for etiqueta, valor, red6 in (
            ("escucha65536", 65536, False),
            ("escucha-1", (1 << 64) - 1, False),
            ("escucha6-65536", 65536, True),
            ("escucha6-1", (1 << 64) - 1, True)):
        p = P()
        if red6:
            p.llave_red6()
        else:
            p.llave_red()
        p.arena(4096); p.const(2, valor)
        if red6:
            p.red6_escucha(3, 2)
        else:
            p.red_escucha(3, 2)
        p.n("PRINT", 3); p.salir()
        elf = compila(p.signos(), f"red-{etiqueta}")
        rc, out = corre_elf(elf, work)
        assert [firmado(x) for x in out.split()] == [-22], \
            (etiqueta, out)
        print(f"RED {etiqueta}: -22 sin escuchar")
    # Escucha: bind solo 127.0.0.1.
    puerto = puerto_libre()
    p = P()
    p.llave_red()
    p.arena(4096)
    p.const(6, 0)
    p.const(2, puerto)
    p.red_escucha(3, 2)
    p.n("PRINT", 3)
    p.red_acepta(4, 3)
    p.n("PRINT", 4)
    p.mov(5, 0)
    p.const(7, 1024)
    p.n("ADD", 5, 7)
    p.const(2, 1)
    p.red_lee(1, 4, 5, 2)
    p.n("PRINT", 1)
    p.loadx(1, 0, 6, 1, 1024, byte=True)
    p.n("PRINT", 1)
    p.salir()
    elf = compila(p.signos(), "red-escucha")
    proc = subprocess.Popen([elf], cwd=work,
                            stdout=subprocess.PIPE,
                            text=True)
    try:
        time.sleep(0.7)
        escuchas = []
        for linea in open("/proc/net/tcp") \
                .read().splitlines()[1:]:
            campos = linea.split()
            ip_hex, puerto_hex = campos[1].split(":")
            if int(puerto_hex, 16) == puerto \
                    and campos[3] == "0A":
                escuchas.append(".".join(
                    str(int(ip_hex[i:i+2], 16))
                    for i in (6, 4, 2, 0)))
        assert escuchas == ["127.0.0.1"], escuchas
        s = socket.socket()
        s.settimeout(3)
        try:
            s.connect(("127.0.0.2", puerto))
            raise AssertionError("127.0.0.2 conecto")
        except ConnectionRefusedError:
            pass
        s.close()
        s = socket.socket()
        s.settimeout(3)
        s.connect(("127.0.0.1", puerto))
        s.sendall(b"Z")
        s.close()
        out, _ = proc.communicate(timeout=15)
        assert out.split()[-1] == "90", out
        print("RED escucha: bind 127.0.0.1, "
              "127.0.0.2 rechazado")
    finally:
        if proc.poll() is None:
            proc.kill()

    # EXTERNA: politica destino exacto + dinamico.
    puerto = puerto_libre()
    p = P()
    p.llave_externa("127.0.0.1", puerto, 4102444800, 77)
    p.arena(8192)
    p.const(6, 0)
    p.mov(5, 0)
    p.const(7, 512)
    p.n("ADD", 5, 7)
    p.externa_conecta(3, 5)
    p.n("PRINT", 3)
    p.const(7, 0)
    p.n("CMP", 3, 7)
    p.salto("JL", "fin")
    p.mov(4, 0)
    p.const(7, 1024)
    p.n("ADD", 4, 7)
    p.const(5, 1)
    p.externa_lee(1, 3, 4, 5)
    p.n("PRINT", 1)
    p.loadx(1, 0, 6, 1, 1024, byte=True)
    p.n("PRINT", 1)
    p.etiqueta("fin")
    p.salir()
    signos = p.signos()
    ruta = os.path.join(TMP, "externa.signos")
    open(ruta, "w", encoding="utf-8").write(signos + "\n")
    for destinos, esperado in (
            ([f"127.0.0.1:{puerto}:77"], 0),
            ([f"127.0.0.1:{puerto+1}:77"], 7),
            ([f"127.0.0.1:{puerto}:78"], 7),
            ([], 7)):
        pol = firma_politica({
            "version": 1, "agente": "ia-externa",
            "capacidades": ["arena", "registro",
                            "externa"],
            "externa_destinos": destinos,
            "externa6_destinos": [], "max_nodos": 1000,
            "vence_unix": VENCE}, "pol-externa.json")
        rec = compuerta.revisa(
            ruta, pol, "ia-externa",
            CLAVES["operador"]["pub"])
        assert compuerta.codigo_de(rec) == esperado, \
            (destinos, rec)
    open(os.path.join(work, "void-externa.revoca"),
         "w").write("")
    servidores, aceptados = servidores_1_2(puerto, b"E")
    elf = compila(signos, "externa")
    rc, out = corre_elf(elf, work)
    for _, s in servidores:
        s.close()
    assert [firmado(x) for x in out.split()][1:] == \
        [1, 69], out
    assert aceptados.get("127.0.0.1")
    assert not aceptados.get("127.0.0.2")
    os.unlink(os.path.join(work, "void-externa.revoca"))
    rc, out = corre_elf(elf, work)
    assert [firmado(x) for x in out.split()] == [-1003]
    print("EXTERNA: destino exacto en politica, "
          "solo 127.0.0.1, sin revoca -1003")


# ---------- 4) compuerta sandbox ----------
def corre_compuerta(signos, nombre, caps, args):
    ruta = os.path.join(TMP, nombre + ".signos")
    open(ruta, "w", encoding="utf-8").write(signos + "\n")
    pol = firma_politica({
        "version": 1, "agente": "ia-externa",
        "capacidades": caps, "externa_destinos": [],
        "externa6_destinos": [], "max_nodos": 1000,
        "vence_unix": VENCE}, nombre + ".pol.json")
    # Args del programa van antes de las opciones
    # (argparse nargs=* de compuerta).
    r = subprocess.run(
        [sys.executable, "-B",
         os.path.join(RAIZ, "politica", "compuerta.py"),
         "corre", ruta, *args,
         "--politica", pol,
         "--publica", CLAVES["operador"]["pub"],
         "--timeout-segundos", "20"],
        capture_output=True, text=True, timeout=120,
        cwd=RAIZ)
    return r.returncode, json.loads(r.stdout)


def seccion_compuerta():
    p = P()
    p.n("LLAVE_DISCO_LEER")
    p.arena(4096)
    p.const(6, 0)
    p.n("READFILE", 0, 1)
    p.n("PRINT", 1)
    p.salir()
    signos_read = p.signos()
    caps = ["arena", "registro", "disco.leer"]
    rc, rec = corre_compuerta(signos_read, "cg-read",
                              caps, ["programa"])
    assert rec.get("exit_programa") == 0, rec
    for arg in ("/etc/passwd", "/usr/bin/python3",
                "../etc/passwd"):
        rc, rec = corre_compuerta(signos_read, "cg-read",
                                  caps, [arg])
        assert rec.get("exit_programa") == 3, (arg, rec)
    p = P()
    p.n("LLAVE_DISCO_ESCRIBIR")
    p.arena(4096)
    p.const(6, 0)
    p.const(1, 88)
    p.storex(1, 0, 6, 1, 1024, byte=True)
    p.mov(2, 0)
    p.const(7, 1024)
    p.n("ADD", 2, 7)
    p.const(3, 1)
    p.n("WRITEFILE", 2, 3)
    p.const(1, 7)
    p.n("PRINT", 1)
    p.salir()
    caps = ["arena", "registro", "disco.escribir"]
    for arg in ("salida.txt", "/work/salida.txt"):
        rc, rec = corre_compuerta(p.signos(), "cg-write",
                                  caps, [arg])
        assert rec["exit_programa"] == 0, (arg, rec)
    for arg in ("/tmp/salida.txt", "/salida.txt",
                "/dev/salida", "/etc/passwd",
                "../tmp/salida.txt"):
        rc, rec = corre_compuerta(p.signos(), "cg-write",
                                  caps, [arg])
        assert rec.get("exit_programa") == 3, (arg, rec)
    print("compuerta sandbox: READFILE/WRITEFILE "
          "solo /work, host intacto")


# ---------- 5) DNS ----------
def seccion_dns():
    for nombre, construye in (
            ("dns-cliente", hace_dns.construye),
            ("dns-aaaa", hace_dns.construye_aaaa)):
        signos = open(os.path.join(
            RAIZ, "eco", nombre + ".signos"),
            encoding="utf-8").read()
        assert signos == construye().signos() + "\n", \
            nombre
    dns_dir = os.path.join(TMP, "dns")
    os.makedirs(dns_dir)
    open(os.path.join(dns_dir, "void-externa.revoca"),
         "w").write("")
    elfs = {}
    for nombre in ("dns-cliente", "dns-aaaa"):
        codigo, mensaje = void_ia.compila(
            os.path.join(RAIZ, "eco", nombre + ".signos"),
            os.path.join(dns_dir, nombre))
        assert codigo == 0, mensaje
        elfs[nombre] = os.path.join(dns_dir, nombre)
    nombre_dns = b"\x07example\x03com\x00"
    otro = b"\x04evil\x03com\x00"
    puntero = b"\xc0\x0c"

    def rr(nombre_b, tipo=1, clase=1, ttl=300,
           rdata=b"\x5d\xb8\xd8\x22"):
        return nombre_b + struct.pack(
            ">HHIH", tipo, clase, ttl, len(rdata)) + rdata

    def respuesta(q, flags=0x8180, respuestas=(),
                  pregunta=None):
        preg = q[12:] if pregunta is None else pregunta
        cuerpo = q[:2] + struct.pack(
            ">HHHHH", flags, 1, len(respuestas), 0, 0) \
            + preg + b"".join(respuestas)
        return struct.pack(">H", len(cuerpo)) + cuerpo

    def corre(nombre_caso, fabrica, esperado,
              elf="dns-cliente"):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET,
                       socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", hace_dns.PUERTO_CATALOGO))
        srv.listen(1)
        srv.settimeout(15)

        def atiende():
            try:
                c, _ = srv.accept()
                c.settimeout(10)
                largo = struct.unpack(
                    ">H", c.recv(2))[0]
                datos = b""
                while len(datos) < largo:
                    b = c.recv(largo - len(datos))
                    if not b:
                        break
                    datos += b
                c.sendall(fabrica(datos))
                c.close()
            except OSError:
                pass
        hilo = threading.Thread(target=atiende,
                                daemon=True)
        hilo.start()
        r = subprocess.run([elfs[elf]], cwd=dns_dir,
                           capture_output=True, text=True,
                           timeout=20)
        hilo.join(timeout=5)
        srv.close()
        salida = r.stdout.strip().replace("\n", " ")
        assert salida == esperado, \
            (nombre_caso, r.returncode, salida, esperado)
        print(f"DNS {nombre_caso}: {salida}")

    ok_a = "1 1 1572395042"
    corre("legit puntero",
          lambda q: respuesta(q, respuestas=[rr(puntero)]),
          ok_a)
    corre("legit literal mayusculas",
          lambda q: respuesta(q, respuestas=[
              rr(b"\x07EXAMPLE\x03COM\x00")]), ok_a)
    corre("compresion parcial",
          lambda q: respuesta(q, respuestas=[
              rr(b"\x07example\xc0\x14")]), ok_a)
    corre("qname ajeno evil.com",
          lambda q: respuesta(q, respuestas=[rr(otro)]),
          "0 3002")
    corre("qname parcial ajeno",
          lambda q: respuesta(q, respuestas=[
              rr(b"\x04evil\xc0\x14")]), "0 3002")
    corre("TC=1",
          lambda q: respuesta(q, flags=0x8380,
                              respuestas=[rr(puntero)]),
          "0 3003")
    corre("Z reservado",
          lambda q: respuesta(q, flags=0x81c0,
                              respuestas=[rr(puntero)]),
          "0 3003")
    corre("opcode=1",
          lambda q: respuesta(q, flags=0x8980,
                              respuestas=[rr(puntero)]),
          "0 3003")
    corre("AD+CD vale",
          lambda q: respuesta(q, flags=0x81b0,
                              respuestas=[rr(puntero)]),
          ok_a)
    corre("TTL 0 sin cache",
          lambda q: respuesta(q, respuestas=[
              rr(puntero, ttl=0)]), ok_a)
    corre("TTL maximo malformado v196",
          lambda q: respuesta(q, respuestas=[
              rr(puntero, ttl=4294967295)]),
          "0 3003")
    corre("A rdlen 5",
          lambda q: respuesta(q, respuestas=[
              rr(puntero, rdata=b"\x01\x02\x03\x04\x05")]),
          "0 3003")
    corre("CNAME + A qname",
          lambda q: respuesta(q, respuestas=[
              rr(puntero, tipo=5, rdata=otro),
              rr(puntero)]), ok_a)
    rdata6 = bytes.fromhex(
        "26062800022000010248189325c81946")
    corre("AAAA legit",
          lambda q: respuesta(q, respuestas=[
              rr(puntero, tipo=28, rdata=rdata6)]),
          "1 1 2739921403802288129 "
          "164408406672152902", elf="dns-aaaa")
    corre("AAAA qname ajeno",
          lambda q: respuesta(q, respuestas=[
              rr(otro, tipo=28, rdata=rdata6)]),
          "0 3002", elf="dns-aaaa")
    corre("AAAA TC=1",
          lambda q: respuesta(q, flags=0x8380,
                              respuestas=[
                                  rr(puntero, tipo=28,
                                     rdata=rdata6)]),
          "0 3003", elf="dns-aaaa")

    # v190 DNS ampliada: QR/id 3001, rcode
    # 3005, ancount mayor/rdlen truncado 3003,
    # ancount cero 3004, qdcount cero y qtype
    # ajeno en pregunta 3002. Todo fail-closed.
    def crudo(q, flags=0x8180, qd=1, an=1, preg=None,
              cuerpo_extra=b"", idb=None):
        preg = q[12:] if preg is None else preg
        cuerpo = (idb or q[:2]) + struct.pack(
            ">HHHHH", flags, qd, an, 0, 0) + preg \
            + cuerpo_extra
        return struct.pack(">H", len(cuerpo)) + cuerpo
    corre("v190 QR=0",
          lambda q: respuesta(q, flags=0x0180,
                              respuestas=[rr(puntero)]),
          "0 3001")
    corre("v190 id ajeno",
          lambda q: crudo(q, idb=b"\x12\x34",
                          cuerpo_extra=rr(puntero)),
          "0 3001")
    corre("v190 rcode NXDOMAIN",
          lambda q: respuesta(q, flags=0x8183,
                              respuestas=[rr(puntero)]),
          "0 3005")
    corre("v190 ancount mayor",
          lambda q: crudo(q, an=2,
                          cuerpo_extra=rr(puntero)),
          "0 3003")
    corre("v190 rdlen truncado",
          lambda q: crudo(
              q, cuerpo_extra=puntero + struct.pack(
                  ">HHIH", 1, 1, 300, 4) + b"\x01\x02"),
          "0 3003")
    corre("v190 ancount cero",
          lambda q: crudo(q, an=0), "0 3004")
    corre("v190 qdcount cero",
          lambda q: crudo(q, qd=0,
                          cuerpo_extra=rr(puntero)),
          "0 3002")
    corre("v190 pregunta qtype TXT",
          lambda q: crudo(
              q, preg=nombre_dns + struct.pack(
                  ">HH", 16, 1),
              cuerpo_extra=rr(puntero)),
          "0 3002")


def main():
    try:
        seccion_despliegue()
        seccion_archivo()
        seccion_red()
        seccion_compuerta()
        seccion_dns()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print("VERIFICACION v190 FRENTE OK "
          "(sin verde global)")


if __name__ == "__main__":
    main()
