#!/usr/bin/env python3
# void v128: anti-replay persistente ante
# reinicio, rollback y concurrencia, sin op
# nuevo ni programa de catalogo nuevo.
# confianza/testigo.py es la compuerta del
# operador con ancla fuera del snapshot del
# servidor: cadena append-only con secuencia
# monotonica y HMAC-SHA256 que ancla foto
# VOID-IDS firmada (secuencia+sha256), recibo
# firmado y huella del reto ejecutado; bajo
# flock comprobar+ejecutar+anclar, rollback
# y reto ya anclado vetan sin ejecutar.
# valida.py corre la insignia: reto pendiente
# sobrevive reinicio IdP y se consume una
# vez, replay tras reinicio codigo 3,
# rollback del cwd del servidor cazado sin
# aplicar, 6 compuertas efimeras concurrentes
# exactamente una ejecucion, rollback
# efimero vetado por el ancla. Esta
# verificacion suma lo que valida no afirma:
# kill -9 al IdP con reto pendiente y tras
# ejecutar, concurrencia servidor-servidor
# eco/idp-tls-par x6 misma aprobacion (una
# ejecuta, cinco replay codigo 3, estado
# firmado consistente), bypass directo sin
# testigo contra servidor restaurado (el
# replay resucita: prevencion solo en la
# compuerta), rollback tambien del ancla (el
# testigo cae: sin ancla monotona externa
# restaurar TODO es imposible de resistir),
# cadena alterada exit 9, cola truncada solo
# cazada con cabeza fijada, y iam-efimero
# directo multi-proceso no seguro (conteo
# real impreso, sin afirmar exactamente una).
# Mantiene catalogo/cuenta v127, cadena de
# rotacion y firma del manifiesto v127/v128
# verificadas independiente con pow y
# openssl, punto fijo x86 y ARM simulador.
# Sin emojis.
import ast, hashlib, json, os, shutil, signal
import socket, ssl, statistics, subprocess, sys
import tempfile, threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco
import hace_firma as hf
import hace_iam_csv as hc
import hace_iam_idp as hi
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 131, len(entradas)
assert cuenta["bytes_signos"] == 9250350, cuenta
assert cuenta["programas_signos"] == 131, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("regresion v127: mismo catalogo y misma "
      "cuenta, v128 no agrega programa ni signos")

# Paquete confianza: 9 archivos UTF-8 sin PDF,
# valida.py y testigo.py solo biblioteca
# estandar y sin importar el proyecto.
nombres = sorted(os.listdir(CONF))
assert nombres == ["MANIFIESTO.firma",
                   "MANIFIESTO.json", "README.md",
                   "REVOCADAS.firma",
                   "REVOCADAS.json",
                   "ROTACION.firmas",
                   "ROTACION.json", "testigo.py",
                   "valida.py"], nombres
total_conf = 0
for nombre in nombres:
    datos = open(os.path.join(CONF, nombre),
                 "rb").read()
    datos.decode("utf-8")
    assert not datos.startswith(b"%PDF"), nombre
    total_conf += len(datos)
for herramienta in ("valida.py", "testigo.py"):
    fuente = open(os.path.join(CONF, herramienta),
                  encoding="utf-8").read()
    importados = set()
    for nodo in ast.walk(ast.parse(fuente)):
        if isinstance(nodo, ast.Import):
            importados.update(a.name.split(".")[0]
                              for a in nodo.names)
        elif isinstance(nodo, ast.ImportFrom):
            importados.add(
                (nodo.module or "").split(".")[0])
    assert importados <= {
        "datetime", "fcntl", "hashlib", "hmac",
        "json", "os", "secrets", "shutil", "socket",
        "struct", "subprocess", "sys", "tempfile",
        "time"}, (herramienta, importados)
    print(f"{herramienta} importa solo "
          f"{sorted(importados)}")
print(f"confianza/: {nombres}, {total_conf} B en "
      f"total, UTF-8 sin PDF")

# Manifiesto v128: hashes recalculados aqui,
# testigo y par dentro, privadas/recibo fuera.
manifiesto = json.load(open(
    os.path.join(CONF, "MANIFIESTO.json"),
    encoding="utf-8"))
assert manifiesto["version"] == 128
rutas = [e["ruta"] for e in manifiesto["archivos"]]
for clave in ("eco/iam-efimero",
              "eco/aprueba-efimero", "eco/idp-tls",
              "eco/iam-idp-tls", "eco/idp-tls-par",
              "eco/idp-tls-par.signos",
              "confianza/valida.py",
              "confianza/testigo.py",
              "confianza/README.md",
              "confianza/ROTACION.json",
              "confianza/REVOCADAS.json",
              "eco/verifica_v128.py"):
    assert clave in rutas, clave
assert "RECIBO.md" not in rutas
assert not any("privada" in r for r in rutas), rutas
assert not any("retirada" in r for r in rutas), rutas
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
print(f"manifiesto v128: {len(rutas)} archivos clave "
      f"con sha256/tamano exactos; testigo.py e "
      f"idp-tls-par dentro, privadas fuera")


def lee_campos(ruta):
    campos = {}
    for linea in open(ruta, encoding="utf-8"):
        linea = linea.strip()
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.split("=", 1)
            campos[k.strip()] = v.strip()
    return campos


def em_pkcs1(mensaje):
    sufijo = bytes.fromhex(
        "3031300d060960864801650304020105000420")
    return (b"\x00\x01" + b"\xff" * 202 + b"\x00"
            + sufijo
            + hashlib.sha256(mensaje).digest())


def verifica_pow(n, e, hexfirma, mensaje):
    assert pow(int(hexfirma, 16), e, n).to_bytes(
        256, "big") == em_pkcs1(mensaje)


def canonico(datos):
    return json.dumps(
        datos, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")


# Cadena de rotacion v127 + firma del
# manifiesto v128 verificadas independiente.
rotacion = json.load(open(
    os.path.join(CONF, "ROTACION.json"),
    encoding="utf-8"))
entrada = rotacion["cadena"][0]
assert entrada["epoca"] == 1
n_desde = int(entrada["desde_publica"]["n"], 16)
e_desde = int(entrada["desde_publica"]["e"])
n_hasta = int(entrada["hasta_publica"]["n"], 16)
e_hasta = int(entrada["hasta_publica"]["e"])
huella_vigente = entrada["hasta_huella"]
bloque = {}
for linea in open(os.path.join(CONF, "ROTACION.firmas"),
                  encoding="utf-8"):
    linea = linea.strip()
    if linea and not linea.startswith("#"):
        k, v = linea.split("=", 1)
        bloque[k.strip()] = v.strip()
mensaje_rot = b"VOID-ROT1\n" + canonico(entrada)
verifica_pow(n_desde, e_desde, bloque["firma_vieja"],
             mensaje_rot)
verifica_pow(n_hasta, e_hasta, bloque["firma_nueva"],
             mensaje_rot)
revocadas_bytes = open(
    os.path.join(CONF, "REVOCADAS.json"), "rb").read()
campos_rev = lee_campos(
    os.path.join(CONF, "REVOCADAS.firma"))
verifica_pow(n_hasta, e_hasta, campos_rev["firma"],
             b"VOID-REV1\n" + revocadas_bytes)
manifiesto_bytes = open(
    os.path.join(CONF, "MANIFIESTO.json"), "rb").read()
firma_campos = lee_campos(
    os.path.join(CONF, "MANIFIESTO.firma"))
assert firma_campos["clave_publica_sha256"] \
    == huella_vigente
assert firma_campos["epoca"] == "1"
assert firma_campos["manifiesto_sha256"] == \
    hashlib.sha256(manifiesto_bytes).hexdigest()
verifica_pow(n_hasta, e_hasta, firma_campos["firma"],
             b"VOID-MAN1\n" + manifiesto_bytes)
if shutil.which("openssl"):
    def _len(x):
        if x < 128:
            return bytes([x])
        b = x.to_bytes((x.bit_length() + 7) // 8, "big")
        return bytes([128 + len(b)]) + b

    def _tlv(t, c):
        return bytes([t]) + _len(len(c)) + c

    def _entero(v):
        b = v.to_bytes((v.bit_length() + 7) // 8, "big")
        if b[0] & 128:
            b = b"\x00" + b
        return _tlv(2, b)

    spki = _tlv(0x30, _tlv(0x30, bytes.fromhex(
        "06092a864886f70d0101010500")) + _tlv(
        3, b"\x00" + _tlv(0x30, _entero(n_hasta)
                          + _entero(e_hasta))))
    with tempfile.TemporaryDirectory() as td:
        open(os.path.join(td, "pub.der"),
             "wb").write(spki)
        open(os.path.join(td, "firma.bin"), "wb").write(
            bytes.fromhex(firma_campos["firma"]))
        open(os.path.join(td, "mensaje.bin"),
             "wb").write(b"VOID-MAN1\n"
                         + manifiesto_bytes)
        subprocess.run(
            ["openssl", "pkey", "-pubin", "-inform",
             "DER", "-in", os.path.join(td, "pub.der"),
             "-out", os.path.join(td, "pub.pem")],
            check=True, capture_output=True)
        r = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify",
             os.path.join(td, "pub.pem"), "-signature",
             os.path.join(td, "firma.bin"),
             os.path.join(td, "mensaje.bin")],
            capture_output=True, text=True)
        assert r.returncode == 0 and "Verified OK" \
            in r.stdout, (r.returncode, r.stdout,
                          r.stderr)
    print("openssl dgst -sha256 -verify manifiesto "
          "v128 firma vigente: Verified OK")
print(f"cadena rotacion epoca 1 y firma manifiesto "
      f"v128 verificadas independiente, vigente "
      f"{huella_vigente[:16]}..., manifiesto sha256 "
      f"{firma_campos['manifiesto_sha256'][:16]}...")


def corre_valida(raiz):
    t0 = time.perf_counter()
    r = subprocess.run(
        [sys.executable,
         os.path.join(raiz, "confianza", "valida.py")],
        capture_output=True, text=True, timeout=600)
    ms = (time.perf_counter() - t0) * 1000
    return r, json.loads(r.stdout), ms


corridas = []
for i in range(3):
    r, datos, ms = corre_valida(RAIZ)
    assert r.returncode == 0, (r.returncode, datos)
    assert datos["ok"] is True
    assert datos["version"] == 128
    assert datos["manifiesto"]["archivos"] == len(rutas)
    assert datos["cadena"]["fib"] == 75025
    fijo = datos["punto_fijo_x86"]
    assert fijo["byte_a_byte"] is True
    assert fijo["bytes"] == 191999, fijo
    ins = datos["insignia_iam"]
    assert ins["veto_exit"] == 7
    assert ins["ejecucion_exit"] == 0
    assert ins["replay_exit"] == 7
    idp = datos["insignia_idp_tls"]
    assert idp["ejecucion_exit"] == 0
    assert idp["replay_codigo"] == 3
    assert idp["resumen_servidor"] == [7, 7, 3, 2, 9]
    ar = datos["antireplay_persistente"]
    ri = ar["reinicio_idp"]
    assert ri["reto_pendiente_sobrevive"] is True
    assert ri["ejecucion_exit"] == 0
    assert ri["foto_secuencia_antes"] == 1
    assert ri["foto_secuencia"] == 2
    assert ri["replay_tras_reinicio_exit"] == 7
    assert ri["replay_tras_reinicio_codigo"] == 3
    assert ri["recibo_intacto"] is True
    rb = ar["rollback_idp"]
    assert rb["compuerta_exit"] == 7
    assert rb["foto_secuencia_rollback"] == 1
    assert rb["foto_secuencia_maxima_anclada"] == 2
    assert rb["directorio_sin_aplicar"] is True
    cc = ar["concurrencia_compuerta_efimera"]
    assert cc == {"intentos": 6, "ejecutadas": 1,
                  "vetadas": 5}, cc
    ef = ar["efimero"]
    assert ef["reto_pendiente_sobrevive_proceso"]
    assert ef["replay_directo_exit"] == 7
    assert ef["rollback_compuerta_exit"] == 7
    assert ef["recibo_centinela_intacto"] is True
    cad = ar["cadena"]
    assert cad["verificada"] is True
    assert cad["foto_secuencia_maxima"] == 2
    assert cad["retos_ejecutados"] == 2
    assert cad["entradas"] == 5, cad
    assert len(ar["limites"]) == 3
    corridas.append((datos, ms))
mediana = statistics.median(ms for _, ms in corridas)
ar = corridas[0][0]["antireplay_persistente"]
print(f"valida.py x3 ok v128: insignias IAM e IdP "
      f"TLS intactas, anti-replay reinicio reto "
      f"pendiente sobrevive y consume una vez "
      f"(foto 1->2), replay tras reinicio exit 7 "
      f"codigo 3, rollback compuerta exit 7 foto "
      f"seq 1 contra maxima anclada 2 sin aplicar, "
      f"concurrencia compuerta efimera x6 "
      f"exactamente 1 ejecutada 5 vetadas, "
      f"rollback efimero exit 7 centinela intacto, "
      f"cadena testigo {ar['cadena']['entradas']} "
      f"entradas cabeza "
      f"{ar['cadena']['cabeza'][:16]}... verificada")
print(f"tiempos valida.py proceso entero: "
      f"{[round(ms, 1) for _, ms in corridas]} ms, "
      f"mediana {mediana:.1f} ms (v127 1557.9 ms: "
      f"la insignia anti-replay cuesta el resto); "
      f"etapa ms {ar['tiempos_ms']}")

# Copia sin privadas de manifiesto: valida ok
# y alteraciones clave fail-closed sin
# insignias.
with tempfile.TemporaryDirectory() as td:
    for rel in rutas + ["eco/clave-privada.txt",
                        "eco/clave-idp-privada.txt",
                        "eco/tls-clave.pem"]:
        destino = os.path.join(td, rel)
        os.makedirs(os.path.dirname(destino),
                    exist_ok=True)
        shutil.copy(os.path.join(RAIZ, rel), destino)
    for nombre in ("MANIFIESTO.json", "MANIFIESTO.firma"):
        shutil.copy(os.path.join(CONF, nombre),
                    os.path.join(td, "confianza", nombre))
    assert not os.path.exists(os.path.join(
        td, "eco", "clave-manifiesto-privada.txt"))
    r, datos, _ = corre_valida(td)
    assert r.returncode == 0 and datos["ok"] is True, \
        datos

    def falla_sin_insignia(aguja):
        r, datos, _ = corre_valida(td)
        assert r.returncode == 1 \
            and datos["ok"] is False, datos
        assert aguja in datos["error"], datos
        assert "antireplay_persistente" not in datos
        assert "insignia_idp_tls" not in datos
        return datos["error"]

    for rel, aguja in (
            ("confianza/testigo.py", "testigo.py"),
            ("eco/idp-tls-par", "idp-tls-par")):
        ruta = os.path.join(td, rel)
        original = open(ruta, "rb").read()
        alterado = bytearray(original)
        alterado[len(alterado) // 2] ^= 1
        open(ruta, "wb").write(alterado)
        err = falla_sin_insignia(aguja)
        print(f"  alterado {rel}: {err[:80]}")
        open(ruta, "wb").write(original)
    os.remove(os.path.join(td, "confianza",
                           "MANIFIESTO.firma"))
    err = falla_sin_insignia("sin firma")
    print(f"  firma ausente: {err[:80]}")
    shutil.copy(os.path.join(CONF, "MANIFIESTO.firma"),
                os.path.join(td, "confianza",
                             "MANIFIESTO.firma"))
    r, datos, _ = corre_valida(td)
    assert r.returncode == 0 and datos["ok"] is True
print("copia sin privadas de manifiesto: valida ok; "
      "testigo.py o idp-tls-par alterados y firma "
      "ausente -> exit 1 nombrando la causa sin "
      "insignias; restaurado vuelve a pasar")

# Escenarios directos con procesos reales.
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
SERVIDOR = os.path.join(ECO, "idp-tls")
CLIENTE = os.path.join(ECO, "iam-idp-tls")
APRUEBA = os.path.join(ECO, "aprueba-efimero")
IAM = os.path.join(ECO, "iam-efimero")
TESTIGO = os.path.join(CONF, "testigo.py")


def escribe(ruta, datos, modo=None):
    with open(ruta, "wb") as f:
        f.write(datos)
    if modo:
        os.chmod(ruta, modo)


def palabras(datos):
    return [int.from_bytes(datos[i:i + 8], "little")
            for i in range(0, len(datos), 8)]


class SesionIdP:
    # Servidor idp-tls en cwd propio reutilizable
    # entre reinicios, cliente y aprobador en
    # otros cwd, ancla testigo separada.
    def __init__(self, td):
        self.srv = os.path.join(td, "srv")
        self.cli = os.path.join(td, "cli")
        self.apr = os.path.join(td, "apr")
        self.ancla = os.path.join(td, "ancla")
        for d in (self.srv, self.cli, self.apr):
            os.makedirs(d)
        escribe(os.path.join(self.srv, "usuarios.csv"),
                CSV)
        escribe(os.path.join(self.cli, "usuarios.csv"),
                CSV)
        escribe(os.path.join(self.cli, "recibo.bin"),
                CENTINELA)
        escribe(os.path.join(
            self.cli, "void-externa.revoca"), b"")
        escribe(os.path.join(self.srv, "tls-clave.pem"),
                open(os.path.join(ECO, "tls-clave.pem"),
                     "rb").read(), 0o600)
        escribe(os.path.join(self.srv, "clave-idp.txt"),
                open(os.path.join(
                    ECO, "clave-idp-privada.txt"),
                    "rb").read(), 0o600)
        self.proc = None

    def arranca(self, conexiones):
        escribe(os.path.join(self.srv, "idp.cfg"),
                b"VOID-IDP-TLS1\n"
                + str(conexiones).encode()
                + b"\n18447\nusuarios.csv\n"
                  b"clave-idp.txt\nidp-estado.bin\n"
                  b"tls-clave.pem\n")
        self.proc = subprocess.Popen(
            [SERVIDOR, "idp.cfg"], cwd=self.srv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        linea = self.proc.stdout.readline()
        assert linea.strip() == "18447", linea
        return self.proc

    def mata(self):
        self.proc.send_signal(signal.SIGKILL)
        self.proc.communicate(timeout=60)
        assert self.proc.returncode == -signal.SIGKILL
        self.proc = None

    def cierra(self):
        out, err = self.proc.communicate(timeout=120)
        assert self.proc.returncode == 0, (out, err)
        self.proc = None
        return [int(x) for x in out.split()]

    def cliente(self, modo):
        escribe(os.path.join(self.cli, "iam.cfg"),
                b"VOID-IAM-IDP-TLS1\n"
                + str(modo).encode()
                + b"\nusuarios.csv\npropuesta.bin\n"
                  b"aprueba.bin\nrevoca.bin\n"
                  b"recibo.bin\nestado.bin\n")
        r = subprocess.run([CLIENTE, "iam.cfg"],
                           cwd=self.cli,
                           capture_output=True,
                           text=True, timeout=120)
        return r.returncode, [int(x) for x in
                              r.stdout.split()]

    def testigo(self, *args):
        r = subprocess.run(
            [sys.executable, TESTIGO] + list(args),
            capture_output=True, text=True,
            timeout=120)
        return r.returncode, json.loads(r.stdout)

    def firma_reto(self):
        reto = open(os.path.join(
            self.cli, "propuesta.bin"), "rb").read()
        escribe(os.path.join(self.apr,
                             "propuesta.bin"), reto)
        escribe(os.path.join(self.apr, "clave.txt"),
                open(os.path.join(
                    ECO, "clave-privada.txt"),
                    "rb").read(), 0o600)
        escribe(os.path.join(self.apr, "firma.cfg"),
                b"VOID-APRUEBA-EFIMERO1\n"
                b"propuesta.bin\nclave.txt\n"
                b"aprueba.bin\n")
        r = subprocess.run([APRUEBA, "firma.cfg"],
                           cwd=self.apr,
                           capture_output=True,
                           text=True, timeout=120)
        assert r.returncode == 0, r.stdout
        escribe(os.path.join(self.cli, "aprueba.bin"),
                open(os.path.join(
                    self.apr, "aprueba.bin"),
                    "rb").read())
        return reto

    def lee_cli(self, nombre):
        ruta = os.path.join(self.cli, nombre)
        return (open(ruta, "rb").read()
                if os.path.exists(ruta) else None)


# Kill -9: reto pendiente y ejecucion sobreviven
# muerte dura del servidor; replay codigo 3.
with tempfile.TemporaryDirectory() as td:
    s = SesionIdP(td)
    s.arranca(10)
    codigo, salida = s.cliente(1)
    assert codigo == 7 and salida[1] == 1
    s.mata()
    s.firma_reto()
    s.arranca(10)
    codigo, salida = s.cliente(1)
    assert codigo == 0 and salida[1] == 0, salida
    recibo = s.lee_cli("recibo.bin")
    assert recibo[:8] == b"VOID-IDR"
    assert hi.valida_recibo(recibo) is not None
    s.mata()
    s.arranca(2)
    codigo, salida = s.cliente(1)
    assert codigo == 7 and salida[1] == 3, salida
    assert s.lee_cli("recibo.bin") == recibo
    codigo, salida = s.cliente(2)
    assert codigo == 0 and salida[9] == 2, salida
    foto = s.lee_cli("estado.bin")
    assert hi.valida_foto(foto)["secuencia"] == 2
    resumen = s.cierra()
print(f"kill -9 IdP: reto pendiente sobrevive muerte "
      f"dura y ejecuta una vez tras reiniciar, "
      f"segundo kill -9 y replay exit 7 codigo 3 "
      f"con recibo intacto, foto aplicada seq 2 "
      f"firma verificada, resumen {resumen}")

# Bypass directo + rollback del ancla + cadena
# alterada/truncada: los limites demostrados.
with tempfile.TemporaryDirectory() as td:
    s = SesionIdP(td)
    codigo, datos = s.testigo("init", "--ancla",
                              s.ancla)
    assert codigo == 0, datos
    s.arranca(2)
    codigo, datos = s.testigo(
        "consulta-idp", "--ancla", s.ancla,
        "--cwd", s.cli, "--cliente", CLIENTE)
    assert codigo == 0 \
        and datos["foto_secuencia"] == 0, datos
    codigo, salida = s.cliente(1)
    assert codigo == 7
    resumen = s.cierra()
    s.firma_reto()
    snap_srv = os.path.join(td, "snap-srv")
    snap_ancla = os.path.join(td, "snap-ancla")
    shutil.copytree(s.srv, snap_srv)
    shutil.copytree(s.ancla, snap_ancla)
    s.arranca(3)
    codigo, datos = s.testigo(
        "ejecuta-idp", "--ancla", s.ancla,
        "--cwd", s.cli, "--cliente", CLIENTE)
    assert codigo == 0 \
        and datos["foto_secuencia"] == 2, datos
    s.cierra()
    recibo = s.lee_cli("recibo.bin")
    codigo, cadena = s.testigo("verifica", "--ancla",
                               s.ancla)
    assert codigo == 0 and cadena["entradas"] == 3
    cabeza = cadena["cabeza"]

    # Rollback servidor + compuerta: cazado.
    shutil.rmtree(s.srv)
    shutil.copytree(snap_srv, s.srv)
    s.arranca(1)
    codigo, datos = s.testigo(
        "ejecuta-idp", "--ancla", s.ancla,
        "--cwd", s.cli, "--cliente", CLIENTE)
    assert codigo == 7 \
        and "rollback detectado" in datos["error"], \
        datos
    s.cierra()
    print("rollback servidor por compuerta: exit 7 "
          "rollback detectado, sin ejecutar")

    # Bypass directo sin testigo contra el mismo
    # servidor restaurado: el replay resucita.
    # Prevencion solo en la compuerta, declarado.
    s.arranca(1)
    codigo, salida = s.cliente(1)
    assert codigo == 0 and salida[1] == 0, salida
    s.cierra()
    print("bypass directo sin testigo contra servidor "
          "restaurado: exit 0, el replay resucita "
          "(limite declarado, no prevencion "
          "servidor)")

    # Rollback tambien del ancla: el testigo cae.
    shutil.rmtree(s.srv)
    shutil.copytree(snap_srv, s.srv)
    shutil.rmtree(s.ancla)
    shutil.copytree(snap_ancla, s.ancla)
    s.arranca(3)
    codigo, datos = s.testigo(
        "ejecuta-idp", "--ancla", s.ancla,
        "--cwd", s.cli, "--cliente", CLIENTE)
    assert codigo == 0, datos
    s.cierra()
    print("rollback servidor+ancla: compuerta exit 0, "
          "el testigo cae (sin ancla monotona "
          "externa restaurar TODO es imposible de "
          "resistir, declarado)")

    # Cadena alterada: HMAC caza, exit 9.
    ruta_cadena = os.path.join(
        s.ancla, "testigo-cadena.jsonl")
    original = open(ruta_cadena, "rb").read()
    alterada = bytearray(original)
    i = alterada.index(b"ejecucion-idp")
    alterada[i] ^= 1
    open(ruta_cadena, "wb").write(alterada)
    codigo, datos = s.testigo("verifica", "--ancla",
                              s.ancla)
    assert codigo == 9 and not datos["ok"], datos
    print(f"cadena alterada: verifica exit 9 "
          f"{datos['error'][:70]}")
    # Cola truncada: sin cabeza fijada pasa
    # (limite), con cabeza fijada exit 7.
    lineas = original.splitlines(keepends=True)
    open(ruta_cadena, "wb").write(b"".join(lineas[:-1]))
    codigo, datos = s.testigo("verifica", "--ancla",
                              s.ancla)
    assert codigo == 0 and datos["entradas"] == 2, \
        datos
    codigo, datos = s.testigo(
        "verifica", "--ancla", s.ancla,
        "--cabeza", cabeza)
    assert codigo == 7 and not datos["ok"], datos
    open(ruta_cadena, "wb").write(original)
    codigo, datos = s.testigo(
        "verifica", "--ancla", s.ancla,
        "--cabeza", cabeza)
    assert codigo == 0, datos
    print("cola truncada: sin cabeza fijada verifica "
          "pasa (limite), con --cabeza exit 7; "
          "restaurada verifica ok")

# Concurrencia servidor-servidor: idp-tls-par x6
# misma aprobacion directo TLS, exactamente una.
mano = [(1, "ana", 10, 1, 1, 0, 1),
        (2, "beto.admin", 90, 1, 3, 120, 2),
        (3, "cora-ops", 85, 1, 1, 95, 0),
        (4, "dario_9", 20, 1, 2, 200, 0),
        (5, "elena", 95, 1, 4, 0, 1),
        (6, "fabio", 88, 1, 2, 3, 7),
        (7, "gala", 10, 0, 1, 30, 3),
        (8, "hugo", 10, 0, 3, 30, 0),
        (9, "ines", 79, 1, 4, 89, 4)]
n_apr, e_apr, d_apr = hf.lee_llave()
contenido = hi.contenido_de(mano)
PUERTO_PAR = 18448
with tempfile.TemporaryDirectory() as td:
    srv = os.path.join(td, "srv")
    os.makedirs(srv)
    escribe(os.path.join(srv, "usuarios.csv"),
            hc.empaqueta_csv(mano))
    escribe(os.path.join(srv, "tls-clave.pem"),
            open(os.path.join(ECO, "tls-clave.pem"),
                 "rb").read(), 0o600)
    escribe(os.path.join(srv, "clave-idp.txt"),
            open(os.path.join(
                ECO, "clave-idp-privada.txt"),
                "rb").read(), 0o600)
    escribe(os.path.join(srv, "idp.cfg"),
            f"VOID-IDP-TLS-PAR1\n8\n4\n{PUERTO_PAR}\n"
            "usuarios.csv\nclave-idp.txt\n"
            "idp-estado.bin\ntls-clave.pem\n".encode())
    proc = subprocess.Popen(
        [os.path.join(ECO, "idp-tls-par"), "idp.cfg"],
        cwd=srv, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True)
    linea = proc.stdout.readline()
    assert linea.strip() == str(PUERTO_PAR), linea

    def directo(op, cont=b"", aprobacion=b""):
        datos = hi.peticion(op, cont, aprobacion)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        crudo = socket.create_connection(
            ("127.0.0.1", PUERTO_PAR), timeout=60)
        s = ctx.wrap_socket(crudo,
                            server_hostname="void")
        s.sendall(datos)
        resp = b""
        while len(resp) < 96:
            trozo = s.recv(65536)
            assert trozo, "EOF en cabecera"
            resp += trozo
        total = 96 + palabras(resp[:96])[3]
        while len(resp) < total:
            trozo = s.recv(65536)
            assert trozo, "EOF en payload"
            resp += trozo
        try:
            s.unwrap()
        except (ssl.SSLError, OSError):
            pass
        s.close()
        return hi.respuesta(resp)

    r = directo(1, contenido)
    assert r["codigo"] == hi.COD_RETO, r
    reto = r["payload"]
    aprobacion = reto + hi._firma_bloque(
        reto, n_apr, d_apr)
    resultados = [None] * 6
    errores = []

    def corre(i):
        try:
            resultados[i] = directo(
                2, contenido, aprobacion)
        except Exception as ex:
            errores.append(ex)

    t0 = time.perf_counter()
    hilos = [threading.Thread(target=corre, args=(i,))
             for i in range(6)]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    ms_par = (time.perf_counter() - t0) * 1000
    assert not errores, errores
    codigos = sorted((x["codigo"], x["ejecutadas"])
                     for x in resultados)
    assert codigos == [(0, 7)] + [(3, 0)] * 5, codigos
    ganador = [x for x in resultados
               if x["codigo"] == 0][0]
    assert ganador["payload"] == hi.recibo_de(mano,
                                              reto)
    r = directo(4)
    assert r["codigo"] == hi.COD_CONSULTA
    assert hi.valida_foto(r["payload"])[
        "secuencia"] == 2
    out, err = proc.communicate(timeout=120)
    assert proc.returncode == 0, (out, err)
    lineas = [int(x) for x in out.split()]
    estado = hi.valida_estado(open(
        os.path.join(srv, "idp-estado.bin"),
        "rb").read())
    assert estado is not None
    assert estado["secuencia"] == 2
    assert estado["pendiente_estado"] == 3
print(f"concurrencia idp-tls-par x6 misma aprobacion: "
      f"exactamente 1 ejecuta 7, 5 replay codigo 3, "
      f"foto seq 2, estado firmado consistente "
      f"(secuencia 2, consumida), resumen {lineas}, "
      f"{ms_par:.0f} ms pared")

# Hueco directo multi-proceso iam-efimero: se
# mide y se declara, no se afirma seguridad.
with tempfile.TemporaryDirectory() as td:
    escribe(os.path.join(td, "usuarios.csv"), CSV)
    escribe(os.path.join(
        td, "iam-efimero-recibo.bin"), CENTINELA)
    r = subprocess.run(
        [IAM, os.path.join(td, "usuarios.csv")],
        cwd=td, capture_output=True, text=True,
        timeout=120)
    assert r.returncode == 7
    escribe(os.path.join(td, "clave.txt"),
            open(os.path.join(ECO, "clave-privada.txt"),
                 "rb").read(), 0o600)
    escribe(os.path.join(td, "firma.cfg"),
            b"VOID-APRUEBA-EFIMERO1\n"
            b"iam-efimero-propuesta.bin\nclave.txt\n"
            b"iam-efimero-aprueba.bin\n")
    r = subprocess.run([APRUEBA, "firma.cfg"], cwd=td,
                       capture_output=True, text=True,
                       timeout=120)
    assert r.returncode == 0
    procs = [subprocess.Popen(
        [IAM, os.path.join(td, "usuarios.csv")],
        cwd=td, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True)
        for _ in range(8)]
    codigos = sorted(p.communicate(timeout=120)
                     and p.returncode for p in procs)
    ejecutadas = codigos.count(0)
    assert ejecutadas >= 1, codigos
print(f"iam-efimero directo multi-proceso x8 mismo "
      f"cwd: {ejecutadas} ejecuciones exit 0 de 8 "
      f"(codigos {codigos}); NO es seguro sin "
      f"compuerta, ruta segura testigo o IdP "
      f"servidor, declarado")

# Punto fijo x86 directo.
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
assert len(elf_fijo) == 191999, len(elf_fijo)
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B byte a byte")

# Punto fijo ARM gen1==gen2==gen3 en simulador.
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
with open("/tmp/sim_arm64_v128.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v128",
                "/tmp/sim_arm64_v128.c"], check=True)
SIM = "/tmp/sim_arm64_v128"
VOIDC_ARM64 = os.path.join(ECO, "voidc-arm64")
VOIDC_ARM = os.path.join(ECO, "voidc-arm")


def compila_con(compilador, grafo, nombre):
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, nombre)
        with open(ruta, "wb") as f:
            f.write(grafo)
        r = subprocess.run([SIM, compilador, ruta],
                           capture_output=True,
                           timeout=600)
        assert r.returncode == 0, (nombre,
                                   r.returncode)
        return open(ruta, "rb").read()


grafo_propio = hs.grafo()
r = subprocess.run([SIM, VOIDC_ARM64],
                   input=grafo_propio,
                   capture_output=True, timeout=600)
assert r.returncode == 0, r.returncode
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 101376, len(gen1)
assert gen1 == open(VOIDC_ARM, "rb").read()
actual = gen1
for nombre in ("gen2", "gen3"):
    with tempfile.TemporaryDirectory() as td:
        compilador = os.path.join(td, "voidc-arm")
        with open(compilador, "wb") as f:
            f.write(actual)
        os.chmod(compilador, 0o755)
        siguiente = compila_con(
            compilador, grafo_propio, "propio.grafo")
    assert siguiente == gen1, nombre
    actual = siguiente
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()} "
      f"(simulador, no hardware)")

print("VERIFICACION v128 OK")
