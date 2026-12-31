#!/usr/bin/env python3
# void v126: manifiesto firmado, sin op nuevo
# ni programa de catalogo nuevo. El paquete
# confianza/ (README + MANIFIESTO.json +
# MANIFIESTO.firma + valida.py solo biblioteca
# estandar) firma el manifiesto con clave
# dedicada RSA-2048/SHA-256 PKCS#1 v1.5 sobre
# VOID-MAN1 + bytes exactos del manifiesto:
# publica eco/clave-manifiesto-publica.txt en
# el manifiesto y huella fijada en valida.py,
# privada fuera del manifiesto con 0600 demo
# local sin HSM. valida.py verifica la firma
# ANTES de hashes e insignias, fail-closed, e
# imprime huella de clave publica y de
# manifiesto pa' contraste por canal aparte.
# Sigue corriendo insignia IAM efimera real e
# insignia IdP TLS real de v125. Esta
# verificacion corre el paquete tres veces
# (mediana), y en una copia del arbol sin la
# privada de manifiesto prueba: copia limpia
# pasa, byte alterado en fib nombra el archivo,
# manifiesto alterado sin refirmar falla por
# firma, firma alterada falla, firma ausente
# falla, firma de otra clave falla y otra
# clave completa (publica + manifiesto
# regenerado + firma de esa clave) falla por
# la huella fijada; en todos los fallos sin
# correr insignias. Mantiene catalogo/cuenta
# y punto fijo x86/ARM (ARM en simulador,
# patron verifica_v125). Honesto: si el arbol
# entero viene de una fuente la firma solo
# prueba consistencia, autenticidad exige
# huella por canal aparte; privada demo sin
# HSM sin rotacion/revocacion, IdP loopback
# puerto fijo, sin auditoria externa.
# Sin emojis.
import ast, hashlib, json, os, shutil, statistics
import subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 131, len(entradas)
assert cuenta["bytes_signos"] == 9250350, cuenta
assert cuenta["programas_signos"] == 131, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
assert por_nombre["eco/voidc-wasm"]["bytes"] == 39371
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("regresion v125: mismo catalogo y misma "
      "cuenta, v126 no agrega programa ni signos")

# Paquete ligero: tres archivos UTF-8, sin PDF,
# valida.py solo biblioteca estandar y sin
# importar el proyecto que valida.
nombres = sorted(os.listdir(CONF))
assert nombres == ["MANIFIESTO.firma",
                   "MANIFIESTO.json", "README.md",
                   "valida.py"], nombres
total_conf = 0
for nombre in nombres:
    datos = open(os.path.join(CONF, nombre),
                 "rb").read()
    datos.decode("utf-8")
    assert not datos.startswith(b"%PDF"), nombre
    total_conf += len(datos)
assert total_conf < 65536, total_conf
fuente = open(os.path.join(CONF, "valida.py"),
              encoding="utf-8").read()
importados = set()
for nodo in ast.walk(ast.parse(fuente)):
    if isinstance(nodo, ast.Import):
        importados.update(a.name.split(".")[0]
                          for a in nodo.names)
    elif isinstance(nodo, ast.ImportFrom):
        importados.add((nodo.module or "").split(".")[0])
assert importados <= {"hashlib", "json", "os",
                      "shutil", "socket", "struct",
                      "subprocess", "sys",
                      "tempfile", "time"}, importados
print(f"confianza/: {nombres}, {total_conf} B en "
      f"total, UTF-8 sin PDF; valida.py importa "
      f"solo {sorted(importados)}")

# Manifiesto: hashes recalculados aqui, rutas
# clave presentes, recibo y privada fuera.
manifiesto = json.load(open(
    os.path.join(CONF, "MANIFIESTO.json"),
    encoding="utf-8"))
assert manifiesto["version"] == 126
assert manifiesto["algoritmo"] == "sha256"
rutas = [e["ruta"] for e in manifiesto["archivos"]]
for clave in ("ejemplos/signos",
              "ejemplos/voidc-auto",
              "ejemplos/voidc.signos",
              "ejemplos/fib.signos",
              "eco/iam-efimero",
              "eco/aprueba-efimero",
              "eco/idp-tls",
              "eco/iam-idp-tls",
              "eco/idp-tls.signos",
              "eco/iam-idp-tls.signos",
              "eco/clave-idp-publica.txt",
              "eco/clave-manifiesto-publica.txt",
              "confianza/valida.py",
              "confianza/README.md",
              "eco/verifica_v126.py"):
    assert clave in rutas, clave
assert "RECIBO.md" not in rutas
assert "confianza/MANIFIESTO.firma" not in rutas
assert "confianza/MANIFIESTO.json" not in rutas
assert not any("privada" in r for r in rutas), rutas
modo_priv = os.stat(os.path.join(
    ECO, "clave-manifiesto-privada.txt")).st_mode
assert modo_priv & 0o777 == 0o600, oct(modo_priv)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
print(f"manifiesto: {len(rutas)} archivos clave con "
      f"sha256/tamano exactos; RECIBO.md, firma y "
      f"claves privadas fuera a proposito; privada "
      f"de manifiesto 0600")


def lee_clave(ruta, privada=False):
    campos = {}
    for linea in open(ruta, encoding="utf-8"):
        linea = linea.strip()
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.split("=", 1)
            campos[k.strip()] = v.strip()
    n, e = int(campos["n"], 16), int(campos["e"])
    if privada:
        return n, e, int(campos["d"], 16)
    return n, e


def huella_clave(n, e):
    return hashlib.sha256(
        n.to_bytes(256, "big") + b":"
        + str(e).encode()).hexdigest()


def em_pkcs1(mensaje):
    sufijo = bytes.fromhex(
        "3031300d060960864801650304020105000420")
    digest = hashlib.sha256(mensaje).digest()
    return (b"\x00\x01" + b"\xff" * 202 + b"\x00"
            + sufijo + digest)


def firma_con(privada, manifiesto_bytes):
    n, e, d = lee_clave(privada, privada=True)
    em = em_pkcs1(b"VOID-MAN1\n" + manifiesto_bytes)
    return "%0512x" % pow(
        int.from_bytes(em, "big"), d, n)


# Firma verificada aqui de forma independiente
# (pow contra la publica), sin creer valida.py.
manifiesto_bytes = open(
    os.path.join(CONF, "MANIFIESTO.json"), "rb").read()
firma_campos = {}
for linea in open(os.path.join(CONF, "MANIFIESTO.firma"),
                  encoding="utf-8"):
    linea = linea.strip()
    if "=" in linea and not linea.startswith("#"):
        k, v = linea.split("=", 1)
        firma_campos[k.strip()] = v.strip()
n_pub, e_pub = lee_clave(os.path.join(
    ECO, "clave-manifiesto-publica.txt"))
huella_pub = huella_clave(n_pub, e_pub)
assert firma_campos["algoritmo"] == \
    "rsa2048-sha256-pkcs1v15"
assert firma_campos["dominio"] == "VOID-MAN1"
assert firma_campos["clave_publica"] == \
    "eco/clave-manifiesto-publica.txt"
assert firma_campos["clave_publica_sha256"] == huella_pub
assert firma_campos["manifiesto_sha256"] == \
    hashlib.sha256(manifiesto_bytes).hexdigest()
firma_int = int(firma_campos["firma"], 16)
assert pow(firma_int, e_pub, n_pub).to_bytes(256, "big") \
    == em_pkcs1(b"VOID-MAN1\n" + manifiesto_bytes)
fuente_valida = open(os.path.join(CONF, "valida.py"),
                     encoding="utf-8").read()
_pin = "".join(
    parte.split('"')[1]
    for parte in fuente_valida.split(
        "HUELLA_CLAVE_MANIFIESTO = (", 1)[1]
    .split(")", 1)[0].splitlines()
    if '"' in parte)
assert _pin == huella_pub, _pin
# Cross-check con openssl si esta: la firma es
# PKCS#1 v1.5 estandar, no un formato casero que
# solo nuestro verificador acepta (esto cazo un
# doble 00 en el EM al construir v126).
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
        3, b"\x00" + _tlv(0x30, _entero(n_pub)
                          + _entero(e_pub))))
    with tempfile.TemporaryDirectory() as td:
        open(os.path.join(td, "pub.der"), "wb").write(spki)
        open(os.path.join(td, "firma.bin"), "wb").write(
            firma_int.to_bytes(256, "big"))
        open(os.path.join(td, "mensaje.bin"), "wb").write(
            b"VOID-MAN1\n" + manifiesto_bytes)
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
            in r.stdout, (r.returncode, r.stdout, r.stderr)
    print("openssl dgst -sha256 -verify: Verified OK "
          "(PKCS#1 v1.5 estandar, no formato casero)")

print(f"firma manifiesto verificada independiente: "
      f"RSA-2048/SHA-256 PKCS#1 v1.5 VOID-MAN1, "
      f"clave publica sha256 {huella_pub[:16]}..., "
      f"manifiesto sha256 "
      f"{firma_campos['manifiesto_sha256'][:16]}..., "
      f"huella fijada en valida.py")


def corre_valida(raiz):
    t0 = time.perf_counter()
    r = subprocess.run(
        [sys.executable,
         os.path.join(raiz, "confianza", "valida.py")],
        capture_output=True, text=True, timeout=600)
    ms = (time.perf_counter() - t0) * 1000
    return r, json.loads(r.stdout), ms


# El paquete entero, tres veces: mismo resultado
# determinista salvo nonce/tiempos, mediana real.
corridas = []
for i in range(3):
    r, datos, ms = corre_valida(RAIZ)
    assert r.returncode == 0, (r.returncode, datos)
    assert datos["ok"] is True and datos["version"] == 126
    fm = datos["firma_manifiesto"]
    assert fm["verificada_antes_de_hashes"] is True
    assert fm["clave_publica_sha256"] == huella_pub
    assert fm["manifiesto_sha256"] == \
        firma_campos["manifiesto_sha256"]
    assert fm["firma_sha256"] == hashlib.sha256(
        firma_int.to_bytes(256, "big")).hexdigest()
    assert datos["manifiesto"]["archivos"] == len(rutas)
    assert datos["cadena"]["fib"] == 75025
    assert datos["cadena"]["invalido_rechazado"] is True
    assert datos["cadena"][
        "efecto_sin_llave_rechazado"] is True
    assert datos["cadena"]["centinela_intacto"] is True
    fijo = datos["punto_fijo_x86"]
    assert fijo["byte_a_byte"] is True
    assert fijo["bytes"] == 191999, fijo
    assert fijo["sha256"] == hashlib.sha256(open(
        os.path.join(EJ, "voidc-auto"), "rb").read()
    ).hexdigest()
    ins = datos["insignia_iam"]
    assert ins["usuarios"] == 9
    assert ins["propuestas"] == 7
    assert ins["acciones"] == [2, 2, 3]
    assert ins["ventana_ms"] == 300000
    assert ins["veto_exit"] == 7
    assert ins["aprobacion_bytes"] == 576
    assert ins["ejecucion_exit"] == 0
    assert ins["ejecucion"] == "simulada"
    assert ins["recibo_bytes"] == 320
    assert ins["replay_exit"] == 7
    assert ins["recibo_intacto_tras_replay"] is True
    idp = datos["insignia_idp_tls"]
    assert idp["tcp_en_claro_vetado"] is True
    assert idp["revocacion_externa_exit"] == 9
    assert idp["usuarios"] == 9
    assert idp["propuestas"] == 7
    assert idp["acciones"] == [2, 2, 3]
    assert idp["veto_exit"] == 7
    assert idp["aprobacion_bytes"] == 576
    assert idp["ejecucion_exit"] == 0
    assert idp["ejecucion"].startswith("real")
    assert idp["recibo_bytes"] == 752
    assert idp["recibo_firma_idp_verificada"] is True
    assert idp["foto_aplicada_firma_verificada"] is True
    assert idp["replay_codigo"] == 3
    assert idp["recibo_intacto_tras_replay"] is True
    assert idp["resumen_servidor"] == [7, 7, 3, 2, 9]
    corridas.append((datos, ms))
tokens = {d["insignia_iam"]["token"]
          for d, _ in corridas}
recibos = {d["insignia_iam"]["recibo_sha256"]
           for d, _ in corridas}
assert len(tokens) == 1 and len(recibos) == 1, \
    (tokens, recibos)
mediana = statistics.median(ms for _, ms in corridas)
ins = corridas[0][0]["insignia_iam"]
print(f"valida.py x3 ok: firma manifiesto "
      f"verificada antes de hashes (clave "
      f"{huella_pub[:16]}...), fib 75025, invalido y "
      f"efecto sin llave rechazados con centinela "
      f"intacto, punto fijo x86 191999 B byte a "
      f"byte, insignia IAM veto 7 -> aprobacion "
      f"576 B -> ejecucion 0 (simulada, recibo "
      f"VOID-IAC 320 B sha256 "
      f"{ins['recibo_sha256'][:16]}...) -> replay 7 "
      f"con recibo intacto; token/recibo "
      f"deterministas entre corridas")
idp = corridas[0][0]["insignia_idp_tls"]
print(f"insignia IdP TLS real: TCP en claro vetado, "
      f"revocacion EXTERNA exit 9 sin conectar, "
      f"consulta foto VOID-IDS, veto 7 reto VOID-AI2, "
      f"firma 576 B, ejecucion real 0 recibo "
      f"VOID-IDR 752 B firma IdP verificada, foto "
      f"aplicada (desactivar/privilegio/sesiones), "
      f"replay codigo 3, resumen servidor "
      f"{idp['resumen_servidor']}; etapa ms "
      f"{idp['tiempos_ms']}")
print(f"tiempos valida.py proceso entero: "
      f"{[round(ms, 1) for _, ms in corridas]} ms, "
      f"mediana {mediana:.1f} ms; insignia etapa "
      f"ms {ins['tiempos_ms']}; punto fijo "
      f"{corridas[0][0]['punto_fijo_x86']['ms']} ms")

# Copia del arbol SIN la privada de manifiesto:
# valida pasa limpio (validar no necesita la
# privada) y cada alteracion falla fail-closed
# nombrando la causa y sin correr insignias.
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
        assert r.returncode == 1 and datos["ok"] is False, \
            datos
        assert aguja in datos["error"], datos
        assert "insignia_iam" not in datos, datos
        assert "insignia_idp_tls" not in datos, datos
        return datos["error"]

    ruta_man = os.path.join(td, "confianza",
                            "MANIFIESTO.json")
    ruta_fir = os.path.join(td, "confianza",
                            "MANIFIESTO.firma")
    ruta_pub = os.path.join(
        td, "eco", "clave-manifiesto-publica.txt")
    man_orig = open(ruta_man, "rb").read()
    fir_orig = open(ruta_fir, "rb").read()
    pub_orig = open(ruta_pub, "rb").read()

    def restaura():
        open(ruta_man, "wb").write(man_orig)
        open(ruta_fir, "wb").write(fir_orig)
        open(ruta_pub, "wb").write(pub_orig)

    # Byte alterado en fib: la firma sigue buena
    # (el manifiesto no cambio) y el hash caza el
    # archivo nombrado.
    ruta_fib = os.path.join(td, "ejemplos",
                            "fib.signos")
    datos_fib = bytearray(open(ruta_fib, "rb").read())
    datos_fib[10] ^= 1
    with open(ruta_fib, "wb") as f:
        f.write(datos_fib)
    err_fib = falla_sin_insignia("fib.signos")
    shutil.copy(os.path.join(RAIZ, "ejemplos",
                             "fib.signos"), ruta_fib)

    # Manifiesto alterado sin refirmar (un hex de
    # un hash, JSON sigue valido): falla por
    # firma antes de hashes.
    texto = man_orig.decode("utf-8")
    i = texto.index('"sha256": "') + len('"sha256": "')
    texto = (texto[:i]
             + ("0" if texto[i] != "0" else "1")
             + texto[i + 1:])
    open(ruta_man, "w", encoding="utf-8").write(texto)
    err_man = falla_sin_insignia("manifiesto alterado")
    restaura()

    # Firma alterada (ultimo hex): no verifica.
    texto = fir_orig.decode("utf-8").rstrip("\n")
    texto = texto[:-1] + ("0" if texto[-1] != "0"
                          else "1") + "\n"
    open(ruta_fir, "w", encoding="utf-8").write(texto)
    err_fir = falla_sin_insignia(
        "firma del manifiesto no verifica")
    restaura()

    # Firma ausente: sin firma no se valida.
    os.remove(ruta_fir)
    err_aus = falla_sin_insignia("sin firma")
    restaura()

    # Firma de otra clave (la del aprobador demo)
    # sobre el mismo manifiesto: no verifica
    # contra la publica dedicada fijada.
    otra_priv = os.path.join(ECO, "clave-privada.txt")
    lineas = []
    for linea in fir_orig.decode("utf-8").splitlines():
        if linea.startswith("firma="):
            linea = "firma=" + firma_con(otra_priv,
                                         man_orig)
        lineas.append(linea)
    open(ruta_fir, "w", encoding="utf-8").write(
        "\n".join(lineas) + "\n")
    err_otra_firma = falla_sin_insignia(
        "firma del manifiesto no verifica")
    restaura()

    # Otra clave completa: publica del aprobador
    # en el sitio de la dedicada, manifiesto
    # regenerado con su hash y firmado con la
    # privada del aprobador. La huella fijada en
    # valida.py lo caza como otra clave.
    otra_pub_bytes = open(os.path.join(
        ECO, "clave-publica.txt"), "rb").read()
    open(ruta_pub, "wb").write(otra_pub_bytes)
    man = json.loads(man_orig.decode("utf-8"))
    for e in man["archivos"]:
        if e["ruta"] == "eco/clave-manifiesto-publica.txt":
            e["bytes"] = len(otra_pub_bytes)
            e["sha256"] = hashlib.sha256(
                otra_pub_bytes).hexdigest()
    man_nuevo = (json.dumps(man, ensure_ascii=False,
                            indent=2) + "\n").encode()
    open(ruta_man, "wb").write(man_nuevo)
    n_o, e_o = lee_clave(os.path.join(
        ECO, "clave-publica.txt"))
    lineas = []
    for linea in fir_orig.decode("utf-8").splitlines():
        if linea.startswith("clave_publica_sha256="):
            linea = ("clave_publica_sha256="
                     + huella_clave(n_o, e_o))
        elif linea.startswith("manifiesto_sha256="):
            linea = ("manifiesto_sha256=" + hashlib
                     .sha256(man_nuevo).hexdigest())
        elif linea.startswith("firma="):
            linea = "firma=" + firma_con(otra_priv,
                                         man_nuevo)
        lineas.append(linea)
    open(ruta_fir, "w", encoding="utf-8").write(
        "\n".join(lineas) + "\n")
    err_otra_clave = falla_sin_insignia("otra clave")
    restaura()
    r, datos, _ = corre_valida(td)
    assert r.returncode == 0 and datos["ok"] is True, \
        datos
print("copia del arbol sin privada de manifiesto: "
      "valida ok; byte en fib -> exit 1 nombrando "
      "fib.signos; manifiesto alterado sin refirmar "
      "-> firma; firma alterada -> no verifica; "
      "firma ausente -> sin firma; firma de otra "
      "clave -> no verifica; otra clave completa "
      "-> huella fijada; todo sin correr insignias "
      "y restaurado vuelve a pasar")
print(f"errores nombrados: fib={err_fib!r} "
      f"manifiesto={err_man[:60]!r}... "
      f"firma={err_fir[:60]!r}... "
      f"ausente={err_aus[:60]!r}... "
      f"otra_clave={err_otra_clave[:60]!r}...")

# Punto fijo x86 directo, patron verifica_v125.
SIGNOS_BIN = os.path.join(EJ, "signos")
VOIDC = os.path.join(EJ, "voidc-auto")
with tempfile.TemporaryDirectory() as td:
    ruta = os.path.join(td, "voidc")
    shutil.copy(os.path.join(EJ, "voidc.signos"), ruta)
    for herramienta in (SIGNOS_BIN, VOIDC):
        r = subprocess.run([herramienta, ruta],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 0, herramienta
    elf_fijo = open(ruta, "rb").read()
assert elf_fijo == open(VOIDC, "rb").read()
assert len(elf_fijo) == 191999, len(elf_fijo)
print(f"punto fijo x86 intacto: voidc-auto "
      f"{len(elf_fijo)} B byte a byte")

# Punto fijo ARM gen1==gen2==gen3 en simulador,
# patron verifica_v125 (simulador de verifica_v75).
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
with open("/tmp/sim_arm64_v126.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v126",
                "/tmp/sim_arm64_v126.c"], check=True)
SIM = "/tmp/sim_arm64_v126"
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
        assert r.returncode == 0, (nombre, r.returncode)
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

print("VERIFICACION v126 OK")
