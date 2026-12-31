#!/usr/bin/env python3
# void v127: rotacion de clave de manifiesto,
# sin op nuevo ni programa de catalogo nuevo.
# La huella raiz v126 sigue fijada en
# confianza/valida.py y esa clave quedo
# revocada: ROTACION.json trae la cadena
# (epoca monotonica desde 1) firmada por la
# clave vieja Y la nueva sobre VOID-ROT1 +
# JSON canonico de cada entrada, REVOCADAS.json
# lista toda reemplazada firmado por la
# vigente sobre VOID-REV1 + bytes exactos, y
# el manifiesto solo se acepta firmado por la
# vigente en su epoca, antes de hashes e
# insignias IAM efimera e IdP TLS de v125.
# Privada vigente y retirada archivada fuera
# del manifiesto 0600 demo local sin HSM.
# Esta verificacion comprueba cadena/revocadas/
# firma independientes con pow y cross-check
# openssl de las cuatro firmas, corre valida.py
# tres veces (mediana), en copia sin privadas
# de manifiesto prueba cada alteracion/replay/
# clave vieja/revocada fail-closed sin
# insignias, y en otra copia rota de verdad a
# la epoca 2 con --rota-clave-manifiesto.
# Mantiene catalogo/cuenta y punto fijo x86/ARM
# (ARM en simulador). Honesto: con el arbol
# entero de una fuente la cadena solo prueba
# consistencia desde la raiz incluida,
# autenticidad exige huella por canal aparte;
# compromiso de la vieja antes de rotar no lo
# caza la cadena y revocar la vigente con su
# propia firma no basta contra compromiso;
# privada demo sin HSM, IdP loopback puerto
# fijo, sin auditoria externa.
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
print("regresion v126: mismo catalogo y misma "
      "cuenta, v127 no agrega programa ni signos")

# Paquete ligero: tres archivos UTF-8, sin PDF,
# valida.py solo biblioteca estandar y sin
# importar el proyecto que valida.
nombres = sorted(os.listdir(CONF))
assert nombres == ["MANIFIESTO.firma",
                   "MANIFIESTO.json", "README.md",
                   "REVOCADAS.firma",
                   "REVOCADAS.json",
                   "ROTACION.firmas",
                   "ROTACION.json",
                   "valida.py"], nombres
total_conf = 0
for nombre in nombres:
    datos = open(os.path.join(CONF, nombre),
                 "rb").read()
    datos.decode("utf-8")
    assert not datos.startswith(b"%PDF"), nombre
    total_conf += len(datos)
assert total_conf < 98304, total_conf
fuente = open(os.path.join(CONF, "valida.py"),
              encoding="utf-8").read()
importados = set()
for nodo in ast.walk(ast.parse(fuente)):
    if isinstance(nodo, ast.Import):
        importados.update(a.name.split(".")[0]
                          for a in nodo.names)
    elif isinstance(nodo, ast.ImportFrom):
        importados.add((nodo.module or "").split(".")[0])
assert importados <= {"datetime", "hashlib",
                      "json", "os",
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
assert manifiesto["version"] == 127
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
              "confianza/ROTACION.json",
              "confianza/ROTACION.firmas",
              "confianza/REVOCADAS.json",
              "confianza/REVOCADAS.firma",
              "eco/verifica_v127.py"):
    assert clave in rutas, clave
assert "RECIBO.md" not in rutas
assert "confianza/MANIFIESTO.firma" not in rutas
assert "confianza/MANIFIESTO.json" not in rutas
assert not any("privada" in r for r in rutas), rutas
assert not any("retirada" in r for r in rutas), rutas
for privada in ("clave-manifiesto-privada.txt",
                "clave-manifiesto-retirada-epoca0-"
                "privada.txt"):
    modo_priv = os.stat(os.path.join(
        ECO, privada)).st_mode
    assert modo_priv & 0o777 == 0o600, (privada,
                                        oct(modo_priv))
assert open(os.path.join(
    ECO, "clave-manifiesto-retirada-epoca0-"
    "privada.txt"), encoding="utf-8").readline() \
    .startswith("# RETIRADA epoca 0")
assert not os.path.exists(os.path.join(
    ECO, "clave-manifiesto-nueva-privada.txt"))
assert not os.path.exists(os.path.join(
    ECO, "clave-manifiesto-nueva-publica.txt"))
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
print(f"manifiesto: {len(rutas)} archivos clave con "
      f"sha256/tamano exactos; RECIBO.md, firmas y "
      f"claves privadas/retirada fuera a proposito; "
      f"privada vigente y retirada 0600")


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


# Cadena de rotacion + revocadas + firma del
# manifiesto verificadas aqui de forma
# independiente (pow contra las publicas), sin
# creer valida.py.
manifiesto_bytes = open(
    os.path.join(CONF, "MANIFIESTO.json"), "rb").read()


def lee_campos(ruta):
    campos = {}
    for linea in open(ruta, encoding="utf-8"):
        linea = linea.strip()
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.split("=", 1)
            campos[k.strip()] = v.strip()
    return campos


def canonico(datos):
    return json.dumps(
        datos, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")


def verifica_pow(n, e, hexfirma, mensaje):
    assert pow(int(hexfirma, 16), e, n).to_bytes(
        256, "big") == em_pkcs1(mensaje)


rotacion = json.load(open(
    os.path.join(CONF, "ROTACION.json"),
    encoding="utf-8"))
assert rotacion["version"] == 127
assert rotacion["tipo"] == "rotacion-clave-manifiesto"
cadena = rotacion["cadena"]
assert len(cadena) == 1, cadena
entrada = cadena[0]
assert entrada["epoca"] == 1
fuente_valida = open(os.path.join(CONF, "valida.py"),
                     encoding="utf-8").read()
huella_raiz = "".join(
    parte.split('"')[1]
    for parte in fuente_valida.split(
        "HUELLA_RAIZ_MANIFIESTO = (", 1)[1]
    .split(")", 1)[0].splitlines()
    if '"' in parte)
assert entrada["desde_huella"] == huella_raiz
n_desde = int(entrada["desde_publica"]["n"], 16)
e_desde = int(entrada["desde_publica"]["e"])
n_hasta = int(entrada["hasta_publica"]["n"], 16)
e_hasta = int(entrada["hasta_publica"]["e"])
assert huella_clave(n_desde, e_desde) == huella_raiz
huella_vigente = entrada["hasta_huella"]
assert huella_clave(n_hasta, e_hasta) == huella_vigente
assert huella_vigente != huella_raiz
assert entrada["no_antes"] <= entrada["no_despues"]
bloques = []
for linea in open(os.path.join(CONF, "ROTACION.firmas"),
                  encoding="utf-8"):
    linea = linea.strip()
    if not linea or linea.startswith("#"):
        continue
    k, v = linea.split("=", 1)
    if k.strip() == "epoca":
        bloques.append({"epoca": v.strip()})
    else:
        bloques[-1][k.strip()] = v.strip()
assert len(bloques) == 1 and bloques[0]["epoca"] == "1"
mensaje_rot = b"VOID-ROT1\n" + canonico(entrada)
verifica_pow(n_desde, e_desde,
             bloques[0]["firma_vieja"], mensaje_rot)
verifica_pow(n_hasta, e_hasta,
             bloques[0]["firma_nueva"], mensaje_rot)
revocadas_bytes = open(
    os.path.join(CONF, "REVOCADAS.json"), "rb").read()
revocadas = json.loads(revocadas_bytes.decode("utf-8"))
assert revocadas["version"] == 127
assert revocadas["epoca"] == 1
huellas_rev = [r["huella"]
               for r in revocadas["revocadas"]]
assert huellas_rev == [huella_raiz], huellas_rev
assert huella_vigente not in huellas_rev
campos_rev = lee_campos(
    os.path.join(CONF, "REVOCADAS.firma"))
assert campos_rev["dominio"] == "VOID-REV1"
assert campos_rev["epoca"] == "1"
assert campos_rev["clave_publica_sha256"] \
    == huella_vigente
verifica_pow(n_hasta, e_hasta, campos_rev["firma"],
             b"VOID-REV1\n" + revocadas_bytes)
firma_campos = lee_campos(
    os.path.join(CONF, "MANIFIESTO.firma"))
n_pub, e_pub = lee_clave(os.path.join(
    ECO, "clave-manifiesto-publica.txt"))
assert (n_pub, e_pub) == (n_hasta, e_hasta)
assert huella_clave(n_pub, e_pub) == huella_vigente
assert firma_campos["algoritmo"] == \
    "rsa2048-sha256-pkcs1v15"
assert firma_campos["dominio"] == "VOID-MAN1"
assert firma_campos["clave_publica"] == \
    "eco/clave-manifiesto-publica.txt"
assert firma_campos["clave_publica_sha256"] \
    == huella_vigente
assert firma_campos["epoca"] == "1"
assert firma_campos["huella_raiz"] == huella_raiz
assert firma_campos["rotacion_sha256"] == \
    hashlib.sha256(open(os.path.join(
        CONF, "ROTACION.json"), "rb").read()).hexdigest()
assert firma_campos["revocadas_sha256"] == \
    hashlib.sha256(revocadas_bytes).hexdigest()
assert firma_campos["manifiesto_sha256"] == \
    hashlib.sha256(manifiesto_bytes).hexdigest()
firma_int = int(firma_campos["firma"], 16)
verifica_pow(n_pub, e_pub, firma_campos["firma"],
             b"VOID-MAN1\n" + manifiesto_bytes)
# Cross-check con openssl: las cuatro firmas son
# PKCS#1 v1.5 estandar, no formato casero.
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

    def openssl_ok(n, e, hexfirma, mensaje, que):
        spki = _tlv(0x30, _tlv(0x30, bytes.fromhex(
            "06092a864886f70d0101010500")) + _tlv(
            3, b"\x00" + _tlv(0x30, _entero(n)
                              + _entero(e))))
        with tempfile.TemporaryDirectory() as td:
            open(os.path.join(td, "pub.der"),
                 "wb").write(spki)
            open(os.path.join(td, "firma.bin"),
                 "wb").write(bytes.fromhex(hexfirma))
            open(os.path.join(td, "mensaje.bin"),
                 "wb").write(mensaje)
            subprocess.run(
                ["openssl", "pkey", "-pubin",
                 "-inform", "DER", "-in",
                 os.path.join(td, "pub.der"),
                 "-out", os.path.join(td, "pub.pem")],
                check=True, capture_output=True)
            r = subprocess.run(
                ["openssl", "dgst", "-sha256",
                 "-verify", os.path.join(td, "pub.pem"),
                 "-signature",
                 os.path.join(td, "firma.bin"),
                 os.path.join(td, "mensaje.bin")],
                capture_output=True, text=True)
            assert r.returncode == 0 and "Verified OK" \
                in r.stdout, (que, r.returncode,
                              r.stdout, r.stderr)
        print(f"openssl dgst -sha256 -verify "
              f"{que}: Verified OK")

    openssl_ok(n_desde, e_desde,
               bloques[0]["firma_vieja"], mensaje_rot,
               "rotacion firma vieja")
    openssl_ok(n_hasta, e_hasta,
               bloques[0]["firma_nueva"], mensaje_rot,
               "rotacion firma nueva")
    openssl_ok(n_hasta, e_hasta, campos_rev["firma"],
               b"VOID-REV1\n" + revocadas_bytes,
               "revocadas firma vigente")
    openssl_ok(n_pub, e_pub, firma_campos["firma"],
               b"VOID-MAN1\n" + manifiesto_bytes,
               "manifiesto firma vigente")
print(f"cadena verificada independiente: raiz "
      f"{huella_raiz[:16]}... revocada -> epoca 1 "
      f"vigente {huella_vigente[:16]}... ventana "
      f"{entrada['no_antes']}..{entrada['no_despues']}, "
      f"firmas vieja+nueva, revocadas firmada por "
      f"vigente, manifiesto firmado por vigente "
      f"sha256 {firma_campos['manifiesto_sha256'][:16]}"
      f"...; raiz fijada en valida.py")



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
    assert datos["ok"] is True and datos["version"] == 127
    rot = datos["rotacion_clave"]
    assert rot["huella_raiz"] == huella_raiz
    assert rot["epoca_vigente"] == 1
    assert rot["huella_vigente"] == huella_vigente
    assert rot["revocadas"] == [huella_raiz]
    assert len(rot["cadena"]) == 1
    fm = datos["firma_manifiesto"]
    assert fm["verificada_antes_de_hashes"] is True
    assert fm["clave_publica_sha256"] == huella_vigente
    assert fm["epoca"] == 1
    assert fm["huella_raiz"] == huella_raiz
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
print(f"valida.py x3 ok: cadena raiz "
      f"{huella_raiz[:16]}... -> vigente epoca 1 "
      f"{huella_vigente[:16]}... y firma manifiesto "
      f"verificadas antes de hashes, fib 75025, "
      f"invalido y "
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

# Copia del arbol SIN ninguna privada de
# manifiesto (ni vigente ni retirada): valida
# pasa limpio y cada alteracion/replay/clave
# vieja/revocada falla fail-closed nombrando la
# causa y sin correr insignias.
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
    assert not os.path.exists(os.path.join(
        td, "eco",
        "clave-manifiesto-retirada-epoca0-privada.txt"))
    r, datos, _ = corre_valida(td)
    assert r.returncode == 0 and datos["ok"] is True, \
        datos
    assert datos["rotacion_clave"]["epoca_vigente"] == 1

    def falla_sin_insignia(aguja):
        r, datos, _ = corre_valida(td)
        assert r.returncode == 1 and datos["ok"] is False, \
            datos
        assert aguja in datos["error"], datos
        assert "insignia_iam" not in datos, datos
        assert "insignia_idp_tls" not in datos, datos
        return datos["error"]

    conf_td = os.path.join(td, "confianza")
    originales = {}
    for nombre in os.listdir(conf_td):
        originales[nombre] = open(
            os.path.join(conf_td, nombre), "rb").read()
    ruta_pub = os.path.join(
        td, "eco", "clave-manifiesto-publica.txt")
    pub_orig = open(ruta_pub, "rb").read()
    man_orig = originales["MANIFIESTO.json"]
    fir_orig = originales["MANIFIESTO.firma"]

    def restaura():
        for nombre, datos_b in originales.items():
            open(os.path.join(conf_td, nombre),
                 "wb").write(datos_b)
        open(ruta_pub, "wb").write(pub_orig)

    def pon_conf(nombre, datos_b):
        if isinstance(datos_b, str):
            datos_b = datos_b.encode("utf-8")
        open(os.path.join(conf_td, nombre),
             "wb").write(datos_b)

    def json_conf(nombre):
        return json.loads(originales[nombre].decode(
            "utf-8"))

    def firma_con_dominio(privada, dominio, mensaje):
        n, e, d = lee_clave(privada, privada=True)
        return "%0512x" % pow(
            int.from_bytes(em_pkcs1(dominio + mensaje),
                           "big"), d, n)

    privada_vigente = os.path.join(
        ECO, "clave-manifiesto-privada.txt")
    privada_retirada = os.path.join(
        ECO,
        "clave-manifiesto-retirada-epoca0-privada.txt")
    otra_priv = os.path.join(ECO, "clave-privada.txt")
    errores = {}

    # Byte alterado en fib: cadena y firma siguen
    # buenas y el hash caza el archivo nombrado.
    ruta_fib = os.path.join(td, "ejemplos",
                            "fib.signos")
    datos_fib = bytearray(open(ruta_fib, "rb").read())
    datos_fib[10] ^= 1
    with open(ruta_fib, "wb") as f:
        f.write(datos_fib)
    errores["fib"] = falla_sin_insignia("fib.signos")
    shutil.copy(os.path.join(RAIZ, "ejemplos",
                             "fib.signos"), ruta_fib)

    # Manifiesto alterado sin refirmar.
    texto = man_orig.decode("utf-8")
    i = texto.index('"sha256": "') + len('"sha256": "')
    texto = (texto[:i]
             + ("0" if texto[i] != "0" else "1")
             + texto[i + 1:])
    pon_conf("MANIFIESTO.json", texto)
    errores["manifiesto"] = falla_sin_insignia(
        "manifiesto alterado")
    restaura()

    # Firma del manifiesto alterada y ausente.
    texto = fir_orig.decode("utf-8").rstrip("\n")
    texto = texto[:-1] + ("0" if texto[-1] != "0"
                          else "1") + "\n"
    pon_conf("MANIFIESTO.firma", texto)
    errores["firma"] = falla_sin_insignia(
        "firma del manifiesto")
    os.remove(os.path.join(conf_td, "MANIFIESTO.firma"))
    errores["firma_ausente"] = falla_sin_insignia(
        "sin firma")
    restaura()

    # Cadena o revocadas ausentes: rollback.
    os.remove(os.path.join(conf_td, "ROTACION.json"))
    errores["rotacion_ausente"] = falla_sin_insignia(
        "sin cadena de rotacion")
    restaura()
    os.remove(os.path.join(conf_td, "REVOCADAS.json"))
    errores["revocadas_ausente"] = falla_sin_insignia(
        "sin lista de revocadas")
    restaura()

    # Rotacion sin firma vieja / sin firma nueva.
    firmas_orig = originales["ROTACION.firmas"].decode(
        "utf-8")
    for campo, aguja in (
            ("firma_vieja=", "sin firma de la clave vieja"),
            ("firma_nueva=",
             "sin firma de la clave nueva")):
        lineas = [l for l in firmas_orig.splitlines()
                  if not l.startswith(campo)]
        pon_conf("ROTACION.firmas",
                 "\n".join(lineas) + "\n")
        errores[campo] = falla_sin_insignia(aguja)
        restaura()

    # Firmas de rotacion alteradas.
    for campo, aguja in (
            ("firma_vieja=", "firma vieja de la rotacion"),
            ("firma_nueva=",
             "firma nueva de la rotacion")):
        lineas = []
        for l in firmas_orig.splitlines():
            if l.startswith(campo):
                l = l[:-1] + ("0" if l[-1] != "0"
                              else "1")
            lineas.append(l)
        pon_conf("ROTACION.firmas",
                 "\n".join(lineas) + "\n")
        errores[campo + "alterada"] = \
            falla_sin_insignia(aguja)
        restaura()

    # Motivo de la entrada alterado: las firmas
    # de rotacion ya no verifican.
    datos_rot = json_conf("ROTACION.json")
    datos_rot["cadena"][0]["motivo"] = "otro motivo"
    pon_conf("ROTACION.json",
             json.dumps(datos_rot, ensure_ascii=False,
                        indent=2) + "\n")
    errores["motivo"] = falla_sin_insignia(
        "firma vieja de la rotacion")
    restaura()

    # Replay: entrada y bloque duplicados, epoca
    # repetida.
    datos_rot = json_conf("ROTACION.json")
    datos_rot["cadena"].append(
        dict(datos_rot["cadena"][0]))
    pon_conf("ROTACION.json",
             json.dumps(datos_rot, ensure_ascii=False,
                        indent=2) + "\n")
    bloque_txt = "".join(
        l + "\n" for l in firmas_orig.splitlines()
        if not l.startswith("#"))
    pon_conf("ROTACION.firmas", firmas_orig + bloque_txt)
    errores["replay_epoca"] = falla_sin_insignia(
        "epoca de rotacion repetida")
    restaura()

    # Retroceso: epoca 0.
    datos_rot = json_conf("ROTACION.json")
    datos_rot["cadena"][0]["epoca"] = 0
    pon_conf("ROTACION.json",
             json.dumps(datos_rot, ensure_ascii=False,
                        indent=2) + "\n")
    errores["retroceso"] = falla_sin_insignia(
        "epoca de rotacion repetida, retroceso")
    restaura()

    # Huellas que no calzan con sus publicas.
    for campo, aguja in (
            ("desde_huella", "desde_huella no calza"),
            ("hasta_huella",
             "huella nueva no calza")):
        datos_rot = json_conf("ROTACION.json")
        h = datos_rot["cadena"][0][campo]
        datos_rot["cadena"][0][campo] = (
            ("0" if h[0] != "0" else "1") + h[1:])
        pon_conf("ROTACION.json",
                 json.dumps(datos_rot,
                            ensure_ascii=False,
                            indent=2) + "\n")
        errores[campo] = falla_sin_insignia(aguja)
        restaura()

    # Revocadas alterada sin refirmar.
    datos_rev = json_conf("REVOCADAS.json")
    datos_rev["revocadas"][0]["motivo"] = "otro"
    pon_conf("REVOCADAS.json",
             json.dumps(datos_rev, ensure_ascii=False,
                        indent=2) + "\n")
    errores["revocadas_alterada"] = falla_sin_insignia(
        "firma de REVOCADAS.json")
    restaura()

    # Lista de revocadas vieja: epoca retroceso.
    datos_rev = json_conf("REVOCADAS.json")
    datos_rev["epoca"] = 0
    pon_conf("REVOCADAS.json",
             json.dumps(datos_rev, ensure_ascii=False,
                        indent=2) + "\n")
    errores["revocadas_epoca"] = falla_sin_insignia(
        "REVOCADAS.json: epoca")
    restaura()

    def pon_revocadas_firmadas(datos_rev):
        rev_bytes = (json.dumps(
            datos_rev, ensure_ascii=False, indent=2)
            + "\n").encode("utf-8")
        pon_conf("REVOCADAS.json", rev_bytes)
        pon_conf(
            "REVOCADAS.firma",
            "# void firma revocadas v127 prueba\n"
            "algoritmo=rsa2048-sha256-pkcs1v15\n"
            "dominio=VOID-REV1\n"
            "clave_publica_sha256="
            f"{huella_vigente}\n"
            "epoca=1\n"
            "firma=" + firma_con_dominio(
                privada_vigente, b"VOID-REV1\n",
                rev_bytes) + "\n")

    # Vigente revocada, lista bien firmada por
    # ella misma: se rechaza igual.
    datos_rev = json_conf("REVOCADAS.json")
    datos_rev["revocadas"].append({
        "huella": huella_vigente, "epoca_retiro": 1,
        "motivo": "revocacion de la vigente"})
    pon_revocadas_firmadas(datos_rev)
    errores["vigente_revocada"] = falla_sin_insignia(
        "clave vigente revocada")
    restaura()

    # Clave vieja sin revocar, lista bien firmada:
    # se rechaza, toda reemplazada va revocada.
    datos_rev = json_conf("REVOCADAS.json")
    datos_rev["revocadas"] = []
    pon_revocadas_firmadas(datos_rev)
    errores["vieja_sin_revocar"] = falla_sin_insignia(
        "clave reemplazada no revocada")
    restaura()

    # Manifiesto firmado por la clave vieja
    # retirada tras la rotacion.
    lineas = []
    for l in fir_orig.decode("utf-8").splitlines():
        if l.startswith("clave_publica_sha256="):
            l = "clave_publica_sha256=" + huella_raiz
        elif l.startswith("epoca="):
            l = "epoca=0"
        elif l.startswith("firma="):
            l = "firma=" + firma_con_dominio(
                privada_retirada, b"VOID-MAN1\n",
                man_orig)
        lineas.append(l)
    pon_conf("MANIFIESTO.firma", "\n".join(lineas) + "\n")
    errores["manifiesto_clave_vieja"] = \
        falla_sin_insignia(
            "manifiesto firmado por clave vieja "
            "revocada tras la rotacion")
    restaura()

    # Firma del manifiesto de otra clave con los
    # campos de la vigente: no verifica.
    lineas = []
    for l in fir_orig.decode("utf-8").splitlines():
        if l.startswith("firma="):
            l = "firma=" + firma_con_dominio(
                otra_priv, b"VOID-MAN1\n", man_orig)
        lineas.append(l)
    pon_conf("MANIFIESTO.firma", "\n".join(lineas) + "\n")
    errores["firma_otra_clave"] = falla_sin_insignia(
        "firma del manifiesto")
    restaura()

    # Otra clave completa en el sitio de la
    # vigente: la cadena la caza.
    open(ruta_pub, "wb").write(open(
        os.path.join(ECO, "clave-publica.txt"),
        "rb").read())
    errores["otra_clave"] = falla_sin_insignia(
        "otra clave")
    restaura()
    r, datos, _ = corre_valida(td)
    assert r.returncode == 0 and datos["ok"] is True, \
        datos
print("copia sin privadas de manifiesto: valida ok; "
      "fib, manifiesto/firma alterados o ausentes, "
      "cadena/revocadas ausentes, rotacion sin "
      "firma vieja/nueva, firmas de rotacion "
      "alteradas, motivo alterado, replay de epoca, "
      "retroceso, huellas que no calzan, revocadas "
      "alterada/epoca vieja/vigente revocada/vieja "
      "sin revocar, manifiesto firmado por clave "
      "vieja, firma de otra clave y otra clave "
      "completa -> exit 1 nombrando la causa sin "
      "insignias; restaurado vuelve a pasar")
for nombre, err in errores.items():
    print(f"  error {nombre}: {err[:90]}")

# El comando de rotacion de verdad en otra copia
# (con privadas): rota a la epoca 2 usando la
# clave del aprobador demo como nueva dedicada,
# revoca la vigente v127 y valida pasa en la
# epoca 2 firmando con la nueva.
with tempfile.TemporaryDirectory() as td:
    for rel in rutas + ["eco/clave-privada.txt",
                        "eco/clave-idp-privada.txt",
                        "eco/tls-clave.pem",
                        "eco/clave-manifiesto-"
                        "privada.txt"]:
        destino = os.path.join(td, rel)
        os.makedirs(os.path.dirname(destino),
                    exist_ok=True)
        shutil.copy(os.path.join(RAIZ, rel), destino)
    for nombre in ("MANIFIESTO.json", "MANIFIESTO.firma"):
        shutil.copy(os.path.join(CONF, nombre),
                    os.path.join(td, "confianza", nombre))
    os.chmod(os.path.join(
        td, "eco", "clave-manifiesto-privada.txt"),
        0o600)
    shutil.copy(
        os.path.join(ECO, "clave-publica.txt"),
        os.path.join(td, "eco",
                     "clave-manifiesto-nueva-"
                     "publica.txt"))
    nueva_priv = os.path.join(
        td, "eco",
        "clave-manifiesto-nueva-privada.txt")
    shutil.copy(otra_priv, nueva_priv)
    os.chmod(nueva_priv, 0o600)
    r = subprocess.run(
        [sys.executable,
         os.path.join(td, "confianza", "valida.py"),
         "--rota-clave-manifiesto"],
        capture_output=True, text=True, timeout=300)
    datos_rot_cmd = json.loads(r.stdout)
    assert r.returncode == 0 \
        and datos_rot_cmd["ok"] is True, datos_rot_cmd
    assert datos_rot_cmd["rotacion"]["epoca"] == 2
    assert datos_rot_cmd["rotacion"]["desde_huella"] \
        == huella_vigente
    assert not os.path.exists(nueva_priv)
    retirada1 = os.path.join(
        td, "eco",
        "clave-manifiesto-retirada-epoca1-privada.txt")
    assert os.path.isfile(retirada1)
    assert os.stat(retirada1).st_mode & 0o777 == 0o600
    assert open(retirada1, encoding="utf-8").readline() \
        .startswith("# RETIRADA epoca 1")
    rev2 = json.load(open(os.path.join(
        td, "confianza", "REVOCADAS.json"),
        encoding="utf-8"))
    assert rev2["epoca"] == 2
    assert [x["huella"] for x in rev2["revocadas"]] \
        == [huella_raiz, huella_vigente]
    r, datos, _ = corre_valida(td)
    assert r.returncode == 0 and datos["ok"] is True, \
        datos
    assert datos["rotacion_clave"]["epoca_vigente"] == 2
    assert datos["firma_manifiesto"]["epoca"] == 2
print("comando --rota-clave-manifiesto en copia: "
      "epoca 1 -> 2 firmada vieja+nueva, vigente "
      "v127 revocada y archivada RETIRADA 0600, "
      "manifiesto refirmado por la nueva y valida "
      "ok en epoca 2")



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
with open("/tmp/sim_arm64_v127.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v127",
                "/tmp/sim_arm64_v127.c"], check=True)
SIM = "/tmp/sim_arm64_v127"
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

print("VERIFICACION v127 OK")
