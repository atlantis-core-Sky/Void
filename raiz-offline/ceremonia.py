#!/usr/bin/env python3
# void v149: ceremonia de raiz offline
# verificable, contra C10 sin fingir HSM.
# La raiz de produccion de void sigue sin
# existir offline: esto es el protocolo
# completo y su ensayo medido con claves
# frescas (raiz, epoca y 2 testigos), pa'
# que el operador lo corra en una maquina
# sin red y publique solo la transcripcion.
# C10 se cierra con esa corrida real (o
# HSM), no con el ensayo. Solo stdlib.
# Sin emojis.
#
# Protocolo VOID-ROOT1:
# 1. ensayo genera raiz RSA-2048 fresca,
#    clave de epoca y 2 testigos, todo en
#    el destino (privadas 0600, nunca en
#    el arbol ni en la transcripcion).
# 2. La raiz firma la epoca (publica,
#    vigencia, proposito) y la epoca firma
#    posesion; cada testigo firma el hash
#    de la transcripcion sin testigos.
# 3. La privada raiz se reparte Shamir
#    GF(256) 3-de-5: cada parte 0600 con
#    compromiso sha256 en la transcripcion;
#    2 partes no reconstruyen (la huella
#    reconstruida no calza y sale 9).
# 4. Transcripcion encadenada por hash:
#    pasos con hash previo, sin privadas,
#    es_1_0 falso y bloqueos C08..C13
#    (C07 cerro en v157 con el recibo
#    ARM nativo real de DK)
#    dentro; maquillarlos sale 9.
# 5. verifica exige la huella raiz por
#    canal aparte (--huella-raiz): sin ella
#    solo prueba consistencia interna.
# 6. verifica exige ademas las huellas de
#    los testigos fijadas por canal aparte
#    (--huella-testigo, repetible): una
#    clave de testigo que viaja dentro de
#    la transcripcion no atestigua nada;
#    sin fijacion externa cualquiera
#    refirma con testigos propios (S-19).
#    Fail-closed: sin fijacion no verifica.
import argparse, datetime, hashlib, json, os
import re, secrets, sys

VERSION = 149
DOM_RAIZ = b"VOID-ROOT1\n"
DOM_EPOCA = b"VOID-ROOT-EPOCA1\n"
DOM_TESTIGO = b"VOID-ROOT-TESTIGO1\n"
BLOQUEOS = ["C08", "C09", "C10", "C11",
            "C12", "C13"]
UMBRAL, PARTES = 3, 5
RE_PRIVADA = re.compile(
    rb"(?m)^d\s*=\s*[0-9a-fA-F]{256,}\s*$"
    rb"|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")
RE_HUELLA = re.compile(r"^[0-9a-f]{64}$")
RE_HEX512 = re.compile(r"^[0-9a-f]{512}$")
NOTA = ("ensayo o ceremonia del operador; "
        "C10 se cierra solo si la raiz se "
        "genero offline de verdad (o HSM) "
        "y la huella raiz se contrasto "
        "por canal aparte")
PROPOSITO = ("firmar manifiestos void; "
             "la raiz solo firma epocas")
CAMPOS_TRANSCRIPCION = {
    "version", "tipo", "dominio", "es_1_0",
    "bloqueos_1_0", "nota", "raiz_publica",
    "raiz_huella", "delegacion", "firma_raiz",
    "firma_posesion_epoca", "reparto", "pasos",
    "testigos", "hash_sin_testigos"}


class Falla(Exception):
    pass


def exige(cond, msg):
    if not cond:
        raise Falla(msg)


def canonico(datos):
    return json.dumps(
        datos, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")


def sha256_hex(datos):
    return hashlib.sha256(datos).hexdigest()


def huella_clave(n, e):
    return sha256_hex(
        n.to_bytes(256, "big") + b":"
        + str(e).encode())


def _primos_chicos(limite=2000):
    criba = [True] * (limite + 1)
    salida = []
    for i in range(2, limite + 1):
        if criba[i]:
            salida.append(i)
            for j in range(i * i, limite + 1, i):
                criba[j] = False
    return salida


_PRIMOS = _primos_chicos()


def _es_primo(p, rondas=24):
    if p < 2:
        return False
    for q in _PRIMOS:
        if p % q == 0:
            return p == q
    d, r = p - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rondas):
        a = 2 + secrets.randbelow(p - 3)
        x = pow(a, d, p)
        if x in (1, p - 1):
            continue
        for _ in range(r - 1):
            x = x * x % p
            if x == p - 1:
                break
        else:
            return False
    return True


def _primo_1024():
    while True:
        c = secrets.randbits(1024)
        c |= (1 << 1023) | (1 << 1022) | 1
        if (c - 1) % 65537 == 0:
            continue
        if _es_primo(c):
            return c


def genera_rsa():
    while True:
        p, q = _primo_1024(), _primo_1024()
        if p == q:
            continue
        n = p * q
        if n.bit_length() != 2048:
            continue
        phi = (p - 1) * (q - 1)
        d = pow(65537, -1, phi)
        return n, 65537, d


def _em(mensaje):
    sufijo = bytes.fromhex(
        "3031300d060960864801650304020105000420")
    relleno = 256 - len(sufijo) - 32 - 3
    return (b"\x00\x01" + b"\xff" * relleno
            + b"\x00" + sufijo
            + hashlib.sha256(mensaje).digest())


def firma_hex(n, d, mensaje):
    return "%0512x" % pow(
        int.from_bytes(_em(mensaje), "big"), d, n)


def verifica_firma(n, e, hexfirma, mensaje, causa):
    exige(isinstance(hexfirma, str)
          and len(hexfirma) == 512
          and all(c in "0123456789abcdef"
                  for c in hexfirma),
          causa + ": firma no es hex de 256 B")
    firma = int(hexfirma, 16)
    exige(firma < n, causa + ": firma fuera de rango")
    exige(pow(firma, e, n).to_bytes(256, "big")
          == _em(mensaje),
          causa + ": no verifica")


def publica_dict(n, e):
    return {"n": "%0512x" % n, "e": e}


def _modulo_rsa_sano(n):
    # F5: igual que valida.py: modulo primo/par/con
    # factor pequeno tiene d calculable desde la
    # publica; una epoca/testigo asi deja la firma
    # forjable aunque la huella este fijada.
    if n % 2 == 0:
        return False
    for p in _PRIMOS:
        if n % p == 0:
            return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return True
    return False


def clave_de_dict(datos, donde):
    exige(isinstance(datos, dict)
          and set(datos) == {"n", "e"},
          donde + ": publica sin n/e exactos")
    exige(isinstance(datos["n"], str)
          and RE_HEX512.fullmatch(datos["n"])
          and type(datos["e"]) is int,
          donde + ": n/e no son hex512/int exactos")
    n, e = int(datos["n"], 16), datos["e"]
    exige(n.bit_length() == 2048 and e == 65537
          and _modulo_rsa_sano(n),
          donde + ": no es RSA-2048 e=65537 sana")
    return n, e


def escribe_privada(ruta, n, e, d, nota):
    fd = os.open(ruta, os.O_WRONLY | os.O_CREAT
                 | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("# void " + nota + "\n")
        f.write("n=%0512x\n" % n)
        f.write("e=%d\n" % e)
        f.write("d=%0512x\n" % d)
    os.chmod(ruta, 0o600)


def escribe_publica(ruta, n, e, nota):
    with open(ruta, "x", encoding="utf-8") as f:
        f.write("# void " + nota + "\n")
        f.write("n=%0512x\n" % n)
        f.write("e=%d\n" % e)


def lee_campos(ruta):
    campos = {}
    for linea in open(ruta, encoding="utf-8"):
        linea = linea.strip()
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.split("=", 1)
            exige(k.strip() not in campos,
                   ruta + ": campo repetido")
            campos[k.strip()] = v.strip()
    return campos


# --- Shamir GF(256), polinomio 0x11b ---
def _gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x11b) & 0xff if a & 0x80 \
            else (a << 1) & 0xff
        b >>= 1
    return r


def _gf_div(a, b):
    exige(b != 0, "shamir: division por cero")
    if a == 0:
        return 0
    # log/exp por generador 3.
    log, exp, x = {}, [], 1
    for i in range(255):
        exp.append(x)
        log[x] = i
        x = _gf_mul(x, 3)
    return exp[(log[a] - log[b]) % 255]


def reparte(secreto, umbral=UMBRAL, partes=PARTES):
    exige(1 < umbral <= partes <= 16,
           "shamir: umbral/partes fuera de rango")
    coefs = [secrets.token_bytes(len(secreto))
             for _ in range(umbral - 1)]
    salida = []
    for x in range(1, partes + 1):
        y = bytearray(len(secreto))
        for i, s in enumerate(secreto):
            acc, xp = s, 1
            for c in coefs:
                xp = _gf_mul(xp, x)
                acc ^= _gf_mul(c[i], xp)
            y[i] = acc
        salida.append((x, bytes(y)))
    return salida


def reconstruye(partes):
    exige(len(partes) >= 2, "shamir: faltan partes")
    xs = [x for x, _y in partes]
    exige(len(set(xs)) == len(xs)
          and all(1 <= x <= 16 for x in xs),
          "shamir: indices repetidos o fuera")
    largo = len(partes[0][1])
    exige(all(len(y) == largo for _x, y in partes),
           "shamir: largos distintos")
    secreto = bytearray(largo)
    for i in range(largo):
        acc = 0
        for j, (xj, yj) in enumerate(partes):
            num, den = 1, 1
            for k, (xk, _yk) in enumerate(partes):
                if k == j:
                    continue
                num = _gf_mul(num, xk)
                den = _gf_mul(den, xj ^ xk)
            acc ^= _gf_mul(yj[i], _gf_div(num, den))
        secreto[i] = acc
    return bytes(secreto)


def _paso(pasos, nombre, detalle):
    previo = pasos[-1]["hash"] if pasos else "0" * 64
    cuerpo = {"n": len(pasos) + 1, "paso": nombre,
              "detalle": detalle, "previo": previo}
    cuerpo["hash"] = sha256_hex(
        DOM_RAIZ + canonico(cuerpo))
    pasos.append(cuerpo)


def ensayo(destino, epoca=1, dias=365):
    exige(epoca >= 1, "epoca menor que 1")
    exige(1 <= dias <= 3650, "vigencia fuera de rango")
    os.makedirs(destino, exist_ok=False)
    os.chmod(destino, 0o700)
    raiz = genera_rsa()
    clave_epoca = genera_rsa()
    testigos = [genera_rsa(), genera_rsa()]
    huellas = [huella_clave(n, e) for n, e, _d
               in [raiz, clave_epoca] + testigos]
    exige(len(set(huellas)) == 4,
           "claves repetidas en la ceremonia")
    hoy = datetime.datetime.now(
        datetime.timezone.utc).date()
    vigencia = {
        "no_antes": hoy.isoformat(),
        "no_despues": (hoy + datetime.timedelta(
            days=dias)).isoformat()}
    escribe_privada(
        os.path.join(destino, "raiz-privada.txt"),
        *raiz, "raiz offline v149: no compartir, "
        "no copiar a maquina con red")
    escribe_publica(
        os.path.join(destino, "raiz-publica.txt"),
        raiz[0], raiz[1], "raiz offline v149")
    escribe_privada(
        os.path.join(destino, "epoca-privada.txt"),
        *clave_epoca, "epoca v149 firmada por la raiz")
    escribe_publica(
        os.path.join(destino, "epoca-publica.txt"),
        clave_epoca[0], clave_epoca[1],
        "epoca v149")
    for i, t in enumerate(testigos, 1):
        escribe_privada(
            os.path.join(
                destino, f"testigo{i}-privada.txt"),
            *t, f"testigo {i} ceremonia v149")
        escribe_publica(
            os.path.join(
                destino, f"testigo{i}-publica.txt"),
            t[0], t[1], f"testigo {i} ceremonia v149")
    # Reparto de la privada raiz: el secreto es
    # n||e||d en binario fijo (256+4+256 B).
    secreto = (raiz[0].to_bytes(256, "big")
               + raiz[1].to_bytes(4, "big")
               + raiz[2].to_bytes(256, "big"))
    partes = reparte(secreto)
    compromisos = []
    for x, y in partes:
        cuerpo = (f"# void parte {x} de {PARTES} "
                  f"umbral {UMBRAL} raiz v149: "
                  "guardar separada, no juntar "
                  "en maquina con red\n"
                  f"indice={x}\n"
                  f"umbral={UMBRAL}\n"
                  f"huella_raiz={huellas[0]}\n"
                  f"parte={y.hex()}\n")
        ruta = os.path.join(
            destino, f"parte-{x}.txt")
        fd = os.open(ruta, os.O_WRONLY | os.O_CREAT
                     | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(cuerpo)
        os.chmod(ruta, 0o600)
        compromisos.append({
            "indice": x,
            "sha256": sha256_hex(cuerpo.encode())})
    delegacion = {
        "epoca": epoca,
        "raiz_huella": huellas[0],
        "epoca_publica": publica_dict(
            clave_epoca[0], clave_epoca[1]),
        "epoca_huella": huellas[1],
        "vigencia": vigencia,
        "proposito": PROPOSITO,
    }
    pasos = []
    _paso(pasos, "raiz-generada",
          {"huella": huellas[0],
           "algoritmo": "rsa2048-sha256-pkcs1v15"})
    _paso(pasos, "epoca-generada",
          {"huella": huellas[1], "epoca": epoca})
    _paso(pasos, "raiz-repartida",
          {"umbral": UMBRAL, "partes": PARTES,
           "compromisos": compromisos})
    _paso(pasos, "testigos",
          {"huellas": huellas[2:]})
    transcripcion = {
        "version": VERSION,
        "tipo": "ceremonia-raiz-offline",
        "dominio": "VOID-ROOT1",
        "es_1_0": False,
        "bloqueos_1_0": BLOQUEOS,
        "nota": NOTA,
        "raiz_publica": publica_dict(raiz[0], raiz[1]),
        "raiz_huella": huellas[0],
        "delegacion": delegacion,
        "firma_raiz": firma_hex(
            raiz[0], raiz[2],
            DOM_RAIZ + canonico(delegacion)),
        "firma_posesion_epoca": firma_hex(
            clave_epoca[0], clave_epoca[2],
            DOM_EPOCA + canonico(delegacion)),
        "reparto": {"umbral": UMBRAL,
                    "partes": PARTES,
                    "compromisos": compromisos},
        "pasos": pasos,
        "testigos": [],
    }
    hash_sin_testigos = sha256_hex(
        DOM_RAIZ + canonico(transcripcion))
    for i, t in enumerate(testigos, 1):
        transcripcion["testigos"].append({
            "indice": i,
            "publica": publica_dict(t[0], t[1]),
            "huella": huellas[1 + i],
            "firma": firma_hex(
                t[0], t[2],
                DOM_TESTIGO
                + hash_sin_testigos.encode()),
        })
    transcripcion["hash_sin_testigos"] = \
        hash_sin_testigos
    cuerpo = (json.dumps(
        transcripcion, ensure_ascii=False,
        indent=2, sort_keys=True) + "\n").encode()
    exige(not RE_PRIVADA.search(cuerpo),
           "privada en la transcripcion")
    ruta_t = os.path.join(
        destino, "transcripcion.json")
    with open(ruta_t, "xb") as f:
        f.write(cuerpo)
    return {
        "ok": True,
        "destino": destino,
        "raiz_huella": huellas[0],
        "epoca": epoca,
        "epoca_huella": huellas[1],
        "testigos": 2,
        "testigos_huellas": huellas[2:],
        "aviso": "ensayo: raiz completa, epoca, "
                 "testigos y las 5 partes quedan "
                 "coubicados en el destino; en la "
                 "ceremonia real hay que separarlos, "
                 "destruir la raiz tras el reparto "
                 "y publicar raiz y testigos por "
                 "canal aparte (C10)",
        "reparto": f"{UMBRAL}-de-{PARTES}",
        "transcripcion": ruta_t,
        "transcripcion_sha256": sha256_hex(cuerpo),
        "es_1_0": False,
        "bloqueos_1_0": BLOQUEOS,
        "c10": "no_cumple hasta ceremonia real "
               "offline/HSM del operador",
    }


def _sin_duplicados(pares):
    datos = {}
    for k, v in pares:
        exige(k not in datos,
               "clave JSON duplicada: " + str(k))
        datos[k] = v
    return datos


def _huellas_fijadas(huellas_testigos_esperadas):
    # Fijacion externa de testigos (S-19): sin
    # huellas por canal aparte no hay atestacion,
    # solo claves autofirmadas en el papel.
    exige(huellas_testigos_esperadas,
           "faltan huellas de testigos fijadas "
           "por canal aparte (--huella-testigo): "
           "sin fijacion no verifica")
    fijadas = list(huellas_testigos_esperadas)
    exige(all(isinstance(h, str)
              and RE_HUELLA.fullmatch(h)
              for h in fijadas),
          "huella de testigo fijada no es "
          "sha256 hex de 64")
    exige(len(set(fijadas)) == len(fijadas),
          "huellas de testigos fijadas repetidas")
    exige(len(fijadas) >= 2,
           "faltan testigos fijados (minimo 2)")
    return set(fijadas)


def verifica(ruta, huella_raiz_esperada,
             huellas_testigos_esperadas=None):
    fijadas = _huellas_fijadas(
        huellas_testigos_esperadas)
    datos_bytes = open(ruta, "rb").read()
    exige(not RE_PRIVADA.search(datos_bytes),
           "material privado en la transcripcion")
    t = json.loads(
        datos_bytes,
        object_pairs_hook=_sin_duplicados)
    exige(isinstance(t, dict)
          and set(t) == CAMPOS_TRANSCRIPCION,
          "transcripcion con campos no exactos")
    exige(type(t.get("version")) is int
          and t["version"] == VERSION
          and t.get("tipo")
          == "ceremonia-raiz-offline"
          and t.get("dominio") == "VOID-ROOT1"
          and t.get("nota") == NOTA,
          "transcripcion no es VOID-ROOT1 v149")
    exige(t.get("es_1_0") is False
          and t.get("bloqueos_1_0") == BLOQUEOS,
          "bloqueos maquillados en transcripcion")
    n_raiz, e_raiz = clave_de_dict(
        t.get("raiz_publica"), "raiz")
    huella_raiz = huella_clave(n_raiz, e_raiz)
    exige(t.get("raiz_huella") == huella_raiz,
           "huella raiz no calza con su publica")
    exige(huella_raiz_esperada == huella_raiz,
           "huella raiz no calza con la de canal "
           "aparte: otra raiz o transcripcion ajena")
    delegacion = t.get("delegacion")
    exige(isinstance(delegacion, dict)
          and set(delegacion) == {
              "epoca", "raiz_huella",
              "epoca_publica", "epoca_huella",
              "vigencia", "proposito"},
          "delegacion con campos no exactos")
    exige(delegacion.get("raiz_huella")
          == huella_raiz,
          "delegacion de otra raiz")
    exige(delegacion.get("proposito") == PROPOSITO,
           "proposito de epoca no exacto")
    n_ep, e_ep = clave_de_dict(
        delegacion.get("epoca_publica"), "epoca")
    exige(delegacion.get("epoca_huella")
          == huella_clave(n_ep, e_ep),
          "huella de epoca no calza")
    exige(delegacion["epoca_huella"] != huella_raiz,
          "epoca es la propia raiz: sin separacion")
    exige(type(delegacion.get("epoca")) is int
          and delegacion["epoca"] >= 1,
          "epoca invalida")
    vigencia = delegacion.get("vigencia")
    exige(isinstance(vigencia, dict)
          and set(vigencia)
          == {"no_antes", "no_despues"},
          "vigencia con campos no exactos")
    try:
        desde = datetime.date.fromisoformat(
            vigencia["no_antes"])
        hasta = datetime.date.fromisoformat(
            vigencia["no_despues"])
    except (TypeError, ValueError):
        raise Falla("vigencia invalida")
    exige(desde.isoformat() == vigencia["no_antes"]
          and hasta.isoformat()
          == vigencia["no_despues"]
          and desde <= hasta
          and (hasta - desde).days <= 3650,
          "vigencia fuera de rango")
    hoy = datetime.datetime.now(
        datetime.timezone.utc).date()
    exige(desde <= hoy <= hasta,
           "epoca fuera de vigencia")
    verifica_firma(
        n_raiz, e_raiz, t.get("firma_raiz"),
        DOM_RAIZ + canonico(delegacion),
        "firma raiz sobre la epoca")
    verifica_firma(
        n_ep, e_ep, t.get("firma_posesion_epoca"),
        DOM_EPOCA + canonico(delegacion),
        "posesion de la epoca")
    reparto = t.get("reparto")
    exige(isinstance(reparto, dict)
          and set(reparto) == {
              "umbral", "partes", "compromisos"},
          "reparto con campos no exactos")
    exige(type(reparto.get("umbral")) is int
          and reparto["umbral"] == UMBRAL
          and type(reparto.get("partes")) is int
          and reparto["partes"] == PARTES,
          "reparto no es 3-de-5")
    compromisos = reparto.get("compromisos")
    exige(isinstance(compromisos, list)
          and len(compromisos) == PARTES
          and all(
              isinstance(c, dict)
              and set(c) == {"indice", "sha256"}
              and type(c["indice"]) is int
              and c["indice"] == i + 1
              and isinstance(c["sha256"], str)
              and RE_HUELLA.fullmatch(c["sha256"])
              for i, c in enumerate(compromisos)),
          "compromisos de partes invalidos")
    pasos = t.get("pasos")
    exige(isinstance(pasos, list)
          and [p.get("paso") if isinstance(p, dict)
               else None for p in pasos] == [
              "raiz-generada", "epoca-generada",
              "raiz-repartida", "testigos"],
          "pasos de ceremonia incompletos")
    previo = "0" * 64
    for i, p in enumerate(pasos, 1):
        exige(set(p) == {"n", "paso", "detalle",
                         "previo", "hash"}
              and type(p.get("n")) is int
              and p["n"] == i
              and p.get("previo") == previo
              and isinstance(p.get("detalle"), dict),
              "cadena de pasos rota")
        cuerpo = {k: p[k] for k in
                  ("n", "paso", "detalle", "previo")}
        exige(p.get("hash") == sha256_hex(
            DOM_RAIZ + canonico(cuerpo)),
            "hash de paso no calza")
        previo = p["hash"]
    exige(pasos[0]["detalle"] == {
              "huella": huella_raiz,
              "algoritmo":
                  "rsa2048-sha256-pkcs1v15"}
          and pasos[1]["detalle"] == {
              "huella": delegacion["epoca_huella"],
              "epoca": delegacion["epoca"]}
          and pasos[2]["detalle"] == {
              "umbral": UMBRAL, "partes": PARTES,
              "compromisos": compromisos},
          "pasos no amarran raiz/epoca/reparto")
    testigos = t.get("testigos")
    exige(isinstance(testigos, list)
          and len(testigos) >= 2,
           "faltan testigos (minimo 2)")
    sin_testigos = dict(t)
    sin_testigos["testigos"] = []
    hash_esperado = sha256_hex(
        DOM_RAIZ + canonico(
            {k: v for k, v in sin_testigos.items()
             if k != "hash_sin_testigos"}))
    # El hash firmado se calculo sin el campo
    # hash_sin_testigos y con testigos vacio.
    exige(t.get("hash_sin_testigos")
          == hash_esperado,
          "hash sin testigos no calza")
    huellas_t = []
    por_indice = []
    indices_t = set()
    for testigo in testigos:
        exige(isinstance(testigo, dict)
              and set(testigo) == {
                  "indice", "publica", "huella",
                  "firma"}
              and type(testigo.get("indice")) is int
              and testigo["indice"] >= 1,
              "testigo con campos no exactos")
        exige(testigo["indice"] not in indices_t,
               "indice de testigo repetido")
        indices_t.add(testigo["indice"])
        n_t, e_t = clave_de_dict(
            testigo.get("publica"), "testigo")
        huella_t = huella_clave(n_t, e_t)
        exige(testigo.get("huella") == huella_t,
               "huella de testigo no calza")
        exige(huella_t not in huellas_t
              and huella_t not in
              (huella_raiz, delegacion["epoca_huella"]),
              "testigo repetido o es raiz/epoca")
        exige(huella_t in fijadas,
               "testigo no fijado por canal "
               "aparte: " + huella_t)
        huellas_t.append(huella_t)
        por_indice.append(
            (testigo["indice"], huella_t))
        verifica_firma(
            n_t, e_t, testigo.get("firma"),
            DOM_TESTIGO + hash_esperado.encode(),
            "firma de testigo")
    exige(len(huellas_t) >= 2,
           "faltan testigos fijados (minimo 2)")
    huellas_t = [h for _i, h in
                 sorted(por_indice)]
    exige(pasos[3]["detalle"]
          == {"huellas": huellas_t},
          "paso de testigos no amarra las "
          "huellas fijadas")
    return {
        "ok": True,
        "raiz_huella": huella_raiz,
        "epoca": delegacion["epoca"],
        "epoca_huella": delegacion["epoca_huella"],
        "testigos": len(testigos),
        "testigos_huellas": huellas_t,
        "reparto": f"{UMBRAL}-de-{PARTES}",
        "pasos": len(pasos),
        "es_1_0": False,
        "bloqueos_1_0": BLOQUEOS,
        "c10": "no_cumple hasta ceremonia real "
               "offline/HSM del operador",
    }


def reconstruye_cmd(rutas_partes, salida,
                    huella_raiz_esperada):
    exige(len(rutas_partes) >= UMBRAL,
           f"faltan partes: umbral {UMBRAL}, "
           f"traidas {len(rutas_partes)}")
    partes = []
    for ruta in rutas_partes:
        campos = lee_campos(ruta)
        exige(campos.get("umbral") == str(UMBRAL)
              and campos.get("huella_raiz")
              == huella_raiz_esperada,
              "parte de otra raiz o umbral")
        partes.append((int(campos["indice"]),
                       bytes.fromhex(campos["parte"])))
    secreto = reconstruye(partes)
    exige(len(secreto) == 516,
           "secreto reconstruido de largo malo")
    n = int.from_bytes(secreto[:256], "big")
    e = int.from_bytes(secreto[256:260], "big")
    d = int.from_bytes(secreto[260:], "big")
    exige(n.bit_length() == 2048 and e == 65537
          and huella_clave(n, e)
          == huella_raiz_esperada,
          "reconstruccion no calza con la huella "
          "raiz: partes insuficientes o ajenas")
    # Prueba de posesion antes de escribir.
    mensaje = DOM_RAIZ + b"reconstruida"
    verifica_firma(n, e, firma_hex(n, d, mensaje),
                   mensaje, "posesion raiz")
    escribe_privada(
        salida, n, e, d,
        "raiz reconstruida v149: no compartir")
    return {"ok": True, "salida": salida,
            "raiz_huella": huella_raiz_esperada,
            "partes_usadas": len(partes)}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="ceremonia raiz offline void")
    sub = parser.add_subparsers(dest="cmd",
                                required=True)
    p = sub.add_parser("ensayo")
    p.add_argument("--destino", required=True)
    p.add_argument("--epoca", type=int, default=1)
    p.add_argument("--dias", type=int, default=365)
    p = sub.add_parser("verifica")
    p.add_argument("--transcripcion", required=True)
    p.add_argument("--huella-raiz", required=True)
    p.add_argument("--huella-testigo",
                   action="append", default=[],
                   help="huella sha256 de testigo "
                        "fijada por canal aparte; "
                        "repetir por testigo "
                        "(minimo 2)")
    p = sub.add_parser("reconstruye")
    p.add_argument("--parte", action="append",
                   required=True)
    p.add_argument("--salida", required=True)
    p.add_argument("--huella-raiz", required=True)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "ensayo":
            datos = ensayo(args.destino, args.epoca,
                           args.dias)
        elif args.cmd == "verifica":
            datos = verifica(args.transcripcion,
                             args.huella_raiz,
                             args.huella_testigo)
        else:
            datos = reconstruye_cmd(
                args.parte, args.salida,
                args.huella_raiz)
    except (Falla, OSError, ValueError,
            KeyError) as exc:
        print(json.dumps(
            {"ok": False, "error": str(exc)},
            ensure_ascii=False))
        return 9
    print(json.dumps(datos, ensure_ascii=False,
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
