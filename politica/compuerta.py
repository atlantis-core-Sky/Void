#!/usr/bin/env python3
# void v186: politica v4 = v3 + pin
# clave_grafo_publica_sha256 firmado por el
# operador; el grafo se firma con clave
# distinta de la del operador y revisa/
# compila/corre exigen --clave-publica-grafo
# cuya huella calce el pin (misma clave,
# huella distinta o sin clave = veto).
# v177: JSON de politica estricto
# (sin claves duplicadas, NaN ni bool
# como entero) tras fuzz adversarial.
# Base v136: politica externa de
# capacidades.
# La llave declarada en el grafo (LLAVE_*) es una
# declaracion del programa, no una autorizacion:
# una IA que escribe el grafo entero puede
# declarar la llave que quiera. Quien autoriza
# es el operador, fuera del programa, firmando
# una politica RSA-2048/SHA-256 con la privada
# del aprobador (0600, nunca en el paquete
# publico ni en la politica). Esta compuerta
# verifica la firma contra eco/clave-publica.txt,
# extrae las capacidades que el programa pide
# (efectos y declaraciones de llave) y solo
# compila/corre si la politica firmada las
# permite todas pa' ese agente y ese destino
# externo exacto. Denegar por defecto: capacidad
# no listada = veto exit 7 sin tocar la salida.
# Solo biblioteca estandar. Sin emojis.
# Uso: python3 politica/compuerta.py --help
import argparse, hashlib, importlib.util, ipaddress
import json, os, shutil, signal, struct
import subprocess, sys, tempfile, threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
DOMINIO = b"VOID-POL1\n"
# v185: sobre de grafo firmado por el
# principal, dominio separado de la politica.
DOMINIO_GRAFO = b"VOID-GRAFO1\n"
PUBLICA_DEFECTO = os.path.join(
    RAIZ, "eco", "clave-publica.txt")
PRIVADA_DEFECTO = os.path.join(
    RAIZ, "eco", "clave-privada.txt")

_spec = importlib.util.spec_from_file_location(
    "void_ia", os.path.join(RAIZ, "ia", "void_ia.py"))
void_ia = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(void_ia)

# Capacidades que una politica puede otorgar.
# Nombre corto y estable: es el contrato entre
# operador y compuerta, no el nombre del op.
CAPACIDADES = {
    "arena", "registro", "simd", "hilo", "tiempo",
    "azar", "humano.aprueba", "sesion.revocar",
    "disco.leer", "disco.escribir",
    "archivo.leer", "archivo.escribir",
    "red", "red6", "red.leer",
    "externa", "externa6",
}
# Declaracion de llave -> capacidad pedida.
# Declararla ya es pedirla, aunque el efecto no
# se use: minimo privilegio tambien en lo que
# se declara.
DECLARACION = {
    3: "red.leer", 5: "arena", 14: "disco.leer",
    17: "sesion.revocar", 18: "humano.aprueba",
    20: "registro", 57: "disco.escribir",
    65: "hilo", 68: "red", 70: "tiempo",
    72: "archivo.leer", 73: "archivo.escribir",
    75: "externa", 77: "azar", 80: "externa6",
    81: "externa6", 83: "red6",
}
# Efecto -> capacidad pedida. ARCHIVO se revisa
# por sub-op; VEC/ANCHO son simd sin llave.
EFECTO = {
    48: "arena", 49: "registro", 55: "disco.leer",
    56: "disco.escribir", 63: "simd", 64: "hilo",
    66: "simd", 67: "red", 69: "tiempo",
    74: "externa", 76: "azar", 79: "externa6",
    82: "red6", 10: "disco.escribir",
    11: "externa", 15: "disco.leer",
    16: "sesion.revocar",
}
ARCHIVO_LEER = {0, 2, 9}
ARCHIVO_ESCRIBIR = {1, 3, 7, 8, 10, 11, 12}
# v182 L-02: cota captura corre, rangos servicio.
SALIDA_MAX_DEFECTO = 262144
TIMEOUT_DEFECTO = 300


class Falla(Exception):
    pass


def exige(condicion, mensaje):
    if not condicion:
        raise Falla(mensaje)


def lee_json_estricto(ruta):
    # v177: json.load aceptaba claves duplicadas
    # (la ultima gana) y NaN/Infinity; en una
    # politica firmada eso es ambiguo. Duplicada
    # o constante no JSON = veto, no sorpresa.
    texto = open(ruta, encoding="utf-8").read()

    def sin_duplicadas(pares):
        datos = {}
        for clave, valor in pares:
            exige(clave not in datos,
                  f"json: clave duplicada {clave!r}")
            datos[clave] = valor
        return datos

    def sin_constante(nombre):
        raise Falla(f"json: constante {nombre} no valida")

    try:
        return json.loads(
            texto, object_pairs_hook=sin_duplicadas,
            parse_constant=sin_constante)
    except Falla:
        raise
    except ValueError as exc:
        raise Falla(f"json no valido: {exc}")


def canonico(datos):
    return json.dumps(
        datos, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")


def lee_clave(ruta, privada=False):
    campos = {}
    for linea in open(ruta, encoding="utf-8"):
        linea = linea.strip()
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.split("=", 1)
            campos[k.strip()] = v.strip()
    exige("n" in campos and "e" in campos,
          f"clave sin n/e: {ruta}")
    n, e = int(campos["n"], 16), int(campos["e"])
    exige(n.bit_length() == 2048 and e == 65537,
          f"clave no es RSA-2048 e=65537: {ruta}")
    if privada:
        exige("d" in campos,
              f"clave privada sin d: {ruta}")
        return n, e, int(campos["d"], 16)
    return n, e


def huella_clave(n, e):
    return hashlib.sha256(
        n.to_bytes(256, "big") + b":"
        + str(e).encode()).hexdigest()


def em_pkcs1_sha256(mensaje):
    digest = hashlib.sha256(mensaje).digest()
    sufijo = bytes.fromhex(
        "3031300d060960864801650304020105000420")
    relleno = 256 - len(sufijo) - 32 - 3
    return (b"\x00\x01" + b"\xff" * relleno
            + b"\x00" + sufijo + digest)


def firma_hex(n, d, mensaje):
    return "%0512x" % pow(
        int.from_bytes(em_pkcs1_sha256(mensaje),
                       "big"), d, n)


def verifica_firma(n, e, hexfirma, mensaje):
    exige(isinstance(hexfirma, str)
          and len(hexfirma) == 512
          and all(c in "0123456789abcdef"
                  for c in hexfirma),
          "politica: firma no es hex de 256 B")
    firma = int(hexfirma, 16)
    exige(firma < n, "politica: firma fuera de rango")
    em = pow(firma, e, n).to_bytes(256, "big")
    exige(em == em_pkcs1_sha256(mensaje),
          "politica: firma no verifica (alterada, "
          "de otra clave o firmada por la propia IA "
          "sin la privada del operador)")


def cuerpo_grafo(sobre):
    return {k: sobre[k] for k in (
        "principal", "programa_sha256",
        "capacidades", "presupuesto_max_ms",
        "vence_unix")}


def firma_grafo(n, d, principal, programa_sha256,
                capacidades, presupuesto_max_ms,
                vence_unix):
    """Principal: firma el otorgamiento
    sobre el grafo exacto (hash), no solo la
    politica general. Devuelve el sobre
    grafo_firmado de v3/v4; en v4 quien firma
    usa clave distinta de la del operador y
    su huella va clavada en la politica."""
    sobre = {"principal": principal,
             "programa_sha256": programa_sha256,
             "capacidades": sorted(capacidades),
             "presupuesto_max_ms": presupuesto_max_ms,
             "vence_unix": vence_unix}
    sobre["firma"] = firma_hex(
        n, d, DOMINIO_GRAFO + canonico(sobre))
    return sobre


def _decimal_canonico(texto, maximo):
    return (texto.isascii() and texto.isdigit()
            and len(texto) <= 10
            and not (len(texto) > 1
                     and texto[0] == "0")
            and 1 <= int(texto) <= maximo)


def _destino_politica_valido(destino, es6):
    # v191: destino firmado solo en la forma
    # canonica exacta que destino_externa/6
    # deriva de la llave. Antes cualquier
    # string firmaba ("basura", puerto 0 o
    # 99999, ceros a la izquierda, IPv6
    # expandida): nunca calzaba (fail-closed
    # en revisa) pero el operador firmaba un
    # destino ambiguo o imposible. Ahora la
    # politica misma es invalida, exit 9.
    if es6:
        if not destino.startswith("[") \
                or "]:" not in destino:
            return False
        ip, resto = destino[1:].split("]:", 1)
        try:
            addr = ipaddress.IPv6Address(ip)
        except ValueError:
            return False
        if str(addr) != ip:
            return False
        hi, lo = int(addr) >> 64, \
            int(addr) & 0xFFFFFFFFFFFFFFFF
        # Misma sana que llave_externa6_valida.
        if (hi == 0 and lo == 0) \
                or hi >> 56 == 0xFF \
                or hi >> 54 in (0x3FA, 0x3FB) \
                or (hi == 0 and lo >> 32 == 0xFFFF) \
                or (hi == 0 and lo >> 32 == 0
                    and lo != 1):
            return False
    else:
        partes = destino.split(":")
        if len(partes) != 3:
            return False
        ip, resto = partes[0], ":".join(partes[1:])
        octetos = ip.split(".")
        if len(octetos) != 4 or any(
                not _decimal_canonico(x, 255)
                and x != "0" for x in octetos):
            return False
        if not 1 <= int(octetos[0]) <= 223:
            return False
    puerto_id = resto.split(":")
    return (len(puerto_id) == 2
            and _decimal_canonico(puerto_id[0], 0xFFFF)
            and _decimal_canonico(
                puerto_id[1], 0xFFFFFFFF))


def valida_politica(pol):
    exige(isinstance(pol, dict), "politica no es objeto")
    base={"version","agente","capacidades",
          "externa_destinos","externa6_destinos",
          "max_nodos","vence_unix"}
    v2=base|{"principal","programa_sha256",
             "presupuesto_max_ms","memoria_mb",
             "salida_max_bytes"}
    v3=v2|{"grafo_firmado"}
    # v186: v4 clava la huella de la clave
    # publica del grafo dentro de la politica
    # firmada por el operador; quien firma el
    # grafo ya no puede ser la misma clave.
    v4=v3|{"clave_grafo_publica_sha256"}
    exige(set(pol) in (base,v2,v3,v4),
          "politica: campos no exactos "
          f"{sorted(pol)}")
    exige(type(pol["version"]) is int
          and pol["version"] in (1,2,3,4)
          and (set(pol)==base)==(pol["version"]==1)
          and (set(pol)==v3)==(pol["version"]==3)
          and (set(pol)==v4)==(pol["version"]==4),
          "politica version/campos no calzan")
    if pol["version"] in (2,3,4):
        exige(isinstance(pol["principal"],str)
              and pol["principal"]
              and len(pol["principal"])<=64,
              "politica: principal malo")
        h=pol["programa_sha256"]
        exige(h is None or (isinstance(h,str)
              and len(h)==64 and all(c in "0123456789abcdef" for c in h)),
              "politica: programa_sha256 malo")
        for campo,lo,hi in (("presupuesto_max_ms",1,300000),
                            ("memoria_mb",16,4096),
                            ("salida_max_bytes",1024,1048576)):
            exige(type(pol[campo]) is int and lo<=pol[campo]<=hi,
                  f"politica: {campo} fuera de rango")
    if pol["version"]==4:
        pin=pol["clave_grafo_publica_sha256"]
        exige(isinstance(pin,str) and len(pin)==64
              and all(c in "0123456789abcdef"
                      for c in pin),
              "politica: clave_grafo_publica_"
              "sha256 no es huella hex de 32 B")
    if pol["version"] in (3,4):
        g=pol["grafo_firmado"]
        exige(isinstance(g,dict) and set(g)=={
            "principal","programa_sha256",
            "capacidades","presupuesto_max_ms",
            "vence_unix","firma"},
            "grafo_firmado: campos no exactos")
        exige(g["principal"]==pol["principal"],
              "grafo_firmado: principal distinto "
              "al de la politica")
        exige(isinstance(g["programa_sha256"],str)
              and len(g["programa_sha256"])==64
              and all(c in "0123456789abcdef"
                      for c in g["programa_sha256"]),
              "grafo_firmado: sha256 malo")
        exige(pol["programa_sha256"] is None
              or pol["programa_sha256"]
              ==g["programa_sha256"],
              "grafo_firmado: sha distinto al "
              "de la politica")
        gc=g["capacidades"]
        exige(isinstance(gc,list)
              and all(isinstance(c,str) for c in gc)
              and len(gc)==len(set(gc))
              and not set(gc)-CAPACIDADES,
              "grafo_firmado: capacidades malas")
        exige(type(g["presupuesto_max_ms"]) is int
              and 1<=g["presupuesto_max_ms"]
              <=pol["presupuesto_max_ms"],
              "grafo_firmado: presupuesto pasa "
              "el techo de la politica")
        exige(type(g["vence_unix"]) is int,
              "grafo_firmado: vence no entero")
        exige(isinstance(g["firma"],str)
              and len(g["firma"])==512,
              "grafo_firmado: firma no hex 256 B")
    exige(isinstance(pol["agente"], str)
          and pol["agente"]
          and len(pol["agente"]) <= 64,
          "politica: agente malo")
    caps = pol["capacidades"]
    exige(isinstance(caps, list)
          and all(isinstance(c, str) for c in caps)
          and len(caps) == len(set(caps)),
          "politica: capacidades no es lista unica")
    desconocidas = set(caps) - CAPACIDADES
    exige(not desconocidas,
          "politica: capacidades desconocidas "
          + ",".join(sorted(desconocidas)))
    for campo in ("externa_destinos",
                  "externa6_destinos"):
        destinos = pol[campo]
        exige(isinstance(destinos, list)
              and all(isinstance(d, str)
                      for d in destinos)
              and len(destinos) == len(set(destinos)),
              f"politica: {campo} no es lista unica")
        exige(all(_destino_politica_valido(
                d, campo == "externa6_destinos")
                for d in destinos),
              f"politica: {campo} destino no "
              "canonico ip:puerto:id")
    exige(type(pol["max_nodos"]) is int
          and 1 <= pol["max_nodos"] <= 200000,
          "politica: max_nodos fuera de 1..200000")
    exige(type(pol["vence_unix"]) is int,
          "politica: vence_unix no es entero")
    ahora = int(time.time())
    exige(pol["vence_unix"] > ahora,
          "politica vencida: el operador firma otra")
    if pol["version"] in (3,4):
        exige(pol["grafo_firmado"]["vence_unix"]
              > ahora,
              "grafo_firmado vencido")
        exige(pol["grafo_firmado"]["vence_unix"]
              <= pol["vence_unix"],
              "grafo_firmado vence despues que "
              "la politica")
    exige(pol["vence_unix"] <= ahora + 366 * 86400,
          "politica vence demasiado lejos "
          "(maximo 366 dias: rotar es parte del trato)")
    return pol


def lee_politica_firmada(ruta, ruta_publica):
    datos = lee_json_estricto(ruta)
    exige(isinstance(datos, dict)
          and set(datos) == {"politica", "firma"},
          "politica firmada: sobre no exacto "
          "{politica, firma}")
    pol = valida_politica(datos["politica"])
    n, e = lee_clave(ruta_publica)
    verifica_firma(n, e, datos["firma"],
                   DOMINIO + canonico(pol))
    return pol, huella_clave(n, e), n, e


def destino_externa(nodos):
    for op, a, b in nodos:
        if op == 75:
            # a lleva los octetos en little-endian:
            # primer octeto en el byte bajo.
            ip = ".".join(
                str((a >> (8 * i)) & 0xFF)
                for i in range(4))
            return f"{ip}:{a >> 32}:{b >> 32}"
    return None


def destino_externa6(nodos):
    hi = lo = meta_a = meta_b = None
    for op, a, b in nodos:
        if op == 80:
            hi, lo = a, b
        elif op == 81:
            meta_a, meta_b = a, b
    if hi is None or meta_a is None:
        return None
    ip = ipaddress.IPv6Address((hi << 64) | lo)
    return f"[{ip}]:{meta_a & 0xFFFF}:{meta_b}"


def capacidades_pedidas(nodos):
    pedidas = set()
    for op, a, b in nodos:
        if op in DECLARACION:
            pedidas.add(DECLARACION[op])
        if op in EFECTO:
            pedidas.add(EFECTO[op])
        if op == 71:
            sub = b & 15
            if sub in ARCHIVO_LEER:
                pedidas.add("archivo.leer")
            elif sub in ARCHIVO_ESCRIBIR:
                pedidas.add("archivo.escribir")
            elif sub in (4, 5, 6):
                pedidas.add("archivo.leer")
            else:
                pedidas.add("archivo.leer")
                pedidas.add("archivo.escribir")
    return pedidas


def revisa(ruta_programa, ruta_politica, agente,
           ruta_publica, ruta_publica_grafo=None):
    """Recibo de decision. No compila ni corre.
    v186: en politica v4 ruta_publica_grafo es
    obligatoria, su huella debe calzar el pin
    firmado clave_grafo_publica_sha256 y ser
    distinta de la clave del operador; sin
    clave, huella distinta o misma clave =
    veto. En v1-v3 se ignora (compat: el grafo
    v3 sigue verificando con la del operador).
    """
    datos = open(ruta_programa, "rb").read()
    recibo = {
        "programa": os.path.basename(ruta_programa),
        "sha256": hashlib.sha256(datos).hexdigest(),
        "agente": agente,
        "decision": "veto",
        "motivos": [],
    }
    try:
        pol, huella_pub, pub_n, pub_e = \
            lee_politica_firmada(
            ruta_politica, ruta_publica)
    except (Falla, OSError, ValueError) as exc:
        recibo["motivos"] = [str(exc)]
        recibo["error_politica"] = True
        return recibo
    recibo["politica"] = {
        "agente": pol["agente"],
        "capacidades": sorted(pol["capacidades"]),
        "externa_destinos": pol["externa_destinos"],
        "externa6_destinos":
            pol["externa6_destinos"],
        "max_nodos": pol["max_nodos"],
        "vence_unix": pol["vence_unix"],
        "version": pol["version"],
        "principal": pol.get("principal",pol["agente"]),
        "programa_sha256": pol.get("programa_sha256"),
        "presupuesto_max_ms": pol.get("presupuesto_max_ms"),
        "memoria_mb": pol.get("memoria_mb",1024),
        "salida_max_bytes": pol.get("salida_max_bytes"),
        "clave_publica_sha256": huella_pub,
        "clave_grafo_publica_sha256":
            pol.get("clave_grafo_publica_sha256"),
        "firma_verificada": True,
        "grafo_firmado": pol["version"] in (3, 4),
    }
    try:
        texto = datos.decode("utf-8")
    except UnicodeDecodeError:
        recibo["motivos"] = ["programa no es UTF-8"]
        recibo["error_programa"] = True
        return recibo
    nodos, errores = void_ia.parsea(texto)
    errores += void_ia.valida(nodos) if nodos else []
    recibo["nodos"] = len(nodos)
    if errores:
        recibo["motivos"] = errores
        recibo["error_programa"] = True
        return recibo
    pedidas = capacidades_pedidas(nodos)
    recibo["capacidades_pedidas"] = sorted(pedidas)
    # v182 L-01 presupuesto FORMA 1/2 expuesto
    # para imponerlo como deadline de pared.
    recibo["forma"] = nodos[0][1]
    declarado = next(
        (a for op, a, b in nodos if op == 6), None) \
        if nodos[0][1] in (1, 2) else None
    # v184: FORMA 3 no declara presupuesto; el
    # otorgamiento firmado pone el techo. Sin
    # techo v2 manda timeout operador en corre.
    techo = pol.get("presupuesto_max_ms")
    recibo["presupuesto_declarado_ms"] = declarado
    recibo["presupuesto_ms"] = (
        min(declarado,techo) if declarado is not None and techo is not None
        else declarado if declarado is not None else techo)
    recibo["principal"] = pol.get("principal",pol["agente"])
    motivos = []
    if pol["agente"] != agente:
        motivos.append(
            f"politica es pa' agente "
            f"{pol['agente']!r}, no {agente!r}")
    if pol.get("programa_sha256") is not None and \
            pol["programa_sha256"] != recibo["sha256"]:
        motivos.append(
            "programa_sha256 no calza con el "
            "otorgamiento firmado del principal")
    if len(nodos) > pol["max_nodos"]:
        motivos.append(
            f"{len(nodos)} nodos pasa max_nodos "
            f"{pol['max_nodos']}")
    # v185 grafo firmado por el principal:
    # firma sobre hash exacto + capacidades +
    # presupuesto + vence, dominio separado.
    # Alterar cualquiera veta aunque la
    # politica general este bien firmada.
    # v186: en v4 la firma del grafo verifica
    # con la clave separada presentada, no con
    # la del operador; el pin firmado decide
    # cual es esa clave. Sin clave grafo,
    # huella que no calza el pin o misma clave
    # que el operador = veto (exit 7), aunque
    # la firma del grafo verificara.
    if pol["version"] in (3, 4):
        g = pol["grafo_firmado"]
        recibo["grafo_principal"] = g["principal"]
        grafo_n, grafo_e = pub_n, pub_e
        clave_grafo_ok = True
        # verificada = firma valida Y clave
        # confiable (pin calza, separada).
        clave_grafo_confiable = True
        if pol["version"] == 4:
            recibo["grafo_clave_publica_sha256"] = None
            if not ruta_publica_grafo:
                clave_grafo_ok = False
                motivos.append(
                    "clave grafo obligatoria en "
                    "politica v4: falta "
                    "--clave-publica-grafo")
            else:
                try:
                    grafo_n, grafo_e = lee_clave(
                        ruta_publica_grafo)
                except (Falla, OSError,
                        ValueError) as exc:
                    clave_grafo_ok = False
                    motivos.append(
                        "clave grafo no valida: "
                        + str(exc))
                else:
                    huella_grafo = huella_clave(
                        grafo_n, grafo_e)
                    recibo[
                        "grafo_clave_publica_sha256"
                    ] = huella_grafo
                    if huella_grafo != pol[
                            "clave_grafo_publica_"
                            "sha256"]:
                        motivos.append(
                            "clave grafo: huella no "
                            "calza el pin firmado "
                            "clave_grafo_publica_"
                            "sha256")
                        clave_grafo_confiable = False
                    if (grafo_n, grafo_e) == \
                            (pub_n, pub_e) or \
                            huella_grafo == huella_pub:
                        motivos.append(
                            "clave grafo es la misma "
                            "que la del operador: "
                            "v4 exige clave separada")
                        clave_grafo_confiable = False
        if clave_grafo_ok:
            try:
                verifica_firma(
                    grafo_n, grafo_e, g["firma"],
                    DOMINIO_GRAFO
                    + canonico(cuerpo_grafo(g)))
                recibo["grafo_firma_verificada"] = \
                    clave_grafo_confiable
            except Falla as exc:
                recibo["grafo_firma_verificada"] = False
                motivos.append(
                    "grafo_firmado: firma no verifica "
                    "sobre el grafo otorgado")
        else:
            recibo["grafo_firma_verificada"] = False
        if g["programa_sha256"] != recibo["sha256"]:
            motivos.append(
                "grafo_firmado: hash no calza con "
                "el programa presentado")
        faltan_g = pedidas - set(g["capacidades"])
        for cap in sorted(faltan_g):
            motivos.append(
                f"capacidad {cap} pedida pero no "
                "otorgada en el grafo firmado")
        sobran_g = set(g["capacidades"]) \
            - set(pol["capacidades"])
        for cap in sorted(sobran_g):
            motivos.append(
                f"capacidad {cap} en grafo firmado "
                "pero fuera de la politica")
        techo_g = g["presupuesto_max_ms"]
        if recibo["presupuesto_ms"] is None or \
                techo_g < recibo["presupuesto_ms"]:
            recibo["presupuesto_ms"] = techo_g
    faltan = pedidas - set(pol["capacidades"])
    for cap in sorted(faltan):
        motivos.append(
            f"capacidad {cap} declarada/usada en "
            "el grafo pero no otorgada por la "
            "politica firmada del operador")
    dest = destino_externa(nodos)
    if dest is not None:
        recibo["externa_destino"] = dest
        if dest not in pol["externa_destinos"]:
            motivos.append(
                f"destino externa {dest} no esta "
                "en la politica firmada")
    dest6 = destino_externa6(nodos)
    if dest6 is not None:
        recibo["externa6_destino"] = dest6
        if dest6 not in pol["externa6_destinos"]:
            motivos.append(
                f"destino externa6 {dest6} no esta "
                "en la politica firmada")
    recibo["motivos"] = motivos
    recibo["decision"] = "permite" if not motivos \
        else "veto"
    return recibo


def codigo_de(recibo):
    if recibo.get("error_politica") \
            or recibo.get("error_programa"):
        return 9
    return 0 if recibo["decision"] == "permite" else 7

# v180 frontera seguridad real: corre nunca
# ejecuta el ELF directo en el host. Sandbox
# obligatorio bwrap+seccomp+prlimit, fail-closed
# sin bwrap/prlimit; red namespace si la
# politica no otorga red/externa; solo /work
# (tmp) escribible y visible: READFILE/
# WRITEFILE argv[1] queda confinado a /work,
# rutas del host no existen dentro. Seccomp
# exacto por capacidades otorgadas.
SYS_BASE = {0,1,3,5,8,9,10,11,12,13,14,59,60,
            158,218,231,273,302,334,
            39,61,102,104,107,186,247}
SYS_DISCO = {2,257,21,262,269,87,263,82,264,316,
             83,258,73,74,75,77,17,18,19,20}
SYS_HILO = {56,202,24}
SYS_TIEMPO = {228,35,230,283,286}
SYS_AZAR = {318}
SYS_RED = {41,42,43,49,50,44,45,46,47,54,55,48,
           288,7,270,23,271,291,232,233,39,310,311}
CAP_RED = {"red","red6","red.leer","externa",
           "externa6"}

def syscalls_para(capacidades):
    import importlib.util as _ilu
    _s=_ilu.spec_from_file_location("void_seccomp",os.path.join(os.path.dirname(os.path.abspath(__file__)),"seccomp.py"))
    _m=_ilu.module_from_spec(_s);_s.loader.exec_module(_m)
    return _m.syscalls_para(capacidades)

def filtro_seccomp(permitidas,capacidades=None):
    import importlib.util as _ilu
    _s=_ilu.spec_from_file_location("void_seccomp",os.path.join(os.path.dirname(os.path.abspath(__file__)),"seccomp.py"))
    _m=_ilu.module_from_spec(_s);_s.loader.exec_module(_m)
    return _m.filtro_seccomp(permitidas,capacidades)

def corre_capturando(cmd, cwd, timeout, max_salida,
                     pass_fds=()):
    """v182: salida acotada por flujo, mata grupo
    al exceder/timeout. Fusionado con sandbox
    v180: cmd ya es prlimit+bwrap+seccomp."""
    proc = subprocess.Popen(
        cmd, cwd=cwd, env={}, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True, pass_fds=pass_fds)
    salida, errores = bytearray(), bytearray()
    excede = threading.Event()
    def lector(flujo, destino):
        while True:
            bloque = flujo.read(65536)
            if not bloque:
                return
            if len(destino) + len(bloque) > max_salida:
                excede.set()
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                destino.extend(
                    bloque[:max_salida - len(destino)])
                return
            destino.extend(bloque)
    hilos = [threading.Thread(target=lector,
             args=(proc.stdout, salida), daemon=True),
             threading.Thread(target=lector,
             args=(proc.stderr, errores), daemon=True)]
    for hilo in hilos:
        hilo.start()
    try:
        codigo = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        for hilo in hilos:
            hilo.join(timeout=2)
        return None, bytes(salida), bytes(errores), \
            excede.is_set()
    if excede.is_set():
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    for hilo in hilos:
        hilo.join(timeout=2)
    return codigo, bytes(salida), bytes(errores), \
        excede.is_set()


def corre_sandbox(destino, tmp, args, capacidades,
                  timeout=TIMEOUT_DEFECTO,
                  max_salida=SALIDA_MAX_DEFECTO,
                  memoria_mb=1024):
    bwrap = shutil.which("bwrap")
    prlimit = shutil.which("prlimit")
    exige(bwrap, "falta bwrap: sin sandbox no "
                 "se corre (fail-closed v180)")
    exige(prlimit, "falta prlimit: sin limites "
                   "no se corre (fail-closed v180)")
    red = bool(capacidades & CAP_RED)
    # Namespace de red si el host lo permite;
    # si bwrap no puede (loopback RTM_NEWADDR
    # en esta VM), seccomp sin syscalls de
    # socket sigue cerrando la red y el
    # recibo declara red_namespace=false.
    red_ns = False
    if not red:
        prueba = subprocess.run(
            [bwrap, "--die-with-parent",
             "--unshare-net", "--dev", "/dev",
             "--tmpfs", "/tmp", "/bin/true"]
            if os.path.exists("/bin/true") else
            [bwrap, "--die-with-parent",
             "--unshare-net", "--ro-bind", "/usr",
             "/usr", "--symlink", "usr/bin",
             "/bin", "--dev", "/dev",
             "--tmpfs", "/tmp", "/bin/true"],
            capture_output=True, timeout=10)
        red_ns = prueba.returncode == 0
    import math
    cmd = [prlimit, f"--cpu={max(1,math.ceil(timeout))}",
           f"--as={memoria_mb*1024*1024}",
           "--stack=8388608", "--fsize=16777216",
           "--nofile=1024", "--nproc=128",
           "--core=0", "--",
           bwrap, "--die-with-parent",
           "--new-session", "--clearenv",
           "--unshare-pid", "--unshare-ipc",
           "--unshare-uts", "--cap-drop", "ALL",
           "--hostname", "void"]
    if red_ns:
        cmd += ["--unshare-net"]
    escritura = bool(capacidades & {"disco.escribir","archivo.escribir"})
    cmd += [("--bind" if escritura else "--ro-bind"), tmp, "/work",
            "--dev", "/dev", "--tmpfs", "/tmp"]
    # v185/v186 auditor: tmpfs /tmp, raiz tmpfs
    # y /dev escribibles dejaban openat2
    # crear PWN en /, /dev y /dev/shm en
    # solo-lectura (dotdot/dirfd). Los tres
    # remount-ro; uno solo deja otro abierto.
    # v188: tambien en escritura. Medido:
    # WRITEFILE argv /tmp/x, /x y /dev/x
    # salia de /work a tmpfs efimero del
    # sandbox (host intacto, pero no era
    # confinamiento a /work). El bind de
    # /work es submontaje y queda rw.
    cmd += ["--remount-ro", "/tmp",
            "--remount-ro", "/dev",
            "--remount-ro", "/"]
    cmd += ["--chdir", "/work"]
    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, filtro_seccomp(
            syscalls_para(capacidades),capacidades))
        os.close(w_fd); w_fd = None
        cmd += ["--seccomp", str(r_fd),
                "/work/programa"] + list(args)
        return corre_capturando(
            cmd, tmp, timeout, max_salida,
            pass_fds=(r_fd,)), red_ns
    finally:
        os.close(r_fd)
        if w_fd is not None:
            os.close(w_fd)


def main():
    ap = argparse.ArgumentParser(
        description="politica externa de "
                    "capacidades void")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser(
        "firma",
        help="operador: firma una politica JSON")
    p.add_argument("politica")
    p.add_argument("salida")
    p.add_argument("--privada", default=PRIVADA_DEFECTO)
    p = sub.add_parser(
        "firma-grafo",
        help="principal: firma otorgamiento "
             "sobre el grafo exacto (v3/v4; en "
             "v4 con --clave-privada-grafo "
             "separada de la del operador)")
    p.add_argument("programa")
    p.add_argument("salida")
    p.add_argument("--principal", required=True)
    p.add_argument("--capacidades", required=True,
                   help="lista separada por comas")
    p.add_argument("--presupuesto-ms", type=int,
                   required=True)
    p.add_argument("--vence-dias", type=int,
                   default=30)
    p.add_argument("--privada", default=PRIVADA_DEFECTO,
                   help="compat v3: privada que "
                        "firma el grafo")
    p.add_argument("--clave-privada-grafo",
                   default=None,
                   help="v4: privada separada del "
                        "principal pa' firmar el "
                        "grafo; manda sobre --privada")
    for nombre in ("revisa", "compila", "corre"):
        p = sub.add_parser(nombre)
        p.add_argument("programa")
        if nombre == "compila":
            p.add_argument("salida")
        p.add_argument("--politica", required=True)
        p.add_argument("--agente",
                       default="ia-externa")
        p.add_argument("--publica",
                       default=PUBLICA_DEFECTO)
        p.add_argument(
            "--clave-publica-grafo", default=None,
            help="v4 obligatoria: publica del "
                 "grafo; su huella debe calzar "
                 "el pin firmado y ser distinta "
                 "de la del operador")
        if nombre == "corre":
            p.add_argument(
                "--salida-max-bytes", type=int,
                default=SALIDA_MAX_DEFECTO,
                help="cota por flujo, 1024..1048576")
            p.add_argument(
                "--timeout-segundos", type=float,
                default=TIMEOUT_DEFECTO,
                help="timeout de pared, 1..300")
            p.add_argument("args", nargs="*")
    args = ap.parse_args()

    if args.cmd == "firma":
        try:
            pol = valida_politica(json.load(
                open(args.politica, encoding="utf-8")))
            n, e, d = lee_clave(args.privada,
                                privada=True)
        except (Falla, OSError, ValueError) as exc:
            print(json.dumps(
                {"ok": False, "error": str(exc)},
                ensure_ascii=False))
            return 9
        sobre = {
            "politica": pol,
            "firma": firma_hex(
                n, d, DOMINIO + canonico(pol)),
        }
        with open(args.salida, "w",
                  encoding="utf-8") as f:
            json.dump(sobre, f, ensure_ascii=False,
                      indent=2)
            f.write("\n")
        print(json.dumps(
            {"ok": True, "firmada": args.salida,
             "agente": pol["agente"],
             "capacidades": sorted(pol["capacidades"]),
             "clave_publica_sha256":
                 huella_clave(n, e),
             "clave_grafo_publica_sha256":
                 pol.get(
                     "clave_grafo_publica_sha256")},
            ensure_ascii=False))
        return 0

    if args.cmd == "firma-grafo":
        try:
            n, e, d = lee_clave(
                args.clave_privada_grafo
                or args.privada, privada=True)
            datos = open(args.programa, "rb").read()
            caps = [c for c in
                    args.capacidades.split(",") if c]
            exige(caps and not set(caps) - CAPACIDADES,
                  "capacidades malas")
            sobre = firma_grafo(
                n, d, args.principal,
                hashlib.sha256(datos).hexdigest(),
                caps, args.presupuesto_ms,
                int(time.time())
                + args.vence_dias * 86400)
        except (Falla, OSError, ValueError) as exc:
            print(json.dumps(
                {"ok": False, "error": str(exc)},
                ensure_ascii=False))
            return 9
        with open(args.salida, "w",
                  encoding="utf-8") as f:
            json.dump(sobre, f, ensure_ascii=False,
                      indent=2)
            f.write("\n")
        print(json.dumps(
            {"ok": True, "grafo_firmado": args.salida,
             "principal": args.principal,
             "programa_sha256":
                 sobre["programa_sha256"],
             "clave_grafo_publica_sha256":
                 huella_clave(n, e)},
            ensure_ascii=False))
        return 0

    recibo = revisa(args.programa, args.politica,
                    args.agente, args.publica,
                    args.clave_publica_grafo)
    codigo = codigo_de(recibo)
    if args.cmd == "revisa" or codigo != 0:
        # Veto o error: no se compila, no se corre,
        # la salida (si la hay) no se toca.
        print(json.dumps(recibo, ensure_ascii=False,
                         indent=2))
        return codigo
    if args.cmd == "compila":
        codigo, mensaje = void_ia.compila(
            args.programa, args.salida)
        recibo["compilado"] = codigo == 0
        recibo["salida"] = args.salida \
            if codigo == 0 else None
        if codigo != 0:
            recibo["motivos"] = [mensaje]
        print(json.dumps(recibo, ensure_ascii=False,
                         indent=2))
        return codigo
    # corre: solo tras permitir. Cwd temporal
    # vacio: el programa no hereda el cwd del
    # operador ni sus archivos.
    if not 1024 <= args.salida_max_bytes \
            <= 1024 * 1024 or not 1 \
            <= args.timeout_segundos <= 300:
        recibo["motivos"] = [
            "salida-max-bytes fuera de "
            "1024..1048576 o timeout-segundos "
            "fuera de 1..300"]
        print(json.dumps(recibo,
                         ensure_ascii=False,
                         indent=2))
        return 9
    presupuesto = recibo.get("presupuesto_ms")
    timeout_efectivo = args.timeout_segundos
    if presupuesto is not None:
        timeout_efectivo = min(
            timeout_efectivo, presupuesto / 1000)
    if recibo["politica"].get("salida_max_bytes"):
        args.salida_max_bytes=min(args.salida_max_bytes,
            recibo["politica"]["salida_max_bytes"])
    inicio_total=time.monotonic()
    recibo["timeout_efectivo_ms"] = round(
        timeout_efectivo * 1000, 3)
    with tempfile.TemporaryDirectory() as tmp:
        destino = os.path.join(tmp, "programa")
        codigo, mensaje = void_ia.compila(
            args.programa, destino)
        if codigo != 0:
            recibo["motivos"] = [mensaje]
            print(json.dumps(recibo,
                             ensure_ascii=False,
                             indent=2))
            return codigo
        # v184: compilar cuenta en el presupuesto
        # total de pared, no solo correr.
        restante=timeout_efectivo-(time.monotonic()-inicio_total)
        if restante<=0:
            recibo["motivos"]=["presupuesto total excedido compilando"]
            print(json.dumps(recibo,ensure_ascii=False,indent=2)); return 9
        t0 = time.time()
        try:
            corrida, red_ns = corre_sandbox(
                destino, tmp, args.args,
                set(recibo["capacidades_pedidas"]),
                restante,
                args.salida_max_bytes,
                recibo["politica"].get("memoria_mb",1024))
        except Falla as exc:
            recibo["motivos"] = [str(exc)]
            recibo["sandbox"] = False
            print(json.dumps(recibo,
                             ensure_ascii=False,
                             indent=2))
            return 9
        recibo["sandbox"] = True
        recibo["red_namespace"] = red_ns
        recibo["seccomp_syscalls"] = len(
            syscalls_para(set(recibo["capacidades_pedidas"])))
        codigo, salida, errores, excede = corrida
        recibo["salida_programa"] = salida.decode(
            "utf-8", "replace")
        recibo["stderr_programa"] = errores.decode(
            "utf-8", "replace")
        recibo["salida_excedio"] = excede
        recibo["exit_programa"] = codigo
        recibo["ms"] = round(
            (time.time() - t0) * 1000, 2)
        if codigo is None:
            recibo["motivos"] = [
                "presupuesto_ms excedido: grupo "
                "terminado"
                if presupuesto is not None and
                presupuesto / 1000
                < args.timeout_segundos
                else "timeout del programa"]
        elif excede:
            recibo["motivos"] = [
                "salida excedio salida-max-bytes: "
                "grupo terminado"]
    print(json.dumps(recibo, ensure_ascii=False,
                     indent=2))
    if codigo is None or excede:
        return 9
    return codigo


if __name__ == "__main__":
    sys.exit(main())
