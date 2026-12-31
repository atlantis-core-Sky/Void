#!/usr/bin/env python3
# void v179: reproducibilidad limpia C47.
# Base v177: fuzz adversarial C46.
# void v176: verificador del paquete pa'
# auditor externo, flake ECDSA C45.
# Base v175: verificador del paquete pa'
# auditor externo (endurecimiento
# anti-replay C43, C08..C13 no_cumple).
# Base v173: verificador del paquete pa'
# auditor externo (endurecimiento
# bypass compuerta IA C42, C08..C13
# no_cumple).
# Base v172: verificador del paquete pa'
# auditor externo (handshake general
# + cadena/CRL/OCSP en signos C41,
# C13 no_cumple).
# Base v171: verificador del paquete
# pa' auditor externo.
# Base v170: verificador del paquete
# pa' auditor externo.
# Base v168: firma OCSP dentro del
# proceso signos C37.
# Base v167: HelloRetryRequest TLS en
# signos C36.
# Base v166: Ed25519 TLS en signos C35.
# Base v165: verificador del paquete pa'
# auditor externo (secp384r1 TLS en
# signos C34, C13 no_cumple).
# Base v163: verificador del paquete pa'
# auditor externo. Solo biblioteca estandar.
# Sin argumentos audita el paquete donde
# vive este archivo (zip extraido o la
# carpeta auditoria-externa del arbol, donde
# MODELO-AMENAZAS y CRITERIOS se resuelven
# desde ../auditoria). Con --zip audita el
# zip sin extraer: nombres exactos, orden,
# fecha y permisos deterministas, hashes.
# Con --arbol RUTA cruza el SBOM contra el
# arbol publico extraido: cada entrada
# calza en bytes y sha256 y no hay archivo
# publico fuera del inventario salvo las
# exclusiones declaradas; una privada en
# el arbol es fallo, no exclusion. Esto
# prepara la auditoria externa, no la es:
# listo_para_1_0 y
# auditoria_externa_realizada van falsos y
# los bloqueos C08..C13 abiertos (C07
# cerro con el recibo ARM nativo real de
# DK verificado), y si el
# paquete dijera otra cosa este verificador
# sale 9 fail-closed. Exit 0 calza, 9 no
# calza, 2 uso malo. Sin emojis.
import hashlib, json, os, re, stat, struct, sys, zipfile

VERSION = 205
BLOQUEOS = ["C08", "C09", "C10", "C11",
            "C12", "C13"]
ARCHIVOS_ZIP = (
    "ALCANCE.md", "COMANDOS.md",
    "CRITERIOS-1.0.md", "GUIA.md",
    "MANIFIESTO-AUDITORIA.json",
    "MODELO-AMENAZAS.md",
    "PLANTILLA-HALLAZGOS.md", "README.md",
    "SBOM.json", "audita-paquete.py",
    "puerta.py")
# Exclusiones del SBOM, declaradas tambien
# adentro del SBOM: si difieren, fallo.
EXCLUSIONES = [
    "auditoria-externa/SBOM.json: no se "
    "lista a si mismo",
    "auditoria-externa/"
    "MANIFIESTO-AUDITORIA.json: lleva el "
    "hash del SBOM, incluirlo seria circular",
    "confianza/MANIFIESTO.json y "
    "confianza/MANIFIESTO.firma: el "
    "manifiesto firmado lista el hash del "
    "SBOM, incluirlo seria circular; se "
    "verifica con confianza/valida.py y su "
    "huella por canal aparte",
    "PUBLICO.json: manifiesto del zip "
    "publico, se genera al empaquetar y "
    "lista el hash del SBOM",
    "privadas por nombre o contenido: nunca "
    "viajan en el paquete publico ni en el "
    "paquete auditor",
    "__pycache__ y *.pyc/*.pyo: artefactos "
    "de corrida, no fuente",
]
# ruta en el zip -> ruta en el arbol, pa'
# cruzar manifiesto del paquete contra SBOM
MAPA_ARBOL = {
    "README.md": "auditoria-externa/README.md",
    "GUIA.md": "auditoria-externa/GUIA.md",
    "ALCANCE.md": "auditoria-externa/ALCANCE.md",
    "COMANDOS.md": "auditoria-externa/COMANDOS.md",
    "PLANTILLA-HALLAZGOS.md":
        "auditoria-externa/PLANTILLA-HALLAZGOS.md",
    "audita-paquete.py":
        "auditoria-externa/audita-paquete.py",
    "puerta.py": "eco/puerta.py",
    "MODELO-AMENAZAS.md":
        "auditoria/MODELO-AMENAZAS.md",
    "CRITERIOS-1.0.md":
        "auditoria/CRITERIOS-1.0.md",
}
EXCLUIDOS_ARBOL = {
    "auditoria-externa/SBOM.json",
    "auditoria-externa/MANIFIESTO-AUDITORIA.json",
    "confianza/MANIFIESTO.json",
    "confianza/MANIFIESTO.firma",
    "PUBLICO.json",
}
TIPOS = {"signos", "elf-x86_64", "elf-arm64",
         "elf-otro", "python", "documento",
         "certificado-publico", "json", "otro"}
MARCADORES = {
    "README.md": ["No es una auditoria externa",
                  "listo_para_1_0", "C08 a C13",
                  "audita-paquete.py --arbol"],
    "GUIA.md": ["C07", "C08", "C09", "C10",
                "C11", "C12", "C13",
                "No es 10x contra C",
                "Candidata estable"],
    "ALCANCE.md": ["Dentro de alcance",
                   "Fuera de alcance, declarado",
                   "ninguna privada"],
    "COMANDOS.md": [
        "python3 confianza/valida.py --publico",
        "auditoria/audita.py --publico "
        "--con-despliegue",
        "eco/verifica_v199.py --publico",
        "VERIFICACION v199 OK",
        "248228", "135824", "27297274"],
    "PLANTILLA-HALLAZGOS.md": [
        "critica", "alta", "media", "baja",
        "informativa", "reproduccion",
        "re-test"],
    "puerta.py": ["FUENTE UNICA", "audita_zip_crudo"],
    "MODELO-AMENAZAS.md": ["Activos",
                           "Fuera de alcance"],
    "CRITERIOS-1.0.md": ["C07", "C13",
                         "listo_para_1_0"],
}
# Familia clave v192 (auditor v191): escapes
# llave/clave/tls-foo-bar.pem, llave.txt,
# clave.txt, llave.der, cert.pem, .env.local,
# privada/datos.txt, llave.pem.txt y contenido
# PEM cifrado con headers/sin END, DER PKCS8/
# SEC1/PKCS1, base64 sin header de DER privada,
# semilla=/d=/D= hex largo y JSON. Publica
# solo exime .txt sin marca privada y el
# contenido se escanea igual (semilla en
# clave-publica.txt caza). Cert publico
# tls-*-cert.pem y CRL/OCSP DER no cazan:
# DER privada se distingue por estructura.
# Familia clave v193 (auditor v192 REPORT-ae4590a5):
# allowlist, no denylist suelta. Nombre: solo
# eximen publica exacta clave-*-publica.txt y
# cert TLS exacto tls-...-(cert|hoja|intermedia|
# raiz).pem; todo lo demas con marca clave/llave/
# key/secret/credential/token/semilla/private o
# extension de llave (.p8/.pkcs8/.ppk/.kdbx/.ovpn/
# .key/.p12/.pfx/.keystore/.jks) o dir privada/
# llaves/keys/secrets/credentials/.aws/.ssh es
# privada, con homografos normalizados.
# Contenido: PEM/PGP/OpenSSH binario, DER PKCS8
# claro/cifrado/SEC1/PKCS1, base64 DER en lineas
# de 64, campos private_key/clave/semilla/d con
# valor hex/b64 (incl. escapes unicode/hex y
# semilla pegada), hex largo que decodifica a
# marcador privado. Cert/CRL DER publicos no
# cazan: DER privada se distingue por estructura.
# Puerta clave: fuente unica importada
# eco/puerta.py, sin copias sincronizadas.
import importlib.util as _ilu_puerta


def _carga_puerta():
    _aqui = os.path.dirname(
        os.path.abspath(__file__))
    _eco = os.path.join(_aqui, "..", "eco",
                        "puerta.py")
    # En arbol manda eco/puerta.py exacta; la
    # local solo vale en paquete auditor
    # standalone sin eco/ al lado (sombra veta).
    for _cand in ((_eco,) if os.path.isfile(_eco)
                  else (os.path.join(
                      _aqui, "puerta.py"),)):
        if os.path.isfile(_cand):
            _sp = _ilu_puerta.spec_from_file_location(
                "void_puerta", _cand)
            _mod = _ilu_puerta.module_from_spec(_sp)
            _sp.loader.exec_module(_mod)
            return _mod
    raise ImportError(
        "falta eco/puerta.py (fuente unica)")


_puerta = _carga_puerta()
es_privada = _puerta.es_privada
contenido_privado = _puerta.contenido_privado

RE_EMOJI = re.compile(
    "[\U0001F300-\U0001FAFF\u2600-\u26FF"
    "\u2700-\u27BF]")
RE_SHA = re.compile(r"^[0-9a-f]{64}$")


class Falla(Exception):
    pass


def exige(cond, msg):
    if not cond:
        raise Falla(msg)


# Familia clave/tls v186: clave-*-privada.txt,
# tls-*-clave-privada.pem, tls-clave.pem y variantes
# sin "privada" (tls-clave-rota.pem, tls-*-clave.pem,
# clave-*-privada.pem, guion bajo, mayusculas, .bak).




def _sin_duplicados(pares):
    datos = {}
    for k, v in pares:
        if k in datos:
            raise Falla(f"JSON duplicado: {k}")
        datos[k] = v
    return datos


def lee_json_estricto(datos, donde):
    try:
        return json.loads(
            datos,
            object_pairs_hook=_sin_duplicados,
            parse_constant=lambda c: (_ for _ in ()).throw(
                Falla(f"{donde}: constante {c}")))
    except Falla:
        raise
    except ValueError as e:
        raise Falla(f"{donde} no es JSON: {e}")


def tipo_de(rel, datos):
    if rel.endswith(".signos"):
        return "signos"
    if datos[:4] == b"\x7fELF" and len(datos) >= 20:
        maquina = struct.unpack("<H", datos[18:20])[0]
        return {62: "elf-x86_64",
                183: "elf-arm64"}.get(maquina, "elf-otro")
    if rel.endswith(".py"):
        return "python"
    if rel.endswith(".md"):
        return "documento"
    if rel.endswith((".pem", ".der")):
        return "certificado-publico"
    if rel.endswith(".json"):
        return "json"
    return "otro"




def sha256_de(datos):
    return hashlib.sha256(datos).hexdigest()


def contenidos_carpeta(carpeta):
    contenidos = {}
    for nombre in sorted(os.listdir(carpeta)):
        ruta = os.path.join(carpeta, nombre)
        exige(nombre != "__pycache__"
              and not nombre.endswith((".pyc", ".pyo")),
              "bytecode sin autenticar: " + nombre)
        exige(os.path.isfile(ruta)
              and not os.path.islink(ruta),
              f"entrada rara en el paquete: {nombre}")
        contenidos[nombre] = open(ruta, "rb").read()
    for nombre, sub in (
            ("MODELO-AMENAZAS.md", "auditoria"),
            ("CRITERIOS-1.0.md", "auditoria"),
            ("puerta.py", "eco")):
        if nombre not in contenidos:
            alterna = os.path.join(
                carpeta, "..", sub, nombre)
            exige(os.path.isfile(alterna),
                  f"falta {nombre} en el paquete")
            contenidos[nombre] = open(
                alterna, "rb").read()
    return contenidos


def contenidos_zip(ruta_zip):
    contenidos = {}
    error = _puerta.audita_zip_metadatos(ruta_zip)
    exige(error is None, f"metadatos zip: {error}")
    with zipfile.ZipFile(ruta_zip) as z:
        nombres = z.namelist()
        exige(not z.comment, "zip con comentario")
        if nombres and all(n.startswith("void/")
                           for n in nombres):
            # Zip publico entregado: orden
            # determinista void/*, PUBLICO.json
            # calza hashes, puerta escanea todo.
            exige(nombres == sorted(nombres),
                  "zip publico sin orden determinista")
            exige("void/PUBLICO.json" in nombres,
                  "zip publico sin PUBLICO.json")
            for info in z.infolist():
                exige(info.compress_type
                      == zipfile.ZIP_DEFLATED
                      and info.create_system == 3
                      and not info.extra,
                      f"zip no determinista: {info.filename}")
                exige(info.date_time
                      == (2026, 12, 25, 0, 0, 0),
                      f"fecha no fija: {info.filename}")
                rel = info.filename[len("void/"):]
                contenidos[rel] = z.read(info.filename)
            mani = lee_json_estricto(
                contenidos["PUBLICO.json"],
                "PUBLICO.json")
            exige(mani.get("version") == VERSION,
                  "PUBLICO.json no es version vigente")
            listados = {e["ruta"]: e
                        for e in mani["archivos"]}
            exige(set(listados)
                  == set(contenidos) - {"PUBLICO.json"},
                  "PUBLICO.json no lista el zip")
            for rel, datos in contenidos.items():
                if rel != "PUBLICO.json":
                    e = listados[rel]
                    exige(len(datos) == e["bytes"]
                          and sha256_de(datos)
                          == e["sha256"],
                          f"hash no calza: {rel}")
                exige(not es_privada(rel),
                      f"privada en zip publico: {rel}")
                exige(not contenido_privado(datos, rel),
                      f"contenido privado: {rel}")
            return {"__publico__": contenidos}
        esperados = ["void-auditoria/" + n
                     for n in ARCHIVOS_ZIP]
        exige(nombres == esperados,
              "zip con nombres u orden no "
              f"determinista: {nombres}")
        for info in z.infolist():
            exige(info.compress_type
                  == zipfile.ZIP_DEFLATED
                  and info.create_system == 3
                  and not info.extra,
                  f"zip no determinista: {info.filename}")
            exige(info.date_time
                  == (2026, 12, 25, 0, 0, 0),
                  f"fecha no fija: {info.filename}")
            modo = info.external_attr >> 16
            esperado = 0o755 if info.filename \
                .endswith("audita-paquete.py") \
                else 0o644
            exige(modo == esperado,
                  f"permiso no fijo: {info.filename}")
            nombre = info.filename[
                len("void-auditoria/"):]
            contenidos[nombre] = z.read(
                info.filename)
    return contenidos


def audita_contenidos(contenidos):
    exige(sorted(contenidos) == sorted(ARCHIVOS_ZIP),
          "paquete con archivos de mas o de "
          f"menos: {sorted(contenidos)}")
    for nombre, datos in contenidos.items():
        exige(nombre == "puerta.py"
              or not es_privada(nombre),
              f"privada en el paquete: {nombre}")
        exige(not contenido_privado(datos, nombre),
              f"contenido privado: {nombre}")
        if nombre.endswith((".md", ".py")):
            texto = datos.decode("utf-8")
            exige(not RE_EMOJI.search(texto),
                  f"emoji en {nombre}")
            for marca in MARCADORES.get(nombre, []):
                exige(marca in texto,
                      f"falta marcador {marca!r} "
                      f"en {nombre}")
    mani = lee_json_estricto(
        contenidos["MANIFIESTO-AUDITORIA.json"],
        "MANIFIESTO-AUDITORIA.json")
    exige(isinstance(mani, dict) and set(mani) == {
              "version", "algoritmo", "nota",
              "listo_para_1_0",
              "auditoria_externa_realizada",
              "bloqueos_1_0", "archivos"},
          "manifiesto auditoria: claves raras")
    exige(mani.get("version") == VERSION,
          "manifiesto auditoria no es version vigente")
    exige(mani.get("listo_para_1_0") is False,
          "manifiesto dice listo_para_1_0")
    exige(mani.get("bloqueos_1_0") == BLOQUEOS,
          "bloqueos del manifiesto no son "
          "C08..C13")
    rutas = [e["ruta"] for e in mani["archivos"]]
    exige(rutas == sorted(
        n for n in ARCHIVOS_ZIP
        if n != "MANIFIESTO-AUDITORIA.json"),
        "manifiesto auditoria no lista el zip")
    for e in mani["archivos"]:
        datos = contenidos[e["ruta"]]
        exige(len(datos) == e["bytes"]
              and sha256_de(datos) == e["sha256"],
              f"hash no calza: {e['ruta']}")
    sbom = lee_json_estricto(
        contenidos["SBOM.json"], "SBOM.json")
    exige(isinstance(sbom, dict) and set(sbom) == {
              "version", "formato", "tipo",
              "algoritmo", "nota", "listo_para_1_0",
              "auditoria_externa_realizada",
              "bloqueos_1_0", "exclusiones",
              "resumen", "archivos", "licencias"},
          "SBOM: claves raras")
    exige(sbom.get("version") == VERSION,
          "SBOM no es version vigente")
    exige(sbom.get("formato") == "void-sbom-1",
          "formato SBOM desconocido")
    exige(sbom.get("listo_para_1_0") is False,
          "SBOM dice listo_para_1_0")
    exige(sbom.get("auditoria_externa_realizada")
          is False,
          "SBOM finge auditoria externa")
    exige(sbom.get("bloqueos_1_0") == BLOQUEOS,
          "bloqueos del SBOM no son C08..C13")
    exige(sbom.get("exclusiones") == EXCLUSIONES,
          "exclusiones del SBOM no declaradas")
    entradas = sbom["archivos"]
    rutas_sbom = [e["ruta"] for e in entradas]
    exige(rutas_sbom == sorted(rutas_sbom)
          and len(set(rutas_sbom)) == len(rutas_sbom),
          "SBOM no ordenado o con repetidos")
    for e in entradas:
        rel = e["ruta"]
        exige(not os.path.isabs(rel)
              and ".." not in rel.split("/"),
              f"ruta insegura en SBOM: {rel}")
        exige(not es_privada(rel),
              f"privada en SBOM: {rel}")
        exige(rel not in EXCLUIDOS_ARBOL,
              f"excluido listado en SBOM: {rel}")
        exige(set(e) == {"ruta", "bytes", "sha256",
                         "tipo"},
              f"entrada SBOM claves raras: {rel}")
        exige(type(e["bytes"]) is int
              and e["bytes"] >= 0
              and RE_SHA.match(e["sha256"])
              and e["tipo"] in TIPOS,
              f"entrada SBOM mala: {rel}")
    resumen = sbom["resumen"]
    exige(resumen["archivos"] == len(entradas)
          and resumen["bytes"] == sum(
              e["bytes"] for e in entradas),
          "resumen SBOM no calza")
    por_tipo = {}
    for e in entradas:
        t = por_tipo.setdefault(
            e["tipo"], {"archivos": 0, "bytes": 0})
        t["archivos"] += 1
        t["bytes"] += e["bytes"]
    exige(resumen["por_tipo"] == por_tipo,
          "por_tipo SBOM no calza")
    # Cruce manifiesto del paquete contra SBOM:
    # el mismo documento con dos rutas tiene
    # que dar el mismo hash en ambos.
    por_ruta = {e["ruta"]: e for e in entradas}
    for nombre, rel in MAPA_ARBOL.items():
        exige(rel in por_ruta,
              f"SBOM sin {rel}")
        exige(por_ruta[rel]["sha256"]
              == sha256_de(contenidos[nombre])
              and por_ruta[rel]["bytes"]
              == len(contenidos[nombre]),
              f"SBOM y paquete difieren en {rel}")
    return sbom


def audita_arbol(sbom, raiz):
    raiz = os.path.abspath(raiz)
    exige(os.path.isdir(raiz), f"no es arbol: {raiz}")
    en_arbol = {}
    for carpeta, dirs, archivos in os.walk(raiz):
        for d in dirs:
            ruta_d = os.path.join(carpeta, d)
            exige(not os.path.islink(ruta_d),
                  "directorio symlink: "
                  + os.path.relpath(ruta_d, raiz))
            exige(d != "__pycache__",
                  "__pycache__ sin autenticar: "
                  + os.path.relpath(ruta_d, raiz))
        dirs[:] = sorted(dirs)
        for nombre in sorted(archivos):
            ruta = os.path.join(carpeta, nombre)
            rel = os.path.relpath(ruta, raiz)
            exige(not nombre.endswith((".pyc", ".pyo")),
                  f"bytecode sin autenticar: {rel}")
            exige(stat.S_ISREG(os.lstat(ruta).st_mode),
                  f"archivo no regular: {rel}")
            exige(not os.path.islink(ruta),
                  f"enlace simbolico: {rel}")
            exige(not es_privada(rel),
                  "privada en el arbol publico: "
                  + rel)
            if rel in EXCLUIDOS_ARBOL:
                continue
            datos = open(ruta, "rb").read()
            exige(not contenido_privado(datos, rel),
                  f"contenido privado: {rel}")
            en_arbol[rel] = datos
    en_sbom = {e["ruta"]: e for e in sbom["archivos"]}
    exige(set(en_arbol) == set(en_sbom),
          "arbol y SBOM difieren: solo arbol "
          f"{sorted(set(en_arbol) - set(en_sbom))[:5]} "
          "solo SBOM "
          f"{sorted(set(en_sbom) - set(en_arbol))[:5]}")
    for rel, datos in en_arbol.items():
        e = en_sbom[rel]
        exige(len(datos) == e["bytes"]
              and sha256_de(datos) == e["sha256"],
              f"SBOM no calza con el arbol: {rel}")
        exige(e["tipo"] == tipo_de(rel, datos),
              f"SBOM tipo no calza: {rel}")
    return {"archivos": len(en_arbol),
            "bytes": sum(len(d)
                         for d in en_arbol.values())}


def main(argv):
    carpeta = os.path.dirname(
        os.path.abspath(__file__))
    arbol = ruta_zip = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--arbol" and i + 1 < len(argv):
            i += 1
            arbol = argv[i]
        elif a == "--zip" and i + 1 < len(argv):
            i += 1
            ruta_zip = argv[i]
        else:
            print(json.dumps(
                {"ok": False,
                 "error": "uso: audita-paquete.py "
                          "[--arbol RUTA] [--zip ZIP]"},
                ensure_ascii=False))
            return 2
        i += 1
    resultado = {"version": VERSION, "ok": False,
                 "listo_para_1_0": False,
                 "auditoria_externa_realizada": False,
                 "bloqueos_1_0": BLOQUEOS}
    try:
        contenidos = (contenidos_zip(ruta_zip)
                      if ruta_zip else
                      contenidos_carpeta(carpeta))
        if "__publico__" in contenidos:
            pub = contenidos["__publico__"]
            resultado["paquete"] = {
                "tipo": "publico",
                "archivos": len(pub),
                "bytes": sum(len(d) for d in pub.values()),
            }
            sbom = None
        else:
            sbom = audita_contenidos(contenidos)
            resultado["paquete"] = {
                "archivos": len(contenidos),
                "sbom_archivos": sbom["resumen"]["archivos"],
                "sbom_bytes": sbom["resumen"]["bytes"],
            }
        if arbol and sbom is not None:
            resultado["arbol"] = audita_arbol(
                sbom, arbol)
        resultado["ok"] = True
    except (Falla, OSError, ValueError, KeyError,
            zipfile.BadZipFile) as e:
        resultado["error"] = str(e)
    print(json.dumps(resultado, ensure_ascii=False,
                     indent=2))
    return 0 if resultado["ok"] else 9


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
