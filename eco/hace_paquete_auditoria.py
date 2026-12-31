#!/usr/bin/env python3
# void v179: reproducibilidad limpia C47.
# Base v177: fuzz adversarial C46.
# void v176: paquete pa' auditor externo
# (endurecimiento flake ECDSA C45 en el
# SBOM/manifiesto auditor; C08..C13 siguen
# no_cumple).
# Base v175: paquete pa' auditor externo
# (endurecimiento anti-replay C43 en el
# SBOM/manifiesto auditor; C08..C13 siguen
# no_cumple).
# Base v173: paquete pa' auditor externo
# (endurecimiento bypass compuerta IA
# C42 en el SBOM/manifiesto auditor;
# C08..C13 siguen no_cumple).
# Base v172: paquete pa' auditor externo
# (handshake general + cadena/CRL/
# OCSP en signos C41 en el
# SBOM/manifiesto auditor; C13 sigue
# no_cumple).
# Base v171: paquete pa' auditor externo
# Base v170: paquete pa' auditor externo
# Base v169: paquete pa' auditor externo
# Base v168: paquete auditor con firma
# OCSP dentro del proceso signos C37.
# Base v167: paquete auditor con HRR.
# (HelloRetryRequest TLS en signos C36
# y matriz C08..C13 con evidencia
# v151..v168 en el SBOM/manifiesto
# auditor; C13 sigue no_cumple).
# Base v166: paquete con Ed25519 TLS
# en signos C35.
# Base v165: paquete pa' auditor externo
# (secp384r1 TLS en signos C34 y matriz
# C08..C13 con evidencia v151..v165 en
# el arbol; C11 sigue no_cumple sin
# auditor externo).
# Base v164: paquete pa' auditor externo
# (AES-256-GCM/SHA-384 TLS en signos
# C33 y matriz C08..C13 con evidencia
# v151..v164 en el arbol; C11 sigue
# no_cumple sin auditor externo).
# Base v163: paquete pa' auditor externo
# (AES-GCM TLS en signos C32 y matriz
# C08..C13 con evidencia v151..v163 en
# el arbol; C11 sigue no_cumple sin
# auditor externo).
# Base v162: paquete pa' auditor externo
# (handshake TLS general en signos C31
# y matriz C08..C13 con evidencia
# v151..v162 en el arbol; C11 sigue
# no_cumple sin auditor externo).
# Base v161: paquete pa' auditor externo
# (OCSP por red en signos C30 y matriz
# C08..C13 actualizada con evidencia
# v151..v160 en el arbol; C07 cerrado
# medido, C11 sigue no_cumple sin
# auditor externo).
# Base v160: paquete con matriz de
# bloqueos actualizada.
# Base v159: paquete con negociacion TLS
# 1.3 general.
# Base v157: paquete con status_request_v2.
# Base v156: paquete con revocacion en el
# ciclo del handshake.
# Base v155: paquete con CRL por red.
# Base v154: paquete con OCSP por red.
# Base v153: paquete con grapada en
# signos.
# Base v152: paquete con stapling.
# Base v151: paquete con OCSP local.
# Base v150: paquete pa' auditor externo
# (candidata estable final verificable en
# el arbol; bloqueos C07..C13 abiertos).
# Base v149: ceremonia raiz offline.
# Base v148: candidata estable congelada.
# Base v147: paquete pa' auditor externo
# determinista, preparacion final y
# candidata estable congelada pa' revisar.
# No es auditoria externa ni 1.0: bloqueos
# C08..C13 abiertos y listo_para_1_0 falso
# van dentro del SBOM y del manifiesto del
# paquete, y el verificador que viaja en el
# zip sale 9 si alguien los maquilla.
# El zip trae guia, alcance, comandos
# reproducibles, modelo de amenazas,
# criterios 1.0, plantilla de hallazgos con
# severidades, SBOM/inventario con sha256
# de cada archivo publico del arbol y
# audita-paquete.py (stdlib) pa' auditar
# paquete y arbol sin privadas fail-closed.
# Circularidad declarada: el SBOM no se
# lista a si mismo ni al manifiesto del
# paquete ni al manifiesto firmado de
# confianza (que lista el hash del SBOM) ni
# a PUBLICO.json; esas exclusiones van
# escritas en el SBOM y el verificador las
# exige exactas. Sin privadas por nombre y
# por contenido, igual que el paquete
# publico. Sin emojis.
import hashlib, json, os, struct, sys, zipfile
sys.dont_write_bytecode=True
os.environ['PYTHONDONTWRITEBYTECODE']='1'

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "eco"))
import hace_paquete_publico as hpp

VERSION = 205
BLOQUEOS = ["C08", "C09", "C10", "C11",
            "C12", "C13"]
FECHA_ZIP = (2026, 12, 25, 0, 0, 0)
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
EXCLUIDOS_SBOM = {
    "auditoria-externa/SBOM.json",
    "auditoria-externa/MANIFIESTO-AUDITORIA.json",
    "confianza/MANIFIESTO.json",
    "confianza/MANIFIESTO.firma",
    "PUBLICO.json",
}
# ruta en el zip -> fuente en el arbol
ARCHIVOS = {
    "void-auditoria/README.md":
        "auditoria-externa/README.md",
    "void-auditoria/GUIA.md":
        "auditoria-externa/GUIA.md",
    "void-auditoria/ALCANCE.md":
        "auditoria-externa/ALCANCE.md",
    "void-auditoria/COMANDOS.md":
        "auditoria-externa/COMANDOS.md",
    "void-auditoria/PLANTILLA-HALLAZGOS.md":
        "auditoria-externa/PLANTILLA-HALLAZGOS.md",
    "void-auditoria/MODELO-AMENAZAS.md":
        "auditoria/MODELO-AMENAZAS.md",
    "void-auditoria/CRITERIOS-1.0.md":
        "auditoria/CRITERIOS-1.0.md",
    "void-auditoria/audita-paquete.py":
        "auditoria-externa/audita-paquete.py",
    # Fuente unica de la puerta clave: viaja
    # con el verificador pa' que importe lo
    # mismo que empaqueto, sin copia.
    "void-auditoria/puerta.py":
        "eco/puerta.py",
}


def sha256_de(datos):
    return hashlib.sha256(datos).hexdigest()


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


def sbom():
    incluidos, _excluidas = hpp.recolecta(RAIZ)
    archivos = []
    for rel, _ruta, datos in incluidos:
        if rel in EXCLUIDOS_SBOM:
            continue
        archivos.append({
            "ruta": rel,
            "bytes": len(datos),
            "sha256": sha256_de(datos),
            "tipo": tipo_de(rel, datos),
        })
    archivos.sort(key=lambda e: e["ruta"])
    por_tipo = {}
    for e in archivos:
        t = por_tipo.setdefault(
            e["tipo"], {"archivos": 0, "bytes": 0})
        t["archivos"] += 1
        t["bytes"] += e["bytes"]
    return {
        "version": VERSION,
        "formato": "void-sbom-1",
        "tipo": "inventario-sbom-paquete-publico",
        "algoritmo": "sha256",
        "nota": (
            "inventario de cada archivo publico "
            "del arbol v205 (1.105 entradas - 5 excluidas declaradas = 1.100 archivos) con bytes, sha256 y "
            "tipo; preparacion de auditoria "
            "externa, no auditoria realizada y "
            "no 1.0. Las exclusiones de abajo "
            "son las unicas y van declaradas "
            "por circularidad de hashes o por "
            "ser privadas que nunca viajan."),
        "listo_para_1_0": False,
        "licencias": {"propia": "AGPLv3 nucleo + comercial, decidida DK; publicacion pendiente, alcance por pieza/titular/LICENSE/contribuciones sin definir, no publicar", "terceros": "sin dependencias externas en imports puerta/hace/valida/audita/porton, solo stdlib Python; ELF por manifiesto y registro-binarios, origen/licencia no declarados aqui"},
        "auditoria_externa_realizada": False,
        "bloqueos_1_0": BLOQUEOS,
        "exclusiones": EXCLUSIONES,
        "resumen": {
            "archivos": len(archivos),
            "bytes": sum(e["bytes"] for e in archivos),
            "por_tipo": por_tipo,
        },
        "archivos": archivos,
    }


def _escribe_json(rel, datos):
    ruta = os.path.join(RAIZ, rel)
    cuerpo = (json.dumps(datos, ensure_ascii=False,
                         indent=2, sort_keys=True)
              + "\n").encode()
    if hpp.contenido_privado(cuerpo):
        raise ValueError(f"contenido privado en {rel}")
    with open(ruta, "wb") as f:
        f.write(cuerpo)
    return cuerpo


def escribe_sbom():
    datos = sbom()
    cuerpo = _escribe_json(
        "auditoria-externa/SBOM.json", datos)
    return datos, cuerpo


def manifiesto(cuerpo_sbom):
    archivos = []
    for destino in sorted(ARCHIVOS):
        datos = open(os.path.join(
            RAIZ, ARCHIVOS[destino]), "rb").read()
        if hpp.es_privada(ARCHIVOS[destino]) \
                or hpp.contenido_privado(datos, ARCHIVOS[destino]):
            raise ValueError(
                f"privada no va al paquete: {destino}")
        archivos.append({
            "ruta": destino[len("void-auditoria/"):],
            "bytes": len(datos),
            "sha256": sha256_de(datos),
        })
    archivos.append({
        "ruta": "SBOM.json",
        "bytes": len(cuerpo_sbom),
        "sha256": sha256_de(cuerpo_sbom),
    })
    archivos.sort(key=lambda e: e["ruta"])
    return {
        "version": VERSION,
        "algoritmo": "sha256",
        "nota": (
            "hashes del paquete auditor v205, rutas relativas a void-auditoria/ en el zip (CRITERIOS-1.0.md y MODELO-AMENAZAS.md desde auditoria/, puerta.py desde eco/); "
            "preparacion y candidata congelada, "
            "no auditoria externa ni 1.0"),
        "listo_para_1_0": False,
        "auditoria_externa_realizada": False,
        "bloqueos_1_0": BLOQUEOS,
        "archivos": archivos,
    }


def escribe_manifiesto(cuerpo_sbom):
    datos = manifiesto(cuerpo_sbom)
    cuerpo = _escribe_json(
        "auditoria-externa/MANIFIESTO-AUDITORIA.json",
        datos)
    return datos, cuerpo


def construye(destino, escribir_en_arbol=False):
    # Por defecto NO escribe SBOM/manifiesto en el
    # arbol auditado (valida lo llamaba y mutaba
    # lo que estaba verificando). Escribirlos es
    # paso explicito del mantenedor.
    if escribir_en_arbol:
        datos_sbom, cuerpo_sbom = escribe_sbom()
        _mani, cuerpo_mani = escribe_manifiesto(
            cuerpo_sbom)
    else:
        datos_sbom = sbom()
        cuerpo_sbom = (json.dumps(
            datos_sbom, ensure_ascii=False,
            indent=2, sort_keys=True) + "\n").encode()
        _mani = manifiesto(cuerpo_sbom)
        cuerpo_mani = (json.dumps(
            _mani, ensure_ascii=False,
            indent=2, sort_keys=True) + "\n").encode()
    if os.path.islink(destino):
        raise ValueError(
            "destino symlink no se sobrescribe")
    contenidos = {}
    for nombre in ARCHIVOS:
        contenidos[nombre] = open(os.path.join(
            RAIZ, ARCHIVOS[nombre]), "rb").read()
    contenidos["void-auditoria/SBOM.json"] = cuerpo_sbom
    contenidos["void-auditoria/"
               "MANIFIESTO-AUDITORIA.json"] = cuerpo_mani
    os.makedirs(os.path.dirname(
        os.path.abspath(destino)), exist_ok=True)
    with zipfile.ZipFile(
            destino, "w", zipfile.ZIP_DEFLATED,
            compresslevel=9) as z:
        for nombre in sorted(contenidos):
            info = zipfile.ZipInfo(nombre, FECHA_ZIP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (
                (0o755 if nombre.endswith(
                    "audita-paquete.py") else 0o644)
                << 16)
            z.writestr(info, contenidos[nombre])
    datos_zip = open(destino, "rb").read()
    return {"version": VERSION,
            "archivos": len(contenidos),
            "bytes_zip": len(datos_zip),
            "sha256_zip": sha256_de(datos_zip),
            "sbom_archivos":
                datos_sbom["resumen"]["archivos"],
            "sbom_bytes":
                datos_sbom["resumen"]["bytes"],
            "listo_para_1_0": False,
            "bloqueos_1_0": BLOQUEOS}


def audita_zip(ruta):
    error = hpp._puerta.audita_zip_metadatos(ruta)
    assert error is None, error
    with zipfile.ZipFile(ruta) as z:
        nombres = z.namelist()
        import unicodedata as _ud
        _norm = [_ud.normalize("NFC", n).casefold()
                 for n in nombres]
        assert len(_norm) == len(set(_norm)), \
            "zip con colision case/NFC"
        assert nombres == sorted(nombres), \
            "zip no determinista en orden"
        esperados = sorted(
            list(ARCHIVOS)
            + ["void-auditoria/SBOM.json",
               "void-auditoria/"
               "MANIFIESTO-AUDITORIA.json"])
        assert nombres == esperados, nombres
        for info in z.infolist():
            assert info.date_time == FECHA_ZIP, \
                info.filename
            rel = info.filename[len("void-auditoria/"):]
            fuente = ARCHIVOS.get(
                info.filename, rel)
            assert not hpp.es_privada(fuente), rel
            datos = z.read(info.filename)
            assert not hpp.contenido_privado(
                datos, fuente), rel
        mani = json.loads(z.read(
            "void-auditoria/MANIFIESTO-AUDITORIA.json"))
        assert mani["version"] == VERSION
        assert mani["listo_para_1_0"] is False
        assert mani["bloqueos_1_0"] == BLOQUEOS
        for e in mani["archivos"]:
            datos = z.read("void-auditoria/" + e["ruta"])
            assert len(datos) == e["bytes"], e["ruta"]
            assert sha256_de(datos) == e["sha256"], \
                e["ruta"]
        datos_sbom = json.loads(
            z.read("void-auditoria/SBOM.json"))
        assert datos_sbom["version"] == VERSION
        assert datos_sbom["listo_para_1_0"] is False
        assert datos_sbom[
            "auditoria_externa_realizada"] is False
        assert datos_sbom["bloqueos_1_0"] == BLOQUEOS
        assert datos_sbom["exclusiones"] == EXCLUSIONES
        rutas = [e["ruta"]
                 for e in datos_sbom["archivos"]]
        assert rutas == sorted(rutas)
        assert not any(hpp.es_privada(r) for r in rutas)
        guia = z.read(
            "void-auditoria/GUIA.md").decode()
        plantilla = z.read(
            "void-auditoria/"
            "PLANTILLA-HALLAZGOS.md").decode()
        for bloqueo in BLOQUEOS:
            assert bloqueo in guia, bloqueo
        for severidad in ("critica", "alta", "media",
                          "baja", "informativa"):
            assert severidad in plantilla, severidad
    return mani


def main(argv):
    if len(argv) == 2 and argv[0] == "--audita":
        try:
            mani = audita_zip(argv[1])
        except (OSError, ValueError, AssertionError,
                KeyError, zipfile.BadZipFile) as e:
            print(json.dumps(
                {"ok": False, "error": str(e)},
                ensure_ascii=False))
            return 9
        print(json.dumps(
            {"ok": True, "version": VERSION,
             "archivos": len(mani["archivos"]) + 1,
             "listo_para_1_0": False,
             "bloqueos_1_0": BLOQUEOS},
            ensure_ascii=False, indent=2))
        return 0
    if len(argv) > 1:
        print(json.dumps(
            {"ok": False,
             "error": "uso: hace_paquete_auditoria.py "
                      "[destino.zip | --audita ZIP]"},
            ensure_ascii=False))
        return 2
    destino = argv[0] if argv else os.path.join(
        os.path.dirname(RAIZ),
        f"void-auditoria-v{VERSION}.zip")
    try:
        resultado = construye(destino)
        audita_zip(destino)
    except (OSError, ValueError, AssertionError) as e:
        print(json.dumps(
            {"ok": False, "error": str(e)},
            ensure_ascii=False))
        return 9
    resultado["ok"] = True
    resultado["destino"] = os.path.abspath(destino)
    print(json.dumps(resultado, ensure_ascii=False,
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
