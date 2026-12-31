#!/usr/bin/env python3
# Fuente unica puerta clave: eco/puerta.py
# importada por todas las puertas, sin copias
# sincronizadas. --verifica sale 1 si alguna
# puerta define su propia copia de es_privada/
# contenido_privado o no importa la fuente.
# Sin emojis.
import ast, json
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
FUENTE = "eco/puerta.py"
PUERTAS = (
    "eco/hace_paquete_publico.py",
    "confianza/valida.py",
    "publico/despliega.py",
    "auditoria/audita.py",
    "politica/despliega_servicio.py",
    "auditoria-externa/audita-paquete.py",
    "estable/candidata.py",
    "eco/hace_paquete_auditoria.py",
    "eco/hace_paquete_arm.py",
    "eco/hace_paquete_gpu.py",
)


def problemas():
    fallos = []
    ruta_fuente = os.path.join(RAIZ, FUENTE)
    if not os.path.isfile(ruta_fuente):
        return ["falta " + FUENTE]
    src_fuente = open(ruta_fuente,
                      encoding="utf-8").read()
    defs = {n.name for n in ast.parse(src_fuente).body
            if isinstance(n, ast.FunctionDef)}
    for nombre in ("es_privada", "contenido_privado",
                   "audita_zip_crudo"):
        if nombre not in defs:
            fallos.append(
                f"{FUENTE} sin {nombre}")
    for carpeta, dirs, archivos in os.walk(RAIZ):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for nombre in archivos:
            if nombre == "puerta.py":
                rel = os.path.relpath(
                    os.path.join(carpeta, nombre), RAIZ)
                if rel != FUENTE:
                    fallos.append(
                        "sombra de puerta: " + rel)
    for rel in PUERTAS:
        src = open(os.path.join(RAIZ, rel),
                   encoding="utf-8").read()
        if "puerta.py" not in src:
            fallos.append(rel + " no importa puerta")
        if rel not in ("eco/hace_paquete_publico.py",
                       "eco/hace_paquete_auditoria.py",
                       "eco/hace_paquete_arm.py",
                       "eco/hace_paquete_gpu.py") \
                and 'join(_aqui, "puerta.py")' in src \
                and "audita-paquete" not in rel:
            fallos.append(
                rel + " carga puerta local sombreable")
        for n in ast.parse(src).body:
            if isinstance(n, ast.FunctionDef) and \
                    n.name in ("es_privada",
                               "contenido_privado"):
                fallos.append(
                    f"{rel} define copia de {n.name}")
            if isinstance(n, ast.Assign) and getattr(
                    n.targets[0], "id", "") \
                    == "RE_PEM_PRIVADA":
                fallos.append(
                    rel + " copia RE_PEM_PRIVADA")
    return fallos


def main(argv):
    if argv not in ([], ["--verifica"]):
        print("uso: sincroniza_puerta.py [--verifica]")
        return 2
    fallos = problemas()
    print(json.dumps(
        {"fuente_unica": FUENTE,
         "puertas": len(PUERTAS),
         "fallos": fallos}, ensure_ascii=False))
    return 1 if fallos else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
