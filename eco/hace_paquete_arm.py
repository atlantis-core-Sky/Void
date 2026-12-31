#!/usr/bin/env python3
# void v145: paquete ARM nativo determinista
# pa' Termux real. Zip con binarios ARM64,
# manifiesto de hashes y corredor que solo
# declara nativo en aarch64/arm64 real.
# Sin emojis.
import hashlib, json, os, zipfile
import importlib.util as _ilu_puerta


def _carga_puerta():
    _aqui = os.path.dirname(
        os.path.abspath(__file__))
    _sp = _ilu_puerta.spec_from_file_location(
        "void_puerta",
        os.path.join(_aqui, "puerta.py"))
    _mod = _ilu_puerta.module_from_spec(_sp)
    _sp.loader.exec_module(_mod)
    return _mod


_puerta = _carga_puerta()

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
VERSION = 145
# ruta en el zip -> fuente en el arbol
ARCHIVOS = {
    "void-arm/README.md": "arm-nativo/README.md",
    "void-arm/corre-arm.py": "arm-nativo/corre-arm.py",
    "void-arm/fib.void": "prueba-termux/fib.void",
    "void-arm/bin/void-fib-arm64":
        "prueba-termux/void-fib-arm64",
    "void-arm/bin/void-demo-arm64":
        "prueba-termux/void-demo-arm64",
    "void-arm/bin/voidc-arm": "prueba-termux/voidc-arm",
    "void-arm/puerta.py": "eco/puerta.py",
}
EJECUTABLES = {"void-arm/bin/void-fib-arm64",
               "void-arm/bin/void-demo-arm64",
               "void-arm/bin/voidc-arm"}


def sha256_de(datos):
    return hashlib.sha256(datos).hexdigest()


def exige_sin_privada(nombre, fuente, datos):
    # Puerta clave fuente unica tambien en ARM:
    # nombre y contenido fail-closed antes de
    # producir zip alguno.
    if _puerta.es_privada(fuente) \
            or _puerta.contenido_privado(datos, fuente):
        raise ValueError(
            f"privada no va al paquete ARM: {nombre}")


def audita_zip(ruta):
    error = _puerta.audita_zip_metadatos(ruta)
    assert error is None, error
    with zipfile.ZipFile(ruta) as z:
        nombres = z.namelist()
        assert nombres == sorted(
            list(ARCHIVOS)
            + ["void-arm/MANIFIESTO-ARM.json"]), nombres
        mani = json.loads(z.read(
            "void-arm/MANIFIESTO-ARM.json"))
        for nombre in nombres:
            fuente = ARCHIVOS.get(nombre, nombre)
            datos = z.read(nombre)
            assert not _puerta.es_privada(fuente), nombre
            assert not _puerta.contenido_privado(
                datos, fuente), nombre
        for e in mani["archivos"]:
            datos = z.read("void-arm/" + e["ruta"])
            assert len(datos) == e["bytes"], e["ruta"]
            assert sha256_de(datos) == e["sha256"], \
                e["ruta"]
    return mani


def manifiesto():
    archivos = []
    for destino in sorted(ARCHIVOS):
        datos = open(os.path.join(
            RAIZ, ARCHIVOS[destino]), "rb").read()
        archivos.append({
            "ruta": destino[len("void-arm/"):],
            "bytes": len(datos),
            "sha256": sha256_de(datos),
        })
    return {"version": VERSION,
            "algoritmo": "sha256",
            "nota": ("hashes del paquete ARM v145; "
                     "nativo solo con recibo de "
                     "aarch64/arm64 real, C07"),
            "archivos": archivos}


def escribe_manifiesto():
    datos = manifiesto()
    ruta = os.path.join(RAIZ, "arm-nativo",
                        "MANIFIESTO-ARM.json")
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(datos, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return datos


def construye(destino, escribir_en_arbol=False):
    # No mutar el arbol por defecto: el manifiesto
    # viaja en el zip; escribirlo en el arbol es
    # paso explicito del mantenedor.
    if os.path.islink(destino):
        raise ValueError(
            "destino symlink no se sobrescribe")
    mani = (escribe_manifiesto()
            if escribir_en_arbol else manifiesto())
    contenidos = {}
    for nombre in ARCHIVOS:
        contenidos[nombre] = open(os.path.join(
            RAIZ, ARCHIVOS[nombre]), "rb").read()
        exige_sin_privada(nombre, ARCHIVOS[nombre],
                          contenidos[nombre])
    contenidos["void-arm/MANIFIESTO-ARM.json"] = (
        json.dumps(mani, ensure_ascii=False,
                   indent=2) + "\n").encode()
    with zipfile.ZipFile(destino, "w",
                         zipfile.ZIP_DEFLATED) as z:
        for nombre in sorted(contenidos):
            info = zipfile.ZipInfo(
                nombre, date_time=(2026, 12, 24, 0, 0, 0))
            modo = 0o755 if nombre in EJECUTABLES else 0o644
            info.external_attr = modo << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, contenidos[nombre])
    audita_zip(destino)
    datos_zip = open(destino, "rb").read()
    return {"version": VERSION,
            "archivos": len(ARCHIVOS) + 1,
            "bytes_zip": len(datos_zip),
            "sha256_zip": sha256_de(datos_zip)}


if __name__ == "__main__":
    import sys
    destino = sys.argv[1] if len(sys.argv) > 1 else \
        os.path.join(os.path.dirname(RAIZ),
                     "void-arm-v145.zip")
    print(json.dumps(construye(destino),
                     ensure_ascii=False))
