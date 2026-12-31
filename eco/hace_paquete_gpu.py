#!/usr/bin/env python3
# void v146: paquete GPU real determinista
# pa' hardware de verdad (Iris Xe Vulkan o
# Adreno). Zip con kernels SPIR-V/PTX ya
# emitidos por void (gpu-spirv/gpu2/gpu3 y
# gemelos PTX), sus especificaciones VOID-GPU,
# manifiesto de hashes y corredor que solo
# declara gpu_real tras dispatch Vulkan real
# con resultados exactos. Sin privadas.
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
VERSION = 146
# ruta en el zip -> fuente en el arbol
ARCHIVOS = {
    "void-gpu/README.md": "gpu-real/README.md",
    "void-gpu/corre-gpu.py": "gpu-real/corre-gpu.py",
    "void-gpu/kernels/suma-i32.spv":
        "gpu-real/kernels/suma-i32.spv",
    "void-gpu/kernels/suma-i32.ptx":
        "gpu-real/kernels/suma-i32.ptx",
    "void-gpu/kernels/matmul-f32.spv":
        "gpu-real/kernels/matmul-f32.spv",
    "void-gpu/kernels/matmul-f32.ptx":
        "gpu-real/kernels/matmul-f32.ptx",
    "void-gpu/kernels/matmul-f16.spv":
        "gpu-real/kernels/matmul-f16.spv",
    "void-gpu/kernels/matmul-f16.ptx":
        "gpu-real/kernels/matmul-f16.ptx",
    "void-gpu/specs/suma-i32.bin":
        "gpu-real/specs/suma-i32.bin",
    "void-gpu/specs/matmul-f32.bin":
        "gpu-real/specs/matmul-f32.bin",
    "void-gpu/specs/matmul-f16.bin":
        "gpu-real/specs/matmul-f16.bin",
    "void-gpu/puerta.py": "eco/puerta.py",
}


def sha256_de(datos):
    return hashlib.sha256(datos).hexdigest()


def exige_sin_privada(nombre, fuente, datos):
    # Puerta clave fuente unica tambien en GPU:
    # nombre y contenido fail-closed (specs
    # .bin solo con hash clavado en la puerta).
    if _puerta.es_privada(fuente) \
            or _puerta.contenido_privado(datos, fuente):
        raise ValueError(
            f"privada no va al paquete GPU: {nombre}")


def audita_zip(ruta):
    error = _puerta.audita_zip_metadatos(ruta)
    assert error is None, error
    with zipfile.ZipFile(ruta) as z:
        nombres = z.namelist()
        assert nombres == sorted(
            list(ARCHIVOS)
            + ["void-gpu/MANIFIESTO-GPU.json"]), nombres
        mani = json.loads(z.read(
            "void-gpu/MANIFIESTO-GPU.json"))
        for nombre in nombres:
            fuente = ARCHIVOS.get(nombre, nombre)
            datos = z.read(nombre)
            assert not _puerta.es_privada(fuente), nombre
            assert not _puerta.contenido_privado(
                datos, fuente), nombre
        for e in mani["archivos"]:
            datos = z.read("void-gpu/" + e["ruta"])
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
            "ruta": destino[len("void-gpu/"):],
            "bytes": len(datos),
            "sha256": sha256_de(datos),
        })
    return {"version": VERSION,
            "algoritmo": "sha256",
            "nota": ("hashes del paquete GPU v146; "
                     "gpu_real solo con recibo de "
                     "dispatch Vulkan en hardware "
                     "real, C12"),
            "archivos": archivos}


def escribe_manifiesto():
    datos = manifiesto()
    ruta = os.path.join(RAIZ, "gpu-real",
                        "MANIFIESTO-GPU.json")
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(datos, f, ensure_ascii=False,
                  indent=2)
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
    contenidos["void-gpu/MANIFIESTO-GPU.json"] = (
        json.dumps(mani, ensure_ascii=False,
                   indent=2) + "\n").encode()
    with zipfile.ZipFile(destino, "w",
                         zipfile.ZIP_DEFLATED) as z:
        for nombre in sorted(contenidos):
            info = zipfile.ZipInfo(
                nombre,
                date_time=(2026, 12, 24, 0, 0, 0))
            info.external_attr = 0o644 << 16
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
                     "void-gpu-v146.zip")
    print(json.dumps(construye(destino),
                     ensure_ascii=False))
