#!/usr/bin/env python3
# void v191 carril A, regresion enfocada:
# conformidad ampliada y memoria tipada
# sin caracteristicas nuevas. Corre solo
# la insignia v191_medida de valida (no la
# valida completa, no matriz, no paquete,
# no manifiesto, no recibo): casos
# dinamicos nuevos x86 ejecutado y WASM
# node con ARM emitido determinista,
# efectos/seccomp por capacidad x86 y
# ARM64, descriptor bounds por oraculo
# estatico valida_firma sin tocar spec.
# C60 cumple solo medido en v191_medida.
# Limites: ARM sin hardware, descriptor
# solo estatico aqui, memoria cruda
# FORMA3 contenida por sandbox/arena,
# C08..C13 no_cumple. Sin emojis.
import importlib.util
import json
import os
import sys
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))


def carga(nombre, ruta):
    spec = importlib.util.spec_from_file_location(
        nombre, os.path.join(RAIZ, ruta))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


valida = carga("valida191", "confianza/valida.py")
medida = valida.comprueba_v191_medida()
assert medida["ok"] and medida["cumple_c60"], medida
memoria = medida["memoria_tipada"]
assert set(memoria) == {
    "disp_negativo", "escala4_solape",
    "store64_no_alineado", "borde_arena_add64x",
    "indice_grande"}, sorted(memoria)
assert memoria["disp_negativo"]["esperado"] == [
    4242, 4250, 171]
assert memoria["borde_arena_add64x"]["esperado"][
    0] == 223
assert memoria["indice_grande"]["esperado"] == [
    0, 987654, 0]
for nombre, fila in memoria.items():
    assert fila["arm_emitido"], nombre
assert medida["descriptor_bounds"]["validas"] == 7
assert medida["descriptor_bounds"][
    "rechazadas"] == 13
print("v191_medida:", json.dumps(
    medida, ensure_ascii=False, sort_keys=True))
sucios = []
for carpeta, dirs, archivos in os.walk(RAIZ):
    if "__pycache__" in dirs:
        sucios.append(os.path.relpath(
            os.path.join(carpeta, "__pycache__"),
            RAIZ))
    sucios += [os.path.relpath(
        os.path.join(carpeta, a), RAIZ)
        for a in archivos
        if a.endswith((".pyc", ".pyo"))]
assert not sucios, f"bytecode creado: {sucios}"
print("sin __pycache__ tras la regresion")
print("VERIFICACION v191 CONFORMIDAD OK")
