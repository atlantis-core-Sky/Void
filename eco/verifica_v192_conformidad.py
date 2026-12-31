#!/usr/bin/env python3
# void v192 carril A, regresion enfocada:
# conformidad ampliada y memoria tipada
# sin caracteristicas nuevas. Corre solo
# la insignia v192_medida de valida (no la
# valida completa, no matriz, no paquete,
# no manifiesto, no recibo): casos
# dinamicos nuevos x86 ejecutado y WASM
# node con ARM emitido determinista,
# efectos/seccomp por capacidad x86 y
# ARM64, descriptor bounds por oraculo
# estatico valida_firma sin tocar spec.
# C61 cumple solo medido en v192_medida.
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
medida = valida.comprueba_v192_medida()
assert medida["ok"] and medida["cumple_c61"], medida
memoria = medida["memoria_tipada"]
assert set(memoria) == {
    "store8_borde_arena", "escala2_solape",
    "add64x_disp_negativo", "push_call_memoria",
    "load8_indice_grande"}, sorted(memoria)
assert memoria["push_call_memoria"]["esperado"] == [778]
assert memoria["add64x_disp_negativo"]["esperado"] == [123, 0]
for nombre, fila in memoria.items():
    assert fila["arm_emitido"], nombre
assert medida["descriptor_signos"][
    "validas_signos"] == 2
assert medida["descriptor_signos"][
    "rechazadas_signos"] == 3
print("v192_medida:", json.dumps(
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
print("VERIFICACION v192 CONFORMIDAD OK")
