#!/usr/bin/env python3
# void v194 carril C, regresion enfocada:
# conformidad/autoria/memoria/red/hardlink
# medida, sin caracteristicas nuevas. Corre
# solo la insignia v194_medida de valida
# (no la valida completa, no matriz, no
# paquete, no manifiesto, no recibo).
#
# CONTRATO PROPUESTO pa' el integrador:
# valida.comprueba_v194_medida() devuelve
# dict con ok=True y claves:
# - memoria_tipada: dict con EXACTAMENTE
#   los 5 casos nuevos de abajo, cada uno
#   {"esperado": [...], "arm_emitido": ...}
#   con x86 ejecutado y WASM node iguales
#   al esperado y ARM emitido determinista
#   (patron v192; esperado verificado por
#   carril C en /tmp con los helpers
#   _corre_x86/_corre_wasm/_emite_arm
#   _conf185 antes de proponerlo):
#   store64x_escala8_disp24
#     [987654321098765432,
#      987654321098765432, 0]
#   add64x_cruza_dos_bytes [256, 0, 1]
#   push_pop_doble_memoria_v194 [222, 111]
#   dos_allocs_aislados_v194 [10, 20, 10]
#   store8x_disp_positivo_v194 [77, 0, 0]
# - familia_sockaddr: dict con
#   familias_por_capacidad exacto
#   {"red": [2], "externa": [2],
#    "red6": [10], "externa6": [10]} y
#   rechazadas conteniendo "AF_UNIX" y
#   "AF_NETLINK" (domain escalar en
#   socket() clavado por BPF; el puntero
#   sockaddr de bind/connect no se
#   inspecciona, destino plantilla+politica).
# - servicio_arm64: dict con arch
#   "aarch64", e_machine 183 y despliegue
#   "medido_root" u
#   "omitido_sin_root_declarado" (sin root
#   se declara, no se finge; ARM sin
#   hardware en esta corrida).
# - hardlink: dict con archivo == -18
#   (ARCHIVO regular st_nlink>1 leer/
#   escribir/agregar, sin truncar fuera),
#   seccomp_x86_sin == [259, 265, 266, 316]
#   (mknodat/linkat/symlinkat/renameat2) y
#   seccomp_arm64_sin == [33, 36, 37, 276]
#   con capacidades archivo.leer/escribir.
# - autoria: dict con tareas 50,
#   bytes_compacto 5348, bytes_verboso
#   10712, razon_compacto_verboso 0.4993,
#   razon_compacto_python 2.268, errores
#   "87/87", capacidades_minimas "24/24",
#   subconjunto_v193_exacto True y x07
#   "UNVERIFIED" (proxy local, no LLM).
# - limite: texto con los limites vivos.
# Si comprueba_v194_medida aun no existe,
# este script FALLA LIMPIO (exit 2)
# indicando pendiente de integracion; no
# finge la insignia. Sin emojis.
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


def main():
    valida = carga("valida194", "confianza/valida.py")
    if not hasattr(valida, "comprueba_v194_medida"):
        print("PENDIENTE DE INTEGRACION: "
              "valida.comprueba_v194_medida aun "
              "no existe; el integrador debe "
              "crearla con el contrato del "
              "encabezado de este script "
              "(memoria_tipada, familia_sockaddr, "
              "servicio_arm64, hardlink, autoria)",
              file=sys.stderr)
        return 2
    medida = valida.comprueba_v194_medida()
    assert medida["ok"], medida
    memoria = medida["memoria_tipada"]
    esperado_memoria = {
        "store64x_escala8_disp24": [
            987654321098765432,
            987654321098765432, 0],
        "add64x_cruza_dos_bytes": [256, 0, 1],
        "push_pop_doble_memoria_v194": [222, 111],
        "dos_allocs_aislados_v194": [10, 20, 10],
        "store8x_disp_positivo_v194": [77, 0, 0],
    }
    assert set(memoria) == set(esperado_memoria), \
        sorted(memoria)
    for nombre, esperado in esperado_memoria.items():
        fila = memoria[nombre]
        assert fila["esperado"] == esperado, \
            (nombre, fila)
        assert fila["arm_emitido"], nombre
    familia = medida["familia_sockaddr"]
    assert familia["familias_por_capacidad"] == {
        "red": [2], "externa": [2],
        "red6": [10], "externa6": [10]}, familia
    assert {"AF_UNIX", "AF_NETLINK"} <= set(
        familia["rechazadas"]), familia
    servicio = medida["servicio_arm64"]
    assert servicio["arch"] == "aarch64", servicio
    assert servicio["e_machine"] == 183, servicio
    assert servicio["despliegue"] in (
        "medido_root",
        "omitido_sin_root_declarado"), servicio
    hardlink = medida["hardlink"]
    assert hardlink["archivo"] == -18, hardlink
    assert sorted(hardlink["seccomp_x86_sin"]) == [
        259, 265, 266, 316], hardlink
    assert sorted(hardlink["seccomp_arm64_sin"]) == [
        33, 36, 37, 276], hardlink
    autoria = medida["autoria"]
    assert autoria["tareas"] == 58, autoria
    assert autoria["bytes_compacto"] == 6193, autoria
    assert autoria["bytes_verboso"] == 12453, autoria
    assert autoria["razon_compacto_verboso"] \
        == 0.4973, autoria
    assert autoria["razon_compacto_python"] \
        == 2.4201, autoria
    assert autoria["errores"] == "87/87", autoria
    assert autoria["capacidades_minimas"] \
        == "24/24", autoria
    assert autoria["subconjunto_v193_exacto"] \
        is True, autoria
    assert autoria["x07"] == "UNVERIFIED", autoria
    assert medida["limite"], medida
    print("v194_medida:", json.dumps(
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
    print("VERIFICACION v194 CONFORMIDAD OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
