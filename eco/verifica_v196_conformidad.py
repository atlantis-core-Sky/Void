#!/usr/bin/env python3
# void v196 carril conformidad/autoria,
# regresion enfocada: memoria tipada casos
# NUEVOS *_v196 corridos aqui mismo (x86
# ejecutado y WASM node iguales al esperado,
# ARM emitido determinista ELF64 e_machine
# 183, helpers _conf185 de valida, patron
# v195) y autoria medida v196. Sin
# caracteristicas nuevas, no valida
# completa, no matriz, no paquete, no
# manifiesto, no recibo. ARM sin hardware:
# emitido, no ejecutado.
#
# CONTRATO PROPUESTO pa' el integrador:
# valida.comprueba_v196_medida() devuelve
# dict con ok=True, cumple_c65=True y claves:
# - memoria_tipada: dict con EXACTAMENTE
#   los 5 casos de abajo, cada uno
#   {"esperado": [...], "arm_emitido": ...}
#   con x86 ejecutado y WASM node iguales
#   al esperado y ARM emitido determinista
#   (verificado directo por este script):
#   store64x_escala4_disp32_v196
#     [1234567890123456789,
#      1234567890123456789, 0]
#   add64x_cruza_tres_bytes_v196 [65536, 0, 1]
#   push_pop_triple_memoria_v196 [33, 22, 11]
#   tres_allocs_aislados_v196 [10, 99, 30]
#   store8x_borde_final_v196 [200, 0, 0]
# - familia_sockaddr: dict con
#   familias_por_capacidad exacto
#   {"red": [2], "externa": [2],
#    "red6": [10], "externa6": [10]} y
#   rechazadas conteniendo "AF_UNIX" y
#   "AF_NETLINK".
# - servicio_arm64: dict con arch
#   "aarch64", e_machine 183 y despliegue
#   "medido_root" u
#   "omitido_sin_root_declarado".
# - hardlink: dict con archivo == -18,
#   seccomp_x86_sin == [259, 265, 266, 316]
#   y seccomp_arm64_sin == [33, 36, 37, 276].
# - autoria: dict con tareas 64,
#   bytes_compacto 6835, bytes_verboso
#   13715, bytes_python 3016,
#   razon_compacto_verboso 0.4984,
#   razon_compacto_python 2.2662, errores
#   "92/92", capacidades_minimas "28/28",
#   subconjunto_v195_exacto True y x07
#   "UNVERIFIED" (proxy local, no LLM).
# - limite: texto con los limites vivos.
# Si comprueba_v196_medida aun no existe,
# este script lo declara pendiente de
# integracion y NO finge la insignia, pero
# la medicion directa de memoria/autoria
# corre y debe salir verde igual. Si ya
# existe, se cruza contra el contrato.
# Sin emojis.
import importlib.util
import json
import os
import shutil
import sys
import tempfile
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


def casos_v196(voidc):
    O = voidc.OPS
    px = voidc.pack_x

    def n(nombre, a=0, b=0):
        return (O[nombre], a, b)

    return [
        ("store64x_escala4_disp32_v196", [
            n("CONST", 1, 128), n("ALLOC", 2, 1),
            n("CONST", 3, 3),
            n("CONST", 5, 1234567890123456789),
            n("STORE64X", 5, px(2, 3, 4, 32)),
            n("CONST", 3, 0),
            n("LOAD64X", 6, px(2, 3, 8, 44)),
            n("PRINT", 6),
            n("CONST", 3, 11),
            n("LOAD64X", 6, px(2, 3, 4, 0)),
            n("PRINT", 6),
            n("CONST", 3, 0),
            n("LOAD64X", 6, px(2, 3, 8, 36)),
            n("PRINT", 6),
        ], [1234567890123456789,
            1234567890123456789, 0]),
        ("add64x_cruza_tres_bytes_v196", [
            n("CONST", 1, 64), n("ALLOC", 2, 1),
            n("CONST", 3, 0), n("CONST", 5, 65535),
            n("STORE64X", 5, px(2, 3, 8, 0)),
            n("CONST", 5, 1),
            n("ADD64X", 5, px(2, 3, 8, 0)),
            n("LOAD64X", 6, px(2, 3, 8, 0)),
            n("PRINT", 6),
            n("LOAD8X", 6, px(2, 3, 1, 0)),
            n("PRINT", 6),
            n("LOAD8X", 6, px(2, 3, 1, 2)),
            n("PRINT", 6),
        ], [65536, 0, 1]),
        ("push_pop_triple_memoria_v196", [
            n("CONST", 1, 64), n("ALLOC", 2, 1),
            n("CONST", 3, 0), n("CONST", 5, 11),
            n("STORE64X", 5, px(2, 3, 8, 0)),
            n("CONST", 5, 22),
            n("STORE64X", 5, px(2, 3, 8, 8)),
            n("CONST", 5, 33),
            n("STORE64X", 5, px(2, 3, 8, 16)),
            n("LOAD64X", 6, px(2, 3, 8, 0)),
            n("PUSH", 6),
            n("LOAD64X", 6, px(2, 3, 8, 8)),
            n("PUSH", 6),
            n("LOAD64X", 6, px(2, 3, 8, 16)),
            n("PUSH", 6),
            n("POP", 6), n("PRINT", 6),
            n("POP", 6), n("PRINT", 6),
            n("POP", 6), n("PRINT", 6),
        ], [33, 22, 11]),
        ("tres_allocs_aislados_v196", [
            n("CONST", 1, 64), n("ALLOC", 2, 1),
            n("ALLOC", 4, 1), n("ALLOC", 7, 1),
            n("CONST", 3, 0), n("CONST", 5, 10),
            n("STORE64X", 5, px(2, 3, 8, 0)),
            n("CONST", 5, 20),
            n("STORE64X", 5, px(4, 3, 8, 0)),
            n("CONST", 5, 30),
            n("STORE64X", 5, px(7, 3, 8, 0)),
            n("CONST", 5, 99),
            n("STORE64X", 5, px(4, 3, 8, 0)),
            n("LOAD64X", 6, px(2, 3, 8, 0)),
            n("PRINT", 6),
            n("LOAD64X", 6, px(4, 3, 8, 0)),
            n("PRINT", 6),
            n("LOAD64X", 6, px(7, 3, 8, 0)),
            n("PRINT", 6),
        ], [10, 99, 30]),
        ("store8x_borde_final_v196", [
            n("CONST", 1, 64), n("ALLOC", 2, 1),
            n("CONST", 3, 0), n("CONST", 5, 200),
            n("STORE8X", 5, px(2, 3, 1, 63)),
            n("LOAD8X", 6, px(2, 3, 1, 63)),
            n("PRINT", 6),
            n("LOAD8X", 6, px(2, 3, 1, 62)),
            n("PRINT", 6),
            n("LOAD8X", 6, px(2, 3, 1, 0)),
            n("PRINT", 6),
        ], [200, 0, 0]),
    ]


ESPERADO_MEMORIA = {
    "store64x_escala4_disp32_v196": [
        1234567890123456789,
        1234567890123456789, 0],
    "add64x_cruza_tres_bytes_v196": [65536, 0, 1],
    "push_pop_triple_memoria_v196": [33, 22, 11],
    "tres_allocs_aislados_v196": [10, 99, 30],
    "store8x_borde_final_v196": [200, 0, 0],
}

AUTORIA_ESPERADA = {
    "tareas": 64, "bytes_compacto": 6835,
    "bytes_verboso": 13715, "bytes_python": 3016,
    "razon_compacto_verboso": 0.4984,
    "razon_compacto_python": 2.2662,
    "errores": "92/92",
    "capacidades_minimas": "28/28",
    "subconjunto_v195_exacto": True,
    "x07": "UNVERIFIED"}


def sucios_bytecode():
    sucios = set()
    for carpeta, dirs, archivos in os.walk(RAIZ):
        if "__pycache__" in dirs:
            sucios.add(os.path.relpath(
                os.path.join(carpeta, "__pycache__"),
                RAIZ))
        sucios.update(
            os.path.relpath(
                os.path.join(carpeta, a), RAIZ)
            for a in archivos
            if a.endswith((".pyc", ".pyo")))
    return sucios


def main():
    # Bytecode ajeno preexistente (otros
    # carriles) no es de esta regresion: solo
    # se exige que esta corrida no cree nuevo.
    bytecode_antes = sucios_bytecode()
    assert shutil.which("node"), \
        "conformidad v196: falta node pa WASM"
    valida = carga("valida196", "confianza/valida.py")
    for d in ("src", "eco", "ia", "bench/llm"):
        sys.path.insert(0, os.path.join(RAIZ, d))
    import void_ia as via
    import voidc
    import hace_wasm
    import hace_voidc_arm as arm
    memoria = {}
    with tempfile.TemporaryDirectory(
            prefix="void-conf196-") as td:
        js = os.path.join(td, "corre_wasm.js")
        with open(js, "w", encoding="utf-8") as f:
            f.write(valida._JS_CONF185)
        for nombre, cuerpo, esperado in \
                casos_v196(voidc):
            assert esperado == \
                ESPERADO_MEMORIA[nombre], nombre
            nodos = valida._envuelve_conf185(
                voidc, cuerpo)
            datos = voidc.encode(nodos)
            salida_x, e_x = \
                valida._corre_x86_conf185(
                    via, nodos, td, nombre)
            assert not e_x and \
                salida_x == esperado, \
                (nombre, "x86", e_x, salida_x)
            salida_w, e_w = \
                valida._corre_wasm_conf185(
                    hace_wasm, datos, td, nombre, js)
            assert not e_w and \
                salida_w == esperado, \
                (nombre, "WASM", e_w, salida_w)
            info_arm, e_arm = \
                valida._emite_arm_conf185(arm, datos)
            assert not e_arm and info_arm, \
                (nombre, "ARM", e_arm)
            memoria[nombre] = {
                "esperado": esperado,
                "x86": salida_x, "wasm": salida_w,
                "arm_emitido": info_arm}
            print(f"{nombre}: x86 {salida_x} "
                  f"WASM {salida_w} "
                  f"ARM emitido {info_arm}")
    medicion = carga(
        "med196", "bench/llm/medicion_autoria.py")
    medida = medicion.mide()
    tot = medida["totales"]
    autoria = {
        "tareas": tot["tareas"],
        "bytes_compacto": tot["bytes_compacto"],
        "bytes_verboso": tot["bytes_verboso"],
        "bytes_python": tot["bytes_python"],
        "razon_compacto_verboso":
            tot["razon_compacto_verboso"],
        "razon_compacto_python":
            tot["razon_compacto_python"],
        "errores": "%d/%d" % (
            medida["resumen_errores"]["detectados"],
            medida["resumen_errores"]["casos"]),
        "capacidades_minimas": "%d/%d" % (
            medida["capacidades_minimas"]
            ["ok_casos"],
            medida["capacidades_minimas"]["total"]),
        "subconjunto_v195_exacto":
            medida["subconjunto_v195"]
            ["coincide_v195"],
        "x07": medida["x07"]}
    assert medida["ok"] \
        and medida["version"] == 198 \
        and autoria == AUTORIA_ESPERADA, \
        (medida["ok"], medida["version"], autoria)
    print("autoria v196:", json.dumps(
        autoria, ensure_ascii=False, sort_keys=True))
    if hasattr(valida, "comprueba_v196_medida"):
        medida_v = valida.comprueba_v196_medida()
        assert medida_v["ok"], medida_v
        mem_v = medida_v["memoria_tipada"]
        assert set(mem_v) == \
            set(ESPERADO_MEMORIA), sorted(mem_v)
        for nombre, esperado in \
                ESPERADO_MEMORIA.items():
            fila = mem_v[nombre]
            assert fila["esperado"] == esperado, \
                (nombre, fila)
            assert fila["arm_emitido"], nombre
        familia = medida_v["familia_sockaddr"]
        assert familia["familias_por_capacidad"] \
            == {"red": [2], "externa": [2],
                "red6": [10], "externa6": [10]}, \
            familia
        assert {"AF_UNIX", "AF_NETLINK"} <= set(
            familia["rechazadas"]), familia
        servicio = medida_v["servicio_arm64"]
        assert servicio["arch"] == "aarch64", \
            servicio
        assert servicio["e_machine"] == 183, \
            servicio
        assert servicio["despliegue"] in (
            "medido_root",
            "omitido_sin_root_declarado"), servicio
        hardlink = medida_v["hardlink"]
        assert hardlink["archivo"] == -18, hardlink
        assert sorted(
            hardlink["seccomp_x86_sin"]) == [
                259, 265, 266, 316], hardlink
        assert sorted(
            hardlink["seccomp_arm64_sin"]) == [
                33, 36, 37, 276], hardlink
        aut_v = medida_v["autoria"]
        for clave, valor in \
                AUTORIA_ESPERADA.items():
            assert aut_v[clave] == valor, \
                (clave, aut_v)
        assert medida_v["limite"], medida_v
        print("v196_medida de valida cruzada OK")
    else:
        print("PENDIENTE DE INTEGRACION: "
              "valida.comprueba_v196_medida aun "
              "no existe; contrato en el "
              "encabezado, medicion directa "
              "verde sin fingir la insignia")
    nuevos = sorted(
        sucios_bytecode() - bytecode_antes)
    assert not nuevos, \
        f"bytecode creado por esta corrida: {nuevos}"
    print("sin __pycache__ nuevo tras la regresion")
    print("VERIFICACION v196 CONFORMIDAD OK "
          "memoria 5/5 x86=WASM ARM emitido "
          "autoria 64 tareas 92/92 "
          "subconjunto_v195 exacto")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
