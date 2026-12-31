#!/usr/bin/env python3
# void v198 carril memoria/conformidad/
# autoria, regresion enfocada. Sin
# caracteristicas nuevas, no valida
# completa, no matriz, no paquete, no
# manifiesto, no recibo, no red, no copia
# auditor. ARM sin hardware: emitido
# determinista ELF64 e_machine 183, no
# ejecutado.
#
# FORMA3 memoria cruda: NO hay tipos ni
# bounds internos y esta regresion lo mide
# en vez de maquillarlo:
# - 5 casos iguales x86 ejecutado = WASM
#   node = esperado, ARM emitido: solape
#   store64/store8 (punning), wrap ADD64X,
#   disp negativo, fuera del ALLOC pero
#   dentro de pagina/arena (STORE64X a
#   +4000 con ALLOC de 64 sale bien en
#   ambos: no hay bounds del ALLOC) y
#   store8 en el borde final.
# - Contencion divergente medida, no
#   igualdad fingida: LOAD64X antes del
#   ALLOC (-8) y desde puntero cero dan
#   x86 exit -11 (SIGSEGV, el proceso muere
#   y nada escapa) y WASM [0] (la base de
#   la memoria lineal es legible). ARM
#   emitido. Es el limite vivo: contenido
#   por proceso/memoria lineal, no por
#   tipos internos.
# - ALLOC fail-closed: tamano 0 y
#   66846721 (>ARENA_TOTAL) dan exit 255
#   en x86 y WASM, ARM emitido.
# - Autoria v198 medida (proxy local, no
#   LLM, X07 UNVERIFIED): 70 tareas,
#   7852/15620/3439 B, razon 0.5027 contra
#   verboso (peor que v196 0.4984, dicho
#   honesto) y 2.2832 contra Python,
#   errores 97/97, capacidades 32/32,
#   subconjunto v196 exacto.
#
# CONTRATO PROPUESTO pa' el integrador:
# valida.comprueba_v198_medida() devuelve
# dict ok=True, cumple_c67=True y claves
# memoria_forma3 (los 5 casos con
# esperado/arm_emitido), contencion_
# divergente (antes_alloc_v198 y
# puntero_cero_v198 con x86 -11 y wasm
# [0]), alloc_fail_closed (cero/enorme
# 255), autoria (dict de abajo) y limite
# con los limites vivos. Si aun no existe,
# se declara pendiente y NO se finge la
# insignia; la medicion directa corre
# igual. Integrador: valida hoy fija
# medicion version==196 en insignias
# historicas; al integrar hay que pasar
# esas a subconjunto_v196/version 198.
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


def casos_iguales(voidc):
    O = voidc.OPS
    px = voidc.pack_x

    def n(nombre, a=0, b=0):
        return (O[nombre], a, b)

    return [
        ("solapa_store64_store8_v198", [
            n("CONST", 1, 64), n("ALLOC", 2, 1),
            n("CONST", 3, 0),
            n("CONST", 5, 1234605616436508552),
            n("STORE64X", 5, px(2, 3, 8, 0)),
            n("CONST", 5, 171),
            n("STORE8X", 5, px(2, 3, 1, 3)),
            n("LOAD64X", 6, px(2, 3, 8, 0)),
            n("PRINT", 6),
        ], [1234605617879349128]),
        ("add64x_wrap_v198", [
            n("CONST", 1, 64), n("ALLOC", 2, 1),
            n("CONST", 3, 0),
            n("CONST", 5, 18446744073709551615),
            n("STORE64X", 5, px(2, 3, 8, 0)),
            n("CONST", 5, 2),
            n("ADD64X", 5, px(2, 3, 8, 0)),
            n("LOAD64X", 6, px(2, 3, 8, 0)),
            n("PRINT", 6),
        ], [1]),
        ("disp_negativo_store_v198", [
            n("CONST", 1, 64), n("ALLOC", 2, 1),
            n("CONST", 3, 2), n("CONST", 5, 55),
            n("STORE64X", 5, px(2, 3, 8, -16)),
            n("CONST", 3, 0),
            n("LOAD64X", 6, px(2, 3, 8, 0)),
            n("PRINT", 6),
        ], [55]),
        # Sin bounds del ALLOC: +4000 con un
        # ALLOC de 64 escribe y lee en x86
        # (misma pagina mmap) y en WASM
        # (misma memoria lineal). Contenido
        # por proceso/lineal, no por tipos.
        ("fuera_alloc_dentro_pagina_v198", [
            n("CONST", 1, 64), n("ALLOC", 2, 1),
            n("CONST", 3, 0), n("CONST", 5, 77),
            n("STORE64X", 5, px(2, 3, 8, 4000)),
            n("LOAD64X", 6, px(2, 3, 8, 4000)),
            n("PRINT", 6),
            n("LOAD64X", 6, px(2, 3, 8, 0)),
            n("PRINT", 6),
        ], [77, 0]),
        ("store8x_borde_final_v198", [
            n("CONST", 1, 64), n("ALLOC", 2, 1),
            n("CONST", 3, 0), n("CONST", 5, 200),
            n("STORE8X", 5, px(2, 3, 1, 63)),
            n("LOAD8X", 6, px(2, 3, 1, 63)),
            n("PRINT", 6),
            n("LOAD8X", 6, px(2, 3, 1, 64)),
            n("PRINT", 6),
        ], [200, 0]),
    ]


def casos_divergentes(voidc):
    O = voidc.OPS
    px = voidc.pack_x

    def n(nombre, a=0, b=0):
        return (O[nombre], a, b)

    return [
        ("antes_alloc_v198", [
            n("CONST", 1, 64), n("ALLOC", 2, 1),
            n("CONST", 3, 0),
            n("LOAD64X", 6, px(2, 3, 8, -8)),
            n("PRINT", 6),
        ]),
        ("puntero_cero_v198", [
            n("CONST", 2, 0), n("CONST", 3, 0),
            n("LOAD64X", 6, px(2, 3, 8, 0)),
            n("PRINT", 6),
        ]),
    ]


def casos_alloc_fallo(voidc):
    O = voidc.OPS

    def n(nombre, a=0, b=0):
        return (O[nombre], a, b)

    return [
        ("alloc_cero_v198", [
            n("CONST", 1, 0), n("ALLOC", 2, 1),
            n("PRINT", 2)]),
        ("alloc_enorme_v198", [
            n("CONST", 1, 66846721),
            n("ALLOC", 2, 1), n("PRINT", 2)]),
    ]


AUTORIA_ESPERADA = {
    "tareas": 70, "bytes_compacto": 7852,
    "bytes_verboso": 15620, "bytes_python": 3439,
    "razon_compacto_verboso": 0.5027,
    "razon_compacto_python": 2.2832,
    "errores": "97/97",
    "capacidades_minimas": "32/32",
    "subconjunto_v196_exacto": True,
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
    bytecode_antes = sucios_bytecode()
    assert shutil.which("node"), \
        "conformidad v198: falta node pa WASM"
    valida = carga("valida198", "confianza/valida.py")
    for d in ("src", "eco", "ia", "bench/llm"):
        sys.path.insert(0, os.path.join(RAIZ, d))
    import void_ia as via
    import voidc
    import hace_wasm
    import hace_voidc_arm as arm
    with tempfile.TemporaryDirectory(
            prefix="void-conf198-") as td:
        js = os.path.join(td, "corre_wasm.js")
        with open(js, "w", encoding="utf-8") as f:
            f.write(valida._JS_CONF185)

        def corre(nombre, cuerpo):
            nodos = valida._envuelve_conf185(
                voidc, cuerpo)
            datos = voidc.encode(nodos)
            x = valida._corre_x86_conf185(
                via, nodos, td, nombre)
            w = valida._corre_wasm_conf185(
                hace_wasm, datos, td, nombre, js)
            a = valida._emite_arm_conf185(arm, datos)
            return x, w, a

        for nombre, cuerpo, esperado in \
                casos_iguales(voidc):
            (sx, ex), (sw, ew), (ia, ea) = \
                corre(nombre, cuerpo)
            assert not ex and sx == esperado, \
                (nombre, "x86", ex, sx)
            assert not ew and sw == esperado, \
                (nombre, "WASM", ew, sw)
            assert not ea and ia, (nombre, "ARM", ea)
            print(f"{nombre}: x86 {sx} WASM {sw} "
                  f"ARM emitido {ia}")
        for nombre, cuerpo in \
                casos_divergentes(voidc):
            (sx, ex), (sw, ew), (ia, ea) = \
                corre(nombre, cuerpo)
            # Divergencia declarada y exacta:
            # x86 muere SIGSEGV, WASM lee 0 de
            # la base lineal. Si esto cambia,
            # que sea por diseno y se re-mida.
            assert sx is None and "-11" in ex, \
                (nombre, "x86", ex, sx)
            assert not ew and sw == [0], \
                (nombre, "WASM", ew, sw)
            assert not ea and ia, (nombre, "ARM", ea)
            print(f"{nombre}: DIVERGE x86 -11 "
                  f"WASM {sw} ARM emitido {ia}")
        for nombre, cuerpo in \
                casos_alloc_fallo(voidc):
            (sx, ex), (sw, ew), (ia, ea) = \
                corre(nombre, cuerpo)
            assert sx is None and "255" in ex, \
                (nombre, "x86", ex, sx)
            assert sw is None and "255" in ew, \
                (nombre, "WASM", ew, sw)
            assert not ea and ia, (nombre, "ARM", ea)
            print(f"{nombre}: x86 255 WASM 255 "
                  f"ARM emitido {ia}")
    medicion = carga(
        "med198", "bench/llm/medicion_autoria.py")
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
        "subconjunto_v196_exacto":
            medida["subconjunto_v196"]
            ["coincide_v196"],
        "x07": medida["x07"]}
    assert medida["ok"] \
        and medida["version"] == 198 \
        and autoria == AUTORIA_ESPERADA, \
        (medida["ok"], medida["version"], autoria)
    print("autoria v198:", json.dumps(
        autoria, ensure_ascii=False, sort_keys=True))
    if hasattr(valida, "comprueba_v198_medida"):
        medida_v = valida.comprueba_v198_medida()
        assert medida_v["ok"], medida_v
        assert medida_v["cumple_c67"], medida_v
        mem = medida_v["memoria_forma3"]
        assert set(mem) == {
            c[0] for c in casos_iguales(voidc)}, \
            sorted(mem)
        for nombre, _cuerpo, esperado in \
                casos_iguales(voidc):
            assert mem[nombre]["esperado"] == \
                esperado, (nombre, mem[nombre])
            assert mem[nombre]["arm_emitido"], nombre
        div = medida_v["contencion_divergente"]
        for nombre in ("antes_alloc_v198",
                       "puntero_cero_v198"):
            assert div[nombre]["x86"] == -11, div
            assert div[nombre]["wasm"] == [0], div
        fallo = medida_v["alloc_fail_closed"]
        assert fallo["alloc_cero_v198"] == 255, fallo
        assert fallo["alloc_enorme_v198"] == 255, \
            fallo
        aut_v = medida_v["autoria"]
        for clave, valor in AUTORIA_ESPERADA.items():
            assert aut_v[clave] == valor, \
                (clave, aut_v)
        assert medida_v["limite"], medida_v
        print("v198_medida de valida cruzada OK")
    else:
        print("PENDIENTE DE INTEGRACION: "
              "valida.comprueba_v198_medida aun "
              "no existe; contrato en el "
              "encabezado, medicion directa "
              "verde sin fingir la insignia")
    nuevos = sorted(
        sucios_bytecode() - bytecode_antes)
    assert not nuevos, \
        f"bytecode creado por esta corrida: {nuevos}"
    print("sin __pycache__ nuevo tras la regresion")
    print("VERIFICACION v198 CONFORMIDAD OK "
          "memoria 5/5 x86=WASM ARM emitido, "
          "contencion divergente 2/2 medida "
          "(x86 -11, WASM [0]), alloc 255 2/2, "
          "autoria 70 tareas 97/97 "
          "subconjunto_v196 exacto")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
