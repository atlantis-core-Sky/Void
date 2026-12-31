#!/usr/bin/env python3
# void v198 carril memoria/conformidad/
# autoria: regresion enfocada de autoria/
# diagnostico. Sin caracteristicas nuevas,
# sin red, sin modelo externo (X07 sigue
# UNVERIFIED). Fija la medicion proxy local
# ampliada con memoria cruda FORMA3 (70
# tareas, 97 errores, capacidades minimas
# 32/32, subconjunto v196 exacto 64/92).
# Honesto: la razon compacto/verboso
# empeora a 0.5027 desde 0.4984 de v196 y
# compacto/Python es 2.2832 (void pierde
# contra Python en superficie); autor()
# diagnostica registros/paquete pero no
# hay tipos ni bounds internos: un
# desplazamiento fuera del ALLOC no es
# error de autoria, la contencion es de
# corrida y se mide en
# eco/verifica_v198_conformidad.py.
import json
import os
import sys
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

RAIZ = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(RAIZ, "ia"))
sys.path.insert(0, os.path.join(
    RAIZ, "bench", "llm"))
import void_ia as via  # noqa: E402
import medicion_autoria as med  # noqa: E402


def exige(cond, mensaje):
    if not cond:
        raise AssertionError(mensaje)


def main():
    d = med.mide()
    tot = d["totales"]
    res = d["resumen_errores"]
    exige(d["ok"] and d["version"] == 198
          and d["modelo_externo"] == "UNVERIFIED"
          and d["x07"] == "UNVERIFIED",
          "v198 medicion no ok o X07 maquillado")
    exige(len(d["tareas"]) == 70
          and tot["bytes_compacto"] == 7852
          and tot["bytes_verboso"] == 15620
          and tot["bytes_python"] == 3439
          and tot["razon_compacto_verboso"]
          == 0.5027
          and tot["razon_compacto_python"]
          == 2.2832
          and d["primer_intento_autor"]["validas"]
          == 70,
          f"v198 totales no calzan: {tot}")
    exige(res["casos"] == 97
          and res["detectados"] == 97
          and res["causa_encontrada"] == 97
          and res["sugerencia_especifica"] == 97
          and res["nodo_correcto"] == 97
          and res["reparados_tras_diagnostico"]
          == 97,
          f"v198 errores no calzan: {res}")
    sub196 = d["subconjunto_v196"]
    exige(sub196["coincide_v196"] is True
          and sub196["tareas"] == 64
          and sub196["bytes_compacto"] == 6835
          and sub196["bytes_verboso"] == 13715
          and sub196["bytes_python"] == 3016
          and sub196["razon_compacto_verboso"]
          == 0.4984
          and sub196["razon_compacto_python"]
          == 2.2662
          and sub196["errores"]["casos"] == 92,
          "subconjunto v196 historico roto")
    for v in ("v187", "v188", "v189", "v190",
              "v191", "v192", "v193", "v195"):
        exige(d["subconjunto_" + v][
            "coincide_" + v] is True,
            f"subconjunto {v} historico roto")
    caps = d["capacidades_minimas"]
    exige(caps["ok"] and caps["ok_casos"] == 32
          and caps["total"] == 32,
          f"capacidades minimas: {caps}")
    # Anclas v198 directas, fuera del corpus:
    # memoria cruda sin capacidad de efecto y
    # sin bounds de autoria.
    loadx = via.autor([["LOAD64X", 2, 200],
                       ["EXIT", 0]])
    exige(loadx["valido"]
          and loadx["capacidades"] == []
          and "ARENA insertada" not in
          loadx["ajustes"],
          f"LOAD64X concedio capacidad: {loadx}")
    # Desplazamiento enorme fuera de todo
    # ALLOC: autor() lo acepta (no hay bounds
    # internos); que nadie lo venda como
    # memoria tipada.
    lejos = via.autor([["STORE64X", 5, 999999],
                       ["EXIT", 0]])
    exige(lejos["valido"],
          f"STORE64X lejos rechazado: {lejos}")
    for ops in ([["ALLOC", 8, 6], ["EXIT", 0]],
                [["LOAD64X", 8, 200], ["EXIT", 0]],
                [["PUSH", 8], ["EXIT", 0]]):
        r = via.autor(ops)
        exige(not r["valido"]
              and "registro fuera de 0..7" in
              r["diagnosticos"][0]["causa"]
              and r["diagnosticos"][0][
                  "nodo_entrada"] == 0,
              f"registro memoria no anclado: {r}")
    paquete = via.autor([["STORE64X", 5, 32],
                         ["EXIT", 0]])
    exige(not paquete["valido"]
          and "paquete indexado imposible" in
          paquete["diagnosticos"][0]["causa"]
          and paquete["diagnosticos"][0][
              "nodo_entrada"] == 0,
          f"paquete indexado aceptado: {paquete}")
    print("VERIFICACION v198 AUTORIA OK "
          "tareas 70/70 compacto 7852 verboso "
          "15620 ratio 0.5027 compacto_python "
          "2.2832 errores 97/97 "
          "capacidades_minimas 32/32 "
          "subconjunto_v196 64/92 exacto "
          "X07 UNVERIFIED")
    print(json.dumps({
        "ok": True, "version": 198,
        "tareas": 70, "bytes_compacto": 7852,
        "bytes_verboso": 15620,
        "bytes_python": 3439,
        "razon_compacto_verboso": 0.5027,
        "razon_compacto_python": 2.2832,
        "errores": 97,
        "capacidades_minimas": "32/32",
        "subconjunto_v196_exacto": True,
        "x07": "UNVERIFIED"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
