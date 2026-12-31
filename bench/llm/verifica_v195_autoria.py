#!/usr/bin/env python3
# void v195 carril C: regresion enfocada de
# autoria/diagnostico. Sin caracteristicas
# nuevas, sin red, sin modelo externo (X07
# sigue UNVERIFIED). Fija los numeros de la
# medicion proxy local ampliada (58 tareas,
# 87 errores, capacidades minimas 24/24,
# subconjunto v193 exacto 50/83) y anclas
# nuevas: nombre con espacios/no texto no
# se normaliza, externa6b duplicada ancla
# al segundo nodo, prohibiciones contra
# externa/externa6 anclan al SIN_*, y
# autor nunca concede externa6/red6.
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
    exige(d["ok"] and d["version"] == 195
          and d["modelo_externo"] == "UNVERIFIED"
          and d["x07"] == "UNVERIFIED",
          "v195 medicion no ok o X07 maquillado")
    exige(len(d["tareas"]) == 58
          and tot["bytes_compacto"] == 6193
          and tot["bytes_verboso"] == 12453
          and tot["bytes_python"] == 2559
          and tot["razon_compacto_verboso"]
          == 0.4973
          and tot["razon_compacto_python"]
          == 2.4201
          and d["primer_intento_autor"]["validas"]
          == 58,
          f"v195 totales no calzan: {tot}")
    exige(res["casos"] == 87
          and res["detectados"] == 87
          and res["causa_encontrada"] == 87
          and res["sugerencia_especifica"] == 87
          and res["nodo_correcto"] == 87
          and res["reparados_tras_diagnostico"]
          == 87,
          f"v195 errores no calzan: {res}")
    sub192 = d["subconjunto_v193"]
    exige(sub192["coincide_v193"] is True
          and sub192["tareas"] == 50
          and sub192["bytes_compacto"] == 5348
          and sub192["bytes_verboso"] == 10712
          and sub192["errores"]["casos"] == 83,
          "subconjunto v193 historico roto")
    for v in ("v187", "v188", "v189", "v190",
              "v191", "v192"):
        exige(d["subconjunto_" + v][
            "coincide_" + v] is True,
            f"subconjunto {v} historico roto")
    caps = d["capacidades_minimas"]
    exige(caps["ok"] and caps["ok_casos"] == 24
          and caps["total"] == 24,
          f"capacidades minimas: {caps}")
    # Anclas v195 directas, fuera del corpus.
    espacios = via.autor([[" CONST", 1, 1],
                          ["EXIT", 0]])
    exige(not espacios["valido"]
          and "nombre no canonico" in
          espacios["diagnosticos"][0]["causa"]
          and espacios["diagnosticos"][0][
              "nodo_entrada"] == 0,
          f"espacios normalizados: {espacios}")
    no_texto = via.autor([[21, 1, 1],
                          ["EXIT", 0]])
    exige(not no_texto["valido"]
          and "nombre desconocido" in
          no_texto["diagnosticos"][0]["causa"],
          f"nombre no texto aceptado: {no_texto}")
    dup6b = via.autor([
        ["LLAVE_EXTERNA6", 0, 1],
        ["LLAVE_EXTERNA6B", 268857822431289, 89],
        ["LLAVE_EXTERNA6B", 268857822431289, 89],
        ["EXIT", 0]])
    exige(not dup6b["valido"]
          and dup6b["diagnosticos"][0][
              "nodo_entrada"] == 2
          and dup6b["capacidades"] == [
              "LLAVE_EXTERNA6",
              "LLAVE_EXTERNA6B"],
          f"externa6b duplicada: {dup6b}")
    conflicto = via.autor([
        ["SIN_RED_ENVIAR"],
        ["LLAVE_EXTERNA", 79409667113087,
         386354534144],
        ["EXTERNA", 1, 0], ["EXIT", 0]])
    exige(not conflicto["valido"]
          and conflicto["diagnosticos"][0][
              "nodo_entrada"] == 0
          and conflicto["prohibiciones"] == [
              "SIN_RED_ENVIAR"],
          f"sin_red con externa: {conflicto}")
    # Autor nunca concede llaves de efecto,
    # tampoco externa6/red6 (v195).
    for ops, llave in (
            ([["EXTERNA6", 1, 0], ["EXIT", 0]],
             "LLAVE_EXTERNA6"),
            ([["RED6", 1, 0], ["EXIT", 0]],
             "LLAVE_RED6"),
            ([["ARCHIVO", 1, 9], ["EXIT", 0]],
             "LLAVE_ARCHIVO_LEER")):
        r = via.autor(ops)
        exige(not r["valido"]
              and llave not in r["capacidades"]
              and not any(llave in a for a in
                          r["ajustes"]),
              f"autor concedio {llave}: {r}")
    print("VERIFICACION v195 AUTORIA OK "
          "tareas 58/58 compacto 6193 verboso "
          "12453 ratio 0.4973 errores 87/87 "
          "capacidades_minimas 24/24 "
          "subconjunto_v193 50/83 exacto "
          "X07 UNVERIFIED")
    print(json.dumps({
        "ok": True, "version": 195,
        "tareas": 58, "errores": 87,
        "capacidades_minimas": "24/24",
        "subconjunto_v193_exacto": True,
        "x07": "UNVERIFIED"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
