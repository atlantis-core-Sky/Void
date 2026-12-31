#!/usr/bin/env python3
# void v192 carril B: regresion enfocada de
# autoria/diagnostico. Sin caracteristicas
# nuevas, sin red, sin modelo externo (X07
# sigue UNVERIFIED). Fija los numeros de la
# medicion proxy local y los anclas nuevas:
# externa6 duplicada/incompleta/imposible y
# falta-huella ya no quedan globales, FORMA
# con b y forma no entera tienen sugerencia
# propia, y autor fallido reporta
# capacidades/prohibiciones declaradas.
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
    exige(d["ok"] and d["version"] == 192
          and d["modelo_externo"] == "UNVERIFIED"
          and d["x07"] == "UNVERIFIED",
          "v192 medicion no ok o X07 maquillado")
    exige(len(d["tareas"]) == 42
          and tot["bytes_compacto"] == 4551
          and tot["bytes_verboso"] == 9108
          and tot["razon_compacto_verboso"]
          == 0.4997
          and tot["razon_compacto_python"]
          == 2.2519
          and d["primer_intento_autor"]["validas"]
          == 42,
          f"v192 totales no calzan: {tot}")
    exige(res["casos"] == 71
          and res["detectados"] == 71
          and res["causa_encontrada"] == 71
          and res["sugerencia_especifica"] == 71
          and res["nodo_correcto"] == 71
          and res["reparados_tras_diagnostico"]
          == 71,
          f"v192 errores no calzan: {res}")
    sub191 = d["subconjunto_v191"]
    exige(sub191["coincide_v191"] is True
          and sub191["bytes_compacto"] == 4027
          and sub191["errores"]["casos"] == 63,
          "subconjunto v191 historico roto")
    caps = d["capacidades_minimas"]
    exige(caps["ok"] and caps["ok_casos"] == 16
          and caps["total"] == 16,
          f"capacidades minimas: {caps}")
    # Anclas v192 directas, fuera del corpus.
    minuscula = via.autor([["const", 1, 1],
                           ["EXIT", 0]])
    exige(not minuscula["valido"]
          and "nombre no canonico" in
          minuscula["diagnosticos"][0]["causa"],
          f"minuscula normalizada: {minuscula}")
    dup = via.autor([
        ["LLAVE_EXTERNA6", 0, 1],
        ["LLAVE_EXTERNA6", 0, 1],
        ["LLAVE_EXTERNA6B", 268857822431289, 89],
        ["EXIT", 0]])
    exige(not dup["valido"]
          and dup["diagnosticos"][0][
              "nodo_entrada"] == 1
          and dup["capacidades"] == [
              "LLAVE_EXTERNA6",
              "LLAVE_EXTERNA6B"],
          f"externa6 duplicada: {dup}")
    inc = via.autor([
        ["LLAVE_EXTERNA6B", 268857822431289, 89],
        ["EXIT", 0]])
    exige(not inc["valido"]
          and inc["diagnosticos"][0][
              "nodo_entrada"] == 0,
          f"externa6 incompleta 6B sola: {inc}")
    signos = via.autor([["CONST", 1, 42],
                        ["PRINT", 1],
                        ["EXIT", 0]])["signos"]
    sin_huella = via.diagnostica(
        signos.rsplit("·", 1)[0])
    exige(not sin_huella["valido"]
          and sin_huella["diagnosticos"][0][
              "causa"] == "falta huella final"
          and sin_huella["diagnosticos"][0][
              "nodo"] == sin_huella["nodos"] - 1,
          f"falta huella sin ancla: {sin_huella}")
    forma_b = via.autor([["FORMA", 3, 1],
                         ["EXIT", 0]])
    exige(not forma_b["valido"]
          and "pon b en 0" in forma_b[
              "diagnosticos"][0]["sugerencia"]
          and forma_b["capacidades"] == []
          and forma_b["prohibiciones"] == [],
          f"FORMA con b: {forma_b}")
    # Autor nunca concede llaves de efecto.
    for ops, llave in (
            ([["RED", 1, 0], ["EXIT", 0]],
             "LLAVE_RED"),
            ([["AZAR", 1, 896], ["EXIT", 0]],
             "LLAVE_AZAR"),
            ([["HILO", 0, 16], ["LABEL", 1],
              ["EXIT", 0]], "LLAVE_HILO")):
        r = via.autor(ops)
        exige(not r["valido"]
              and llave not in r["capacidades"]
              and not any(llave in a for a in
                          r["ajustes"]),
              f"autor concedio {llave}: {r}")
    print("VERIFICACION v192 AUTORIA OK "
          "tareas 42/42 compacto 4551 verboso "
          "9108 ratio 0.4997 errores 71/71 "
          "capacidades_minimas 16/16 "
          "X07 UNVERIFIED")
    print(json.dumps({
        "ok": True, "version": 192,
        "tareas": 42, "errores": 71,
        "capacidades_minimas": "16/16",
        "x07": "UNVERIFIED"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
