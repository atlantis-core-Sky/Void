#!/usr/bin/env python3
# void v196 carril conformidad/autoria:
# regresion enfocada de autoria/diagnostico.
# Sin caracteristicas nuevas, sin red, sin
# modelo externo (X07 sigue UNVERIFIED).
# Fija los numeros de la medicion proxy
# local ampliada (64 tareas, 92 errores,
# capacidades minimas 28/28, subconjunto
# v195 exacto 58/87) y anclas nuevas de
# superficie fd por familia: cerrar fd sin
# su llave ancla al nodo del efecto y autor
# no concede la llave, ESPERA en RED6 es
# paquete imposible. La procedencia fd por
# rangos y el rebinding/TTL DNS son de
# corrida y NO se miden aqui; de TTL solo
# entra el limite 2^31-1 como computo.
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
    exige(d["ok"] and d["version"] == 196
          and d["modelo_externo"] == "UNVERIFIED"
          and d["x07"] == "UNVERIFIED",
          "v196 medicion no ok o X07 maquillado")
    exige(len(d["tareas"]) == 64
          and tot["bytes_compacto"] == 6835
          and tot["bytes_verboso"] == 13715
          and tot["bytes_python"] == 3016
          and tot["razon_compacto_verboso"]
          == 0.4984
          and tot["razon_compacto_python"]
          == 2.2662
          and d["primer_intento_autor"]["validas"]
          == 64,
          f"v196 totales no calzan: {tot}")
    exige(res["casos"] == 92
          and res["detectados"] == 92
          and res["causa_encontrada"] == 92
          and res["sugerencia_especifica"] == 92
          and res["nodo_correcto"] == 92
          and res["reparados_tras_diagnostico"]
          == 92,
          f"v196 errores no calzan: {res}")
    sub195 = d["subconjunto_v195"]
    exige(sub195["coincide_v195"] is True
          and sub195["tareas"] == 58
          and sub195["bytes_compacto"] == 6193
          and sub195["bytes_verboso"] == 12453
          and sub195["bytes_python"] == 2559
          and sub195["razon_compacto_verboso"]
          == 0.4973
          and sub195["razon_compacto_python"]
          == 2.4201
          and sub195["errores"]["casos"] == 87,
          "subconjunto v195 historico roto")
    for v in ("v187", "v188", "v189", "v190",
              "v191", "v192", "v193"):
        exige(d["subconjunto_" + v][
            "coincide_" + v] is True,
            f"subconjunto {v} historico roto")
    caps = d["capacidades_minimas"]
    exige(caps["ok"] and caps["ok_casos"] == 28
          and caps["total"] == 28,
          f"capacidades minimas: {caps}")
    # Anclas v196 directas, fuera del corpus:
    # cerrar fd sin llave de su familia.
    for ops, llave in (
            ([["RED", 1, 21], ["EXIT", 0]],
             "LLAVE_RED"),
            ([["EXTERNA", 1, 19], ["EXIT", 0]],
             "LLAVE_EXTERNA"),
            ([["EXTERNA6", 1, 19], ["EXIT", 0]],
             "LLAVE_EXTERNA6"),
            ([["ARCHIVO", 1, 20], ["EXIT", 0]],
             "LLAVE_ARCHIVO_LEER")):
        r = via.autor(ops)
        exige(not r["valido"]
              and r["diagnosticos"][0][
                  "nodo_entrada"] == 0
              and llave not in r["capacidades"]
              and not any(llave in a for a in
                          r["ajustes"]),
              f"autor concedio {llave}: {r}")
    espera6 = via.autor([
        ["LLAVE_RED6"], ["RED6", 1, 7],
        ["EXIT", 0]])
    exige(not espera6["valido"]
          and "paquete imposible" in
          espera6["diagnosticos"][0]["causa"]
          and espera6["diagnosticos"][0][
              "nodo_entrada"] == 1,
          f"ESPERA en RED6 aceptada: {espera6}")
    # Anclas v195 que siguen vivas.
    espacios = via.autor([[" CONST", 1, 1],
                          ["EXIT", 0]])
    exige(not espacios["valido"]
          and "nombre no canonico" in
          espacios["diagnosticos"][0]["causa"]
          and espacios["diagnosticos"][0][
              "nodo_entrada"] == 0,
          f"espacios normalizados: {espacios}")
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
    print("VERIFICACION v196 AUTORIA OK "
          "tareas 64/64 compacto 6835 verboso "
          "13715 ratio 0.4984 compacto_python "
          "2.2662 errores 92/92 "
          "capacidades_minimas 28/28 "
          "subconjunto_v195 58/87 exacto "
          "X07 UNVERIFIED")
    print(json.dumps({
        "ok": True, "version": 196,
        "tareas": 64, "bytes_compacto": 6835,
        "bytes_verboso": 13715,
        "bytes_python": 3016,
        "razon_compacto_verboso": 0.4984,
        "razon_compacto_python": 2.2662,
        "errores": 92,
        "capacidades_minimas": "28/28",
        "subconjunto_v195_exacto": True,
        "x07": "UNVERIFIED"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
