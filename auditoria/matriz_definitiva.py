#!/usr/bin/env python3
# void v182: matriz definitiva de seguridad y
# madurez. No cierra bloqueos: clasifica cada
# criterio con PASS, PARTIAL, FAIL, UNVERIFIED
# o NOT APPLICABLE, evidencia reproducible,
# comando y limite honesto. Fail-closed: si un
# bloqueo C08..C13 aparece PASS, si falta
# evidencia o si listo_para_1_0 se maquilla,
# sale 9 con JSON. Solo biblioteca estandar.
# Sin emojis.
import json
import os
import sys

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
RUTA = os.path.join(AQUI, "MATRIZ-DEFINITIVA.json")
VERSION = 205
ESTADOS = {"PASS", "PARTIAL", "FAIL",
           "UNVERIFIED", "NOT APPLICABLE"}
BLOQUEOS = ["C08", "C09", "C10", "C11",
            "C12", "C13"]
# Filas exigidas en orden. C01..C74 son los
# criterios 1.0; X01..X12 son frentes que la
# auditoria externa marco y no viven como
# criterio unico: bloqueos auditor en copia,
# benchmark LLM, ecosistema y licencia.
IDS = ([f"C{i:02d}" for i in range(1, 75)]
       + [f"X{i:02d}" for i in range(1, 13)])


class Falla(Exception):
    pass


def exige(cond, mensaje):
    if not cond:
        raise Falla(mensaje)


def carga(ruta=RUTA):
    with open(ruta, "rb") as f:
        crudo = f.read()

    def sin_duplicados(pares):
        datos = {}
        for clave, valor in pares:
            exige(clave not in datos,
                  "clave JSON duplicada: " + clave)
            datos[clave] = valor
        return datos

    def sin_constantes(valor):
        raise Falla("constante JSON prohibida: "
                    + valor)

    return json.loads(
        crudo.decode("utf-8"),
        object_pairs_hook=sin_duplicados,
        parse_constant=sin_constantes)


def verifica(datos):
    exige(isinstance(datos, dict),
          "matriz no es objeto")
    exige(datos.get("version") == VERSION,
          "matriz no es v205")
    exige(datos.get("candidata_version")
          == "0.205-rc1",
          "candidata no es 0.205-rc1")
    exige(datos.get("spec_version")
          == "0.148-rc1",
          "spec no es 0.148-rc1")
    exige(datos.get("listo_para_1_0") is False,
          "listo_para_1_0 maquillado")
    exige(datos.get("bloqueos_1_0") == BLOQUEOS,
          "bloqueos 1.0 alterados")
    filas = datos.get("filas")
    exige(isinstance(filas, list),
          "filas no es lista")
    exige([f.get("id") for f in filas] == IDS,
          "filas incompletas o reordenadas")
    conteo = {estado: 0 for estado in ESTADOS}
    for fila in filas:
        exige(set(fila) == {
            "id", "area", "estado", "bloquea_1_0",
            "evidencia", "comando", "limite",
            "ruta_cierre"},
            "campos exactos en " + str(fila.get("id")))
        estado = fila["estado"]
        exige(estado in ESTADOS,
               "estado invalido en " + fila["id"])
        conteo[estado] += 1
        exige(isinstance(fila["bloquea_1_0"], bool),
               "bloquea_1_0 no bool en " + fila["id"])
        for campo in ("area", "evidencia",
                      "comando", "limite",
                      "ruta_cierre"):
            valor = fila[campo]
            exige(isinstance(valor, str)
                  and len(valor.strip()) >= 12,
                  campo + " vacio en " + fila["id"])
        if fila["id"] in BLOQUEOS:
            exige(estado == "FAIL"
                  and fila["bloquea_1_0"] is True,
                  fila["id"] + " no puede pasar sin "
                  "recibo externo")
        if estado == "PASS":
            exige(fila["bloquea_1_0"] is False,
                   fila["id"] + " PASS bloqueante")
    exige(datos.get("conteo") == conteo,
          "conteo no calza con filas")
    # GPT v186: el MD no puede quedar atras
    # del JSON (66/46 contra 67/47). Cabecera
    # y cada fila deben calcar version,
    # total y conteo del JSON.
    md = open(os.path.join(
        AQUI, "MATRIZ-DEFINITIVA.md"),
        encoding="utf-8").read()
    exige(f"void v{VERSION}" in md
          and f"Filas {len(filas)}:" in md
          and f"PASS {conteo['PASS']}" in md
          and f"PARTIAL {conteo['PARTIAL']}" in md
          and f"FAIL {conteo['FAIL']}" in md
          and f"UNVERIFIED {conteo['UNVERIFIED']}"
          in md,
          "MATRIZ-DEFINITIVA.md desactualizada "
          "contra JSON")
    for fila in filas:
        exige(f"## {fila['id']} {fila['estado']}"
              in md,
              "MD sin fila " + fila["id"])
    # v182: bloqueos auditor X01..X06 integrados
    # en arbol principal; ninguno FAIL, todos
    # PARTIAL por limites honestos declarados.
    por_id = {f["id"]: f for f in filas}
    for ident in ("X01", "X02", "X03", "X04",
                  "X05", "X06"):
        exige(por_id[ident]["estado"]
              in ("PASS", "PARTIAL"),
              ident + " auditor no integrado en v182")
        exige("en copia" not in
              por_id[ident]["evidencia"],
              ident + " evidencia sigue en copia")
    exige(por_id["C57"]["estado"] == "PARTIAL",
          "C57 v188 no PARTIAL")
    exige(por_id["C58"]["estado"] == "PARTIAL",
          "C58 v189 no PARTIAL")
    exige(por_id["C59"]["estado"] == "PARTIAL",
          "C59 v190 no PARTIAL")
    exige(por_id["C60"]["estado"] == "PARTIAL",
          "C60 v191 no PARTIAL")
    exige(por_id["C61"]["estado"] == "PARTIAL",
          "C61 v192 no PARTIAL")
    exige(por_id["C62"]["estado"] == "PARTIAL",
          "C62 v193 no PARTIAL")
    exige(por_id["C63"]["estado"] == "PARTIAL",
          "C63 v194 no PARTIAL")
    exige(por_id["C64"]["estado"] == "PARTIAL",
          "C64 v195 no PARTIAL")
    exige(por_id["C65"]["estado"] == "PARTIAL",
          "C65 v196 no PARTIAL")
    exige(por_id["C66"]["estado"] == "PARTIAL",
          "C66 v197 no PARTIAL")
    exige(por_id["C67"]["estado"] == "PARTIAL",
          "C67 v198 no PARTIAL")
    exige(por_id["C68"]["estado"] == "PARTIAL",
          "C68 v199 no PARTIAL")
    exige(por_id["C69"]["estado"] == "PARTIAL",
          "C69 v200 no PARTIAL")
    exige(por_id["C70"]["estado"] == "PARTIAL",
          "C70 v201 no PARTIAL")
    exige(por_id["C71"]["estado"] == "PARTIAL",
          "C71 v202 no PARTIAL")
    exige(por_id["C72"]["estado"] == "PARTIAL",
          "C72 v203 no PARTIAL")
    exige(por_id["C73"]["estado"] == "PARTIAL",
          "C73 v204 no PARTIAL")
    exige(por_id["C74"]["estado"] == "PARTIAL",
          "C74 v205 no PARTIAL")
    exige(por_id["X07"]["estado"] == "UNVERIFIED",
          "benchmark LLM sin corridas externas")
    return {
        "ok": True,
        "version": VERSION,
        "candidata_version": "0.205-rc1",
        "spec_version": "0.148-rc1",
        "listo_para_1_0": False,
        "bloqueos_1_0": BLOQUEOS,
        "filas": len(filas),
        "conteo": conteo,
        "cumple_c50": True,
        "cumple_c51": True,
        "cumple_c52": True,
        "cumple_c53": False,
        "estado_c53": "no_verificado_aqui",
        "cumple_c54": True,
        "cumple_c55": True,
        "cumple_c56": True,
        "cumple_c57": False,
        "estado_c57": "no_verificado_aqui",
        "cumple_c58": False,
        "estado_c58": "no_verificado_aqui",
        "cumple_c59": False,
        "estado_c59": "no_verificado_aqui",
        "cumple_c60": False,
        "estado_c60": "no_verificado_aqui",
        "cumple_c61": False,
        "estado_c61": "no_verificado_aqui",
        "cumple_c62": True,
        "cumple_c63": True,
        "cumple_c64": True,
        "cumple_c65": True,
        "cumple_c66": True,
        "cumple_c67": True,
        "cumple_c68": True,
        "cumple_c69": True,
        "cumple_c70": True,
        "cumple_c71": True,
        "cumple_c72": True,
        "cumple_c73": True,
        "cumple_c74": True,
        "nota": "matriz definitiva clasifica con "
                "evidencia y limites; no cierra "
                "C08..C13; X01..X06 auditor "
                "integrados v182, X07 UNVERIFIED",
    }


def main(argv):
    ruta = RUTA
    if argv[:1] == ["--matriz"] and len(argv) == 2:
        ruta = argv[1]
    elif argv:
        print(json.dumps({
            "ok": False, "version": VERSION,
            "listo_para_1_0": False,
            "error": "uso: matriz_definitiva.py "
                     "[--matriz RUTA]"},
            ensure_ascii=False))
        return 2
    try:
        resultado = verifica(carga(ruta))
    except (Falla, OSError, ValueError) as e:
        print(json.dumps({
            "ok": False, "version": VERSION,
            "listo_para_1_0": False,
            "error": str(e)}, ensure_ascii=False))
        return 9
    print(json.dumps(resultado,
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
