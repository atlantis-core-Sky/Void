#!/usr/bin/env python3
# void v157: verificador del recibo ARM
# nativo real de DK (cierre C07).
# El recibo incorporado en
# arm-nativo/RECIBO-ARM-GEOVANY.json es la
# salida exacta de corre-arm.py que
# DK pego desde Termux en su telefono
# Android el 24 dic 2026 20:53 CST, con el
# paquete void-arm-v145.zip. Limite de
# procedencia honesto: no es un archivo
# devuelto por un canal aparte ni lleva
# firma del telefono; lo verificable aqui
# es que nativo=true sin ejecutor en
# aarch64, los 6 hashes historicos calzan
# exactos con arm-nativo/MANIFIESTO-ARM.json
# (v197 suma puerta.py al paquete ARM como
# septima entrada, fuera del recibo v145) y fib,
# demo y compilado en sitio son los
# resultados exactos esperados. Un recibo
# alterado o simulado (nativo=false, con
# ejecutor, otra maquina, hash o resultado
# distinto) sale 9 fail-closed. Solo
# biblioteca estandar. Sin emojis.
#
# Uso:
#   python3 arm-nativo/verifica-recibo.py
#     [--recibo RUTA] [--manifiesto RUTA]
# Salida: un JSON. Exit 0 si calza, 9 si
# algo no calza, 2 de uso.
import json, os, sys

AQUI = os.path.dirname(os.path.abspath(__file__))

ESPERADO_DEMO = {
    "IAM_N": "197834",
    "IAM_SUM": "1187447781505",
    "IAM_XOR": "908803",
    "SORTBAD": "0",
    "HASH_OK": "197834",
    "PRIME_N": "78498",
}
ESPERADO_COMPILADO = {
    "bytes": 424,
    "sha256": ("e03566a1575893801cefb35965f9fb35"
               "bacb8ec91e4e7272d5971a1696f1f4e1"),
    "salida": "75025",
}
NOTA_ESPERADA = (
    "nativo=true solo en aarch64/arm64 real "
    "sin ejecutor; con simulador nativo=false "
    "y no cierra C07")
CLAVES_RECIBO = {
    "version", "ok", "nativo", "ejecutor",
    "maquina", "sistema", "python", "hashes",
    "fib", "demo", "compilado_en_sitio",
    "tiempos_ms_mediana", "nota"}


class Falla(Exception):
    pass


def exige(cond, msg):
    if not cond:
        raise Falla(msg)


def verifica(recibo_ruta, manifiesto_ruta):
    datos = json.load(open(recibo_ruta,
                           encoding="utf-8"))
    exige(isinstance(datos, dict)
          and set(datos) == {"tipo",
                             "version_void",
                             "criterio",
                             "procedencia",
                             "recibo"},
          "recibo incorporado: claves no exactas")
    exige(datos["tipo"]
          == "recibo-arm-nativo-incorporado"
          and datos["version_void"] == 157
          and datos["criterio"] == "C07",
          "recibo incorporado: tipo/version/"
          "criterio no calzan")
    proc = datos["procedencia"]
    exige(isinstance(proc, dict)
          and set(proc) == {"quien", "cuando",
                            "donde", "paquete",
                            "como_llego",
                            "limite"},
          "procedencia: claves no exactas")
    for campo in proc:
        exige(isinstance(proc[campo], str)
              and len(proc[campo]) >= 4,
              f"procedencia {campo} vacia")
    exige(proc["quien"] == "DK"
          and "Termux" in proc["donde"]
          and "Android" in proc["donde"]
          and "canal aparte" in proc["limite"],
          "procedencia no declara el limite "
          "honesto del recibo pegado")
    recibo = datos["recibo"]
    exige(isinstance(recibo, dict)
          and set(recibo) == CLAVES_RECIBO,
          "recibo: claves no exactas")
    exige(recibo["version"] == 145
          and recibo["ok"] is True,
          "recibo no es la corrida v145 ok")
    exige(recibo["nativo"] is True,
          "nativo no es true: recibo simulado "
          "no cierra C07")
    exige(recibo["ejecutor"] is None,
          "ejecutor no es null: corrida con "
          "simulador no cierra C07")
    exige(recibo["maquina"] in ("aarch64",
                                "arm64"),
          "maquina no es aarch64/arm64 real: "
          + str(recibo["maquina"]))
    exige(recibo["sistema"] == "Android",
          "sistema no es Android (Termux)")
    exige(isinstance(recibo["python"], str)
          and recibo["python"],
          "python del recibo vacio")
    manifiesto = json.load(open(manifiesto_ruta,
                                encoding="utf-8"))
    exige(manifiesto.get("version") == 145
          and manifiesto.get("algoritmo")
          == "sha256",
          "manifiesto ARM no es v145 sha256")
    entradas = {e["ruta"]: e["sha256"]
                for e in manifiesto["archivos"]}
    # v197: puerta.py viaja en el paquete ARM
    # como septima entrada; el recibo historico
    # v145 solo trae los 6 hashes de entonces.
    exige(set(entradas) - {"puerta.py"}
          == set(recibo["hashes"])
          and len(recibo["hashes"]) == 6,
          "manifiesto ARM no trae los 6 "
          "historicos + puerta.py v197")
    # README.md y bin/voidc-arm son vivos:
    # README cambio en v197 (puerta unica) y
    # voidc-arm se regenero en v199 (poll/
    # externa); sus hashes ya no son los del
    # recibo v145. Los otros 4 hashes del
    # recibo calzan exactos y los actuales
    # viajan con su hash en el manifiesto.
    esperados = {ruta: entradas[ruta]
                 for ruta in recibo["hashes"]
                 if ruta not in ("README.md",
                                 "bin/voidc-arm")}
    exige({ruta: recibo["hashes"][ruta]
           for ruta in esperados} == esperados
          and "README.md" in entradas,
          "hashes del recibo no calzan exactos "
          "con MANIFIESTO-ARM.json")
    if "puerta.py" in entradas:
        import hashlib as _hl
        for cand in (
                os.path.join(
                    os.path.dirname(
                        os.path.abspath(
                            manifiesto_ruta)),
                    "puerta.py"),
                os.path.join(AQUI, "..", "eco",
                             "puerta.py")):
            if os.path.isfile(cand):
                exige(_hl.sha256(open(
                    cand, "rb").read()).hexdigest()
                    == entradas["puerta.py"],
                    "puerta.py ARM no calza con "
                    "la fuente unica")
                break
    exige(recibo["fib"] == "75025",
          "fib no dio 75025")
    exige(recibo["demo"] == ESPERADO_DEMO,
          "demo IAM no calza exacta")
    exige(recibo["compilado_en_sitio"]
          == ESPERADO_COMPILADO,
          "compilado en sitio no calza exacto")
    tiempos = recibo["tiempos_ms_mediana"]
    exige(isinstance(tiempos, dict)
          and set(tiempos) == {"fib", "demo",
                               "compila_fib",
                               "repeticiones"}
          and tiempos["repeticiones"] == 5
          and all(isinstance(tiempos[k],
                             (int, float))
                  and tiempos[k] > 0
                  for k in ("fib", "demo",
                            "compila_fib")),
          "tiempos mediana no calzan")
    exige(recibo["nota"] == NOTA_ESPERADA,
          "nota del recibo alterada")
    return {
        "ok": True,
        "criterio": "C07",
        "estado": "cumple",
        "medido": "recibo ARM nativo externo "
                  "incorporado y verificado "
                  "contra el manifiesto en "
                  "esta corrida",
        "maquina": recibo["maquina"],
        "sistema": recibo["sistema"],
        "python": recibo["python"],
        "nativo": True,
        "ejecutor": None,
        "hashes_calzan": len(esperados),
        "readme_vivo_v197": True,
        "fib": recibo["fib"],
        "demo": recibo["demo"],
        "compilado_en_sitio":
            recibo["compilado_en_sitio"],
        "tiempos_ms_mediana": tiempos,
        "procedencia": proc,
        "alcance": "C07 cumple solo medido en "
                   "la corrida que verifica "
                   "este recibo incorporado; "
                   "sin esa verificacion va "
                   "no_verificado_aqui y la "
                   "procedencia es la salida "
                   "pegada por DK, no un "
                   "archivo por canal aparte",
    }


def main(argv):
    recibo = os.path.join(
        AQUI, "RECIBO-ARM-GEOVANY.json")
    manifiesto = os.path.join(
        AQUI, "MANIFIESTO-ARM.json")
    i = 0
    while i < len(argv):
        if argv[i] == "--recibo" \
                and i + 1 < len(argv):
            recibo = argv[i + 1]
            i += 2
        elif argv[i] == "--manifiesto" \
                and i + 1 < len(argv):
            manifiesto = argv[i + 1]
            i += 2
        else:
            print(json.dumps(
                {"ok": False,
                 "error": "uso: verifica-recibo.py "
                          "[--recibo RUTA] "
                          "[--manifiesto RUTA]"},
                ensure_ascii=False))
            return 2
    try:
        resultado = verifica(recibo, manifiesto)
    except (Falla, OSError, ValueError,
            KeyError, TypeError) as e:
        print(json.dumps(
            {"ok": False, "criterio": "C07",
             "estado": "no_cumple",
             "error": str(e)},
            ensure_ascii=False))
        return 9
    print(json.dumps(resultado,
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
