#!/usr/bin/env python3
# void v204: errata fd rangos/procedencia
# src/voidc.py: hash regenerado
# (conformidad, sin ops nuevas);
# ops/signos 0.148-rc1 intactos.
# void v203: errata renombre FD-043-POLL
# comentario src/voidc.py lote0: hash
# regenerado (doc, sin ops nuevas);
# ops/signos 0.148-rc1 intactos.
# void v199: errata avisos def-use ia
# hub RET: hash ia/void_ia.py regenerado
# (herramienta, sin ops nuevas); ops/
# signos 0.148-rc1 intactos.
# void v197: errata poll TOCTOU copia
# pollfd en plantilla x86/ARM: hash
# src/voidc.py regenerado (conformidad,
# sin ops nuevas); ops/signos 0.148-rc1
# intactos. Puerta clave fuente unica
# eco/puerta.py no es archivo de spec.
# void v196: errata procedencia fd/DNS:
# hashes src/voidc.py e ia/void_ia.py
# regenerados tras rangos fd en plantilla
# y levantada una-sola-familia
# (conformidad, sin ops nuevas); ops/
# signos 0.148-rc1 intactos.
# void v192: errata ARCHIVO inode y autor
# nombre canonico: hashes src/voidc.py e
# ia/void_ia.py regenerados tras hardlink
# -18 y nombre exacto (conformidad/
# herramienta, sin ops nuevas); ops/
# signos 0.148-rc1 intactos.
# Base v191: errata pack externa canonico
# y diagnostico/autor: hashes src/voidc.py
# e ia/void_ia.py regenerados tras pack
# sin solape de campos y anclas
# externa6/falta-huella (herramienta y
# conformidad, sin ops nuevas); ops/
# signos 0.148-rc1 intactos.
# Base v190: errata diagnostico ajenos:
# hash ia/void_ia.py regenerado tras
# anclar nodos ajenos a nodo_entrada
# (herramienta, sin semantica); ops/
# signos 0.148-rc1 intactos.
# Base v189: errata puerto RED clavado:
# hash src/voidc.py regenerado tras chequeo
# runtime 0..65535 en ESCUCHA/CONECTA/
# ESCUCHA6 con invalido -22 sin socket/
# bind/connect (conformidad, sin ops
# nuevas); ops/signos 0.148-rc1 intactos.
# Base v188: errata arena acumulada + autoria/
# frente: hashes ia/void_ia.py y src/voidc.py
# regenerados tras ALLOC acumulado align8
# ARENA_TOTAL=66846720 y diagnostico/autor
# (herramienta+conformidad, sin ops nuevas);
# ops/signos 0.148-rc1 intactos.
# Base v187: errata ALLOC/caida + autor minima: hash
# ia/void_ia.py regenerado tras autor
# capacidades minimas (herramienta, sin
# semantica);
# src/voidc.py regenerado tras chequeo
# ALLOC 1..66846720 y caida 255 (conformidad,
# sin ops nuevas); ops/signos 0.148-rc1 intactos.
# Base v186: errata autoria: hash
# ia/void_ia.py regenerado tras autor
# compacto/sugerencia (herramienta, sin
# semantica); base v185 diagnostico;
# ops, signos y reglas 0.148-rc1 intactos.
# Base v183: errata bloqueos auditor: hash
# src/voidc.py regenerado tras regla B
# v204 errata: loopback exacto .1/.2 intercept
# FD-033, hashes regenerados, ops intactos.
# cadena CMP y limite nodos 99999; ops,
# signos y reglas 0.148-rc1 intactos.
# Base v179: reproducibilidad limpia C47.
# Base v177: errata fuzz adversarial:
# hashes de ia/void_ia.py y src/voidc.py
# regenerados tras alinear el espejo al
# compilador y cerrar crash por numero
# gigante; ops, signos, reglas y semantica
# 0.148-rc1 intactos, sin descongelar.
# Base v148: candidata estable, spec
# congelada.
# Congela la identidad de la spec: tabla de ops
# 1..83 con su signo, FORMA 1/2/3, codificacion
# VOID2, huella FNV-1a 32, canonico total y
# semantica de llaves/prohibiciones, con hashes
# de los archivos de spec. Verifica fail-closed
# contra src/voidc.py y la especificacion: si una
# op se renumera, un signo cambia o un archivo de
# spec se toca sin descongelar a proposito en una
# version nueva, sale 9. Candidata estable no es
# 1.0: la lista de bloqueos de este
# congelado es la foto historica de v148
# (C07..C13 abiertos entonces); cerrar un
# bloqueo despues no toca la spec, la
# matriz vigente vive en la candidata.
# Sin emojis.
import hashlib, json, os, sys

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
CONGELADA = os.path.join(AQUI, "SPEC-CONGELADA.json")
VERSION = 148
SPEC_VERSION = "0.148-rc1"
ARCHIVOS_SPEC = (
    "ia/ESPECIFICACION.md",
    "ESPECIFICACION-DEEPSEEK.md",
    "ia/void_ia.py",
    "src/voidc.py",
)

CONGELADO = {
    "ops": "numeros y signos 1..83 exactos; "
           "ninguna op se renumera ni se reusa",
    "formas": "FORMA=1 caza, FORMA=2 revoca, "
              "FORMA=3 computo general; conjuntos "
              "declarativos cerrados de 1/2",
    "void2": "magia A7 02, varint canonico "
             "base128 little-endian max 10 bytes, "
             "u64 sin envoltura",
    "huella": "FNV-1a 32 sobre la codificacion "
              "sin el nodo huella, nodo final "
              "op 13 con b=0",
    "canonico": "ningun campo ignorado lleva "
                "valor; texto una linea, omision "
                "exacta, decimal sin cero inicial",
    "llaves": "efecto sin su llave no compila; "
              "prohibicion SIN_DISCO/SIN_RED_ENVIAR/"
              "SIN_AZAR veta aunque haya llave; "
              "destino EXTERNA/6 clavado en la "
              "llave, nunca en registros",
    "rechazo": "exit 9 sin tocar el archivo de "
               "salida en conversion y compilacion",
    "registros": "r0..r7 u64 que nacen en 0, "
                 "aritmetica mod 2^64",
}
PERMITIDO = (
    "ops nuevas desde 84 sin tocar 1..83",
    "programas y modulos nuevos del catalogo",
    "sub-ops nuevas solo donde antes rechazaba, "
    "declaradas como cambio menor de spec",
    "herramientas y docs que no cambien la "
    "semantica congelada",
)
RUPTURA = (
    "renumerar o reusar una op o un signo",
    "cambiar FORMA, VOID2, huella o canonico",
    "cambiar la semantica de una llave o "
    "prohibicion congelada",
    "aceptar lo que la spec congelada rechaza "
    "fuera de sub-op nueva declarada",
)


class Falla(Exception):
    pass


def exige(cond, msg):
    if not cond:
        raise Falla(msg)


def sha256_de(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(65536), b""):
            h.update(bloque)
    return h.hexdigest()


def tabla_actual():
    sys.path.insert(0, os.path.join(RAIZ, "src"))
    import voidc
    ops = sorted(voidc.OPS.items(), key=lambda kv: kv[1])
    exige([n for _nombre, n in ops]
          == list(range(1, len(ops) + 1)),
          "ops no son 1..N sin huecos")
    tabla = []
    for nombre, numero in ops:
        signo = voidc.SIGNOS[numero]
        exige(voidc.SIGNO_OP[signo] == numero,
              f"signo no calza op {numero}")
        tabla.append({"op": numero, "nombre": nombre,
                      "signo": signo})
    return tabla


def construye():
    archivos = []
    for rel in ARCHIVOS_SPEC:
        ruta = os.path.join(RAIZ, rel)
        exige(os.path.isfile(ruta), f"falta {rel}")
        archivos.append({
            "ruta": rel,
            "bytes": os.path.getsize(ruta),
            "sha256": sha256_de(ruta)})
    return {
        "spec_version": SPEC_VERSION,
        "version_void": VERSION,
        "candidata_estable": True,
        "es_1_0": False,
        "bloqueos_1_0": ["C07", "C08", "C09", "C10",
                         "C11", "C12", "C13"],
        "congelado": CONGELADO,
        "cambio_permitido": list(PERMITIDO),
        "ruptura_exige_spec_mayor": list(RUPTURA),
        "ops": tabla_actual(),
        "archivos_spec": archivos,
        "nota": "descongelar exige version nueva de "
                "spec con recibo y migracion; tocar "
                "un archivo de spec sin regenerar "
                "este congelado sale 9 a proposito",
    }


def escribe():
    datos = construye()
    with open(CONGELADA, "w", encoding="utf-8") as f:
        json.dump(datos, f, ensure_ascii=False,
                  indent=2)
        f.write("\n")
    return datos


def verifica():
    exige(os.path.isfile(CONGELADA),
          "falta estable/SPEC-CONGELADA.json")
    with open(CONGELADA, encoding="utf-8") as f:
        datos = json.load(f)
    exige(datos.get("spec_version") == SPEC_VERSION,
          "spec_version no es " + SPEC_VERSION)
    exige(datos.get("version_void") == VERSION,
          "version_void no es 148")
    exige(datos.get("candidata_estable") is True
          and datos.get("es_1_0") is False,
          "candidata estable maquillada como 1.0")
    exige(datos.get("bloqueos_1_0")
          == ["C07", "C08", "C09", "C10",
              "C11", "C12", "C13"],
          "bloqueos 1.0 maquillados")
    exige(datos.get("congelado") == CONGELADO,
          "reglas congeladas alteradas")
    exige(datos.get("cambio_permitido")
          == list(PERMITIDO),
          "cambio permitido alterado")
    exige(datos.get("ruptura_exige_spec_mayor")
          == list(RUPTURA),
          "ruptura alterada")
    # La tabla congelada contra el compilador real:
    # renumerar una op o cambiar un signo sale 9.
    actual = tabla_actual()
    exige(datos.get("ops") == actual,
          "tabla de ops no calza con src/voidc.py: "
          "spec descongelada sin version nueva")
    exige(len(actual) == 83, "ops no son 83")
    # La especificacion escrita nombra cada op con
    # su numero: doc y compilador no divergen.
    spec = open(os.path.join(
        RAIZ, "ia", "ESPECIFICACION.md"),
        encoding="utf-8").read()
    for entrada in actual:
        exige(f"{entrada['op']} {entrada['signo']} "
              f"{entrada['nombre']}" in spec,
              "spec sin op " + entrada["nombre"])
    archivos = datos.get("archivos_spec")
    exige(isinstance(archivos, list)
          and [a.get("ruta") for a in archivos]
          == list(ARCHIVOS_SPEC),
          "archivos de spec no calzan")
    for entrada in archivos:
        ruta = os.path.join(RAIZ, entrada["ruta"])
        exige(os.path.isfile(ruta),
              "falta " + entrada["ruta"])
        exige(os.path.getsize(ruta)
              == entrada["bytes"],
              "tamano spec no calza " + entrada["ruta"]
              + ": descongelar exige version nueva")
        exige(sha256_de(ruta) == entrada["sha256"],
              "hash spec no calza " + entrada["ruta"]
              + ": descongelar exige version nueva")
    return {
        "ok": True,
        "version": VERSION,
        "spec_version": SPEC_VERSION,
        "candidata_estable": True,
        "es_1_0": False,
        "bloqueos_1_0": datos["bloqueos_1_0"],
        "ops_congeladas": len(actual),
        "archivos_spec": len(archivos),
        "congelada_sha256": sha256_de(CONGELADA),
    }


def main(argv):
    if argv == ["--escribe"]:
        datos = escribe()
        print(json.dumps(
            {"ok": True, "escrito":
             "estable/SPEC-CONGELADA.json",
             "spec_version": datos["spec_version"],
             "ops": len(datos["ops"])},
            ensure_ascii=False))
        return 0
    if argv:
        print(json.dumps(
            {"ok": False,
             "error": "uso: congela.py [--escribe]"},
            ensure_ascii=False))
        return 2
    try:
        datos = verifica()
    except (Falla, OSError, ValueError, KeyError) as e:
        print(json.dumps({"ok": False, "error": str(e)},
                         ensure_ascii=False))
        return 9
    print(json.dumps(datos, ensure_ascii=False,
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
