#!/usr/bin/env python3
# void v179: matriz con reproducibilidad
# limpia C47 medida.
# Base v177: matriz con fuzz
# adversarial C46 medido.
# void v176: matriz de bloqueos 1.0
# con endurecimiento flake ECDSA 2002
# (C45 cumple solo medido en
# ecdsa_der_flake).
# Base v175: matriz de bloqueos 1.0
# actualizada con endurecimiento cripto
# tiempo constante (C44 cumple solo
# medido; ningun bloqueo C08..C13 se
# cierra).
# Base v174: matriz de bloqueos 1.0
# actualizada con endurecimiento
# anti-replay persistente (C43 cumple solo
# medido; ningun bloqueo C08..C13 se
# cierra).
# Base v173: matriz de bloqueos 1.0
# actualizada con endurecimiento
# bypass compuerta IA (C42 cumple solo
# medido en el despliegue endurecido;
# ningun bloqueo C08..C13 se cierra).
# Base v172: matriz de bloqueos 1.0
# actualizada con handshake general
# + cadena/vigencia/CRL/OCSP
# combinados en signos (C41 cumple
# solo medido; C13 sigue no_cumple
# sin cadena EC/Ed con OCSP, cadena
# variable ni responder publico).
# Base v171: matriz de bloqueos 1.0
# actualizada con 0-RTT TLS 1.3 y
# anti-replay fail-closed en signos
# (C40 cumple solo medido; C13 sigue
# no_cumple sin cadena variable ni
# responder publico).
# Base v170: matriz de bloqueos 1.0
# actualizada con reanudacion TLS
# 1.3 y NewSessionTicket propio en
# signos (C39 cumple solo medido;
# C13 sigue no_cumple sin 0-RTT ni
# responder publico).
# Base v169: matriz de bloqueos 1.0
# actualizada con PSK externo +
# KeyUpdate TLS en signos (C38
# cumple solo medido; C13 sigue
# no_cumple sin reanudacion/NST
# propio, 0-RTT ni responder
# publico).
# Base v168: matriz de bloqueos 1.0
# actualizada con firma OCSP
# validada dentro del proceso
# signos (C37 cumple solo medido;
# C13 sigue no_cumple sin
# PSK/KeyUpdate ni responder
# publico).
# Base v167: matriz con
# HelloRetryRequest TLS en signos
# (C36 cumple solo medido).
# Base v166: matriz con Ed25519 TLS
# en signos (C35 cumple solo medido).
# Base v165: matriz de bloqueos 1.0
# actualizada con secp384r1 TLS en
# signos (C34 cumple solo medido; C13
# sigue no_cumple sin Ed25519/HRR
# emitido/PSK ni responder publico).
# Base v164: matriz de bloqueos 1.0
# actualizada con AES-256-GCM/SHA-384
# TLS en signos (C33 cumple solo
# medido; C13 sigue no_cumple sin
# secp384r1/HRR/PSK ni responder
# publico).
# Base v163: matriz de bloqueos 1.0
# actualizada con AES-GCM TLS en
# signos (C32 cumple solo medido; C13
# sigue no_cumple sin AES-256-GCM/
# secp384r1/HRR/PSK ni responder
# publico).
# Base v162: matriz de bloqueos 1.0
# actualizada con handshake TLS
# general en signos (C31 cumple solo
# medido; C13 sigue no_cumple sin
# AES-GCM/secp384r1/HRR/PSK ni
# responder publico).
# Base v161: matriz de bloqueos 1.0
# actualizada y verificable. La candidata
# 0.174-rc1 sobre la spec congelada
# 0.148-rc1 trae la matriz C08..C13 con la
# evidencia acumulada v151..v174 (OCSP
# local, stapling, stapling en signos,
# OCSP por red, CRL por red, revocacion
# en el ciclo, status_request_v2,
# descarga CRL dentro de signos,
# negociacion TLS 1.3 general y OCSP por
# red dentro de signos) y cada
# bloqueo sigue no_cumple con ruta de
# cierre y comando concreto. Este
# verificador es fail-closed: maquillar
# listo_para_1_0, cerrar un bloqueo,
# vaciar o reordenar la matriz, borrar
# evidencia acumulada, ruta o comando
# sale 9 con JSON siempre. No cierra
# ningun bloqueo ni declara 1.0: solo
# exige que la matriz diga la verdad
# medida. C29 cumple solo medido en la
# insignia matriz_bloqueos de valida.
# Solo biblioteca estandar. Sin emojis.
import json, os, sys, time

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
VERSION = 205
CANDIDATA_VERSION = "0.205-rc1"
SPEC_VERSION = "0.148-rc1"
BLOQUEOS = ["C08", "C09", "C10", "C11",
            "C12", "C13"]
CUENTA = {"programas_signos": 168,
          "bytes_programas_signos": 27244888,
          "fragmentos_signos": 30,
          "bytes_fragmentos_signos": 52386,
          "bytes_signos_total": 27297274,
          "punto_fijo_x86_bytes": 248228,
          "punto_fijo_arm_simulador_bytes": 135824,
          "ops_congeladas": 83}
CRITERIOS = {
    "C08": "proveedor IAM real "
           "Keycloak/Entra/Okta",
    "C09": "ancla monotona otra "
           "maquina/TPM/HSM",
    "C10": "claves de produccion raiz "
           "offline/HSM",
    "C11": "auditoria externa independiente",
    "C12": "kernel GPU real ejecutado",
    "C13": "TLS de produccion cadena/SNI/ALPN",
}
# Evidencia acumulada exigida por bloqueo:
# borrar un avance medido de la matriz
# sale 9, igual que inventar un cierre.
TOKENS_EVIDENCIA = {
    "C08": ("JWT ES256", "SCIM 2.0",
            "iam-real/scim.py",
            "referencia local",
            "sin tenant"),
    "C09": ("testigo-ancla", "reserva atomica",
            "misma maquina", "TPM/HSM"),
    "C10": ("VOID-ROOT1",
            "raiz-offline/ceremonia.py",
            "Shamir 3-de-5",
            "sin generarse offline"),
    "C11": ("paquete auditor",
            "auditoria-externa/",
            "SBOM", "no auditoria de un tercero"),
    "C12": ("gpu-real/", "SPIR-V/PTX",
            "corre-gpu.py", "CPU/software",
            "ningun kernel corrio en "
            "hardware real"),
    "C13": ("v151 OCSP local", "tls/ocsp.py",
            "v152 stapling", "tls/stapling.py",
            "id-kp-OCSPSigning",
            "v153 stapling en handshake real "
            "en signos",
            "v154 OCSP por red",
            "tls/ocsp_red.py",
            "v155 CRL por red",
            "tls/crl_red.py",
            "v156 revocacion en ciclo",
            "tls/revocacion.py",
            "v157 status_request_v2",
            "tls/status_v2.py",
            "v158 descarga CRL dentro proceso "
            "signos",
            "eco/descarga-revocacion",
            "v159 negociacion TLS 1.3 general",
            "tls/general.py",
            "v161 OCSP por red dentro proceso "
            "signos",
            "eco/ocsp-red-signos",
            "v162 handshake TLS general en "
            "signos",
            "eco/tls-cliente-general",
            "eco/tls-servidor-general",
            "v163 AES-GCM TLS en signos",
            "eco/tls-cliente-aesgcm",
            "eco/tls-servidor-aesgcm",
            "v164 AES-256-GCM/SHA-384 TLS en "
            "signos",
            "eco/tls-cliente-aes256",
            "eco/tls-servidor-aes256",
            "v165 secp384r1 TLS en signos",
            "eco/tls-cliente-secp384",
            "eco/tls-servidor-secp384",
            "v166 Ed25519 TLS en signos",
            "eco/tls-cliente-ed25519",
            "eco/tls-servidor-ed25519",
            "v167 HelloRetryRequest TLS en "
            "signos",
            "eco/tls-cliente-hrr",
            "eco/tls-servidor-hrr",
            "cookie",
            "message_hash",
            "v168 firma OCSP dentro proceso "
            "signos",
            "eco/ocsp-valida-signos",
            "2024",
            "v169 PSK externo + KeyUpdate TLS en "
            "signos",
            "eco/tls-cliente-psk",
            "eco/tls-servidor-psk",
            "void-psk-169",
            "psk_dhe_ke",
            "2025",
            "v170 reanudacion/NST propio TLS en "
            "signos",
            "eco/tls-cliente-reanuda",
            "eco/tls-servidor-reanuda",
            "res binder",
            "2026",
            "v171 0-RTT TLS en signos",
            "eco/tls-cliente-cero",
            "eco/tls-servidor-cero",
            "tls-early-replay.bin",
            "2027",
            "v172 handshake general + cadena/"
            "vigencia/CRL/OCSP en signos",
            "eco/tls-cliente-completa",
            "eco/tls-servidor-completa",
            "2028",
            "v175 cripto tiempo constante",
            "cripto_tiempo_constante",
            "v176 flake ECDSA",
            "ecdsa_der_flake",
            "v177 fuzz adversarial",
            "fuzz_adversarial",
            "v179 reproducibilidad limpia",
            "reproducibilidad_limpia",
            "responder/repositorio publico"),
}
TOKENS_RUTA = {
    "C08": ("tenant", "credenciales del "
            "operador", "recibo verificable"),
    "C09": ("otra maquina", "TPM/HSM",
            "reserva atomica"),
    "C10": ("sin red", "canal aparte", "HSM"),
    "C11": ("auditor externo independiente",
            "void-auditoria-v199.zip",
            "re-test cerrados"),
    "C12": ("gpu_real=true", "GPU real",
            "resultados exactos"),
    "C13": ("psk_ke", "cadena de largo variable",
            "repositorio publico"),
}
TOKENS_COMANDO = {
    "C08": ("python3 iam-real/scim.py propuesta",
            "aprueba", "ejecuta",
            "verifica-recibo"),
    "C09": ("python3 confianza/testigo.py "
            "verifica-remota",
            "python3 eco/verifica_v199.py "
            "--publico"),
    "C10": ("python3 raiz-offline/ceremonia.py "
            "ensayo",
            "verifica --transcripcion",
            "--huella-raiz"),
    "C11": ("python3 auditoria-externa/"
            "audita-paquete.py --zip "
            "void-auditoria-v199.zip",
            "--arbol"),
    "C12": ("python3 gpu-real/corre-gpu.py",
            "recibo-gpu.json", "gpu_real=true"),
    "C13": ("python3 eco/verifica_v199.py "
            "--publico",
            "handshake general en signos"),
}
# Archivos de evidencia que deben existir
# en el arbol: la matriz no cita humo.
ARCHIVOS_EVIDENCIA = (
    "iam-real/scim.py",
    "iam-real/servidor_referencia.py",
    "confianza/testigo.py",
    "raiz-offline/ceremonia.py",
    "auditoria-externa/audita-paquete.py",
    "auditoria-externa/SBOM.json",
    "gpu-real/corre-gpu.py",
    "gpu-real/MANIFIESTO-GPU.json",
    "tls/ocsp.py",
    "tls/stapling.py",
    "tls/ocsp_red.py",
    "tls/crl_red.py",
    "tls/revocacion.py",
    "tls/status_v2.py",
    "eco/descarga-revocacion",
    "eco/descarga-revocacion.signos",
    "tls/general.py",
    "eco/ocsp-red-signos",
    "eco/ocsp-red-signos.signos",
    "eco/verifica_v151.py",
    "eco/verifica_v152.py",
    "eco/verifica_v153.py",
    "eco/verifica_v154.py",
    "eco/verifica_v155.py",
    "eco/verifica_v156.py",
    "eco/verifica_v157.py",
    "eco/verifica_v158.py",
    "eco/verifica_v159.py",
    "eco/verifica_v160.py",
    "eco/verifica_v161.py",
    "eco/tls-cliente-general",
    "eco/tls-cliente-general.signos",
    "eco/tls-servidor-general",
    "eco/tls-servidor-general.signos",
    "eco/verifica_v162.py",
    "eco/tls-cliente-aesgcm",
    "eco/tls-cliente-aesgcm.signos",
    "eco/tls-servidor-aesgcm",
    "eco/tls-servidor-aesgcm.signos",
    "eco/verifica_v163.py",
    "eco/tls-cliente-aes256",
    "eco/tls-cliente-aes256.signos",
    "eco/tls-servidor-aes256",
    "eco/tls-servidor-aes256.signos",
    "eco/verifica_v164.py",
    "eco/tls-cliente-secp384",
    "eco/tls-cliente-secp384.signos",
    "eco/tls-servidor-secp384",
    "eco/tls-servidor-secp384.signos",
    "eco/verifica_v165.py",
    "eco/tls-cliente-ed25519",
    "eco/tls-cliente-ed25519.signos",
    "eco/tls-servidor-ed25519",
    "eco/tls-servidor-ed25519.signos",
    "eco/verifica_v166.py",
    "eco/tls-cliente-hrr",
    "eco/tls-cliente-hrr.signos",
    "eco/tls-servidor-hrr",
    "eco/tls-servidor-hrr.signos",
    "eco/verifica_v167.py",
    "eco/ocsp-valida-signos",
    "eco/ocsp-valida-signos.signos",
    "eco/verifica_v168.py",
    "eco/tls-cliente-psk",
    "eco/tls-cliente-psk.signos",
    "eco/tls-servidor-psk",
    "eco/tls-servidor-psk.signos",
    "eco/verifica_v169.py",
    "eco/tls-cliente-reanuda",
    "eco/tls-cliente-reanuda.signos",
    "eco/tls-servidor-reanuda",
    "eco/tls-servidor-reanuda.signos",
    "eco/verifica_v170.py",
    "eco/tls-cliente-cero",
    "eco/tls-cliente-cero.signos",
    "eco/tls-servidor-cero",
    "eco/tls-servidor-cero.signos",
    "eco/verifica_v171.py",
    "eco/tls-cliente-completa",
    "eco/tls-cliente-completa.signos",
    "eco/tls-servidor-completa",
    "eco/tls-servidor-completa.signos",
    "eco/verifica_v172.py",
    "politica/despliega_servicio.py",
    "eco/verifica_v173.py",
    "tls/antireplay.py",
    "eco/verifica_v174.py",
    "eco/verifica_v175.py",
    "eco/verifica_v176.py",
    "eco/verifica_v177.py",
    "eco/verifica_v178.py",
    "eco/verifica_v179.py",
    "eco/verifica_v180.py",
    "eco/verifica_v187.py",
    "eco/verifica_v188.py",
    "eco/verifica_v188_frente.py",
    "eco/verifica_v190.py",
    "eco/verifica_v190_frente.py",
    "eco/verifica_v191.py",
    "eco/verifica_v192.py",
    "eco/verifica_v192_conformidad.py",
    "eco/verifica_v192_red.py",
    "bench/llm/verifica_v192_autoria.py",
    "eco/verifica_v194.py",
               "eco/verifica_v195.py",
               "eco/verifica_v196.py",
               "eco/verifica_v197.py",
               "eco/verifica_v197_red.py",
               "eco/puerta.py",
               "auditoria/corpus_adversarial.py",
               "auditoria/materializa_corpus_hast.py",
               "auditoria/casos-clave571.json",
               "auditoria/casos-fd48.json",
               "auditoria/sincroniza_puerta.py",
               "eco/verifica_v198.py",
               "eco/verifica_v198_conformidad.py",
               "bench/llm/verifica_v198_autoria.py",
               "eco/verifica_v199.py",
    "eco/verifica_v194_conformidad.py",
               "eco/verifica_v195_conformidad.py",
               "eco/verifica_v196_conformidad.py",
    "eco/verifica_v194_red.py",
               "eco/verifica_v195_red.py",
               "eco/verifica_v196_red.py",
    "bench/llm/verifica_v194_autoria.py",
               "bench/llm/verifica_v195_autoria.py",
               "bench/llm/verifica_v196_autoria.py",
    "eco/verifica_v191_conformidad.py",
    "eco/verifica_v191_red.py",
    "bench/llm/verifica_v191_autoria.py",
    "estable/matriz.py",
)


class Falla(Exception):
    pass


def exige(cond, msg):
    if not cond:
        raise Falla(msg)


def comprueba(datos):
    exige(isinstance(datos, dict),
          "matriz no es objeto JSON")
    exige(set(datos) == {
        "version_void", "candidata_version",
        "spec_version", "candidata_estable_final",
        "es_1_0", "listo_para_1_0", "bloqueos_1_0",
        "cuenta_esperada", "matriz_bloqueos",
        "nota"}, "CANDIDATA.json: claves no exactas")
    exige(datos["version_void"] == VERSION
          and datos["candidata_version"]
          == CANDIDATA_VERSION
          and datos["spec_version"] == SPEC_VERSION
          and datos["candidata_estable_final"] is True,
          "candidata no es 0.205-rc1 sobre spec "
          "congelada 0.148-rc1")
    exige(datos["es_1_0"] is False
          and datos["listo_para_1_0"] is False
          and datos["bloqueos_1_0"] == BLOQUEOS,
          "candidata maquillada como 1.0 o "
          "bloqueos alterados")
    exige(datos["cuenta_esperada"] == CUENTA,
          "cuenta esperada de la candidata alterada")
    exige(isinstance(datos["nota"], str)
          and "no 1.0" in datos["nota"]
          and "v199" in datos["nota"],
          "nota de la candidata sin declarar "
          "v199 no 1.0")
    matriz = datos["matriz_bloqueos"]
    exige(isinstance(matriz, list)
          and [e.get("id") if isinstance(e, dict)
               else None for e in matriz] == BLOQUEOS,
          "matriz no trae C08..C13 exactos en orden")
    for entrada in matriz:
        bid = entrada["id"]
        exige(set(entrada) == {
            "id", "criterio", "estado",
            "bloquea_1_0", "evidencia",
            "ruta_cierre", "comando"},
            f"matriz {bid}: claves no exactas")
        exige(entrada["criterio"] == CRITERIOS[bid],
              f"matriz {bid}: criterio alterado")
        exige(entrada["estado"] == "no_cumple"
              and entrada["bloquea_1_0"] is True,
              f"matriz {bid}: bloqueo maquillado "
              "como cerrado")
        for campo, minimo in (("evidencia", 120),
                              ("ruta_cierre", 60),
                              ("comando", 60)):
            exige(isinstance(entrada[campo], str)
                  and len(entrada[campo]) >= minimo,
                  f"matriz {bid}: {campo} vacio "
                  "o corto")
        for campo, tokens in (
                ("evidencia", TOKENS_EVIDENCIA[bid]),
                ("ruta_cierre", TOKENS_RUTA[bid]),
                ("comando", TOKENS_COMANDO[bid])):
            for token in tokens:
                exige(token in entrada[campo],
                      f"matriz {bid}: {campo} sin "
                      f"evidencia exigida {token!r}")
        exige("python3 " in entrada["comando"]
              and ".py" in entrada["comando"],
              f"matriz {bid}: comando no concreto")
    for rel in ARCHIVOS_EVIDENCIA:
        exige(os.path.isfile(os.path.join(RAIZ, rel)),
              f"evidencia citada sin archivo: {rel}")
    return {
        "ok": True,
        "version": VERSION,
        "candidata_version": CANDIDATA_VERSION,
        "spec_version": SPEC_VERSION,
        "es_1_0": False,
        "listo_para_1_0": False,
        "bloqueos_1_0": BLOQUEOS,
        "matriz_bloqueos": matriz,
        "archivos_evidencia": len(ARCHIVOS_EVIDENCIA),
        "nota": "matriz C08..C13 actualizada con "
                "evidencia v151..v199, cada bloqueo "
                "no_cumple con ruta y comando; "
                "maquillar listo_para_1_0, cerrar "
                "un bloqueo o vaciar la matriz "
                "sale 9; ningun bloqueo se cierra "
                "aqui",
    }


def main(argv):
    ruta = os.path.join(AQUI, "CANDIDATA.json")
    if argv[:1] == ["--matriz"] and len(argv) == 2:
        ruta = argv[1]
    elif argv:
        print(json.dumps(
            {"ok": False,
             "error": "uso: matriz.py "
                      "[--matriz RUTA]"},
            ensure_ascii=False))
        return 2
    t0 = time.perf_counter()
    try:
        with open(ruta, encoding="utf-8") as f:
            datos = json.load(f)
        resultado = comprueba(datos)
    except (Falla, OSError, ValueError) as e:
        print(json.dumps(
            {"ok": False, "version": VERSION,
             "candidata_version": CANDIDATA_VERSION,
             "listo_para_1_0": False,
             "bloqueos_1_0": BLOQUEOS,
             "error": str(e)},
            ensure_ascii=False))
        return 9
    resultado["ms"] = round(
        (time.perf_counter() - t0) * 1000, 1)
    print(json.dumps(resultado,
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
