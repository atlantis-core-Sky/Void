#!/usr/bin/env python3
# void v156: revocacion en el ciclo del
# handshake de signos con politica
# coherente fail-closed. Solo biblioteca
# estandar. Compuerta previa al handshake
# de la pareja v153 (tls-cliente-ocsp /
# tls-servidor-ocsp): el operador declara
# la politica explicitamente y esta pieza
# refresca la evidencia por red, la valida
# antes de escribir nada, escribe atomico
# el conjunto de DER que consume el
# handshake y solo entonces permite el
# handshake (exit 0, permite_handshake).
# Cualquier fallo es veto exit 9 sin
# handshake: nunca se degrada a cache, a
# evidencia vieja ni a una politica mas
# debil en silencio.
#
# Politica explicita, sin defaults que
# degraden:
# - --politica ocsp|crl|ambas (obligatoria):
#   exige OCSP stapled good y/o CRL fresca.
# - --max-edad-ocsp-seg / --max-edad-crl-seg
#   obligatorias segun la politica: ventana
#   maxima de frescura desde thisUpdate.
#   Evidencia dentro de nextUpdate pero
#   fuera de la ventana de politica veta
#   igual que evidencia vencida.
# - --si-red-falla veto es el unico valor
#   aceptado: si la red o la validacion
#   fallan, veto sin handshake y se borra
#   la evidencia objetivo del cwd pa' que
#   ni el cliente ni el servidor signos
#   puedan seguir con la copia anterior.
#   Pedir degradar sale 9.
# - Fuentes clavadas: --ocsp-url o
#   --ocsp-desde-aia (unica URI OCSP del
#   AIA de la hoja), --crl-url o
#   --crl-desde-cdp (unica URI del CDP de
#   la hoja) y, pa' la CRL de la
#   intermedia que tambien lee el cliente
#   signos, --crl-intermedia-url con
#   --cert-intermedia y --emisora-intermedia.
#   Fuente ausente o doble pa' lo exigido
#   veta antes de mandar nada.
#
# Refresco por red reusando las piezas
# medidas: OCSP con tls/ocsp_red.py (HTTP
# POST al responder clavado, respuesta
# validada con tls/ocsp.py: emisora o
# delegado id-kp-OCSPSigning, CertID
# SHA-256 exacto, good obligatorio;
# revoked/unknown vetan) y CRL con
# tls/crl_red.py (HTTP GET, CRL v2, emisor
# exacto, ventana this/next obligatoria,
# firma de la emisora, good obligatorio).
# La peticion OCSP va sin nonce a
# proposito: la respuesta es pa' grapada
# (stapling) y el cliente signos v153
# rechaza una nonce no pedida en el
# handshake; una nonce en la respuesta
# veta aqui tambien. Eso se declara en la
# politica de la salida, no se esconde.
#
# Escritura: todo el conjunto exigido se
# descarga y valida primero; solo con
# todo good y fresco se escribe, cada
# archivo por temporal en el mismo
# directorio + fsync + os.replace +
# fsync del directorio (atomico por
# archivo). Si algo falla antes, no se
# escribe ninguno y se borra el conjunto
# objetivo anterior. Si la escritura
# falla a mitad, se intenta borrar el
# conjunto entero: no queda mezcla usable
# de evidencia nueva y vieja.
# Destinos (los nombres que consume el
# handshake v153): tls-ocsp.der en el cwd
# del servidor (lo lee antes de escuchar
# y lo grapa en la hoja) y
# tls-crl-ocsp-hoja.der +
# tls-crl-ocsp-intermedia.der en el cwd
# del cliente (los valida en signos).
# --cwd fija ambos; --cwd-cliente y
# --cwd-servidor los separan.
#
# Alcance honesto: la descarga no vive
# dentro del proceso signos; es la
# compuerta previa del ciclo (refresca,
# valida, escribe, y solo entonces se
# lanza el handshake). Sin
# status_request_v2, sin nonce pedido en
# el handshake, sin responder/repositorio
# publico de produccion medido (loopback
# contra OpenSSL en valida), cadena fija
# RSA-2048 de la pareja v153 y lo no
# exigido por la politica queda a la
# validacion signos de siempre
# (nextUpdate), declarado, no fingido
# refrescado. C25 cumple solo medido en
# la insignia tls_revocacion de valida;
# C13 sigue no_cumple y listo_para_1_0
# falso. Verificar ECDSA en Python no es
# tiempo constante. Sin emojis.
#
# Uso:
#   python3 tls/revocacion.py compuerta \
#     --politica ambas \
#     --hoja hoja.pem --emisora inter.pem \
#     --cert-intermedia inter.pem \
#     --emisora-intermedia raiz.pem \
#     --cwd-cliente dir-cli \
#     --cwd-servidor dir-srv \
#     (--ocsp-url URL | --ocsp-desde-aia) \
#     (--crl-url URL | --crl-desde-cdp) \
#     --crl-intermedia-url URL \
#     --max-edad-ocsp-seg 3600 \
#     --max-edad-crl-seg 86400 \
#     --si-red-falla veto \
#     [--timeout-seg 5] [--ahora EPOCH] \
#     [--desfase-seg 300]
# Salida: un JSON. Exit 0 solo si la
# politica entera paso y el conjunto
# quedo escrito (permite_handshake true);
# 9 veto fail-closed (permite_handshake
# false, evidencia objetivo borrada);
# 2 de uso (opcion desconocida).
import datetime, hashlib, json, os, sys
import tempfile, time

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
import crl_red
import ocsp as ocsp_mod
import ocsp_red

Falla = ocsp_mod.Falla
exige = ocsp_mod.exige

ARCHIVO_OCSP = "tls-ocsp.der"
ARCHIVO_CRL_HOJA = "tls-crl-ocsp-hoja.der"
ARCHIVO_CRL_INTER = "tls-crl-ocsp-intermedia.der"


def _epoch_iso(texto):
    # this_update/next_update salen de
    # ocsp_mod.iso: ISO UTC con Z.
    exige(isinstance(texto, str) and texto,
          "tiempo ISO ausente en la evidencia")
    dt = datetime.datetime.fromisoformat(
        texto.replace("Z", "+00:00"))
    return dt.timestamp()


def _frescura(nombre, resultado, ahora,
              max_edad, desfase):
    este = _epoch_iso(resultado["this_update"])
    edad = ahora - este
    exige(edad >= -desfase,
          f"{nombre}: thisUpdate en el futuro "
          f"fuera del desfase ({edad:.0f} s)")
    exige(edad <= max_edad,
          f"{nombre}: evidencia vieja pa' la "
          f"politica: edad {edad:.0f} s pasa la "
          f"ventana maxima {max_edad:.0f} s "
          "desde thisUpdate, aunque siga "
          "dentro de nextUpdate; veto sin "
          "degradar")
    return round(edad, 1)


def _borra_objetivos(objetivos):
    borrados = []
    for ruta in objetivos:
        try:
            os.remove(ruta)
            borrados.append(ruta)
        except FileNotFoundError:
            pass
        except OSError:
            # Best effort declarado: el veto ya
            # salio 9; si ni borrar se puede, la
            # salida lo nombra en no_borrados.
            pass
    return borrados


def _escribe_atomico(conjunto):
    # conjunto: [(ruta_destino, bytes)] ya
    # validados enteros. Temporal en el
    # mismo directorio + fsync + replace +
    # fsync de directorio, por archivo.
    temporales = []
    try:
        for destino, datos in conjunto:
            carpeta = os.path.dirname(
                os.path.abspath(destino))
            exige(os.path.isdir(carpeta),
                  f"cwd destino no existe: "
                  f"{carpeta}")
            fd, tmp = tempfile.mkstemp(
                prefix=".revocacion-",
                dir=carpeta)
            temporales.append((tmp, destino))
            with os.fdopen(fd, "wb") as f:
                f.write(datos)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o644)
        for tmp, destino in temporales:
            os.replace(tmp, destino)
        carpetas = {os.path.dirname(
            os.path.abspath(d))
            for _t, d in temporales}
        for carpeta in carpetas:
            dfd = os.open(carpeta, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except (Falla, OSError):
        for tmp, _destino in temporales:
            try:
                os.remove(tmp)
            except OSError:
                pass
        raise


def _compuerta_interna(opciones, banderas):
    politica = opciones.get("--politica")
    exige(politica in ("ocsp", "crl", "ambas"),
          "politica ausente o ajena: se exige "
          "--politica ocsp|crl|ambas explicita; "
          "sin politica no hay handshake")
    exige_ocsp = politica in ("ocsp", "ambas")
    exige_crl = politica in ("crl", "ambas")
    si_falla = opciones.get("--si-red-falla",
                            "veto")
    exige(si_falla == "veto",
          "--si-red-falla solo acepta veto: "
          "degradar a cache o a evidencia vieja "
          "esta prohibido por la politica")
    cwd = opciones.get("--cwd")
    cwd_cliente = opciones.get(
        "--cwd-cliente", cwd)
    cwd_servidor = opciones.get(
        "--cwd-servidor", cwd)
    if exige_crl:
        exige(cwd_cliente,
              "politica CRL sin --cwd-cliente "
              "ni --cwd: no hay donde escribir "
              "las CRL que consume el cliente")
    if exige_ocsp:
        exige(cwd_servidor,
              "politica OCSP sin --cwd-servidor "
              "ni --cwd: no hay donde escribir "
              "la grapada que lee el servidor")
    for nombre, carpeta in (
            ("cliente", cwd_cliente),
            ("servidor", cwd_servidor)):
        if carpeta:
            exige(os.path.isdir(carpeta),
                  f"cwd {nombre} no existe: "
                  f"{carpeta}")
    exige("--hoja" in opciones
          and "--emisora" in opciones,
          "faltan --hoja/--emisora pa' amarrar "
          "la evidencia")
    # Ventanas de frescura obligatorias segun
    # politica: sin ventana declarada no se
    # acepta evidencia por nextUpdate solo.
    max_ocsp = max_crl = None
    if exige_ocsp:
        exige("--max-edad-ocsp-seg" in opciones,
              "politica OCSP sin "
              "--max-edad-ocsp-seg: la ventana "
              "de frescura thisUpdate se declara, "
              "no se supone")
        max_ocsp = float(
            opciones["--max-edad-ocsp-seg"])
        exige(0 < max_ocsp <= 30 * 86400,
              "--max-edad-ocsp-seg fuera de "
              "(0, 2592000]")
    if exige_crl:
        exige("--max-edad-crl-seg" in opciones,
              "politica CRL sin "
              "--max-edad-crl-seg: la ventana "
              "de frescura thisUpdate se declara, "
              "no se supone")
        max_crl = float(
            opciones["--max-edad-crl-seg"])
        exige(0 < max_crl <= 90 * 86400,
              "--max-edad-crl-seg fuera de "
              "(0, 7776000]")
    # Fuentes: exactamente una por evidencia
    # exigida; fuente pa' lo no exigido veta
    # (politica incoherente no se ignora).
    ocsp_url = opciones.get("--ocsp-url")
    ocsp_aia = "--ocsp-desde-aia" in banderas
    crl_url = opciones.get("--crl-url")
    crl_cdp = "--crl-desde-cdp" in banderas
    crl_inter_url = opciones.get(
        "--crl-intermedia-url")
    if exige_ocsp:
        exige(bool(ocsp_url) != ocsp_aia,
              "politica OCSP exige exactamente "
              "una fuente: --ocsp-url o "
              "--ocsp-desde-aia")
    else:
        exige(not ocsp_url and not ocsp_aia,
              "fuente OCSP declarada pero la "
              "politica no exige OCSP: politica "
              "incoherente, veto")
    if exige_crl:
        exige(bool(crl_url) != crl_cdp,
              "politica CRL exige exactamente "
              "una fuente pa' la hoja: "
              "--crl-url o --crl-desde-cdp")
        inter_par = (
            "--cert-intermedia" in opciones,
            "--emisora-intermedia" in opciones,
            bool(crl_inter_url))
        exige(all(inter_par) or not any(inter_par),
              "CRL de la intermedia a medias: "
              "--cert-intermedia, "
              "--emisora-intermedia y "
              "--crl-intermedia-url van juntos "
              "o ninguno")
    else:
        exige(not crl_url and not crl_cdp
              and not crl_inter_url,
              "fuente CRL declarada pero la "
              "politica no exige CRL: politica "
              "incoherente, veto")
    timeout = float(opciones.get(
        "--timeout-seg", "5"))
    exige(0 < timeout <= 60,
          "--timeout-seg fuera de (0,60]")
    ahora = (float(opciones["--ahora"])
             if "--ahora" in opciones
             else time.time())
    desfase = float(opciones.get(
        "--desfase-seg", "300"))
    exige(0 <= desfase <= 3600,
          "--desfase-seg fuera de [0,3600]")

    hoja = ocsp_mod.parse_cert(
        ocsp_mod.lee_pem_o_der(
            opciones["--hoja"], "hoja"), "hoja")
    emisora = ocsp_mod.parse_cert(
        ocsp_mod.lee_pem_o_der(
            opciones["--emisora"], "emisora"),
        "emisora")
    exige(hoja["emisor_crudo"]
          == emisora["sujeto_crudo"],
          "la hoja no nombra a esta emisora; "
          "no se manda nada y no hay handshake")

    # Objetivos del conjunto segun politica:
    # son los archivos que un veto borra.
    objetivos = []
    if exige_ocsp:
        objetivos.append(os.path.join(
            cwd_servidor, ARCHIVO_OCSP))
    if exige_crl:
        objetivos.append(os.path.join(
            cwd_cliente, ARCHIVO_CRL_HOJA))
        if crl_inter_url:
            objetivos.append(os.path.join(
                cwd_cliente, ARCHIVO_CRL_INTER))

    politica_json = {
        "politica": politica,
        "exige_ocsp_stapled_good": exige_ocsp,
        "exige_crl_fresca": exige_crl,
        "crl_intermedia_exigida":
            bool(exige_crl and crl_inter_url),
        "max_edad_ocsp_seg": max_ocsp,
        "max_edad_crl_seg": max_crl,
        "si_red_falla": "veto",
        "degradacion": "nunca: sin cache, sin "
                       "evidencia vieja, sin bajar "
                       "la politica en silencio",
        "ocsp_nonce": "omitida a proposito: la "
                      "respuesta va grapada y el "
                      "cliente signos v153 rechaza "
                      "nonce no pedida",
        "cwd_cliente": cwd_cliente,
        "cwd_servidor": cwd_servidor,
    }
    evidencia = {}
    conjunto = []
    try:
        if exige_ocsp:
            url = ocsp_url or \
                ocsp_red.url_desde_aia(hoja)
            # max_edad de valida_ocsp se pasa
            # ancho a proposito: la frescura
            # que manda es la ventana de
            # politica de abajo, no el default
            # del validador local.
            resultado, _peticion, resp_der = \
                ocsp_red.consulta(
                    hoja, emisora, url, "sha256",
                    None, timeout, 262144, ahora,
                    desfase, 30 * 86400)
            exige(resultado["estado"] == "good",
                  "OCSP no es good: "
                  + resultado["estado"]
                  + "; veto sin handshake")
            edad = _frescura(
                "OCSP", resultado, ahora,
                max_ocsp, desfase)
            destino = os.path.join(
                cwd_servidor, ARCHIVO_OCSP)
            conjunto.append((destino, resp_der))
            evidencia["ocsp"] = {
                "estado": resultado["estado"],
                "firmante":
                    resultado["firmante"],
                "this_update":
                    resultado["this_update"],
                "next_update":
                    resultado["next_update"],
                "edad_seg": edad,
                "archivo": destino,
                "bytes": len(resp_der),
                "sha256": hashlib.sha256(
                    resp_der).hexdigest(),
                "red": resultado["red"],
            }
        if exige_crl:
            url = crl_url or \
                crl_red.url_desde_cdp(hoja)
            resultado, crl_der = \
                crl_red.consulta(
                    hoja, emisora, url, timeout,
                    1048576, ahora, desfase,
                    max_crl)
            exige(resultado["estado"] == "good",
                  "CRL de la hoja no es good: "
                  + resultado["estado"]
                  + "; veto sin handshake")
            edad = _frescura(
                "CRL hoja", resultado, ahora,
                max_crl, desfase)
            destino = os.path.join(
                cwd_cliente, ARCHIVO_CRL_HOJA)
            conjunto.append((destino, crl_der))
            evidencia["crl_hoja"] = {
                "estado": resultado["estado"],
                "this_update":
                    resultado["this_update"],
                "next_update":
                    resultado["next_update"],
                "edad_seg": edad,
                "archivo": destino,
                "bytes": len(crl_der),
                "sha256": hashlib.sha256(
                    crl_der).hexdigest(),
                "red": resultado["red"],
            }
            if crl_inter_url:
                cert_inter = ocsp_mod.parse_cert(
                    ocsp_mod.lee_pem_o_der(
                        opciones[
                            "--cert-intermedia"],
                        "intermedia"),
                    "intermedia")
                emisora_inter = \
                    ocsp_mod.parse_cert(
                        ocsp_mod.lee_pem_o_der(
                            opciones[
                                "--emisora-"
                                "intermedia"],
                            "emisora intermedia"),
                        "emisora intermedia")
                exige(
                    cert_inter["sujeto_crudo"]
                    == emisora["sujeto_crudo"],
                    "--cert-intermedia no es la "
                    "emisora de la hoja: la CRL "
                    "intermedia no amarra la "
                    "cadena del handshake")
                resultado, crl_der = \
                    crl_red.consulta(
                        cert_inter, emisora_inter,
                        crl_inter_url, timeout,
                        1048576, ahora, desfase,
                        max_crl)
                exige(
                    resultado["estado"] == "good",
                    "CRL de la intermedia no es "
                    "good: " + resultado["estado"]
                    + "; veto sin handshake")
                edad = _frescura(
                    "CRL intermedia", resultado,
                    ahora, max_crl, desfase)
                destino = os.path.join(
                    cwd_cliente, ARCHIVO_CRL_INTER)
                conjunto.append(
                    (destino, crl_der))
                evidencia["crl_intermedia"] = {
                    "estado":
                        resultado["estado"],
                    "this_update":
                        resultado["this_update"],
                    "next_update":
                        resultado["next_update"],
                    "edad_seg": edad,
                    "archivo": destino,
                    "bytes": len(crl_der),
                    "sha256": hashlib.sha256(
                        crl_der).hexdigest(),
                    "red": resultado["red"],
                }
        # Todo validado good y fresco: recien
        # ahora se escribe el conjunto entero.
        _escribe_atomico(conjunto)
    except (Falla, OSError, ValueError) as e:
        borrados = _borra_objetivos(objetivos)
        return {
            "ok": False,
            "veto": True,
            "permite_handshake": False,
            "error": str(e),
            "politica": politica_json,
            "evidencia_validada_antes_del_veto":
                evidencia,
            "archivos_borrados": borrados,
            "alcance": "veto fail-closed: no se "
                       "escribio evidencia nueva, "
                       "se borro la objetivo "
                       "anterior y el handshake de "
                       "signos no debe lanzarse; "
                       "sin degradar a cache ni a "
                       "evidencia vieja",
        }, 9
    return {
        "ok": True,
        "veto": False,
        "permite_handshake": True,
        "politica": politica_json,
        "evidencia": evidencia,
        "archivos_escritos": [
            d for d, _datos in conjunto],
        "alcance": "compuerta previa al "
                   "handshake de signos v153: "
                   "evidencia refrescada por red "
                   "(OCSP tls/ocsp_red.py y/o CRL "
                   "tls/crl_red.py), validada good "
                   "y dentro de la ventana de "
                   "frescura de la politica antes "
                   "de escribir atomico el "
                   "conjunto DER del cwd; solo "
                   "entonces se permite el "
                   "handshake. La descarga no "
                   "vive dentro del proceso "
                   "signos, sin status_request_v2 "
                   "ni nonce pedido, responder/"
                   "repositorio medidos en "
                   "loopback contra OpenSSL, y "
                   "C13 sigue no_cumple",
    }, 0


def compuerta(opciones, banderas):
    # Todo veto con politica y cwd ya
    # declarados borra la evidencia objetivo:
    # tambien la politica incoherente (sin
    # ventana, sin fuente, degradar) deja el
    # cwd sin evidencia usable pa' handshake.
    # Solo si ni la politica ni el cwd se
    # pueden leer no hay objetivo que borrar,
    # y la salida lo declara.
    try:
        return _compuerta_interna(
            opciones, banderas)
    except (Falla, OSError, ValueError) as e:
        politica = opciones.get("--politica")
        cwd = opciones.get("--cwd")
        cwd_cliente = opciones.get(
            "--cwd-cliente", cwd)
        cwd_servidor = opciones.get(
            "--cwd-servidor", cwd)
        objetivos = []
        if politica in ("ocsp", "ambas") \
                and cwd_servidor:
            objetivos.append(os.path.join(
                cwd_servidor, ARCHIVO_OCSP))
        if politica in ("crl", "ambas") \
                and cwd_cliente:
            objetivos.append(os.path.join(
                cwd_cliente, ARCHIVO_CRL_HOJA))
            if opciones.get(
                    "--crl-intermedia-url"):
                objetivos.append(os.path.join(
                    cwd_cliente,
                    ARCHIVO_CRL_INTER))
        borrados = _borra_objetivos(objetivos)
        return {
            "ok": False,
            "veto": True,
            "permite_handshake": False,
            "error": str(e),
            "archivos_borrados": borrados,
            "alcance": "veto fail-closed de "
                       "politica: sin handshake y "
                       "sin degradar; evidencia "
                       "objetivo borrada si la "
                       "politica y el cwd se "
                       "pudieron leer",
        }, 9


def main(argv):
    uso = ("uso: revocacion.py compuerta "
           "--politica ocsp|crl|ambas "
           "--hoja hoja.pem --emisora ca.pem "
           "[--cwd DIR | --cwd-cliente DIR "
           "--cwd-servidor DIR] "
           "[--ocsp-url URL | --ocsp-desde-aia] "
           "[--crl-url URL | --crl-desde-cdp] "
           "[--cert-intermedia inter.pem "
           "--emisora-intermedia raiz.pem "
           "--crl-intermedia-url URL] "
           "[--max-edad-ocsp-seg N] "
           "[--max-edad-crl-seg N] "
           "[--si-red-falla veto] "
           "[--timeout-seg N] [--ahora EPOCH] "
           "[--desfase-seg N]")
    if argv[:1] != ["compuerta"]:
        print(json.dumps(
            {"ok": False,
             "permite_handshake": False,
             "error": uso}, ensure_ascii=False))
        return 2
    con_valor = (
        "--politica", "--hoja", "--emisora",
        "--cwd", "--cwd-cliente",
        "--cwd-servidor", "--ocsp-url",
        "--crl-url", "--cert-intermedia",
        "--emisora-intermedia",
        "--crl-intermedia-url",
        "--max-edad-ocsp-seg",
        "--max-edad-crl-seg", "--si-red-falla",
        "--timeout-seg", "--ahora",
        "--desfase-seg")
    opciones = {}
    banderas = set()
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ("--ocsp-desde-aia",
                 "--crl-desde-cdp"):
            if a in banderas:
                print(json.dumps(
                    {"ok": False,
                     "permite_handshake": False,
                     "error": f"bandera repetida {a}"},
                    ensure_ascii=False))
                return 2
            banderas.add(a)
            i += 1
        elif a in con_valor and i + 1 < len(argv) \
                and a not in opciones:
            opciones[a] = argv[i + 1]
            i += 2
        else:
            print(json.dumps(
                {"ok": False,
                 "permite_handshake": False,
                 "error": f"opcion no valida: {a}"},
                ensure_ascii=False))
            return 2
    try:
        resultado, codigo = compuerta(
            opciones, banderas)
    except (Falla, OSError, ValueError) as e:
        # Politica incoherente antes de conocer
        # los objetivos: veto igual, sin
        # handshake, sin tocar archivos que la
        # politica no llego a declarar.
        print(json.dumps(
            {"ok": False, "veto": True,
             "permite_handshake": False,
             "error": str(e)},
            ensure_ascii=False))
        return 9
    print(json.dumps(resultado,
                     ensure_ascii=False, indent=2))
    return codigo


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
