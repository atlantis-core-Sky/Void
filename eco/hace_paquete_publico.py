#!/usr/bin/env python3
# void v179: reproducibilidad limpia C47
# (eco/verifica_v182.py dentro, sin
# privadas).
# Base v177: fuzz adversarial C46.
# void v176: paquete publico sin privadas
# (endurecimiento flake ECDSA C45,
# eco/verifica_v176.py dentro, sin
# privadas).
# Base v175: paquete publico sin privadas
# (endurecimiento anti-replay C43,
# tls/antireplay.py, eco/verifica_v174.py y
# eco/verifica_v175.py
# dentro, sin privadas).
# Base v173: paquete publico sin privadas
# (endurecimiento bypass compuerta IA
# C42, politica/despliega_servicio.py y
# eco/verifica_v173.py dentro, sin
# privadas).
# Base v172: paquete publico sin privadas
# (handshake general + cadena/CRL/
# OCSP en signos C41, sin privadas
# de hoja ni CRL/OCSP del cwd).
# Base v171: paquete publico sin privadas
# Base v170: paquete publico sin privadas
# Base v169: paquete publico sin privadas
# Base v168: paquete publico con firma
# OCSP dentro del proceso signos.
# (eco/ocsp-valida-signos y
# eco/verifica_v168.py dentro; firma
# OCSP en signos C37 cumple solo
# medido, C13 sigue no_cumple).
# Base v167: paquete publico con HRR.
# (pareja tls-cliente-hrr/tls-
# servidor-hrr y eco/verifica_v167.py
# dentro; HelloRetryRequest TLS en
# signos C36 cumple solo medido, C13
# sigue no_cumple).
# Base v166: paquete con Ed25519 TLS
# en signos C35.
# Base v165: paquete publico sin privadas
# (pareja tls-cliente-secp384/tls-
# servidor-secp384 y eco/verifica_v165.py
# dentro; secp384r1 TLS en signos C34
# cumple solo medido, C13 sigue
# no_cumple).
# Base v164: paquete publico sin privadas
# (pareja tls-cliente-aes256/tls-
# servidor-aes256 y eco/verifica_v164.py
# dentro; AES-256-GCM/SHA-384 TLS en
# signos C33 cumple solo medido, C13
# sigue no_cumple).
# Base v163: paquete publico sin privadas
# (pareja tls-cliente-aesgcm/tls-
# servidor-aesgcm y eco/verifica_v163.py
# dentro; AES-GCM TLS en signos C32
# cumple solo medido, C13 sigue
# no_cumple).
# Base v162: paquete publico sin privadas
# (pareja tls-cliente-general/tls-
# servidor-general y eco/verifica_v162.py
# dentro; handshake general en signos
# C31 cumple solo medido, C13 sigue
# no_cumple).
# Base v161: paquete publico sin privadas
# (eco/ocsp-red-signos y
# eco/verifica_v161.py dentro; OCSP por
# red en signos C30 cumple solo medido,
# matriz C08..C13 actualizada v151..v160
# sin cerrar bloqueos, listo_para_1_0
# falso).
# Base v160: paquete con matriz de
# bloqueos actualizada.
# Base v159: paquete con negociacion TLS
# 1.3 general.
# Base v158: paquete con descarga de
# revocacion en signos.
# Base v157: paquete con status_request_v2
# y recibo ARM nativo.
# Base v156: paquete con revocacion en el
# ciclo del handshake.
# Base v155: paquete con CRL por red.
# Base v154: paquete con OCSP por red.
# Base v153: paquete con grapada en
# signos.
# Base v152: paquete con stapling.
# Base v151: paquete con OCSP local.
# Base v150: paquete publico sin privadas
# (candidata estable final en el arbol;
# listo_para_1_0 falso, bloqueos abiertos).
# Base v149: paquete publico sin privadas
# (raiz-offline dentro; ceremonia verificable
# sin privadas, C10 sigue bloqueando).
# Base v148: estable con spec congelada.
# Base v147: paquete publico sin privadas
# (auditoria-externa dentro con SBOM y
# verificador del paquete auditor; sin
# privadas).
# Base v146: paquete publico sin privadas
# (gpu-real dentro con kernels SPIR-V/PTX y
# corredor Vulkan; sin privadas).
# Base v145: paquete publico sin privadas
# (iam-real SCIM dentro sin token ni
# privadas; el token lo pone el operador).
# Base v143: paquete publico sin privadas
# (pareja cadena-ec dentro con publicas y
# CRL EC; la privada de la hoja fuera).
# Base v142: paquete publico sin privadas
# (pareja ECDSA dentro con cert publico;
# la privada EC queda fuera).
# Base v141: paquete publico sin privadas
# (iam-es256 dentro sin clave de emisor:
# la pone el operador en su cwd).
# Base v140: servicio aislado IA.
# Base v139: pareja cadena-crl y CRL DER.
# Base v134: paquete publico sin privadas,
# con publico/despliega.py adentro pa' el
# despliegue propio con claves frescas y las
# insignias IAM/IdP completas en la copia
# (cierre C14). Base v133: auditoria prep.
# Las claves demo que viajaron en el zip completo
# v131 se tratan como compartidas: se regeneraron
# aprobador, IdP, testigo y TLS, y el manifiesto
# roto a la epoca 2. Este constructor nunca copia
# material privado al zip publico: excluye por
# nombre y ademas audita el contenido incluido
# (bloque PEM privado real o campo d= RSA largo)
# fail-closed. El zip es determinista en orden,
# fecha y permisos, y lleva PUBLICO.json con
# sha256/tamano de cada archivo incluido y la
# lista de rutas privadas excluidas (solo nombres,
# nunca valores). Sin emojis.
import hashlib, json, os, re, signal, stat, sys, tempfile, zipfile
sys.dont_write_bytecode=True
os.environ['PYTHONDONTWRITEBYTECODE']='1'

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
VERSION = 205
FECHA_ZIP = (2026, 12, 25, 0, 0, 0)
MANIFIESTO_PUBLICO = "PUBLICO.json"

# Rutas privadas conocidas del arbol local. La
# lista es explicita pa' que el recibo publico
# nombre exactamente que quedo fuera; el patron
# de abajo caza cualquier otra que aparezca.
PRIVADAS_CONOCIDAS = (
    "eco/clave-privada.txt",
    "eco/clave-idp-privada.txt",
    "eco/clave-testigo-privada.txt",
    "eco/clave-cliente-testigo-privada.txt",
    "eco/clave-cliente2-testigo-privada.txt",
    "eco/clave-cliente-idp-privada.txt",
    "eco/clave-manifiesto-privada.txt",
    "eco/clave-manifiesto-retirada-epoca0-privada.txt",
    "eco/clave-manifiesto-retirada-epoca1-privada.txt",
    "eco/clave-manifiesto-nueva-privada.txt",
    "eco/tls-clave.pem",
    "eco/tls-cadena-clave-privada.pem",
    "eco/tls-cadena-crl-clave-privada.pem",
    "eco/tls-ecdsa-clave-privada.pem",
    "eco/tls-ed25519-clave-privada.pem",
    "eco/tls-cadena-ec-clave-privada.pem",
    "eco/tls-cadena-ocsp-clave-privada.pem",
)

# Lineal, sin backtracking catastrofico: la
# version con grupos {40,} repetidos colgaba
# >10 s con un PEM RSA-2048 real (ultima linea
# base64 corta). BEGIN..END con cuerpo base64.


# Familia clave/tls v186: clave-*-privada.txt,
# tls-*-clave-privada.pem, tls-clave.pem y variantes
# sin "privada" (tls-clave-rota.pem, tls-*-clave.pem,
# clave-*-privada.pem, guion bajo, mayusculas, .bak).








# Familia clave v196 (re-ataque auditor v195):
# allowlist fail-closed de nombre y contenido.
# Nombre: solo pasan extensiones conocidas y
# nombres publicos conocidos (publica exacta,
# tls cert/hoja/intermedia/raiz, CRL/OCSP DER,
# .pub/authorized_keys/known_hosts, pem de
# certificado generico); marca sensible por
# token (con leet/homografo/no-ascii vetando),
# dir sensible, contenedor/opaco, trailing,
# reservado Windows y doble extension vetan.
# Un nombre legitimo no veta solo: el contenido
# se escanea siempre y lo sensible veta aunque
# el nombre sea publico. Esquema estricto solo
# donde el arbol/corpus lo sostiene: publica
# exacta (n=/e= o ssh publica, comentario con
# semilla/mnemonico veta), pem generico (solo
# CERTIFICATE/PUBLIC KEY/PGP PUBLIC con DER
# sin privada) y CRL/OCSP .der (DER SEQ sin
# privada). tls-*-raiz/hoja/intermedia con
# texto inocuo no veta por nombre (bateria B);
# con semilla/mnemonico/PEM privada si veta.
# Contenido: campo sensible (api_key, token,
# secret, password, passphrase, mnemonic,
# private_key, semilla, clave y variantes con
# prefijo/camel/guion) con valor hex/b64 largo
# veta; placeholder obvio (un solo caracter
# repetido, ejemplo) y ejemplo de docs/ con
# comentario que lo declara falso/publico no
# veta. d/p/q/k con valor largo y x con hex
# largo vetan (JWK); n/e/x/y publicos no.
# Decodificacion recursiva acotada: b64/b64url/
# hex, doble, wrap de cualquier ancho con
# indentado/comentario/espacios, UTF-16/32 a
# texto, contenedor por magic fuerte en todo
# el archivo (no solo al inicio) y DER privada
# tambien tras relleno/concatenada/partida.
# xprv/yprv/zprv, WIF, AGE, PuTTY, OpenVPN,
# minisign sin declarar publico y mnemonico
# de 12/15/18/21/24 palabras distintas vetan.
# Blob opaco solo en el archivo (hex/b64/
# agrupado/array de enteros/binario crudo en
# extension de texto) veta; huella hex con
# contexto y cert/SPKI/CRL publicos no.
# Puerta clave: fuente unica importada
# eco/puerta.py, sin copias sincronizadas.
import importlib.util as _ilu_puerta


def _carga_puerta():
    _aqui = os.path.dirname(
        os.path.abspath(__file__))
    for _cand in (
            os.path.join(_aqui, "puerta.py"),
            os.path.join(_aqui, "..", "eco",
                         "puerta.py")):
        if os.path.isfile(_cand):
            _sp = _ilu_puerta.spec_from_file_location(
                "void_puerta", _cand)
            _mod = _ilu_puerta.module_from_spec(_sp)
            _sp.loader.exec_module(_mod)
            return _mod
    raise ImportError(
        "falta eco/puerta.py (fuente unica)")


_puerta = _carga_puerta()
es_privada = _puerta.es_privada
contenido_privado = _puerta.contenido_privado


def _rel_segura(rel):
    import hashlib as _h, re as _re
    return _re.sub(r"[0-9a-fA-F]{32,}",
                   lambda m: "sha256:" + _h.sha256(
                       m.group(0).encode()).hexdigest()[:8],
                   rel)


def recolecta(raiz=RAIZ, destino=None):
    incluidos, excluidas = [], []
    destino_abs = (os.path.abspath(destino)
                   if destino else None)
    for carpeta, dirs, archivos in os.walk(raiz):
        for d in dirs:
            ruta_d = os.path.join(carpeta, d)
            if os.path.islink(ruta_d):
                raise ValueError(
                    "directorio symlink no va al "
                    "paquete publico: "
                    + os.path.relpath(ruta_d, raiz))
            if os.lstat(ruta_d).st_mode & 0o5002:
                # PER-001 rebase: setgid dir del
                # workspace (2770) legitimo medido;
                # setuid/sticky/otros-escribe veta.
                raise ValueError(
                    "directorio escribible por "
                    "otros o con bits especiales: "
                    + os.path.relpath(ruta_d, raiz))
            if d == "__pycache__":
                raise ValueError(
                    "__pycache__ sin autenticar en "
                    "el arbol: "
                    + os.path.relpath(ruta_d, raiz))
        dirs[:] = sorted(dirs)
        for nombre in sorted(archivos):
            ruta = os.path.join(carpeta, nombre)
            rel = os.path.relpath(ruta, raiz)
            if rel == MANIFIESTO_PUBLICO:
                continue
            if destino_abs and os.path.abspath(ruta) \
                    == destino_abs:
                continue
            if nombre.endswith((".pyc", ".pyo")):
                raise ValueError(
                    f"bytecode sin autenticar: {rel}")
            if not stat.S_ISREG(
                    os.lstat(ruta).st_mode):
                raise ValueError(
                    f"archivo no regular: {rel}")
            if os.path.islink(ruta):
                raise ValueError(
                    f"enlace simbolico no va al "
                    f"paquete publico: {rel}")
            if os.lstat(ruta).st_mode & 0o7002:
                raise ValueError(
                    "archivo escribible por otros "
                    f"o con bits especiales: {rel}")
            if os.lstat(ruta).st_nlink > 1:
                raise ValueError(
                    f"hardlink no va al paquete "
                    f"publico: {rel}")
            if es_privada(rel):
                # Fail-closed: solo se excluyen en
                # silencio las privadas conocidas
                # declaradas; una ruta privada u
                # opaca no declarada revienta el
                # empaquetado en vez de desaparecer
                # de PUBLICO (reconstruccion desde
                # extraccion limpia byte-identica).
                if rel not in PRIVADAS_CONOCIDAS:
                    raise ValueError(
                        "ruta privada/opaca no "
                        "declarada en el arbol, no "
                        f"se empaqueta: {_rel_segura(rel)}")
                excluidas.append(rel)
                continue
            try:
                fd = os.open(ruta, os.O_RDONLY
                             | getattr(os, "O_NONBLOCK", 0)
                             | getattr(os, "O_NOFOLLOW", 0))
            except OSError:
                raise ValueError(
                    f"enlace simbolico no va al "
                    f"paquete publico: {rel}")
            with os.fdopen(fd, "rb") as f:
                if not stat.S_ISREG(
                        os.fstat(f.fileno()).st_mode):
                    raise ValueError(
                        f"archivo no regular: {rel}")
                datos = f.read()
            if contenido_privado(datos, rel):
                raise ValueError(
                    f"contenido privado en archivo "
                    f"incluido, no se empaqueta: {_rel_segura(rel)}")
            incluidos.append((rel, ruta, datos))
    try:
        from veto_global import veto_global as _vg
    except Exception:
        import importlib.util as _ilu
        _sp = _ilu.spec_from_file_location(
            "veto_global",
            os.path.join(os.path.dirname(
                os.path.abspath(__file__)),
                "veto_global.py"))
        _mod = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(_mod)
        _vg = _mod.veto_global
    _golpe = _vg([(rel, datos)
                  for rel, _r, datos in incluidos])
    if _golpe:
        raise ValueError(
            "fragmentos entre archivos no se "
            "empaqueta: " + _golpe[0] + " "
            + ",".join(_golpe[1]))
    incluidos.sort(key=lambda x: x[0])
    excluidas.sort()
    return incluidos, excluidas


def manifiesto(incluidos, excluidas):
    return {
        "version": VERSION,
        "tipo": "paquete-publico-void",
        "nota": (
            "sin claves privadas: las demo del zip "
            "v131 se regeneraron (aprobador, IdP, "
            "testigo, TLS) y el manifiesto roto a "
            "epoca 2; las privadas nuevas viven solo "
            "en el arbol local del operador con 0600 "
            "y no viajan aqui. Pa' correr las "
            "insignias IAM/IdP, publico/despliega.py "
            "crea un despliegue propio con claves "
            "frescas en una copia; esas privadas "
            "tampoco entran a este paquete. "
            "PUBLICO.json no se lista a si mismo."),
        # Estable entre operador y extraccion
        # limpia: siempre las conocidas, esten
        # o no en el arbol que empaqueta.
        "privadas_excluidas": sorted(
            PRIVADAS_CONOCIDAS),
        "archivos": [
            {"ruta": rel, "bytes": len(datos),
             "sha256": hashlib.sha256(datos).hexdigest()}
            for rel, _, datos in incluidos],
    }


def _info(rel, ejecutable):
    info = zipfile.ZipInfo("void/" + rel, FECHA_ZIP)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (
        (0o755 if ejecutable else 0o644) << 16)
    info.create_system = 3
    return info


def construye(destino, raiz=RAIZ):
    if os.path.islink(destino):
        raise ValueError(
            "destino symlink no se sobrescribe: "
            + destino)
    incluidos, excluidas = recolecta(raiz, destino)
    datos_manifiesto = (
        json.dumps(manifiesto(incluidos, excluidas),
                   ensure_ascii=False, indent=2,
                   sort_keys=True) + "\n").encode()
    if contenido_privado(datos_manifiesto):
        raise ValueError("PUBLICO.json con privado")
    os.makedirs(os.path.dirname(
        os.path.abspath(destino)), exist_ok=True)
    # Modo determinista por contenido, no por
    # FS: extraer con zipfile pierde el bit
    # ejecutable y la reconstruccion diferia
    # del embarcado. ELF va 755, resto 644.
    entradas = [
        (rel, datos, datos[:4] == b"\x7fELF")
        for rel, _ruta, datos in incluidos]
    entradas.append(
        (MANIFIESTO_PUBLICO, datos_manifiesto, False))
    entradas.sort(key=lambda x: x[0])
    # DIS-001: temp mismo dir + fsync + replace
    # atomico; destino symlink ya vetado arriba.
    fd_tmp, ruta_tmp = tempfile.mkstemp(
        dir=os.path.dirname(
            os.path.abspath(destino)),
        prefix=".void-tmp-", suffix=".zip")
    try:
        with os.fdopen(fd_tmp, "wb") as f_tmp, \
                zipfile.ZipFile(
                f_tmp, "w", zipfile.ZIP_DEFLATED,
                compresslevel=9) as z:
            for rel, datos, ejecutable in entradas:
                z.writestr(_info(rel, ejecutable), datos)
            f_tmp.flush()
            os.fchmod(f_tmp.fileno(), 0o644)
            os.fsync(f_tmp.fileno())
        os.replace(ruta_tmp, destino)
    except BaseException:
        try:
            os.unlink(ruta_tmp)
        except OSError:
            pass
        raise
    datos_zip = open(destino, "rb").read()
    return {
        "version": VERSION,
        "destino": os.path.abspath(destino),
        "bytes_zip": len(datos_zip),
        "sha256_zip": hashlib.sha256(
            datos_zip).hexdigest(),
        "archivos_incluidos": len(incluidos) + 1,
        "bytes_incluidos": sum(
            len(d) for _, _, d in incluidos)
            + len(datos_manifiesto),
        # Estable entre operador y extraccion
        # limpia: siempre las conocidas, esten
        # o no en el arbol que empaqueta.
        "privadas_excluidas": sorted(
            PRIVADAS_CONOCIDAS),
    }


def audita_zip(ruta):
    # Metadatos zip fail-closed (prefijo PEM,
    # comentario, extra local/central, trailing,
    # cifrado, zip64) en la fuente unica, mas
    # colisiones case/NFC y contenido.
    error = _puerta.audita_zip_metadatos(ruta)
    assert error is None, error
    with zipfile.ZipFile(ruta) as z:
        nombres = z.namelist()
        import unicodedata as _ud
        _norm = [_ud.normalize("NFC", n).casefold()
                 for n in nombres]
        assert len(_norm) == len(set(_norm)), \
            "zip con colision case/NFC"
        assert nombres == sorted(nombres), \
            "zip no determinista en orden"
        assert len(nombres) == len(set(nombres)), \
            "zip con nombres duplicados"
        for info in z.infolist():
            nombre = info.filename
            assert nombre.startswith("void/"), nombre
            rel_zip = nombre[len("void/"):]
            assert rel_zip and "\\" not in rel_zip \
                and not rel_zip.startswith("/") \
                and ".." not in rel_zip.split("/"), \
                f"ruta insegura en zip: {nombre}"
            modo = info.external_attr >> 16
            assert modo in (0o644, 0o755), \
                f"modo raro/symlink en zip: {nombre}"
        assert "void/" + MANIFIESTO_PUBLICO in nombres
        mani = json.loads(z.read(
            "void/" + MANIFIESTO_PUBLICO))
        assert mani["version"] == VERSION
        esperados = {"void/" + e["ruta"]
                     for e in mani["archivos"]}
        esperados.add("void/" + MANIFIESTO_PUBLICO)
        assert set(nombres) == esperados, (
            set(nombres) ^ esperados)
        for nombre in nombres:
            rel = nombre[len("void/"):]
            assert not es_privada(rel), nombre
            datos = z.read(nombre)
            assert not contenido_privado(datos, rel), nombre
        for e in mani["archivos"]:
            datos = z.read("void/" + e["ruta"])
            assert len(datos) == e["bytes"], e["ruta"]
            assert hashlib.sha256(datos).hexdigest() \
                == e["sha256"], e["ruta"]
    return mani


def _interrumpe(signum, frame):
    raise KeyboardInterrupt


def main(argv):
    signal.signal(signal.SIGTERM, _interrumpe)
    destino = argv[1] if len(argv) > 1 else os.path.join(
        os.path.dirname(RAIZ),
        f"void-publico-v{VERSION}.zip")
    if len(argv) > 2 or (len(argv) > 1 and argv[1].startswith("-")):
        print(json.dumps(
            {"ok": False,
             "error": "uso: hace_paquete_publico.py "
                      "[destino.zip]"},
            ensure_ascii=False))
        return 2
    try:
        resultado = construye(destino)
        audita_zip(destino)
    except KeyboardInterrupt:
        # DIS-001 atomico: destino previo se
        # preserva, solo muere el temporal.
        pass
        print(json.dumps(
            {"ok": False, "error": "interrumpido"},
            ensure_ascii=False))
        return 130
    except (OSError, ValueError, AssertionError) as e:
        print(json.dumps(
            {"ok": False, "error": str(e)},
            ensure_ascii=False))
        return 1
    resultado["ok"] = True
    print(json.dumps(resultado, ensure_ascii=False,
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
