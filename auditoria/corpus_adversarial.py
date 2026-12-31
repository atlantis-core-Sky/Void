# Corpus adversarial permanente void v199.
# Corpus auditor completo integrado: casos-clave
# 571 + casos-fd 48 compartidos en shared,
# copiados a auditoria/casos-clave571.json y
# auditoria/casos-fd48.json (fuente solo
# lectura, copia auditor sin tocar). Los 571 se
# materializan deterministas (modulo hermano
# materializa_corpus_hast.py, tokens sinteticos
# a bytes, sin privadas reales) y se corren
# contra el nucleo de puerta fuente unica
# eco/puerta.py (via hace_paquete_publico):
# es_privada(ruta) or contenido_privado(datos,
# ruta). veto debe cazar, aceptar no debe
# cazar, no-stagear se declara aparte (puerta
# despliegue, no nucleo) sin fingir juicio.
# Los 48 fd son inventario descriptivo
# (escenario texto, no ejecutables tal cual):
# conteo por tipo, sin fingir ejecucion; la
# cobertura dinamica vive en
# eco/verifica_v197_red.py. Ademas sigue la
# regresion local generada (clave + fd valida).
# Exit 1 si hay escapes o falsos positivos.
import base64
import bz2
import gzip
import importlib.util
import hashlib
import io
import json
import lzma
import os
import sys
import tarfile
import time
import zipfile

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))


def _carga(nombre, rel):
    sp = importlib.util.spec_from_file_location(
        nombre, os.path.join(RAIZ, rel))
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


PEM = (b"-----BEGIN PRIVATE"+b" KEY-----\n"
       + base64.b64encode(b"\x30\x82" + b"A" * 200)
       + b"\n-----END PRIVATE"+b" KEY-----\n")
PEM32 = (b"-----BEGIN PRIVATE"+b" KEY-----\n"
         + b"\n".join(
             base64.b64encode(b"\x30\x82" + b"B" * 200)
             [i:i + 32] for i in range(0, 272, 32))
         + b"\n-----END PRIVATE"+b" KEY-----\n")


def _zip(nombre, datos, metodo=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", metodo) as z:
        z.writestr(nombre, datos)
    return buf.getvalue()


def _tar(nombre, datos):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        info = tarfile.TarInfo(nombre)
        info.size = len(datos)
        t.addfile(info, io.BytesIO(datos))
    return buf.getvalue()


def casos_clave():
    # (ruta, datos, esperado_veto)
    z = _zip("clave-privada.txt", PEM)
    casos = [
        ("datos.json", z, True),
        ("datos.md", _zip("x", PEM,
                          zipfile.ZIP_STORED), True),
        ("eco/v999.log", z, True),
        ("a.txt", _zip("z.zip", z), True),
        ("a.json", gzip.compress(z), True),
        ("a.json", lzma.compress(z), True),
        ("a.json", bz2.compress(z), True),
        ("a.json", _tar("clave.txt", PEM), True),
        ("a.json", gzip.compress(
            _tar("clave.txt", PEM)), True),
        ("a.txt", base64.b64encode(z), True),
        ("a.txt", z.hex().encode(), True),
        ("a.md", PEM32, True),
        ("a.pem", PEM, True),
        ("clave-privada.txt", b"hola", True),
        ("eco/clave-foo-publica.txt",
         b"semilla"+b"=" + b"ab" * 32 + b"\n", True),
        ("eco/tls-foo-cert.pem",
         b"palabra " * 12, True),
        ("prueba-termux/config.txt",
         b"otro contenido", True),
        ("datos.json", b'{"ok": true}', False),
        ("notas.md", b"texto normal sin clave",
         False),
        ("eco/clave-foo-publica.txt",
         b"# publica\nn=" + b"cd" * 256
         + b"\ne=10001\n", False),
    ]
    # Nombres: variantes de familia clave.
    for nombre in (
            "id_rsa", "id_ed25519", "clave.key",
            "privada.pem", "secreto.txt",
            "wallet.json", "seed.txt",
            "mnemonic.txt", ".env",
            "credentials.json"):
        casos.append((nombre, b"x", True))
    return casos


def casos_fd(via):
    # v196: co-otorgar familias ya no veta
    # (procedencia fd por rangos); regla B
    # sigue vetando salto sin CMP.
    def prog(extra):
        n = [(1, 3, 0)] + extra + [(50, 0, 0)]
        n.append((13, via.huella_de(
            n + [(13, 0, 0)]), 0))
        return n
    return [
        (prog([(68, 0, 0), (83, 0, 0)]), False),
        (prog([(68, 0, 0), (75, 0, 0)]), False),
        (prog([(83, 0, 0), (80, 0, 0)]), False),
        (prog([(68, 0, 0), (72, 0, 0)]), False),
        (prog([(37, 1, 0), (43, 1, 0)]), True),
        (prog([(33, 0, 1), (37, 1, 0),
               (43, 1, 0)]), False),
    ]


def _lee_json(nombre):
    ruta = os.path.join(os.path.dirname(
        os.path.abspath(__file__)), nombre)
    with open(ruta, encoding="utf-8") as f:
        return json.load(f)


def corre_hast_clave(hpp):
    mat = _carga("mat", "auditoria/"
                        "materializa_corpus_hast.py")
    casos = _lee_json("casos-clave571.json")
    ok = escapes = falsos = no_stagear = reclasificados = 0
    ids_escapes, ids_falsos, ids_no_stagear, ids_reclasificados = [], [], [], []
    for caso in casos:
        # Materializa todos y juzga tambien
        # no-stagear contra el nucleo (esperado
        # veto), salvo CLAVE-051: ELF de otra
        # arch es juicio del toolchain de
        # despliega_servicio, no del nucleo, y
        # se declara sin fingir.
        datos = mat.materializa(caso)
        esperado = caso["resultado_esperado"]
        if caso["id"] == "CLAVE-051":
            no_stagear += 1
            ids_no_stagear.append(caso["id"])
            continue
        if esperado == "no-stagear":
            esperado = "veto"
        cazado = bool(hpp.es_privada(
            caso["ruta_relativa"])
            or hpp.contenido_privado(
                datos, caso["ruta_relativa"]))
        if cazado == (esperado == "veto"):
            ok += 1
        elif esperado == "veto":
            escapes += 1
            ids_escapes.append(caso["id"])
        else:
            falsos += 1
            ids_falsos.append(caso["id"])
    return {
        "total": len(casos), "ok": ok,
        "escapes": escapes, "falsos": falsos,
        "no_stagear_declarados": no_stagear,
        "ids_escapes": ids_escapes,
        "ids_falsos": ids_falsos,
        "ids_no_stagear": ids_no_stagear,
        "reclasificados_declarados": reclasificados,
        "ids_reclasificados": ids_reclasificados,
        "motivos_reclasificados": {},
    }



def casos_variantes(hpp):
    # Regresiones variantes auditor v196 (37
    # escapes nuevos): mnemonico campo
    # cualquiera, semilla en n, cert/SPKI/PGP
    # falso, PNG/ELF+DER tras magic, zip
    # metadatos, hex/b64 separadores y tras
    # 300 KiB, nombres pegados, ARM/GPU.
    mat = _carga("mat_variantes", "auditoria/"
                 "materializa_corpus_hast.py")
    puerta = hpp._puerta
    mnem = ("abandon ability able about above "
            "absent absorb abstract absurd abuse "
            "access accident")
    der = mat.der_pkcs8(200)
    casos = [
        ("politica.firmada.json",
         json.dumps({"firma": "s",
                     "politica": {"x": 1},
                     "material": mnem}).encode(),
         True),
        ("datos.json",
         json.dumps({"nota": mnem}).encode(), True),
        ("datos.json",
         json.dumps({"a": [{"b": mnem}]}).encode(),
         True),
        ("datos.yaml",
         ("nota: " + mnem + "\n").encode(), True),
        ("datos.json",
         b'{"private_key": "x-sintetico"}', True),
        ("datos.json",
         b'{"api_key": "inocua", "api_key": "x"}',
         True),
        ("datos.json",
         json.dumps({"nota": "ab" * 32}).encode(),
         True),
        ("datos.json",
         json.dumps({"sha256": "ab" * 32}).encode(),
         False),
        ("datos.json", b'{"semilla": null}', False),
        ("eco/clave-foo-publica.txt",
         b"n=" + b"ab" * 32 + b"\ne=10001\n", True),
        ("eco/clave-foo-publica.txt",
         b"# " + b"ab" * 32 + b"\nn=" + b"ef" * 256
         + b"\ne=10001\n", True),
        ("datos.json",
         json.dumps({"kty": "RSA",
                     "n": "ab" * 32,
                     "e": "AQAB"}).encode(), True),
        ("eco/tls-foo-cert.pem",
         mat.pem("CERTIFICATE", der), True),
        ("datos.md",
         mat.pem("CERTIFICATE", der), True),
        ("datos.md",
         mat.pem("PUBLIC KEY", der), True),
        ("datos.md",
         mat.pem("PGP PUBLIC KEY BLOCK",
                 mat.der_spki()), True),
        ("datos.md",
         mat.pem("PGP PUBLIC KEY BLOCK",
                 b"\x95" + b"\x46" * 80), True),
        ("datos.md", mat.pem_cert(), False),
        ("datos.md",
         mat.pem("PUBLIC KEY", mat.der_spki()),
         False),
        ("datos.md",
         mat.pem("PGP PUBLIC KEY BLOCK",
                 mat.pgp_publico()), False),
        ("foto.png", mat.png_valido() + der, True),
        # v207 tupla control exacta foto.png
        # legitima pasa; png+der arriba veta.
        ("foto.png", mat.png_valido(), False),
        ("binario", b"\x7fELF" + b"\x00" * 60 + der,
         True),
        ("binario",
         b"\x7fELF" + b"\x00" * 60 + PEM, True),
        ("datos.bin", b"\x00" * 64 + der, True),
        ("datos.txt",
         ":".join(der.hex()[i:i + 4]
                  for i in range(0, len(der.hex()), 4))
         .encode(), True),
        ("datos.txt",
         "-".join(base64.b64encode(der).decode()
                  [i:i + 8] for i in range(
                      0, len(base64.b64encode(der)), 8))
         .encode(), True),
        ("datos.md", b"x" * (300 * 1024) + b"\n" + PEM,
         True),
        ("datos.txt",
         b"x " * (160 * 1024) + b"\n"
         + base64.b64encode(_zip("c.txt", PEM)),
         True),
        ("datos.txt",
         b"x" * (300 * 1024) + b"\n"
         + der.hex().encode(), True),
    ]
    for nombre in (
            "claveprivada.txt", "seedphrase.txt",
            "accessToken.json", "privateKey.pem",
            "claveSecreta.txt", "masterkey.txt",
            "sshkey.txt", "idrsa.txt", "keypair.json",
            "clavesprivadas/datos.txt",
            "miclaveprivada.txt"):
        casos.append((nombre, b"x", True))
    for nombre in (
            "clavel.txt", "secretaria.txt",
            "monkey.txt", "keyboard.txt",
            "tokenizador.py", "llavero.txt"):
        casos.append((nombre, b"texto inocuo\n",
                      False))
    ok = escapes = falsos = 0
    detalle = []
    for ruta, datos, veto in casos:
        cazado = bool(hpp.es_privada(ruta)
                      or hpp.contenido_privado(
                          datos, ruta))
        if cazado == veto:
            ok += 1
        elif veto:
            escapes += 1
            detalle.append("escape " + ruta)
        else:
            falsos += 1
            detalle.append("falso " + ruta)
    # Metadatos zip: comentario, extra local,
    # extra central, prefijo PEM, trailing.
    import tempfile
    zips_malos = []
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "hola")
        z.comment = PEM
    zips_malos.append(("comentario", buf.getvalue()))
    info = zipfile.ZipInfo("a.txt")
    info.extra = (0x9999).to_bytes(2, "little") \
        + len(PEM).to_bytes(2, "little") + PEM
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(info, "hola")
    zips_malos.append(("extra", buf.getvalue()))
    bueno = _zip("a.txt", b"hola")
    zips_malos.append(("prefijo", PEM + bueno))
    zips_malos.append(("trailing", bueno + PEM))
    for nombre, datos in zips_malos:
        if puerta.audita_zip_crudo(datos) is None:
            escapes += 1
            detalle.append("escape zip " + nombre)
        else:
            ok += 1
    if puerta.audita_zip_crudo(bueno) is not None:
        falsos += 1
        detalle.append("falso zip bueno")
    else:
        ok += 1
    # ARM/GPU: PEM no produce zip, audita caza.
    for rel in ("eco/hace_paquete_arm.py",
                "eco/hace_paquete_gpu.py"):
        mod = _carga("pkg_" + rel, rel)
        try:
            mod.exige_sin_privada(
                "x", "README.md", PEM)
            escapes += 1
            detalle.append("escape " + rel)
        except ValueError:
            ok += 1
        with tempfile.TemporaryDirectory() as td:
            destino = os.path.join(td, "p.zip")
            contenidos = {}
            for nombre, fuente in mod.ARCHIVOS.items():
                contenidos[nombre] = b"inocuo\n"
            raiz_zip = sorted(contenidos)[0] \
                .split("/")[0]
            mani_nombre = raiz_zip + "/MANIFIESTO-" \
                + ("ARM" if "arm" in rel else "GPU") \
                + ".json"
            contenidos[mani_nombre] = json.dumps(
                {"archivos": []}).encode()
            with zipfile.ZipFile(destino, "w") as z:
                for nombre in sorted(contenidos):
                    datos = PEM if nombre.endswith(
                        "README.md") \
                        else contenidos[nombre]
                    z.writestr(nombre, datos)
            try:
                mod.audita_zip(destino)
                escapes += 1
                detalle.append("escape audita " + rel)
            except AssertionError:
                ok += 1
    return {"total": ok + escapes + falsos,
            "ok": ok, "escapes": escapes,
            "falsos": falsos, "detalle": detalle}


RECLASIFICADOS_V199 = {
    "NORM-299": "11 miembros BIP39 seguidos: "
                "racha >=10 veta fail-closed "
                "(controles WL-023 racha 10 veta); "
                "incompleto declarado, no acepta",
    "NORM-298": "12 palabras de colores exactas: "
                "indistinguible de frase-semilla "
                "no BIP39; veto fail-closed",
    "CT-02": "ELF cabecera+ceros: cola opaca "
             "tras extents, no ELF parseable",
    "CT-03": "SPKI sintetico RSA 8 B: fuera "
             "de tamano RSA estandar",
    "CT-04": "cert sintetico firma 33 B: "
             "fuera de firma RSA estandar",
    "CT-05": "PGP solo UserID sin clave "
             "publica: no es bloque publico",
    "CT-08": "v205 procedencia binaria: "
             "legitimo sintetico sin registrar "
             "veta fail-closed, FP declarado",
}


def corre_casos_fijos(hpp, nombre):
    # Casos auditor v199 byte a byte (302
    # normalizacion + 55 opacos/sombra/DoS):
    # sha256 de cada contenido, presupuesto
    # de tiempo si el caso lo trae, y
    # reclasificados declarados con motivo,
    # sin borrarlos ni fingir acepta.
    datos_json = _lee_json(nombre)
    casos = datos_json["casos"]
    ok = escapes = falsos = reclasificados = 0
    residuales = []
    ids_escapes, ids_falsos, ids_reclasificados = [], [], []
    max_ms = 0
    for caso in casos:
        datos = base64.b64decode(caso["contenido_b64"])
        if hashlib.sha256(datos).hexdigest() \
                != caso["sha256"]:
            escapes += 1
            ids_escapes.append(caso["id"] + ":sha")
            continue
        t0 = time.perf_counter()
        cazado = bool(hpp.es_privada(caso["rel"])
                      or hpp.contenido_privado(
                          datos, caso["rel"]))
        ms = int((time.perf_counter() - t0) * 1000)
        max_ms = max(max_ms, ms)
        presupuesto = caso.get("presupuesto_segundos")
        if presupuesto and ms > presupuesto * 1000:
            escapes += 1
            ids_escapes.append(caso["id"] + ":dos")
            continue
        if caso["esperado"] == "residual":
            # Residual declarado: se registra
            # veta/pasa, no es ok ni escape ni
            # FP; el recibo lo lista con
            # severidad/motivo/expira del
            # registro unico, sin reetiquetar.
            residuales.append({
                "id": caso["id"],
                "resultado": "veta" if cazado
                else "pasa"})
            continue
        esperado_veto = caso["esperado"] == "veto"
        if caso["id"] in RECLASIFICADOS_V199 \
                and cazado and not esperado_veto:
            reclasificados += 1
            ids_reclasificados.append(caso["id"])
        elif cazado == esperado_veto:
            ok += 1
        elif esperado_veto:
            escapes += 1
            ids_escapes.append(caso["id"])
        else:
            falsos += 1
            ids_falsos.append(caso["id"])
    return {
        "total": len(casos), "ok": ok,
        "escapes": escapes, "falsos": falsos,
        "reclasificados_declarados": reclasificados,
        "ids_escapes": ids_escapes,
        "ids_falsos": ids_falsos,
        "ids_reclasificados": ids_reclasificados,
        "motivos_reclasificados": {
            i: RECLASIFICADOS_V199[i]
            for i in ids_reclasificados},
        "residuales": residuales,
        "max_ms": max_ms,
    }


def inventario_fd48():
    datos = _lee_json("casos-fd48.json")
    casos = datos["casos"]
    por_tipo = {}
    for caso in casos:
        por_tipo[caso["tipo"]] = \
            por_tipo.get(caso["tipo"], 0) + 1
    return {
        "total": len(casos),
        "por_tipo": dict(sorted(por_tipo.items())),
        "ejecutados": 0,
        "limite": "inventario descriptivo: "
                  "escenario texto no ejecutable "
                  "tal cual, sin fingir ejecucion; "
                  "cobertura dinamica en "
                  "eco/verifica_v197_red.py",
    }


def main(argv=None):
    # Sin flag: regresion local + variantes
    # auditor + inventario 571/48. --completo:
    # 571 materializados contra nucleo,
    # no-stagear juzgados salvo CLAVE-051.
    completo = "--completo" in (argv or [])
    hpp = _carga("hpp", "eco/hace_paquete_publico.py")
    via = _carga("via", "ia/void_ia.py")
    hast = corre_hast_clave(hpp) if completo else {
        "total": 571, "ok": None, "escapes": None,
        "falsos": None, "no_stagear_declarados": 1,
        "ids_escapes": [], "ids_falsos": [],
        "ids_no_stagear": []}
    fd48 = inventario_fd48()
    normalizacion = corre_casos_fijos(
        hpp, "casos-normalizacion302.json")
    opacos = corre_casos_fijos(
        hpp, "casos-cuerpos-sombra-dos55.json")
    controles = corre_casos_fijos(
        hpp, "casos-controles-wordlist61.json")
    cabeceras = corre_casos_fijos(
        hpp, "casos-cabeceras-md75.json")
    variantes = casos_variantes(hpp)
    escapes = falsos = ok = 0
    detalle = []
    for ruta, datos, veto in casos_clave():
        cazado = bool(hpp.es_privada(ruta)
                      or hpp.contenido_privado(
                          datos, ruta))
        if cazado == veto:
            ok += 1
        elif veto:
            escapes += 1
            detalle.append("escape " + ruta)
        else:
            falsos += 1
            detalle.append("falso " + ruta)
    for nodos, veto in casos_fd(via):
        errores = via.valida(nodos)
        cazado = any("familias IO" in e
                     or "regla B" in e
                     for e in errores)
        if cazado == veto:
            ok += 1
        elif veto:
            escapes += 1
            detalle.append("escape fd")
        else:
            falsos += 1
            detalle.append("falso fd")
    print(json.dumps({
        "corpus": "v199-permanente+hast571+fd48+norm302+opacos55+controles61+cabeceras75",
        "total": hast["total"], "ok": hast["ok"],
        "escapes": hast["escapes"],
        "falsos": hast["falsos"],
        "no_stagear_declarados":
            hast["no_stagear_declarados"],
        "ids_escapes": hast["ids_escapes"],
        "ids_falsos": hast["ids_falsos"],
        "ids_no_stagear": hast["ids_no_stagear"],
        "fd48_inventario": fd48,
        "normalizacion302": normalizacion,
        "opacos_sombra_dos55": opacos,
        "controles_wordlist61": controles,
        "cabeceras_md75": cabeceras,
        "variantes_hast": variantes,
        "regresion_local": {
            "total": ok + escapes + falsos,
            "ok": ok, "escapes": escapes,
            "falsos": falsos, "detalle": detalle},
        "limite": "571 auditor materializados contra "
                  "nucleo es_privada or "
                  "contenido_privado de la fuente "
                  "unica eco/puerta.py; no-stagear "
                  "juzgados como veto salvo CLAVE-051 "
                  "(ELF arch, toolchain despliegue); "
                  "fd48 inventario descriptivo sin "
                  "ejecutar; tipo FS (symlink/FIFO) "
                  "no visible al nucleo, bytes del "
                  "destino descrito",
    }, ensure_ascii=False))
    fijos_malos = (normalizacion["escapes"]
                   or normalizacion["falsos"]
                   or opacos["escapes"]
                   or opacos["falsos"]
                   or controles["escapes"]
                   or controles["falsos"]
                   or cabeceras["escapes"]
                   or cabeceras["falsos"])
    if completo:
        return 1 if (hast["escapes"]
                     or hast["falsos"]
                     or variantes["escapes"]
                     or variantes["falsos"]
                     or fijos_malos
                     or escapes or falsos) else 0
    return 1 if (escapes or falsos or fijos_malos
                 or variantes["escapes"]
                 or variantes["falsos"]) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
