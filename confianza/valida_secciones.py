#!/usr/bin/env python3
# Runner valida por secciones reanudable v205.
# Cada seccion en subproceso, checkpoint JSON,
# progreso timestamp/flush, timeout por seccion,
# reintento acotado solo firmas infra conocidas,
# fail-closed codigo/determinista. Sin emojis.
import datetime, hashlib, json, os, pathlib, re
import secrets, subprocess, sys, time

VOID = pathlib.Path(__file__).resolve().parent.parent
WORK = pathlib.Path(os.environ.get("VOID_VALIDA_WORK", "/tmp/void-valida"))
WORK.mkdir(parents=True, exist_ok=True)
CHECK = WORK / "valida-secciones-checkpoint.json"
INFRA = (
    "Resource temporarily unavailable",
    "bwrap: Creating new namespace failed",
    "sin eco",
    "Connection refused",
    "Address already in use",
    "timed out",
    "TimeoutExpired",
)
# nombre -> funcion comprueba_* en valida.py
SECCIONES = [
    ("rotacion_clave", "rotacion"),
    ("firma_manifiesto", "firma"),
    ("manifiesto", "manifiesto"),
    ("cadena", "cadena"),
    ("punto_fijo_x86", "punto_fijo"),
    ("iam_es256", "comprueba_es256"),
    ("tls_ecdsa", "comprueba_tls_ecdsa"),
    ("tls_cadena_ec", "comprueba_tls_cadena_ec"),
    ("iam_scim", "comprueba_scim"),
    ("spec_congelada", "comprueba_estable"),
    ("raiz_offline", "comprueba_raiz_offline"),
    ("candidata_final", "comprueba_candidata"),
    ("arm_nativo", "comprueba_arm_nativo"),
    ("tls_ocsp", "comprueba_ocsp"),
    ("tls_stapling", "comprueba_stapling"),
    ("tls_ocsp_signos", "comprueba_tls_ocsp_signos"),
    ("tls_ocsp_red", "comprueba_ocsp_red"),
    ("tls_crl_red", "comprueba_crl_red"),
    ("tls_revocacion", "comprueba_revocacion"),
    ("tls_status_v2", "comprueba_status_v2"),
    ("tls_descarga_signos", "comprueba_descarga_signos"),
    ("tls_general", "comprueba_tls_general"),
    ("matriz_bloqueos", "comprueba_matriz_bloqueos"),
    ("integracion_hast_bloqueos",
     "comprueba_integracion_hast_bloqueos"),
    ("integracion_v183", "comprueba_integracion_v183"),
    ("residuales_v184", "comprueba_residuales_v184"),
]
for _v in range(185, 206):
    SECCIONES.append((f"v{_v}_medida",
                      f"comprueba_v{_v}_medida"))
SECCIONES += [
    ("tls_ocsp_red_signos", "comprueba_ocsp_red_signos"),
    ("tls_general_signos", "comprueba_tls_general_signos"),
    ("tls_aesgcm_signos", "comprueba_tls_aesgcm_signos"),
    ("tls_aes256_signos", "comprueba_tls_aes256_signos"),
    ("tls_secp384_signos", "comprueba_tls_secp384_signos"),
    ("tls_ed25519_signos", "comprueba_tls_ed25519_signos"),
    ("tls_hrr_signos", "comprueba_tls_hrr_signos"),
    ("tls_ocsp_valida_signos",
     "comprueba_tls_ocsp_valida_signos"),
    ("tls_psk_signos", "comprueba_tls_psk_signos"),
    ("tls_reanuda_signos", "comprueba_tls_reanuda_signos"),
    ("tls_cero_signos", "comprueba_tls_cero_signos"),
    ("tls_completa_signos", "comprueba_tls_completa_signos"),
    ("antireplay_restauracion",
     "comprueba_antireplay_restauracion"),
    ("cripto_tiempo_constante",
     "comprueba_cripto_tiempo_constante"),
    ("ecdsa_der_flake", "comprueba_ecdsa_der_flake"),
    ("fuzz_adversarial", "comprueba_fuzz_adversarial"),
    ("reproducibilidad_limpia",
     "comprueba_reproducibilidad_limpia"),
    ("integracion_emerson", "comprueba_integracion_emerson"),
]
TIMEOUT = {"manifiesto": 600,
           "reproducibilidad_limpia": 900,
           "ecdsa_der_flake": 300}

def log(m):
    print(f"[{datetime.datetime.now():%H:%M:%S}] {m}",
          flush=True)

def hash_arbol():
    h = hashlib.sha256(); n = 0
    for p in sorted(VOID.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            h.update(str(p.relative_to(VOID)).encode())
            h.update(b"\0")
            h.update(hashlib.sha256(
                p.read_bytes()).digest())
            n += 1
    return n, h.hexdigest()

HIJO = r"""
import importlib.util, os, resource, sys
# v208 supervisor limpio hijo: umask077 rlimits
# CORE0 dumpable0 no_new_privs sin secreto.
os.umask(0o077)
for _r, _v in ((resource.RLIMIT_CORE, 0),):
    try:
        resource.setrlimit(_r, (_v, _v))
    except Exception:
        pass
try:
    import ctypes as _ct
    _ct.CDLL(None).prctl(4, 0, 0, 0, 0)
    _ct.CDLL(None).prctl(38, 1, 0, 0, 0)
    _ct.CDLL(None).prctl(1, 9, 0, 0, 0)
except Exception:
    pass
sp = importlib.util.spec_from_file_location(
    "valida", "confianza/valida.py")
v = importlib.util.module_from_spec(sp)
sp.loader.exec_module(v)
nombre, fn = sys.argv[1], sys.argv[2]
signos = os.path.join(v.RAIZ, "ejemplos", "signos")
voidc = os.path.join(v.RAIZ, "ejemplos", "voidc-auto")
if fn == "rotacion":
    r = v.comprueba_rotacion()
elif fn == "firma":
    r = v.comprueba_firma_manifiesto(
        v.comprueba_rotacion())
elif fn == "manifiesto":
    r = v.comprueba_manifiesto(v.comprueba_rotacion())
elif fn == "cadena":
    r = v.comprueba_fib_y_rechazos(signos, voidc)
elif fn == "punto_fijo":
    r = v.comprueba_punto_fijo(signos, voidc)
else:
    r = getattr(v, fn)()
print("SECCION_OK", nombre, str(r)[:120], flush=True)
"""

def _bucket(n):
    # v208 cuantizacion canal encubierto: orden
    # fijo, longitud/segundos en cubetas gruesas.
    for _lim in (0, 1000, 10000, 100000):
        if n <= _lim:
            return _lim
    return 1000000

def redacta(t):
    t = re.sub(r"/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]*",
               "[ruta]", t)
    return re.sub(r"[A-Za-z0-9+/=_-]{12,}",
                  "[redactado]", t)

def corre(nombre, fn, cache, clave):
    # v208 entorno hijo allowlist: clave/token/
    # secreto/HOME no pasan.
    env = {"PATH": "/usr/bin:/bin",
           "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "TZ": "UTC"}
    env.update(
               PYTHONDONTWRITEBYTECODE="1",
               PYTHONHASHSEED="0",
               VOID_PUERTA_CACHE_FILE=str(cache),
               VOID_PUERTA_CACHE_KEY=clave)
    tope = TIMEOUT.get(nombre, 240)
    t0 = time.time()
    try:
        r = subprocess.run(
            [sys.executable, "-I", "-B", "-c", HIJO, nombre, fn],
            cwd=VOID, env=env, capture_output=True,
            stdin=subprocess.DEVNULL, close_fds=True,
            start_new_session=True, restore_signals=True,
            text=True, timeout=tope)
        salida = redacta((r.stdout + r.stderr)[-2000:])
        return r.returncode, salida, time.time() - t0
    except subprocess.TimeoutExpired as e:
        parcial = redacta(((e.stdout or b"").decode(
            "utf-8", "ignore") if isinstance(
            e.stdout, bytes) else (e.stdout or ""))
            + ((e.stderr or b"").decode(
            "utf-8", "ignore") if isinstance(
            e.stderr, bytes) else (e.stderr or "")))
        return -9, (f"TimeoutExpired {tope}s "
                    + parcial[-500:]), time.time() - t0

def main():
    reanudar = "--reanudar" in sys.argv
    estado = {}
    if reanudar and CHECK.exists():
        # v208 huecos auditor: tope tamano, claves JSON
        # duplicadas rechaza, tipos/claves exactos.
        _raw = CHECK.read_bytes()
        if len(_raw) > 262144:
            log("checkpoint >256KB, no reanuda")
        else:
            def _sin_dup(pares):
                _d = {}
                for _k, _v in pares:
                    if _k in _d:
                        raise ValueError("dup")
                    _d[_k] = _v
                return _d
            try:
                estado = json.loads(
                    _raw, object_pairs_hook=_sin_dup)
            except Exception:
                log("checkpoint JSON invalido/dup")
                estado = {}
    n, h = hash_arbol()
    log(f"arbol archivos={n} hash={h[:16]} "
        f"secciones={len(SECCIONES)} reanudar={reanudar}")
    # fail-closed: sin hash exacto/esquema exacto
    # no reanuda; extras/forjados no compensan.
    _nombres = {n for n, _ in SECCIONES}
    _sec = estado.get("secciones")
    def _entrada_ok(v):
        if not isinstance(v, dict):
            return False
        if v.get("estado") == "ok":
            return (set(v) == {"estado", "intentos",
                               "segundos"}
                    and isinstance(v["intentos"], int)
                    and not isinstance(v["intentos"], bool)
                    and 1 <= v["intentos"] <= 3
                    and isinstance(v["segundos"],
                                   (int, float))
                    and 0 <= v["segundos"] <= 3600)
        if v.get("estado") == "falla":
            return (set(v) == {"estado", "clase",
                               "intentos", "segundos",
                               "salida"}
                    and v["clase"] in ("infra", "codigo")
                    and isinstance(v["intentos"], int)
                    and 1 <= v["intentos"] <= 3
                    and isinstance(v["salida"], str)
                    and len(v["salida"]) <= 500)
        return False
    if (not isinstance(estado, dict)
            or set(estado) - {"arbol_hash", "secciones",
                              "version", "corrida_id"}
            or estado.get("version") != 208
            or not isinstance(estado.get("corrida_id"),
                              str)
            or len(estado.get("corrida_id", "")) != 32
            or estado.get("arbol_hash") != h
            or not isinstance(_sec, dict)
            or not set(_sec) <= _nombres
            or any(not _entrada_ok(v)
                   for v in _sec.values())):
        if estado:
            log("checkpoint invalido/sin hash, no reanuda")
        estado = {"secciones": {}, "version": 208,
                  "corrida_id": secrets.token_hex(16)}
    estado["arbol_hash"] = h
    estado.setdefault("version", 208)
    cache = WORK / "puerta-cache-secciones.jsonl"
    if not reanudar or not estado["secciones"]:
        cache.write_text("")
    clave = secrets.token_hex(32)
    fallas = []
    for nombre, fn in SECCIONES:
        previo = estado["secciones"].get(nombre, {})
        if previo.get("estado") == "ok":
            log(f"{nombre} ok (checkpoint)")
            continue
        intentos = 0
        while True:
            intentos += 1
            log(f"{nombre} inicio intento={intentos}")
            rc, salida, dt = corre(nombre, fn, cache, clave)
            infra = any(s in salida for s in INFRA)
            if rc == 0 and "SECCION_OK" in salida:
                estado["secciones"][nombre] = {
                    "estado": "ok", "intentos": intentos,
                    "segundos": int(dt)//10*10}
                log(f"{nombre} ok {dt:.1f}s "
                    f"intentos={intentos}")
                break
            clase = "infra" if infra else "codigo"
            log(f"{nombre} FALLA rc={rc} clase={clase} "
                f"segundos={int(dt)//10*10} longitud={_bucket(len(salida))}")
            if clase == "infra" and intentos < 3:
                time.sleep(5 * intentos)
                continue
            estado["secciones"][nombre] = {
                "estado": "falla", "clase": clase,
                "intentos": intentos,
                "segundos": round(dt, 1),
                "salida": f"rc={1 if rc else 0} longitud={_bucket(len(salida))}"}
            fallas.append(nombre)
            break
        _tmp = CHECK.with_suffix(".tmp")
        with open(_tmp, "w", encoding="utf-8") as _f:
            _f.write(json.dumps(
                estado, ensure_ascii=False, indent=2))
            _f.flush(); os.fsync(_f.fileno())
        os.replace(_tmp, CHECK)
    n2, h2 = hash_arbol()
    ok = sum(1 for n, _ in SECCIONES
             if estado["secciones"].get(n, {}).get(
                 "estado") == "ok")
    log(f"RESUMEN ok={ok}/{len(SECCIONES)} "
        f"fallas={fallas} arbol_mutado={h != h2}")
    return 0 if (ok == len(SECCIONES) and not fallas
                 and h == h2) else 1

if __name__ == "__main__":
    sys.exit(main())
