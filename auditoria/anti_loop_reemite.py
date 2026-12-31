#!/usr/bin/env python3
# anti-loop reemite-valida v204: lote de edicion, congelar
# arbol por hash, detector de mutacion, mapa de invalidacion
# archivo->secciones corregido (auditor REPORT-8dbb9a6e: v199
# 60 secciones, siempre14, puerta21/60, lote real24/60;
# mapa viejo infra-invalidaba). Desconocido o valida.py =
# todas, fail-closed. Indice se regenera por version.
import hashlib, json, os

SECCIONES = [
 "rotacion_clave","firma_manifiesto","manifiesto","cadena",
 "punto_fijo_x86","iam_es256","tls_ecdsa","tls_cadena_ec",
 "iam_scim","spec_congelada","raiz_offline","candidata_final",
 "arm_nativo","tls_ocsp","tls_stapling","tls_ocsp_signos",
 "tls_ocsp_red","tls_crl_red","tls_revocacion",
 "tls_status_v2","tls_descarga_signos","tls_general",
 "matriz_bloqueos","integracion_hast_bloqueos",
 "integracion_v183","residuales_v184","v185_medida",
 "v186_medida","v187_medida","v188_medida","v189_medida",
 "v190_medida","v191_medida","v192_medida","v193_medida",
 "v194_medida","v195_medida","v196_medida","v197_medida",
 "v198_medida","v199_medida","v200_medida","v201_medida","v202_medida","v203_medida","v204_medida","matriz_definitiva",
 "tls_ocsp_red_signos","tls_general_signos",
 "tls_aesgcm_signos","tls_aes256_signos","tls_secp384_signos",
 "tls_ed25519_signos","tls_hrr_signos","tls_ocsp_valida_signos",
 "tls_psk_signos","tls_reanuda_signos","tls_cero_signos",
 "tls_completa_signos","antireplay_restauracion",
 "cripto_tiempo_constante","ecdsa_der_flake",
 "fuzz_adversarial","reproducibilidad_limpia",
 "integracion_emerson"]
PESADAS = {"reproducibilidad_limpia","fuzz_adversarial",
 "tls_completa_signos","cripto_tiempo_constante",
 "ecdsa_der_flake"}
TODAS = set(SECCIONES)
# 14 que cualquier archivo del manifiesto invalida:
# caminan/escanean/reconstruyen paquete + firma + matriz.
SIEMPRE = {"firma_manifiesto","manifiesto","candidata_final",
 "v187_medida","v188_medida","v191_medida","v192_medida",
 "v193_medida","v194_medida","v195_medida","v197_medida",
 "reproducibilidad_limpia","integracion_emerson",
 "matriz_definitiva"}
MAPA = [
 ("confianza/valida.py", TODAS),
 ("eco/puerta.py", SIEMPRE | {
   "v186_medida","v189_medida","v190_medida","v196_medida",
   "v198_medida","v199_medida","v200_medida","v201_medida","v202_medida","v203_medida","v204_medida"}),
 ("auditoria/audita.py", SIEMPRE | {"v200_medida","v201_medida","v202_medida","v203_medida","v204_medida"}),
 ("politica/", SIEMPRE | {
   "v189_medida","v196_medida","v199_medida","v200_medida","v201_medida","v202_medida","v203_medida","v204_medida"}),
 ("arm-nativo/", SIEMPRE | {"arm_nativo","v200_medida","v201_medida","v202_medida","v203_medida","v204_medida"}),
 ("auditoria-externa/", SIEMPRE | {
   "v198_medida","v199_medida","v200_medida","v201_medida","v202_medida","v203_medida","v204_medida"}),
 ("auditoria/", SIEMPRE | {"v200_medida","v201_medida","v202_medida","v203_medida","v204_medida"}),
 ("eco/hace_paquete", SIEMPRE),
 ("eco/catalogo.eco", SIEMPRE | {
   "cadena","punto_fijo_x86"}),
 ("src/", SIEMPRE | {
   "cadena","punto_fijo_x86","spec_congelada",
   "fuzz_adversarial"}),
 ("ia/", SIEMPRE | {
   "cadena","spec_congelada","fuzz_adversarial","v200_medida","v201_medida","v202_medida","v203_medida","v204_medida"}),
 ("tls/", SIEMPRE | {s for s in SECCIONES
   if s.startswith("tls_")} | {
   "antireplay_restauracion","cripto_tiempo_constante",
   "ecdsa_der_flake"}),
 ("estable/", SIEMPRE | {
   "spec_congelada","matriz_bloqueos","v200_medida","v201_medida","v202_medida","v203_medida","v204_medida"}),
 ("RECIBO.md", SIEMPRE | {"v200_medida","v201_medida","v202_medida","v203_medida","v204_medida"}),
]

def secciones_invalidadas(archivos):
    out = set()
    for a in archivos:
        a = a.lstrip("./")
        if a.startswith("void/"):
            a = a[5:]
        for pref, secs in MAPA:
            if a.startswith(pref):
                out |= secs
                break
        else:
            return set(TODAS)
    return out

def plan_recorrida(archivos):
    secs = secciones_invalidadas(archivos)
    return {"secciones": [s for s in SECCIONES if s in secs],
      "n": len(secs), "de": len(SECCIONES),
      "pesada_final": sorted(secs & PESADAS),
      "completa": secs == TODAS}

def foto(raiz):
    f = {}
    for dp, dn, fn in os.walk(raiz):
        dn[:] = sorted(d for d in dn if d != "__pycache__")
        for n in sorted(fn):
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, raiz)
            f[rel] = (hashlib.sha256(
                open(p, "rb").read()).hexdigest(),
                oct(os.stat(p).st_mode & 0o7777))
    return f

def hash_foto(f):
    return hashlib.sha256(json.dumps(
      sorted(f.items())).encode()).hexdigest()

class Lote:
    # Editar solo en estado abierto; congelar fija hash;
    # valida solo arranca congelado y mutacion veta.
    def __init__(self, raiz):
        self.raiz = raiz
        self.estado = "abierto"
        self.foto = {}
        self.hash = None
    def congelar(self):
        self.foto = foto(self.raiz)
        self.hash = hash_foto(self.foto)
        self.estado = "congelado"
        return self.hash
    def mutados(self):
        ahora = foto(self.raiz)
        return [rel for rel in sorted(
            set(ahora) | set(self.foto))
            if ahora.get(rel) != self.foto.get(rel)]
    def puede_validar(self):
        if self.estado != "congelado":
            return False, ["lote_no_congelado"]
        m = self.mutados()
        return (not m), (["mutado:" + x for x in m] if m else [])

def veredicto_corrida(corridas, reclamo_completa):
    faltan = [s for s in SECCIONES if s not in corridas]
    if reclamo_completa and faltan:
        return {"ok": False,
          "veto": ["seccion_no_corrida:" + s for s in faltan],
          "pesada_saltada": sorted(set(faltan) & PESADAS)}
    return {"ok": True, "veto": [], "faltan": faltan}

if __name__ == "__main__":
    import sys
    print(json.dumps(plan_recorrida(sys.argv[1:]),
                     ensure_ascii=False))
