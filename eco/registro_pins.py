"""Registro de pins firmado (prototipo auditor integrado v202).

Promocion humana explicita por candidato (quien, motivo,
expira). Firma del operador sobre el registro canonico
(HMAC-SHA256 en el prototipo con clave fuera de banda; en
produccion firma asimetrica con raiz offline, la clave
publica pineada fuera de banda, pendiente C10). En el
arbol v202 la puerta ademas exige integridad sha256 del
registro pineada en eco/puerta.py: editar solo el JSON
no auto-pinea. Rotacion: registro nuevo con solape,
revocados explicitos, version monotona; expirado veta.
Sin emojis.
"""
import hashlib
import hmac
import json


def promover(candidatos, aprobados, quien, motivo, expira):
    """aprobados: set de (valor, ruta, ctx) revisados por
    humano. Sin aprobacion explicita no hay pin."""
    pins = []
    for c in candidatos:
        clave = (c["valor"], c["ruta"], c["ctx"])
        if clave in aprobados:
            pins.append({**c, "estado": "pineado",
                         "quien": quien, "motivo": motivo,
                         "expira": expira})
    return pins


def _canonico(registro):
    cuerpo = {k: v for k, v in registro.items()
              if k not in ("firma", "integridad_sha256")}
    return json.dumps(cuerpo, sort_keys=True,
                      separators=(",", ":")).encode()


def integridad(registro):
    return hashlib.sha256(_canonico(registro)).hexdigest()


def firmar(registro, clave_operador):
    return hmac.new(clave_operador, _canonico(registro),
                    hashlib.sha256).hexdigest()


def verificar(registro, firma, clave_operador, ahora,
              version_minima=202):
    if registro.get("version", 0) < version_minima:
        return "version_rollback"
    if not hmac.compare_digest(
            firma, firmar(registro, clave_operador)):
        return "firma_invalida_fail_closed"
    if registro.get("expira_epoch", 0) <= ahora:
        return "registro_expirado"
    return None


def rotar(viejo, pins_nuevos, revocados, ahora,
          vigencia=90 * 86400):
    """Solape: pins viejos no revocados y no expirados
    conviven con los nuevos; version sube siempre."""
    vivos = [p for p in viejo.get("pins", [])
             if p.get("expira", 0) > ahora
             and (p["valor"], p["ruta"], p["ctx"])
             not in revocados]
    claves = {(p["valor"], p["ruta"], p["ctx"])
              for p in pins_nuevos}
    pins = pins_nuevos + [
        p for p in vivos
        if (p["valor"], p["ruta"], p["ctx"]) not in claves]
    return {"version": viejo.get("version", 0) + 1,
            "emitido_epoch": ahora,
            "expira_epoch": ahora + vigencia,
            "pins": pins,
            "revocados": sorted(str(r) for r in revocados)}
