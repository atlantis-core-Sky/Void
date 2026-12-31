# void v144 — IAM real ligero: adaptador SCIM 2.0

Adaptador SCIM 2.0 (RFC 7644) listo pa' un proveedor real
(Entra ID / Okta con endpoint SCIM y token bearer), con la
compuerta de void enfrente: nadie toca al proveedor sin
aprobacion firmada ligada a la propuesta exacta.

Honesto: todavia no hay tenant ni credenciales del operador,
asi que C08 sigue `no_cumple`. Esto no finge proveedor real:
`servidor_referencia.py` es un servidor SCIM minimo de
referencia pa' probar el protocolo en loopback, declarado
como tal. El cierre de C08 es correr este mismo flujo contra
el tenant/Keycloak real con credenciales del operador.

## Flujo

```text
propuesta canonica (operacion acotada + base_url +
  usuario/grupo + nonce + ventana <= 3600 s)
  -> aprobacion RSA-2048/SHA-256 firmada fuera,
     ligada al hash exacto de la propuesta
     (+ politica firmada opcional por destino)
  -> GET antes (precondicion verificada)
  -> reserva anti-replay atomica (flock)
  -> PATCH real HTTP(S) al proveedor
  -> GET despues (estado deseado verificado)
  -> recibo firmado verificable (antes/despues)
```

Sin aprobacion, con otra aprobacion, expirada o reusada:
veto exit 7 sin PATCH. Si el PATCH o la verificacion fallan
tras la reserva, la aprobacion queda quemada y sale recibo
firmado de fallo: fail-closed contra replay.

Operaciones, denegar por defecto. Solo estas:

- `desactivar` — PATCH Users replace `active=false`
  (precondicion: estaba activo).
- `reactivar` — PATCH Users replace `active=true`
  (precondicion: estaba desactivado).
- `grupo_agregar` — PATCH Groups add `members [{value}]`
  (precondicion: no era miembro).
- `grupo_quitar` — PATCH Groups remove
  `members[value eq "id"]` (precondicion: era miembro).

Nada de crear/borrar usuarios, cambiar claves ni atributos
libres. Leer: por id, por filtro `userName eq "..."` (exacto,
un solo resultado) y grupo por id.

## Seguridad del cliente

- Token bearer solo de archivo 0600 o de `VOID_SCIM_TOKEN`;
  nunca se imprime ni va en propuesta/recibo.
- HTTPS obligatorio fuera de loopback, sin conectar si no.
  Base URL sin credenciales, query ni fragmento.
- Redirecciones vetadas: el token no sale a otro host.
- Timeout 1..30 s, respuesta maxima 262144 B, JSON estricto
  sin claves duplicadas; `active` no booleano o id ajeno en
  la respuesta es fail-closed.
- Claves RSA-2048 formato void (`n`/`e`/`d` hex), privada
  0600 fuera de manifiesto y paquete. Por defecto reusa el
  par del aprobador (`eco/clave-*.txt`); en produccion
  separar aprobador y recibo con `genera-claves` y guardar
  las privadas fuera del arbol, ideal HSM (C10 sigue abierto).
- Firmar en Python no es tiempo constante y no hay HSM:
  mismo nivel declarado que el resto de firmas del operador.

## Uso contra proveedor real

El operador pone la base URL SCIM de su tenant, p. ej. la
que Entra/Okta le den pa' su app de aprovisionamiento, y el
token en un archivo 0600. Nada de eso vive en el repo.

```bash
cd ~/workspace/void
# 1. leer (confirma id exacto antes de proponer)
python3 iam-real/scim.py leer \
  --base-url https://proveedor.example/scim/v2 \
  --token-archivo ~/scim-token.txt \
  --user-name persona@ejemplo.com
# 2. propuesta acotada (ventana 900 s por defecto)
python3 iam-real/scim.py propuesta \
  --base-url https://proveedor.example/scim/v2 \
  --operacion desactivar --usuario-id ID_DEL_PROVEEDOR \
  --user-name persona@ejemplo.com \
  --salida propuesta.json
# 3. aprobacion firmada (paso humano/politica externa)
python3 iam-real/scim.py aprueba \
  --propuesta propuesta.json --salida aprobacion.json
# 4. ejecuta: GET -> reserva -> PATCH -> GET -> recibo
python3 iam-real/scim.py ejecuta \
  --propuesta propuesta.json \
  --aprobacion aprobacion.json \
  --token-archivo ~/scim-token.txt \
  --registro ~/void-scim-usados.json \
  --recibo recibo.json
# 5. cualquiera verifica el recibo con la publica
python3 iam-real/scim.py verifica-recibo \
  --recibo recibo.json
```

Politica externa opcional, firmada por destino:
`firma-politica --base-url URL --operaciones desactivar,...`
y pasar `--politica politica.json` a `ejecuta`; operacion o
destino fuera de la politica veta aunque haya aprobacion.

Notas de proveedor: Entra y Okta aceptan PATCH `active`
booleano y membresia de grupo en este subset, pero cada
tenant puede exigir atributos extra, paginacion o ids con
formato propio; eso se mide contra el tenant real, no se
promete de prosa. Si el proveedor devuelve 204 en PATCH, el
GET de verificacion manda igual.

## Servidor de referencia (solo prueba)

Subset declarado: `GET /ServiceProviderConfig`,
`GET /Users/{id}`, `GET /Users?filter=userName eq "..."`,
`PATCH /Users/{id}` replace active bool,
`GET /Groups/{id}`, `PATCH /Groups/{id}` add/remove members.
Bearer exigido, solo loopback, cuerpo maximo 65536 B, estado
JSON en archivo del operador persistido tras cada PATCH.
No es Entra, Okta ni Keycloak y no cierra C08.

## Verificacion

```bash
python3 eco/verifica_v144.py
```

Flujo feliz desactivar/reactivar/grupo, vetos sin cambio en
el proveedor (sin aprobacion, otra, replay, expirada,
politica, operacion no listada, HTTPS no-loopback, token
0644), token malo 401 sin quemar la aprobacion, usuario
inexistente, respuesta malformada/enorme fail-closed,
recibo alterado rechazado, punto fijo x86 y ARM en
simulador, catalogo/manifiesto/paquete/auditoria.
