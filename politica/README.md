# void v188 — despliegue grafo medido, sandbox /work

Estado v205: vigente con sockaddr escalares seccomp e IP/puerto residual, procedencia fd, porton sendmsg y despliegue vivo solo cumple medido misma corrida; detalle en RECIBO.md.

Despliegue real medido como root en tmp con
claves frescas (`eco/verifica_v188_frente.py`):
politica v4 con `--publica-grafo` pasa
revisa/corre como uid IA mapeado; grafo
firmado con clave operador o ajena, publica
grafo ajena, misma clave operador/grafo y
config vieja sin `publica_grafo` con v4
vetan 7; grafo expirado no arranca exit 9
(`grafo_firmado vencido`, sin escuchar);
config vieja con politica v1 sigue pasando;
`publica_grafo` con `d=` rechaza el
despliegue. Sandbox: compuerta remount-ro
`/tmp`, `/dev` y `/` tambien en escritura
(WRITEFILE ya no sale de `/work` a tmpfs
efimero) y el ayudante del servicio pone
Landlock siempre, solo `/work` y `/dev`,
sin heredar lectura de `/usr` al programa.
Limites: en esta VM `red_namespace=false`
(bwrap no crea namespace de red; seccomp
cierra syscalls sin capacidad de red) y el
puerto RED se recorta a u16 en la plantilla
(destino 127.0.0.1 clavado, puerto no).

# void v186 — clave de grafo separada del operador

Politica v4 = v3 + `clave_grafo_publica_sha256`:
huella (sha256 de `n` en 256 B + `:` + `e`, la
misma de `huella_clave`) de la clave publica
del principal, clavada dentro de la politica
que firma el operador. El sobre `grafo_firmado`
se firma con la privada separada de esa clave,
no con la del operador:

```bash
# Principal: firma el grafo con su privada
# separada; la salida declara su huella pa'
# que el operador la clave en la politica v4.
python3 politica/compuerta.py firma-grafo \
  programa.signos /tmp/grafo.json \
  --principal principal-1 \
  --capacidades registro --presupuesto-ms 2000 \
  --clave-privada-grafo /ruta/grafo-privada.txt

# Operador: politica v4 (campos v3 + pin) con
# grafo_firmado = contenido de /tmp/grafo.json
# y clave_grafo_publica_sha256 = huella de
# arriba; la firma con su privada de siempre.
python3 politica/compuerta.py firma \
  politica-v4.json /tmp/politica.firmada.json \
  --privada /ruta/operador-privada.txt

# Revisa/compila/corre: en v4 la publica del
# grafo es obligatoria.
python3 politica/compuerta.py revisa \
  programa.signos \
  --politica /tmp/politica.firmada.json \
  --publica /ruta/operador-publica.txt \
  --clave-publica-grafo /ruta/grafo-publica.txt
python3 politica/compuerta.py corre \
  programa.signos \
  --politica /tmp/politica.firmada.json \
  --publica /ruta/operador-publica.txt \
  --clave-publica-grafo /ruta/grafo-publica.txt
```

Veto exit 7 en v4 si falta
`--clave-publica-grafo`, si su huella no calza
el pin firmado, o si es la misma clave que la
del operador (aunque el pin apuntara a ella y
la firma del grafo verificara): separacion de
claves forzada, no declarada. La firma del
grafo verifica con la clave grafo presentada,
nunca con la del operador en v4; el recibo
declara pin, huella presentada y
`grafo_firma_verificada` solo si firma y clave
confiable calzan. Compat: v1-v3 intactas (v3
sigue verificando el grafo con la clave del
operador y `--privada` de `firma-grafo` sigue
valiendo; `--clave-publica-grafo` se ignora
fuera de v4). Limites: el pin ata la clave,
no la identidad del principal ni su custodia;
sin HSM/ancla externa (C09/C10) quien lea una
privada firma con ella, y rotar la clave del
grafo exige politica v4 nueva firmada. El
servicio aislado pasa clave grafo desde v187
(`publica_grafo` en config) y se midio en
vivo en v188, ver arriba.

# void v185 — grafo firmado por el principal

Politica v3: ademas de la politica general
firmada, el principal firma el otorgamiento
sobre el grafo exacto (`VOID-GRAFO1` + JSON
canonico de principal, programa_sha256,
capacidades, presupuesto_max_ms y
vence_unix). `compuerta.py firma-grafo`
emite el sobre `grafo_firmado`; revisa/
compila/corre vetan si la firma no verifica,
el hash no calza, falta una capacidad pedida
en el sobre o el sobre vencio, aunque la
politica general este bien firmada. Limite:
misma clave del operador pa' politica y
grafo; clave de principal separada y ancla
externa siguen abiertas.

# Base v173 — aislamiento IA/compuerta endurecido

Base v136: politica externa de capacidades.

La llave declarada en el grafo no autoriza nada.
`LLAVE_ARCHIVO_ESCRIBIR` dentro del programa es
una declaracion de quien escribio el programa:
si una IA escribe el grafo entero, declara la
llave que quiera y el compilador, que comprueba
efecto con su llave, la deja pasar. Eso es
comprobacion estatica, no autorizacion externa
(hallazgo GPT de la auditoria v131).

Desde v136 quien autoriza es el operador, fuera
del programa: firma una politica con la privada
del aprobador (RSA-2048/SHA-256 sobre
`VOID-POL1` + JSON canonico de la politica) y
`politica/compuerta.py` verifica la firma contra
`eco/clave-publica.txt` antes de compilar o
correr nada de una IA.

## Flujo

```bash
# Operador: ajusta vence_unix a futuro cercano
# (maximo 366 dias) y firma la politica.
# La privada nunca entra a la politica ni al
# paquete publico; vive 0600 en el arbol local.
python3 politica/compuerta.py firma \
  politica/ejemplo.json /tmp/politica.firmada.json

# IA: su programa solo compila/corre si la
# politica firmada otorga todo lo que pide.
python3 politica/compuerta.py revisa \
  programa.signos --politica /tmp/politica.firmada.json
python3 politica/compuerta.py compila \
  programa.signos programa.elf \
  --politica /tmp/politica.firmada.json
python3 politica/compuerta.py corre \
  programa.signos --politica /tmp/politica.firmada.json
```

Exit 0 permite, exit 7 veto de politica (sin
compilar, sin correr, salida intacta), exit 9
politica o programa invalido (firma que no
verifica, politica vencida, huella que no calza).
La salida es un recibo JSON: sha256 del programa,
capacidades pedidas, capacidades otorgadas,
destino externo exacto si lo hay y motivos del
veto nombrando la capacidad no otorgada.

## Que decide la politica

- `agente`: la politica es pa' un agente
  nombrado; otro agente, veto.
- `capacidades`: lista cerrada, denegar por
  defecto. Pedir es declarar la llave o usar el
  efecto: declarar `LLAVE_ARCHIVO_ESCRIBIR` sin
  usarla ya pide `archivo.escribir`.
- `externa_destinos` / `externa6_destinos`:
  destino exacto `ip:puerto:id` clavado en la
  llave EXTERNA/EXTERNA6. Otorgar `externa` no
  basta: el destino tiene que estar listado.
- `max_nodos` y `vence_unix` (maximo 366 dias):
  presupuesto y caducidad de la autorizacion.

Capacidades: arena, registro, simd, hilo,
tiempo, azar, humano.aprueba, sesion.revocar,
disco.leer, disco.escribir, archivo.leer,
archivo.escribir, red, red6, red.leer, externa,
externa6.

`corre` ejecuta solo tras permitir, en un cwd
temporal vacio: el programa no hereda el cwd
del operador ni sus archivos.

## Limites honestos

- La compuerta directa es la frontera solo si
  el operador ruta a la IA por ella; v173 deja
  el despliegue endurecido de abajo pa' que la
  IA no tenga el compilador en su cuenta ni
  pueda llamarlo directo.
- La firma es la del aprobador demo local sin
  HSM; leer `eco/clave-privada.txt` permite
  firmar politicas. Produccion: clave dedicada
  offline/HSM (bloqueo C10 sigue).
- La politica decide capacidades y destino, no
  el contenido: un programa con `archivo.leer`
  otorgado lee lo que su llave ya confinaba al
  cwd. Argumentos y datos de entrada siguen
  siendo responsabilidad del operador.
- Sin op nuevo ni programa de catalogo nuevo
  en v173: catalogo sigue 168 programas y la
  cuenta de signos intacta. Verificacion en
  `eco/verifica_v173.py` y las insignias de
  politica/aislamiento en
  `confianza/valida.py` completo.


## v173 servicio aislado endurecido

La compuerta sola no basta si la IA tiene shell
en la misma cuenta o el bundle es legible:
v140 corria el servicio como root sobre un
bundle 0755/0644 con socket 0666 y la IA podia
llamar `voidc-auto` directo. Desde v173 el
unico camino es el despliegue endurecido que
stagea el operador como root:

```bash
# Operador: firma la politica y despliega a un
# destino nuevo con uid_servicio dedicado
# distinto del uid IA y grupo gid_ia.
python3 politica/despliega_servicio.py \
  --destino /srv/void-servicio \
  --politica /ruta/politica.firmada.json \
  --publica eco/clave-publica.txt \
  --uid-servicio 10001 --gid-ia 10002 \
  --agente-uid 10002 --agente-nombre ia-externa

# Operador: arranca desde el arbol desplegado.
# Root solo como supervisor minimo; o ya como
# uid_servicio si el user namespace funciona.
python3 /srv/void-servicio/servicio/politica/servicio.py \
  servidor --config /srv/void-servicio/servicio/config.json

# IA: solo programa y accion por socket Unix,
# con su propio cliente de socket.
python3 cliente.py corre programa.signos \
  /srv/void-servicio/run/servicio.sock
```

- Config v2: `uid_servicio` dedicado no-root
  distinto de todo uid IA mapeado, `gid_ia` y
  `socket_modo` solo `0660`. Config v1, socket
  0666, uid_servicio root o igual a la IA se
  rechazan al arrancar exit 9 sin escuchar.
  Ejemplo en `politica/servicio-ejemplo.json`.
- Despliegue: destino 0711 del operador,
  `servicio/` 0700 uid_servicio con
  compilador/signos/servicio.py/compuerta/
  ayudante/void_ia 0700 y config/politica/
  publica/manifiesto 0600, `run/` 2710 grupo
  gid_ia (0710 + setgid) y socket 0660 grupo
  gid_ia. Solo archivos necesarios con hash
  sha256 en el manifiesto de despliegue, sin
  privadas; destino existente o privada en el
  bundle se rechazan. Cambiar politica, config
  o codigo es redesplegar, no editar en vivo.
- Al arrancar se verifica fail-closed dueno y
  permisos exactos de dirs/archivos/socket,
  hashes del manifiesto y euid esperado.
- Supervisor: si arranca root, solo valida,
  crea el socket, fork y el hijo baja a
  uid_servicio (grupos limpios, no_new_privs)
  y atiende cliente y politica ya sin root.
  El padre root no lee politica, cliente ni
  privadas y no importa compuerta/void_ia:
  solo recibe del hijo por socketpair
  solicitudes fijas ya autorizadas
  {programa, args, capacidades} y corre
  bwrap+seccomp+prlimit con el programa bajado
  a nobody, montando copias con hash
  verificado en dir root 0700. Esto existe
  porque en esta VM el user namespace como uid
  no-root falla (uid_map Permission denied).
  Si arranca ya como uid_servicio y el user
  namespace de bwrap funciona, modo directo
  declarado; si no, fail-closed exit 9.
- Identidad por `SO_PEERCRED`: el kernel dice
  el uid; la config lo mapea a un agente. Uid
  no mapeado, rechazo exit 9 sin compilar, y
  uid fuera del grupo gid_ia ni conecta.
- La solicitud tiene campos exactos
  `{version, accion, programa, args}`. Nombrar
  `politica`, `agente` o `publica` desde el
  cliente es rechazo: eso lo fija el operador
  en la config del servicio.
- No hay accion `compila`: el ELF nunca sale
  del servicio. Solo decision o stdout/exit.
  El recibo declara `uid_servicio`,
  `uid_supervisor`, `mismo_uid` y `modo`.
- Compilar y correr van en sandbox bubblewrap:
  namespaces de montaje/pid/ipc/uts, solo
  `signos` y `voidc-auto` en solo lectura pa'
  compilar, `/work` temporal vacio, `/dev`
  minimo, sin arbol del operador, sin privadas
  ni politica, caps fuera, entorno vacio,
  limites `prlimit` y seccomp allowlist segun
  capacidades pedidas y otorgadas. Red con
  namespace si el entorno lo permite; si no,
  syscalls de red bloqueadas por seccomp salvo
  capacidad de red otorgada.
- Medido en la insignia `aislamiento_ia` de
  valida: fib 75025, adversarial veto exit 7,
  secreto del host no visible, inyeccion de
  politica exit 9, uid no mapeado y fuera de
  grupo rechazados, 20 ataques directos como
  uid IA todo EACCES (exec/leer/escribir/
  atravesar/symlink/unlink) y arranques malos
  exit 9. C42 cumple solo medido ahi y C16
  queda actualizado a este despliegue.

Limites v173: el supervisor root minimo sigue
existiendo en esta VM por el user namespace;
produccion pide cuenta de servicio dedicada
creada por el operador, despliegue en ruta no
escribible por la IA y clave de aprobador
offline/HSM (bloqueo C10 sigue). Bubblewrap y
prlimit son del sistema; sin ellos el servicio
no arranca. El sandbox no da archivos de
entrada ni devuelve archivos de salida: el
programa corre en `/work` vacio y se borra.

v180 frontera seguridad real: compuerta
corre sandbox obligatorio
bwrap+seccomp+prlimit fail-closed,
namespace de red si el host lo permite
y si no seccomp sin socket declarado,
READFILE confinado a /work, seccomp
exacto por capacidades, despliegue
root 0750/0640 no escribible por
uid_servicio, candidata 0.180-rc1,
signos 26715681 B en 168 programas +
30 fragmentos, C49 cumple solo medido,
C08..C13 siguen no_cumple.
