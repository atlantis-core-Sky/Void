# parche-fd7: spec de los 7 parciales fd

Spec propuesta, no parche medido. Ningún id se canta
cerrado sin parche integrable, canario y re-procesamiento
completo de auditor. Evidencia tomada de casos-fd48.json
base v194 y del recibo v202; donde no hay medición se
marca hueco explícito y no se inventa número.

Estado de spec por id: FD-031, FD-032, FD-033, FD-034 y
FD-022 listos pa' spec con escenario observado. FD-035 y
FD-045 con hueco de medición: spec de diseño sí, cierre
no hasta medir.

## FD-031 sockaddr

Escenario: ELF crudo hace bind y listen en 127.0.0.1,
127.0.0.2 y 0.0.0.0, y connect a .2 sale bien. El
programa VOID no puede porque la plantilla y la política
pinean destino, pero queda residual de defensa en
profundidad si el ELF no es el de signos firmados.
Frontera que falta: el sockaddr no queda pineado en el
kernel para todo proceso del árbol, solo en la plantilla.
Parche propuesto: pin exacto de sockaddr destino en la
política BPF o netns sin loopback amplio, con veto a
bind 0.0.0.0 y a 127.0.0.0/8 salvo 127.0.0.1 exacto.
Prueba antes: caso FD-031 observado, bind amplio OK en
ELF crudo.
Prueba después: bind 127.0.0.2 y 0.0.0.0 vetan con errno
declarado, bind 127.0.0.1 exacto sigue, cliente .1 entra.
Canario: FD-005 legítimo sigue no roto y FD-031 veta en
60 de 60 repeticiones.
Rollback: retirar pin de sockaddr y declarar residual
defensa en profundidad otra vez.

## FD-032 sockaddr red6

Escenario: red6 bind :: sale bien y connect externo a .2
sale bien; bind externo sigue EPERM. BPF pinea familia
en socket pero no sockaddr, y no hay netns.
Frontera que falta: sockaddr IPv6 no pineado, :: equivale
a todas las interfaces.
Parche propuesto: pin exacto ::1 en política, veto a
bind :: y a connect fuera del destino pineado, o netns
con solo loopback.
Prueba antes: caso FD-032 observado, bind :: OK.
Prueba después: bind :: veta, bind ::1 exacto sigue,
connect a destino no pineado veta.
Canario: casos red6 legítimos siguen y FD-032 veta 60/60.
Rollback: retirar pin IPv6 y declarar residual.

## FD-033 llave externa

Escenario: llave_externa_valida en voidc.py solo exige
primer octeto 1 a 223, puerto no cero y expiración e id
no cero. Empacan 127.0.0.2, 127.1.2.3, 10.0.0.1,
192.168.1.1 y 169.254.169.254. Confirmado estáticamente.
Frontera que falta: la validación de forma no es pin de
destino; la barrera real debe ser destino exacto pineado
en otro sitio y hoy no está demostrado por id.
Parche propuesto: llave externa solo acepta destino
exacto pineado por capacidad, con veto a loopback salvo
127.0.0.1 declarado, privados, link-local y metadata
169.254.169.254 salvo pin explícito firmado.
Prueba antes: empaque OK de las cinco direcciones de
arriba, medido estáticamente contra la función.
Prueba después: las cinco vetan sin pin, destino pineado
exacto empaca, mutación de un octeto veta.
Canario: externa legítima pineada sigue y FD-033 veta
60/60 con mutaciones por octeto.
Rollback: volver a validación de forma declarando que
no es frontera de destino.

## FD-034 IPv6 especial

Escenario: empaque OK declarado para ULA, documentación,
NAT64 y 6to4, controles rechazados. 64:ff9b::7f00:1 y
2002:7f00:1::1 embeben 127.0.0.1, así que un traductor
podría llegar a loopback IPv4.
Frontera que falta: direcciones de traducción y
documentación no vetadas ni declaradas con análisis de
traductor.
Parche propuesto: veto a NAT64 64:ff9b::/96 y 6to4
2002::/16 cuando embeben loopback, privado o link-local,
y veto o pin explícito para ULA y documentación.
Prueba antes: caso FD-034 declarado empaque OK.
Prueba después: NAT64 y 6to4 con loopback embebido
vetan, IPv6 pública pineada sigue, mutación del IPv4
embebido a público sin pin también veta.
Canario: red6 legítima sigue y FD-034 veta 60/60.
Rollback: retirar veto de traducción declarando residual
con traductor.

## FD-022 co-otorgamiento

Escenario: hilo escribe HIJO por el fd del padre y lo
cierra; el servidor recibe HIJO, números 3, 77 y -9.
Es comportamiento POSIX esperado en sí, el riesgo es
combinado con revocación.
Frontera que falta: semántica declarada de herencia de
fd por hilo con procedencia compartida y cerrojo, o veto.
Parche propuesto: procedencia compartida con cerrojo
entre hilos y revocación atómica respecto a escritura,
o veto a usar fd heredado tras revocación. Ver
FD-043-REV, alias histórico FD-043.
Prueba antes: caso FD-022 observado, escritura por fd
ajeno llega.
Prueba después: escritura antes de revocar llega,
escritura después de revocar veta en todas las
repeticiones con barrera sincronizada.
Canario: hilo legítimo sin revocación sigue y FD-022
con revocación veta 60/60.
Rollback: volver a semántica POSIX sin cerrojo declarando
riesgo combinado con revocación.

## FD-035 revocación selectiva

Escenario: revocar clave A no debe matar B ni dejar A
viva.
Frontera que falta: hueco explícito de medición. El caso
dice no consta, variante nueva, y el recibo lo agrupa
entre 7 parciales sin parche medido integrable.
Parche propuesto: tabla de procedencia por clave con
revocación atómica por id, sin tocar claves hermanas.
Prueba antes: hueco, no hay medición en el paquete.
No se inventa número.
Prueba después: A revocada veta, B sigue escribiendo,
en 60 de 60 con barrera sincronizada.
Canario: dos claves vivas sin revocar siguen y FD-035
cumple 60/60 tras medir.
Rollback: volver a revocación global declarando que
mata hermanas o deja viva la revocada, según se mida.
Estado: spec de diseño lista, cierre bloqueado por
medición.

## FD-045 DNS rebinding

Escenario: rebinding extremo a extremo, segunda
respuesta loopback para el mismo nombre.
Frontera que falta: hueco explícito de medición de
consumidor. El caso dice no consta como consumidor y el
recibo lo agrupa entre 7 parciales.
Parche propuesto: pin de resolución por nombre con
validación de cada respuesta, veto a segunda respuesta
loopback o privada si la primera fue pública, y TTL
acotado sin re-resolver a destino distinto.
Prueba antes: hueco, no hay medición de consumidor en
el paquete. No se inventa número.
Prueba después: primera respuesta pública pineada
sigue, segunda loopback veta, en 60 de 60.
Canario: DNS legítimo estable sigue y FD-045 veta 60/60
tras medir.
Rollback: volver a resolver sin pin declarando residual
rebinding.
Estado: spec de diseño lista, cierre bloqueado por
medición.
