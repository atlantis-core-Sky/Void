# void — trabajo paralelo auditoria v177

Objetivo: avanzar sin pisarnos. DK principal sigue v178 reproducibilidad y luego frontera de seguridad: sandbox obligatorio en compuerta corre, seccomp exacto, red namespace, despliegue no escribible por uid servicio, handles fd y confinamiento READFILE/WRITEFILE.

## Tu carril, en copia separada
No edites el arbol principal de DK. Trabaja sobre copia del paquete publico v177 y entrega parche/diff + pruebas + recibo por hallazgo.

1. JWT ES256: parser JSON estricto, rechazar duplicados/escapes ambiguos/claims anidados como sustitutos, low-s, aud/kid/vida maxima segun diseno existente.
2. SCIM: loopback estricto, sin proxy de entorno, anti-replay durable fail-closed, expiracion revalidada antes PATCH, token vacio rechazado.
3. Ceremonia raiz: testigos fijados fuera de transcripcion, verificacion rechaza testigos propios/refirma.
4. GPU efimero: flock/atomicidad un solo uso, recibo firmado no FNV.
5. IdP: autenticacion cliente, timeouts/slowloris, estado faltante fail-closed sin resurreccion, reto no interferible.
6. Manifiesto: cobertura todo ejecutable SHA-256 completo, frescura anti-rollback.
7. Enlazador: cerrar evasiones verifica_cuerpo y manifiesto firmado en enlace.

## Entrega por hallazgo
- Reproduccion antes del parche.
- Parche minimo.
- Prueba despues y regresion afectada.
- Archivos tocados y conflictos posibles.
- Limites honestos, sin declarar cerrado sin recibo.

Nada de caracteristicas nuevas. No tocar politica/servicio/compuerta, compilador, READFILE/WRITEFILE ni TLS: ese carril es de DK principal.
