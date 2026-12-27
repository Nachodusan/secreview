# Packs de extensión del pase de rastreo

Dos packs de datos de CodeQL. Prender un modo es **pasarle el pack a la query**; apagarlo es no
pasárselo. No hay condición en el código Python que decida qué rastrea CodeQL: lo decide qué
packs están cargados, y con ninguno cargado la query corre exactamente como corría antes de que
estos packs existieran.

| pack | cuándo se pasa | qué hace |
|---|---|---|
| `base` | **siempre** | define `secreviewModo` vacío. **No es cosmético: sin él la query no corre.** Un predicado extensible sin definir no es un warning, es un error que la hace fallar entera ("extensional predicate not defined"). Hay un test que lo sostiene |
| `mcp` | con `modo_mcp=True` | los parámetros de las tools de un servidor MCP son entrada `remote`, y prende el chequeo del tope de parámetros (`Parameter[0..9]`) |

**El modo nace apagado y no se prende solo.** Es una afirmación sobre el modelo de amenazas del
repo que se está mirando —"acá la frontera de confianza son las tools del servidor"— y eso lo
decide quien audita, no el analizador. Su veredicto está pendiente del corpus MCP (ver
`COORDINACION.md`): en `ruta2/dev` hay 5 pares con servidor MCP y con 5 no se decide nada.

## Hubo un tercer pack, `libreria`, y está rechazado

Convertía los parámetros de la API pública del paquete en entrada `libreria`. Se midió sobre los
57 pares de `ruta2/dev` con un criterio escrito antes (`results/rastreo/criterio_modo_libreria.md`)
y **falló la condición dura**: suprimió un hallazgo verdadero en una mitad vulnerable
(`GHSA-3cm8-v4mc-gppg`, binwalk).

El motivo importa más que el veredicto, y vale para cualquier fuente nueva que se quiera agregar:
**ensanchar las fuentes enciende el modelo de barreras.** Sin fuente no hay flujo, sin flujo
ninguna barrera se evalúa y ninguna supresión es posible. Con fuente, cada guarda que CodeQL
considera válida pasa a poder silenciar — y CodeQL trata `startswith` como validación de ruta,
que es *el* falso negativo clásico de CWE-22. En ese par la guarda que silenció el hallazgo es
exactamente la que el advisory dice que no alcanza.

Resultado completo: `results/rastreo/modo_libreria_57.md`. Decisión: D-049. El código está en el
commit `cd8a207` si alguna vez hace falta volver a mirarlo.
