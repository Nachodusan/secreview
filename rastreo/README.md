# `rastreo` — seguimiento del dato entre funciones para CWE-22

Contesta dos preguntas sobre cada hallazgo de ruta, **sin el modelo**: ¿le llega dato de una
entrada externa real? Y si le llega, ¿pasa por una validación válida para una ruta?

Existe para dejar de marcar código que ya está arreglado. Sobre `corpus/real_llm/cases/dev` hay
144 hallazgos de CWE-22 con **2,1 % de precisión**: 68 están en mitades ya parcheadas y 49 en
sumideros que no reciben nada de afuera. D-037 ya había escrito que separarlos "pide saber de
dónde viene el dato, que es análisis de taint entre funciones, no un patrón".

**Apagado por default** (`RulesConfig.pase_profundo`) hasta pasar el holdout de `corpus/ruta2`.

## Lo que ya existía y lo que faltaba

El motor de taint ya estaba: `codeindex/ql/*/dataflow.ql` es `TaintTracking::Global` y
`llm_audit/ql/*/classic_flow.ql` ya hace taint hacia sumideros de ruta. Lo que faltaba:

- **Barreras.** `isBarrier` aparecía **cero** veces en las tres queries del repo. Un camino ya
  validado reportaba igual.
- **Restar.** El taint se usaba para *agregar* candidatos, nunca para sacar el `open()` que
  ninguna fuente respalda.

## Cómo decide

Una query (`ql/python/ruta_externa.ql`) corre dos configuraciones de taint sobre la misma base y
emite las dos respuestas en una tabla:

| ¿alcanza? | ¿sin barrera? | veredicto | qué pasa |
|---|---|---|---|
| sí | sí | `sin_validar` | se muestra |
| sí | no | `validado` | **se suprime** |
| no, y hay sumidero | — | `sin_flujo` | se muestra igual |
| no hay sumidero en esa línea | — | `sin_sumidero` | se muestra igual, con `completo=false` |
| la query no corrió | — | `no_se_pudo` | se muestra igual |

Las dos filas del medio eran una sola hasta el 2026-11-21, y eso era un defecto: la query solo
emitía filas cuando *encontraba* algo, así que "no está en el mapa" valía igual para "hay
sumidero y no le llega nada" que para "en esta línea no hay sumidero de ruta" — y las dos salían
con `completo=true`. Las reglas marcan líneas de `os.path.join`, que **no** es un sumidero de
`FileSystemAccess`, así que el segundo caso es frecuente. La query emite ahora una fila por cada
sumidero, con flujo o sin flujo, y `sin_sumidero` nace con `completo=false`:
`results/rastreo/criterio_sin_sumidero.md`.

**Suprime solo con evidencia positiva de los dos lados.** No suprime por ausencia de flujo,
aunque esos 49 `spurious` sean el premio más grande, porque "no encontré" y "no hay" son
indistinguibles desde afuera. Eso no es prudencia abstracta: al escribir los casos sintéticos, un
sumidero protegido con `secure_filename` no devolvió "llega pero validado" sino **ninguna fila**,
porque el rastreador no propaga taint por esa función. Suprimir por ausencia escondería cualquier
vulnerabilidad que pase por una función sin modelo. Es la misma política que ya tiene el agente:
un `trace_dataflow` concluyente sin camino **baja la confianza, no descarta**
(`agent/evidence.py`, `CAP_CONTRADICTED`).

## Qué cuenta como barrera, y qué no

Lo que CodeQL ya modela para `path-injection`, más dos cosas del proyecto:

- **sí**: reducir a nombre (`os.path.basename`, `secure_filename`, `.name`), y contención después
  de resolver (`startswith`, `is_relative_to`, `relative_to`, `commonpath`);
- **no**: `normpath` y `abspath` solos — colapsan `..` léxicamente, no siguen enlaces y no
  comprueban nada. Es la misma definición de `agent/specialists/path_traversal_narrow.yaml`.

### El límite de esta lista, medido: "después de resolver" no se verifica

Dice "contención **después de resolver**", y conviene ser exacto: **CodeQL acepta el `startswith`
como barrera sin comprobar que la ruta se haya resuelto antes.** Eso quedó medido al rechazar el
modo librería (D-049): en `GHSA-3cm8-v4mc-gppg`, `outfile_path.startswith(out_dir)` sobre un
`os.path.join` **sin** `abspath` corta el flujo para CodeQL, y es exactamente la guarda que el
advisory declara insuficiente —el arreglo del GHSA es agregarle el `abspath`—. Sacando la guarda
del código, los tres flujos que llegan al sumidero aparecen como `sin_barrera`; con la guarda
puesta, ninguno.

El contraste con la supresión que el pase **sí** hace hoy muestra dónde está la diferencia, y es
una diferencia que el modelo de barreras no ve:

| par | la guarda | ¿sana? | `validado` |
|---|---|---|---|
| `GHSA-hh2q-qv66-jcqg` | `re.match(r'^[A-Za-z0-9_.+-]+$', name)` | **sí**: lista blanca sin `/`, no hay traversal posible | correcto |
| `GHSA-3cm8-v4mc-gppg` | `outfile_path.startswith(out_dir)` sin normalizar | **no**: `join(dir, "../../x")` empieza con `dir` como texto | sería un falso negativo |

Las dos son, para CodeQL, "una guarda que valida una ruta". Por eso **la calidad del modelo de
barreras es el techo del derecho del pase a suprimir**, y por eso agregar fuentes es más riesgoso
que agregar ruido: sin fuente no hay flujo, y sin flujo ninguna barrera se evalúa. Las dos
supresiones que el pase hace hoy en los 57 pares se revisaron a mano con este criterio y son
correctas.

## Tres decisiones de diseño

1. **Una corrida de la query por repo**, no una consulta por hallazgo: `trace_dataflow` cuesta
   4-40 s porque levanta una JVM nueva cada vez.
2. **El pase corre DESPUÉS del triaje.** Así una sola corrida de un conjunto congelado da los dos
   brazos de la comparación y no hay que reservar dos cupos como hizo `holdout2`. El precio es
   que no ahorra llamadas al modelo. Ver `corpus/ruta2/criterio.md`.
3. **El modelo no participa.** Esto ya se intentó por el otro lado: `path_guard_evidence` le
   mostraba al modelo la evidencia de guardas y los falsos positivos en mitades corregidas
   **subieron de 27 % a 55 %**, con 14 veredictos dados vuelta a VULNERABLE en código ya
   arreglado.

## El límite que apareció al medirlo

Los corpus del proyecto guardan **solo los archivos que tocó el arreglo**: 81 de los 114 casos de
`corpus/ruta2/cases/dev` tienen un único `.py`. El rastreo interprocedural necesita el lado del
llamador, así que cuando la entrada externa vive en otro archivo no hay flujo que encontrar y
todo sale `sin_flujo`.

La query no es el problema: sobre `ghsa-hh2q-qv66-jcqg-vuln`, donde la ruta de Flask y el
sumidero están en el mismo archivo, encuentra el flujo `remote` y lo reporta bien. Pero en 2 de
cada 3 casos probados no hay nada que encontrar. Está medido y documentado en el epílogo del
plan; es la pregunta abierta antes de gastar el holdout.
