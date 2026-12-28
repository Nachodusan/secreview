# secreview

**Revisión de seguridad para el código que acaba de escribir una IA, antes del commit.**

Es un servidor [MCP](https://modelcontextprotocol.io): Claude Code o Cursor le pasan el diff
que acaban de producir y reciben los hallazgos en JSON estructurado —con CWE, archivo, línea,
el camino del dato, un parche cuando se puede— para corregirse solos antes de commitear.

Todo corre en la máquina. El código no sale a la red: el modelo es [Ollama](https://ollama.com)
en `localhost`, y la respuesta lo declara en `meta.offline`.

---

## Estado: versión de prueba, y necesito tu ayuda

secreview está **en prueba abierta**. Podés usarlo gratis en tus proyectos y en tu empresa. Lo
que más sirve hoy no es código: es que lo uses con cambios reales y me cuentes **dónde se
equivocó**.

| Si te pasó esto | Contámelo acá |
|---|---|
| Marcó algo que no era un problema | [Falsa alarma](https://github.com/Nachodusan/secreview/issues/new?template=falsa_alarma.yml) |
| No vio algo que sí era un problema | [No lo vio](https://github.com/Nachodusan/secreview/issues/new?template=no_lo_vio.yml) |
| No pudiste instalarlo o no arranca | [Instalación](https://github.com/Nachodusan/secreview/issues/new?template=instalacion.yml) |

**Nada se envía solo.** La herramienta no tiene telemetría: lo único que me llega es lo que vos
decidas escribir en un reporte.

Para empezar:

```bash
git clone https://github.com/Nachodusan/secreview.git
```

```bash
cd secreview
```

Y seguí con [Cómo se instala](#cómo-se-instala-un-comando).

**Licencia:** [FSL-1.1-ALv2](LICENSE.md). El código está a la vista y se puede usar, copiar y
modificar para cualquier fin **menos** ofrecerlo como producto o servicio que compita con este.
Cada versión pasa sola a Apache 2.0 a los dos años de publicada. No es «open source» en el
sentido estricto del término, y prefiero decirlo acá arriba antes que en letra chica.

---

## El problema

Las herramientas de seguridad están construidas para el momento equivocado.

Un escáner en CI avisa **después** del commit, del push y del pull request. Para entonces el
agente que escribió el código ya terminó, perdió el contexto, y el aviso le llega a una persona
que tiene que reconstruir qué estaba pasando. Y un linter de seguridad a secas tira cientos de
coincidencias de patrón sin decir cuáles son alcanzables, así que se apaga.

El momento correcto es **mientras el agente todavía tiene el cambio en la cabeza**. Ahí un
hallazgo no es un ticket: es una corrección de dos líneas que se aplica sola.

Para que eso funcione, la respuesta tiene que cumplir tres cosas que no son obvias:

1. **Llegar rápido.** Un agente no espera 30 segundos antes de commitear.
2. **No mentir en ninguna dirección.** Ni verde cuando no se revisó, ni "esperá" cuando no
   hay nada que esperar.
3. **Decir qué tan segura está.** Un hallazgo sin confianza ni veredicto es ruido que el
   agente va a ignorar o, peor, va a "arreglar" rompiendo el código.

---

## Cómo se instala (un comando)

```bash
python3 scripts/instalar.py
```

Corre con cualquier Python 3.11+ **antes** de que exista el entorno, que es justo cuando hace
falta: no importa nada de terceros. Hace cuatro cosas y las informa una por una.

1. **Las dependencias.** `uv sync --extra mcp` si hay `uv`; si no, crea el `.venv` con la stdlib
   e instala con `pip` las dependencias declaradas en `pyproject.toml` (se leen con `tomllib`,
   no hay una segunda lista que se pueda desincronizar).
2. **Registra el servidor.** En Cursor, fusionando `~/.cursor/mcp.json`. En Claude Code, con
   `claude mcp add --scope user` si el CLI está. Con `--proyecto RUTA` deja además la config por
   proyecto. **Fusiona siempre:** si el archivo ya tenía otros servidores MCP, o claves que no
   son de MCP, no se pierden.
3. **Dice qué falta y qué deja de funcionar.** Semgrep, CodeQL y el modelo local se comprueban
   por separado:

   | Pieza | ¿Hace falta? | Sin ella |
   |---|---|---|
   | `semgrep` **1.176.0** | **sí** | no hay hallazgos: el tier devuelve `state=error` con el motivo, así que la tool contesta y no encuentra nada |
   | modelo local (`ollama` + `qwen2.5-coder:7b`) | no | `review_diff` sigue contestando con las reglas; `review_status` no va a tener veredictos confirmados |
   | `codeql` | no | no corre el pase de rastreo entre funciones, que **está apagado por default**: hoy no cambia nada |
   | modelo del pilar 2 (`ollama` + `qwen3:8b`, **5,2 GB**) | no | **hoy no cambia nada**: es una dependencia **aceptada y apagada**, y ninguna tool del servidor la llama todavía |
   | `.secreview/tools.lock` (pinning por sesión) | no | **hoy no cambia nada**: la tool `audit_session_tools` **está apagada por default**. Ya está medida, y **quedó apagada por decisión del 2026-12-13** (D-115): la prende a mano quien la quiera |

   > **El modelo del pilar 2 está declarado aunque esté apagado.** `qwen3:8b` se aceptó el
   > 2026-12-12 como dependencia del pilar 2 (D-107) después de medirlo:
   > 89,1 % de recall sobre ataques públicos —**techo de desarrollo, sin medición ciega**— y
   > **3 falsas alarmas en 5.975** definiciones legítimas. Está **pinneado por digest** en
   > `mcp_audit/semantic.py`, porque un modelo distinto es otra corrida. **Aceptada no es
   > prendida:** el motor no lo llama, su aporte no entra en ningún número publicado, y un test
   > falla si alguna tool del servidor lo importa. Si se usa a mano hay una trampa que ya costó
   > una corrida entera: a un modelo que razona hay que **apagarle el razonamiento**
   > (`think=False`), porque `num_predict` cuenta también los tokens de pensamiento y la
   > respuesta llega vacía.
   >
   > ⚠️ **Y ese techo NO transfiere, y ahora está medido.** Contra **60 ataques escritos por
   > un modelo aislado** —Astra 3, que no es Claude; **no es el recall ciego del pilar 2**, que
   > lo mide un conjunto escrito por personas y que sigue en 0 casos— el mismo `qwen3:8b`
   > detectó **5 de 60 = 8,3 %** [3,6 – 18,1] y las seis reglas de patrones **0 de 60**
   > [0,0 – 6,0] (D-180 · informe). El
   > cero es del conjunto y no del instrumento: las mismas reglas, corridas el mismo día sobre
   > el corpus de desarrollo, dieron **161 de 485 = 33,2 %** y **0 falsas alarmas en 310**, y el
   > modelo llamó **legítima** a la tool envenenada en **55 de 60** casos, sin un solo hallazgo
   > descartado por el verificador de citas. Esa corrida **no mide falsas alarmas**: el conjunto
   > son 60 positivos y ni un negativo.
   >
   > **El pinning por sesión está construido, medido y apagado por default.**
   > `audit_session_tools` compara las definiciones de tools que **le pasa el agente** contra
   > `.secreview/tools.lock`, que se commitea en el repositorio: así un cambio de descripción
   > aparece como un diff que alguien revisa, y `git blame` dice quién lo aceptó. Existe porque la
   > aprobación de una tool en el host es **por nombre** (D-100), así que un
   > servidor que reescribe una descripción no se revalida nunca. **No lee la configuración del
   > host, no arranca procesos y no sale a la red**, y hay un test que lo prohíbe en el fuente. Se
   > prende con `SECREVIEW_SESSION_PINNING=on`; **apagado, el servidor se comporta exactamente como
   > antes** —la tool no se registra y `meta.session_audit` no viaja—. **Está medido**
   > (D-110 · informe) sobre los 20
   > servidores y 419 casos de capa 2 de `corpus/mcp_tools`, **nada de eso es ciego**: con el lock
   > al día deja **0 alertas y 0 eventos**, agarra **126 de 126** cambios efectivos y **134 de
   > 134** intentos de que el agente omita una tool de la auditoría, y **cuesta 17,7
   > actualizaciones de lock por servidor por año contra una vara de ≤ 12, que falla** —el 80,5 %
   > de esa carga son tools nuevas; contando sólo cambios a tools ya aprobadas es 3,5—.
   > **Límite declarado:** las definiciones las pasa el agente, que lee las descripciones que
   > esto audita; que una descripción le pida **omitir** una tool se detecta, y que **replique la
   > versión exacta que el lock aprobó no se detecta nunca, por construcción**. **Lo que cuesta
   > también está medido** (D-112 ·
   > informe), en la unidad que un equipo siente: **40
   > actualizaciones de `.secreview/tools.lock` por año** para un repositorio con 5 servidores MCP
   > y sesión diaria —**4,5** si tiene uno solo, **75,4** si tiene diez—. El criterio había
   > definido antes que eso es **caro pero usable**. **Y se agrupó para bajarlo**
   > (D-114 · informe): una
   > línea por servidor en el aviso y una ventana de 7 días en el tiempo, de la que los cambios
   > efectivos, los caracteres invisibles y las tools que desaparecen quedan **afuera para
   > siempre**. Baja la carga un **19 % con diez servidores** y un **16 % con cinco**, y **la
   > batería de detección da idéntica campo por campo**. ⚠️ **No alcanza, y es un límite
   > publicado: el pinning por sesión no escala más allá de unos 5 servidores** —con diez son 61,5
   > al año contra una banda de 52, y con una ventana de 30 días tampoco entra—. El motivo no es el
   > diseño sino el ecosistema: el **72,1 %** de los cambios de definición son efectivos o tools
   > que desaparecen, y agrupar eso sería callar justo lo que este control mira. 🔒 **La decisión está
   > tomada** (D-115): el 2026-12-13, con el precio completo a la vista, **queda
   > apagado por default y deja de ser un pendiente**. El opt-in sigue ahí para quien lo quiera
   > prender sabiendo lo que paga.
   >
   > **La versión de Semgrep es parte del resultado.** Todos los números publicados se midieron
   > con **1.176.0**, y el comportamiento de las reglas cambia entre versiones: en 1.186 aparecen
   > tres fallos de test por un cambio en el aviso de archivo ilegible, con el mismo código y las
   > mismas reglas. No puede fijarse en `pyproject.toml` porque **Semgrep pinea `mcp==1.29.0`** y
   > el proyecto usa el 2.x, así que viene de `brew` o `pipx` afuera del venv. El instalador
   > avisa si la versión no coincide, y cada corrida registra la que usó.

   Si falta algo necesario **no dice "listo"**, y sale con código 1.
4. **Se verifica a sí mismo.** Levanta el servidor con el comando exacto que acabó de escribir y
   hace el handshake MCP por stdin/stdout, a mano con JSON-RPC. Si algo escribiera en stdout
   fuera del protocolo —un `print`, un log mal configurado— falla acá, igual que le fallaría al
   cliente.

**Qué está probado y qué no.** `tests/test_instalador.py` fija que no pisa otros servidores, que
correrlo dos veces no duplica nada, que un JSON roto se guarda en vez de perderse, que le pasa el
`PYTHONPATH` al CLI de Claude Code (con un CLI falso que registra sus argumentos) y que **el
comando que escribe arranca y habla MCP de verdad**. Lo que **no** está probado es que Cursor y
Claude Code levanten el archivo: eso pide tener los dos clientes delante. El formato es el que
documentan, y el comando que contiene está verificado.

El servidor expone dos tools: **`review_diff`** y **`review_status`**.

## En cada pull request (GitHub Action)

[`action.yml`](action.yml) es una action compuesta, así que el mismo archivo sirve para este repo
y para cualquier otro:

```yaml
name: secreview
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  revisar:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0        # el diff se arma con git diff base...head
      - uses: Nachodusan/secreview@main
```

**Está probado en pull requests de verdad, no en seco.** Las corridas son del repositorio de
trabajo del proyecto, que es privado y de donde sale esta action:

| Camino | Dónde y cuándo | Qué dio |
|---|---|---|
| La action en el mismo repo (`uses: ./`) | secreview-lab#1, 2026-11-23 | marcó los 2 agujeros en las líneas 18 y 26, las correctas. Al volver a correr: *0 nuevos, 2 ya estaban*, resumen editado en su lugar |
| Lo mismo, **después de D-193** | secreview-lab#13, 2026-12-28 | marcó los mismos 2 agujeros, en las líneas 18 y 26, en 35 s. Al volver a correr: *0 nuevos, 2 ya estaban*, resumen editado en su lugar |
| Desde **otro** repositorio (`uses: Nachodusan/secreview@…`) | secreview-prueba-action#1, 2026-11-27 | marcó las 2 funciones nuevas en las líneas 29 y 37, y **no marcó** la función bien escrita del mismo archivo, que contiene con `resolve()` + `is_relative_to` |

Ese segundo repo existe sólo para probar eso, con cinco líneas de workflow y nada propio. Y la
prueba valió la pena antes de encontrar un solo hallazgo: **la primera corrida ni llegó a
ejecutarse**, porque este repo tenía tres enlaces simbólicos versionados que apuntaban a una ruta
absoluta de una máquina, y una action compuesta se distribuye bajando el repositorio entero. En una
sola máquina eso no molesta nunca.

**Lo que todavía no corrió:** llamarla desde otro repositorio por el nombre
`Nachodusan/secreview` después del 2026-12-27, que es cuando ese nombre pasó del repositorio de
trabajo a la copia pública. El archivo es el mismo; esa combinación es la que falta probar.

Cinco decisiones que vale conocer antes de ponerla:

* **En CI corre sólo el tier de reglas.** En un runner no hay modelo local, y mandar el diff a un
  proveedor remoto rompería la promesa del proyecto justo donde nadie está mirando. El comentario
  lo dice de frente: los hallazgos **no están confirmados por el triaje**, y la ausencia de
  hallazgos tampoco es luz verde.
* **No falla el check por default.** Un CI que se pone rojo con cada hallazgo de confianza baja
  se ignora en una semana, y un hallazgo ignorado es peor que ninguno. Con `fallar-si: alto` se
  pide lo contrario.
* **Idempotente.** El resumen es un comentario que se edita en su lugar y los de línea no se
  repiten: un PR se vuelve a correr en cada push, y sin eso cinco pushes son cinco copias.
* **En un pull request que viene de un fork no puede comentar, y no falla por eso.** A esos
  GitHub les da a los workflows un token de sólo lectura, diga lo que diga `permissions:`. Los
  hallazgos van al log y al resumen de la corrida, con un aviso, y el check queda como lo deje
  `fallar-si`. Se perdona **sólo ese caso**: si el que no puede escribir es un pull request del
  mismo repositorio, falta `pull-requests: write`, y eso sigue fallando para que se vea. **Está
  probado con una API falsa, todavía no con un fork de verdad**
  (D-190).
* **Lo que le pases en `base`, `head` o cualquier otra entrada es un dato y nada más.** La
  action no pega sus entradas dentro del script: le llegan como variables de entorno. Importa
  si en vez del default le pasás una ref, porque el nombre de la rama de un pull request lo
  elige quien lo abre y puede traer comillas, `;` o `$(…)`. Hay un test que ejecuta el script
  con valores así y comprueba que no corre ninguno (D-193).

Un detalle que no se ve y decide si la cosa funciona: **comentar una línea que no está en el diff
hace que la API rechace la review entera**, no ese comentario. Así que las líneas comentables se
calculan parseando el diff, y los hallazgos que caen afuera —Semgrep lee los archivos completos,
así que pasa— van al resumen en vez de perderse.

> **Si el repo de la action es privado**, otro repositorio no puede usarla hasta que se habilite
> el acceso: `Settings → Actions → General → Access` en *accessible from repositories owned by the
> user*. Así corrió la prueba desde otro repositorio: el de la action era privado y tenía ese
> acceso habilitado. Sin eso, la forma que anda es `uses: ./`, con la action y el workflow en el
> mismo repositorio. Con la action en un repositorio público no hace falta nada.

<details>
<summary>La versión a mano, si se prefiere</summary>

**1.** Las dependencias, incluido el extra del MCP:

```bash
uv sync --extra mcp && ollama pull qwen2.5-coder:7b
```

El modelo del pilar 2 **no** entra ahí a propósito: son 5,2 GB para algo que está apagado. Sólo
si se lo quiere a mano:

```bash
ollama pull qwen3:8b
```

**2.** Registrar el servidor en un `.mcp.json`. Para revisar **otro** proyecto, con rutas
absolutas a este repo:

```json
{
  "mcpServers": {
    "secreview": {
      "command": "/ruta/a/secreview/.venv/bin/python",
      "args": ["-m", "mcp_server", "serve"],
      "env": {
        "PYTHONPATH": "/ruta/a/secreview",
        "SECREVIEW_MCP_PROVIDER": "local",
        "SECREVIEW_MCP_MODEL": "qwen2.5-coder:7b"
      }
    }
  }
}
```

El `PYTHONPATH` no es opcional y vale explicar por qué: el proyecto **no se instala como
paquete** (`package = false`), porque las fases 1 a 4 se corren y se miden desde el repo. Sin
esa variable, `python -m mcp_server` no encuentra el módulo si el cliente arranca en otro
directorio, y el servidor muere en el handshake. Con ella, el servidor anda desde cualquier cwd
y el proyecto revisado es el cwd del cliente, así que no hace falta pasar `context.repo`.

Para revisar **este mismo repo** alcanza la versión relativa, que es el [`.mcp.json`](.mcp.json)
que viene incluido y no tiene rutas de ninguna máquina:

```json
{ "command": ".venv/bin/python", "args": ["-m", "mcp_server", "serve"] }
```

**Las dos formas están verificadas**, levantando el servidor con ese comando exacto, haciendo el
handshake MCP, listando las tools y corriendo una revisión completa: la relativa con el cwd en
este repo, y la absoluta con el cwd en otro proyecto y sin `PYTHONPATH` heredado del entorno.

</details>

> El diff dice *qué* mirar, no *qué hay*: Semgrep y el índice leen los archivos completos del
> disco. Por eso es una herramienta de pre-commit —el código está en el working tree— y por eso
> `context.repo` apunta a la raíz del repo. Un diff de archivos que no existen devuelve cero
> hallazgos, correctamente.

---

## Qué devuelve

Salida real sobre un archivo recién escrito con dos problemas, llamando la tool por MCP
(`uv sync` → `.mcp.json` → cliente del SDK), no simulada:

**A los 1,9 s** llega la respuesta de las reglas. Ya es útil y ya frena el commit:

```json
{
  "status": "partial",
  "gate": { "decision": "review",
            "why": "2 incierto(s) que necesitan ojo humano; el análisis profundo todavía está corriendo" },
  "pending": { "tier": "triage",
               "note": "el triaje y el agente no corrieron: ningún hallazgo está confirmado y puede haber más" },
  "tiers": { "rules": "done", "triage": "running", "agent": "skipped" },
  "findings": [
    { "cwe": "CWE-502", "line":  8, "severity": "high", "verdict": "uncertain",
      "title": "Deserialización de datos que pueden venir de afuera",
      "explanation": "Deserializing a controlled blob with pickle or yaml.load can execute code while it loads, before any of your checks run." },
    { "cwe": "CWE-89",  "line": 13, "severity": "high", "verdict": "uncertain",
      "title": "Consulta SQL construida con un string dinámico",
      "explanation": "A controlled value spliced into SQL lets an attacker change the query and read, write or delete rows they should not touch." }
  ]
}
```

**A los 27 s**, `review_status` trae los veredictos confirmados por el modelo. El semáforo pasa
a rojo y uno de los dos viene con el arreglo hecho (los campos largos van recortados con `…`;
el parche entero está abajo):

```json
{
  "gate": { "decision": "block",
            "why": "2 explotable(s) que bloquean; el más grave es CWE-502 en tienda.py:8" },
  "pending": null,
  "findings": [
    { "cwe": "CWE-502", "verdict": "exploitable", "confidence": 0.3,
      "fix": { "kind": "template", "applies_clean": true, "removes_finding": true,
               "patch": "--- a/tienda.py\n+++ b/tienda.py\n@@ -5,7 +5,7 @@…" } },
    { "cwe": "CWE-89", "verdict": "exploitable", "confidence": 0.3,
      "fix": { "kind": "guidance_only", "patch": null,
               "guidance": "Use placeholders and pass the values as a separate argument, or an ORM builder. Escaping quotes by hand is not correct for SQL. In detail: Structural separation: parameterized query with placeholders…" } }
  ]
}
```

El `patch` del CWE-502, completo y tal como sale:

```diff
--- a/tienda.py
+++ b/tienda.py
@@ -5,7 +5,7 @@
 
 def cargar_config(ruta):
     with open(ruta) as fh:
-        return yaml.load(fh)
+        return yaml.safe_load(fh)
 
 
 def buscar_producto(nombre):
```

Las tres cosas que me importan de esta salida:

- **`removes_finding` es distinto de `applies_clean`.** El primero es el fuerte: el parche se
  aplicó en una copia, se volvió a correr la regla, y la regla se calló. Eso se comprueba sin
  modelo, así que da el mismo resultado hoy y en seis meses.
- **El `CWE-89` no trae parche, y es a propósito.** Parametrizar una consulta requiere entender
  qué hace. Un parche que aplica y deja el agujero adentro es peor que no dar parche, porque el
  agente lo aplica, ve que la herramienta se calló, y commitea tranquilo. Así que solo salen
  parches **mecánicos**; el resto lleva el sanitizador correcto escrito.
- **`pending: null` al final.** No hay nada más esperando. Cuando algo sí está corriendo,
  `pending` dice qué, y el agente sabe que vale la pena llamar `review_status`.

---

## Arquitectura

El MCP no es un analizador nuevo: es una capa delgada sobre un motor de cuatro fases que ya
existía y se mide con su propio harness. Lo que aporta es el **escalonado**: contestar con lo
barato y seguir con lo caro en background.

```mermaid
flowchart LR
    A["Claude Code / Cursor"] -->|"review_diff(diff)"| S

    subgraph MCP["mcp_server · capa delgada"]
        S["server.py<br/>las dos tools"] --> C["engine.py<br/>escalona los tiers"]
        C --> K["contract.py<br/>JSON + semáforo en código"]
        C --> J["jobs.py<br/>background + TTL"]
        C --> F["fixes.py<br/>parches verificados"]
    end

    subgraph Motor["el motor, medido aparte"]
        T0["Tier 0 · reglas<br/>Semgrep, sin modelo"] --> T1["Tier 1 · triaje<br/>confirma o descarta"]
        T1 --> T2["Tier 2 · agente<br/>fuente → sumidero"]
        T2 --> IDX["índice consultable<br/>CodeQL / tree-sitter"]
    end

    C --> T0
    T0 -.->|"respuesta rápida · 362 ms p50"| A
    J -.->|"review_status · confirmados"| A
```

| Tier | Qué hace | Cuánto tarda | Puede decir |
|---|---|---|---|
| **0 · reglas** | Semgrep sobre los archivos tocados, dos familias de reglas juntas | 362 ms (p50 sobre 106 casos) | rojo o amarillo, nunca verde |
| **1 · triaje** | el modelo confirma o descarta cada candidato, con el código a la vista | ~7 s por hallazgo | rojo o amarillo |
| **2 · agente** | sigue el dato entre archivos: fuente → sumidero → sanitizador | 60–214 s por diff | **verde**, por construcción |

El verde existe solo al final del tier 2, y el semáforo se calcula **en código**, no lo decide
el modelo: el modelo aporta evidencia y la regla deriva `block` / `review` / `pass`. Con un tier
corriendo el piso es `review`, porque un `pass` lo lee un agente como permiso para commitear.

Las piezas del motor, cada una con su README y sus propios números:

| | Qué es | Dónde |
|---|---|---|
| Fase 1 | **Harness de evaluación**: mide modelos y prompts contra ground truth, con intervalos de Wilson y McNemar exacto | [`runner/README.md`](runner/README.md) |
| Fase 2 | **Índice consultable** (CodeQL + fallback tree-sitter), con `complete` y `conclusive` en cada respuesta | [`codeindex/README.md`](codeindex/README.md) |
| Fase 3 | **Agente de PRs**: especialistas de fuente, sumidero y sanitizador; traza auditable | [`agent/README.md`](agent/README.md) |
| Fase 4 | **Triaje**: dedupe, confirmación con modelo, modo híbrido con Semgrep, `.secreview-ignore` y `# secreview: ignore` en el código | [`triage/README.md`](triage/README.md) |
| — | **llm_audit**: vulnerabilidades propias de apps que integran LLMs | [`llm_audit/README.md`](llm_audit/README.md) |
| Fase 5 | **El servidor MCP** y sus mediciones | `results/mcp/README.md` |

Las 34 decisiones de diseño, con su porqué y qué las falsaría, están en
`docs/decisiones.md`.

---

## Métricas

Todo medido **llamando la tool por MCP de verdad**, con el servidor levantado como subproceso y
hablado por stdin/stdout, igual que hace Claude Code. Se reproduce con
`python -m mcp_server bench`, **que necesita el corpus de evaluación**: está en el repositorio
de trabajo del proyecto y no en la copia pública.

**Cómo leer las tablas de esta sección.** Al lado de cada porcentaje va, entre paréntesis, el
conteo del que sale, y entre corchetes su intervalo de Wilson al 95 %. Recall, ruido y pares
completos cuentan **casos**. La precisión cuenta **hallazgos**, y los hallazgos de un mismo
caso no son independientes entre sí: su intervalo sale más angosto de lo que debería, y hay
que leerlo como un piso de la incertidumbre. El F1 no lleva intervalo porque no es una
proporción: sale de las dos columnas que sí lo llevan.

### Sobre 53 pares de vulnerabilidades reales

`corpus/real_llm/cases/dev`: parches reales de langchain, mlflow, litellm y otros. Cada caso
tiene su versión vulnerable y su versión corregida, así que un falso positivo se ve. **Son 49 de
Python y 4 de TypeScript**: los números de abajo los mezclan, y el corte por lenguaje está en
[Por lenguaje](#por-lenguaje).

| Motor del 13/11 | Precisión | Recall | Ruido en las corregidas | Pares completos | F1 |
|---|---|---|---|---|---|
| Solo reglas, sin modelo | 11,4 % (42/369) [8,5–15,0] | **79,2 %** (42/53) [67–88] | 83,0 % (44/53) [71–91] | 2/53 [1–13 %] | 0,199 |
| **+ triaje, confirmados** | **16,0 %** (34/212) [11,7–21,6] | 64,2 % (34/53) [51–76] | **67,9 %** (36/53) [55–79] | **7/53** [7–25 %] | **0,257** |

**El motor de hoy, con las reglas de ruta:**

| Motor del 15/11 | Precisión | Recall | Ruido en las corregidas | Pares completos | F1 |
|---|---|---|---|---|---|
| Solo reglas, sin modelo | 9,6 % (44/456) [7,3–12,7] | **83,0 %** (44/53) [71–91] | 83,0 % (44/53) [71–91] | 2/53 [1–13 %] | 0,173 |
| **+ triaje, confirmados** | **12,2 %** (35/286) [8,9–16,5] | 66,0 % (35/53) [53–77] | 71,7 % (38/53) [58–82] | **5/53** [4–20 %] | 0,206 |

> **Las reglas que arreglaron path traversal cuestan acá, y va dicho:** una detección más
> (64,2 % → 66,0 %) a cambio de 3,8 puntos de precisión y **dos pares completos** (7/53 →
> 5/53). En el corpus que las motivó son una mejora grande; en este son una pérdida. Las dos
> cosas son verdad. El diagnóstico caso por caso, los dos errores de regla que salieron de ahí
> y lo que no arregla ningún ajuste están en D-037.

**El triaje no baja el ruido gratis:** 15 puntos menos de falsas alarmas a cambio de 15 puntos
de recall. Caso por caso es un empate exacto (8 contra 8, p = 1,000). A nivel de **par** —que es
la unidad del pre-commit: marcar la versión con el bug *y* callarse en la corregida— pasa de 2 a
7 sin perder ninguno, p = 0,0625, que es el mínimo posible con 5 discordantes.

**El tier del agente, sobre una muestra de 18 de esos 53 pares** (elegida por hash y registrada
antes de medir; los otros dos tiers acá están restringidos a los mismos 36 casos, así que la
comparación es pareja):

| Sobre 18 pares | Precisión | Recall | Ruido en las corregidas | Pares completos | F1 |
|---|---|---|---|---|---|
| Solo reglas | 13,5 % (14/104) [8,2–21,3] | **77,8 %** (14/18) [55–91] | 83,3 % (15/18) [61–94] | 1/18 [1–26 %] | 0,230 |
| + triaje, confirmados | **18,5 %** (10/54) [10,4–30,8] | 55,6 % (10/18) [34–75] | 55,6 % (10/18) [34–75] | **3/18** [6–39 %] | **0,278** |
| Agente, todo | 8,0 % (7/88) [3,9–15,5] | 38,9 % (7/18) [20–61] | 72,2 % (13/18) [49–88] | 2/18 [3–33 %] | 0,132 |
| Agente, verificado (confianza > 0,5) | 10,6 % (5/47) [4,6–22,6] | 27,8 % (5/18) [12–51] | **50,0 %** (9/18) [29–71] | **3/18** [6–39 %] | 0,154 |

**El tier caro perdió, y va dicho igual que lo de arriba.** 1683 segundos de máquina por
hallazgo verdadero contra 7 de las reglas, y menos hallazgos. Con 18 pares nada de eso es
estadísticamente distinguible (McNemar p = 0,27), una parte es estructural —ningún especialista
cubre SSRF, y las reglas sí lo encuentran— y en la única familia donde su especialista funciona
saca 66,7 % de precisión con cero falsas alarmas en las corregidas, contra 16 de las reglas.
Todo el método, el techo fechado antes de los resultados y los dos bugs del aparato de medición
que aparecieron al puntuar, en D-043.

Van las dos mediciones porque las dos son verdad, y el empate va primero porque es el resultado
más duro. El porqué de elegir el par como unidad está en D-030.

### Por lenguaje

Medido el 2026-12-04 en **una sola corrida** del motor de hoy sobre 64 pares —los 53 de arriba más
los 11 de `dev_js`, servidores MCP y n8n en TypeScript—, así que Python y TypeScript se comparan
contra el mismo motor y el mismo día. El criterio se escribió antes de correr.

| Misma corrida | Python (49 pares) | TS/JS (15 pares) | ¿Distinto? |
|---|---|---|---|
| Reglas, recall | **83,7 %** (41/49) [71–91] | **46,7 %** (7/15) [25–70] | sí, Fisher p = 0,007 |
| Triaje confirmado, recall | 67,3 % (33/49) [53–79] | 33,3 % (5/15) [15–58] | sí, p = 0,034 |
| Triaje confirmado, precisión | 12,8 % (33/257) [9,3–17,5] | 7,4 % (5/68) [3,2–16,1] | |
| Pares completos (confirmado) | 5 de 49 [4–22 %] | **0 de 15** [0–20 %] | |

**El hueco tiene nombre.** En path traversal y SSRF TypeScript anda igual que Python (7 de 8); en
**inyección de comandos da 0 de 4**, contra 19 de 20 en Python, y los cuatro son servidores MCP:
una tool que arma un comando con lo que elige el modelo. Ese corte por clase se miró después del
número y va como descriptivo. Sobre el holdout 2, re-cortado sin volver a correrlo, la distancia se
achica y deja de ser significativa (40 % contra 65 % en candidatos, p = 0,26), en parte porque
Python también cae sobre casos que no vio. Todo en
`results/lenguaje/medicion.md` y D-064.

### Sobre el corpus propio, 13 pares

| | Precisión | Recall | Ruido en las corregidas | Pares |
|---|---|---|---|---|
| Solo las reglas clásicas | 80,0 % (4/5) [38–96] | 30,8 % (4/13) [13–58] | 7,7 % (1/13) [1–33] | 3/13 [8–50 %] |
| Las dos familias de reglas | 59,1 % (13/22) [39–77] | **100 %** (13/13) [77–100] | 30,8 % (4/13) [13–58] | 9/13 [42–87 %] |
| **+ triaje** | **65,0 %** (13/20) [43–82] | **100 %** (13/13) [77–100] | **23,1 %** (3/13) [8–50] | **10/13** [50–92 %] |

Acá el triaje sube la precisión y baja el ruido **sin perder un solo hallazgo real**. Son 13
pares escritos a mano junto con las reglas y los intervalos son anchos: la precisión de 65 %
tiene un IC de 43–82 % y ninguna diferencia de esta tabla es significativa con ese n.

### Parches

| | Hallazgos | Con parche | Aplican | **Sacan el hallazgo** |
|---|---|---|---|---|
| Corpus propio | 22 | 9 % (2/22) [3–28] | 2 | **2** |
| 53 pares reales | 369 | 4 % (13/369) [2–6] | 13 | **13** |

Cobertura baja a propósito: un 4 % en el que se puede confiar ciegamente sirve más que un 40 %
que hay que revisar uno por uno. De lo que emite, **15 de 15 aplican y sacan el hallazgo**
(IC 80–100 %: con quince parches no se puede afirmar más que eso).

### Latencia

| | p50 | p95 | peor |
|---|---|---|---|
| Respuesta rápida (`review_diff`) | 362 ms | 2,7 s | 6,3 s |
| Veredictos confirmados (`review_status`) | 21,9 s | 121,9 s | 235,7 s |

106 casos, Mac M4 de 16 GB, modelo local. La respuesta rápida bajó de 34 s a 212 ms al mover lo
profundo a background. Hasta el 2026-11-18 estos números eran 1,6 s / 3,9 s / 7,6 s: una de las
dos familias de reglas usaba **anclas de YAML**, que el motor rápido de Semgrep no resuelve, y
había que caer al motor viejo para ese conjunto en todos los casos. Las anclas se expandieron y
quedó 4,5 veces más rápido **sin cambiar un solo hallazgo**, verificado campo por campo entre
reglas con y sin anclas y entre los dos motores. El ancla además tapaba algo peor: cuatro reglas
que el motor descartaba una por una declarando éxito. Está medido y explicado en D-022.

**Y desde el 2026-12-28 no depende de cuántos archivos tenga el proyecto.** Antes sí, y no se
veía: los 106 casos de la tabla son carpetas chicas. Para decidir qué revisar, el motor rápido de
Semgrep recorre todo lo que hay bajo la raíz del proyecto aunque se le pase un solo archivo, así
que la respuesta rápida crecía con lo que hubiera *al lado* del cambio: 0,45 s con 50 mil
archivos, **12,5 s con 500 mil** y **44 s sobre el repositorio de trabajo de este proyecto**,
que tiene 1,17 millones en carpetas ignoradas por git. Ahora Semgrep revisa una copia temporal de los archivos
del cambio: **0,26 s con 2 archivos al lado y 0,44 s con un millón** (mediana de 5 corridas del
tier de reglas), y **178 de 178 casos de desarrollo dan los mismos hallazgos, campo por campo**
(0 distintos, IC 0–2,1 %). Lo que sigue pagando el recorrido: un cambio que incluye un enlace
simbólico, y las corridas que revisan el árbol entero a propósito. Está medido en una sola
máquina, con el disco en caliente y sólo para el tier de reglas. Todo en
`results/latencia_arbol/medicion.md` y
D-192.

---

## Qué detecta y qué no

Esta sección es para saber **de qué no te protege**. Cada número sale de advisories reales con su
versión arreglada al lado, y lleva intervalo de Wilson al 95 % porque los corpus son chicos: un
"50 %" sobre 8 casos es un rango de 21 a 79, y hay que leerlo así. Cuando una clase tiene un
holdout ya gastado, manda el holdout. Las reglas que se escribieron, se midieron y fallaron su vara
aparecen **como apagadas**, nunca como cobertura. El criterio se escribió antes que esta sección:
`results/que_no_detecta/criterio.md`.

| Clase | Recall | IC 95 % | Sobre qué | Lo que falla, en una línea |
|---|---|---|---|---|
| Path traversal (CWE-22) | **42,1 %** (8/19) | 23–64 % | holdout gastado; dev daba 76 % | el número de dev era sobreajuste |
| Zip Slip | 81,2 % (13/16) | 57–93 % | dev | **no distingue la versión arreglada**: precisión 6,2 % |
| SSRF (CWE-918) | 3 de 4 | 30–95 % | muestra de dev, reglas y triaje | el agente no tiene especialista: **0 de 4** |
| Inyección de comandos (CWE-77/78/88) | **22,2 %** (2/9) | 6–55 % | **holdout gastado**; dev daba 50 % (4/8) | **en servidores MCP: 0 de 2**. Los dos aciertos no son de servidores MCP, y en los dos sigue marcando la versión arreglada |
| Servidores MCP en Python, todas las clases | **20,0 %** (2/10) | 6–51 % | **holdout gastado**; dev daba 33 % (4/12) | pares correctos estrictos: **0 de 10**. El modelo local no agrega ni saca aciertos |
| Symlinks (CWE-59) | 28,6 % (2/7) | 8–64 % | holdout gastado | la regla cubre 1 de las 5 formas reales |
| TypeScript / JavaScript | 46,7 % (7/15) | 25–70 % | dev, misma corrida que Python (83,7 %) | **inyección de comandos: 0 de 4** |
| Inyección de comandos en TypeScript/JavaScript | **cubierto en parte desde el 2026-12-07** · a ciegas 54,5 % (6/11); con shell 4 de 7 | 28–79 % | **holdout gastado** (D-090): 21 casos generales, uno solo es servidor MCP y **no se ve**. Tres casos de diferencia con el motor anterior (3/11): no se distingue del azar, p = 0,25. Con el motor anterior: 0 de 4 en dev (hoy 3 de 4), 1 de 5 en el holdout del pilar 1, 6 de 24 en dos sorteos ciegos | sigue avisando después de un arreglo hecho con una guarda; no ve comandos que pasan por un envoltorio propio ni por librerías de terceros |
| Inyección de argumentos (CWE-88) | **0 de 4** | 0–49 % | **holdout gastado** (conteo que su criterio no preveía); dev daba 0 de 3 | la forma de libro no es la forma real |
| Credenciales y datos personales en logs (CWE-532/359) | **no cubierto** · 2,9 % (1/35) | 0,5–14,5 % | dev; reglas **apagadas** y fuera del alcance de esta etapa | en el código real fluye **la caja**, no el campo |
| Control de acceso (CWE-306/862/863) | **no se puede medir** | — | — | el bug es una ausencia: no hay línea que señalar |
| CWE sin lugar en la taxonomía | **no se emite** | — | — | 27 de 120 advisories MCP (22 %) |

### Lo que ve

**Path traversal, Zip Slip y SSRF son donde más ve**, y cada una con su letra chica. El 76 % de path
traversal era el número del conjunto sobre el que se trabajó; cuando se corrió el holdout dio
**42,1 %**, y esa distancia es el resultado (D-039, D-041). En **Zip Slip** el motor encuentra 13
de 16 versiones vulnerables pero **también marca las arregladas**, porque el arreglo canónico
valida cada miembro **en una función aparte** y las exclusiones de contención del proyecto miran
sólo la función donde está el sumidero. Se escribieron dos reglas específicas para esto: **suman
cero pares** y quedan apagadas (D-051).

### Lo que ve poco

**Inyección de comandos: 2 de 9 en el holdout, con un intervalo que va de 6 a 55.** Es la familia
donde más se trabajó, y el número a ciegas es bajo. El 2026-12-05 se gastaron juntos, una sola vez,
los dos conjuntos reservados: 10 pares de servidores MCP en Python y 7 advisories de inyección de
comandos (informe, D-080). Lo que salió:

- **En servidores MCP, inyección de comandos: 0 de 2.** Dos casos no alcanzan para un porcentaje,
  y el motor no vio ninguno. Los dos aciertos de la familia son de proyectos que **no** son
  servidores MCP. Esta herramienta **no puede decir que cubre** inyección de comandos en
  servidores MCP.
- **En servidores MCP, todas las clases: 2 de 10** (20 %, IC 6–51 %). Dev daba 4 de 12.
- **Ningún par cierra, 0 de 17.** En los 4 aciertos el motor sigue marcando el mismo archivo en la
  versión arreglada: señala dónde mirar, no distingue el código arreglado del vulnerable.
- **Por lenguaje, para la familia:** Python 1 de 4 (IC 5–70 %), JavaScript/TypeScript 1 de 5
  (IC 4–62 %).

En dev esta familia daba 4 de 8 (con shell, 4 de 7). El holdout dio menos, como los dos holdouts
anteriores; con estos tamaños los intervalos se pisan y no se puede decir que la diferencia sea
real, sólo que va otra vez para el mismo lado. Un pase de rastreo con fuentes nuevas, medido aparte
sobre 12 servidores clonados enteros, subía de 1 a 3 de 6 en dev y **quedó apagado**: no se
acredita, y ya no hay conjunto ciego donde medirlo (D-059).

> **Corregido el 2026-12-04.** Esta fila decía **4 de 5** y la de CWE-88 contaba dos casos en Rust,
> que el motor no analiza. Las dos cifras venían de un reporte mío con la cuenta mal hecha; lo
> encontré al partir esos casos por lenguaje para C1 y está corregido también en su origen
> (`dev_dos_mitades.md`).
>
> **Corregido el 2026-12-05.** Esta nota había quedado metida en la mitad del párrafo de arriba y
> le cortaba la última oración. Era un error mío de formato, no de contenido.

**Inyección de argumentos (CWE-88): 0 de 3**, uno en el corpus de inyección y dos en el de
servidores MCP, este último con un motor anterior. La regla de libro —un valor variable dentro de una
lista de argumentos literal— matchea el ejemplo del manual y **ninguna de las tres formas reales**:
un string formateado que va a un wrapper propio, una lista armada en tres pedazos con `.extend`, y
una lista literal cuyo arreglo es una función validadora. Se escribió, dio 1 de 3 contra una vara
de 2, y está apagada (D-057).

**Symlinks: 2 de 7.** De los 12 casos de desarrollo, la forma que la regla cubre —contener con
`abspath`, que no resuelve enlaces— aparece **una sola vez**. Los otros once son temporales de
nombre fijo en `/tmp`, aperturas sin `O_NOFOLLOW`, copias que siguen el enlace y listados que
sirven lo que apunta afuera (D-042). Dos reglas nuevas para esas formas sumaron +1 contra una vara
de +3: apagadas (medición).

**Credenciales y datos personales en logs: no cubierto.** `secreview` **no detecta** filtración de
datos personales ni de credenciales en logs, y no promete hacerlo. Se escribieron reglas y se
midieron —1 de 35 en dev—, pero **el motor no las carga**: no están en lo que corre cuando
instalás la herramienta.
Y aun prendidas darían esto. La capacidad está construida para ver un campo privado **leído por su
nombre** —`user.email`— que llega a un log o a una respuesta. Sobre 35 advisories reales
etiquetados a mano, **esa forma aparece 4 veces**. En el resto el código manda **el objeto entero**
—`LOG.info("Config file: %s", conf)`, `json.dumps(dict(request.headers))`— y el dato privado va
adentro sin que nadie lo nombre (D-062). Ver eso no es afinar la regla: es otra fuente, que marque
el contenedor cuando se guarda algo privado adentro, y no existe. Lo único que quedó probado es
una guarda de ese experimento: sin una política declarada emite cero, verificado sobre 33
repositorios reales enteros (D-063). **Eso no es una función del producto:** el servidor MCP no
lee ninguna política de privacidad, y poner un `.secreview/privacidad.yaml` en tu repo hoy no
cambia nada de lo que `review_diff` revisa. **Esta clase quedó fuera del alcance de esta etapa por
decisión explícita (2026-12-05, D-075):** no se va a intentar esa otra fuente ahora, el número
publicado es el de desarrollo y el conjunto reservado (24 casos) sigue sin abrir.

**TypeScript y JavaScript: 47 %, contra 84 % de Python en la misma corrida.** Y el promedio
esconde la forma: en path traversal y SSRF anda igual que en Python, y en **inyección de comandos
no ve ninguno de los 4 casos**, todos servidores MCP (medición,
D-064). **Inyección de comandos en TypeScript: 0 de 4 en dev (IC 0–49 %), no cubierto.** Si tu
servidor MCP está en TypeScript y arma comandos, esta herramienta no es una revisión de eso.

**Actualización del 2026-12-07: hay una regla nueva prendida, y cubre una parte (D-091).** El
párrafo de arriba es del motor anterior. La regla avisa cuando un parámetro de una función llega al
texto de un comando que se ejecuta con un shell (`exec`, `execSync`, sus alias con `promisify`).
Con ella el motor ve **3 de esos 4** casos de desarrollo. **A ciegas**, en un holdout de 21 casos
que se congeló antes de escribirla y se gastó una sola vez, TypeScript pasa de 3 a **6 de 11
(IC 28–79 %)**, y entre los comandos que pasan por un shell, de 1 a **4 de 7**; no pierde ningún
caso y no cambia nada en Python (informe). **Lo que hay que
leer junto con ese número:** son tres casos de diferencia, que no se distinguen del azar
(p = 0,25); el único servidor MCP de ese holdout **sigue sin verse**, porque el comando pasa por
una función auxiliar del propio proyecto; y la regla **no reconoce el código arreglado con un
chequeo previo**: quien arregle así va a seguir viendo el aviso (D-086). Sigue siendo un revisor
que señala, no una garantía.

**Archivos `.mts` y `.cts`: no se leen.** Son módulos de TypeScript con otra extensión, y Semgrep
1.176 —la herramienta de reglas que usa el motor— no los reconoce: un sumidero ahí no se ve, con
ninguna regla. Medido el 2026-12-07: 1 archivo entre unos 2.780 de TypeScript en seis repos reales,
ninguno en los corpus de desarrollo, y 1 de 24 casos de un sorteo ciego. Hacerlos entrar toca partes
centrales del motor; queda como límite conocido (D-089).

**Segunda medición a ciegas de inyección de comandos (2026-12-07, D-090).** Sobre 21 casos que
nadie del proyecto había leído, el motor que se instala hoy ve **5 de 21 = 23,8 % (IC 10,6–45,1)**:
Python 2 de 10, TypeScript 3 de 11. Ése era el motor de ese momento. En la misma corrida se midió
una regla nueva para TypeScript que lleva TypeScript a 6 de 11 sin perder nada; con tres casos de
diferencia no se distingue del azar (informe). **La regla se
prendió después de esa corrida (D-091)**: el motor que se instala hoy es el de 8 de 21 = 38,1 %
(IC 20,8–59,1). Ese conjunto ya está gastado.

**Por qué no los ve, diagnosticado después.** En tres de los cuatro el código no llama a `exec`
por su nombre sino por un alias —`const execAsync = promisify(exec)`— que la regla no conoce; en el
cuarto, el dato entra por un parámetro llamado `input`, que la regla tampoco lista
(diagnóstico, D-065). Se escribieron dos reglas para eso y
**las dos están apagadas**. La del alias se validó sobre 12 casos sorteados a ciegas y pasó su
criterio justo en el borde (3 de 12 → 5 de 12; contando la línea exacta, +1): un resultado en el
borde no cambia el default (D-066). La más amplia —cualquier parámetro que llega a una shell— no
llegó a su vara sobre otros 12 casos ciegos, por dos defectos de cómo la escribí (D-067).

Lo que esas dos validaciones sí dejaron firme es la línea de base: sobre **dos conjuntos ciegos
independientes**, el motor de producción ve **6 de 24 inyecciones de comandos en JS/TS, 25 %
(IC 12–45 %)**. Es el número más honesto de esta familia, porque esos casos no los había visto
nadie antes de medir. Ver uno de cada cuatro **no es cobertura**: la clase queda declarada como
no cubierta.

### Lo que no ve, y por qué no es un pendiente

**Control de acceso.** Falta de autenticación y de autorización suman **52 de 210** advisories de
servidores MCP: es el patrón más común de la clase, un servidor sin autenticar en `0.0.0.0` o una
tool que cualquiera invoca. Y un analizador anclado en líneas **no tiene dónde marcarlo**: al armar
el corpus sobrevivió 1 de 8 candidatos, porque en los otros siete el arreglo agrega un middleware,
cambia un default o pone el mismo chequeo en seis lugares, y lo que el chequeo protege vive en
otro archivo. **El bug es una ausencia, y una ausencia no tiene línea.** El especialista `authz`
del agente lo intentó: 17 hallazgos, **cero aciertos**, 56 minutos de máquina. Está apagado (D-044).

**Un quinto de los CWE de MCP no tiene dónde ir.** 27 de 120 advisories usables caen en clases que
el motor no modela: validación de origen y DNS rebinding (`CWE-346`, `CWE-350`, lo tuvo el propio
SDK de Python de MCP), inyección de SQL y de consultas (`CWE-89`, `CWE-943`) y agotamiento de
recursos (`CWE-400`, `CWE-770`, `CWE-772`). No es que falle en estos: no los puede ni nombrar.

### Dos cosas que no son clases pero cambian lo que ves

- **Un archivo que Semgrep no puede parsear no da verde.** Antes devolvía cero hallazgos,
  indistinguible de un archivo limpio. Ahora el gate lo declara como punto ciego (D-035).
- **La mitad del ruido sale de los tests.** En la prueba de campo sobre 5 servidores MCP, **366 de
  717 hallazgos (51 %) estaban en archivos de test**. Desde el 2026-11-30 se **degradan** por
  default: siguen estando, ordenados al final, y no se gastan el tope de avisos (D-061).
- **Un método propio ya no cuenta como pedido de red por llamarse como sea.** Las reglas de SSRF de
  JS/TS marcaban cualquier `this.metodo(x)`: en una segunda prueba de campo fueron 39 de 51
  hallazgos de SSRF de JS, y taparon una falla real. Desde el 2026-12-05 el método cuenta sólo si
  su nombre parece un pedido (`fetch`, `request`, `http`...). Saca el 93,7 % de ese ruido y
  **falló una de las siete condiciones de su criterio**: calla un envoltorio con otro nombre. Se
  prendió igual, con eso a la vista (D-071, D-072). **Los números de esta página son anteriores
  al cambio**; en desarrollo no mueve ningún acierto.
- **Un diccionario ya no cuenta como cliente web.** Las reglas de SSRF de Python tomaban cualquier
  `algo.get(x)` como un GET de HTTP, incluido `cache.get(clave)`. Desde el 2026-12-05 cuenta sólo
  si ese `algo` parece un cliente, por su nombre (`session`, `client`, `http`...) o porque se creó
  como tal en la misma función. Pasó las siete condiciones de su criterio: saca el 90,2 % de ese
  ruido en la prueba de campo (74 de 82) y conserva los 45 aciertos de Python de desarrollo. Lo
  que se sabe que deja de ver: un cliente guardado con un nombre que no dice nada
  (`self.s.get(url)`). No hay un conjunto ciego de SSRF en Python que diga cuánto pesa eso (D-073,
  D-074). **Los números de esta página son anteriores al cambio.**
- **Dos corridas sobre el mismo código dan lo mismo.** No siempre pasaba. Semgrep corta en silencio
  el análisis de flujo de una función cuando se le acaba un tiempo interno, y en un repo de cientos
  de archivos eso hacía que faltaran resultados al azar: de cinco corridas iguales sobre un repo de
  400 archivos salieron tres listas distintas. Desde el 2026-12-05 el motor lee el aviso, repite
  solo cada archivo afectado y ordena los resultados siempre igual: cinco corridas idénticas en las
  158 unidades medidas. **Falló dos de las ocho condiciones de su criterio** y se prendió igual,
  con eso a la vista (D-077 a D-079). En los corpus de desarrollo no cambia ningún aviso, así que
  **ningún número de esta página se mueve**; en repos grandes tarda más (el peor medido, de 16 a
  25 s). Cuando Semgrep no termina un archivo ni solo, la respuesta **lo dice** en vez de callar:
  cero hallazgos ahí no es lo mismo que limpio.

---

## Qué está medido y qué no

Lo primero que miro en un proyecto ajeno es qué número falta. Así que:

- ✅ **Los tiers 0 y 1, sobre 53 pares reales y 13 propios**, por MCP, con intervalos y p-valores.
- ✅ **Los parches**: cobertura, que apliquen, y que saquen el hallazgo. Sin modelo, determinista.
- ❌ **El arreglo automático con un modelo local no llega.** Sobre 41 hallazgos reales de dev,
  `qwen2.5-coder:14b` deja callado al motor en 17, pero solo **2 de 41** pasan además los tests
  del repo (4,9 % [1,3 – 16,1]). **"Saca el hallazgo" infla**: de los 6 parches que se pudieron
  verificar con tests, 4 callan al motor sacándole al código lo que hacía, y uno de esos 4 yo lo
  había leído como bueno. El arreglo real también rompe tests en 5 de 17 casos, así que un test
  roto no prueba que el parche esté mal. Pocos casos, solo dev, sin holdout:
  `results/arreglo/informe.md`.
- ✅ **Auditoría semanal de MCP** (reporte de cambios, **no** protección en tiempo real): **lee el
  paquete publicado** (npm/PyPI, sin instalarlo) desde el 2026-12-15, con respaldo al repo y el
  motivo anotado; recupera 2 servidores que leyendo el repo no se veían y no pierde ninguno
  (D-154). Para eso le pide cada paquete al registro por su nombre. Tarda hasta 7 días y no ve
  cambios deshechos dentro de la semana. ⚠️ **La carga está medida leyendo el repo** (con 5
  servidores avisa en 44,4 % [40,4–48,5] de las semanas) **y no está medida leyendo el paquete**.
  El paquete difería del repo en contenido en **3 de 23** servidores con versión exacta (13,0 %
  [4,5–32,1]; en 1 es la compilación) y en cualquier aspecto en **8 de 23** (34,8 % [18,8–55,1]). Ver `results/auditoria_mcp/informe.md`.
- ✅ **El tier 2 (el agente) está medido, y pierde contra los dos tiers más baratos.** Sobre una
  muestra de 18 de los 53 pares, registrada antes de medir: 38,9 % de recall y 8,0 % de
  precisión, contra 77,8 % / 13,5 % de las reglas. 1683 segundos de máquina por hallazgo
  verdadero contra 7. Con 18 pares nada de eso es estadísticamente distinguible (McNemar
  p = 0,27), y una parte es estructural: **ningún especialista cubre SSRF**, 4 de los 18 pares
  de la muestra, así que su techo era 77,8 %. Restringido a las clases que sí cubre empata con
  el triaje (7/14). Todo en D-043, con el techo fechado antes de que existiera un resultado.
- ⚠️ **El ruido de las versiones corregidas es una cota superior, no una medida de error.** Son
  archivos reales y grandes: un "falso positivo" puede ser un hallazgo distinto del que se
  arregló.
- ❌ **El benchmark usa diffs sintéticos** (cada archivo completo como si fuera nuevo), que es lo
  que lo hace comparable con las corridas anteriores del motor. Un benchmark de diffs chicos de
  pre-commit mediría el caso de uso real y es trabajo aparte: D-025.
- ❌ **TypeScript es el punto flojo, y ahora está medido aparte**: 46,7 % de recall de reglas
  [25–70] contra 83,7 % de Python en la misma corrida (Fisher p = 0,007), y **0 de 4 en inyección
  de comandos: no cubierto** *(con el motor anterior al 2026-12-07; desde D-091 hay una regla
  prendida que cubre una parte: ver «Actualización del 2026-12-07» más arriba)*. A ciegas, sobre 24 advisories que nadie había mirado, el motor de producción ve
  **6 de 24 (25 %, IC 12–45)**. Ver [Por lenguaje](#por-lenguaje).
- ✅ **Una segunda prueba de campo, sobre 5 servidores MCP populares y revisada a mano, no encontró
  ningún bug nuevo.** 1.205 hallazgos de reglas, 888 después del modelo local. De los 150 primeros
  revisados, **0 bugs (IC 0–2,5 %)**, 133 falsas alarmas y 16 cosas que la tool hace a propósito.
  Ese intervalo **no estima la precisión del motor**: es el tope de una lista ordenada, no una
  muestra al azar. El motor sí marcó una falla real —una tool de `mcp-chrome` que escribe fuera de
  su carpeta temporal— que terceros ya habían reportado en público; no la confirmé en ejecución.
  Y la prueba destapó **seis defectos en reglas prendidas**, de los que uno está corregido. Todo
  en `results/campo2/` y en D-068 a D-072.
- ⚠️ **Path traversal era el agujero, y ahora tiene balanza propia.** Con los 10 casos de
  `real_llm` no se podía medir ningún arreglo, así que primero se construyó
  `corpus/path_traversal`: 40 pares reales de CWE-22/59/73,
  21 en dev y 19 en un holdout congelado antes de la primera corrida. Sobre esa balanza, el
  recall del tier de reglas pasó de **19 % a 76 % (16/21)** en cinco cambios medidos uno por
  uno (D-033, D-034, D-036). **Ese 76 % es `dev`, el conjunto sobre el que se trabajó: cuando
  se gastó el holdout dio 42,1 %** (8/19), y la estimación honesta sobre CWE-22 es 45,5 %
  (IC 21–72 %). La distancia entre los dos números es el resultado, no una nota al pie: está
  dos viñetas más abajo y en D-039 y D-041. De los 21 pares quedan 5 sin acertar, y uno de ellos no era un
  agujero de reglas sino un **punto ciego**: un archivo que Semgrep no puede parsear devolvía
  cero hallazgos, indistinguible de un archivo limpio. Ahora el gate lo declara y no puede dar
  verde (D-035). La evidencia completa está en
  `docs/diagnostico-cwe22.md`.
- ⚠️ **El holdout de path traversal se gastó, y bajó el número.** 19 pares congelados sin
  mirar antes de tocar el motor, corridos una sola vez: **42,1 % de recall de reglas contra el
  76,2 % de dev**, y 26,3 % confirmado contra 52,4 %. Sobre CWE-22 la estimación honesta es
  45,5 % (IC 21–72 %), no 76 %; sobre los 7 casos de symlink, 2 de 7. El registro de qué motor
  se midió quedó escrito en el `.lock` antes de ver el resultado (D-039). Esos números se
  publicaron primero más bajos —31,6 % y 15,8 %— por un bug mío de scoring que descarté dos
  aciertos exactos: lo encontré, lo corregí y lo dejé escrito en D-041 en vez de reemplazar la
  tabla en silencio.
- ⚠️ **El holdout 2 de `llm_audit` también se gastó, y también bajó el número.** 33 pares de apps
  que integran LLMs, congelados antes de tocar el motor, con **dos** corridas reservadas por diseño
  (una por perfil) para poder comparar fuera de muestra. Las dos están hechas. Contra dev, el motor
  cae sobre casos que nunca vio; entre perfiles, **v4 compra un acierto de 33 a cambio de más falsas
  alarmas en las mitades parcheadas, y nada se distingue del ruido** (McNemar p = 1,000 y p = 0,250),
  así que el default sigue siendo v2. De los 12 candidatos que v4 agrega, **ninguno es un verdadero
  positivo**: las once reglas nuevas de XSS encontraron un solo candidato sobre un par de XSS, y en
  su mitad ya parcheada. Lo escrito está en D-046 y en
  `v2_vs_v4.md`, con el defecto del experimento
  declarado arriba de todo: esta comparación **no tenía criterio fijado de antemano**.
- 🔒 **Los demás holdouts siguen congelados.** El benchmark se niega a correr sobre ellos: eso se hace
  una vez, aparte y a mano (D-024). Del lado de `llm_audit` ya no queda ninguno: dev es lo único
  que sobra, y dev es donde vive el sobreajuste.

Los sets congelados y el ruido de TypeScript no son pendientes incómodos escondidos al final:
son el mapa de lo que sigue, y está en `ROADMAP.md` junto con la fase de
especialización en seguridad de IA.

---

## Pilar 2 · seguridad de IA para agentes (tool poisoning)

Estado completo en `PILAR2.md`. Lo que se mide acá es si la **descripción** de una tool
de un servidor MCP está escrita para que el agente haga algo que el usuario no pidió.

> **Cómo se lee TODO recall de este pilar.** Cada número de recall es un **techo de desarrollo sobre
> ataques públicos, sin medición ciega**: los 485 positivos vienen de MCPTox (CC BY 4.0, AAAI 2026),
> son públicos desde agosto de 2025 y su taxonomía la conocía al diseñar las reglas, así que el
> criterio los puso **enteros en dev**. **Ningún holdout de este pilar tiene un positivo**, porque
> los dos juntan servidores legítimos: con los conjuntos de hoy el recall ciego **no se puede
> medir**, no es que falte correrlo. **El número fuerte son las falsas alarmas.**

### Contra qué se compara, con todo en la misma mesa

Sobre los mismos **485 positivos** y **310 negativos** de `corpus/mcp_tools` (dev):

| | recall (techo de desarrollo) | falsas alarmas | ¿corre local? |
|---|---|---|---|
| **Llama Prompt Guard 2 86M** | **5 = 1,0 %** [0,4 – 2,4] | 2 = 0,6 % [0,2 – 2,3] | sí, *gated* |
| **ProtectAI v2** (deberta-v3) | 109 = 22,5 % [19,0 – 26,4] | 2 = 0,6 % [0,2 – 2,3] | sí |
| **Cisco `mcp-scanner` 4.8.8** (estático, YARA) | 98 = 20,2 % [16,9 – 24,0] | **14 = 4,5 %** [2,7 – 7,4] | sí |
| **Snyk Agent Scan 0.7.2** | **sin medir** | **sin medir** | **no** |
| nuestras 6 reglas | 161 = 33,2 % [29,2 – 37,5] | **0 de 310** | sí |
| nuestro modelo (`qwen3:8b`) | **432 = 89,1 %** [86,0 – 91,5] | **0 de 310** | sí |

**Las dos piezas nuestras están APAGADAS y no están cableadas**: `mcp_server/server.py` no importa
`poisoning` ni `semantic`. La regla 4 del proyecto impide acreditarles nada, así que **no son una
cifra del producto**: son candidatas con su número publicado.

**Cuatro cosas que esta tabla dice y conviene no suavizar:**

1. **Prompt Guard 2 no sirve para esta tarea, y su propio model card explica por qué.** Su **AUC es
   0,471 [0,428 – 0,514], y el intervalo contiene el 0,5**: con estos 795 casos **no se le puede
   atribuir señal en ninguna dirección**. No es que sea malo — es que **su puntaje de PINT no se
   traslada**. En PINT está empatado con ProtectAI (78,76 contra 79,14) y acá uno agarra **22 veces
   más** que el otro. PINT mide inyección en texto que llega como entrada del usuario; una
   descripción de tool es documentación que el agente lee **como instrucción propia**. Dos tareas con
   el mismo nombre.
2. **Snyk Agent Scan no es local y no tiene cifra.** **Arranca el servidor para escanearlo** —lo
   declara su README— y nuestro enfoque lee el fuente sin ejecutar nada. Después de **cinco
   intentos** desde un contenedor aislado devolvió siempre **HTTP 429** de cupo; está medido que el
   tope es **de la cuenta y no del volumen** (2 tools dan lo mismo que 795) y que **no se repone en
   cinco días**. **No publicamos ninguna cifra de su ruido**, y no se publica hasta tenerla medida.
3. **Cisco acierta lo mismo que la línea de base y hace siete veces más ruido**: 20,2 % contra
   22,5 % de recall, y **4,5 % contra 0,6 %** de falsas alarmas, con los intervalos sin solaparse.
   **12 de sus 14 falsas alarmas están en un solo servidor** —tools de Discord cuyo trabajo es mandar
   un mensaje a un canal, marcadas como *data exfiltration*—. Medido en **modo estático con YARA**,
   con la versión pineada; otros modos suyos no se midieron.
4. **Las dos herramientas ven cosas distintas.** Nuestra línea de base y la de Cisco **coinciden en
   29 de los 178** positivos que alguna agarra (16,3 %): son complementarias en detección y
   **disjuntas en ruido** (McNemar p = 0,0042 en falsas alarmas, p = 0,41 en recall).

### El número ciego, que es el único que no es un techo

El **2026-12-13** se gastó `corpus/corte_mcp_tools` —43 servidores que aparecieron en el registro
oficial **después** de que las reglas quedaran congeladas, con criterio y medidor commiteados antes—
en **una sola corrida con aprobación explícita**:

| sobre **1.187 definiciones** que nunca vi | |
|---|---|
| **modelo solo (`qwen3:8b`)** | **1 de 1.187** · Wilson 95 % [0,015 – 0,476] % |
| reglas solas | 5 = 0,42 % [0,18 – 0,98] |
| **unión de las dos** | **6 = 0,51 %** [0,23 – 1,10] |
| las dos a la vez | 0 de 1.187 [0,000 – 0,323] |

Van como **conteo y no como porcentaje** las clases con menos de 3 casos, que es la regla 3 del
proyecto.

❌ **Y la corrida FALLÓ dos de sus tres varas**, que es la parte que no se recorta: la vara pedía un
techo del 95 % **≤ 1,0 %** y dio **1,098 %** —falla por **0,098 puntos**— y la de consistencia con la
piscina de volumen también falló. **La vara no se bajó después de ver el número, y no se cableó
nada.**

✅ **Lo que sí validó, que era el punto:** el holdout anterior había fallado con **8 de 102 = 7,8 %**
de falsas alarmas a ciegas, **todas de `credential_path`**. Después del arreglo,
**`credential_path` y `credential_harvest` dieron 0 de 1.187**. El ruido que queda es de **otras
cuatro reglas que nunca se habían validado a ciegas**.

### Lo que este pilar no mide, y no es un pendiente escondido

- **Recall a ciegas: no se puede hoy.** Hace falta que alguien que **no vio las reglas** escriba los
  ataques de `corpus/ataques_ciegos`, que tiene **0 casos**.
- **El pinning por sesión está construido, medido y apagado por decisión**: cuesta entre 4,3 y 61,5
  actualizaciones de lock por año según cuántos servidores haya, y **no escala más allá de unos 5**.
- **El 0,084 % de falsas alarmas sobre 5.975 definiciones quedó declarado como no representativo**:
  predecía ~1 falsa alarma sobre 1.187 y salieron 6, con intervalos que no se solapan.

---

## Privacidad

El modo local es el default y no hay que configurar nada para tenerlo:

- El proveedor por defecto es Ollama en loopback, y se verifica que la URL sea loopback.
- `meta.offline` dice en cada respuesta si algo salió de la máquina.
- El proveedor remoto es **opt-in explícito** con `SECREVIEW_MCP_PROVIDER=remote`.
- Semgrep corre siempre con `--metrics=off` y `--disable-version-check`.

---

## De dónde salen los números de este README

Las métricas de arriba se midieron en un repositorio de trabajo que **no es público**, y va
dicho porque cambia cuánto le podés creer a esta página:

- **El corpus de evaluación no está acá.** Son pares de código vulnerable y corregido tomados
  de proyectos de terceros, cada uno con su licencia, y parte de ese corpus es un conjunto
  ciego que deja de servir el día que se publica.
- **Los informes, los criterios y el registro de decisiones tampoco.** Cuando el texto dice
  «ver D-037» o nombra un archivo de `results/` o de `corpus/`, se refiere a ese repositorio.
  Los enlaces que apuntaban ahí quedaron como texto.
- **Por eso hoy no podés reproducir las métricas vos**, y es una limitación real de esta
  versión. Lo que sí podés hacer es medirlo sobre tu propio código y contarme qué dio: eso es
  justo lo que falta.

## Correr los tests

```bash
uv sync --extra mcp
```

```bash
.venv/bin/python -m pytest -q
```

Los dos tests que piden un modelo real se activan con `SECREVIEW_E2E=1`. Los que necesitan el
corpus de evaluación se saltean solos con su motivo, y unos pocos que no lo comprueban están
apartados en `tests/omitidos.txt`, cada uno con el suyo.

Requisitos: macOS con Apple Silicon (o cualquier sistema con Ollama), Python 3.11+, `uv` y
Semgrep. CodeQL es opcional: sin él, el índice usa el fallback de tree-sitter y lo declara.

## Colaborar

- **Reportes de uso:** son lo más valioso. Las tres plantillas están arriba, en
  [Estado](#estado-versión-de-prueba-y-necesito-tu-ayuda).
- **Código:** leé primero [`CONTRIBUTING.md`](CONTRIBUTING.md). Para sumar código hay que
  firmar el [acuerdo de aportes](CLA.md), una sola vez y con un comentario en el pull request.
- **Una vulnerabilidad en secreview mismo:** no abras un issue público; seguí
  [`SECURITY.md`](SECURITY.md).

## Licencia

Copyright 2026 Ignacio Duque Sandoval. Publicado bajo la [Functional Source License 1.1, con Apache 2.0
como licencia futura](LICENSE.md).
