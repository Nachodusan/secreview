# Cómo colaborar

Gracias por querer ayudar. Hay dos formas, y la primera es la que más mueve el proyecto hoy.

## 1. Usarlo y contar qué pasó

No hace falta saber cómo funciona por dentro. Instalalo, usalo con cambios reales y abrí un
reporte cuando se equivoque:

- [Falsa alarma](https://github.com/Nachodusan/secreview/issues/new?template=falsa_alarma.yml): marcó algo
  que no era un problema.
- [No lo vio](https://github.com/Nachodusan/secreview/issues/new?template=no_lo_vio.yml): dejó pasar algo
  que sí lo era.
- [Instalación](https://github.com/Nachodusan/secreview/issues/new?template=instalacion.yml): no instaló o
  no arrancó.

**Cuidá tu código.** La herramienta no manda nada sola, así que el reporte es el único lugar
por donde algo tuyo puede salir. Pegá el fragmento más chico que reproduzca el caso, cambiá los
nombres si hace falta, y **nunca** pegues claves, tokens ni datos de clientes. Si no podés
mostrar el código, igual sirve: el `rule_id`, el CWE, el lenguaje y una descripción alcanzan
para empezar.

## 2. Mandar código

### Antes de escribir

Abrí un issue contando qué querés cambiar. Evita que trabajes en algo que no va a entrar, y
varias cosas de este proyecto están como están por una medición que no se ve en el código.

### El acuerdo de aportes

Para que un pull request se pueda sumar hay que firmar el [acuerdo de aportes](CLA.md). Se
firma una sola vez, dejando en el pull request el comentario que el bot te indica.

Lo que firmás, sin vueltas: **seguís siendo dueño de lo que escribiste**, y le das al titular
del proyecto permiso para usarlo y licenciarlo bajo cualquier licencia, **incluida una
comercial**. Es lo que permite que el proyecto se sostenga económicamente y que su licencia
pueda cambiar —por ejemplo, a una más abierta— sin tener que ubicar a cada persona que aportó.
Si eso no te cierra, está perfecto: los reportes de uso no piden firmar nada.

### Reglas de la casa

- **Un test por cosa que se rompió.** Si arreglás un bug, el pull request trae el test que
  fallaba antes del arreglo.
- **Una regla nueva viene con sus dos mitades:** un caso que tiene que marcar y un caso
  parecido, bien escrito, que **no** tiene que marcar. Una regla que sólo se prueba contra
  código vulnerable no dice nada sobre el ruido que hace.
- **Idioma:** documentación, comentarios y mensajes de commit en español; identificadores en
  inglés.
- **Entorno:** `uv sync --extra mcp` y `.venv/bin/python -m pytest -q` en verde antes de pedir
  revisión.
- **Nada que mande datos afuera.** Ni telemetría, ni avisos de versión, ni un proveedor remoto
  prendido por default. Es la promesa del proyecto.
