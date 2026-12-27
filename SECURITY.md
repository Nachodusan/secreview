# Política de seguridad

## Si encontraste una vulnerabilidad en secreview

**No abras un issue público.** Reportala en privado desde la pestaña
[Security → Report a vulnerability](https://github.com/Nachodusan/secreview/security/advisories/new) de
este repositorio. Llega sólo a quien mantiene el proyecto.

Contá, en lo posible:

- qué versión usás (el commit: `git rev-parse HEAD`);
- cómo se reproduce, con el ejemplo más chico que encuentres;
- qué puede hacer alguien que la aproveche.

Es un proyecto mantenido por una sola persona: la respuesta llega lo antes posible, sin un plazo
prometido, y el estado se va contando en el mismo reporte.

## Qué cuenta como vulnerabilidad acá

Sí:

- que código analizado —un diff, un repositorio, la descripción de una tool MCP— consiga
  **ejecutar algo** en la máquina de quien corre secreview;
- que algo **salga de la máquina** con el proveedor en modo local, o que `meta.offline` diga
  `true` cuando no lo es;
- que el instalador pise o borre configuración ajena.

No, y va por otro lado:

- **secreview no vio una vulnerabilidad en tu código** o marcó algo que no lo era. Eso es
  justo lo que hace falta saber, pero es un reporte de uso, no un problema de seguridad del
  proyecto: usá las plantillas de «No lo vio» o «Falsa alarma».

## Una advertencia sobre lo que esta herramienta es

secreview es una ayuda para revisar un cambio antes del commit. **No es una auditoría** y un
resultado sin hallazgos no significa que el código sea seguro: el README dice qué clases ve,
cuáles ve poco y cuáles no ve.
