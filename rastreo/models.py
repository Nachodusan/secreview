"""Lo que el pase de rastreo contesta sobre un hallazgo de ruta.

El campo que no se puede sacar es `completo`. Es el mismo contrato que `codeindex`: con
`completo=True` una respuesta vacía significa "no hay"; con `completo=False`, "no encontré", que
no es lo mismo (`codeindex/README.md`, D-035). Acá hace falta dos veces, porque el pase decide
suprimir, y suprimir sobre un rastreo que no cerró sería esconder lo que no se pudo mirar.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

# Qué contesta el pase sobre un sumidero de ruta:
#   "sin_validar"     le llega dato externo y NO pasa por una validación válida -> se muestra
#   "validado"        le llega dato externo y una barrera lo corta             -> se suprime
#   "origen_benigno"  TODOS los orígenes del argumento son literales o constantes de módulo,
#                     decidido sintácticamente y sin depender del rastreo   -> NO se suprime:
#                     se midió, no pasó el criterio y quedó apagado (ORIGEN_BENIGNO_SUPRIME)
#   "sin_flujo"       HAY un sumidero acá, la query cerró, y no le llega nada de afuera que
#                     ella pueda ver                                           -> NO se suprime
#   "sin_sumidero"    CodeQL no tiene ningún sumidero de ruta en esta línea: acá no se rastreó
#                     nada, así que el pase no tiene nada que decir     -> NO se suprime, nunca
#   "no_se_pudo"      la query no corrió, o no hay base, o se pasó la profundidad
Veredicto = Literal["sin_validar", "validado", "origen_benigno", "sin_flujo", "sin_sumidero",
                    "no_se_pudo"]

# `origen_benigno` se calcula y se reporta, pero NO suprime. Se midió sobre los 57 pares de
# `corpus/ruta2/cases/dev` clonados enteros, contra el criterio escrito antes de medir
# (`results/rastreo/criterio_origen_positivo.md`), y no pasó ninguna de las dos condiciones:
#
#   condición 1 · cero supresiones en mitades vulnerables -> 3 supresiones. NO CUMPLE.
#   condición 2 · pair_correct_strict sube                -> 4 y 4, ni un par. NO CUMPLE.
#
# De las 3 supresiones en mitades vulnerables ninguna era el hallazgo correcto (el de
# GHSA-mq5j-pw29-jcv3 sobrevivió en su línea), pero la condición dice cero y dice supresiones,
# no "TP perdidos": se aplica como está escrita. Los números completos y por qué la condición 2
# no se puede arreglar suprimiendo mejor, en `results/rastreo/condicion_positiva_57.md`.
#
# Prenderlo de nuevo es cambiar esta constante, y pide una medición nueva con criterio nuevo.
ORIGEN_BENIGNO_SUPRIME = False


class Rastreo(BaseModel):
    """El resultado del pase para UN hallazgo."""

    model_config = ConfigDict(extra="forbid")

    veredicto: Veredicto
    completo: bool = Field(
        description="La query corrió entera sobre una base que existía. Con completo=False nada "
        "se suprime, pase lo que pase con el resto de los campos."
    )
    entrada: str | None = Field(
        default=None,
        description="Qué clase de entrada externa llega, con el vocabulario del modelo de "
        "amenazas de CodeQL: remote, commandargs, environment, file…",
    )
    sanitizador: str | None = Field(
        default=None, description="Dónde está la barrera que cortó el flujo, archivo:línea."
    )
    profundidad: int = Field(default=0, ge=0, description="Saltos del camino de la fuente al sumidero.")
    motivo: str = Field(default="", description="En prosa, para el reasoning del hallazgo.")

    @property
    def suprime(self) -> bool:
        """La única combinación que suprime, y es la conservadora.

        Suprime **solo con evidencia positiva de los dos lados**: hay un flujo desde una entrada
        externa Y una barrera lo corta. Es el caso de una mitad ya parcheada, que es justo lo
        que el pase viene a dejar de marcar.

        **`sin_flujo` NO suprime**, aunque sea tentador: de los 141 falsos positivos de CWE-22
        sobre dev, 49 son sumideros que no reciben nada de afuera y suprimirlos sería el premio
        más grande. No se hace porque "no encontré flujo" y "no hay flujo" son indistinguibles
        desde afuera. Quedó probado al escribir los casos sintéticos: un sumidero protegido con
        `secure_filename` no devolvió "llega pero validado" sino **ninguna fila**, porque el
        rastreador no propaga taint a través de esa función. Si se suprimiera por ausencia, ese
        caso se suprimiría por el motivo equivocado, y cualquier vulnerabilidad real que pase
        por una función sin modelo se suprimiría igual.

        Es la misma política que ya tiene el agente: un `trace_dataflow` concluyente sin camino
        **baja la confianza a 0,3, no descarta** (`agent/evidence.py`, CAP_CONTRADICTED).

        **`sin_sumidero` tampoco suprime, y no puede ni queriendo**: nace con `completo=False`,
        que es la verdad —la query no miró esa línea porque ahí no hay sumidero que mirar—, y
        `completo` manda sobre todo lo demás. Existe porque `sin_flujo` estaba diciendo las dos
        cosas con la misma etiqueta y con `completo=True`: las reglas marcan líneas de
        `os.path.join`, y `os.path.join` no es un sumidero de `FileSystemAccess`. El criterio y la
        medición están en `results/rastreo/criterio_sin_sumidero.md`.

        **`origen_benigno` está apagado**, y no por un defecto de la idea. Es el otro lado de la
        misma moneda: no dice "no llega nada de afuera" sino "todo lo que llega está escrito acá
        y es un literal o una constante de módulo", decidido recorriendo la composición de la
        ruta, sin preguntarle al rastreo global ni al catálogo de fuentes. Se midió y no pasó el
        criterio por las dos condiciones; los números están en `ORIGEN_BENIGNO_SUPRIME`, arriba.
        """
        motivos = ("validado",) + (("origen_benigno",) if ORIGEN_BENIGNO_SUPRIME else ())
        return self.completo and self.veredicto in motivos
