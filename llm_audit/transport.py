"""Llamada a Ollama con tope de tiempo de pared. Es infraestructura: no cambia qué ve el modelo ni cómo
se interpreta la respuesta, por eso no entra en el hash de contexto de los perfiles (config.py).

Cada llamada corre en un hilo daemon propio y con un cliente HTTP nuevo: si Ollama o la conexión se
cuelgan, el hilo se abandona sin dejar estado compartido trabado (con un pool de hilos y un cliente
compartido, una llamada colgada llegó a bloquear la corrida entera)."""

from __future__ import annotations

import threading

from runner.ollama import OllamaClient, OllamaError

CALL_DEADLINE_S = 300


def chat_with_deadline(client, model, messages, options, keep_alive, deadline: float | None = None):
    # un cliente puede pedir más tiempo (APIs remotas con razonamiento y reintentos por límite de pedidos)
    deadline = deadline or getattr(client, "deadline", CALL_DEADLINE_S)
    box: dict = {}
    fresh = OllamaClient(client.base_url) if isinstance(client, OllamaClient) else client

    def run() -> None:
        try:
            box["r"] = fresh.chat(model, messages, options=options, format="json", keep_alive=keep_alive)
        except Exception as exc:  # noqa: BLE001 - se re-lanza en el hilo principal
            box["e"] = exc

    t = threading.Thread(target=run, daemon=True, name="llm-audit-call")
    t.start()
    t.join(deadline)
    if t.is_alive():
        raise OllamaError(f"Ollama no respondió en {deadline:.0f}s")
    if fresh is not client:
        fresh.close()
    if "e" in box:
        raise box["e"]
    return box["r"]
