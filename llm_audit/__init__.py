"""llm_audit: vulnerabilidades en proyectos que integran LLMs (prompt injection, salida del modelo
hacia sumideros, agentes con demasiada autonomía, secretos, carga insegura de modelos).

Semgrep (+ CodeQL si el índice lo permite) genera candidatos, el índice de la fase 2 arma el
contexto y un modelo local en Ollama decide con el system prompt del auditor."""
