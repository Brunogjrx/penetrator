# Agente simples com AWS Strands

Agente de IA interativo no terminal, usando [Strands Agents](https://strandsagents.com), modelo da OpenAI direto e memória persistente em arquivos (`FileSessionManager`).

## Uso

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export OPENAI_API_KEY="sua-chave"
python main.py
```

Digite `sair` ou `exit` para encerrar. Ao reiniciar com o mesmo `SESSION_ID`, a conversa continua.

## Variáveis de ambiente

| Variável | Padrão | Descrição |
|---|---|---|
| `OPENAI_API_KEY` | (obrigatória) | Chave da OpenAI |
| `OPENAI_MODEL` | `gpt-4o-mini` | Modelo |
| `SESSION_ID` | `default` | Identificador da sessão |
| `STORAGE_DIR` | `./sessions` | Pasta onde as sessões são salvas |
