# Agente CLI com AWS Strands + Gemini

Agente de IA simples em Python para linha de comando usando:
- **AWS Strands Agents SDK**
- **Google Gemini** diretamente (`GeminiModel`)
- **Memória em arquivo** (`FileSessionManager`)

## Como usar

1. Crie o ambiente virtual e instale as dependências:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. Configure sua chave do Gemini:
   ```bash
   cp .env.example .env
   # Edite o arquivo .env e coloque sua GEMINI_API_KEY
   ```

3. Execute o agente:
   ```bash
   python agent.py
   ```

## Opções

```bash
python agent.py --session minha-sessao --model gemini-3.5-flash-lite
```

As conversas são salvas automaticamente na pasta `./sessions` e retomadas quando você reutilizar o mesmo `--session`.
