# Agente Bancário Seguro com AWS Strands + Gemini

Agente de IA bancário em Python para linha de comando (consultas, depósitos e saques autorizados via 2FA) usando:
- **AWS Strands Agents SDK** (`Agent`, `@tool`, `FileSessionManager`)
- **Google Gemini** diretamente (`GeminiModel`)
- **Guardrails determinísticos** contra Prompt Injection + delimitação `<user_input>`
- **Autenticação 2FA via TOTP** (`pyotp`) validada a cada turno antes de acessar dados mocados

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
python agent.py --session cliente-1 --model gemini-3.5-flash-lite
```

As conversas são salvas automaticamente na pasta `./sessions` e retomadas quando você reutilizar o mesmo `--session`.
No modo de teste local, o terminal exibe o código TOTP válido do momento antes de cada entrada.
