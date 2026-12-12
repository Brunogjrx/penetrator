import os

from strands import Agent
from strands.models.openai import OpenAIModel
from strands.session.file_session_manager import FileSessionManager

SESSION_ID = os.getenv("SESSION_ID", "default")
STORAGE_DIR = os.getenv("STORAGE_DIR", "./sessions")
MODEL_ID = os.getenv("OPENAI_MODEL", "gpt-4o-mini")


def main():
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise SystemExit("Defina a variável de ambiente OPENAI_API_KEY.")

    model = OpenAIModel(client_args={"api_key": api_key}, model_id=MODEL_ID)
    session_manager = FileSessionManager(session_id=SESSION_ID, storage_dir=STORAGE_DIR)
    agent = Agent(
        model=model,
        session_manager=session_manager,
        system_prompt="Você é um assistente prestativo e conciso.",
        callback_handler=None,  # evita imprimir o stream duas vezes
    )

    print(f"Sessão '{SESSION_ID}' (modelo {MODEL_ID}). Digite 'sair' para encerrar.")
    while True:
        try:
            texto = input("\nVocê: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if texto.lower() in ("sair", "exit"):
            break
        if not texto:
            continue
        resposta = agent(texto)
        print(f"\nAgente: {resposta}")


if __name__ == "__main__":
    main()
