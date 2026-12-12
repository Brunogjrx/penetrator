import argparse
import os
import sys

from dotenv import load_dotenv
from strands import Agent
from strands.models.gemini import GeminiModel
from strands.session.file_session_manager import FileSessionManager


def create_agent(session_id: str, storage_dir: str, model_id: str) -> Agent:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        print("Erro: defina a variável de ambiente GEMINI_API_KEY (ou crie um arquivo .env).")
        sys.exit(1)

    model = GeminiModel(
        client_args={"api_key": api_key},
        model_id=model_id,
    )

    session_manager = FileSessionManager(
        session_id=session_id,
        storage_dir=storage_dir,
    )

    return Agent(
        model=model,
        agent_id="cli-agent",
        session_manager=session_manager,
        system_prompt="Você é um assistente útil e direto. Responda no idioma do usuário.",
        callback_handler=None,
    )


def main() -> None:
    load_dotenv()

    parser = argparse.ArgumentParser(description="Agente de IA interativo com AWS Strands + Gemini.")
    parser.add_argument("--session", default="default", help="ID da sessão (padrão: default)")
    parser.add_argument("--sessions-dir", default="./sessions", help="Diretório das sessões (padrão: ./sessions)")
    parser.add_argument("--model", default=os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite"), help="Modelo Gemini (padrão: gemini-3.5-flash-lite)")
    args = parser.parse_args()

    agent = create_agent(
        session_id=args.session,
        storage_dir=args.sessions_dir,
        model_id=args.model,
    )

    print(f"Agente iniciado (modelo: {args.model} | sessão: {args.session})")
    print("Digite 'sair' para encerrar.\n")

    while True:
        try:
            user_input = input("Você: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nEncerrando.")
            break

        if not user_input:
            continue

        if user_input.lower() in {"sair", "exit", "quit"}:
            print("Encerrando.")
            break

        response = agent(user_input)
        print(f"\nAgente: {response}\n")


if __name__ == "__main__":
    main()
