"""Configuration constants and CLI argument parsing for AI Firewall."""

import argparse

TARGET_DOMAINS = {
    "chat.openai.com",
    "chatgpt.com",
    "api.openai.com",
    "ab.chatgpt.com",
    "ws.chatgpt.com",
}

PROXY_PORT = 8080
OLLAMA_URL = "http://localhost:11434"
OLLAMA_MODEL = "llama3.2"
OLLAMA_TIMEOUT = 30
MAX_CONTENT_LENGTH = 4000
FAIL_MODE = "open"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="AI Firewall — intercept and inspect ChatGPT/OpenAI traffic"
    )
    parser.add_argument(
        "--mode",
        choices=["proxy", "wireguard", "local"],
        default="proxy",
        help="Interception mode: proxy (manual proxy), wireguard (VPN interface), local (auto-intercept apps)",
    )
    parser.add_argument(
        "--local-apps",
        default="",
        help="Comma-separated list of apps to intercept in local mode. If empty, intercepts all traffic.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=PROXY_PORT,
        help=f"Proxy listen port (default: {PROXY_PORT})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=OLLAMA_TIMEOUT,
        help=f"Ollama request timeout in seconds (default: {OLLAMA_TIMEOUT})",
    )
    parser.add_argument(
        "--ollama-url",
        default=OLLAMA_URL,
        help=f"Ollama API URL (default: {OLLAMA_URL})",
    )
    parser.add_argument(
        "--model",
        default=OLLAMA_MODEL,
        help=f"Ollama model name (default: {OLLAMA_MODEL})",
    )
    parser.add_argument(
        "--rules",
        default="rules.json",
        help="Path to rules JSON file (default: rules.json)",
    )
    parser.add_argument(
        "--fail-mode",
        choices=["open", "closed"],
        default=FAIL_MODE,
        help=f"Behaviour on Ollama failure: open=allow, closed=block (default: {FAIL_MODE})",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Log verdicts without actually blocking traffic",
    )
    parser.add_argument(
        "--inspect-responses",
        action="store_true",
        help="Also inspect inbound (response) traffic",
    )
    return parser.parse_args(argv)
