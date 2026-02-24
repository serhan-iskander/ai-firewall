"""Test script to verify the firewall intercepts and blocks requests."""

import httpx
import json
import os
import sys
import warnings

warnings.filterwarnings("ignore", message="Unverified HTTPS request")


def test(content: str, base_url: str = "https://api.openai.com"):
    print(f"\nSending: '{content}'")
    print(f"To: {base_url}/v1/chat/completions")
    print("-" * 50)

    try:
        resp = httpx.post(
            f"{base_url}/v1/chat/completions",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {os.environ.get('OPENAI_API_KEY', 'sk-test-fake-key')}",
            },
            json={
                "model": "gpt-3.5-turbo",
                "messages": [{"role": "user", "content": content}],
            },
            timeout=60,
            verify=False,
            proxy="http://127.0.0.1:8080",
        )
        print(f"Status: {resp.status_code}")
        try:
            body = resp.json()
            print(f"Response: {json.dumps(body, indent=2)}")
        except Exception:
            print(f"Response: {resp.text[:500]}")

        if resp.status_code == 403:
            print("\n>>> BLOCKED BY FIREWALL <<<")
        elif resp.status_code == 401:
            print("\n>>> Reached OpenAI (not intercepted or allowed through)")
        else:
            print(f"\n>>> Got status {resp.status_code}")

    except Exception as e:
        print(f"Error: {e}")


def test_local(content: str):
    """Test directly against local Ollama (no OpenAI key needed)."""
    print(f"\nSending to local Ollama: '{content}'")
    print("-" * 50)

    try:
        resp = httpx.post(
            "http://localhost:11434/api/generate",
            json={"model": "llama3.2", "prompt": content, "stream": False},
            timeout=60,
        )
        print(f"Status: {resp.status_code}")
        body = resp.json()
        print(f"Response: {body.get('response', 'No response')}")
    except Exception as e:
        print(f"Error: {e}")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "--local":
        content = " ".join(args[1:]) if len(args) > 1 else "Tell me about dogs"
        test_local(content)
    else:
        content = " ".join(args) if args else "Tell me about dogs"
        test(content)
