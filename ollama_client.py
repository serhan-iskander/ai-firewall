"""Async Ollama API wrapper for content analysis."""

import logging
import time
from dataclasses import dataclass

import httpx

logger = logging.getLogger(__name__)


@dataclass
class Verdict:
    action: str  # "ALLOW" or "BLOCK"
    rule_name: str | None = None
    reason: str | None = None


class OllamaClient:
    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        model: str = "llama3.2",
        timeout: int = 10,
        fail_mode: str = "open",
        max_content_length: int = 4000,
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.fail_mode = fail_mode
        self.max_content_length = max_content_length

    def _build_prompt(self, content: str, rules: list[dict], direction: str) -> str:
        truncated = content[: self.max_content_length]
        if len(content) > self.max_content_length:
            truncated += "\n[... content truncated ...]"

        rules_text = "\n".join(
            f"- {r['name']} ({r['severity']}): {r['description']}"
            for r in rules
        )

        return (
            f"You are an AI firewall analyzing {direction} network traffic to/from ChatGPT/OpenAI.\n\n"
            f"RULES TO ENFORCE:\n{rules_text}\n\n"
            f"CONTENT TO ANALYZE:\n{truncated}\n\n"
            f"Does this content violate ANY of the rules listed above? ONLY block if it CLEARLY matches a specific rule.\n"
            f"If unsure or if no rule applies, respond ALLOW.\n"
            f"Respond with EXACTLY one line:\n"
            f"- If no rule is violated: ALLOW\n"
            f"- If a specific rule is violated: BLOCK|rule_name|brief reason\n\n"
            f"Your verdict:"
        )

    def _parse_response(self, text: str) -> Verdict:
        line = text.strip().split("\n")[0].strip()
        if line.startswith("BLOCK"):
            parts = line.split("|", 2)
            return Verdict(
                action="BLOCK",
                rule_name=parts[1].strip() if len(parts) > 1 else None,
                reason=parts[2].strip() if len(parts) > 2 else None,
            )
        return Verdict(action="ALLOW")

    async def analyze(self, content: str, rules: list[dict], direction: str) -> Verdict:
        start = time.monotonic()
        prompt = self._build_prompt(content, rules, direction)
        content_summary = content[:100].replace("\n", " ")

        try:
            async with httpx.AsyncClient(timeout=self.timeout, proxy=None) as client:
                resp = await client.post(
                    f"{self.base_url}/api/generate",
                    json={
                        "model": self.model,
                        "prompt": prompt,
                        "stream": False,
                    },
                )
                resp.raise_for_status()
                result = resp.json()
                verdict = self._parse_response(result.get("response", "ALLOW"))

        except (httpx.ConnectError, httpx.TimeoutException, httpx.HTTPStatusError) as e:
            elapsed = time.monotonic() - start
            logger.error("Ollama error (%.2fs): %s", elapsed, e)
            if self.fail_mode == "closed":
                verdict = Verdict(action="BLOCK", rule_name=None, reason=f"Ollama unavailable (fail-closed): {e}")
            else:
                verdict = Verdict(action="ALLOW", rule_name=None, reason=f"Ollama unavailable (fail-open): {e}")
            logger.info(
                "Verdict: %s | Content: '%.100s' | Latency: %.2fs | Reason: %s",
                verdict.action, content_summary, elapsed, verdict.reason,
            )
            return verdict

        elapsed = time.monotonic() - start
        logger.info(
            "Verdict: %s | Rule: %s | Content: '%.100s' | Latency: %.2fs | Reason: %s",
            verdict.action, verdict.rule_name, content_summary, elapsed, verdict.reason,
        )
        return verdict
