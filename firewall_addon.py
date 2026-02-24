"""mitmproxy addon that inspects ChatGPT/OpenAI traffic via Ollama LLM."""

import json
import logging

from mitmproxy import http, websocket

from block_page import generate_block_response
from config import TARGET_DOMAINS
from ollama_client import OllamaClient, Verdict
from rules import Rule, RulesManager

logger = logging.getLogger(__name__)

# Also intercept WebSocket hosts used by ChatGPT
WS_DOMAINS = TARGET_DOMAINS | {"ws.chatgpt.com"}
ALL_TARGET_DOMAINS = TARGET_DOMAINS | WS_DOMAINS


class FirewallAddon:
    def __init__(self, rules_manager: RulesManager, ollama_client: OllamaClient, config):
        self.rules_manager = rules_manager
        self.ollama_client = ollama_client
        self.config = config
        self.dry_run = getattr(config, "dry_run", False)
        self.inspect_responses = getattr(config, "inspect_responses", False)

    @staticmethod
    def _extract_user_content(request: http.Request) -> str | None:
        try:
            body = json.loads(request.get_text())
        except (json.JSONDecodeError, ValueError):
            return None

        messages = body.get("messages", [])
        parts = []

        for msg in messages:
            # ChatGPT web format: author.role == "user", content.parts[]
            author = msg.get("author", {})
            if isinstance(author, dict) and author.get("role") == "user":
                content = msg.get("content", {})
                if isinstance(content, dict):
                    for part in content.get("parts", []):
                        if isinstance(part, str):
                            parts.append(part)
                continue

            # OpenAI API format: role == "user", content is string or list
            if msg.get("role") == "user":
                content = msg.get("content", "")
                if isinstance(content, str):
                    parts.append(content)
                elif isinstance(content, list):
                    for item in content:
                        if isinstance(item, dict) and item.get("type") == "text":
                            parts.append(item.get("text", ""))
                        elif isinstance(item, str):
                            parts.append(item)

        return "\n".join(parts) if parts else None

    @staticmethod
    def _extract_ws_user_content(text: str) -> str | None:
        """Extract user message content from a WebSocket frame."""
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return None

        # Try to find user message content in various ChatGPT WS formats
        # Format 1: direct message with "body" or "message" field
        if isinstance(data, dict):
            # Look for conversation messages
            body = data.get("body", data)
            if isinstance(body, str):
                try:
                    body = json.loads(body)
                except (json.JSONDecodeError, ValueError):
                    pass

            if isinstance(body, dict):
                # Check for messages array
                messages = body.get("messages", [])
                parts = []
                for msg in messages:
                    author = msg.get("author", {})
                    if isinstance(author, dict) and author.get("role") == "user":
                        content = msg.get("content", {})
                        if isinstance(content, dict):
                            for part in content.get("parts", []):
                                if isinstance(part, str):
                                    parts.append(part)
                        elif isinstance(content, str):
                            parts.append(content)
                    elif msg.get("role") == "user":
                        content = msg.get("content", "")
                        if isinstance(content, str):
                            parts.append(content)
                if parts:
                    return "\n".join(parts)

                # Check for prompt/text/content fields directly
                for key in ("prompt", "text", "content", "message"):
                    val = body.get(key)
                    if isinstance(val, str) and val.strip():
                        return val

        return None

    @staticmethod
    def _extract_response_content(response: http.Response) -> str | None:
        content_type = response.headers.get("Content-Type", "")
        try:
            text = response.get_text()
        except ValueError:
            return None

        if not text:
            return None

        # SSE stream: concatenate data lines
        if "text/event-stream" in content_type:
            parts = []
            for line in text.split("\n"):
                if line.startswith("data:"):
                    data = line[5:].strip()
                    if data and data != "[DONE]":
                        try:
                            obj = json.loads(data)
                            if isinstance(obj, dict):
                                delta = (
                                    obj.get("choices", [{}])[0]
                                    .get("delta", {})
                                    .get("content", "")
                                )
                                if delta:
                                    parts.append(delta)
                            elif isinstance(obj, str):
                                parts.append(obj)
                        except (json.JSONDecodeError, IndexError, AttributeError):
                            parts.append(data)
            return "".join(parts) if parts else None

        # JSON response
        if "application/json" in content_type:
            try:
                body = json.loads(text)
                choices = body.get("choices", [])
                parts = []
                for choice in choices:
                    msg = choice.get("message", {})
                    content = msg.get("content", "")
                    if content:
                        parts.append(content)
                return "\n".join(parts) if parts else None
            except (json.JSONDecodeError, AttributeError):
                return text

        return text

    @staticmethod
    def _rules_to_dicts(rules: list[Rule]) -> list[dict]:
        return [
            {
                "name": r.name,
                "description": r.description,
                "severity": r.severity,
            }
            for r in rules
        ]

    async def request(self, flow: http.HTTPFlow):
        logger.info(">> REQUEST: %s %s%s", flow.request.method, flow.request.host, flow.request.path[:80])

        if flow.request.host not in TARGET_DOMAINS:
            return

        logger.info(
            "TARGET HIT: %s %s%s (Content-Type: %s), headers: %s",
            flow.request.method,
            flow.request.host,
            flow.request.path,
            flow.request.headers.get("Content-Type", ""),
            str(flow.request.headers)[:200],
        )

        if flow.request.method != "POST":
            return

        content_type = flow.request.headers.get("Content-Type", "")
        if "application/json" not in content_type:
            return

        content = self._extract_user_content(flow.request)
        if not content:
            logger.debug("No user content extracted from POST body")
            return

        rules = self.rules_manager.get_matching_rules(flow.request.host, "outbound")
        if not rules:
            return

        logger.info("Analyzing outbound content (%d chars) to %s", len(content), flow.request.host)

        verdict = await self.ollama_client.analyze(
            content, self._rules_to_dicts(rules), "outbound"
        )

        if verdict.action == "BLOCK":
            if self.dry_run:
                logger.warning(
                    "DRY-RUN WOULD BLOCK outbound to %s | Rule: %s | Reason: %s",
                    flow.request.host, verdict.rule_name, verdict.reason,
                )
            else:
                logger.warning(
                    "BLOCKED outbound to %s | Rule: %s | Reason: %s",
                    flow.request.host, verdict.rule_name, verdict.reason,
                )
                flow.response = generate_block_response(flow, verdict.reason, verdict.rule_name)
        else:
            logger.info("ALLOWED outbound to %s", flow.request.host)

    async def websocket_message(self, flow: http.HTTPFlow):
        """Inspect WebSocket messages for ChatGPT conversation traffic."""
        logger.info("WS hook called: host=%s", flow.request.host)

        if flow.request.host not in WS_DOMAINS:
            logger.info("WS host %s not in WS_DOMAINS %s, skipping", flow.request.host, WS_DOMAINS)
            return

        assert flow.websocket is not None
        message = flow.websocket.messages[-1]

        # Only inspect outbound (from client) text messages
        if message.from_client and not message.dropped:
            if isinstance(message.content, bytes):
                try:
                    text = message.content.decode("utf-8")
                except UnicodeDecodeError:
                    return
            else:
                text = message.content

            logger.info(
                "WS message from client to %s (%d chars): %.200s",
                flow.request.host, len(text), text,
            )

            content = self._extract_ws_user_content(text)
            if not content:
                return

            rules = self.rules_manager.get_matching_rules(flow.request.host, "outbound")
            # Also check rules for chatgpt.com since ws.chatgpt.com is a sub-service
            if not rules:
                rules = self.rules_manager.get_matching_rules("chatgpt.com", "outbound")
            if not rules:
                return

            logger.info(
                "Analyzing outbound WS content (%d chars) to %s: %.100s",
                len(content), flow.request.host, content,
            )

            verdict = await self.ollama_client.analyze(
                content, self._rules_to_dicts(rules), "outbound"
            )

            if verdict.action == "BLOCK":
                if self.dry_run:
                    logger.warning(
                        "DRY-RUN WOULD BLOCK WS outbound to %s | Rule: %s | Reason: %s",
                        flow.request.host, verdict.rule_name, verdict.reason,
                    )
                else:
                    logger.warning(
                        "BLOCKED WS outbound to %s | Rule: %s | Reason: %s",
                        flow.request.host, verdict.rule_name, verdict.reason,
                    )
                    message.drop()
            else:
                logger.info("ALLOWED WS outbound to %s", flow.request.host)

    async def response(self, flow: http.HTTPFlow):
        if flow.request.host not in TARGET_DOMAINS:
            return

        # Log raw response info
        logger.info(
            "<< RESPONSE from %s | Status: %s | Content-Type: %s | Size: %d bytes | headers: %s",
            flow.request.host,
            flow.response.status_code,
            flow.response.headers.get("Content-Type", "unknown"),
            len(flow.response.content) if flow.response.content else 0,
            dict(flow.response.headers),
        )

        # Log the response content
        try:
            raw_text = flow.response.get_text()
            if raw_text:
                logger.info("<< BODY (%.1000s)", raw_text)
        except Exception:
            pass

        resp_content = self._extract_response_content(flow.response)
        if resp_content:
            logger.info(
                "<< PARSED RESPONSE (%d chars): %.500s",
                len(resp_content), resp_content,
            )

        rules = self.rules_manager.get_matching_rules(flow.request.host, "inbound")
        if not rules:
            return

        content = resp_content
        if not content or len(content.strip()) < 10:
            return

        verdict = await self.ollama_client.analyze(
            content, self._rules_to_dicts(rules), "inbound"
        )
        logger.info(
            "Analyzed inbound response from %s",
            flow.request
        )
        if verdict.action == "BLOCK":
            
            if self.dry_run:
                logger.warning(
                    "DRY-RUN WOULD BLOCK inbound from %s | Rule: %s | Reason: %s",
                    flow.request.host, verdict.rule_name, verdict.reason,
                )
            else:
                logger.warning(
                    "BLOCKED inbound from %s | Rule: %s | Reason: %s",
                    flow.request.host, verdict.rule_name, verdict.reason,
                )
                flow.response = generate_block_response(flow, verdict.reason, verdict.rule_name)
        else:
            logger.info("ALLOWED inbound from %s", flow.request.host)
