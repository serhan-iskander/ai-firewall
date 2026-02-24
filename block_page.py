"""Block page/response generator for intercepted requests."""

import html
import json
import os
from datetime import datetime, timezone

from mitmproxy import http

_TEMPLATE_PATH = os.path.join(os.path.dirname(__file__), "templates", "blocked.html")


def _load_template() -> str:
    with open(_TEMPLATE_PATH, "r", encoding="utf-8") as f:
        return f.read()


def generate_block_page(reason: str, rule_name: str) -> bytes:
    template = _load_template()
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    page = template.replace("{{rule}}", html.escape(rule_name or "unknown"))
    page = page.replace("{{reason}}", html.escape(reason or "Policy violation"))
    page = page.replace("{{timestamp}}", html.escape(timestamp))
    return page.encode("utf-8")


def generate_block_json(reason: str, rule_name: str) -> bytes:
    payload = {
        "error": {
            "message": f"Request blocked by AI Firewall: {reason or 'Policy violation'}",
            "type": "firewall_block",
            "rule": rule_name or "unknown",
            "code": "content_policy_violation",
        }
    }
    return json.dumps(payload).encode("utf-8")


def generate_block_response(flow: http.HTTPFlow, reason: str, rule_name: str) -> http.Response:
    accept = flow.request.headers.get("Accept", "")
    is_api = (
        "application/json" in accept
        or flow.request.host == "api.openai.com"
    )

    if is_api:
        content = generate_block_json(reason, rule_name)
        content_type = "application/json; charset=utf-8"
    else:
        content = generate_block_page(reason, rule_name)
        content_type = "text/html; charset=utf-8"

    return http.Response.make(
        403,
        content,
        {
            "Content-Type": content_type,
            "X-Blocked-By": "AI-Firewall",
            "X-Block-Rule": rule_name or "unknown",
        },
    )
