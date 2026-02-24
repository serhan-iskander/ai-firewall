"""Rules engine with hot-reload support."""

import json
import logging
import os
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class Rule:
    name: str
    enabled: bool
    direction: str
    domains: list[str]
    description: str
    severity: str


class RulesManager:
    def __init__(self, path: str):
        self.path = path
        self._rules: list[Rule] = []
        self._mtime: float = 0.0
        self._version: int = 0
        self._default_action: str = "allow"
        self._fail_mode: str = "open"
        self._load()

    def _load(self):
        with open(self.path, "r", encoding="utf-8") as f:
            data = json.load(f)

        self._version = data.get("version", 1)
        self._default_action = data.get("default_action", "allow")
        self._fail_mode = data.get("fail_mode", "open")
        self._rules = [
            Rule(
                name=r["name"],
                enabled=r["enabled"],
                direction=r["direction"],
                domains=r["domains"],
                description=r["description"],
                severity=r["severity"],
            )
            for r in data.get("rules", [])
        ]
        self._mtime = os.path.getmtime(self.path)
        logger.info("Loaded %d rules from %s (v%d)", len(self._rules), self.path, self._version)

    def _check_reload(self):
        try:
            current_mtime = os.path.getmtime(self.path)
            if current_mtime != self._mtime:
                logger.info("Rules file changed, reloading...")
                self._load()
        except OSError as e:
            logger.warning("Could not check rules file: %s", e)

    def get_matching_rules(self, domain: str, direction: str) -> list[Rule]:
        self._check_reload()
        matching = []
        for rule in self._rules:
            if not rule.enabled:
                continue
            if rule.direction != direction:
                continue
            if "*" in rule.domains or domain in rule.domains:
                matching.append(rule)
        return matching

    @property
    def default_action(self) -> str:
        self._check_reload()
        return self._default_action

    @property
    def fail_mode(self) -> str:
        self._check_reload()
        return self._fail_mode
