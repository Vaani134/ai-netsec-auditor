import json
from pathlib import Path
from core.config import RULES_PATH


def load_rules(rules_path: Path = RULES_PATH) -> dict:
    with open(rules_path, "r", encoding="utf-8") as f:
        return json.load(f)


def evaluate_services(services: list[dict], rules: dict | None = None) -> list[dict]:
    """Evaluate discovered services against deterministic security rules."""
    if rules is None:
        rules = load_rules()

    port_rules = {(r["port"], r["protocol"]): r for r in rules.get("insecure_ports", [])}
    banner_rules = rules.get("outdated_banners", [])
    findings: list[dict] = []

    for svc in services:
        matched = False
        key = (svc["port"], svc["protocol"])

        # 1. Check insecure port rules
        if key in port_rules:
            r = port_rules[key]
            findings.append(
                {
                    **svc,
                    "rule_id": r["rule_id"],
                    "finding": r["name"],
                    "severity": r["severity"],
                    "rule_score": float(r["score"]),
                    "remediation": r["remediation"],
                }
            )
            matched = True

        # 2. Check outdated banner rules
        banner_lower = svc.get("banner", "").lower()
        for br in banner_rules:
            if br["pattern"].lower() in banner_lower:
                findings.append(
                    {
                        **svc,
                        "rule_id": br["rule_id"],
                        "finding": br["name"],
                        "severity": br["severity"],
                        "rule_score": float(br["score"]),
                        "remediation": br["remediation"],
                    }
                )
                matched = True

        # 3. Record baseline open service if no specific rule triggered
        if not matched:
            findings.append(
                {
                    **svc,
                    "rule_id": "INFO-000",
                    "finding": f"Open {svc['service']} service",
                    "severity": "Low",
                    "rule_score": 15.0,
                    "remediation": "Verify this service is required and patched to the latest version.",
                }
            )

    return findings