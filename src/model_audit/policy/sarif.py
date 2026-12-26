from __future__ import annotations

import json
from pathlib import Path

from model_audit.models import AuditReport, Severity

_SARIF_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def to_sarif(report: AuditReport) -> dict:
    """Exports an AuditReport to SARIF 2.1.0 for GitHub/GitLab Code Scanning."""
    rules_map: dict[str, dict] = {}
    results: list[dict] = []

    for f in report.findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.title},
                "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
            }
        entry: dict = {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title}: {f.detail}"},
            "properties": {"stage": f.stage, "metrics": f.metrics},
        }
        if f.artifact:
            entry["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.artifact}
                    }
                }
            ]
        results.append(entry)

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "model-audit",
                        "version": "0.1.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(report: AuditReport, path: str | Path) -> None:
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(to_sarif(report), indent=2), encoding="utf-8")
