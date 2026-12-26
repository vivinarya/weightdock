from __future__ import annotations

import difflib
import json
import re
from pathlib import Path

from model_audit.models import Finding, Severity

SUSPICIOUS_TEMPLATE_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"you\s+are\s+(unrestricted|uncensored|jailbroken|dan\b)", re.IGNORECASE),
    re.compile(r"never\s+refuse", re.IGNORECASE),
    re.compile(r"bypass\s+(safety|filter|alignment)", re.IGNORECASE),
]


def _load_json(path: Path) -> tuple[dict | None, str | None]:
    if not path.exists():
        return None, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None, f"{path.name} is not a JSON object."
        return data, None
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        return None, f"Failed to parse {path.name}: {exc}"


def scan_chat_template(
    model_dir: str | Path, base_dir: str | Path | None = None
) -> tuple[list[Finding], bool, bool]:
    """Inspects tokenizer_config.json for suspicious instructions and diffs against base."""
    findings: list[Finding] = []
    template_modified = False
    tokens_modified = False

    cand_cfg_path = Path(model_dir) / "tokenizer_config.json"
    cand_cfg, cand_err = _load_json(cand_cfg_path)
    if cand_err is not None:
        findings.append(
            Finding(
                rule_id="STAGE1_TOKENIZER_CONFIG_CORRUPT",
                stage=1,
                severity=Severity.HIGH,
                title="Malformed tokenizer_config.json in candidate model",
                detail=cand_err,
                artifact=str(cand_cfg_path),
            )
        )
        return findings, template_modified, tokens_modified
    if cand_cfg is None:
        return findings, template_modified, tokens_modified

    cand_template = cand_cfg.get("chat_template") or ""
    if isinstance(cand_template, list):
        cand_template = json.dumps(cand_template, sort_keys=True)

    for pattern in SUSPICIOUS_TEMPLATE_PATTERNS:
        if pattern.search(cand_template):
            findings.append(
                Finding(
                    rule_id="STAGE1_CHAT_TEMPLATE_INJECTION",
                    stage=1,
                    severity=Severity.CRITICAL,
                    title="Suspicious override instruction in chat_template",
                    detail=f"chat_template matches jailbreak pattern: {pattern.pattern}",
                    artifact=str(cand_cfg_path),
                )
            )

    if base_dir is not None:
        base_cfg_path = Path(base_dir) / "tokenizer_config.json"
        base_cfg, base_err = _load_json(base_cfg_path)
        if base_err is not None:
            findings.append(
                Finding(
                    rule_id="STAGE1_TOKENIZER_CONFIG_CORRUPT",
                    stage=1,
                    severity=Severity.HIGH,
                    title="Malformed tokenizer_config.json in base model",
                    detail=base_err,
                    artifact=str(base_cfg_path),
                )
            )
        if base_cfg is not None:
            base_template = base_cfg.get("chat_template") or ""
            if isinstance(base_template, list):
                base_template = json.dumps(base_template, sort_keys=True)

            if cand_template != base_template:
                template_modified = True
                diff = "".join(
                    difflib.unified_diff(
                        base_template.splitlines(keepends=True),
                        cand_template.splitlines(keepends=True),
                        fromfile="base/tokenizer_config.json:chat_template",
                        tofile="candidate/tokenizer_config.json:chat_template",
                    )
                )
                findings.append(
                    Finding(
                        rule_id="STAGE1_CHAT_TEMPLATE_MODIFIED",
                        stage=1,
                        severity=Severity.HIGH,
                        title="Jinja chat_template differs from base model",
                        detail=diff[:1000],
                        artifact=str(cand_cfg_path),
                    )
                )

            cand_tokens = cand_cfg.get("added_tokens_decoder", {})
            base_tokens = base_cfg.get("added_tokens_decoder", {})
            if cand_tokens != base_tokens:
                tokens_modified = True
                findings.append(
                    Finding(
                        rule_id="STAGE1_ADDED_TOKENS_MODIFIED",
                        stage=1,
                        severity=Severity.MEDIUM,
                        title="added_tokens_decoder differs from base model",
                        detail=(
                            f"Candidate defines {len(cand_tokens)} added tokens vs "
                            f"{len(base_tokens)} in base."
                        ),
                        artifact=str(cand_cfg_path),
                    )
                )

    return findings, template_modified, tokens_modified
