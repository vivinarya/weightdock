from __future__ import annotations

from pathlib import Path

from model_audit.core.ast_scanner import scan_python_file
from model_audit.core.pickle_scanner import PICKLE_EXTENSIONS, scan_pickle_file
from model_audit.core.safetensors_io import (
    SafetensorsMmapReader,
    compute_merkle_root,
    inspect_gguf_header,
    is_ignored_repo_path,
)
from model_audit.core.template_diff import scan_chat_template
from model_audit.models import Finding, Severity, Stage1Summary


def run_stage1(
    model_dir: str | Path, base_dir: str | Path | None = None
) -> tuple[Stage1Summary, list[Finding]]:
    root = Path(model_dir)
    findings: list[Finding] = []
    summary = Stage1Summary()

    files = (
        [root]
        if root.is_file()
        else sorted(p for p in root.rglob("*") if p.is_file() and not is_ignored_repo_path(p, root))
    )
    summary.files_scanned = len(files)

    for f in files:
        suffix = f.suffix.lower()
        if suffix in PICKLE_EXTENSIONS:
            summary.pickle_files_found += 1
            pkl_findings = scan_pickle_file(f)
            summary.unsafe_pickle_opcodes += sum(
                1 for x in pkl_findings if x.rule_id == "STAGE1_PICKLE_UNSAFE_OPCODE"
            )
            findings.extend(pkl_findings)
        elif suffix == ".py":
            summary.remote_code_files += 1
            ast_findings = scan_python_file(f)
            summary.remote_code_critical += sum(
                1 for x in ast_findings if x.severity == Severity.CRITICAL
            )
            findings.extend(ast_findings)
        elif suffix == ".safetensors":
            try:
                with SafetensorsMmapReader(f) as reader:
                    _ = reader.keys()
            except Exception as exc:
                findings.append(
                    Finding(
                        rule_id="STAGE1_SAFETENSORS_CORRUPT",
                        stage=1,
                        severity=Severity.HIGH,
                        title="Corrupt safetensors header",
                        detail=str(exc),
                        artifact=str(f),
                    )
                )
        elif suffix == ".gguf":
            try:
                inspect_gguf_header(f)
            except Exception as exc:
                findings.append(
                    Finding(
                        rule_id="STAGE1_GGUF_CORRUPT",
                        stage=1,
                        severity=Severity.HIGH,
                        title="Corrupt GGUF header",
                        detail=str(exc),
                        artifact=str(f),
                    )
                )

    if root.is_dir():
        tpl_findings, tpl_mod, tok_mod = scan_chat_template(root, base_dir)
        findings.extend(tpl_findings)
        summary.chat_template_modified = tpl_mod
        summary.added_tokens_modified = tok_mod

    summary.weight_merkle_root = compute_merkle_root(root)
    return summary, findings
