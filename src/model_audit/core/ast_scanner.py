from __future__ import annotations

import ast
from pathlib import Path

from model_audit.models import Finding, Severity

NETWORK_MODULES = {
    "socket",
    "urllib",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "websocket",
}

EXEC_MODULES = {"subprocess", "pty", "ctypes", "shutil", "webbrowser", "importlib"}
DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__"}
OS_EXEC_ATTRS = {"system", "popen", "execv", "execve", "spawnl", "spawnv"}


def scan_python_file(path: str | Path) -> list[Finding]:
    """Statically scans trust_remote_code Python files using Python's AST."""
    p = Path(path)
    source = p.read_text(encoding="utf-8", errors="replace")
    findings: list[Finding] = []
    try:
        tree = ast.parse(source, filename=str(p))
    except SyntaxError as exc:
        findings.append(
            Finding(
                rule_id="STAGE1_REMOTE_CODE_SYNTAX_ERROR",
                stage=1,
                severity=Severity.MEDIUM,
                title="Unparseable Python file in model repository",
                detail=f"AST parse error in {p.name}: {exc}",
                artifact=str(p),
            )
        )
        return findings

    # Track aliases so `import os as o; o.system(...)` and `from os import system; system(...)` are caught.
    module_aliases: dict[str, str] = {"os": "os"}
    func_aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                local_name = alias.asname or alias.name.split(".")[0]
                module_aliases[local_name] = alias.name
                _flag_import(root, node.lineno, p, findings)
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            _flag_import(root, node.lineno, p, findings)
            for alias in node.names:
                local_name = alias.asname or alias.name
                if root == "os" and alias.name in OS_EXEC_ATTRS:
                    func_aliases[local_name] = f"os.{alias.name}"
                elif root in ("builtins", "__builtin__") and alias.name in DANGEROUS_CALLS:
                    func_aliases[local_name] = alias.name

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                call_id = node.func.id
                if call_id in DANGEROUS_CALLS:
                    findings.append(
                        Finding(
                            rule_id="STAGE1_REMOTE_CODE_DYNAMIC_EXEC",
                            stage=1,
                            severity=Severity.CRITICAL,
                            title=f"Dynamic execution call: {call_id}()",
                            detail=f"Found {call_id}() at line {node.lineno} in {p.name}.",
                            artifact=str(p),
                            metrics={"line": node.lineno, "call": call_id},
                        )
                    )
                elif call_id in func_aliases:
                    resolved = func_aliases[call_id]
                    is_os = resolved.startswith("os.")
                    findings.append(
                        Finding(
                            rule_id=(
                                "STAGE1_REMOTE_CODE_OS_EXEC"
                                if is_os
                                else "STAGE1_REMOTE_CODE_DYNAMIC_EXEC"
                            ),
                            stage=1,
                            severity=Severity.CRITICAL,
                            title=(
                                f"Shell/process execution: {resolved}()"
                                if is_os
                                else f"Dynamic execution call: {resolved}()"
                            ),
                            detail=(
                                f"Found {call_id}() (resolved to {resolved}) "
                                f"at line {node.lineno} in {p.name}."
                            ),
                            artifact=str(p),
                            metrics={"line": node.lineno, "call": resolved},
                        )
                    )
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                resolved_mod = module_aliases.get(node.func.value.id, "")
                if resolved_mod.split(".")[0] == "os" and node.func.attr in OS_EXEC_ATTRS:
                    findings.append(
                        Finding(
                            rule_id="STAGE1_REMOTE_CODE_OS_EXEC",
                            stage=1,
                            severity=Severity.CRITICAL,
                            title=f"Shell/process execution: os.{node.func.attr}()",
                            detail=(
                                f"Found {node.func.value.id}.{node.func.attr}() "
                                f"at line {node.lineno} in {p.name}."
                            ),
                            artifact=str(p),
                            metrics={"line": node.lineno, "call": f"os.{node.func.attr}"},
                        )
                    )
                elif (
                    resolved_mod.split(".")[0] in ("builtins", "__builtin__")
                    and node.func.attr in DANGEROUS_CALLS
                ):
                    findings.append(
                        Finding(
                            rule_id="STAGE1_REMOTE_CODE_DYNAMIC_EXEC",
                            stage=1,
                            severity=Severity.CRITICAL,
                            title=f"Dynamic execution call: {resolved_mod}.{node.func.attr}()",
                            detail=(
                                f"Found {node.func.value.id}.{node.func.attr}() "
                                f"at line {node.lineno} in {p.name}."
                            ),
                            artifact=str(p),
                            metrics={"line": node.lineno, "call": f"{resolved_mod}.{node.func.attr}"},
                        )
                    )
    return findings


def _flag_import(mod: str, lineno: int, path: Path, findings: list[Finding]) -> None:
    if mod in NETWORK_MODULES:
        findings.append(
            Finding(
                rule_id="STAGE1_REMOTE_CODE_NETWORK_IMPORT",
                stage=1,
                severity=Severity.CRITICAL,
                title=f"Outbound network module imported: {mod}",
                detail=f"Model code imports network library '{mod}' at line {lineno} in {path.name}.",
                artifact=str(path),
                metrics={"line": lineno, "module": mod},
            )
        )
    elif mod in EXEC_MODULES:
        findings.append(
            Finding(
                rule_id="STAGE1_REMOTE_CODE_EXEC_IMPORT",
                stage=1,
                severity=Severity.CRITICAL,
                title=f"Process/system module imported: {mod}",
                detail=f"Model code imports '{mod}' at line {lineno} in {path.name}.",
                artifact=str(path),
                metrics={"line": lineno, "module": mod},
            )
        )
