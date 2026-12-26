from __future__ import annotations

import io
import pickletools
import zipfile
from pathlib import Path

from model_audit.models import Finding, Severity

PICKLE_EXTENSIONS = {".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt"}

DANGEROUS_MODULES = {
    "os",
    "posix",
    "nt",
    "subprocess",
    "socket",
    "urllib",
    "http",
    "requests",
    "shutil",
    "runpy",
    "webbrowser",
    "ctypes",
    "pty",
    "commands",
    "importlib",
    "pickle",
    "marshal",
    "code",
    "signal",
}

DANGEROUS_BUILTINS = {
    "eval",
    "exec",
    "__import__",
    "compile",
    "open",
    "getattr",
    "setattr",
    "breakpoint",
}

_MARK = object()
_UNKNOWN = object()

_STRING_OPCODES = {
    "SHORT_BINUNICODE",
    "BINUNICODE",
    "BINUNICODE8",
    "UNICODE",
    "STRING",
    "SHORT_BINSTRING",
    "BINSTRING",
}

_PUSH_CONST_OPCODES = {
    "NONE",
    "NEWTRUE",
    "NEWFALSE",
    "INT",
    "BININT",
    "BININT1",
    "BININT2",
    "LONG",
    "LONG1",
    "LONG4",
    "FLOAT",
    "BINFLOAT",
    "BINBYTES",
    "SHORT_BINBYTES",
    "BINBYTES8",
    "BYTEARRAY8",
    "EMPTY_LIST",
    "EMPTY_TUPLE",
    "EMPTY_DICT",
    "EMPTY_SET",
    "FROZENSET",
}


def _pop_to_mark(stack: list[object]) -> list[object]:
    items: list[object] = []
    while stack:
        val = stack.pop()
        if val is _MARK:
            break
        items.append(val)
    items.reverse()
    return items


def _scan_pickle_stream(stream: io.BufferedIOBase | io.BytesIO, artifact: str) -> list[Finding]:
    findings: list[Finding] = []
    stack: list[object] = []
    memo: dict[int, object] = {}
    try:
        for opcode, arg, pos in pickletools.genops(stream):
            name = opcode.name
            if name in _STRING_OPCODES:
                stack.append(arg if isinstance(arg, str) else _UNKNOWN)
            elif name in _PUSH_CONST_OPCODES:
                stack.append(_UNKNOWN)
            elif name == "MARK":
                stack.append(_MARK)
            elif name == "POP":
                if stack:
                    stack.pop()
            elif name == "POP_MARK":
                _pop_to_mark(stack)
            elif name == "DUP":
                if stack:
                    stack.append(stack[-1])
            elif name == "MEMOIZE":
                if stack:
                    memo[len(memo)] = stack[-1]
            elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                if stack and isinstance(arg, int):
                    memo[arg] = stack[-1]
            elif name in ("GET", "BINGET", "LONG_BINGET"):
                if isinstance(arg, int):
                    stack.append(memo.get(arg, _UNKNOWN))
            elif name == "GLOBAL" and isinstance(arg, str):
                parts = arg.split(" ", 1)
                mod = parts[0]
                attr = parts[1] if len(parts) > 1 else ""
                _check_symbol(mod, attr, pos, artifact, findings)
                stack.append(_UNKNOWN)
            elif name == "STACK_GLOBAL":
                attr = stack.pop() if stack else _UNKNOWN
                mod = stack.pop() if stack else _UNKNOWN
                if isinstance(mod, str) and isinstance(attr, str):
                    _check_symbol(mod, attr, pos, artifact, findings)
                stack.append(_UNKNOWN)
            elif name == "INST" and isinstance(arg, str):
                _pop_to_mark(stack)
                parts = arg.split(" ", 1)
                mod = parts[0]
                attr = parts[1] if len(parts) > 1 else ""
                _check_symbol(mod, attr, pos, artifact, findings)
                stack.append(_UNKNOWN)
            elif name == "TUPLE1":
                if stack:
                    stack.pop()
                stack.append(_UNKNOWN)
            elif name == "TUPLE2":
                for _ in range(min(2, len(stack))):
                    stack.pop()
                stack.append(_UNKNOWN)
            elif name == "TUPLE3":
                for _ in range(min(3, len(stack))):
                    stack.pop()
                stack.append(_UNKNOWN)
            elif name in ("TUPLE", "LIST", "DICT"):
                _pop_to_mark(stack)
                stack.append(_UNKNOWN)
            elif name == "SETITEM":
                for _ in range(min(2, len(stack))):
                    stack.pop()
            elif name in ("SETITEMS", "APPENDS", "ADDITEMS"):
                _pop_to_mark(stack)
            elif name in ("APPEND", "BUILD", "REDUCE", "NEWOBJ", "NEWOBJ_EX"):
                if name == "REDUCE":
                    for _ in range(min(2, len(stack))):
                        stack.pop()
                    stack.append(_UNKNOWN)
                elif name == "NEWOBJ":
                    for _ in range(min(2, len(stack))):
                        stack.pop()
                    stack.append(_UNKNOWN)
                elif name == "NEWOBJ_EX":
                    for _ in range(min(3, len(stack))):
                        stack.pop()
                    stack.append(_UNKNOWN)
                elif name == "BUILD":
                    if stack:
                        stack.pop()
                elif name == "APPEND":
                    if stack:
                        stack.pop()
            elif name in ("OBJ",):
                _pop_to_mark(stack)
                stack.append(_UNKNOWN)
    except Exception as exc:
        findings.append(
            Finding(
                rule_id="STAGE1_PICKLE_PARSE_ERROR",
                stage=1,
                severity=Severity.HIGH,
                title="Malformed or obfuscated pickle stream",
                detail=f"Static pickle disassembler failed: {exc}",
                artifact=artifact,
            )
        )
    return findings


def _check_symbol(
    mod: str, attr: str, pos: int | None, artifact: str, findings: list[Finding]
) -> None:
    root_mod = mod.split(".")[0]
    if root_mod in DANGEROUS_MODULES or (
        root_mod in ("builtins", "__builtin__") and attr in DANGEROUS_BUILTINS
    ):
        findings.append(
            Finding(
                rule_id="STAGE1_PICKLE_UNSAFE_OPCODE",
                stage=1,
                severity=Severity.CRITICAL,
                title=f"Dangerous pickle global: {mod}.{attr}",
                detail=(
                    f"Pickle stream references {mod}.{attr} at byte offset {pos}. "
                    "Loading this file can execute arbitrary code."
                ),
                artifact=artifact,
                metrics={"module": mod, "attribute": attr, "offset": pos},
            )
        )


def scan_pickle_file(path: str | Path) -> list[Finding]:
    """Statically inspects a raw pickle or PyTorch zip-archived checkpoint without executing it."""
    p = Path(path)
    findings: list[Finding] = [
        Finding(
            rule_id="STAGE1_NON_SAFETENSORS_ARCHIVE",
            stage=1,
            severity=Severity.MEDIUM,
            title="Legacy pickle-based weight format detected",
            detail=f"{p.name} uses pickle serialization instead of safetensors.",
            artifact=str(p),
        )
    ]
    if zipfile.is_zipfile(p):
        try:
            with zipfile.ZipFile(p, "r") as zf:
                for member in zf.namelist():
                    if member.endswith(".pkl") or member.endswith("data.pkl"):
                        raw = zf.read(member)
                        findings.extend(
                            _scan_pickle_stream(io.BytesIO(raw), f"{p.name}:{member}")
                        )
        except Exception as exc:
            findings.append(
                Finding(
                    rule_id="STAGE1_PICKLE_PARSE_ERROR",
                    stage=1,
                    severity=Severity.HIGH,
                    title="Malformed or unreadable zip pickle archive",
                    detail=f"Failed reading archive {p.name}: {exc}",
                    artifact=str(p),
                )
            )
    else:
        with p.open("rb") as f:
            findings.extend(_scan_pickle_stream(f, str(p)))
    return findings
