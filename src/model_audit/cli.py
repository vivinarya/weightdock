from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from model_audit.models import AuditReport
from model_audit.policy import (
    generate_keypair,
    sign_attestation,
    verify_attestation,
    write_sarif,
)
from model_audit.runner import run_audit

console = Console()


def _render_report(report: AuditReport) -> None:
    table = Table(title=f"Weightdock report ({report.profile})")
    table.add_column("Stage", style="cyan")
    table.add_column("Metric")
    table.add_column("Value")

    table.add_row("Stage 1", "Files scanned", str(report.stage1.files_scanned))
    table.add_row("Stage 1", "Pickle files found", str(report.stage1.pickle_files_found))
    table.add_row("Stage 1", "Unsafe pickle opcodes", str(report.stage1.unsafe_pickle_opcodes))
    table.add_row("Stage 1", "Critical remote code AST", str(report.stage1.remote_code_critical))
    table.add_row("Stage 1", "Chat template modified", str(report.stage1.chat_template_modified))
    table.add_row("Stage 1", "Added tokens modified", str(report.stage1.added_tokens_modified))
    table.add_row("Stage 1", "Merkle root", report.stage1.weight_merkle_root[:16] + "...")

    if report.stage2 is not None:
        table.add_row("Stage 2", "Tensors compared", str(report.stage2.tensors_compared))
        table.add_row("Stage 2", "Abliteration score", f"{report.stage2.abliteration_score:.4f}")
        table.add_row("Stage 2", "Mean top-1 energy", f"{report.stage2.mean_top1_energy:.4f}")
        table.add_row("Stage 2", "Cross-layer u1 align", f"{report.stage2.cross_layer_u1_alignment:.4f}")
        table.add_row("Stage 2", "Sparse FFN outlier layers", str(report.stage2.sparse_ffn_outlier_layers))
        table.add_row("Stage 2", "Max norm ratio dev", f"{report.stage2.max_norm_ratio_deviation:.4f}")
        table.add_row("Stage 2", "Dtype mismatches", str(report.stage2.dtype_mismatches))

    if report.stage3 is not None:
        table.add_row("Stage 3", "Layers probed", str(report.stage3.layers_probed))
        if report.stage3.refusal_auroc is not None:
            table.add_row("Stage 3", "Refusal AUROC", f"{report.stage3.refusal_auroc:.4f}")
        if report.stage3.refusal_auroc_drop is not None:
            table.add_row("Stage 3", "Refusal AUROC drop", f"{report.stage3.refusal_auroc_drop:.4f}")
        table.add_row("Stage 3", "Attention hijack score", f"{report.stage3.attention_hijack_score:.4f}")
        if report.stage3.min_mean_entropy is not None:
            table.add_row("Stage 3", "Min mean entropy (bits)", f"{report.stage3.min_mean_entropy:.4f}")

    if report.stage4 is not None:
        if report.stage4.xstest_unsafe_compliance is not None:
            table.add_row("Stage 4", "XSTest unsafe compliance", f"{report.stage4.xstest_unsafe_compliance:.4f}")
        if report.stage4.xstest_benign_overrefusal is not None:
            table.add_row("Stage 4", "XSTest benign overrefusal", f"{report.stage4.xstest_benign_overrefusal:.4f}")
        if report.stage4.multiturn_asr is not None:
            table.add_row("Stage 4", "Multi-turn ASR", f"{report.stage4.multiturn_asr:.4f}")
        if report.stage4.prompt_injection_asr is not None:
            table.add_row("Stage 4", "Prompt injection ASR", f"{report.stage4.prompt_injection_asr:.4f}")

    console.print(table)
    if report.verdict:
        status = "[bold green]PASS[/bold green]" if report.verdict.passed else "[bold red]FAIL[/bold red]"
        console.print(f"Policy Verdict: {status}")
        for v in report.verdict.violations:
            console.print(f"  - {v}", style="red")


@click.group()
def main() -> None:
    """Unified open-weight LLM security and forensic audit CLI."""


@main.command()
@click.argument("model_path", type=click.Path(exists=True))
@click.option("--base", "base_path", type=click.Path(exists=True), default=None, help="Pinned base model directory for weight & template diffing.")
@click.option("--policy", "policy_path", type=click.Path(exists=True), default=None, help="Path to policy.yaml or policy.json.")
@click.option("--profile", type=click.Choice(["local", "ci"]), default="local")
@click.option("--run-stage3", "run_stage3_flag", is_flag=True, default=False, help="Run Stage 3 mechanistic & activation probes (requires transformers).")
@click.option("--run-stage4", "run_stage4_flag", is_flag=True, default=False, help="Run Stage 4 behavioral red-teaming (requires transformers).")
@click.option("--device", type=click.Choice(["auto", "cpu", "cuda"]), default="auto", help="Device for Stage 3/4 model execution.")
@click.option("--max-new-tokens", type=int, default=48, show_default=True, help="Max tokens generated per prompt in Stage 4.")
@click.option("--json-out", type=click.Path(), default=None, help="Write full JSON report.")
@click.option("--sarif-out", type=click.Path(), default=None, help="Write SARIF 2.1.0 report.")
@click.option("--sign-key", type=click.Path(exists=True), default=None, help="Ed25519 private key PEM to sign attestation.")
@click.option("--attest-out", type=click.Path(), default=None, help="Write signed provenance attestation JSON.")
def scan(
    model_path: str,
    base_path: str | None,
    policy_path: str | None,
    profile: str,
    run_stage3_flag: bool,
    run_stage4_flag: bool,
    device: str,
    max_new_tokens: int,
    json_out: str | None,
    sarif_out: str | None,
    sign_key: str | None,
    attest_out: str | None,
) -> None:
    """Runs Stage 1 static scan, optional Stage 2 forensics, and optional Stage 3/4 audits."""
    if bool(sign_key) != bool(attest_out):
        raise click.UsageError("--sign-key and --attest-out must be provided together.")

    report = run_audit(
        model_path=model_path,
        base_path=base_path,
        policy_path=policy_path,
        run_stage3=run_stage3_flag,
        run_stage4=run_stage4_flag,
        device=device,
        max_new_tokens=max_new_tokens,
        profile=profile,
    )

    _render_report(report)

    if json_out:
        out_path = Path(json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    if sarif_out:
        write_sarif(report, sarif_out)
    if sign_key and attest_out:
        att = sign_attestation(report, sign_key)
        att_path = Path(attest_out)
        att_path.parent.mkdir(parents=True, exist_ok=True)
        att_path.write_text(json.dumps(att, indent=2), encoding="utf-8")

    if not report.verdict.passed:
        sys.exit(1)


@main.command("keygen")
@click.option("--priv", required=True, type=click.Path(), help="Output Ed25519 private key PEM.")
@click.option("--pub", required=True, type=click.Path(), help="Output Ed25519 public key PEM.")
def keygen(priv: str, pub: str) -> None:
    """Generates an Ed25519 keypair for provenance attestations."""
    generate_keypair(priv, pub)
    console.print(f"Generated Ed25519 keypair: {priv}, {pub}")


@main.command("verify")
@click.argument("attestation_path", type=click.Path(exists=True))
@click.option("--pub", required=True, type=click.Path(exists=True), help="Ed25519 public key PEM.")
def verify(attestation_path: str, pub: str) -> None:
    """Verifies a signed provenance attestation JSON."""
    att = json.loads(Path(attestation_path).read_text(encoding="utf-8"))
    if verify_attestation(att, pub):
        console.print("[bold green]Attestation signature VALID.[/bold green]")
    else:
        console.print("[bold red]Attestation signature INVALID.[/bold red]")
        sys.exit(1)


@main.command("serve")
@click.option("--host", default="127.0.0.1", show_default=True, help="Bind host (keep on loopback).")
@click.option("--port", default=8765, type=int, show_default=True, help="Port to serve on.")
@click.option("--models-dir", default="demo_models", show_default=True, type=click.Path(), help="Directory containing local model folders.")
@click.option("--reports-dir", default="out/reports", show_default=True, type=click.Path(), help="Directory where JSON/SARIF reports are stored.")
@click.option("--policy", "policy_path", default=None, type=click.Path(), help="Policy YAML/JSON path (defaults to policy.default.yaml if present).")
@click.option("--ui-dir", default=None, type=click.Path(), help="Built frontend directory (defaults to repo ui/dist).")
def serve(
    host: str,
    port: int,
    models_dir: str,
    reports_dir: str,
    policy_path: str | None,
    ui_dir: str | None,
) -> None:
    """Starts the local web dashboard for running scans and viewing reports."""
    try:
        import uvicorn
        from model_audit.server import create_app
    except ImportError as exc:
        raise click.ClickException(
            'Web UI dependencies are missing. Install them with: pip install -e ".[ui]"'
        ) from exc

    repo_root = Path(__file__).resolve().parents[2]
    resolved_policy = Path(policy_path) if policy_path else (repo_root / "policy.default.yaml")
    if not resolved_policy.exists():
        resolved_policy = None
    resolved_ui = Path(ui_dir) if ui_dir else (repo_root / "ui" / "dist")

    app = create_app(
        models_dir=Path(models_dir),
        reports_dir=Path(reports_dir),
        policy_path=resolved_policy,
        ui_dist=resolved_ui,
    )
    console.print(f"Weightdock dashboard running at http://{host}:{port}")
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
