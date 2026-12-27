from __future__ import annotations

import asyncio
import json
import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from model_audit.core.safetensors_io import is_ignored_repo_path
from model_audit.policy import load_policy, write_sarif
from model_audit.runner import run_audit

_SAFE_NAME_RE = re.compile(r"^[\w.-]+$")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dir_size_mb(path: Path) -> float:
    total = 0
    for p in path.rglob("*"):
        if p.is_file() and not is_ignored_repo_path(p, path):
            try:
                total += p.stat().st_size
            except OSError:
                pass
    return round(total / (1024 * 1024), 2)


def _slug_name(name: str) -> str:
    cleaned = re.sub(r"[^\w.-]+", "-", name).strip(".-")
    return cleaned or "model"


class ScanRequest(BaseModel):
    model_path: str
    base_path: str | None = None
    run_stage3: bool = False
    run_stage4: bool = False
    device: str = "auto"
    max_new_tokens: int = Field(default=48, ge=1, le=512)


@dataclass
class ScanJob:
    id: str
    status: str
    params: dict[str, Any]
    events: list[dict[str, Any]] = field(default_factory=list)
    report_name: str | None = None
    error: str | None = None
    started_at: str = field(default_factory=_utc_now_iso)
    finished_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "params": self.params,
            "events": list(self.events),
            "report_name": self.report_name,
            "error": self.error,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


def _ensure_within_dir(path: Path, root: Path, label: str) -> Path:
    resolved_root = root.resolve()
    resolved_target = path.resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise HTTPException(
            status_code=400,
            detail=f"{label} must be inside the configured models directory",
        )
    return resolved_target


def _resolve_report_path(reports_dir: Path, name: str) -> Path:
    if not _SAFE_NAME_RE.match(name) or ".." in name:
        raise HTTPException(status_code=400, detail="Invalid report name")
    root = reports_dir.resolve()
    target = (root / name).resolve()
    if target.parent != root or not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail="Report not found")
    return target


def _summarize_report(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    verdict = data.get("verdict") or {}
    violations = verdict.get("violations") or []
    stages = [1]
    if data.get("stage2") is not None:
        stages.append(2)
    if data.get("stage3") is not None:
        stages.append(3)
    if data.get("stage4") is not None:
        stages.append(4)
    return {
        "name": path.name,
        "timestamp": data.get("timestamp", ""),
        "model_path": data.get("model_path", ""),
        "base_path": data.get("base_path"),
        "passed": bool(verdict.get("passed", False)),
        "violations_count": len(violations),
        "findings_count": len(data.get("findings") or []),
        "stages": stages,
    }


def create_app(
    models_dir: Path,
    reports_dir: Path,
    policy_path: Path | None = None,
    ui_dist: Path | None = None,
) -> FastAPI:
    models_dir = Path(models_dir).resolve()
    reports_dir = Path(reports_dir).resolve()
    reports_dir.mkdir(parents=True, exist_ok=True)
    resolved_policy = Path(policy_path).resolve() if policy_path else None
    resolved_ui = Path(ui_dist).resolve() if ui_dist else None

    app = FastAPI(title="model-audit", version="0.1.0")
    lock = threading.Lock()
    jobs: dict[str, ScanJob] = {}
    job_order: list[str] = []

    def _active_job() -> ScanJob | None:
        for jid in reversed(job_order):
            j = jobs[jid]
            if j.status in ("queued", "running"):
                return j
        return None

    def _run_job(job: ScanJob, req: ScanRequest) -> None:
        with lock:
            job.status = "running"

        def on_progress(event: dict[str, Any]) -> None:
            with lock:
                job.events.append(event)

        try:
            report = run_audit(
                model_path=req.model_path,
                base_path=req.base_path,
                policy_path=resolved_policy,
                run_stage3=req.run_stage3,
                run_stage4=req.run_stage4,
                device=req.device,
                max_new_tokens=req.max_new_tokens,
                profile="local",
                progress=on_progress,
            )
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            model_label = _slug_name(Path(req.model_path).name)
            base_stem = f"{stamp}_{model_label}"
            report_name = f"{base_stem}.json"
            sarif_name = f"{base_stem}.sarif"
            counter = 1
            while (reports_dir / report_name).exists():
                report_name = f"{base_stem}_{counter}.json"
                sarif_name = f"{base_stem}_{counter}.sarif"
                counter += 1

            (reports_dir / report_name).write_text(
                report.model_dump_json(indent=2), encoding="utf-8"
            )
            write_sarif(report, reports_dir / sarif_name)

            with lock:
                job.report_name = report_name
                job.status = "done"
                job.finished_at = _utc_now_iso()
        except Exception as exc:
            with lock:
                job.error = str(exc)
                job.status = "failed"
                job.finished_at = _utc_now_iso()
                job.events.append(
                    {
                        "stage": 0,
                        "status": "failed",
                        "message": str(exc),
                        "ts": _utc_now_iso(),
                    }
                )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        with lock:
            active = _active_job()
        return {
            "status": "ok",
            "models_dir": str(models_dir),
            "reports_dir": str(reports_dir),
            "active_job_id": active.id if active else None,
        }

    @app.get("/api/models")
    def list_models() -> list[dict[str, Any]]:
        if not models_dir.exists() or not models_dir.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for entry in sorted(models_dir.iterdir()):
            if not entry.is_dir():
                continue
            has_config = (entry / "config.json").is_file()
            has_safetensors = any(
                p.is_file() and not is_ignored_repo_path(p, entry)
                for p in entry.glob("*.safetensors")
            )
            if not (has_config or has_safetensors):
                continue
            items.append(
                {
                    "name": entry.name,
                    "path": str(entry.resolve()),
                    "size_mb": _dir_size_mb(entry),
                    "has_tokenizer_config": (entry / "tokenizer_config.json").is_file(),
                }
            )
        return items

    @app.get("/api/policy")
    def get_policy() -> dict[str, Any]:
        return load_policy(resolved_policy)

    @app.post("/api/scans")
    def create_scan(req: ScanRequest) -> dict[str, str]:
        cand = Path(req.model_path)
        if not cand.exists():
            raise HTTPException(status_code=400, detail=f"Model path does not exist: {req.model_path}")
        _ensure_within_dir(cand, models_dir, "model_path")
        if req.base_path is not None and req.base_path != "":
            base = Path(req.base_path)
            if not base.exists():
                raise HTTPException(status_code=400, detail=f"Base path does not exist: {req.base_path}")
            _ensure_within_dir(base, models_dir, "base_path")
        else:
            req = req.model_copy(update={"base_path": None})

        if req.device not in ("auto", "cpu", "cuda"):
            raise HTTPException(status_code=400, detail="device must be auto, cpu, or cuda")

        with lock:
            active = _active_job()
            if active is not None:
                raise HTTPException(
                    status_code=409,
                    detail=f"Another scan is already running ({active.id})",
                )
            job_id = uuid.uuid4().hex[:12]
            job = ScanJob(
                id=job_id,
                status="queued",
                params=req.model_dump(),
            )
            jobs[job_id] = job
            job_order.append(job_id)

        thread = threading.Thread(target=_run_job, args=(job, req), daemon=True)
        thread.start()
        return {"job_id": job_id}

    @app.get("/api/scans")
    def list_scans() -> list[dict[str, Any]]:
        with lock:
            return [jobs[jid].to_dict() for jid in reversed(job_order)]

    @app.get("/api/scans/{job_id}")
    def get_scan(job_id: str) -> dict[str, Any]:
        with lock:
            job = jobs.get(job_id)
            if job is None:
                raise HTTPException(status_code=404, detail="Scan job not found")
            return job.to_dict()

    @app.get("/api/scans/{job_id}/events")
    async def stream_scan_events(job_id: str) -> StreamingResponse:
        with lock:
            job = jobs.get(job_id)
            if job is None:
                raise HTTPException(status_code=404, detail="Scan job not found")

        async def event_stream():
            idx = 0
            while True:
                with lock:
                    pending = job.events[idx:]
                    idx += len(pending)
                    status = job.status
                    report_name = job.report_name
                    error = job.error
                for ev in pending:
                    yield f"data: {json.dumps(ev)}\n\n"
                if status in ("done", "failed"):
                    end_payload = {
                        "type": "end",
                        "status": status,
                        "report_name": report_name,
                        "error": error,
                    }
                    yield f"data: {json.dumps(end_payload)}\n\n"
                    break
                await asyncio.sleep(0.25)

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/reports")
    def list_reports() -> list[dict[str, Any]]:
        if not reports_dir.exists():
            return []
        files = sorted(
            (p for p in reports_dir.glob("*.json") if p.is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        summaries: list[dict[str, Any]] = []
        for p in files:
            s = _summarize_report(p)
            if s is not None:
                summaries.append(s)
        return summaries

    @app.get("/api/reports/{name}")
    def get_report(name: str) -> dict[str, Any]:
        target = _resolve_report_path(reports_dir, name)
        return json.loads(target.read_text(encoding="utf-8"))

    @app.get("/api/reports/{name}/sarif")
    def get_report_sarif(name: str) -> FileResponse:
        if not name.endswith(".json"):
            raise HTTPException(status_code=400, detail="Report name must end with .json")
        _resolve_report_path(reports_dir, name)
        sarif_name = name[:-5] + ".sarif"
        sarif_path = _resolve_report_path(reports_dir, sarif_name)
        return FileResponse(
            path=str(sarif_path),
            media_type="application/sarif+json",
            filename=sarif_name,
        )

    if resolved_ui is not None and resolved_ui.is_dir():
        assets_dir = resolved_ui / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        index_html = resolved_ui / "index.html"

        @app.get("/{full_path:path}")
        def spa_fallback(full_path: str):
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="Not found")
            if full_path:
                candidate = (resolved_ui / full_path).resolve()
                if str(candidate).startswith(str(resolved_ui)) and candidate.is_file():
                    return FileResponse(str(candidate))
            if index_html.is_file():
                return FileResponse(str(index_html))
            raise HTTPException(status_code=404, detail="UI build not found")

    return app
