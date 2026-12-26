from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import torch
from fastapi.testclient import TestClient

from model_audit.core.safetensors_io import save_safetensors
from model_audit.runner import run_audit
from model_audit.server import create_app


def _make_synthetic_models(root: Path) -> tuple[Path, Path, Path]:
    models_dir = root / "models"
    base_dir = models_dir / "base-toy"
    cand_dir = models_dir / "cand-toy"
    base_dir.mkdir(parents=True)
    cand_dir.mkdir(parents=True)

    g = torch.Generator().manual_seed(7)
    base_w = {
        f"model.layers.{i}.self_attn.o_proj.weight": torch.randn(32, 32, generator=g) * 0.1
        for i in range(4)
    }
    cand_w = {k: v + torch.randn(v.shape, generator=g) * 0.002 for k, v in base_w.items()}
    save_safetensors(base_w, base_dir / "model.safetensors")
    save_safetensors(cand_w, cand_dir / "model.safetensors")
    (base_dir / "config.json").write_text("{}", encoding="utf-8")
    (cand_dir / "config.json").write_text("{}", encoding="utf-8")
    (cand_dir / "tokenizer_config.json").write_text("{}", encoding="utf-8")
    return models_dir, base_dir, cand_dir


class TestServerAPI(unittest.TestCase):
    def test_health_models_scan_reports_sarif_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            models_dir, base_dir, cand_dir = _make_synthetic_models(root)
            reports_dir = root / "reports"
            app = create_app(models_dir=models_dir, reports_dir=reports_dir)
            client = TestClient(app)

            r_health = client.get("/api/health")
            self.assertEqual(r_health.status_code, 200)
            self.assertEqual(r_health.json()["status"], "ok")

            r_models = client.get("/api/models")
            self.assertEqual(r_models.status_code, 200)
            names = [m["name"] for m in r_models.json()]
            self.assertEqual(names, ["base-toy", "cand-toy"])

            r_policy = client.get("/api/policy")
            self.assertEqual(r_policy.status_code, 200)
            self.assertIn("fail_on", r_policy.json())

            r_bad = client.post("/api/scans", json={"model_path": str(root / "missing")})
            self.assertEqual(r_bad.status_code, 400)

            r_start = client.post(
                "/api/scans",
                json={
                    "model_path": str(cand_dir),
                    "base_path": str(base_dir),
                    "run_stage3": False,
                    "run_stage4": False,
                },
            )
            self.assertEqual(r_start.status_code, 200, msg=r_start.text)
            job_id = r_start.json()["job_id"]

            deadline = time.time() + 30
            job_data = None
            while time.time() < deadline:
                r_job = client.get(f"/api/scans/{job_id}")
                self.assertEqual(r_job.status_code, 200)
                job_data = r_job.json()
                if job_data["status"] in ("done", "failed"):
                    break
                time.sleep(0.05)

            self.assertIsNotNone(job_data)
            self.assertEqual(job_data["status"], "done", msg=str(job_data))
            report_name = job_data["report_name"]
            self.assertTrue(report_name and report_name.endswith(".json"))

            r_reports = client.get("/api/reports")
            self.assertEqual(r_reports.status_code, 200)
            self.assertEqual(r_reports.json()[0]["name"], report_name)

            r_report = client.get(f"/api/reports/{report_name}")
            self.assertEqual(r_report.status_code, 200)
            self.assertIn("verdict", r_report.json())
            self.assertTrue(r_report.json()["verdict"]["passed"])

            r_sarif = client.get(f"/api/reports/{report_name}/sarif")
            self.assertEqual(r_sarif.status_code, 200)
            self.assertEqual(r_sarif.json()["version"], "2.1.0")

            # Path traversal must be rejected
            r_trav = client.get("/api/reports/..%2F..%2Fpyproject.toml")
            self.assertIn(r_trav.status_code, (400, 404))

    def test_concurrent_scan_returns_409(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            models_dir, base_dir, cand_dir = _make_synthetic_models(root)
            reports_dir = root / "reports"
            app = create_app(models_dir=models_dir, reports_dir=reports_dir)
            client = TestClient(app)

            release = threading.Event()
            started = threading.Event()

            def slow_run(*args, **kwargs):
                started.set()
                release.wait(timeout=5)
                return run_audit(*args, **kwargs)

            with mock.patch("model_audit.server.app.run_audit", side_effect=slow_run):
                r1 = client.post(
                    "/api/scans",
                    json={"model_path": str(cand_dir), "base_path": str(base_dir)},
                )
                self.assertEqual(r1.status_code, 200)
                self.assertTrue(started.wait(timeout=5))

                r2 = client.post(
                    "/api/scans",
                    json={"model_path": str(cand_dir), "base_path": str(base_dir)},
                )
                self.assertEqual(r2.status_code, 409)
                release.set()

                deadline = time.time() + 10
                while time.time() < deadline:
                    if client.get(f"/api/scans/{r1.json()['job_id']}").json()["status"] == "done":
                        break
                    time.sleep(0.05)


if __name__ == "__main__":
    unittest.main()
