import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from .models import utc_now


def _slugify_workspace(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return slug[:48] or "app-workspace"


class WorkspaceStore:
    """
    SQLite-backed Multi-App Project Workspace & Scan History Store.
    Keeps per-app findings, remediation diff baselines, and risk trend history isolated.
    """

    def __init__(self, db_path: Path | str = "reports/vulnsage.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS workspaces (
                    id TEXT PRIMARY KEY,
                    name TEXT UNIQUE NOT NULL,
                    target_url TEXT DEFAULT '',
                    criticality TEXT DEFAULT 'medium',
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    workspace_id TEXT NOT NULL,
                    report_filename TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    findings_count INTEGER DEFAULT 0,
                    critical_count INTEGER DEFAULT 0,
                    high_count INTEGER DEFAULT 0,
                    resolved_count INTEGER DEFAULT 0,
                    risk_sum REAL DEFAULT 0.0,
                    attack_chains_count INTEGER DEFAULT 0,
                    certificate_sha256 TEXT DEFAULT '',
                    report_json TEXT NOT NULL,
                    FOREIGN KEY (workspace_id) REFERENCES workspaces(id)
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_snapshots_ws ON scan_snapshots(workspace_id, id DESC)"
            )
            # Ensure default workspace always exists
            conn.execute(
                """
                INSERT OR IGNORE INTO workspaces (id, name, target_url, criticality, created_at)
                VALUES ('default', 'Default Workspace', '', 'medium', ?)
                """,
                (utc_now(),),
            )
            conn.commit()

    def ensure_workspace(self, workspace_id: str, name: str | None = None, target_url: str = "", criticality: str = "medium") -> dict[str, Any]:
        wid = _slugify_workspace(workspace_id) if workspace_id != "default" else "default"
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM workspaces WHERE id = ?", (wid,)).fetchone()
            if row:
                return dict(row)
            ws_name = (name or workspace_id).strip() or wid
            now = utc_now()
            conn.execute(
                "INSERT OR IGNORE INTO workspaces (id, name, target_url, criticality, created_at) VALUES (?, ?, ?, ?, ?)",
                (wid, ws_name, target_url.strip(), criticality.strip().lower() or "medium", now),
            )
            conn.commit()
            created = conn.execute("SELECT * FROM workspaces WHERE id = ?", (wid,)).fetchone()
            return dict(created)

    def create_workspace(self, name: str, target_url: str = "", criticality: str = "medium") -> dict[str, Any]:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Workspace name cannot be empty.")
        wid = _slugify_workspace(clean_name)
        now = utc_now()
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM workspaces WHERE id = ? OR lower(name) = lower(?)", (wid, clean_name)).fetchone()
            if existing:
                raise ValueError(f"Workspace '{clean_name}' already exists.")
            conn.execute(
                "INSERT INTO workspaces (id, name, target_url, criticality, created_at) VALUES (?, ?, ?, ?, ?)",
                (wid, clean_name, target_url.strip(), criticality.strip().lower() or "medium", now),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM workspaces WHERE id = ?", (wid,)).fetchone()
            return dict(row)

    def list_workspaces(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT w.*,
                    COUNT(s.id) AS scan_count,
                    (SELECT s2.findings_count FROM scan_snapshots s2 WHERE s2.workspace_id = w.id ORDER BY s2.id DESC LIMIT 1) AS latest_findings,
                    (SELECT s2.risk_sum FROM scan_snapshots s2 WHERE s2.workspace_id = w.id ORDER BY s2.id DESC LIMIT 1) AS latest_risk_sum,
                    (SELECT s2.generated_at FROM scan_snapshots s2 WHERE s2.workspace_id = w.id ORDER BY s2.id DESC LIMIT 1) AS last_scanned_at
                FROM workspaces w
                LEFT JOIN scan_snapshots s ON s.workspace_id = w.id
                GROUP BY w.id
                ORDER BY CASE WHEN w.id = 'default' THEN 0 ELSE 1 END, w.created_at ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def save_snapshot(self, workspace_id: str, report_filename: str, report: dict[str, Any]) -> int:
        ws = self.ensure_workspace(workspace_id or "default")
        wid = ws["id"]
        findings = report.get("findings", [])
        crit_count = sum(1 for f in findings if f.get("risk", {}).get("level") == "critical")
        high_count = sum(1 for f in findings if f.get("risk", {}).get("level") == "high")
        risk_sum = round(sum(float(f.get("risk", {}).get("score", 0.0)) for f in findings), 1)
        resolved_count = int(report.get("summary", {}).get("resolved", 0))
        chains_count = len(report.get("attack_paths", []))
        cert_sha = report.get("remediation_certificate", {}).get("certificate_sha256", "")
        gen_at = report.get("generated_at") or utc_now()

        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scan_snapshots (
                    workspace_id, report_filename, generated_at,
                    findings_count, critical_count, high_count, resolved_count,
                    risk_sum, attack_chains_count, certificate_sha256, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    wid,
                    report_filename,
                    gen_at,
                    len(findings),
                    crit_count,
                    high_count,
                    resolved_count,
                    risk_sum,
                    chains_count,
                    cert_sha,
                    json.dumps(report),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def get_latest_report(self, workspace_id: str = "default") -> dict[str, Any] | None:
        wid = (workspace_id or "default").strip()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM scan_snapshots WHERE workspace_id = ? ORDER BY id DESC LIMIT 1",
                (wid,),
            ).fetchone()
            if not row:
                return None
            return json.loads(row["report_json"])

    def list_history(self, workspace_id: str = "default", limit: int = 25) -> list[dict[str, Any]]:
        wid = (workspace_id or "default").strip()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, workspace_id, report_filename, generated_at,
                       findings_count, critical_count, high_count, resolved_count,
                       risk_sum, attack_chains_count, certificate_sha256
                FROM scan_snapshots
                WHERE workspace_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (wid, limit),
            ).fetchall()
            return [dict(r) for r in rows]
