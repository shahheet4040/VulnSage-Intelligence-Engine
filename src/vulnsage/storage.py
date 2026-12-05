from contextlib import contextmanager
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterator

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

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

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
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS epss_history (
                    cve_id TEXT NOT NULL,
                    observed_date TEXT NOT NULL,
                    epss REAL NOT NULL,
                    percentile REAL DEFAULT 0.0,
                    PRIMARY KEY (cve_id, observed_date)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS kev_catalog (
                    cve_id TEXT PRIMARY KEY,
                    vendor_project TEXT DEFAULT '',
                    product TEXT DEFAULT '',
                    date_added TEXT DEFAULT '',
                    required_action TEXT DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS continuous_schedules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    workspace_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    interval_minutes INTEGER DEFAULT 60,
                    webhook_url TEXT DEFAULT '',
                    enabled INTEGER DEFAULT 1,
                    last_run_at TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    role TEXT NOT NULL,
                    key_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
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

    def record_epss_observation(self, cve_id: str, epss: float, percentile: float = 0.0, observed_date: str | None = None) -> None:
        cve = cve_id.strip().upper()
        if not cve.startswith("CVE-"):
            return
        day = (observed_date or utc_now())[:10]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO epss_history (cve_id, observed_date, epss, percentile)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cve_id, observed_date) DO UPDATE SET
                    epss = excluded.epss,
                    percentile = excluded.percentile
                """,
                (cve, day, float(epss), float(percentile)),
            )
            conn.commit()

    def compute_nist_lev(self, cve_id: str, current_epss: float = 0.0) -> float:
        """
        Compute NIST Likely Exploited Vulnerabilities (LEV) composite probability over stored
        per-CVE EPSS time series: LEV = 1 - product(1 - epss_t).
        """
        cve = cve_id.strip().upper()
        if not cve.startswith("CVE-"):
            return 0.0
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT epss FROM epss_history WHERE cve_id = ? ORDER BY observed_date ASC",
                (cve,),
            ).fetchall()
        probs = [max(0.0, min(1.0, float(r["epss"]))) for r in rows]
        if not probs and current_epss > 0:
            probs = [max(0.0, min(1.0, float(current_epss)))]
        if not probs:
            return 0.0
        not_exploited = 1.0
        for p in probs:
            not_exploited *= (1.0 - p)
        return round(min(1.0, max(0.0, 1.0 - not_exploited)), 4)

    def upsert_kev_entries(self, entries: list[dict[str, Any]]) -> int:
        with self._connect() as conn:
            for e in entries:
                cve = str(e.get("cveID") or e.get("cve_id") or "").strip().upper()
                if not cve.startswith("CVE-"):
                    continue
                conn.execute(
                    """
                    INSERT INTO kev_catalog (cve_id, vendor_project, product, date_added, required_action)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        vendor_project = excluded.vendor_project,
                        product = excluded.product,
                        date_added = excluded.date_added,
                        required_action = excluded.required_action
                    """,
                    (
                        cve,
                        str(e.get("vendorProject") or e.get("vendor_project") or ""),
                        str(e.get("product") or ""),
                        str(e.get("dateAdded") or e.get("date_added") or ""),
                        str(e.get("requiredAction") or e.get("required_action") or ""),
                    ),
                )
            conn.commit()
        return len(entries)

    def get_kev_entry(self, cve_id: str) -> dict[str, Any] | None:
        cve = cve_id.strip().upper()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM kev_catalog WHERE cve_id = ?", (cve,)).fetchone()
            return dict(row) if row else None

    def add_schedule(self, workspace_id: str, target: str, interval_minutes: int = 60, webhook_url: str = "") -> dict[str, Any]:
        ws = self.ensure_workspace(workspace_id or "default")
        now = utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO continuous_schedules (workspace_id, target, interval_minutes, webhook_url, enabled, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (ws["id"], target.strip(), max(5, int(interval_minutes)), webhook_url.strip(), now),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM continuous_schedules WHERE id = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def list_schedules(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM continuous_schedules ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def mark_schedule_run(self, schedule_id: int) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE continuous_schedules SET last_run_at = ? WHERE id = ?", (utc_now(), schedule_id))
            conn.commit()
