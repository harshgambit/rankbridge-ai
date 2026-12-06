import json
from datetime import datetime, timezone

from rankbridge import api
from rankbridge.models import AuditReport
from rankbridge.worker import claim_next_job, process_next_job


API_KEY = "durable-worker-test-api-key-with-24-chars"


def make_database(tmp_path):
    path = str(tmp_path / "durable-worker.sqlite3")
    api.create_app(api_key=API_KEY, database_path=path)
    with api._connect(path) as db:
        project_id = "worker-project"
        db.execute(
            "INSERT INTO projects (id, name, base_url, created_at) VALUES (?, ?, ?, ?)",
            (project_id, "Worker test", "https://example.com", "2026-12-01T00:00:00+00:00"),
        )
        db.execute(
            "INSERT INTO audits (id, project_id, status, created_at) VALUES (?, ?, 'queued', ?)",
            ("worker-audit", project_id, "2026-12-01T00:00:00+00:00"),
        )
        db.execute(
            """INSERT INTO audit_queue
               (audit_id, max_pages, max_depth, timeout, status, attempt_count, created_at, updated_at)
               VALUES (?, ?, ?, ?, 'queued', 0, ?, ?)""",
            ("worker-audit", 9, 3, 12.0, "2026-12-01T00:00:00+00:00",
             "2026-12-01T00:00:00+00:00"),
        )
    return path


def test_worker_claims_job_and_recovers_expired_lease(tmp_path):
    path = make_database(tmp_path)
    first = claim_next_job(path, worker_id="worker-one", lease_seconds=30)
    assert first["audit_id"] == "worker-audit"
    assert first["options"].max_pages == 9
    assert first["options"].max_depth == 3
    assert first["options"].timeout == 12.0

    with api._connect(path) as db:
        db.execute(
            "UPDATE audit_queue SET lease_expires_at = ? WHERE audit_id = ?",
            ("2000-01-01T00:00:00+00:00", "worker-audit"),
        )
    recovered = claim_next_job(path, worker_id="worker-two", lease_seconds=30)
    assert recovered["audit_id"] == "worker-audit"
    assert recovered["attempt_count"] == 2
    with api._connect(path) as db:
        queue = db.execute("SELECT status, worker_id, attempt_count FROM audit_queue").fetchone()
        assert queue["status"] == "running"
        assert queue["worker_id"] == "worker-two"
        assert queue["attempt_count"] == 2


def test_worker_persists_completed_report_and_queue_state(tmp_path):
    path = make_database(tmp_path)
    report = AuditReport(target="https://example.com", pages_crawled=4)

    assert process_next_job(
        path, worker_id="worker-complete",
        audit_function=lambda target, options: report,
        lease_seconds=30,
    ) is True

    with api._connect(path) as db:
        audit = db.execute("SELECT status, report_json FROM audits WHERE id = ?", ("worker-audit",)).fetchone()
        queue = db.execute("SELECT status, attempt_count, worker_id FROM audit_queue").fetchone()
    assert audit["status"] == "completed"
    assert json.loads(audit["report_json"])["pages_crawled"] == 4
    assert queue["status"] == "completed"
    assert queue["attempt_count"] == 1
    assert queue["worker_id"] is None
    assert process_next_job(path, worker_id="worker-idle", audit_function=lambda *_: report) is False


def test_worker_retries_failures_then_completes(tmp_path):
    path = make_database(tmp_path)
    def fail(target, options):
        raise RuntimeError("private crawler exception details")
    assert process_next_job(
        path, worker_id="worker-retry-one", audit_function=fail,
        lease_seconds=30, max_attempts=3,
    )
    with api._connect(path) as db:
        audit = db.execute("SELECT status, error FROM audits WHERE id = ?", ("worker-audit",)).fetchone()
        queue = db.execute("SELECT status, attempt_count, last_error FROM audit_queue").fetchone()
    assert audit["status"] == "queued"
    assert "private crawler" not in audit["error"]
    assert queue["status"] == "queued"
    assert queue["attempt_count"] == 1

    report = AuditReport(target="https://example.com", pages_crawled=2)
    assert process_next_job(
        path, worker_id="worker-retry-two",
        audit_function=lambda target, options: report,
        lease_seconds=30, max_attempts=3,
    )
    with api._connect(path) as db:
        assert db.execute("SELECT status FROM audits WHERE id = ?", ("worker-audit",)).fetchone()["status"] == "completed"
        assert db.execute("SELECT attempt_count FROM audit_queue").fetchone()["attempt_count"] == 2


def test_worker_marks_job_failed_after_maximum_attempts(tmp_path):
    path = make_database(tmp_path)
    def fail(target, options):
        raise RuntimeError("do not leak this")
    for index in range(3):
        assert process_next_job(
            path, worker_id=f"worker-fail-{index}",
            audit_function=fail, lease_seconds=30, max_attempts=3,
        )
    with api._connect(path) as db:
        audit = db.execute("SELECT status, error, finished_at FROM audits WHERE id = ?", ("worker-audit",)).fetchone()
        queue = db.execute("SELECT status, attempt_count, last_error FROM audit_queue").fetchone()
    assert audit["status"] == "failed"
    assert audit["finished_at"] is not None
    assert "do not leak" not in audit["error"]
    assert queue["status"] == "failed"
    assert queue["attempt_count"] == 3


def test_database_migration_enqueues_legacy_queued_and_running_audits(tmp_path):
    path = str(tmp_path / "legacy-worker.sqlite3")
    import sqlite3
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE projects (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, base_url TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE audits (
            id TEXT PRIMARY KEY, project_id TEXT NOT NULL, status TEXT NOT NULL,
            created_at TEXT NOT NULL, finished_at TEXT, report_json TEXT, error TEXT
        );
        INSERT INTO projects VALUES ('legacy-project', 'Legacy', 'https://example.com', '2026-12-01T00:00:00+00:00');
        INSERT INTO audits (id, project_id, status, created_at)
            VALUES ('legacy-queued', 'legacy-project', 'queued', '2026-12-01T00:00:00+00:00');
        INSERT INTO audits (id, project_id, status, created_at)
            VALUES ('legacy-running', 'legacy-project', 'running', '2026-12-01T00:01:00+00:00');
    """)
    db.close()
    api._initialize_database(path)
    with api._connect(path) as db:
        rows = db.execute(
            "SELECT audit_id, status, max_pages FROM audit_queue ORDER BY audit_id"
        ).fetchall()
        running = db.execute("SELECT status FROM audits WHERE id = 'legacy-running'").fetchone()
    assert [row["audit_id"] for row in rows] == ["legacy-queued", "legacy-running"]
    assert all(row["status"] == "queued" and row["max_pages"] == 30 for row in rows)
    assert running["status"] == "queued"
