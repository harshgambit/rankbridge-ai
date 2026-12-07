import json
from datetime import datetime, timedelta, timezone

from rankbridge import api
from rankbridge.models import AuditReport
from rankbridge.worker import (
    _finish_success, _persist_progress, _renew_lease, claim_next_job,
    process_next_job, prune_retained_data,
)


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
        db.execute(
            """INSERT INTO audit_progress
               (audit_id, stage, pages_crawled, pages_skipped, updated_at)
               VALUES ('worker-audit', 'queued', 0, 0, ?)""",
            ("2026-12-01T00:00:00+00:00",),
        )
        db.execute(
            """INSERT INTO audit_progress_events
               (audit_id, stage, pages_crawled, pages_skipped, created_at)
               VALUES ('worker-audit', 'queued', 0, 0, ?)""",
            ("2026-12-01T00:00:00+00:00",),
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


def test_worker_limits_concurrency_per_tenant_without_blocking_other_workspaces(tmp_path):
    path = str(tmp_path / "tenant-concurrency.sqlite3")
    api.create_app(api_key=API_KEY, database_path=path)
    with api._connect(path) as db:
        db.execute(
            "INSERT INTO organizations (id, name, created_at) VALUES ('org-a', 'A', ?)",
            ("2026-12-01T00:00:00+00:00",),
        )
        db.execute(
            "INSERT INTO organizations (id, name, created_at) VALUES ('org-b', 'B', ?)",
            ("2026-12-01T00:00:00+00:00",),
        )
        for project_id, organization_id in (
            ("project-a1", "org-a"), ("project-a2", "org-a"), ("project-b1", "org-b")
        ):
            db.execute(
                """INSERT INTO projects (id, name, base_url, created_at, organization_id)
                   VALUES (?, ?, ?, ?, ?)""",
                (project_id, project_id, "https://example.com", "2026-12-01T00:00:00+00:00", organization_id),
            )
        for audit_id, project_id in (
            ("audit-a1", "project-a1"), ("audit-a2", "project-a2"), ("audit-b1", "project-b1")
        ):
            created = "2026-12-01T00:00:00+00:00"
            db.execute(
                "INSERT INTO audits (id, project_id, status, created_at) VALUES (?, ?, 'queued', ?)",
                (audit_id, project_id, created),
            )
            db.execute(
                """INSERT INTO audit_queue
                   (audit_id, max_pages, max_depth, timeout, status, attempt_count, created_at, updated_at)
                   VALUES (?, 10, 2, 10, 'queued', 0, ?, ?)""",
                (audit_id, created, created),
            )

    first = claim_next_job(path, worker_id="worker-a1", max_concurrent_per_tenant=1)
    second = claim_next_job(path, worker_id="worker-b1", max_concurrent_per_tenant=1)
    third = claim_next_job(path, worker_id="worker-none", max_concurrent_per_tenant=1)
    assert first["audit_id"] == "audit-a1"
    assert second["audit_id"] == "audit-b1"
    assert third is None

    _finish_success(
        path, first["audit_id"], "worker-a1",
        AuditReport(target="https://example.com", pages_crawled=1).model_dump_json(),
    )
    _finish_success(
        path, second["audit_id"], "worker-b1",
        AuditReport(target="https://example.com", pages_crawled=1).model_dump_json(),
    )
    next_a = claim_next_job(path, worker_id="worker-a2", max_concurrent_per_tenant=1)
    assert next_a["audit_id"] == "audit-a2"


def test_database_migrates_existing_audit_queue_with_cancellation_column(tmp_path):
    import sqlite3
    path = str(tmp_path / "legacy-cancel-queue.sqlite3")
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
        CREATE TABLE audit_queue (
            audit_id TEXT PRIMARY KEY, max_pages INTEGER NOT NULL,
            max_depth INTEGER NOT NULL, timeout REAL NOT NULL,
            status TEXT NOT NULL, attempt_count INTEGER NOT NULL DEFAULT 0,
            worker_id TEXT, lease_expires_at TEXT, created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL, last_error TEXT
        );
        INSERT INTO projects VALUES ('p', 'Legacy', 'https://example.com', '2026-12-01T00:00:00+00:00');
        INSERT INTO audits (id, project_id, status, created_at)
            VALUES ('a', 'p', 'queued', '2026-12-01T00:00:00+00:00');
        INSERT INTO audit_queue
            (audit_id, max_pages, max_depth, timeout, status, attempt_count, created_at, updated_at)
            VALUES ('a', 30, 2, 10, 'queued', 0, '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00');
    """)
    db.close()
    api._initialize_database(path)
    with api._connect(path) as db:
        columns = {row["name"] for row in db.execute("PRAGMA table_info(audit_queue)")}
        queue = db.execute("SELECT cancel_requested FROM audit_queue WHERE audit_id = 'a'").fetchone()
    assert "cancel_requested" in columns
    assert queue["cancel_requested"] == 0



def test_worker_persists_progress_snapshot_for_retrieval_after_restart(tmp_path):
    path = make_database(tmp_path)
    job = claim_next_job(path, worker_id="progress-worker", lease_seconds=30)
    _persist_progress(
        path, job["audit_id"], "progress-worker",
        {
            "stage": "crawling",
            "pages_crawled": 7,
            "pages_skipped": 2,
            "pages_discovered": 18,
        },
    )
    # Read through a fresh connection, simulating an API process after a worker restart.
    with api._connect(path) as db:
        progress = db.execute(
            "SELECT stage, pages_crawled, pages_skipped, pages_discovered "
            "FROM audit_progress WHERE audit_id = ?",
            (job["audit_id"],),
        ).fetchone()
    assert dict(progress) == {
        "stage": "crawling",
        "pages_crawled": 7,
        "pages_skipped": 2,
        "pages_discovered": 18,
    }


def test_worker_cannot_write_progress_after_losing_job_lease(tmp_path):
    path = make_database(tmp_path)
    job = claim_next_job(path, worker_id="worker-owner", lease_seconds=30)
    _persist_progress(
        path, job["audit_id"], "different-worker",
        {"stage": "crawling", "pages_crawled": 99, "pages_skipped": 0,
         "pages_discovered": 99},
    )
    with api._connect(path) as db:
        progress = db.execute(
            "SELECT stage, pages_crawled FROM audit_progress WHERE audit_id = ?",
            (job["audit_id"],),
        ).fetchone()
    assert progress["stage"] == "starting"
    assert progress["pages_crawled"] == 0



def test_default_audit_worker_streams_crawl_progress_into_durable_state(tmp_path, monkeypatch):
    from rankbridge import worker

    path = make_database(tmp_path)

    def fake_audit(target, options, *, progress_callback):
        progress_callback({
            "stage": "crawling", "pages_crawled": 3,
            "pages_skipped": 1, "pages_discovered": 8,
        })
        progress_callback({
            "stage": "analyzing", "pages_crawled": 3,
            "pages_skipped": 1, "pages_discovered": 3,
        })
        return AuditReport(target=target, pages_crawled=3)

    monkeypatch.setattr(worker, "audit_site", fake_audit)
    assert process_next_job(
        path, worker_id="progress-integration",
        audit_function=worker.audit_site, lease_seconds=30,
    )
    with api._connect(path) as db:
        progress = db.execute(
            "SELECT stage, pages_crawled, pages_skipped, pages_discovered "
            "FROM audit_progress WHERE audit_id = 'worker-audit'"
        ).fetchone()
    assert progress["stage"] == "completed"
    assert progress["pages_crawled"] == 3
    assert progress["pages_skipped"] == 1
    assert progress["pages_discovered"] == 3
    with api._connect(path) as db:
        events = db.execute(
            "SELECT stage FROM audit_progress_events WHERE audit_id = 'worker-audit' ORDER BY id"
        ).fetchall()
    assert [row["stage"] for row in events] == [
        "queued", "starting", "crawling", "analyzing", "completed"
    ]



def test_expired_lease_recovery_preserves_last_durable_progress(tmp_path):
    path = make_database(tmp_path)
    first = claim_next_job(path, worker_id="worker-before-crash", lease_seconds=30)
    _persist_progress(
        path, first["audit_id"], "worker-before-crash",
        {"stage": "crawling", "pages_crawled": 11, "pages_skipped": 2,
         "pages_discovered": 24},
    )
    with api._connect(path) as db:
        db.execute(
            "UPDATE audit_queue SET lease_expires_at = ? WHERE audit_id = ?",
            ("2000-01-01T00:00:00+00:00", first["audit_id"]),
        )
    recovered = claim_next_job(path, worker_id="worker-after-restart", lease_seconds=30)
    assert recovered["audit_id"] == first["audit_id"]
    with api._connect(path) as db:
        progress = db.execute(
            "SELECT stage, pages_crawled, pages_skipped, pages_discovered "
            "FROM audit_progress WHERE audit_id = ?",
            (first["audit_id"],),
        ).fetchone()
    assert dict(progress) == {
        "stage": "resuming",
        "pages_crawled": 11,
        "pages_skipped": 2,
        "pages_discovered": 24,
    }



def test_retention_prunes_only_old_terminal_audits_and_expired_activity(tmp_path):
    path = make_database(tmp_path)
    now = datetime(2026, 12, 7, tzinfo=timezone.utc)
    old = (now - timedelta(days=100)).isoformat()
    recent = (now - timedelta(days=10)).isoformat()
    with api._connect(path) as db:
        db.execute(
            "INSERT INTO organizations (id, name, created_at) VALUES (?, ?, ?)",
            ("retention-org", "Retention test", old),
        )
        rows = [
            ("old-completed", "completed", old),
            ("old-failed", "failed", old),
            ("old-protected", "completed", old),
            ("recent-completed", "completed", recent),
            ("active-running", "running", None),
        ]
        for audit_id, status, finished_at in rows:
            db.execute(
                """INSERT INTO audits (id, project_id, status, created_at, finished_at)
                   VALUES (?, 'worker-project', ?, ?, ?)""",
                (audit_id, status, old, finished_at),
            )
            db.execute(
                """INSERT INTO audit_queue
                   (audit_id, max_pages, max_depth, timeout, status, attempt_count, created_at, updated_at)
                   VALUES (?, 10, 2, 10, ?, 1, ?, ?)""",
                (audit_id, status if status != "running" else "running", old, old),
            )
            db.execute(
                """INSERT INTO audit_progress
                   (audit_id, stage, pages_crawled, pages_skipped, updated_at)
                   VALUES (?, 'completed', 2, 0, ?)""",
                (audit_id, old),
            )
        db.execute(
            """INSERT INTO wordpress_drafts
               (id, organization_id, site_url, post_id, post_link, audit_id,
                current_title, current_excerpt, proposed_title, proposed_excerpt,
                rationale, based_on_codes_json, limitations_json, provider_model,
                created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            ("protected-draft", "retention-org", "https://example.com", 1,
             "https://example.com/post", "old-protected", "old title", "old excerpt",
             "new title", "new excerpt", "reason", "[]", "[]", "test-model", old, old),
        )
        db.execute(
            """INSERT INTO tenant_audit_events
               (id, organization_id, action, resource_type, resource_id, metadata_json, created_at)
               VALUES ('old-event', 'retention-org', 'audit.completed', 'audit', 'old-completed', '{}', ?)""",
            (old,),
        )
        db.execute(
            """INSERT INTO tenant_audit_events
               (id, organization_id, action, resource_type, resource_id, metadata_json, created_at)
               VALUES ('recent-event', 'retention-org', 'audit.completed', 'audit', 'recent-completed', '{}', ?)""",
            (recent,),
        )

    result = prune_retained_data(
        path, audit_retention_days=30, activity_retention_days=90,
        batch_size=100, now=now,
    )
    assert result == {"audits_deleted": 2, "activity_events_deleted": 1}
    with api._connect(path) as db:
        remaining = {
            row["id"] for row in db.execute("SELECT id FROM audits")
        }
        queue_ids = {
            row["audit_id"] for row in db.execute("SELECT audit_id FROM audit_queue")
        }
        progress_ids = {
            row["audit_id"] for row in db.execute("SELECT audit_id FROM audit_progress")
        }
        event_ids = {
            row["id"] for row in db.execute("SELECT id FROM tenant_audit_events")
        }
    assert "old-completed" not in remaining
    assert "old-failed" not in remaining
    assert {"old-protected", "recent-completed", "active-running"} <= remaining
    assert "old-completed" not in queue_ids and "old-completed" not in progress_ids
    assert "old-protected" in queue_ids and "old-protected" in progress_ids
    assert event_ids == {"recent-event"}


def test_retention_is_disabled_by_default(tmp_path, monkeypatch):
    path = make_database(tmp_path)
    monkeypatch.delenv("RANKBRIDGE_AUDIT_RETENTION_DAYS", raising=False)
    monkeypatch.delenv("RANKBRIDGE_ACTIVITY_RETENTION_DAYS", raising=False)
    result = prune_retained_data(path)
    assert result == {"audits_deleted": 0, "activity_events_deleted": 0}


def test_expired_worker_lease_cannot_be_renewed_or_write_results(tmp_path):
    path = make_database(tmp_path)
    job = claim_next_job(path, worker_id="expired-owner", lease_seconds=30)
    expired_at = "2000-01-01T00:00:00+00:00"
    with api._connect(path) as db:
        db.execute(
            "UPDATE audit_queue SET lease_expires_at = ? WHERE audit_id = ?",
            (expired_at, job["audit_id"]),
        )

    assert _renew_lease(path, job["audit_id"], "expired-owner", 30) is False
    _persist_progress(
        path, job["audit_id"], "expired-owner",
        {"stage": "stale-worker", "pages_crawled": 99, "pages_skipped": 0},
    )
    _finish_success(
        path, job["audit_id"], "expired-owner",
        AuditReport(target="https://example.com", pages_crawled=99).model_dump_json(),
    )

    with api._connect(path) as db:
        queue = db.execute(
            "SELECT status, worker_id, lease_expires_at FROM audit_queue WHERE audit_id = ?",
            (job["audit_id"],),
        ).fetchone()
        audit = db.execute(
            "SELECT status, report_json FROM audits WHERE id = ?",
            (job["audit_id"],),
        ).fetchone()
        progress = db.execute(
            "SELECT stage, pages_crawled FROM audit_progress WHERE audit_id = ?",
            (job["audit_id"],),
        ).fetchone()

    assert queue["status"] == "running"
    assert queue["worker_id"] == "expired-owner"
    assert queue["lease_expires_at"] == expired_at
    assert audit["status"] == "running"
    assert audit["report_json"] is None
    assert progress["stage"] == "starting"
    assert progress["pages_crawled"] == 0



def test_sqlite_progress_repository_rolls_back_snapshot_when_event_insert_fails(tmp_path):
    from rankbridge.sqlite_progress import persist_progress

    path = make_database(tmp_path)
    job = claim_next_job(path, worker_id="progress-repository-worker", lease_seconds=30)
    with api._connect(path) as db:
        db.execute("""
            CREATE TRIGGER reject_progress_event
            BEFORE INSERT ON audit_progress_events
            BEGIN
                SELECT RAISE(ABORT, 'event insert rejected');
            END
        """)

    import pytest
    with pytest.raises(Exception, match="event insert rejected"):
        persist_progress(
            path, job["audit_id"], "progress-repository-worker",
            {"stage": "crawling", "pages_crawled": 5, "pages_skipped": 1,
             "pages_discovered": 12},
        )

    with api._connect(path) as db:
        progress = db.execute(
            "SELECT stage, pages_crawled, pages_skipped FROM audit_progress WHERE audit_id = ?",
            (job["audit_id"],),
        ).fetchone()
    assert dict(progress) == {
        "stage": "starting", "pages_crawled": 0, "pages_skipped": 0,
    }


def test_sqlite_progress_repository_persists_only_for_live_lease_owner(tmp_path):
    from rankbridge.sqlite_progress import persist_progress

    path = make_database(tmp_path)
    job = claim_next_job(path, worker_id="progress-repository-owner", lease_seconds=30)
    persist_progress(
        path, job["audit_id"], "progress-repository-owner",
        {"stage": "crawling", "pages_crawled": 6, "pages_skipped": 2,
         "pages_discovered": 15},
    )
    with api._connect(path) as db:
        progress = db.execute(
            "SELECT stage, pages_crawled, pages_skipped, pages_discovered "
            "FROM audit_progress WHERE audit_id = ?",
            (job["audit_id"],),
        ).fetchone()
        events = db.execute(
            "SELECT stage FROM audit_progress_events WHERE audit_id = ? ORDER BY id",
            (job["audit_id"],),
        ).fetchall()
    assert dict(progress) == {
        "stage": "crawling", "pages_crawled": 6, "pages_skipped": 2,
        "pages_discovered": 15,
    }
    assert [row["stage"] for row in events] == ["queued", "starting", "crawling"]



def test_worker_finalization_rolls_back_all_state_when_progress_event_fails(tmp_path):
    import pytest

    path = make_database(tmp_path)
    job = claim_next_job(path, worker_id="finalize-rollback-worker", lease_seconds=30)
    with api._connect(path) as db:
        db.execute("""
            CREATE TRIGGER reject_final_progress_event
            BEFORE INSERT ON audit_progress_events
            WHEN NEW.stage = 'completed'
            BEGIN
                SELECT RAISE(ABORT, 'final event rejected');
            END
        """)

    with pytest.raises(Exception, match="final event rejected"):
        _finish_success(
            path, job["audit_id"], "finalize-rollback-worker",
            AuditReport(target="https://example.com", pages_crawled=8).model_dump_json(),
        )

    with api._connect(path) as db:
        audit = db.execute(
            "SELECT status, report_json FROM audits WHERE id = ?", (job["audit_id"],)
        ).fetchone()
        queue = db.execute(
            "SELECT status, worker_id FROM audit_queue WHERE audit_id = ?", (job["audit_id"],)
        ).fetchone()
        progress = db.execute(
            "SELECT stage FROM audit_progress WHERE audit_id = ?", (job["audit_id"],)
        ).fetchone()
    assert audit["status"] == "running"
    assert audit["report_json"] is None
    assert queue["status"] == "running"
    assert queue["worker_id"] == "finalize-rollback-worker"
    assert progress["stage"] == "starting"


def test_worker_finalization_repository_ignores_non_owner_and_expired_lease(tmp_path):
    path = make_database(tmp_path)
    job = claim_next_job(path, worker_id="finalize-owner", lease_seconds=30)
    _finish_success(
        path, job["audit_id"], "another-worker",
        AuditReport(target="https://example.com", pages_crawled=50).model_dump_json(),
    )
    with api._connect(path) as db:
        db.execute(
            "UPDATE audit_queue SET lease_expires_at = ? WHERE audit_id = ?",
            ("2000-01-01T00:00:00+00:00", job["audit_id"]),
        )
    _finish_success(
        path, job["audit_id"], "finalize-owner",
        AuditReport(target="https://example.com", pages_crawled=50).model_dump_json(),
    )
    with api._connect(path) as db:
        audit = db.execute(
            "SELECT status, report_json FROM audits WHERE id = ?", (job["audit_id"],)
        ).fetchone()
        queue = db.execute(
            "SELECT status, worker_id FROM audit_queue WHERE audit_id = ?", (job["audit_id"],)
        ).fetchone()
    assert audit["status"] == "running"
    assert audit["report_json"] is None
    assert queue["status"] == "running"
    assert queue["worker_id"] == "finalize-owner"
