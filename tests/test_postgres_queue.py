import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest

from rankbridge.storage import connect_postgres
from rankbridge.postgres_queue import (
    claim_next_job,
    finish_job,
    initialize_postgres_queue_schema,
    renew_lease,
)


@pytest.fixture
def postgres_queue_connection():
    database_url = os.getenv("RANKBRIDGE_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("Set RANKBRIDGE_TEST_POSTGRES_URL to run PostgreSQL integration tests.")

    import psycopg
    from psycopg import sql

    schema = "rb_queue_" + uuid.uuid4().hex
    with psycopg.connect(database_url, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    try:
        with connect_postgres(database_url) as connection:
            connection.execute(
                sql.SQL("SET search_path TO {}").format(sql.Identifier(schema))
            )
            connection.execute(
                """
                CREATE TABLE projects (
                    id TEXT PRIMARY KEY,
                    base_url TEXT NOT NULL,
                    organization_id TEXT
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE audits (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES projects(id),
                    status TEXT NOT NULL,
                    finished_at TIMESTAMPTZ,
                    error TEXT
                )
                """
            )
            initialize_postgres_queue_schema(connection)
            yield connection
    finally:
        with psycopg.connect(database_url, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def _insert_job(connection, audit_id, project_id, organization_id):
    connection.execute(
        "INSERT INTO projects (id, base_url, organization_id) VALUES (%s, %s, %s)",
        (project_id, "https://example.com", organization_id),
    )
    connection.execute(
        "INSERT INTO audits (id, project_id, status) VALUES (%s, %s, 'queued')",
        (audit_id, project_id),
    )
    connection.execute(
        """
        INSERT INTO audit_queue
            (audit_id, max_pages, max_depth, timeout, status)
        VALUES (%s, 20, 2, 10, 'queued')
        """,
        (audit_id,),
    )


def test_postgres_queue_claim_capacity_and_fencing(postgres_queue_connection):
    db = postgres_queue_connection
    _insert_job(db, "audit-1", "project-1", "org-1")
    _insert_job(db, "audit-2", "project-2", "org-1")

    first = claim_next_job(db, worker_id="worker-a", lease_seconds=60)
    assert first is not None
    assert first["audit_id"] == "audit-1"
    assert first["attempt_count"] == 1
    assert first["fencing_token"] == 1

    # The tenant limit is enforced across separate jobs.
    assert claim_next_job(db, worker_id="worker-b", lease_seconds=60) is None

    # Simulate a crashed worker: the expired job is reclaimed with a new token.
    db.execute(
        "UPDATE audit_queue SET lease_expires_at = now() - interval '1 second' WHERE audit_id = %s",
        ("audit-1",),
    )
    second = claim_next_job(db, worker_id="worker-b", lease_seconds=60)
    assert second is not None
    assert second["audit_id"] == "audit-1"
    assert second["attempt_count"] == 2
    assert second["fencing_token"] == 2

    # A stale worker cannot renew or finalize after ownership has changed.
    assert not renew_lease(
        db, audit_id="audit-1", worker_id="worker-a",
        fencing_token=first["fencing_token"], lease_seconds=60,
    )
    assert not finish_job(
        db, audit_id="audit-1", worker_id="worker-a",
        fencing_token=first["fencing_token"], success=True,
    )
    assert finish_job(
        db, audit_id="audit-1", worker_id="worker-b",
        fencing_token=second["fencing_token"], success=True,
    )
    assert db.execute(
        "SELECT status FROM audits WHERE id = %s", ("audit-1",)
    ).fetchone()["status"] == "completed"


def test_postgres_queue_rejects_invalid_claim_parameters(postgres_queue_connection):
    with pytest.raises(ValueError, match="worker_id"):
        claim_next_job(postgres_queue_connection, worker_id=" ")
    with pytest.raises(ValueError, match="lease_seconds"):
        claim_next_job(postgres_queue_connection, worker_id="worker", lease_seconds=0)



def test_postgres_queue_fails_expired_jobs_after_retry_limit(postgres_queue_connection):
    db = postgres_queue_connection
    _insert_job(db, "audit-exhausted", "project-exhausted", "org-exhausted")
    db.execute(
        """
        UPDATE audit_queue
        SET status = 'running', attempt_count = 3,
            worker_id = 'dead-worker',
            lease_expires_at = now() - interval '1 second'
        WHERE audit_id = %s
        """,
        ("audit-exhausted",),
    )
    assert claim_next_job(
        db, worker_id="replacement-worker", max_attempts=3
    ) is None
    queue = db.execute(
        "SELECT status, worker_id, lease_expires_at, last_error FROM audit_queue WHERE audit_id = %s",
        ("audit-exhausted",),
    ).fetchone()
    audit = db.execute(
        "SELECT status, error FROM audits WHERE id = %s",
        ("audit-exhausted",),
    ).fetchone()
    assert queue["status"] == "failed"
    assert queue["worker_id"] is None
    assert queue["lease_expires_at"] is None
    assert "maximum attempts" in queue["last_error"]
    assert audit["status"] == "failed"
    assert audit["error"] == queue["last_error"]


def test_postgres_queue_fails_cancelled_jobs(postgres_queue_connection):
    db = postgres_queue_connection
    _insert_job(db, "audit-cancelled", "project-cancelled", "org-cancelled")
    db.execute(
        "UPDATE audit_queue SET cancel_requested = TRUE WHERE audit_id = %s",
        ("audit-cancelled",),
    )
    assert claim_next_job(db, worker_id="worker") is None
    assert db.execute(
        "SELECT status FROM audit_queue WHERE audit_id = %s",
        ("audit-cancelled",),
    ).fetchone()["status"] == "failed"
    assert db.execute(
        "SELECT status FROM audits WHERE id = %s",
        ("audit-cancelled",),
    ).fetchone()["status"] == "failed"



def test_postgres_queue_enforces_tenant_limit_across_worker_connections(postgres_queue_connection):
    db = postgres_queue_connection
    database_url = os.getenv("RANKBRIDGE_TEST_POSTGRES_URL")
    schema = db.execute("SELECT current_schema() AS schema").fetchone()["schema"]
    db.commit()

    _insert_job(db, "audit-concurrent-1", "project-concurrent-1", "org-concurrent")
    _insert_job(db, "audit-concurrent-2", "project-concurrent-2", "org-concurrent")
    db.commit()

    import psycopg
    from psycopg.rows import dict_row

    start = threading.Barrier(2)

    def claim(worker_id):
        # Each worker uses an independent PostgreSQL connection and transaction.
        with psycopg.connect(
            database_url,
            options=f"-c search_path={schema}",
            row_factory=dict_row,
        ) as connection:
            start.wait(timeout=10)
            return claim_next_job(
                connection,
                worker_id=worker_id,
                lease_seconds=60,
                max_concurrent_per_tenant=1,
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(claim, "parallel-worker-a"),
            executor.submit(claim, "parallel-worker-b"),
        ]
        results = [future.result(timeout=20) for future in futures]

    claimed = [result for result in results if result is not None]
    assert len(claimed) == 1
    assert claimed[0]["organization_id"] == "org-concurrent"
    active = db.execute(
        """
        SELECT count(*) AS count
        FROM audit_queue q
        JOIN audits a ON a.id = q.audit_id
        JOIN projects p ON p.id = a.project_id
        WHERE p.organization_id = %s
          AND q.status = 'running'
          AND q.lease_expires_at > now()
        """,
        ("org-concurrent",),
    ).fetchone()["count"]
    assert active == 1



def test_postgres_queue_cancellation_wins_finalization_race(postgres_queue_connection):
    db = postgres_queue_connection
    _insert_job(db, "audit-cancel-race", "project-cancel-race", "org-cancel-race")
    job = claim_next_job(db, worker_id="worker-race", lease_seconds=60)
    assert job is not None

    # A cancellation arrives after the worker claimed the job but before it finalizes.
    db.execute(
        "UPDATE audit_queue SET cancel_requested = TRUE WHERE audit_id = %s",
        ("audit-cancel-race",),
    )
    assert finish_job(
        db,
        audit_id="audit-cancel-race",
        worker_id="worker-race",
        fencing_token=job["fencing_token"],
        success=True,
    )

    queue = db.execute(
        "SELECT status, worker_id, lease_expires_at, last_error FROM audit_queue WHERE audit_id = %s",
        ("audit-cancel-race",),
    ).fetchone()
    audit = db.execute(
        "SELECT status, error FROM audits WHERE id = %s",
        ("audit-cancel-race",),
    ).fetchone()
    assert queue["status"] == "failed"
    assert queue["worker_id"] is None
    assert queue["lease_expires_at"] is None
    assert queue["last_error"] == "Cancelled by user."
    assert audit["status"] == "failed"
    assert audit["error"] == "Cancelled by user."
