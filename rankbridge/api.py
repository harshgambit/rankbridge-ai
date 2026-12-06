"""Self-hosted HTTP API for RankBridge AI.

This MVP uses SQLite and in-process background tasks. It is not yet a
multi-tenant hosted service or a durable distributed job queue.
"""
import hmac
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from .audit import AuditOptions, audit_site
from .crawler import validate_public_url
from .models import AuditReport


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    base_url: str = Field(min_length=8, max_length=2048)

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Project name cannot be blank.")
        return normalized

    @field_validator("base_url")
    @classmethod
    def normalize_base_url(cls, value: str) -> str:
        return value.strip()


class ProjectRead(BaseModel):
    id: str
    name: str
    base_url: str
    created_at: str


class AuditCreate(BaseModel):
    max_pages: int = Field(default=30, ge=1, le=100)
    max_depth: int = Field(default=2, ge=0, le=5)
    timeout: float = Field(default=10.0, ge=1.0, le=30.0)


class AuditRead(BaseModel):
    id: str
    project_id: str
    status: str
    created_at: str
    finished_at: str | None = None
    report: dict | None = None
    error: str | None = None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect(db_path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(db_path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _initialize_database(db_path: str) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with _connect(db_path) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                base_url TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audits (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'failed')),
                created_at TEXT NOT NULL,
                finished_at TEXT,
                report_json TEXT,
                error TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_audits_project_created
                ON audits(project_id, created_at DESC);
        """)


def _run_audit_job(db_path: str, audit_id: str, target: str, options: AuditOptions) -> None:
    with _connect(db_path) as db:
        db.execute("UPDATE audits SET status = 'running' WHERE id = ?", (audit_id,))
    try:
        report = audit_site(target, options)
        serialized = report.model_dump_json()
        with _connect(db_path) as db:
            db.execute(
                "UPDATE audits SET status = 'completed', finished_at = ?, report_json = ?, error = NULL WHERE id = ?",
                (_now(), serialized, audit_id),
            )
    except Exception:
        # Do not expose internal exception messages, tokens, or infrastructure details.
        with _connect(db_path) as db:
            db.execute(
                "UPDATE audits SET status = 'failed', finished_at = ?, error = ? WHERE id = ?",
                (_now(), "Audit failed. Check server logs for details.", audit_id),
            )


def create_app(*, api_key: str | None = None, database_path: str | None = None) -> FastAPI:
    configured_key = api_key if api_key is not None else os.getenv("RANKBRIDGE_API_KEY")
    if configured_key is not None and len(configured_key) < 24:
        raise RuntimeError("RANKBRIDGE_API_KEY must contain at least 24 characters.")
    db_path = database_path or os.getenv("RANKBRIDGE_DATABASE_PATH", "rankbridge.sqlite3")
    _initialize_database(db_path)

    app = FastAPI(
        title="RankBridge AI API",
        version="0.1.0",
        description="Self-hosted API for read-only SEO and answer-readiness audits.",
    )
    app.state.database_path = db_path
    static_dir = Path(__file__).parent / "static"
    app.mount("/dashboard/assets", StaticFiles(directory=static_dir), name="dashboard-assets")

    @app.get("/dashboard", include_in_schema=False)
    def dashboard():
        return FileResponse(static_dir / "dashboard.html")

    @app.on_event("startup")
    def require_api_key_on_startup():
        if not configured_key or len(configured_key) < 24:
            raise RuntimeError("Set RANKBRIDGE_API_KEY to a random secret of at least 24 characters.")

    def authenticate(authorization: Annotated[str | None, Header()] = None) -> None:
        if not configured_key:
            raise HTTPException(status_code=503, detail="API credentials are not configured.")
        expected = "Bearer " + configured_key
        if authorization is None or not hmac.compare_digest(authorization, expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing API credentials.",
                headers={"WWW-Authenticate": "Bearer"},
            )

    auth = [Depends(authenticate)]

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "rankbridge-ai"}

    @app.post("/v1/projects", response_model=ProjectRead, status_code=201, dependencies=auth)
    def create_project(payload: ProjectCreate):
        try:
            safe_url = validate_public_url(payload.base_url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        project = ProjectRead(
            id=str(uuid.uuid4()), name=payload.name.strip(),
            base_url=safe_url, created_at=_now(),
        )
        with _connect(db_path) as db:
            db.execute(
                "INSERT INTO projects (id, name, base_url, created_at) VALUES (?, ?, ?, ?)",
                (project.id, project.name, project.base_url, project.created_at),
            )
        return project

    @app.get("/v1/projects", response_model=list[ProjectRead], dependencies=auth)
    def list_projects():
        with _connect(db_path) as db:
            rows = db.execute(
                "SELECT id, name, base_url, created_at FROM projects ORDER BY created_at DESC"
            ).fetchall()
        return [ProjectRead(**dict(row)) for row in rows]

    @app.get("/v1/projects/{project_id}", response_model=ProjectRead, dependencies=auth)
    def get_project(project_id: str):
        with _connect(db_path) as db:
            row = db.execute(
                "SELECT id, name, base_url, created_at FROM projects WHERE id = ?",
                (project_id,),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Project not found.")
        return ProjectRead(**dict(row))

    @app.get("/v1/projects/{project_id}/audits", response_model=list[AuditRead], dependencies=auth)
    def list_project_audits(project_id: str, limit: int = 25, offset: int = 0):
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        with _connect(db_path) as db:
            exists = db.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone()
            if exists is None:
                raise HTTPException(status_code=404, detail="Project not found.")
            rows = db.execute(
                "SELECT id, project_id, status, created_at, finished_at, report_json, error "
                "FROM audits WHERE project_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (project_id, limit, offset),
            ).fetchall()
        return [
            AuditRead(
                id=row["id"], project_id=row["project_id"], status=row["status"],
                created_at=row["created_at"], finished_at=row["finished_at"],
                report=json.loads(row["report_json"]) if row["report_json"] else None,
                error=row["error"],
            )
            for row in rows
        ]

    @app.post(
        "/v1/projects/{project_id}/audits",
        response_model=AuditRead,
        status_code=202,
        dependencies=auth,
    )
    def create_audit(project_id: str, payload: AuditCreate, background: BackgroundTasks):
        with _connect(db_path) as db:
            project = db.execute(
                "SELECT id, base_url FROM projects WHERE id = ?", (project_id,)
            ).fetchone()
            if project is None:
                raise HTTPException(status_code=404, detail="Project not found.")
            active = db.execute(
                "SELECT COUNT(*) FROM audits WHERE status IN ('queued', 'running')"
            ).fetchone()[0]
            if active >= 3:
                raise HTTPException(status_code=429, detail="Audit queue is full; retry after a job finishes.")
            audit_id = str(uuid.uuid4())
            created_at = _now()
            db.execute(
                "INSERT INTO audits (id, project_id, status, created_at) VALUES (?, ?, 'queued', ?)",
                (audit_id, project_id, created_at),
            )
        options = AuditOptions(
            max_pages=payload.max_pages,
            max_depth=payload.max_depth,
            timeout=payload.timeout,
        )
        background.add_task(_run_audit_job, db_path, audit_id, project["base_url"], options)
        return AuditRead(
            id=audit_id, project_id=project_id, status="queued", created_at=created_at,
        )

    @app.get("/v1/audits/{audit_id}", response_model=AuditRead, dependencies=auth)
    def get_audit(audit_id: str):
        with _connect(db_path) as db:
            row = db.execute(
                "SELECT id, project_id, status, created_at, finished_at, report_json, error "
                "FROM audits WHERE id = ?", (audit_id,)
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Audit not found.")
        return AuditRead(
            id=row["id"], project_id=row["project_id"], status=row["status"],
            created_at=row["created_at"], finished_at=row["finished_at"],
            report=json.loads(row["report_json"]) if row["report_json"] else None,
            error=row["error"],
        )

    return app



def run() -> None:
    """Run the local API server; configure RANKBRIDGE_API_KEY first."""
    import uvicorn

    uvicorn.run("rankbridge.api:app", host="127.0.0.1", port=8000)


app = create_app()
