"""Self-hosted HTTP API with organization-scoped API-key authorization.

The configured operator key remains a local superuser for backward compatibility.
Tenant keys are scoped to one organization and are enforced on every project/audit
resource route. Optional self-hosted OIDC browser login is available when explicitly configured; public SaaS deployment is not included.
"""
import asyncio
import hashlib
import hmac
import ipaddress
import json
import math
import os
import sqlite3
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator, model_validator

from .audit import audit_site
from .browser_auth import initialize_browser_auth_schema
from .crawler import validate_public_url
from .models import AuditReport
from .tenancy import authenticate_tenant_api_key, create_organization, initialize_tenant_schema
from .rate_limits import RateLimitExceeded, consume_rate_limit
from .visibility import build_visibility_report
from .google_search_console import initialize_gsc_schema
from .fixes import build_fix_plan
from .wordpress import initialize_wordpress_schema
from .storage import connect_sqlite, resolve_application_backend
from .sqlite_schema import initialize_database as _initialize_database


ALL_SCOPES = frozenset({"projects:read", "projects:write", "audits:read", "audits:write"})


@dataclass(frozen=True)
class RequestPrincipal:
    organization_id: str | None
    scopes: frozenset[str]
    operator: bool = False
    key_id: str | None = None
    actor_user_id: str | None = None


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


class TeamInvitationCreate(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    role: str = Field(default="member", pattern="^(owner|admin|member|viewer)$")


class TeamInvitationAccept(BaseModel):
    token: str = Field(min_length=20, max_length=512)


class TeamMemberRoleUpdate(BaseModel):
    role: str = Field(pattern="^(owner|admin|member|viewer)$")


class VisibilityImport(BaseModel):
    csv_text: str = Field(min_length=1, max_length=1_000_000)
    source_name: str = Field(default="Search Console export.csv", min_length=1, max_length=120)

    @field_validator("source_name")
    @classmethod
    def normalize_source_name(cls, value: str) -> str:
        name = value.strip()
        if not name or "/" in name or "\\" in name:
            raise ValueError("source_name must be a plain filename.")
        return name


class GSCAnalyticsSync(BaseModel):
    site_url: str = Field(min_length=1, max_length=2048)
    start_date: date
    end_date: date
    dimension: str = Field(default="query", pattern="^(query|page)$")
    row_limit: int = Field(default=1000, ge=1, le=25000)

    @field_validator("site_url")
    @classmethod
    def normalize_site_url(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Search Console property is required.")
        return normalized

    @model_validator(mode="after")
    def validate_date_range(self):
        if self.end_date < self.start_date:
            raise ValueError("end_date must be on or after start_date.")
        if (self.end_date - self.start_date).days > 400:
            raise ValueError("Date range cannot exceed 400 days.")
        if self.end_date > datetime.now(timezone.utc).date():
            raise ValueError("end_date cannot be in the future.")
        return self


class GSCAnalyticsCompare(GSCAnalyticsSync):
    @model_validator(mode="after")
    def validate_comparison_period(self):
        if (self.end_date - self.start_date).days > 200:
            raise ValueError("Comparison periods are limited to 200 days each.")
        return self


class WordPressDraftRequest(BaseModel):
    post_id: int = Field(ge=1)
    audit_id: str = Field(min_length=1, max_length=128)


class WordPressExecutionConfirmation(BaseModel):
    confirm: bool = False


class WordPressDraftDecision(BaseModel):
    decision: Literal["approved", "rejected", "pending"]
    comment: str = Field(default="", max_length=500)

    @field_validator("comment")
    @classmethod
    def normalize_comment(cls, value: str) -> str:
        return value.strip()


class WordPressConnect(BaseModel):
    site_url: str = Field(min_length=10, max_length=2048)
    username: str = Field(min_length=1, max_length=120)
    application_password: str = Field(min_length=20, max_length=256)
    allow_writes: bool = False

    @field_validator("site_url")
    @classmethod
    def normalize_site_url(cls, value: str) -> str:
        from .wordpress import normalize_wordpress_site_url
        return normalize_wordpress_site_url(value)

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        username = value.strip()
        if not username:
            raise ValueError("WordPress username is required.")
        return username

    @field_validator("application_password")
    @classmethod
    def normalize_application_password(cls, value: str) -> str:
        password = "".join(value.split())
        if len(password) < 20:
            raise ValueError("WordPress Application Password appears too short.")
        return password


class FixDecisionUpdate(BaseModel):
    proposal_id: str = Field(min_length=24, max_length=24, pattern="^[a-f0-9]{24}$")
    decision: Literal["approved", "rejected", "pending"]
    comment: str = Field(default="", max_length=500)

    @field_validator("comment")
    @classmethod
    def normalize_comment(cls, value: str) -> str:
        return value.strip()


class AuditRead(BaseModel):
    id: str
    project_id: str
    status: str
    created_at: str
    finished_at: str | None = None
    report: dict | None = None
    error: str | None = None


def _audit_public_state(status: str, error: str | None) -> tuple[str, str | None]:
    if status == "failed" and error == "Cancelled by user.":
        return "cancelled", None
    if status == "running" and error == "Cancellation requested.":
        return "cancelling", None
    return status, error


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect(db_path: str) -> sqlite3.Connection:
    return connect_sqlite(db_path, timeout=10.0)



def create_app(*, api_key: str | None = None, database_path: str | None = None) -> FastAPI:
    from .egress import validate_application_egress_configuration
    validate_application_egress_configuration()
    resolve_application_backend()
    configured_key = api_key if api_key is not None else os.getenv("RANKBRIDGE_API_KEY")
    if configured_key is not None and len(configured_key) < 24:
        raise RuntimeError("RANKBRIDGE_API_KEY must contain at least 24 characters.")
    db_path = database_path or os.getenv("RANKBRIDGE_DATABASE_PATH", "rankbridge.sqlite3")
    _initialize_database(db_path)

    rate_limit_backend = os.getenv("RANKBRIDGE_RATE_LIMIT_BACKEND", "sqlite").strip().lower()
    if rate_limit_backend not in {"sqlite", "redis"}:
        raise RuntimeError("RANKBRIDGE_RATE_LIMIT_BACKEND must be either sqlite or redis.")
    redis_client = None
    redis_limiter = None
    if rate_limit_backend == "redis":
        redis_url = os.getenv("RANKBRIDGE_REDIS_URL", "").strip()
        if not redis_url:
            raise RuntimeError("RANKBRIDGE_REDIS_URL is required when Redis rate limiting is enabled.")
        try:
            import redis
            from .redis_rate_limits import RedisRateLimiter
        except ImportError as exc:
            raise RuntimeError("Install RankBridge with the cloud extra to use Redis rate limiting.") from exc
        redis_client = redis.Redis.from_url(
            redis_url, socket_connect_timeout=3, socket_timeout=3,
            health_check_interval=30, decode_responses=False,
        )
        redis_limiter = RedisRateLimiter(redis_client)

    app = FastAPI(
        title="RankBridge AI API",
        version="0.2.0",
        description="Self-hosted SEO audits with organization-scoped API-key access.",
    )

    @app.middleware("http")
    async def add_browser_security_headers(request: Request, call_next):
        """Apply safe baseline headers to API, dashboard, and error responses."""
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        return response

    app.state.database_path = db_path
    static_dir = Path(__file__).parent / "static"
    app.mount("/dashboard/assets", StaticFiles(directory=static_dir), name="dashboard-assets")

    @app.get("/dashboard", include_in_schema=False)
    def dashboard():
        return FileResponse(static_dir / "dashboard.html")

    @app.on_event("startup")
    def require_operator_key_on_startup():
        if operator_key_enabled and (not configured_key or len(configured_key) < 24):
            raise RuntimeError("Set RANKBRIDGE_API_KEY to a random secret of at least 24 characters, or disable operator-key authentication explicitly.")
        if redis_client is not None:
            try:
                redis_client.ping()
            except Exception as exc:
                raise RuntimeError("Redis rate-limit backend is unavailable; refusing to start.") from exc

    def authenticate(
        request: Request,
        authorization: str | None = Header(default=None),
        cookie_header: str | None = Header(default=None, alias="Cookie"),
        csrf_header: str | None = Header(default=None, alias="X-CSRF-Token"),
    ) -> RequestPrincipal:
        # Prefer an explicit API key when supplied; otherwise accept an authenticated
        # browser session. Unsafe browser requests must prove possession of the CSRF token.
        if authorization and authorization.startswith("Bearer "):
            supplied = authorization[7:]
            if configured_key and hmac.compare_digest(supplied, configured_key):
                return RequestPrincipal(organization_id=None, scopes=ALL_SCOPES, operator=True)
            with _connect(db_path) as db:
                tenant_key = authenticate_tenant_api_key(db, supplied)
            if tenant_key is not None:
                return RequestPrincipal(
                    organization_id=tenant_key.organization_id,
                    scopes=tenant_key.scopes,
                    key_id=tenant_key.key_id,
                )
        from http.cookies import SimpleCookie
        from .browser_auth import authenticate_browser_session, verify_session_csrf
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header or "")
            token = cookie["rb_session"].value
        except Exception:
            _apply_oidc_rate_limit(
                request, bucket="api/auth-failure/minute",
                setting="RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", default=30,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing API credentials.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        with _connect(db_path) as db:
            session = authenticate_browser_session(db, token=token)
            if session is None:
                _apply_oidc_rate_limit(
                    request, bucket="api/auth-failure/minute",
                    setting="RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", default=30,
                )
                raise HTTPException(status_code=401, detail="Browser session is invalid or expired.")
            if request.method not in {"GET", "HEAD", "OPTIONS"}:
                try:
                    csrf_cookie = cookie["rb_csrf"].value
                except KeyError:
                    raise HTTPException(status_code=403, detail="CSRF cookie is missing.")
                if (not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header)
                        or not verify_session_csrf(
                            db, session_id=session.session_id, csrf_token=csrf_header,
                        )):
                    raise HTTPException(status_code=403, detail="CSRF token is invalid.")
        return RequestPrincipal(
            organization_id=session.organization_id,
            scopes=ALL_SCOPES,
            actor_user_id=session.user_id,
        )

    def require_scope(principal: RequestPrincipal, scope: str) -> None:
        if scope not in principal.scopes:
            raise HTTPException(status_code=403, detail="API key does not grant this permission.")

    def project_filter(principal: RequestPrincipal) -> tuple[str, tuple]:
        if principal.operator:
            return "", ()
        return " AND organization_id = ?", (principal.organization_id,)

    def record_tenant_event(
        db: sqlite3.Connection,
        principal: RequestPrincipal,
        *,
        action: str,
        resource_type: str,
        resource_id: str,
        metadata: dict | None = None,
    ) -> None:
        """Record tenant activity without storing credentials or sensitive payloads."""
        if principal.operator or principal.organization_id is None:
            return
        db.execute(
            """INSERT INTO tenant_audit_events
               (id, organization_id, actor_user_id, actor_key_id, action, resource_type,
                resource_id, metadata_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                str(uuid.uuid4()), principal.organization_id, principal.actor_user_id,
                principal.key_id, action, resource_type, resource_id,
                json.dumps(metadata or {}, separators=(",", ":")), _now(),
            ),
        )

    auth = [Depends(authenticate)]

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "rankbridge-ai"}

    @app.post("/v1/projects", response_model=ProjectRead, status_code=201, dependencies=auth)
    def create_project(payload: ProjectCreate, principal: RequestPrincipal = Depends(authenticate)):
        require_scope(principal, "projects:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="projects/create/hour",
            setting="RANKBRIDGE_PROJECT_CREATES_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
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
                "INSERT INTO projects (id, name, base_url, created_at, organization_id) VALUES (?, ?, ?, ?, ?)",
                (project.id, project.name, project.base_url, project.created_at, principal.organization_id),
            )
            record_tenant_event(
                db, principal, action="project.created", resource_type="project",
                resource_id=project.id, metadata={"name": project.name},
            )
        return project

    @app.get("/v1/projects", response_model=list[ProjectRead], dependencies=auth)
    def list_projects(principal: RequestPrincipal = Depends(authenticate)):
        require_scope(principal, "projects:read")
        clause, params = project_filter(principal)
        with _connect(db_path) as db:
            rows = db.execute(
                "SELECT id, name, base_url, created_at FROM projects WHERE 1=1" + clause
                + " ORDER BY created_at DESC", params,
            ).fetchall()
        return [ProjectRead(**dict(row)) for row in rows]

    @app.get("/v1/projects/{project_id}", response_model=ProjectRead, dependencies=auth)
    def get_project(project_id: str, principal: RequestPrincipal = Depends(authenticate)):
        require_scope(principal, "projects:read")
        clause, params = project_filter(principal)
        with _connect(db_path) as db:
            row = db.execute(
                "SELECT id, name, base_url, created_at FROM projects WHERE id = ?" + clause,
                (project_id, *params),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Project not found.")
        return ProjectRead(**dict(row))

    @app.get("/v1/projects/{project_id}/audits", response_model=list[AuditRead], dependencies=auth)
    def list_project_audits(
        project_id: str, limit: int = 25, offset: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:read")
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        clause, params = project_filter(principal)
        with _connect(db_path) as db:
            exists = db.execute(
                "SELECT 1 FROM projects WHERE id = ?" + clause, (project_id, *params)
            ).fetchone()
            if exists is None:
                raise HTTPException(status_code=404, detail="Project not found.")
            rows = db.execute(
                "SELECT a.id, a.project_id, a.status, a.created_at, a.finished_at, a.report_json, a.error "
                "FROM audits a JOIN projects p ON p.id = a.project_id "
                "WHERE a.project_id = ?" + (" AND p.organization_id = ?" if not principal.operator else "")
                + " ORDER BY a.created_at DESC LIMIT ? OFFSET ?",
                (project_id, *((principal.organization_id,) if not principal.operator else ()), limit, offset),
            ).fetchall()
        return [
            AuditRead(
                id=row["id"], project_id=row["project_id"],
                status=_audit_public_state(row["status"], row["error"])[0],
                created_at=row["created_at"], finished_at=row["finished_at"],
                report=json.loads(row["report_json"]) if row["report_json"] else None,
                error=_audit_public_state(row["status"], row["error"])[1],
            )
            for row in rows
        ]

    @app.post(
        "/v1/projects/{project_id}/audits",
        response_model=AuditRead, status_code=202, dependencies=auth,
    )
    def create_audit(
        project_id: str, payload: AuditCreate, background: BackgroundTasks,
        request: Request,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:write")
        idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        if idempotency_key and (
            len(idempotency_key) > 128
            or any(ord(char) < 33 or ord(char) > 126 for char in idempotency_key)
        ):
            raise HTTPException(
                status_code=400,
                detail="Idempotency-Key must be 1-128 visible ASCII characters.",
            )
        owner_scope = (
            f"organization:{principal.organization_id}" if principal.organization_id
            else f"user:{principal.actor_user_id}" if principal.actor_user_id
            else "operator"
        )
        key_hash = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest() if idempotency_key else None
        request_fingerprint = hashlib.sha256(
            json.dumps(
                {"project_id": project_id, "payload": payload.model_dump(mode="json")},
                sort_keys=True, separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        clause, params = project_filter(principal)
        with _connect(db_path) as db:
            # Serialize quota checks with queue insertion so concurrent requests
            # cannot exceed a workspace or server budget.
            db.execute("BEGIN IMMEDIATE")
            project = db.execute(
                "SELECT id, base_url, organization_id FROM projects WHERE id = ?" + clause,
                (project_id, *params),
            ).fetchone()
            if project is None:
                raise HTTPException(status_code=404, detail="Project not found.")
            if key_hash is not None:
                prior = db.execute(
                    """SELECT i.request_hash, a.id, a.project_id, a.status, a.created_at,
                              a.finished_at, a.report_json, a.error
                       FROM audit_idempotency i
                       JOIN audits a ON a.id = i.audit_id
                       WHERE i.owner_scope = ? AND i.key_hash = ?""",
                    (owner_scope, key_hash),
                ).fetchone()
                if prior is not None:
                    if prior["request_hash"] != request_fingerprint:
                        raise HTTPException(
                            status_code=409,
                            detail="This Idempotency-Key was already used with a different audit request.",
                        )
                    return AuditRead(
                        id=prior["id"], project_id=prior["project_id"],
                        status=_audit_public_state(prior["status"], prior["error"])[0],
                        created_at=prior["created_at"], finished_at=prior["finished_at"],
                        report=json.loads(prior["report_json"]) if prior["report_json"] else None,
                        error=_audit_public_state(prior["status"], prior["error"])[1],
                    )
            global_active = db.execute(
                "SELECT COUNT(*) FROM audits WHERE status IN ('queued', 'running')"
            ).fetchone()[0]
            global_limit = max(1, int(os.getenv("RANKBRIDGE_GLOBAL_MAX_ACTIVE_AUDITS", "20")))
            if global_active >= global_limit:
                raise HTTPException(
                    status_code=429,
                    detail="The server audit queue is full. Retry after a job finishes.",
                )
            organization_id = project["organization_id"]
            max_active = max(1, int(os.getenv("RANKBRIDGE_TENANT_MAX_ACTIVE_AUDITS", "3")))
            active = db.execute(
                """SELECT COUNT(*) FROM audits a
                   JOIN projects p ON p.id = a.project_id
                   WHERE a.status IN ('queued', 'running')
                     AND p.organization_id IS ?""",
                (organization_id,),
            ).fetchone()[0]
            if active >= max_active:
                raise HTTPException(
                    status_code=429,
                    detail="This workspace has reached its active audit limit. Wait for an audit to finish.",
                )
            monthly_budget = int(os.getenv("RANKBRIDGE_TENANT_MONTHLY_PAGE_BUDGET", "1000"))
            if monthly_budget > 0:
                window_start = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
                requested_pages = db.execute(
                    """SELECT COALESCE(SUM(q.max_pages), 0)
                       FROM audit_queue q
                       JOIN audits a ON a.id = q.audit_id
                       JOIN projects p ON p.id = a.project_id
                       WHERE p.organization_id IS ? AND a.created_at >= ?""",
                    (organization_id, window_start),
                ).fetchone()[0]
                if requested_pages + payload.max_pages > monthly_budget:
                    raise HTTPException(
                        status_code=429,
                        detail="This workspace has reached its rolling 30-day requested crawl-page budget.",
                    )
            audit_id = str(uuid.uuid4())
            created_at = _now()
            db.execute(
                "INSERT INTO audits (id, project_id, status, created_at) VALUES (?, ?, 'queued', ?)",
                (audit_id, project_id, created_at),
            )
            db.execute(
                """INSERT INTO audit_queue
                   (audit_id, max_pages, max_depth, timeout, status, attempt_count,
                    created_at, updated_at)
                   VALUES (?, ?, ?, ?, 'queued', 0, ?, ?)""",
                (audit_id, payload.max_pages, payload.max_depth, payload.timeout,
                 created_at, created_at),
            )
            record_tenant_event(
                db, principal, action="audit.queued", resource_type="audit",
                resource_id=audit_id, metadata={"project_id": project_id},
            )
        from .worker import process_next_job
        background.add_task(process_next_job, db_path, audit_function=audit_site)
        return AuditRead(id=audit_id, project_id=project_id, status="queued", created_at=created_at)

    @app.post("/v1/visibility/import", status_code=201, dependencies=auth)
    def import_visibility(
        payload: VisibilityImport,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Import an exported Search Console CSV into the caller's workspace."""
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="visibility/import/hour",
            setting="RANKBRIDGE_VISIBILITY_IMPORTS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        try:
            report = build_visibility_report(payload.csv_text)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        report.source = f"CSV import: {payload.source_name}"
        import_id = str(uuid.uuid4())
        created_at = _now()
        serialized = report.model_dump_json()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO visibility_imports
                   (id, organization_id, source_name, report_json, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (import_id, principal.organization_id, payload.source_name, serialized, created_at),
            )
            record_tenant_event(
                db, principal, action="visibility.imported", resource_type="visibility_import",
                resource_id=import_id,
                metadata={"dimension": report.dimension, "rows_imported": report.rows_imported},
            )
        return {
            "id": import_id,
            "organization_id": principal.organization_id,
            "source_name": payload.source_name,
            "created_at": created_at,
            "report": report.model_dump(),
        }

    @app.get("/v1/visibility", dependencies=auth)
    def list_visibility_imports(
        limit: int = 25, offset: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """List saved Search Console imports visible to this organization."""
        require_scope(principal, "audits:read")
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        sql = (
            "SELECT id, organization_id, source_name, report_json, created_at "
            "FROM visibility_imports"
        )
        params: tuple = ()
        if not principal.operator:
            sql += " WHERE organization_id = ?"
            params = (principal.organization_id,)
        sql += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        params += (limit, offset)
        with _connect(db_path) as db:
            rows = db.execute(sql, params).fetchall()
        return [
            {
                "id": row["id"],
                "organization_id": row["organization_id"],
                "source_name": row["source_name"],
                "created_at": row["created_at"],
                "report": json.loads(row["report_json"]),
            }
            for row in rows
        ]

    @app.get("/v1/visibility/{import_id}", dependencies=auth)
    def get_visibility_import(
        import_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Retrieve one saved Search Console import without cross-tenant disclosure."""
        require_scope(principal, "audits:read")
        sql = (
            "SELECT id, organization_id, source_name, report_json, created_at "
            "FROM visibility_imports WHERE id = ?"
        )
        params: tuple = (import_id,)
        if not principal.operator:
            sql += " AND organization_id = ?"
            params += (principal.organization_id,)
        with _connect(db_path) as db:
            row = db.execute(sql, params).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Visibility import not found.")
        return {
            "id": row["id"],
            "organization_id": row["organization_id"],
            "source_name": row["source_name"],
            "created_at": row["created_at"],
            "report": json.loads(row["report_json"]),
        }

    def gsc_settings():
        values = {
            "client_id": os.getenv("RANKBRIDGE_GSC_CLIENT_ID", ""),
            "client_secret": os.getenv("RANKBRIDGE_GSC_CLIENT_SECRET", ""),
            "redirect_uri": os.getenv("RANKBRIDGE_GSC_REDIRECT_URI", ""),
            "encryption_key": os.getenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", ""),
        }
        if not all(values.values()):
            raise HTTPException(
                status_code=503,
                detail="Google Search Console integration is not configured.",
            )
        if not values["redirect_uri"].startswith("https://"):
            raise HTTPException(status_code=503, detail="Google OAuth redirect URI must use HTTPS.")
        try:
            from .google_search_console import _encryption_key
            _encryption_key(values["encryption_key"])
        except ValueError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return values

    def require_browser_principal(principal: RequestPrincipal) -> None:
        if not principal.actor_user_id or not principal.organization_id:
            raise HTTPException(
                status_code=403,
                detail="This integration requires a signed-in browser user.",
            )

    @app.get("/integrations/google-search-console/connect", include_in_schema=False)
    def gsc_connect(
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/oauth-connect/hour",
            setting="RANKBRIDGE_GSC_OAUTH_CONNECTS_PER_HOUR",
            default=10,
            window_seconds=3600,
        )
        settings = gsc_settings()
        from .google_search_console import create_gsc_transaction
        with _connect(db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            require_workspace_admin(principal, db)
            transaction = create_gsc_transaction(
                db, client_id=settings["client_id"],
                redirect_uri=settings["redirect_uri"],
                organization_id=principal.organization_id,
                user_id=principal.actor_user_id,
            )
        from fastapi.responses import RedirectResponse
        response = RedirectResponse(transaction.authorization_url, status_code=302)
        response.set_cookie(
            "rb_gsc_state", transaction.state,
            httponly=True,
            secure=os.getenv("RANKBRIDGE_COOKIE_SECURE", "true").lower() != "false",
            samesite="lax", path="/integrations/google-search-console/callback",
            max_age=600,
        )
        return response

    @app.get("/integrations/google-search-console/callback", include_in_schema=False)
    def gsc_callback(
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        cookie_header: str | None = Header(default=None, alias="Cookie"),
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_workspace_admin(principal)
        if error or not code or not state:
            raise HTTPException(status_code=400, detail="Google Search Console authorization was not completed.")
        from http.cookies import SimpleCookie
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header or "")
            cookie_state = cookie["rb_gsc_state"].value
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail="Google OAuth state cookie is missing.")
        if not hmac.compare_digest(cookie_state, state):
            raise HTTPException(status_code=400, detail="Google OAuth state does not match this browser.")
        settings = gsc_settings()
        from .google_search_console import consume_gsc_transaction, save_gsc_connection
        with _connect(db_path) as db:
            transaction = consume_gsc_transaction(
                db, state=state, organization_id=principal.organization_id,
                user_id=principal.actor_user_id,
            )
        if transaction is None:
            raise HTTPException(status_code=400, detail="Google OAuth state is invalid, expired, or already used.")
        import httpx
        try:
            token_response = httpx.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": settings["redirect_uri"],
                    "client_id": settings["client_id"],
                    "client_secret": settings["client_secret"],
                    "code_verifier": transaction.code_verifier,
                },
                headers={"Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            token_response.raise_for_status()
            token_payload = token_response.json()
            refresh_token = token_payload.get("refresh_token")
            access_token = token_payload.get("access_token")
            granted_scopes = set(str(token_payload.get("scope", "")).split())
            from .google_search_console import GOOGLE_SCOPE
            if not isinstance(refresh_token, str) or not refresh_token:
                raise ValueError("Google did not issue a refresh token.")
            if not isinstance(access_token, str) or not access_token:
                raise ValueError("Google did not issue an access token.")
            if GOOGLE_SCOPE not in granted_scopes:
                raise ValueError("Google did not grant the requested read-only Search Console scope.")
            with _connect(db_path) as db:
                db.execute("BEGIN IMMEDIATE")
                require_workspace_admin(principal, db)
                save_gsc_connection(
                    db, organization_id=principal.organization_id,
                    user_id=principal.actor_user_id, refresh_token=refresh_token,
                    encryption_key=settings["encryption_key"],
                )
                record_tenant_event(
                    db, principal, action="integration.google_search_console.connected",
                    resource_type="integration", resource_id="google_search_console",
                )
        except Exception:
            raise HTTPException(
                status_code=502,
                detail="Google token exchange failed. Check OAuth configuration and try connecting again.",
            )
        from fastapi.responses import RedirectResponse
        response = RedirectResponse("/dashboard?gsc=connected", status_code=303)
        response.delete_cookie("rb_gsc_state", path="/integrations/google-search-console/callback")
        return response

    @app.get("/v1/integrations/google-search-console/properties", dependencies=auth)
    def gsc_properties(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        settings = gsc_settings()
        from .google_search_console import get_gsc_refresh_token
        with _connect(db_path) as db:
            refresh_token = get_gsc_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
        if refresh_token is None:
            raise HTTPException(status_code=404, detail="Google Search Console is not connected.")
        import httpx
        try:
            refreshed = httpx.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": settings["client_id"],
                    "client_secret": settings["client_secret"],
                },
                headers={"Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            refreshed.raise_for_status()
            access_token = refreshed.json().get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise ValueError("Google refresh response did not contain an access token.")
            response = httpx.get(
                "https://searchconsole.googleapis.com/webmasters/v3/sites",
                headers={"Authorization": "Bearer " + access_token, "Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            response.raise_for_status()
            entries = response.json().get("siteEntry", [])
            properties = [
                {
                    "site_url": entry.get("siteUrl"),
                    "permission_level": entry.get("permissionLevel"),
                    "is_owner": entry.get("permissionLevel") == "siteOwner",
                }
                for entry in entries
                if isinstance(entry, dict) and isinstance(entry.get("siteUrl"), str)
            ]
            return {"properties": properties}
        except Exception:
            raise HTTPException(status_code=502, detail="Could not retrieve Search Console properties from Google.")

    @app.post("/v1/integrations/google-search-console/sync", status_code=201, dependencies=auth)
    def gsc_sync(
        payload: GSCAnalyticsSync,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Fetch one bounded Search Analytics snapshot for an owner-verified property."""
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/sync-hour",
            setting="RANKBRIDGE_GSC_SYNCS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        settings = gsc_settings()
        from .google_search_console import (
            GOOGLE_ANALYTICS_ENDPOINT, GOOGLE_SITES_ENDPOINT, get_gsc_refresh_token,
        )
        with _connect(db_path) as db:
            refresh_token = get_gsc_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
        if refresh_token is None:
            raise HTTPException(status_code=404, detail="Google Search Console is not connected.")
        import httpx
        try:
            refreshed = httpx.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": settings["client_id"],
                    "client_secret": settings["client_secret"],
                },
                headers={"Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            refreshed.raise_for_status()
            access_token = refreshed.json().get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise ValueError("Google refresh response did not contain an access token.")
            headers = {"Authorization": "Bearer " + access_token, "Accept": "application/json"}
            sites_response = httpx.get(
                GOOGLE_SITES_ENDPOINT, headers=headers, timeout=10.0, follow_redirects=False,
            )
            sites_response.raise_for_status()
            sites = sites_response.json().get("siteEntry", [])
            property_entry = next(
                (item for item in sites if isinstance(item, dict)
                 and item.get("siteUrl") == payload.site_url),
                None,
            )
            if property_entry is None:
                raise HTTPException(status_code=403, detail="This Google account cannot access the selected property.")
            if property_entry.get("permissionLevel") != "siteOwner":
                raise HTTPException(status_code=403, detail="Search Console sync requires owner-level property access.")
            from urllib.parse import quote
            query_url = GOOGLE_ANALYTICS_ENDPOINT + "/" + quote(payload.site_url, safe="") + "/searchAnalytics/query"
            query_response = httpx.post(
                query_url,
                headers=headers,
                json={
                    "startDate": payload.start_date.isoformat(),
                    "endDate": payload.end_date.isoformat(),
                    "dimensions": ["date", payload.dimension],
                    "rowLimit": payload.row_limit,
                    "dataState": "final",
                },
                timeout=20.0,
                follow_redirects=False,
            )
            query_response.raise_for_status()
            raw_rows = query_response.json().get("rows", [])
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=502, detail="Google Search Analytics request failed.")
        rows = []
        clicks = impressions = weighted_position = 0.0
        for item in raw_rows:
            keys = item.get("keys", []) if isinstance(item, dict) else []
            if len(keys) != 2:
                continue
            try:
                row_clicks = float(item.get("clicks", 0))
                row_impressions = float(item.get("impressions", 0))
                position = float(item.get("position", 0))
                ctr = float(item.get("ctr", 0))
            except (TypeError, ValueError):
                continue
            if not all(math.isfinite(value) and value >= 0 for value in (
                row_clicks, row_impressions, position, ctr,
            )):
                continue
            row = {
                "date": str(keys[0]),
                payload.dimension: str(keys[1]),
                "clicks": row_clicks,
                "impressions": row_impressions,
                "ctr": min(1.0, ctr),
                "position": position,
            }
            rows.append(row)
            clicks += row_clicks
            impressions += row_impressions
            weighted_position += position * row_impressions
        rows.sort(key=lambda item: (item["impressions"], item["clicks"]), reverse=True)
        report = {
            "source": "Google Search Console Search Analytics API",
            "site_url": payload.site_url,
            "start_date": payload.start_date.isoformat(),
            "end_date": payload.end_date.isoformat(),
            "dimension": payload.dimension,
            "rows_returned": len(rows),
            "row_limit": payload.row_limit,
            "possibly_truncated": len(rows) >= payload.row_limit,
            "clicks": clicks,
            "impressions": impressions,
            "ctr": clicks / impressions if impressions else 0.0,
            "average_position": weighted_position / impressions if impressions else 0.0,
            "rows": rows,
        }
        sync_id, created_at = str(uuid.uuid4()), _now()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO gsc_syncs
                   (id, organization_id, site_url, start_date, end_date, dimension, report_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (sync_id, principal.organization_id, payload.site_url,
                 payload.start_date.isoformat(), payload.end_date.isoformat(),
                 payload.dimension, json.dumps(report, separators=(",", ":")), created_at),
            )
            record_tenant_event(
                db, principal, action="integration.google_search_console.synced",
                resource_type="gsc_sync", resource_id=sync_id,
                metadata={"site_url": payload.site_url, "dimension": payload.dimension,
                          "rows_returned": len(rows)},
            )
        return {"id": sync_id, "organization_id": principal.organization_id,
                "created_at": created_at, "report": report}

    @app.post("/v1/integrations/google-search-console/compare", dependencies=auth)
    def compare_gsc_periods(
        payload: GSCAnalyticsCompare,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Compare a selected Search Console period with the immediately preceding equal-length period."""
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/compare-hour",
            setting="RANKBRIDGE_GSC_COMPARISONS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        settings = gsc_settings()
        from .google_search_console import (
            GOOGLE_ANALYTICS_ENDPOINT, GOOGLE_SITES_ENDPOINT, get_gsc_refresh_token,
        )
        with _connect(db_path) as db:
            refresh_token = get_gsc_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
        if refresh_token is None:
            raise HTTPException(status_code=404, detail="Google Search Console is not connected.")
        period_days = (payload.end_date - payload.start_date).days + 1
        previous_end = payload.start_date - timedelta(days=1)
        previous_start = previous_end - timedelta(days=period_days - 1)
        import httpx
        from urllib.parse import quote
        try:
            refreshed = httpx.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": settings["client_id"],
                    "client_secret": settings["client_secret"],
                },
                headers={"Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            refreshed.raise_for_status()
            access_token = refreshed.json().get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise ValueError("Google refresh response did not contain an access token.")
            headers = {"Authorization": "Bearer " + access_token, "Accept": "application/json"}
            sites_response = httpx.get(
                GOOGLE_SITES_ENDPOINT, headers=headers, timeout=10.0, follow_redirects=False,
            )
            sites_response.raise_for_status()
            sites = sites_response.json().get("siteEntry", [])
            property_entry = next(
                (item for item in sites if isinstance(item, dict)
                 and item.get("siteUrl") == payload.site_url),
                None,
            )
            if property_entry is None or property_entry.get("permissionLevel") != "siteOwner":
                raise HTTPException(status_code=403, detail="Period comparison requires owner-level access to this property.")
            query_url = GOOGLE_ANALYTICS_ENDPOINT + "/" + quote(payload.site_url, safe="") + "/searchAnalytics/query"

            def query_period(start: date, end: date):
                response = httpx.post(
                    query_url, headers=headers,
                    json={
                        "startDate": start.isoformat(),
                        "endDate": end.isoformat(),
                        "dimensions": [payload.dimension],
                        "rowLimit": payload.row_limit,
                        "dataState": "final",
                    },
                    timeout=20.0, follow_redirects=False,
                )
                response.raise_for_status()
                return response.json().get("rows", [])

            current_raw = query_period(payload.start_date, payload.end_date)
            previous_raw = query_period(previous_start, previous_end)
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=502, detail="Google Search Analytics comparison request failed.")

        def aggregate_period(raw_rows):
            groups: dict[str, list[float]] = {}
            for item in raw_rows:
                keys = item.get("keys", []) if isinstance(item, dict) else []
                if len(keys) != 1:
                    continue
                try:
                    values = [
                        float(item.get("clicks", 0)),
                        float(item.get("impressions", 0)),
                        float(item.get("position", 0)),
                    ]
                except (TypeError, ValueError):
                    continue
                if not all(math.isfinite(value) and value >= 0 for value in values):
                    continue
                key = str(keys[0])
                bucket = groups.setdefault(key, [0.0, 0.0, 0.0])
                bucket[0] += values[0]
                bucket[1] += values[1]
                bucket[2] += values[2] * values[1]
            rows = []
            for key, (row_clicks, row_impressions, position_sum) in groups.items():
                rows.append({
                    payload.dimension: key,
                    "clicks": row_clicks,
                    "impressions": row_impressions,
                    "ctr": row_clicks / row_impressions if row_impressions else 0.0,
                    "average_position": position_sum / row_impressions if row_impressions else 0.0,
                })
            rows.sort(key=lambda row: (row["impressions"], row["clicks"]), reverse=True)
            total_clicks = sum(row["clicks"] for row in rows)
            total_impressions = sum(row["impressions"] for row in rows)
            weighted_position = sum(row["average_position"] * row["impressions"] for row in rows)
            return {
                "clicks": total_clicks,
                "impressions": total_impressions,
                "ctr": total_clicks / total_impressions if total_impressions else 0.0,
                "average_position": weighted_position / total_impressions if total_impressions else 0.0,
                "rows_returned": len(rows),
                "possibly_truncated": len(raw_rows) >= payload.row_limit,
                "rows": rows,
            }

        current = aggregate_period(current_raw)
        previous = aggregate_period(previous_raw)
        current_by_key = {row[payload.dimension]: row for row in current["rows"]}
        previous_by_key = {row[payload.dimension]: row for row in previous["rows"]}
        changes = []
        for key in set(current_by_key) | set(previous_by_key):
            now_row = current_by_key.get(key, {})
            old_row = previous_by_key.get(key, {})
            now_clicks, old_clicks = now_row.get("clicks", 0.0), old_row.get("clicks", 0.0)
            now_impressions, old_impressions = now_row.get("impressions", 0.0), old_row.get("impressions", 0.0)
            now_ctr, old_ctr = now_row.get("ctr", 0.0), old_row.get("ctr", 0.0)
            now_position, old_position = now_row.get("average_position", 0.0), old_row.get("average_position", 0.0)
            changes.append({
                payload.dimension: key,
                "clicks_delta": now_clicks - old_clicks,
                "clicks_change_percent": ((now_clicks - old_clicks) / old_clicks * 100) if old_clicks else None,
                "impressions_delta": now_impressions - old_impressions,
                "impressions_change_percent": ((now_impressions - old_impressions) / old_impressions * 100) if old_impressions else None,
                "ctr_delta_percentage_points": (now_ctr - old_ctr) * 100,
                "average_position_delta": now_position - old_position,
            })
        changes.sort(key=lambda row: (-abs(row["impressions_delta"]), row[payload.dimension]))
        review_signals = []
        for key in set(current_by_key) | set(previous_by_key):
            now_row = current_by_key.get(key, {})
            old_row = previous_by_key.get(key, {})
            now_clicks = now_row.get("clicks", 0.0)
            old_clicks = old_row.get("clicks", 0.0)
            now_impressions = now_row.get("impressions", 0.0)
            old_impressions = old_row.get("impressions", 0.0)
            now_ctr = now_row.get("ctr", 0.0)
            old_ctr = old_row.get("ctr", 0.0)
            now_position = now_row.get("average_position", 0.0)
            old_position = old_row.get("average_position", 0.0)
            if old_impressions >= 100:
                if now_impressions == 0:
                    review_signals.append({
                        payload.dimension: key, "type": "dimension_disappeared",
                        "severity": "high",
                        "message": "This query/page had at least 100 impressions previously and is absent in the current period.",
                    })
                elif now_impressions <= old_impressions * 0.7:
                    drop = (old_impressions - now_impressions) / old_impressions * 100
                    review_signals.append({
                        payload.dimension: key, "type": "impressions_decline",
                        "severity": "high" if drop >= 50 else "medium",
                        "change_percent": -drop,
                        "message": f"Impressions declined by {drop:.1f}% against the previous period.",
                    })
                if (now_impressions > 0 and old_ctr - now_ctr >= 0.01):
                    review_signals.append({
                        payload.dimension: key, "type": "ctr_decline",
                        "severity": "medium",
                        "change_percentage_points": (now_ctr - old_ctr) * 100,
                        "message": "CTR declined by at least 1 percentage point.",
                    })
                if (now_impressions > 0 and now_position - old_position >= 3):
                    review_signals.append({
                        payload.dimension: key, "type": "average_position_worsened",
                        "severity": "medium",
                        "position_delta": now_position - old_position,
                        "message": "Average position worsened by at least 3 positions.",
                    })
            if old_clicks >= 10 and now_clicks <= old_clicks * 0.7:
                drop = (old_clicks - now_clicks) / old_clicks * 100
                review_signals.append({
                    payload.dimension: key, "type": "clicks_decline",
                    "severity": "high" if drop >= 50 else "medium",
                    "change_percent": -drop,
                    "message": f"Clicks declined by {drop:.1f}% against the previous period.",
                })
            if old_impressions == 0 and now_impressions >= 100:
                review_signals.append({
                    payload.dimension: key, "type": "new_visibility",
                    "severity": "info",
                    "message": "This query/page reached at least 100 impressions in the current period.",
                })
        severity_order = {"high": 0, "medium": 1, "info": 2}
        review_signals.sort(key=lambda signal: (
            severity_order.get(signal["severity"], 3), signal[payload.dimension], signal["type"]
        ))
        comparison = {
            "site_url": payload.site_url,
            "dimension": payload.dimension,
            "current_period": {
                "start_date": payload.start_date.isoformat(),
                "end_date": payload.end_date.isoformat(),
                **current,
            },
            "previous_period": {
                "start_date": previous_start.isoformat(),
                "end_date": previous_end.isoformat(),
                **previous,
            },
            "changes": changes[:50],
            "change_rows_returned": len(changes[:50]),
            "review_signals": review_signals[:100],
            "review_signals_total": len(review_signals),
            "review_signal_note": "These are threshold-based review prompts, not proof of a cause or a ranking prediction. Low-volume dimensions are excluded from decline signals.",
            "change_rows_total": len(changes),
            "position_note": "A negative average_position_delta means the average position improved; lower positions are better.",
        }
        with _connect(db_path) as db:
            record_tenant_event(
                db, principal, action="integration.google_search_console.compared",
                resource_type="gsc_comparison", resource_id=str(uuid.uuid4()),
                metadata={"site_url": payload.site_url, "dimension": payload.dimension,
                          "start_date": payload.start_date.isoformat(),
                          "end_date": payload.end_date.isoformat()},
            )
        return comparison

    @app.get("/v1/integrations/google-search-console/syncs", dependencies=auth)
    def list_gsc_syncs(
        limit: int = 25, offset: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        with _connect(db_path) as db:
            rows = db.execute(
                """SELECT id, organization_id, site_url, start_date, end_date,
                          dimension, report_json, created_at
                   FROM gsc_syncs WHERE organization_id = ?
                   ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?""",
                (principal.organization_id, limit, offset),
            ).fetchall()
        return [
            {"id": row["id"], "organization_id": row["organization_id"],
             "site_url": row["site_url"], "start_date": row["start_date"],
             "end_date": row["end_date"], "dimension": row["dimension"],
             "created_at": row["created_at"], "report": json.loads(row["report_json"])}
            for row in rows
        ]

    @app.delete("/v1/integrations/google-search-console", dependencies=auth)
    def gsc_disconnect(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        from .google_search_console import (
            disconnect_gsc, get_gsc_refresh_token,
        )
        settings = gsc_settings()
        with _connect(db_path) as db:
            refresh_token = get_gsc_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
        provider_revocation = "not_connected"
        if refresh_token:
            try:
                import httpx
                revoked = httpx.post(
                    "https://oauth2.googleapis.com/revoke",
                    data={"token": refresh_token},
                    headers={"Accept": "application/json"},
                    timeout=10.0,
                    follow_redirects=False,
                )
                revoked.raise_for_status()
                provider_revocation = "confirmed"
            except Exception:
                # Local disconnection must still complete if Google is unreachable.
                # The response tells the user that provider-side revocation needs follow-up.
                provider_revocation = "not_confirmed"
        with _connect(db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            require_workspace_admin(principal, db)
            removed = disconnect_gsc(db, organization_id=principal.organization_id)
            if removed:
                record_tenant_event(
                    db, principal, action="integration.google_search_console.disconnected",
                    resource_type="integration", resource_id="google_search_console",
                    metadata={"provider_revocation": provider_revocation},
                )
        return {"disconnected": removed, "provider_revocation": provider_revocation}

    @app.get("/v1/events", dependencies=auth)
    def list_activity_events(
        limit: int = 50, offset: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """List activity visible to the authenticated organization."""
        require_scope(principal, "audits:read")
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        sql = (
            "SELECT id, organization_id, actor_user_id, actor_key_id, action, "
            "resource_type, resource_id, metadata_json, created_at "
            "FROM tenant_audit_events"
        )
        params: tuple = ()
        if not principal.operator:
            sql += " WHERE organization_id = ?"
            params = (principal.organization_id,)
        sql += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        params += (limit, offset)
        with _connect(db_path) as db:
            rows = db.execute(sql, params).fetchall()
        return [
            {
                "id": row["id"],
                "organization_id": row["organization_id"],
                "actor_user_id": row["actor_user_id"],
                "actor_key_id": row["actor_key_id"],
                "action": row["action"],
                "resource_type": row["resource_type"],
                "resource_id": row["resource_id"],
                "metadata": json.loads(row["metadata_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    @app.post("/v1/audits/{audit_id}/cancel", status_code=202, dependencies=auth)
    def cancel_audit(
        audit_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="audits/cancel/hour",
            setting="RANKBRIDGE_AUDIT_CANCELLATIONS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        sql = (
            "SELECT a.id, a.status, a.error, p.organization_id, q.status AS queue_status "
            "FROM audits a JOIN projects p ON p.id = a.project_id "
            "LEFT JOIN audit_queue q ON q.audit_id = a.id WHERE a.id = ?"
        )
        params: tuple = (audit_id,)
        if not principal.operator:
            sql += " AND p.organization_id = ?"
            params += (principal.organization_id,)
        with _connect(db_path) as db:
            row = db.execute(sql, params).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Audit not found.")
            if row["status"] == "failed" and row["error"] == "Cancelled by user.":
                return {"audit_id": audit_id, "status": "cancelled"}
            if row["status"] == "running" and row["error"] == "Cancellation requested.":
                return {"audit_id": audit_id, "status": "cancelling"}
            if row["status"] not in ("queued", "running") or row["queue_status"] is None:
                raise HTTPException(status_code=409, detail="Only queued or running audits can be cancelled.")
            now = _now()
            if row["status"] == "queued":
                db.execute(
                    """UPDATE audit_queue SET status = 'failed', cancel_requested = 1,
                       worker_id = NULL, lease_expires_at = NULL, updated_at = ?,
                       last_error = 'Cancelled by user.' WHERE audit_id = ?""",
                    (now, audit_id),
                )
                db.execute(
                    "UPDATE audits SET status = 'failed', finished_at = ?, error = 'Cancelled by user.' WHERE id = ?",
                    (now, audit_id),
                )
                action, status = "audit.cancelled", "cancelled"
            else:
                db.execute(
                    "UPDATE audit_queue SET cancel_requested = 1, updated_at = ? WHERE audit_id = ?",
                    (now, audit_id),
                )
                db.execute(
                    "UPDATE audits SET error = 'Cancellation requested.' WHERE id = ?",
                    (audit_id,),
                )
                action, status = "audit.cancellation_requested", "cancelling"
            record_tenant_event(
                db, principal, action=action, resource_type="audit",
                resource_id=audit_id, metadata={"status": status},
            )
        return {"audit_id": audit_id, "status": status}

    @app.get("/v1/audits/{audit_id}", response_model=AuditRead, dependencies=auth)
    def get_audit(audit_id: str, principal: RequestPrincipal = Depends(authenticate)):
        require_scope(principal, "audits:read")
        sql = (
            "SELECT a.id, a.project_id, a.status, a.created_at, a.finished_at, a.report_json, a.error "
            "FROM audits a JOIN projects p ON p.id = a.project_id WHERE a.id = ?"
        )
        params: tuple = (audit_id,)
        if not principal.operator:
            sql += " AND p.organization_id = ?"
            params += (principal.organization_id,)
        with _connect(db_path) as db:
            row = db.execute(sql, params).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Audit not found.")
        display_status, display_error = _audit_public_state(row["status"], row["error"])
        return AuditRead(
            id=row["id"], project_id=row["project_id"], status=display_status,
            created_at=row["created_at"], finished_at=row["finished_at"],
            report=json.loads(row["report_json"]) if row["report_json"] else None,
            error=display_error,
        )


    def _audit_fix_plan(audit_id: str, principal: RequestPrincipal):
        sql = (
            "SELECT a.id, a.report_json FROM audits a "
            "JOIN projects p ON p.id = a.project_id WHERE a.id = ?"
        )
        params: tuple = (audit_id,)
        if not principal.operator:
            sql += " AND p.organization_id = ?"
            params += (principal.organization_id,)
        with _connect(db_path) as db:
            row = db.execute(sql, params).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Audit not found.")
        if not row["report_json"]:
            raise HTTPException(status_code=409, detail="Audit must be completed before generating a fix plan.")
        report = AuditReport.model_validate_json(row["report_json"])
        return build_fix_plan(report)

    def _fix_proposal_id(audit_id: str, proposal) -> str:
        import hashlib
        identity = audit_id + ":" + proposal.finding_code + ":" + proposal.url
        return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]

    @app.get("/v1/audits/{audit_id}/fix-plan", dependencies=auth)
    def get_audit_fix_plan(
        audit_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:read")
        plan = _audit_fix_plan(audit_id, principal)
        with _connect(db_path) as db:
            sql = "SELECT proposal_id, decision, comment, updated_at FROM fix_decisions WHERE audit_id = ?"
            params: tuple = (audit_id,)
            if not principal.operator:
                sql += " AND organization_id = ?"
                params += (principal.organization_id,)
            decisions = {
                row["proposal_id"]: dict(row)
                for row in db.execute(sql, params).fetchall()
            }
        proposals = []
        for proposal in plan.proposals:
            proposal_id = _fix_proposal_id(audit_id, proposal)
            decision = decisions.get(proposal_id)
            proposals.append({
                "proposal_id": proposal_id,
                **proposal.model_dump(),
                "decision": decision["decision"] if decision else "pending",
                "decision_comment": decision["comment"] if decision else "",
                "decision_updated_at": decision["updated_at"] if decision else None,
                "execution_status": "not_implemented",
            })
        return {
            "audit_id": audit_id,
            "target": plan.target,
            "generated_at": plan.generated_at,
            "proposals": proposals,
            "unsupported_findings": plan.unsupported_findings,
            "disclaimer": plan.disclaimer,
            "execution_note": "Approvals record human decisions only. No website, CMS, files or metadata are changed.",
        }

    @app.post("/v1/audits/{audit_id}/fix-decisions", dependencies=auth)
    def decide_audit_fix(
        audit_id: str,
        payload: FixDecisionUpdate,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="audits/fix-decisions/hour",
            setting="RANKBRIDGE_AUDIT_FIX_DECISIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        plan = _audit_fix_plan(audit_id, principal)
        proposal_ids = {_fix_proposal_id(audit_id, proposal) for proposal in plan.proposals}
        if payload.proposal_id not in proposal_ids:
            raise HTTPException(status_code=404, detail="Fix proposal not found for this audit.")
        updated_at = _now()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO fix_decisions
                   (proposal_id, audit_id, organization_id, actor_user_id, decision, comment, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(proposal_id) DO UPDATE SET
                     decision = excluded.decision,
                     comment = excluded.comment,
                     actor_user_id = excluded.actor_user_id,
                     updated_at = excluded.updated_at""",
                (payload.proposal_id, audit_id, principal.organization_id,
                 principal.actor_user_id, payload.decision, payload.comment, updated_at),
            )
            record_tenant_event(
                db, principal, action="audit.fix_decision.updated",
                resource_type="fix_proposal", resource_id=payload.proposal_id,
                metadata={"audit_id": audit_id, "decision": payload.decision},
            )
        return {
            "audit_id": audit_id,
            "proposal_id": payload.proposal_id,
            "decision": payload.decision,
            "comment": payload.comment,
            "updated_at": updated_at,
            "execution_status": "not_implemented",
        }

    @app.post("/v1/audits/{audit_id}/analyze-ai", status_code=201, dependencies=auth)
    def analyze_audit_ai(
        audit_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Run explicitly requested, evidence-grounded AI analysis for a completed audit."""
        require_scope(principal, "audits:write")
        sql = (
            "SELECT a.id, a.report_json FROM audits a "
            "JOIN projects p ON p.id = a.project_id WHERE a.id = ?"
        )
        params: tuple = (audit_id,)
        if not principal.operator:
            sql += " AND p.organization_id = ?"
            params += (principal.organization_id,)
        with _connect(db_path) as db:
            row = db.execute(sql, params).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Audit not found.")
        if not row["report_json"]:
            raise HTTPException(status_code=409, detail="Audit must be completed before AI analysis.")
        report = AuditReport.model_validate_json(row["report_json"])
        try:
            from .ai_analysis import AIConfigurationError, analyze_report_with_ai
            analysis = analyze_report_with_ai(report)
        except AIConfigurationError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except Exception as exc:
            import httpx
            if isinstance(exc, httpx.HTTPError):
                raise HTTPException(status_code=502, detail="Configured AI provider request failed.") from exc
            if isinstance(exc, ValueError):
                raise HTTPException(status_code=502, detail="AI provider returned an invalid analysis.") from exc
            raise
        analysis_id, created_at = str(uuid.uuid4()), _now()
        serialized = analysis.model_dump_json()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO ai_analyses
                   (id, organization_id, audit_id, analysis_json, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (analysis_id, principal.organization_id, audit_id, serialized, created_at),
            )
            record_tenant_event(
                db, principal, action="audit.ai_analysis.created",
                resource_type="ai_analysis", resource_id=analysis_id,
                metadata={"audit_id": audit_id, "insights_count": len(analysis.insights)},
            )
        return {
            "id": analysis_id,
            "audit_id": audit_id,
            "created_at": created_at,
            "analysis": analysis.model_dump(),
        }

    @app.get("/v1/audits/{audit_id}/ai-analysis", dependencies=auth)
    def get_audit_ai_analysis(
        audit_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:read")
        audit_sql = (
            "SELECT a.id FROM audits a JOIN projects p ON p.id = a.project_id WHERE a.id = ?"
        )
        audit_params: tuple = (audit_id,)
        if not principal.operator:
            audit_sql += " AND p.organization_id = ?"
            audit_params += (principal.organization_id,)
        with _connect(db_path) as db:
            audit = db.execute(audit_sql, audit_params).fetchone()
            if audit is None:
                raise HTTPException(status_code=404, detail="Audit not found.")
            analysis_sql = "SELECT id, analysis_json, created_at FROM ai_analyses WHERE audit_id = ?"
            analysis_params: tuple = (audit_id,)
            if not principal.operator:
                analysis_sql += " AND organization_id = ?"
                analysis_params += (principal.organization_id,)
            analysis_sql += " ORDER BY created_at DESC, id DESC LIMIT 1"
            row = db.execute(analysis_sql, analysis_params).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="AI analysis not found.")
        return {
            "id": row["id"],
            "audit_id": audit_id,
            "created_at": row["created_at"],
            "analysis": json.loads(row["analysis_json"]),
        }

    def wordpress_staging_write_allowed(site_url: str) -> bool:
        """Require an explicit hostname allowlist before any WordPress mutation."""
        from urllib.parse import urlsplit
        configured = os.getenv("RANKBRIDGE_WORDPRESS_STAGING_HOSTS", "")
        allowed = {host.strip().lower().rstrip(".") for host in configured.split(",") if host.strip()}
        hostname = (urlsplit(site_url).hostname or "").lower().rstrip(".")
        return bool(hostname and hostname in allowed)

    def wordpress_encryption_key() -> str:
        key = os.getenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", "")
        if not key:
            raise HTTPException(
                status_code=503,
                detail="WordPress integration is not configured. Set RANKBRIDGE_TOKEN_ENCRYPTION_KEY.",
            )
        try:
            from .wordpress import _key
            _key(key)
        except ValueError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return key

    @app.post("/v1/integrations/wordpress/connect", status_code=201, dependencies=auth)
    def wordpress_connect(
        payload: WordPressConnect,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        if payload.allow_writes and not wordpress_staging_write_allowed(payload.site_url):
            raise HTTPException(status_code=403, detail="WordPress write mode is restricted to explicitly allowlisted staging hosts. Set RANKBRIDGE_WORDPRESS_STAGING_HOSTS to the exact staging hostname.")
        try:
            validate_public_url(payload.site_url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        encryption_key = wordpress_encryption_key()
        import httpx
        try:
            response = httpx.get(
                payload.site_url + "/wp-json/wp/v2/users/me",
                params={"context": "edit"},
                auth=(payload.username, payload.application_password),
                headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
                timeout=10.0,
                follow_redirects=False,
            )
            response.raise_for_status()
            user = response.json()
            user_id = user.get("id")
            user_name = user.get("name")
            roles = user.get("roles", [])
            capabilities = user.get("capabilities", {})
            if not isinstance(user_id, int) or not isinstance(user_name, str):
                raise ValueError("WordPress user profile response is incomplete.")
            if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
                roles = []
            if not isinstance(capabilities, dict):
                capabilities = {}
            capabilities = {
                str(name): bool(value)
                for name, value in capabilities.items()
                if isinstance(name, str) and isinstance(value, (bool, int))
            }
            if not capabilities.get("read", False):
                raise HTTPException(
                    status_code=403,
                    detail="The WordPress account must have the read capability.",
                )
            write_capabilities = (
                "edit_posts", "edit_published_posts", "publish_posts", "delete_posts",
                "publish_posts", "edit_others_posts", "delete_published_posts",
                "delete_private_posts", "delete_others_posts", "edit_pages",
                "delete_pages", "manage_options", "upload_files",
            )
            if payload.allow_writes:
                if not capabilities.get("edit_posts") or not capabilities.get("edit_published_posts"):
                    raise HTTPException(
                        status_code=403,
                        detail="Write mode requires edit_posts and edit_published_posts capabilities.",
                    )
                dangerous = (
                    "publish_posts", "edit_others_posts", "delete_posts",
                    "delete_published_posts", "delete_private_posts", "delete_others_posts",
                    "edit_pages", "delete_pages", "manage_options", "upload_files",
                )
                if any(capabilities.get(name, False) for name in dangerous):
                    raise HTTPException(
                        status_code=422,
                        detail="Use a restricted WordPress role that can edit published posts but cannot delete content or manage the site.",
                    )
            elif any(capabilities.get(name, False) for name in write_capabilities):
                raise HTTPException(
                    status_code=422,
                    detail="This account has write capabilities. Enable the explicit write mode or use a read-only WordPress account.",
                )
            with _connect(db_path) as db:
                from .wordpress import save_wordpress_connection
                save_wordpress_connection(
                    db, organization_id=principal.organization_id,
                    site_url=payload.site_url, username=payload.username,
                    application_password=payload.application_password,
                    wp_user_id=user_id, wp_user_name=user_name, roles=roles,
                    capabilities=capabilities, encryption_key=encryption_key,
                    write_enabled=payload.allow_writes,
                )
                record_tenant_event(
                    db, principal, action="integration.wordpress.connected",
                    resource_type="integration", resource_id="wordpress",
                    metadata={"site_url": payload.site_url, "wp_user_id": user_id},
                )
            from .wordpress import get_wordpress_connection_metadata
            with _connect(db_path) as db:
                metadata = get_wordpress_connection_metadata(
                    db, organization_id=principal.organization_id,
                )
            return {"connected": True, **metadata}
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(
                status_code=502,
                detail="WordPress connection failed. Verify the site URL, username and Application Password.",
            )

    @app.get("/v1/integrations/wordpress", dependencies=auth)
    def wordpress_status(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        from .wordpress import get_wordpress_connection_metadata
        with _connect(db_path) as db:
            metadata = get_wordpress_connection_metadata(
                db, organization_id=principal.organization_id,
            )
        if metadata is None:
            raise HTTPException(status_code=404, detail="WordPress is not connected.")
        return {"connected": True, **metadata}

    @app.get("/v1/integrations/wordpress/content", dependencies=auth)
    def wordpress_content(
        content_type: Literal["posts", "pages"] = "posts",
        page: int = 1,
        per_page: int = 20,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        if page < 1 or page > 1000 or per_page < 1 or per_page > 50:
            raise HTTPException(status_code=422, detail="page must be 1-1000 and per_page must be 1-50.")
        encryption_key = wordpress_encryption_key()
        from .wordpress import get_wordpress_connection
        with _connect(db_path) as db:
            connection = get_wordpress_connection(
                db, organization_id=principal.organization_id,
                encryption_key=encryption_key,
            )
        if connection is None:
            raise HTTPException(status_code=404, detail="WordPress is not connected.")
        try:
            validate_public_url(connection.site_url)
            import httpx
            response = httpx.get(
                connection.site_url + "/wp-json/wp/v2/" + content_type,
                params={
                    "context": "view", "status": "publish",
                    "per_page": per_page, "page": page,
                    "_fields": "id,date,modified,slug,status,link,title,excerpt",
                },
                auth=(connection.username, connection.application_password),
                headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
                timeout=10.0,
                follow_redirects=False,
            )
            response.raise_for_status()
            entries = response.json()
            from bs4 import BeautifulSoup
            items = []
            for entry in entries:
                title_html = entry.get("title", {}).get("rendered", "")
                excerpt_html = entry.get("excerpt", {}).get("rendered", "")
                items.append({
                    "id": entry.get("id"),
                    "date": entry.get("date"),
                    "modified": entry.get("modified"),
                    "slug": entry.get("slug"),
                    "status": entry.get("status"),
                    "link": entry.get("link"),
                    "title": BeautifulSoup(title_html, "html.parser").get_text(" ", strip=True),
                    "excerpt": BeautifulSoup(excerpt_html, "html.parser").get_text(" ", strip=True),
                })
            return {
                "site_url": connection.site_url,
                "content_type": content_type,
                "page": page,
                "per_page": per_page,
                "total": int(response.headers.get("X-WP-Total", "0")),
                "total_pages": int(response.headers.get("X-WP-TotalPages", "0")),
                "items": items,
                "read_only": True,
            }
        except Exception:
            raise HTTPException(status_code=502, detail="Could not read published WordPress content.")

    @app.delete("/v1/integrations/wordpress", dependencies=auth)
    def wordpress_disconnect(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        from .wordpress import disconnect_wordpress
        with _connect(db_path) as db:
            removed = disconnect_wordpress(db, organization_id=principal.organization_id)
            if removed:
                record_tenant_event(
                    db, principal, action="integration.wordpress.disconnected",
                    resource_type="integration", resource_id="wordpress",
                )
        return {
            "disconnected": removed,
            "provider_revocation": "manual_required" if removed else "not_connected",
        }

    @app.post("/v1/integrations/wordpress/drafts", status_code=201, dependencies=auth)
    def create_wordpress_draft(
        payload: WordPressDraftRequest,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="wordpress-content-draft/hour",
            setting="RANKBRIDGE_WORDPRESS_DRAFTS_PER_HOUR",
            default=10,
            window_seconds=3600,
        )
        encryption_key = wordpress_encryption_key()
        from .wordpress import get_wordpress_connection
        with _connect(db_path) as db:
            connection = get_wordpress_connection(
                db, organization_id=principal.organization_id,
                encryption_key=encryption_key,
            )
        if connection is None:
            raise HTTPException(status_code=404, detail="WordPress is not connected.")
        audit_sql = (
            "SELECT a.id, a.report_json FROM audits a "
            "JOIN projects p ON p.id = a.project_id WHERE a.id = ?"
        )
        audit_params: tuple = (payload.audit_id,)
        if not principal.operator:
            audit_sql += " AND p.organization_id = ?"
            audit_params += (principal.organization_id,)
        with _connect(db_path) as db:
            audit_row = db.execute(audit_sql, audit_params).fetchone()
        if audit_row is None:
            raise HTTPException(status_code=404, detail="Audit not found.")
        if not audit_row["report_json"]:
            raise HTTPException(status_code=409, detail="Audit must be completed before drafting content.")
        report = AuditReport.model_validate_json(audit_row["report_json"])
        from urllib.parse import urlsplit
        site_parts = urlsplit(connection.site_url)
        target_parts = urlsplit(report.target)
        if (site_parts.scheme, site_parts.netloc) != (target_parts.scheme, target_parts.netloc):
            raise HTTPException(status_code=403, detail="The selected audit does not belong to the connected WordPress site.")
        try:
            validate_public_url(connection.site_url)
            import httpx
            import json as json_module
            with httpx.stream(
                "GET",
                connection.site_url + "/wp-json/wp/v2/posts/" + str(payload.post_id),
                params={"context": "edit" if connection.write_enabled else "view",
                        "_fields": "id,link,status,title,excerpt,content"},
                auth=(connection.username, connection.application_password),
                headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
                timeout=10.0,
                follow_redirects=False,
            ) as response:
                response.raise_for_status()
                chunks, total_bytes = [], 0
                for chunk in response.iter_bytes():
                    total_bytes += len(chunk)
                    if total_bytes > 2_000_000:
                        raise HTTPException(status_code=413, detail="WordPress post content exceeds the 2 MB draft limit.")
                    chunks.append(chunk)
            post = json_module.loads(b"".join(chunks))
            if post.get("status") != "publish":
                raise HTTPException(status_code=422, detail="Only published WordPress posts can be drafted.")
            post_link = post.get("link", "")
            post_parts = urlsplit(post_link)
            if (post_parts.scheme, post_parts.netloc) != (site_parts.scheme, site_parts.netloc):
                raise HTTPException(status_code=403, detail="WordPress returned a post URL outside the connected site.")
            from bs4 import BeautifulSoup
            title_field = post.get("title", {})
            excerpt_field = post.get("excerpt", {})
            title_raw = title_field.get("raw") or title_field.get("rendered", "")
            excerpt_raw = excerpt_field.get("raw") or excerpt_field.get("rendered", "")
            title = BeautifulSoup(title_raw, "html.parser").get_text(" ", strip=True)
            excerpt = BeautifulSoup(excerpt_raw, "html.parser").get_text(" ", strip=True)
            content_text = BeautifulSoup(post.get("content", {}).get("rendered", ""), "html.parser").get_text(" ", strip=True)
            def normalized_path(value: str) -> str:
                path = urlsplit(value).path.rstrip("/")
                return path or "/"
            findings = [
                {
                    "code": finding.code,
                    "severity": finding.severity,
                    "title": finding.title,
                    "detail": finding.detail,
                }
                for finding in report.findings
                if normalized_path(finding.url) == normalized_path(post_link)
            ]
            if not findings:
                raise HTTPException(
                    status_code=422,
                    detail="The selected audit contains no findings for this WordPress post URL.",
                )
            from .wordpress_drafts import draft_wordpress_metadata
            draft = draft_wordpress_metadata(
                title=title, excerpt=excerpt, content=content_text, findings=findings,
            )
        except HTTPException:
            raise
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except Exception as exc:
            import httpx
            if isinstance(exc, httpx.HTTPError):
                raise HTTPException(status_code=502, detail="WordPress or AI provider request failed.") from exc
            if isinstance(exc, ValueError):
                raise HTTPException(status_code=502, detail="AI provider returned an invalid WordPress draft.") from exc
            raise
        draft_id, created_at = str(uuid.uuid4()), _now()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO wordpress_drafts
                   (id, organization_id, site_url, post_id, post_link, audit_id,
                    current_title, current_excerpt, proposed_title, proposed_excerpt,
                    rationale, based_on_codes_json, limitations_json, provider_model,
                    decision, decision_comment, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '', ?, ?)""",
                (draft_id, principal.organization_id, connection.site_url, payload.post_id,
                 post_link, payload.audit_id, title_raw, excerpt_raw, draft.proposed_title,
                 draft.proposed_excerpt, draft.rationale,
                 json.dumps(draft.based_on_finding_codes),
                 json.dumps(draft.limitations), draft.provider_model, created_at, created_at),
            )
            record_tenant_event(
                db, principal, action="integration.wordpress.content_draft.created",
                resource_type="wordpress_draft", resource_id=draft_id,
                metadata={"post_id": payload.post_id, "audit_id": payload.audit_id},
            )
        return {
            "id": draft_id, "post_id": payload.post_id, "post_link": post_link,
            "audit_id": payload.audit_id, "current_title": title,
            "current_excerpt": excerpt, "proposed_title": draft.proposed_title,
            "proposed_excerpt": draft.proposed_excerpt, "rationale": draft.rationale,
            "based_on_finding_codes": draft.based_on_finding_codes,
            "limitations": draft.limitations, "provider_model": draft.provider_model,
            "decision": "pending", "execution_status": "not_implemented",
            "created_at": created_at,
        }

    @app.get("/v1/integrations/wordpress/drafts", dependencies=auth)
    def list_wordpress_drafts(
        limit: int = 20, offset: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        with _connect(db_path) as db:
            rows = db.execute(
                """SELECT d.*, COALESCE(e.status, 'not_implemented') AS execution_status
                   FROM wordpress_drafts d
                   LEFT JOIN wordpress_draft_executions e ON e.draft_id = d.id
                   WHERE d.organization_id = ?
                   ORDER BY d.created_at DESC, d.id DESC LIMIT ? OFFSET ?""",
                (principal.organization_id, limit, offset),
            ).fetchall()
        from bs4 import BeautifulSoup
        return [
            {
                "id": row["id"], "site_url": row["site_url"], "post_id": row["post_id"],
                "post_link": row["post_link"], "audit_id": row["audit_id"],
                "current_title": BeautifulSoup(row["current_title"], "html.parser").get_text(" ", strip=True),
                "current_excerpt": BeautifulSoup(row["current_excerpt"], "html.parser").get_text(" ", strip=True),
                "proposed_title": row["proposed_title"], "proposed_excerpt": row["proposed_excerpt"],
                "rationale": row["rationale"],
                "based_on_finding_codes": json.loads(row["based_on_codes_json"]),
                "limitations": json.loads(row["limitations_json"]),
                "provider_model": row["provider_model"], "decision": row["decision"],
                "decision_comment": row["decision_comment"], "created_at": row["created_at"],
                "execution_status": row["execution_status"],
            }
            for row in rows
        ]

    @app.post("/v1/integrations/wordpress/drafts/{draft_id}/decision", dependencies=auth)
    def decide_wordpress_draft(
        draft_id: str,
        payload: WordPressDraftDecision,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        updated_at = _now()
        with _connect(db_path) as db:
            execution = db.execute(
                "SELECT status FROM wordpress_draft_executions WHERE draft_id = ? AND organization_id = ?",
                (draft_id, principal.organization_id),
            ).fetchone()
            if execution is not None:
                raise HTTPException(status_code=409, detail="A draft with an execution record cannot change its approval decision.")
            cursor = db.execute(
                """UPDATE wordpress_drafts
                   SET decision = ?, decision_comment = ?, updated_at = ?
                   WHERE id = ? AND organization_id = ?""",
                (payload.decision, payload.comment, updated_at, draft_id, principal.organization_id),
            )
            if cursor.rowcount != 1:
                raise HTTPException(status_code=404, detail="WordPress draft not found.")
            record_tenant_event(
                db, principal, action="integration.wordpress.content_draft.decision_updated",
                resource_type="wordpress_draft", resource_id=draft_id,
                metadata={"decision": payload.decision},
            )
        return {
            "id": draft_id, "decision": payload.decision,
            "comment": payload.comment, "updated_at": updated_at,
            "execution_status": "not_implemented",
        }

    def _verify_wordpress_write_capabilities(connection):
        import httpx
        validate_public_url(connection.site_url)
        response = httpx.get(
            connection.site_url + "/wp-json/wp/v2/users/me",
            params={"context": "edit"},
            auth=(connection.username, connection.application_password),
            headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
            timeout=10.0,
            follow_redirects=False,
        )
        response.raise_for_status()
        capabilities = response.json().get("capabilities", {})
        required = ("edit_posts", "edit_published_posts")
        forbidden = (
            "publish_posts", "edit_others_posts", "delete_posts",
            "delete_published_posts", "delete_private_posts", "delete_others_posts",
            "edit_pages", "delete_pages", "manage_options", "upload_files",
        )
        if (not isinstance(capabilities, dict)
                or not all(capabilities.get(name) is True for name in required)
                or any(capabilities.get(name, False) for name in forbidden)):
            raise HTTPException(
                status_code=403,
                detail="Current WordPress capabilities no longer satisfy the restricted write policy.",
            )

    def _read_wordpress_post_for_write(connection, post_id: int):
        import httpx
        from bs4 import BeautifulSoup
        validate_public_url(connection.site_url)
        response = httpx.get(
            connection.site_url + "/wp-json/wp/v2/posts/" + str(post_id),
            params={"context": "edit", "_fields": "id,link,status,author,title,excerpt"},
            auth=(connection.username, connection.application_password),
            headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
            timeout=10.0,
            follow_redirects=False,
        )
        response.raise_for_status()
        post = response.json()
        def raw_value(field):
            value = post.get(field, {})
            if not isinstance(value, dict):
                return ""
            return value.get("raw") or value.get("rendered") or ""
        return post, raw_value("title"), raw_value("excerpt")

    def _update_wordpress_post(connection, post_id: int, title: str, excerpt: str):
        import httpx
        response = httpx.post(
            connection.site_url + "/wp-json/wp/v2/posts/" + str(post_id),
            json={"title": title, "excerpt": excerpt},
            auth=(connection.username, connection.application_password),
            headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
            timeout=15.0,
            follow_redirects=False,
        )
        response.raise_for_status()

    @app.post("/v1/integrations/wordpress/drafts/{draft_id}/apply", dependencies=auth)
    def apply_approved_wordpress_draft(
        draft_id: str,
        payload: WordPressExecutionConfirmation,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        if not payload.confirm:
            raise HTTPException(status_code=400, detail="Explicit confirmation is required before updating WordPress.")
        encryption_key = wordpress_encryption_key()
        from .wordpress import get_wordpress_connection
        with _connect(db_path) as db:
            connection = get_wordpress_connection(
                db, organization_id=principal.organization_id,
                encryption_key=encryption_key,
            )
            draft = db.execute(
                "SELECT * FROM wordpress_drafts WHERE id = ? AND organization_id = ?",
                (draft_id, principal.organization_id),
            ).fetchone()
            execution = db.execute(
                "SELECT status FROM wordpress_draft_executions WHERE draft_id = ?",
                (draft_id,),
            ).fetchone()
        if connection is None:
            raise HTTPException(status_code=404, detail="WordPress is not connected.")
        if not connection.write_enabled:
            raise HTTPException(status_code=403, detail="WordPress write mode is not enabled for this connection.")
        if not wordpress_staging_write_allowed(connection.site_url):
            raise HTTPException(status_code=403, detail="WordPress writes are blocked because this host is not in RANKBRIDGE_WORDPRESS_STAGING_HOSTS.")
        if draft is None:
            raise HTTPException(status_code=404, detail="WordPress draft not found.")
        if draft["decision"] != "approved":
            raise HTTPException(status_code=409, detail="Approve the draft before applying it.")
        if draft["site_url"] != connection.site_url:
            raise HTTPException(status_code=409, detail="Draft site does not match the active WordPress connection.")
        if execution is not None:
            raise HTTPException(status_code=409, detail="This draft already has an execution record; create a new draft for another attempt.")
        from .wordpress import (
            acquire_wordpress_post_lock, release_wordpress_post_lock,
            mark_wordpress_post_lock_needs_reconciliation,
        )
        lock_token = str(uuid.uuid4())
        lock_now = _now()
        lock_expiry = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        with _connect(db_path) as db:
            lock_result = acquire_wordpress_post_lock(
                db, organization_id=principal.organization_id,
                site_url=connection.site_url, post_id=draft["post_id"],
                lock_token=lock_token, now=lock_now,
                lease_expires_at=lock_expiry,
            )
        if lock_result != "acquired":
            detail = (
                "This WordPress post needs manual reconciliation before another RankBridge write."
                if lock_result == "needs_reconciliation"
                else "Another RankBridge write is already in progress for this WordPress post."
            )
            raise HTTPException(status_code=409, detail=detail)
        try:
            _verify_wordpress_write_capabilities(connection)
            post, current_title, current_excerpt = _read_wordpress_post_for_write(
                connection, draft["post_id"],
            )
            if post.get("author") != connection.wp_user_id:
                raise HTTPException(status_code=403, detail="Restricted write mode can edit only posts owned by the connected WordPress user.")
            if post.get("status") != "publish" or post.get("link") != draft["post_link"]:
                raise HTTPException(status_code=409, detail="WordPress post status or URL changed since the draft was created.")
            if current_title != draft["current_title"] or current_excerpt != draft["current_excerpt"]:
                raise HTTPException(status_code=409, detail="WordPress content changed since this draft was created. Generate a fresh draft.")
        except HTTPException:
            raise
        except Exception as exc:
            import httpx
            if isinstance(exc, httpx.HTTPError):
                raise HTTPException(status_code=502, detail="Could not verify the current WordPress post before applying the draft.") from exc
            raise HTTPException(status_code=502, detail="Could not verify the current WordPress post.") from exc

        applied_at = _now()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO wordpress_draft_executions
                   (draft_id, organization_id, post_id, before_title, before_excerpt,
                    after_title, after_excerpt, status, applied_at, rolled_back_at, actor_user_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 'applying', ?, NULL, ?)""",
                (draft_id, principal.organization_id, draft["post_id"], current_title,
                 current_excerpt, draft["proposed_title"], draft["proposed_excerpt"],
                 applied_at, principal.actor_user_id),
            )
        try:
            _update_wordpress_post(
                connection, draft["post_id"], draft["proposed_title"], draft["proposed_excerpt"],
            )
            _, verified_title, verified_excerpt = _read_wordpress_post_for_write(
                connection, draft["post_id"],
            )
            if verified_title != draft["proposed_title"] or verified_excerpt != draft["proposed_excerpt"]:
                raise RuntimeError("WordPress did not return the requested title/excerpt after update.")
            with _connect(db_path) as db:
                db.execute(
                    "UPDATE wordpress_draft_executions SET status = 'applied' WHERE draft_id = ?",
                    (draft_id,),
                )
                record_tenant_event(
                    db, principal, action="integration.wordpress.content_draft.applied",
                    resource_type="wordpress_draft", resource_id=draft_id,
                    metadata={"post_id": draft["post_id"]},
                )
        except Exception as exc:
            with _connect(db_path) as db:
                db.execute(
                    "UPDATE wordpress_draft_executions SET status = 'needs_reconciliation' WHERE draft_id = ?",
                    (draft_id,),
                )
            raise HTTPException(
                status_code=502,
                detail="WordPress update could not be verified. Inspect the post before retrying; RankBridge has blocked automatic retries.",
            ) from exc
        return {
            "draft_id": draft_id, "post_id": draft["post_id"],
            "status": "applied", "execution_status": "applied",
            "before": {"title": current_title, "excerpt": current_excerpt},
            "after": {"title": draft["proposed_title"], "excerpt": draft["proposed_excerpt"]},
            "applied_at": applied_at,
            "note": "Only the WordPress title and excerpt were updated. A rollback is available if the post has not changed since.",
        }

    @app.post("/v1/integrations/wordpress/drafts/{draft_id}/rollback", dependencies=auth)
    def rollback_wordpress_draft(
        draft_id: str,
        payload: WordPressExecutionConfirmation,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        if not payload.confirm:
            raise HTTPException(status_code=400, detail="Explicit confirmation is required before rolling back WordPress.")
        encryption_key = wordpress_encryption_key()
        from .wordpress import get_wordpress_connection
        with _connect(db_path) as db:
            connection = get_wordpress_connection(
                db, organization_id=principal.organization_id,
                encryption_key=encryption_key,
            )
            execution = db.execute(
                """SELECT e.*, d.site_url, d.post_link
                   FROM wordpress_draft_executions e
                   JOIN wordpress_drafts d ON d.id = e.draft_id
                   WHERE e.draft_id = ? AND e.organization_id = ? AND d.organization_id = ?""",
                (draft_id, principal.organization_id, principal.organization_id),
            ).fetchone()
        if connection is None:
            raise HTTPException(status_code=404, detail="WordPress is not connected.")
"""Self-hosted HTTP API with organization-scoped API-key authorization.

The configured operator key remains a local superuser for backward compatibility.
Tenant keys are scoped to one organization and are enforced on every project/audit
resource route. Optional self-hosted OIDC browser login is available when explicitly configured; public SaaS deployment is not included.
"""
import hmac
import json
import math
import os
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator, model_validator

from .audit import audit_site
from .browser_auth import initialize_browser_auth_schema
from .crawler import validate_public_url
from .models import AuditReport
from .tenancy import authenticate_tenant_api_key, create_organization, initialize_tenant_schema
from .visibility import build_visibility_report
from .google_search_console import initialize_gsc_schema
from .fixes import build_fix_plan
from .wordpress import initialize_wordpress_schema


ALL_SCOPES = frozenset({"projects:read", "projects:write", "audits:read", "audits:write"})


@dataclass(frozen=True)
class RequestPrincipal:
    organization_id: str | None
    scopes: frozenset[str]
    operator: bool = False
    key_id: str | None = None
    actor_user_id: str | None = None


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


class VisibilityImport(BaseModel):
    csv_text: str = Field(min_length=1, max_length=1_000_000)
    source_name: str = Field(default="Search Console export.csv", min_length=1, max_length=120)

    @field_validator("source_name")
    @classmethod
    def normalize_source_name(cls, value: str) -> str:
        name = value.strip()
        if not name or "/" in name or "\\" in name:
            raise ValueError("source_name must be a plain filename.")
        return name


class GSCAnalyticsSync(BaseModel):
    site_url: str = Field(min_length=1, max_length=2048)
    start_date: date
    end_date: date
    dimension: str = Field(default="query", pattern="^(query|page)$")
    row_limit: int = Field(default=1000, ge=1, le=25000)

    @field_validator("site_url")
    @classmethod
    def normalize_site_url(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Search Console property is required.")
        return normalized

    @model_validator(mode="after")
    def validate_date_range(self):
        if self.end_date < self.start_date:
            raise ValueError("end_date must be on or after start_date.")
        if (self.end_date - self.start_date).days > 400:
            raise ValueError("Date range cannot exceed 400 days.")
        if self.end_date > datetime.now(timezone.utc).date():
            raise ValueError("end_date cannot be in the future.")
        return self


class GSCAnalyticsCompare(GSCAnalyticsSync):
    @model_validator(mode="after")
    def validate_comparison_period(self):
        if (self.end_date - self.start_date).days > 200:
            raise ValueError("Comparison periods are limited to 200 days each.")
        return self


class GSCScheduleCreate(BaseModel):
    site_url: str = Field(min_length=1, max_length=2048)
    dimension: Literal["query", "page"] = "query"
    row_limit: int = Field(default=1000, ge=1, le=25000)
    lookback_days: int = Field(default=28, ge=7, le=90)
    frequency_hours: int = Field(default=24, ge=6, le=168)

    @field_validator("site_url")
    @classmethod
    def normalize_site_url(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Search Console property is required.")
        return normalized


class BingSyncRequest(BaseModel):
    site_url: str = Field(min_length=1, max_length=2048)
    start_date: date | None = None
    end_date: date | None = None

    @field_validator("site_url")
    @classmethod
    def normalize_site_url(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Bing Webmaster site URL is required.")
        return normalized

    @model_validator(mode="after")
    def validate_date_range(self):
        if (self.start_date is None) != (self.end_date is None):
            raise ValueError("Provide both start_date and end_date, or omit both for the default period.")
        if self.start_date is not None and self.end_date is not None:
            if self.end_date < self.start_date:
                raise ValueError("end_date must be on or after start_date.")
            if (self.end_date - self.start_date).days > 400:
                raise ValueError("Date range cannot exceed 400 days.")
            if self.end_date > datetime.now(timezone.utc).date():
                raise ValueError("end_date cannot be in the future.")
        return self


class BingScheduleCreate(BaseModel):
    site_url: str = Field(min_length=1, max_length=2048)
    lookback_days: int = Field(default=28, ge=7, le=90)
    frequency_hours: int = Field(default=24, ge=6, le=168)

    @field_validator("site_url")
    @classmethod
    def normalize_site_url(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Bing Webmaster site URL is required.")
        return normalized


class WordPressDraftRequest(BaseModel):
    post_id: int = Field(ge=1)
    audit_id: str = Field(min_length=1, max_length=128)


class WordPressExecutionConfirmation(BaseModel):
    confirm: bool = False

class DomainVerificationCreate(BaseModel):
    method: Literal["https_file", "dns_txt"] = "https_file"


class WordPressLockResolution(BaseModel):
    confirm_manual_review: bool = False
    comment: str = Field(min_length=5, max_length=500)

    @field_validator("comment")
    @classmethod
    def normalize_comment(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("A manual review comment is required.")
        return normalized



class WordPressDraftDecision(BaseModel):
    decision: Literal["approved", "rejected", "pending"]
    comment: str = Field(default="", max_length=500)

    @field_validator("comment")
    @classmethod
    def normalize_comment(cls, value: str) -> str:
        return value.strip()


class WordPressConnect(BaseModel):
    site_url: str = Field(min_length=10, max_length=2048)
    username: str = Field(min_length=1, max_length=120)
    application_password: str = Field(min_length=20, max_length=256)
    allow_writes: bool = False

    @field_validator("site_url")
    @classmethod
    def normalize_site_url(cls, value: str) -> str:
        from .wordpress import normalize_wordpress_site_url
        return normalize_wordpress_site_url(value)

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        username = value.strip()
        if not username:
            raise ValueError("WordPress username is required.")
        return username

    @field_validator("application_password")
    @classmethod
    def normalize_application_password(cls, value: str) -> str:
        password = "".join(value.split())
        if len(password) < 20:
            raise ValueError("WordPress Application Password appears too short.")
        return password


class FixDecisionUpdate(BaseModel):
    proposal_id: str = Field(min_length=24, max_length=24, pattern="^[a-f0-9]{24}$")
    decision: Literal["approved", "rejected", "pending"]
    comment: str = Field(default="", max_length=500)

    @field_validator("comment")
    @classmethod
    def normalize_comment(cls, value: str) -> str:
        return value.strip()


class AuditRead(BaseModel):
    id: str
    project_id: str
    status: str
    created_at: str
    finished_at: str | None = None
    report: dict | None = None
    error: str | None = None


def _audit_public_state(status: str, error: str | None) -> tuple[str, str | None]:
    if status == "failed" and error == "Cancelled by user.":
        return "cancelled", None
    if status == "running" and error == "Cancellation requested.":
        return "cancelling", None
    return status, error


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()



def create_app(*, api_key: str | None = None, database_path: str | None = None) -> FastAPI:
    from .egress import validate_application_egress_configuration
    validate_application_egress_configuration()
    resolve_application_backend()
    operator_key_setting = os.getenv("RANKBRIDGE_OPERATOR_KEY_ENABLED", "true").strip().lower()
    if operator_key_setting in {"1", "true", "yes", "on"}:
        operator_key_enabled = True
    elif operator_key_setting in {"0", "false", "no", "off"}:
        operator_key_enabled = False
    else:
        raise RuntimeError("RANKBRIDGE_OPERATOR_KEY_ENABLED must be a boolean value.")
    configured_key = (
        api_key if api_key is not None else os.getenv("RANKBRIDGE_API_KEY")
    ) if operator_key_enabled else None
    if configured_key is not None and len(configured_key) < 24:
        raise RuntimeError("RANKBRIDGE_API_KEY must contain at least 24 characters.")
    db_path = database_path or os.getenv("RANKBRIDGE_DATABASE_PATH", "rankbridge.sqlite3")
    _initialize_database(db_path)

    rate_limit_backend = os.getenv("RANKBRIDGE_RATE_LIMIT_BACKEND", "sqlite").strip().lower()
    if rate_limit_backend not in {"sqlite", "redis"}:
        raise RuntimeError("RANKBRIDGE_RATE_LIMIT_BACKEND must be either sqlite or redis.")
    redis_client = None
    redis_limiter = None
    if rate_limit_backend == "redis":
        redis_url = os.getenv("RANKBRIDGE_REDIS_URL", "").strip()
        if not redis_url:
            raise RuntimeError("RANKBRIDGE_REDIS_URL is required when Redis rate limiting is enabled.")
        try:
            import redis
            from .redis_rate_limits import RedisRateLimiter
        except ImportError as exc:
            raise RuntimeError("Install RankBridge with the cloud extra to use Redis rate limiting.") from exc
        redis_client = redis.Redis.from_url(
            redis_url, socket_connect_timeout=3, socket_timeout=3,
            health_check_interval=30, decode_responses=False,
        )
        redis_limiter = RedisRateLimiter(redis_client)

    app = FastAPI(
        title="RankBridge AI API",
        version="0.2.0",
        description="Self-hosted SEO audits with organization-scoped API-key access.",
    )

    @app.middleware("http")
    async def add_browser_security_headers(request: Request, call_next):
        """Apply safe baseline headers to API, dashboard, and error responses."""
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        return response

    app.state.database_path = db_path
    static_dir = Path(__file__).parent / "static"
    app.mount("/dashboard/assets", StaticFiles(directory=static_dir), name="dashboard-assets")

    @app.get("/dashboard", include_in_schema=False)
    def dashboard():
        return FileResponse(static_dir / "dashboard.html")

    @app.on_event("startup")
    def require_operator_key_on_startup():
        if operator_key_enabled and (not configured_key or len(configured_key) < 24):
            raise RuntimeError("Set RANKBRIDGE_API_KEY to a random secret of at least 24 characters, or disable operator-key authentication explicitly.")
        if redis_client is not None:
            try:
                redis_client.ping()
            except Exception as exc:
                raise RuntimeError("Redis rate-limit backend is unavailable; refusing to start.") from exc

    def _rate_limit_value(name: str, default: int) -> int:
        try:
            value = int(os.getenv(name, str(default)))
        except ValueError as exc:
            raise RuntimeError(f"{name} must be a positive integer.") from exc
        if value < 1:
            raise RuntimeError(f"{name} must be a positive integer.")
        return value

    def _apply_oidc_rate_limit(request: Request, *, bucket: str, setting: str, default: int) -> None:
        """Limit anonymous OIDC traffic by client IP without persisting raw addresses."""
        client_host = request.client.host if request.client else "unknown"
        try:
            client_host = str(ipaddress.ip_address(client_host))
        except ValueError:
            client_host = client_host[:255] or "unknown"
        subject_id = hashlib.sha256(client_host.encode("utf-8")).hexdigest()
        limit = _rate_limit_value(setting, default)
        try:
            if redis_limiter is not None:
                redis_limiter.consume(
                    subject_type="ip", subject_id=subject_id, bucket=bucket,
                    limit=limit, window_seconds=60,
                )
            else:
                with _connect(db_path) as db:
                    consume_rate_limit(
                        db, subject_type="ip", subject_id=subject_id,
                        bucket=bucket, limit=limit, window_seconds=60,
                    )
        except RateLimitExceeded as exc:
            raise HTTPException(
                status_code=429,
                detail="Too many authentication requests. Retry after the indicated delay.",
                headers={"Retry-After": str(exc.retry_after)},
            ) from exc

    def _apply_scoped_rate_limit(*, subject_type: str, subject_id: str, bucket: str, setting: str, default: int, window_seconds: int) -> None:
        limit = _rate_limit_value(setting, default)
        try:
            if redis_limiter is not None:
                redis_limiter.consume(
                    subject_type=subject_type, subject_id=subject_id, bucket=bucket,
                    limit=limit, window_seconds=window_seconds,
                )
            else:
                with _connect(db_path) as db:
                    consume_rate_limit(
                        db, subject_type=subject_type, subject_id=subject_id,
                        bucket=bucket, limit=limit, window_seconds=window_seconds,
                    )
        except RateLimitExceeded as exc:
            raise HTTPException(
                status_code=429,
                detail="Operation rate limit exceeded. Retry after the indicated delay.",
                headers={"Retry-After": str(exc.retry_after)},
            ) from exc

    def _apply_request_rate_limits(
        principal: RequestPrincipal, request: Request, response: Response
    ) -> None:
        subject_type = "operator" if principal.operator else "organization"
        subject_id = "operator" if principal.operator else (
            principal.organization_id or principal.actor_user_id
        )
        if not subject_id:
            raise HTTPException(status_code=401, detail="Authenticated identity is missing.")

        if principal.operator:
            per_minute = _rate_limit_value("RANKBRIDGE_OPERATOR_API_RATE_LIMIT_PER_MINUTE", 600)
            audit_hourly = _rate_limit_value("RANKBRIDGE_OPERATOR_AUDIT_SUBMISSIONS_PER_HOUR", 120)
        else:
            per_minute = _rate_limit_value("RANKBRIDGE_API_RATE_LIMIT_PER_MINUTE", 120)
            audit_hourly = _rate_limit_value("RANKBRIDGE_AUDIT_SUBMISSIONS_PER_HOUR", 30)

        def rate_limited(exc: RateLimitExceeded) -> HTTPException:
            return HTTPException(
                status_code=429,
                detail="API request rate limit exceeded. Retry after the indicated delay.",
                headers={
                    "Retry-After": str(exc.retry_after),
                    "X-RateLimit-Limit": str(exc.limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(exc.reset_at),
                },
            )

        def consume(bucket: str, limit: int, window_seconds: int):
            if redis_limiter is not None:
                return redis_limiter.consume(
                    subject_type=subject_type,
                    subject_id=subject_id,
                    bucket=bucket,
                    limit=limit,
                    window_seconds=window_seconds,
                )
            with _connect(db_path) as db:
                return consume_rate_limit(
                    db,
                    subject_type=subject_type,
                    subject_id=subject_id,
                    bucket=bucket,
                    limit=limit,
                    window_seconds=window_seconds,
                )

        try:
            state = consume("api/minute", per_minute, 60)
        except RateLimitExceeded as exc:
            raise rate_limited(exc) from exc

        response.headers["X-RateLimit-Limit"] = str(state.limit)
        response.headers["X-RateLimit-Remaining"] = str(state.remaining)
        response.headers["X-RateLimit-Reset"] = str(state.reset_at)

        invitation_path = request.url.path.rstrip("/")
        if request.method == "POST" and (
            invitation_path == "/v1/team/invitations"
            or invitation_path.endswith("/resend")
            and invitation_path.startswith("/v1/team/invitations/")
        ):
            invitation_hourly = _rate_limit_value(
                "RANKBRIDGE_TEAM_INVITATIONS_PER_HOUR", 10
            )
            try:
                invitation_state = consume(
                    "team-invitations/hour", invitation_hourly, 3600
                )
            except RateLimitExceeded as exc:
                raise rate_limited(exc) from exc
            response.headers["X-Team-Invitation-RateLimit-Limit"] = str(invitation_state.limit)
            response.headers["X-Team-Invitation-RateLimit-Remaining"] = str(invitation_state.remaining)
            response.headers["X-Team-Invitation-RateLimit-Reset"] = str(invitation_state.reset_at)

        if request.method == "POST" and request.url.path.rstrip("/").endswith("/audits"):
            try:
                audit_state = consume("audits/hour", audit_hourly, 3600)
            except RateLimitExceeded as exc:
                raise rate_limited(exc) from exc
            response.headers["X-Audit-RateLimit-Limit"] = str(audit_state.limit)
            response.headers["X-Audit-RateLimit-Remaining"] = str(audit_state.remaining)
            response.headers["X-Audit-RateLimit-Reset"] = str(audit_state.reset_at)

    def authenticate(
        request: Request,
        response: Response,
        authorization: str | None = Header(default=None),
        cookie_header: str | None = Header(default=None, alias="Cookie"),
        csrf_header: str | None = Header(default=None, alias="X-CSRF-Token"),
    ) -> RequestPrincipal:
        # Prefer an explicit API key when supplied; otherwise accept an authenticated
        # browser session. Unsafe browser requests must prove possession of the CSRF token.
        if authorization and authorization.startswith("Bearer "):
            supplied = authorization[7:]
            if configured_key and hmac.compare_digest(supplied, configured_key):
                principal = RequestPrincipal(organization_id=None, scopes=ALL_SCOPES, operator=True)
                _apply_request_rate_limits(principal, request, response)
                return principal
            with _connect(db_path) as db:
                tenant_key = authenticate_tenant_api_key(db, supplied)
            if tenant_key is not None:
                principal = RequestPrincipal(
                    organization_id=tenant_key.organization_id,
                    scopes=tenant_key.scopes,
                    key_id=tenant_key.key_id,
                )
                _apply_request_rate_limits(principal, request, response)
                return principal
        from http.cookies import SimpleCookie
        from .browser_auth import authenticate_browser_session, verify_session_csrf
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header or "")
            token = cookie["rb_session"].value
        except Exception:
            _apply_oidc_rate_limit(
                request, bucket="api/auth-failure/minute",
                setting="RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", default=30,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing API credentials.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        with _connect(db_path) as db:
            session = authenticate_browser_session(db, token=token)
            if session is None:
                _apply_oidc_rate_limit(
                    request, bucket="api/auth-failure/minute",
                    setting="RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", default=30,
                )
                raise HTTPException(status_code=401, detail="Browser session is invalid or expired.")
            if request.method not in {"GET", "HEAD", "OPTIONS"}:
                try:
                    csrf_cookie = cookie["rb_csrf"].value
                except KeyError:
                    raise HTTPException(status_code=403, detail="CSRF cookie is missing.")
                if (not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header)
                        or not verify_session_csrf(
                            db, session_id=session.session_id, csrf_token=csrf_header,
                        )):
                    raise HTTPException(status_code=403, detail="CSRF token is invalid.")
        principal = RequestPrincipal(
            organization_id=session.organization_id,
            scopes=ALL_SCOPES,
            actor_user_id=session.user_id,
        )
        _apply_request_rate_limits(principal, request, response)
        return principal

    def require_scope(principal: RequestPrincipal, scope: str) -> None:
        if scope not in principal.scopes:
            raise HTTPException(status_code=403, detail="API key does not grant this permission.")

    def project_filter(principal: RequestPrincipal) -> tuple[str, tuple]:
        if principal.operator:
            return "", ()
        return " AND organization_id = ?", (principal.organization_id,)

    def record_tenant_event(
        db: sqlite3.Connection,
        principal: RequestPrincipal,
        *,
        action: str,
        resource_type: str,
        resource_id: str,
        metadata: dict | None = None,
    ) -> None:
        """Record tenant activity without storing credentials or sensitive payloads."""
        if principal.operator or principal.organization_id is None:
            return
        db.execute(
            """INSERT INTO tenant_audit_events
               (id, organization_id, actor_user_id, actor_key_id, action, resource_type,
                resource_id, metadata_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                str(uuid.uuid4()), principal.organization_id, principal.actor_user_id,
                principal.key_id, action, resource_type, resource_id,
                json.dumps(metadata or {}, separators=(",", ":")), _now(),
            ),
        )

    auth = [Depends(authenticate)]

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "rankbridge-ai"}

    @app.post("/v1/projects", response_model=ProjectRead, status_code=201, dependencies=auth)
    def create_project(payload: ProjectCreate, principal: RequestPrincipal = Depends(authenticate)):
        require_scope(principal, "projects:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="projects/create/hour",
            setting="RANKBRIDGE_PROJECT_CREATES_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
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
                "INSERT INTO projects (id, name, base_url, created_at, organization_id) VALUES (?, ?, ?, ?, ?)",
                (project.id, project.name, project.base_url, project.created_at, principal.organization_id),
            )
            record_tenant_event(
                db, principal, action="project.created", resource_type="project",
                resource_id=project.id, metadata={"name": project.name},
            )
        return project

    @app.get("/v1/projects", response_model=list[ProjectRead], dependencies=auth)
    def list_projects(principal: RequestPrincipal = Depends(authenticate)):
        require_scope(principal, "projects:read")
        clause, params = project_filter(principal)
        with _connect(db_path) as db:
            rows = db.execute(
                "SELECT id, name, base_url, created_at FROM projects WHERE 1=1" + clause
                + " ORDER BY created_at DESC", params,
            ).fetchall()
        return [ProjectRead(**dict(row)) for row in rows]

    @app.get("/v1/projects/{project_id}", response_model=ProjectRead, dependencies=auth)
    def get_project(project_id: str, principal: RequestPrincipal = Depends(authenticate)):
        require_scope(principal, "projects:read")
        clause, params = project_filter(principal)
        with _connect(db_path) as db:
            row = db.execute(
                "SELECT id, name, base_url, created_at FROM projects WHERE id = ?" + clause,
                (project_id, *params),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Project not found.")
        return ProjectRead(**dict(row))

    @app.post("/v1/projects/{project_id}/domain-verifications", status_code=201, dependencies=auth)
    def create_domain_verification(
        project_id: str, payload: DomainVerificationCreate = DomainVerificationCreate(),
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Create a one-time HTTPS file or DNS TXT challenge for the project's hostname."""
        require_scope(principal, "projects:write")
        clause, params = project_filter(principal)
        with _connect(db_path) as db:
            project = db.execute(
                "SELECT id, base_url, organization_id FROM projects WHERE id = ?" + clause,
                (project_id, *params),
            ).fetchone()
            if project is None:
                raise HTTPException(status_code=404, detail="Project not found.")
            parsed = urlsplit(project["base_url"])
            if not parsed.hostname:
                raise HTTPException(status_code=422, detail="Project URL must include a hostname.")
            hostname = parsed.hostname.rstrip(".").lower()
            if payload.method == "https_file" and parsed.scheme != "https":
                raise HTTPException(
                    status_code=422,
                    detail="HTTPS file verification requires the project URL to use HTTPS.",
                )
            if payload.method == "dns_txt":
                try:
                    ipaddress.ip_address(hostname)
                except ValueError:
                    pass
                else:
                    raise HTTPException(status_code=422, detail="DNS TXT verification requires a domain hostname, not an IP address.")
            origin = f"{parsed.scheme}://{parsed.netloc}" if payload.method == "https_file" else ""
            _apply_scoped_rate_limit(
                subject_type="project", subject_id=project_id,
                bucket="domain-verification/create-hour",
                setting="RANKBRIDGE_DOMAIN_VERIFICATION_CREATIONS_PER_HOUR",
                default=5, window_seconds=3600,
            )
            verification_id = str(uuid.uuid4())
            token = secrets.token_urlsafe(32)
            verification_path = (
                "/.well-known/rankbridge-verification/" + verification_id + ".txt"
                if payload.method == "https_file" else ""
            )
            now = datetime.now(timezone.utc)
            expires_at = (now + timedelta(hours=24)).isoformat()
            db.execute(
                """UPDATE domain_verifications SET status = 'expired'
                   WHERE project_id = ? AND status = 'pending'""",
                (project_id,),
            )
            db.execute(
                """INSERT INTO domain_verifications
                   (id, project_id, organization_id, hostname, origin, verification_path,
                    token_hash, method, status, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)""",
                (
                    verification_id, project_id, project["organization_id"],
                    hostname, origin, verification_path,
                    hashlib.sha256(token.encode("utf-8")).hexdigest(),
                    payload.method, now.isoformat(), expires_at,
                ),
            )
            record_tenant_event(
                db, principal, action="project.domain_verification.created",
                resource_type="project", resource_id=project_id,
                metadata={"hostname": hostname, "method": payload.method},
            )
        response = {
            "id": verification_id,
            "project_id": project_id,
            "hostname": hostname,
            "method": payload.method,
            "status": "pending",
            "verification_token": token,
            "expires_at": expires_at,
        }
        if payload.method == "https_file":
            response.update({
                "file_path": verification_path,
                "instructions": (
                    "Create the exact file at the supplied path on this HTTPS host. "
                    "Its UTF-8 contents must be the verification token with no other text. "
                    "Then call the verify endpoint. The token is shown only once."
                ),
            })
        else:
            response.update({
                "dns_record_name": "_rankbridge-verification." + hostname,
                "dns_record_type": "TXT",
                "dns_record_value": token,
                "instructions": (
                    "Create a DNS TXT record with the supplied name and exact value. "
                    "Wait for DNS propagation, then call the verify endpoint. "
                    "The token is shown only once."
                ),
            })
        return response

    @app.get("/v1/projects/{project_id}/domain-verifications", dependencies=auth)
    def list_domain_verifications(
        project_id: str, principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "projects:read")
        clause, params = project_filter(principal)
        with _connect(db_path) as db:
            project = db.execute(
                "SELECT 1 FROM projects WHERE id = ?" + clause,
                (project_id, *params),
            ).fetchone()
            if project is None:
                raise HTTPException(status_code=404, detail="Project not found.")
            rows = db.execute(
                """SELECT id, hostname, method, status, created_at, expires_at, verified_at
                   FROM domain_verifications WHERE project_id = ?
                   ORDER BY created_at DESC""",
                (project_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    @app.post(
        "/v1/projects/{project_id}/domain-verifications/{verification_id}/verify",
        dependencies=auth,
    )
    def verify_project_domain(
        project_id: str, verification_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Verify the HTTPS challenge file without following redirects."""
        require_scope(principal, "projects:write")
        with _connect(db_path) as db:
            row = db.execute(
                """SELECT v.* FROM domain_verifications v
                   JOIN projects p ON p.id = v.project_id
                   WHERE v.id = ? AND v.project_id = ?""" +
                (" AND p.organization_id = ?" if not principal.operator else ""),
                (verification_id, project_id, *((principal.organization_id,) if not principal.operator else ())),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Domain verification not found.")
        if row["status"] == "verified":
            return {
                "id": verification_id, "project_id": project_id,
                "hostname": row["hostname"], "status": "verified",
                "verified_at": row["verified_at"],
            }
        if row["status"] != "pending":
            raise HTTPException(status_code=410, detail="Domain verification challenge is no longer active.")
        now = datetime.now(timezone.utc)
        if datetime.fromisoformat(row["expires_at"]) <= now:
            with _connect(db_path) as db:
                db.execute(
                    "UPDATE domain_verifications SET status = 'expired' WHERE id = ?",
                    (verification_id,),
                )
            raise HTTPException(status_code=410, detail="Domain verification challenge expired. Create a new challenge.")
        _apply_scoped_rate_limit(
            subject_type="verification", subject_id=verification_id,
            bucket="domain-verification/verify-minute",
            setting="RANKBRIDGE_DOMAIN_VERIFICATION_ATTEMPTS_PER_MINUTE",
            default=10, window_seconds=60,
        )
        if row["method"] == "dns_txt":
            record_name = "_rankbridge-verification." + row["hostname"]
            try:
                import dns.resolver
                answers = dns.resolver.resolve(record_name, "TXT", lifetime=5.0)
                values = [
                    b"".join(answer.strings).decode("utf-8", errors="replace").strip()
                    for answer in answers
                ]
            except dns.resolver.NXDOMAIN:
                values = []
            except dns.resolver.NoAnswer:
                values = []
            except dns.exception.DNSException as exc:
                raise HTTPException(
                    status_code=502,
                    detail="DNS lookup failed while checking the TXT verification record.",
                ) from exc
            matches = any(
                hmac.compare_digest(
                    hashlib.sha256(value.encode("utf-8")).hexdigest(),
                    row["token_hash"],
                )
                for value in values
            )
            if not matches:
                raise HTTPException(
                    status_code=409,
                    detail="DNS TXT challenge was not found. Check the record name/value and allow time for propagation.",
                )
        else:
            verification_url = row["origin"] + row["verification_path"]
            try:
                validate_public_url(verification_url)
                import httpx
                with httpx.stream(
                    "GET", verification_url,
                    headers={"Accept": "text/plain", "User-Agent": "RankBridgeAI/0.2"},
                    timeout=8.0,
                    follow_redirects=False,
                ) as response:
                    content = bytearray()
                    if response.status_code == 200:
                        for chunk in response.iter_bytes():
                            content.extend(chunk)
                            if len(content) > 512:
                                break
                    response_status = response.status_code
            except Exception as exc:
                raise HTTPException(
                    status_code=502,
                    detail="Could not fetch the HTTPS verification file from the project host.",
                ) from exc
            if response_status != 200 or len(content) > 512:
                raise HTTPException(
                    status_code=409,
                    detail="Verification file was not found or exceeded the 512-byte limit.",
                )
            actual_hash = hashlib.sha256(bytes(content).strip()).hexdigest()
            if not hmac.compare_digest(actual_hash, row["token_hash"]):
                raise HTTPException(
                    status_code=409,
                    detail="Verification file contents do not match the challenge token.",
                )
        verified_at = now.isoformat()
        with _connect(db_path) as db:
            db.execute(
                """UPDATE domain_verifications SET status = 'verified', verified_at = ?
                   WHERE id = ? AND status = 'pending'""",
                (verified_at, verification_id),
            )
            record_tenant_event(
                db, principal, action="project.domain_verification.verified",
                resource_type="project", resource_id=project_id,
                metadata={"hostname": row["hostname"], "method": row["method"]},
            )
        return {
            "id": verification_id, "project_id": project_id,
            "hostname": row["hostname"], "status": "verified",
            "verified_at": verified_at,
        }

    @app.get("/v1/projects/{project_id}/audits", response_model=list[AuditRead], dependencies=auth)
    def list_project_audits(
        project_id: str, limit: int = 25, offset: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:read")
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        clause, params = project_filter(principal)
        with _connect(db_path) as db:
            exists = db.execute(
                "SELECT 1 FROM projects WHERE id = ?" + clause, (project_id, *params)
            ).fetchone()
            if exists is None:
                raise HTTPException(status_code=404, detail="Project not found.")
            rows = db.execute(
                "SELECT a.id, a.project_id, a.status, a.created_at, a.finished_at, a.report_json, a.error "
                "FROM audits a JOIN projects p ON p.id = a.project_id "
                "WHERE a.project_id = ?" + (" AND p.organization_id = ?" if not principal.operator else "")
                + " ORDER BY a.created_at DESC LIMIT ? OFFSET ?",
                (project_id, *((principal.organization_id,) if not principal.operator else ()), limit, offset),
            ).fetchall()
        return [
            AuditRead(
                id=row["id"], project_id=row["project_id"],
                status=_audit_public_state(row["status"], row["error"])[0],
                created_at=row["created_at"], finished_at=row["finished_at"],
                report=json.loads(row["report_json"]) if row["report_json"] else None,
                error=_audit_public_state(row["status"], row["error"])[1],
            )
            for row in rows
        ]

    @app.post(
        "/v1/projects/{project_id}/audits",
        response_model=AuditRead, status_code=202, dependencies=auth,
    )
    def create_audit(
        project_id: str, payload: AuditCreate, background: BackgroundTasks,
        request: Request,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:write")
        idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        if idempotency_key and (
            len(idempotency_key) > 128
            or any(ord(char) < 33 or ord(char) > 126 for char in idempotency_key)
        ):
            raise HTTPException(
                status_code=400,
                detail="Idempotency-Key must be 1-128 visible ASCII characters.",
            )
        owner_scope = (
            f"organization:{principal.organization_id}" if principal.organization_id
            else f"user:{principal.actor_user_id}" if principal.actor_user_id
            else "operator"
        )
        from .sqlite_idempotency import fingerprint_audit_request, hash_idempotency_key
        key_hash = hash_idempotency_key(idempotency_key)
        request_fingerprint = fingerprint_audit_request(
            project_id, payload.model_dump(mode="json")
        )
        clause, params = project_filter(principal)
        with _connect(db_path) as db:
            # Serialize quota checks with queue insertion so concurrent requests
            # cannot exceed a workspace or server budget.
            db.execute("BEGIN IMMEDIATE")
            project = db.execute(
                "SELECT id, base_url, organization_id FROM projects WHERE id = ?" + clause,
                (project_id, *params),
            ).fetchone()
            if project is None:
                raise HTTPException(status_code=404, detail="Project not found.")
            if key_hash is not None:
                from .sqlite_idempotency import find_existing_audit
                prior = find_existing_audit(db, owner_scope, key_hash)
                if prior is not None:
                    if prior["request_hash"] != request_fingerprint:
                        raise HTTPException(
                            status_code=409,
                            detail="This Idempotency-Key was already used with a different audit request.",
                        )
                    return AuditRead(
                        id=prior["id"], project_id=prior["project_id"],
                        status=_audit_public_state(prior["status"], prior["error"])[0],
                        created_at=prior["created_at"], finished_at=prior["finished_at"],
                        report=json.loads(prior["report_json"]) if prior["report_json"] else None,
                        error=_audit_public_state(prior["status"], prior["error"])[1],
                    )
            global_active = db.execute(
                "SELECT COUNT(*) FROM audits WHERE status IN ('queued', 'running')"
            ).fetchone()[0]
            global_limit = max(1, int(os.getenv("RANKBRIDGE_GLOBAL_MAX_ACTIVE_AUDITS", "20")))
            if global_active >= global_limit:
                raise HTTPException(
                    status_code=429,
                    detail="The server audit queue is full. Retry after a job finishes.",
                )
            organization_id = project["organization_id"]
            max_active = max(1, int(os.getenv("RANKBRIDGE_TENANT_MAX_ACTIVE_AUDITS", "3")))
            active = db.execute(
                """SELECT COUNT(*) FROM audits a
                   JOIN projects p ON p.id = a.project_id
                   WHERE a.status IN ('queued', 'running')
                     AND p.organization_id IS ?""",
                (organization_id,),
            ).fetchone()[0]
            if active >= max_active:
                raise HTTPException(
                    status_code=429,
                    detail="This workspace has reached its active audit limit. Wait for an audit to finish.",
                )
            monthly_budget = int(os.getenv("RANKBRIDGE_TENANT_MONTHLY_PAGE_BUDGET", "1000"))
            if monthly_budget > 0:
                window_start = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
                requested_pages = db.execute(
                    """SELECT COALESCE(SUM(q.max_pages), 0)
                       FROM audit_queue q
                       JOIN audits a ON a.id = q.audit_id
                       JOIN projects p ON p.id = a.project_id
                       WHERE p.organization_id IS ? AND a.created_at >= ?""",
                    (organization_id, window_start),
                ).fetchone()[0]
                if requested_pages + payload.max_pages > monthly_budget:
                    raise HTTPException(
                        status_code=429,
                        detail="This workspace has reached its rolling 30-day requested crawl-page budget.",
                    )
            audit_id = str(uuid.uuid4())
            created_at = _now()
            db.execute(
                "INSERT INTO audits (id, project_id, status, created_at) VALUES (?, ?, 'queued', ?)",
                (audit_id, project_id, created_at),
            )
            db.execute(
                """INSERT INTO audit_queue
                   (audit_id, max_pages, max_depth, timeout, status, attempt_count,
                    created_at, updated_at)
                   VALUES (?, ?, ?, ?, 'queued', 0, ?, ?)""",
                (audit_id, payload.max_pages, payload.max_depth, payload.timeout,
                 created_at, created_at),
            )
            db.execute(
                """INSERT INTO audit_progress
                   (audit_id, stage, pages_crawled, pages_skipped, pages_discovered, updated_at)
                   VALUES (?, 'queued', 0, 0, NULL, ?)""",
                (audit_id, created_at),
            )
            if key_hash is not None:
                from .sqlite_idempotency import store_audit_idempotency
                store_audit_idempotency(
                    db, owner_scope, key_hash, request_fingerprint, audit_id, created_at
                )
            db.execute(
                """INSERT INTO audit_progress_events
                   (audit_id, stage, pages_crawled, pages_skipped, pages_discovered, created_at)
                   VALUES (?, 'queued', 0, 0, NULL, ?)""",
                (audit_id, created_at),
            )
            record_tenant_event(
                db, principal, action="audit.queued", resource_type="audit",
                resource_id=audit_id, metadata={"project_id": project_id},
            )
        from .worker import process_next_job
        background.add_task(process_next_job, db_path, audit_function=audit_site)
        return AuditRead(id=audit_id, project_id=project_id, status="queued", created_at=created_at)

    @app.post("/v1/visibility/import", status_code=201, dependencies=auth)
    def import_visibility(
        payload: VisibilityImport,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Import an exported Search Console CSV into the caller's workspace."""
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="visibility/import/hour",
            setting="RANKBRIDGE_VISIBILITY_IMPORTS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        try:
            report = build_visibility_report(payload.csv_text)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        report.source = f"CSV import: {payload.source_name}"
        import_id = str(uuid.uuid4())
        created_at = _now()
        serialized = report.model_dump_json()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO visibility_imports
                   (id, organization_id, source_name, report_json, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (import_id, principal.organization_id, payload.source_name, serialized, created_at),
            )
            record_tenant_event(
                db, principal, action="visibility.imported", resource_type="visibility_import",
                resource_id=import_id,
                metadata={"dimension": report.dimension, "rows_imported": report.rows_imported},
            )
        return {
            "id": import_id,
            "organization_id": principal.organization_id,
            "source_name": payload.source_name,
            "created_at": created_at,
            "report": report.model_dump(),
        }

    @app.get("/v1/visibility", dependencies=auth)
    def list_visibility_imports(
        limit: int = 25, offset: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """List saved Search Console imports visible to this organization."""
        require_scope(principal, "audits:read")
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        sql = (
            "SELECT id, organization_id, source_name, report_json, created_at "
            "FROM visibility_imports"
        )
        params: tuple = ()
        if not principal.operator:
            sql += " WHERE organization_id = ?"
            params = (principal.organization_id,)
        sql += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        params += (limit, offset)
        with _connect(db_path) as db:
            rows = db.execute(sql, params).fetchall()
        return [
            {
                "id": row["id"],
                "organization_id": row["organization_id"],
                "source_name": row["source_name"],
                "created_at": row["created_at"],
                "report": json.loads(row["report_json"]),
            }
            for row in rows
        ]

    @app.get("/v1/visibility/{import_id}", dependencies=auth)
    def get_visibility_import(
        import_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Retrieve one saved Search Console import without cross-tenant disclosure."""
        require_scope(principal, "audits:read")
        sql = (
            "SELECT id, organization_id, source_name, report_json, created_at "
            "FROM visibility_imports WHERE id = ?"
        )
        params: tuple = (import_id,)
        if not principal.operator:
            sql += " AND organization_id = ?"
            params += (principal.organization_id,)
        with _connect(db_path) as db:
            row = db.execute(sql, params).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Visibility import not found.")
        return {
            "id": row["id"],
            "organization_id": row["organization_id"],
            "source_name": row["source_name"],
            "created_at": row["created_at"],
            "report": json.loads(row["report_json"]),
        }

    def gsc_settings():
        values = {
            "client_id": os.getenv("RANKBRIDGE_GSC_CLIENT_ID", ""),
            "client_secret": os.getenv("RANKBRIDGE_GSC_CLIENT_SECRET", ""),
            "redirect_uri": os.getenv("RANKBRIDGE_GSC_REDIRECT_URI", ""),
            "encryption_key": os.getenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", ""),
        }
        if not all(values.values()):
            raise HTTPException(
                status_code=503,
                detail="Google Search Console integration is not configured.",
            )
        if not values["redirect_uri"].startswith("https://"):
            raise HTTPException(status_code=503, detail="Google OAuth redirect URI must use HTTPS.")
        try:
            from .google_search_console import _encryption_key
            _encryption_key(values["encryption_key"])
        except ValueError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return values

    def bing_settings():
        values = {
            "client_id": os.getenv("RANKBRIDGE_BING_CLIENT_ID", ""),
            "client_secret": os.getenv("RANKBRIDGE_BING_CLIENT_SECRET", ""),
            "redirect_uri": os.getenv("RANKBRIDGE_BING_REDIRECT_URI", ""),
            "encryption_key": os.getenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", ""),
        }
        if not all(values.values()):
            raise HTTPException(
                status_code=503,
                detail="Bing Webmaster integration is not configured.",
            )
        if not values["redirect_uri"].startswith("https://"):
            raise HTTPException(status_code=503, detail="Bing OAuth redirect URI must use HTTPS.")
        try:
            from .bing_webmaster import _encryption_key
            _encryption_key(values["encryption_key"])
        except ValueError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return values

    def require_browser_principal(principal: RequestPrincipal) -> None:
        if not principal.actor_user_id or not principal.organization_id:
            raise HTTPException(
                status_code=403,
                detail="This integration requires a signed-in browser user.",
            )

    @app.get("/integrations/bing-webmaster/connect", include_in_schema=False)
    def bing_connect(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_workspace_admin(principal)
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-webmaster/oauth-connect/hour",
            setting="RANKBRIDGE_BING_OAUTH_CONNECTS_PER_HOUR",
            default=10,
            window_seconds=3600,
        )
        settings = bing_settings()
        from .bing_webmaster import create_bing_transaction
        with _connect(db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            require_workspace_admin(principal, db)
            transaction = create_bing_transaction(
                db, client_id=settings["client_id"],
                redirect_uri=settings["redirect_uri"],
                organization_id=principal.organization_id,
                user_id=principal.actor_user_id,
            )
        from fastapi.responses import RedirectResponse
        response = RedirectResponse(transaction.authorization_url, status_code=302)
        response.set_cookie(
            "rb_bing_state", transaction.state,
            httponly=True,
            secure=os.getenv("RANKBRIDGE_COOKIE_SECURE", "true").lower() != "false",
            samesite="lax", path="/integrations/bing-webmaster/callback",
            max_age=600,
        )
        return response

    @app.get("/integrations/bing-webmaster/callback", include_in_schema=False)
    def bing_callback(
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        cookie_header: str | None = Header(default=None, alias="Cookie"),
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_workspace_admin(principal)
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-webmaster/oauth-callback/hour",
            setting="RANKBRIDGE_BING_OAUTH_CALLBACKS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        if error or not code or not state:
            raise HTTPException(status_code=400, detail="Bing Webmaster authorization was not completed.")
        from http.cookies import SimpleCookie
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header or "")
            cookie_state = cookie["rb_bing_state"].value
        except Exception:
            raise HTTPException(status_code=400, detail="Bing OAuth state cookie is missing.")
        if not hmac.compare_digest(cookie_state, state):
            raise HTTPException(status_code=400, detail="Bing OAuth state does not match this browser.")
        settings = bing_settings()
        from .bing_webmaster import (
            consume_bing_transaction, exchange_bing_code,
            get_bing_user_sites, save_bing_connection,
        )
        with _connect(db_path) as db:
            consumed = consume_bing_transaction(
                db, state=state, organization_id=principal.organization_id,
                user_id=principal.actor_user_id,
            )
        if not consumed:
            raise HTTPException(status_code=400, detail="Bing OAuth state is invalid, expired, or already used.")
        try:
            token_payload = exchange_bing_code(
                code=code, client_id=settings["client_id"],
                client_secret=settings["client_secret"],
                redirect_uri=settings["redirect_uri"],
            )
            # Validate the bearer token against the read-only site listing before persisting it.
            get_bing_user_sites(token_payload["access_token"])
            with _connect(db_path) as db:
                db.execute("BEGIN IMMEDIATE")
                require_workspace_admin(principal, db)
                save_bing_connection(
                    db, organization_id=principal.organization_id,
                    user_id=principal.actor_user_id,
                    refresh_token=token_payload["refresh_token"],
                    encryption_key=settings["encryption_key"],
                )
                record_tenant_event(
                    db, principal, action="integration.bing_webmaster.connected",
                    resource_type="integration", resource_id="bing_webmaster",
                )
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail="Bing token exchange failed. Check OAuth configuration and try connecting again.",
            ) from exc
        from fastapi.responses import RedirectResponse
        response = RedirectResponse("/dashboard?bing=connected", status_code=303)
        response.delete_cookie("rb_bing_state", path="/integrations/bing-webmaster/callback")
        return response

    @app.get("/integrations/google-search-console/connect", include_in_schema=False)
    def gsc_connect(
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_workspace_admin(principal)
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/oauth-connect/hour",
            setting="RANKBRIDGE_GSC_OAUTH_CONNECTS_PER_HOUR",
            default=10,
            window_seconds=3600,
        )
        settings = gsc_settings()
        from .google_search_console import create_gsc_transaction
        with _connect(db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            require_workspace_admin(principal, db)
            transaction = create_gsc_transaction(
                db, client_id=settings["client_id"],
                redirect_uri=settings["redirect_uri"],
                organization_id=principal.organization_id,
                user_id=principal.actor_user_id,
            )
        from fastapi.responses import RedirectResponse
        response = RedirectResponse(transaction.authorization_url, status_code=302)
        response.set_cookie(
            "rb_gsc_state", transaction.state,
            httponly=True,
            secure=os.getenv("RANKBRIDGE_COOKIE_SECURE", "true").lower() != "false",
            samesite="lax", path="/integrations/google-search-console/callback",
            max_age=600,
        )
        return response

    @app.get("/integrations/google-search-console/callback", include_in_schema=False)
    def gsc_callback(
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        cookie_header: str | None = Header(default=None, alias="Cookie"),
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_workspace_admin(principal)
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/oauth-callback/hour",
            setting="RANKBRIDGE_GSC_OAUTH_CALLBACKS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        if error or not code or not state:
            raise HTTPException(status_code=400, detail="Google Search Console authorization was not completed.")
        from http.cookies import SimpleCookie
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header or "")
            cookie_state = cookie["rb_gsc_state"].value
        except Exception:
            raise HTTPException(status_code=400, detail="Google OAuth state cookie is missing.")
        if not hmac.compare_digest(cookie_state, state):
            raise HTTPException(status_code=400, detail="Google OAuth state does not match this browser.")
        settings = gsc_settings()
        from .google_search_console import consume_gsc_transaction, save_gsc_connection
        with _connect(db_path) as db:
            transaction = consume_gsc_transaction(
                db, state=state, organization_id=principal.organization_id,
                user_id=principal.actor_user_id,
            )
        if transaction is None:
            raise HTTPException(status_code=400, detail="Google OAuth state is invalid, expired, or already used.")
        import httpx
        try:
            token_response = httpx.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": settings["redirect_uri"],
                    "client_id": settings["client_id"],
                    "client_secret": settings["client_secret"],
                    "code_verifier": transaction.code_verifier,
                },
                headers={"Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            token_response.raise_for_status()
            token_payload = token_response.json()
            refresh_token = token_payload.get("refresh_token")
            access_token = token_payload.get("access_token")
            granted_scopes = set(str(token_payload.get("scope", "")).split())
            from .google_search_console import GOOGLE_SCOPE
            if not isinstance(refresh_token, str) or not refresh_token:
                raise ValueError("Google did not issue a refresh token.")
            if not isinstance(access_token, str) or not access_token:
                raise ValueError("Google did not issue an access token.")
            if GOOGLE_SCOPE not in granted_scopes:
                raise ValueError("Google did not grant the requested read-only Search Console scope.")
            with _connect(db_path) as db:
                db.execute("BEGIN IMMEDIATE")
                require_workspace_admin(principal, db)
                save_gsc_connection(
                    db, organization_id=principal.organization_id,
                    user_id=principal.actor_user_id, refresh_token=refresh_token,
                    encryption_key=settings["encryption_key"],
                )
                record_tenant_event(
                    db, principal, action="integration.google_search_console.connected",
                    resource_type="integration", resource_id="google_search_console",
                )
        except Exception:
            raise HTTPException(
                status_code=502,
                detail="Google token exchange failed. Check OAuth configuration and try connecting again.",
            )
        from fastapi.responses import RedirectResponse
        response = RedirectResponse("/dashboard?gsc=connected", status_code=303)
        response.delete_cookie("rb_gsc_state", path="/integrations/google-search-console/callback")
        return response

    def bing_access_token(principal: RequestPrincipal, settings: dict) -> str:
        from .bing_webmaster import get_bing_refresh_token, refresh_bing_access_token
        with _connect(db_path) as db:
            refresh_token = get_bing_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
        if refresh_token is None:
            raise HTTPException(status_code=404, detail="Bing Webmaster is not connected.")
        try:
            return refresh_bing_access_token(
                refresh_token=refresh_token,
                client_id=settings["client_id"],
                client_secret=settings["client_secret"],
            )
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail="Bing access token refresh failed. Reconnect the integration if the authorization was revoked.",
            ) from exc

    @app.get("/v1/integrations/bing-webmaster/status", dependencies=auth)
    def bing_status(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-webmaster/status-read/hour",
            setting="RANKBRIDGE_BING_STATUS_READS_PER_HOUR",
            default=120,
            window_seconds=3600,
        )
        with _connect(db_path) as db:
            row = db.execute(
                "SELECT 1 FROM bing_connections WHERE organization_id = ?",
                (principal.organization_id,),
            ).fetchone()
        configured = (
            all(os.getenv(name) for name in (
                "RANKBRIDGE_BING_CLIENT_ID", "RANKBRIDGE_BING_CLIENT_SECRET",
                "RANKBRIDGE_BING_REDIRECT_URI", "RANKBRIDGE_TOKEN_ENCRYPTION_KEY",
            ))
            and os.getenv("RANKBRIDGE_BING_REDIRECT_URI", "").startswith("https://")
        )
        return {"connected": row is not None, "configured": configured}

    @app.get("/v1/integrations/bing-webmaster/sites", dependencies=auth)
    def bing_sites(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-webmaster/sites/hour",
            setting="RANKBRIDGE_BING_SITE_READS_PER_HOUR",
            default=60,
            window_seconds=3600,
        )
        settings = bing_settings()
        access_token = bing_access_token(principal, settings)
        try:
            from .bing_webmaster import get_bing_user_sites
            return get_bing_user_sites(access_token)
        except Exception as exc:
            raise HTTPException(status_code=502, detail="Could not load Bing Webmaster sites.") from exc

    @app.post("/v1/integrations/bing-webmaster/sync", status_code=201, dependencies=auth)
    def sync_bing_traffic(
        payload: BingSyncRequest,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-webmaster/sync-hour",
            setting="RANKBRIDGE_BING_SYNCS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        settings = bing_settings()
        access_token = bing_access_token(principal, settings)
        from .bing_webmaster import (
            build_bing_traffic_report, get_bing_rank_traffic_stats,
            get_bing_user_sites,
        )
        try:
            sites = get_bing_user_sites(access_token)
            if not any(site["site_url"] == payload.site_url for site in sites):
                raise HTTPException(
                    status_code=403,
                    detail="The connected Bing account does not have this site in its Webmaster properties.",
                )
            today = datetime.now(timezone.utc).date()
            end_date = payload.end_date or (today - timedelta(days=3))
            start_date = payload.start_date or (end_date - timedelta(days=27))
            stats = get_bing_rank_traffic_stats(access_token, payload.site_url)
            report = build_bing_traffic_report(
                site_url=payload.site_url,
                start_date=start_date.isoformat(),
                end_date=end_date.isoformat(),
                stats=stats,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=502, detail="Bing Webmaster traffic data could not be retrieved.") from exc
        sync_id = str(uuid.uuid4())
        created_at = _now()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO bing_syncs
                   (id, organization_id, site_url, start_date, end_date, report_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    sync_id, principal.organization_id, payload.site_url,
                    start_date.isoformat(), end_date.isoformat(),
                    json.dumps(report, separators=(",", ":")), created_at,
                ),
            )
            record_tenant_event(
                db, principal, action="integration.bing_webmaster.synced",
                resource_type="bing_sync", resource_id=sync_id,
                metadata={"site_url": payload.site_url, "rows_returned": report["rows_returned"]},
            )
        return {"id": sync_id, **report}

    @app.get("/v1/integrations/bing-webmaster/history", dependencies=auth)
    def bing_sync_history(
        limit: int = 20, offset: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-webmaster/sync-history/hour",
            setting="RANKBRIDGE_BING_SYNC_HISTORY_READS_PER_HOUR",
            default=120,
            window_seconds=3600,
        )
        with _connect(db_path) as db:
            rows = db.execute(
                """SELECT id, site_url, start_date, end_date, report_json, created_at
                   FROM bing_syncs WHERE organization_id = ?
                   ORDER BY created_at DESC LIMIT ? OFFSET ?""",
                (principal.organization_id, limit, offset),
            ).fetchall()
        return [
            {
                "id": row["id"], "site_url": row["site_url"],
                "start_date": row["start_date"], "end_date": row["end_date"],
                "report": json.loads(row["report_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    @app.get("/v1/integrations/bing-webmaster/schedules", dependencies=auth)
    def list_bing_schedules(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-webmaster/schedules-read/hour",
            setting="RANKBRIDGE_BING_SCHEDULE_READS_PER_HOUR",
            default=120,
            window_seconds=3600,
        )
        with _connect(db_path) as db:
            rows = db.execute(
                """SELECT id, site_url, lookback_days, frequency_hours, enabled,
                          next_run_at, last_run_at, last_error, created_at, updated_at
                   FROM bing_sync_schedules WHERE organization_id = ?
                   ORDER BY created_at DESC""",
                (principal.organization_id,),
            ).fetchall()
        return [{**dict(row), "enabled": bool(row["enabled"])} for row in rows]

    @app.post("/v1/integrations/bing-webmaster/schedules", status_code=201, dependencies=auth)
    def create_bing_schedule(
        payload: BingScheduleCreate,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-schedule-mutations/hour",
            setting="RANKBRIDGE_BING_SCHEDULE_MUTATIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        settings = bing_settings()
        from .bing_webmaster import get_bing_refresh_token
        now = _now()
        with _connect(db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            token = get_bing_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
            if token is None:
                raise HTTPException(status_code=404, detail="Bing Webmaster is not connected.")
            existing = db.execute(
                """SELECT id, enabled FROM bing_sync_schedules
                   WHERE organization_id = ? AND site_url = ?""",
                (principal.organization_id, payload.site_url),
            ).fetchone()
            max_schedules = max(1, min(
                50, int(os.getenv("RANKBRIDGE_TENANT_MAX_BING_SCHEDULES", "5"))
            ))
            active_schedules = db.execute(
                "SELECT COUNT(*) FROM bing_sync_schedules WHERE organization_id = ? AND enabled = 1",
                (principal.organization_id,),
            ).fetchone()[0]
            if (existing is None or not existing["enabled"]) and active_schedules >= max_schedules:
                raise HTTPException(
                    status_code=429,
                    detail="This workspace has reached its active Bing refresh schedule limit.",
                )
            schedule_id = existing["id"] if existing else str(uuid.uuid4())
            if existing:
                db.execute(
                    """UPDATE bing_sync_schedules
                       SET lookback_days = ?, frequency_hours = ?, enabled = 1,
                           next_run_at = ?, last_error = NULL,
                           worker_id = NULL, lease_expires_at = NULL, updated_at = ?
                       WHERE id = ? AND organization_id = ?""",
                    (payload.lookback_days, payload.frequency_hours, now, now,
                     schedule_id, principal.organization_id),
                )
            else:
                db.execute(
                    """INSERT INTO bing_sync_schedules
                       (id, organization_id, site_url, lookback_days, frequency_hours,
                        enabled, next_run_at, created_by_user_id, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)""",
                    (schedule_id, principal.organization_id, payload.site_url,
                     payload.lookback_days, payload.frequency_hours, now,
                     principal.actor_user_id, now, now),
                )
            record_tenant_event(
                db, principal, action="integration.bing_webmaster.schedule_created",
                resource_type="bing_schedule", resource_id=schedule_id,
                metadata={"site_url": payload.site_url,
                          "frequency_hours": payload.frequency_hours},
            )
            row = db.execute(
                """SELECT id, site_url, lookback_days, frequency_hours, enabled,
                          next_run_at, last_run_at, last_error, created_at, updated_at
                   FROM bing_sync_schedules WHERE id = ? AND organization_id = ?""",
                (schedule_id, principal.organization_id),
            ).fetchone()
        result = dict(row)
        result["enabled"] = bool(result["enabled"])
        return result

    @app.post("/v1/integrations/bing-webmaster/schedules/{schedule_id}/pause", dependencies=auth)
    def pause_bing_schedule(
        schedule_id: str, principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-schedule-mutations/hour",
            setting="RANKBRIDGE_BING_SCHEDULE_MUTATIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        with _connect(db_path) as db:
            cursor = db.execute(
                """UPDATE bing_sync_schedules SET enabled = 0, updated_at = ?
                   WHERE id = ? AND organization_id = ?""",
                (_now(), schedule_id, principal.organization_id),
            )
            if cursor.rowcount != 1:
                raise HTTPException(status_code=404, detail="Bing refresh schedule not found.")
            record_tenant_event(
                db, principal, action="integration.bing_webmaster.schedule_paused",
                resource_type="bing_schedule", resource_id=schedule_id,
            )
        return {"id": schedule_id, "enabled": False}

    @app.post("/v1/integrations/bing-webmaster/schedules/{schedule_id}/resume", dependencies=auth)
    def resume_bing_schedule(
        schedule_id: str, principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-schedule-mutations/hour",
            setting="RANKBRIDGE_BING_SCHEDULE_MUTATIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        now = _now()
        settings = bing_settings()
        from .bing_webmaster import get_bing_refresh_token
        with _connect(db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            token = get_bing_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
            if token is None:
                raise HTTPException(status_code=404, detail="Bing Webmaster is not connected.")
            active = db.execute(
                "SELECT COUNT(*) FROM bing_sync_schedules WHERE organization_id = ? AND enabled = 1",
                (principal.organization_id,),
            ).fetchone()[0]
            current = db.execute(
                "SELECT enabled FROM bing_sync_schedules WHERE id = ? AND organization_id = ?",
                (schedule_id, principal.organization_id),
            ).fetchone()
            if current is None:
                raise HTTPException(status_code=404, detail="Bing refresh schedule not found.")
            max_schedules = max(1, min(
                50, int(os.getenv("RANKBRIDGE_TENANT_MAX_BING_SCHEDULES", "5"))
            ))
            if not current["enabled"] and active >= max_schedules:
                raise HTTPException(
                    status_code=429,
                    detail="This workspace has reached its active Bing refresh schedule limit.",
                )
            cursor = db.execute(
                """UPDATE bing_sync_schedules
                   SET enabled = 1, next_run_at = ?, last_error = NULL, updated_at = ?
                   WHERE id = ? AND organization_id = ?""",
                (now, now, schedule_id, principal.organization_id),
            )
            if cursor.rowcount != 1:
                raise HTTPException(status_code=404, detail="Bing refresh schedule not found.")
            record_tenant_event(
                db, principal, action="integration.bing_webmaster.schedule_resumed",
                resource_type="bing_schedule", resource_id=schedule_id,
            )
        return {"id": schedule_id, "enabled": True, "next_run_at": now}

    @app.delete("/v1/integrations/bing-webmaster/schedules/{schedule_id}", status_code=204, dependencies=auth)
    def delete_bing_schedule(
        schedule_id: str, principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-schedule-mutations/hour",
            setting="RANKBRIDGE_BING_SCHEDULE_MUTATIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        with _connect(db_path) as db:
            cursor = db.execute(
                "DELETE FROM bing_sync_schedules WHERE id = ? AND organization_id = ?",
                (schedule_id, principal.organization_id),
            )
            if cursor.rowcount != 1:
                raise HTTPException(status_code=404, detail="Bing refresh schedule not found.")
            record_tenant_event(
                db, principal, action="integration.bing_webmaster.schedule_deleted",
                resource_type="bing_schedule", resource_id=schedule_id,
            )
        return None

    @app.delete("/v1/integrations/bing-webmaster", dependencies=auth)
    def disconnect_bing_webmaster(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        require_workspace_admin(principal)
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-disconnect/hour",
            setting="RANKBRIDGE_BING_DISCONNECTS_PER_HOUR",
            default=5,
            window_seconds=3600,
        )
        from .bing_webmaster import disconnect_bing
        with _connect(db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            require_workspace_admin(principal, db)
            removed = disconnect_bing(db, organization_id=principal.organization_id)
            db.execute(
                """UPDATE bing_sync_schedules
                   SET enabled = 0, worker_id = NULL, lease_expires_at = NULL,
                       last_error = 'Bing connection disconnected.', updated_at = ?
                   WHERE organization_id = ?""",
                (_now(), principal.organization_id),
            )
            if removed:
                record_tenant_event(
                    db, principal, action="integration.bing_webmaster.disconnected",
                    resource_type="integration", resource_id="bing_webmaster",
                )
        return {
            "disconnected": removed,
            "provider_revocation": "not_supported_by_this_integration",
        }

    @app.get("/v1/integrations/google-search-console/properties", dependencies=auth)
    def gsc_properties(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/properties/hour",
            setting="RANKBRIDGE_GSC_PROPERTY_READS_PER_HOUR",
            default=60,
            window_seconds=3600,
        )
        settings = gsc_settings()
        from .google_search_console import get_gsc_refresh_token
        with _connect(db_path) as db:
            refresh_token = get_gsc_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
        if refresh_token is None:
            raise HTTPException(status_code=404, detail="Google Search Console is not connected.")
        import httpx
        try:
            refreshed = httpx.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": settings["client_id"],
                    "client_secret": settings["client_secret"],
                },
                headers={"Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            refreshed.raise_for_status()
            access_token = refreshed.json().get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise ValueError("Google refresh response did not contain an access token.")
            response = httpx.get(
                "https://searchconsole.googleapis.com/webmasters/v3/sites",
                headers={"Authorization": "Bearer " + access_token, "Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            response.raise_for_status()
            entries = response.json().get("siteEntry", [])
            properties = [
                {
                    "site_url": entry.get("siteUrl"),
                    "permission_level": entry.get("permissionLevel"),
                    "is_owner": entry.get("permissionLevel") == "siteOwner",
                }
                for entry in entries
                if isinstance(entry, dict) and isinstance(entry.get("siteUrl"), str)
            ]
            return {"properties": properties}
        except Exception:
            raise HTTPException(status_code=502, detail="Could not retrieve Search Console properties from Google.")

    @app.post("/v1/integrations/google-search-console/sync", status_code=201, dependencies=auth)
    def gsc_sync(
        payload: GSCAnalyticsSync,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Fetch one bounded Search Analytics snapshot for an owner-verified property."""
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/sync-hour",
            setting="RANKBRIDGE_GSC_SYNCS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        settings = gsc_settings()
        from .google_search_console import (
            GOOGLE_ANALYTICS_ENDPOINT, GOOGLE_SITES_ENDPOINT, get_gsc_refresh_token,
        )
        with _connect(db_path) as db:
            refresh_token = get_gsc_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
        if refresh_token is None:
            raise HTTPException(status_code=404, detail="Google Search Console is not connected.")
        import httpx
        try:
            refreshed = httpx.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": settings["client_id"],
                    "client_secret": settings["client_secret"],
                },
                headers={"Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            refreshed.raise_for_status()
            access_token = refreshed.json().get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise ValueError("Google refresh response did not contain an access token.")
            headers = {"Authorization": "Bearer " + access_token, "Accept": "application/json"}
            sites_response = httpx.get(
                GOOGLE_SITES_ENDPOINT, headers=headers, timeout=10.0, follow_redirects=False,
            )
            sites_response.raise_for_status()
            sites = sites_response.json().get("siteEntry", [])
            property_entry = next(
                (item for item in sites if isinstance(item, dict)
                 and item.get("siteUrl") == payload.site_url),
                None,
            )
            if property_entry is None:
                raise HTTPException(status_code=403, detail="This Google account cannot access the selected property.")
            if property_entry.get("permissionLevel") != "siteOwner":
                raise HTTPException(status_code=403, detail="Search Console sync requires owner-level property access.")
            from urllib.parse import quote
            query_url = GOOGLE_ANALYTICS_ENDPOINT + "/" + quote(payload.site_url, safe="") + "/searchAnalytics/query"
            query_response = httpx.post(
                query_url,
                headers=headers,
                json={
                    "startDate": payload.start_date.isoformat(),
                    "endDate": payload.end_date.isoformat(),
                    "dimensions": ["date", payload.dimension],
                    "rowLimit": payload.row_limit,
                    "dataState": "final",
                },
                timeout=20.0,
                follow_redirects=False,
            )
            query_response.raise_for_status()
            raw_rows = query_response.json().get("rows", [])
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=502, detail="Google Search Analytics request failed.")
        rows = []
        clicks = impressions = weighted_position = 0.0
        for item in raw_rows:
            keys = item.get("keys", []) if isinstance(item, dict) else []
            if len(keys) != 2:
                continue
            try:
                row_clicks = float(item.get("clicks", 0))
                row_impressions = float(item.get("impressions", 0))
                position = float(item.get("position", 0))
                ctr = float(item.get("ctr", 0))
            except (TypeError, ValueError):
                continue
            if not all(math.isfinite(value) and value >= 0 for value in (
                row_clicks, row_impressions, position, ctr,
            )):
                continue
            row = {
                "date": str(keys[0]),
                payload.dimension: str(keys[1]),
                "clicks": row_clicks,
                "impressions": row_impressions,
                "ctr": min(1.0, ctr),
                "position": position,
            }
            rows.append(row)
            clicks += row_clicks
            impressions += row_impressions
            weighted_position += position * row_impressions
        rows.sort(key=lambda item: (item["impressions"], item["clicks"]), reverse=True)
        report = {
            "source": "Google Search Console Search Analytics API",
            "site_url": payload.site_url,
            "start_date": payload.start_date.isoformat(),
            "end_date": payload.end_date.isoformat(),
            "dimension": payload.dimension,
            "rows_returned": len(rows),
            "row_limit": payload.row_limit,
            "possibly_truncated": len(rows) >= payload.row_limit,
            "clicks": clicks,
            "impressions": impressions,
            "ctr": clicks / impressions if impressions else 0.0,
            "average_position": weighted_position / impressions if impressions else 0.0,
            "rows": rows,
        }
        sync_id, created_at = str(uuid.uuid4()), _now()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO gsc_syncs
                   (id, organization_id, site_url, start_date, end_date, dimension, report_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (sync_id, principal.organization_id, payload.site_url,
                 payload.start_date.isoformat(), payload.end_date.isoformat(),
                 payload.dimension, json.dumps(report, separators=(",", ":")), created_at),
            )
            record_tenant_event(
                db, principal, action="integration.google_search_console.synced",
                resource_type="gsc_sync", resource_id=sync_id,
                metadata={"site_url": payload.site_url, "dimension": payload.dimension,
                          "rows_returned": len(rows)},
            )
        return {"id": sync_id, "organization_id": principal.organization_id,
                "created_at": created_at, "report": report}

    @app.post("/v1/integrations/google-search-console/compare", dependencies=auth)
    def compare_gsc_periods(
        payload: GSCAnalyticsCompare,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Compare a selected Search Console period with the immediately preceding equal-length period."""
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/compare-hour",
            setting="RANKBRIDGE_GSC_COMPARISONS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        settings = gsc_settings()
        from .google_search_console import (
            GOOGLE_ANALYTICS_ENDPOINT, GOOGLE_SITES_ENDPOINT, get_gsc_refresh_token,
        )
        with _connect(db_path) as db:
            refresh_token = get_gsc_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
        if refresh_token is None:
            raise HTTPException(status_code=404, detail="Google Search Console is not connected.")
        period_days = (payload.end_date - payload.start_date).days + 1
        previous_end = payload.start_date - timedelta(days=1)
        previous_start = previous_end - timedelta(days=period_days - 1)
        import httpx
        from urllib.parse import quote
        try:
            refreshed = httpx.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": settings["client_id"],
                    "client_secret": settings["client_secret"],
                },
                headers={"Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            refreshed.raise_for_status()
            access_token = refreshed.json().get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise ValueError("Google refresh response did not contain an access token.")
            headers = {"Authorization": "Bearer " + access_token, "Accept": "application/json"}
            sites_response = httpx.get(
                GOOGLE_SITES_ENDPOINT, headers=headers, timeout=10.0, follow_redirects=False,
            )
            sites_response.raise_for_status()
            sites = sites_response.json().get("siteEntry", [])
            property_entry = next(
                (item for item in sites if isinstance(item, dict)
                 and item.get("siteUrl") == payload.site_url),
                None,
            )
            if property_entry is None or property_entry.get("permissionLevel") != "siteOwner":
                raise HTTPException(status_code=403, detail="Period comparison requires owner-level access to this property.")
            query_url = GOOGLE_ANALYTICS_ENDPOINT + "/" + quote(payload.site_url, safe="") + "/searchAnalytics/query"

            def query_period(start: date, end: date):
                response = httpx.post(
                    query_url, headers=headers,
                    json={
                        "startDate": start.isoformat(),
                        "endDate": end.isoformat(),
                        "dimensions": [payload.dimension],
                        "rowLimit": payload.row_limit,
                        "dataState": "final",
                    },
                    timeout=20.0, follow_redirects=False,
                )
                response.raise_for_status()
                return response.json().get("rows", [])

            current_raw = query_period(payload.start_date, payload.end_date)
            previous_raw = query_period(previous_start, previous_end)
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=502, detail="Google Search Analytics comparison request failed.")

        def aggregate_period(raw_rows):
            groups: dict[str, list[float]] = {}
            for item in raw_rows:
                keys = item.get("keys", []) if isinstance(item, dict) else []
                if len(keys) != 1:
                    continue
                try:
                    values = [
                        float(item.get("clicks", 0)),
                        float(item.get("impressions", 0)),
                        float(item.get("position", 0)),
                    ]
                except (TypeError, ValueError):
                    continue
                if not all(math.isfinite(value) and value >= 0 for value in values):
                    continue
                key = str(keys[0])
                bucket = groups.setdefault(key, [0.0, 0.0, 0.0])
                bucket[0] += values[0]
                bucket[1] += values[1]
                bucket[2] += values[2] * values[1]
            rows = []
            for key, (row_clicks, row_impressions, position_sum) in groups.items():
                rows.append({
                    payload.dimension: key,
                    "clicks": row_clicks,
                    "impressions": row_impressions,
                    "ctr": row_clicks / row_impressions if row_impressions else 0.0,
                    "average_position": position_sum / row_impressions if row_impressions else 0.0,
                })
            rows.sort(key=lambda row: (row["impressions"], row["clicks"]), reverse=True)
            total_clicks = sum(row["clicks"] for row in rows)
            total_impressions = sum(row["impressions"] for row in rows)
            weighted_position = sum(row["average_position"] * row["impressions"] for row in rows)
            return {
                "clicks": total_clicks,
                "impressions": total_impressions,
                "ctr": total_clicks / total_impressions if total_impressions else 0.0,
                "average_position": weighted_position / total_impressions if total_impressions else 0.0,
                "rows_returned": len(rows),
                "possibly_truncated": len(raw_rows) >= payload.row_limit,
                "rows": rows,
            }

        current = aggregate_period(current_raw)
        previous = aggregate_period(previous_raw)
        current_by_key = {row[payload.dimension]: row for row in current["rows"]}
        previous_by_key = {row[payload.dimension]: row for row in previous["rows"]}
        changes = []
        for key in set(current_by_key) | set(previous_by_key):
            now_row = current_by_key.get(key, {})
            old_row = previous_by_key.get(key, {})
            now_clicks, old_clicks = now_row.get("clicks", 0.0), old_row.get("clicks", 0.0)
            now_impressions, old_impressions = now_row.get("impressions", 0.0), old_row.get("impressions", 0.0)
            now_ctr, old_ctr = now_row.get("ctr", 0.0), old_row.get("ctr", 0.0)
            now_position, old_position = now_row.get("average_position", 0.0), old_row.get("average_position", 0.0)
            changes.append({
                payload.dimension: key,
                "clicks_delta": now_clicks - old_clicks,
                "clicks_change_percent": ((now_clicks - old_clicks) / old_clicks * 100) if old_clicks else None,
                "impressions_delta": now_impressions - old_impressions,
                "impressions_change_percent": ((now_impressions - old_impressions) / old_impressions * 100) if old_impressions else None,
                "ctr_delta_percentage_points": (now_ctr - old_ctr) * 100,
                "average_position_delta": now_position - old_position,
            })
        changes.sort(key=lambda row: (-abs(row["impressions_delta"]), row[payload.dimension]))
        review_signals = []
        for key in set(current_by_key) | set(previous_by_key):
            now_row = current_by_key.get(key, {})
            old_row = previous_by_key.get(key, {})
            now_clicks = now_row.get("clicks", 0.0)
            old_clicks = old_row.get("clicks", 0.0)
            now_impressions = now_row.get("impressions", 0.0)
            old_impressions = old_row.get("impressions", 0.0)
            now_ctr = now_row.get("ctr", 0.0)
            old_ctr = old_row.get("ctr", 0.0)
            now_position = now_row.get("average_position", 0.0)
            old_position = old_row.get("average_position", 0.0)
            if old_impressions >= 100:
                if now_impressions == 0:
                    review_signals.append({
                        payload.dimension: key, "type": "dimension_disappeared",
                        "severity": "high",
                        "message": "This query/page had at least 100 impressions previously and is absent in the current period.",
                    })
                elif now_impressions <= old_impressions * 0.7:
                    drop = (old_impressions - now_impressions) / old_impressions * 100
                    review_signals.append({
                        payload.dimension: key, "type": "impressions_decline",
                        "severity": "high" if drop >= 50 else "medium",
                        "change_percent": -drop,
                        "message": f"Impressions declined by {drop:.1f}% against the previous period.",
                    })
                if (now_impressions > 0 and old_ctr - now_ctr >= 0.01):
                    review_signals.append({
                        payload.dimension: key, "type": "ctr_decline",
                        "severity": "medium",
                        "change_percentage_points": (now_ctr - old_ctr) * 100,
                        "message": "CTR declined by at least 1 percentage point.",
                    })
                if (now_impressions > 0 and now_position - old_position >= 3):
                    review_signals.append({
                        payload.dimension: key, "type": "average_position_worsened",
                        "severity": "medium",
                        "position_delta": now_position - old_position,
                        "message": "Average position worsened by at least 3 positions.",
                    })
            if old_clicks >= 10 and now_clicks <= old_clicks * 0.7:
                drop = (old_clicks - now_clicks) / old_clicks * 100
                review_signals.append({
                    payload.dimension: key, "type": "clicks_decline",
                    "severity": "high" if drop >= 50 else "medium",
                    "change_percent": -drop,
                    "message": f"Clicks declined by {drop:.1f}% against the previous period.",
                })
            if old_impressions == 0 and now_impressions >= 100:
                review_signals.append({
                    payload.dimension: key, "type": "new_visibility",
                    "severity": "info",
                    "message": "This query/page reached at least 100 impressions in the current period.",
                })
        severity_order = {"high": 0, "medium": 1, "info": 2}
        review_signals.sort(key=lambda signal: (
            severity_order.get(signal["severity"], 3), signal[payload.dimension], signal["type"]
        ))
        comparison = {
            "site_url": payload.site_url,
            "dimension": payload.dimension,
            "current_period": {
                "start_date": payload.start_date.isoformat(),
                "end_date": payload.end_date.isoformat(),
                **current,
            },
            "previous_period": {
                "start_date": previous_start.isoformat(),
                "end_date": previous_end.isoformat(),
                **previous,
            },
            "changes": changes[:50],
            "change_rows_returned": len(changes[:50]),
            "review_signals": review_signals[:100],
            "review_signals_total": len(review_signals),
            "review_signal_note": "These are threshold-based review prompts, not proof of a cause or a ranking prediction. Low-volume dimensions are excluded from decline signals.",
            "change_rows_total": len(changes),
            "position_note": "A negative average_position_delta means the average position improved; lower positions are better.",
        }
        with _connect(db_path) as db:
            record_tenant_event(
                db, principal, action="integration.google_search_console.compared",
                resource_type="gsc_comparison", resource_id=str(uuid.uuid4()),
                metadata={"site_url": payload.site_url, "dimension": payload.dimension,
                          "start_date": payload.start_date.isoformat(),
                          "end_date": payload.end_date.isoformat()},
            )
        return comparison

    @app.get("/v1/integrations/google-search-console/syncs", dependencies=auth)
    def list_gsc_syncs(
        limit: int = 25, offset: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/sync-history/hour",
            setting="RANKBRIDGE_GSC_SYNC_HISTORY_READS_PER_HOUR",
            default=120,
            window_seconds=3600,
        )
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        with _connect(db_path) as db:
            rows = db.execute(
                """SELECT id, organization_id, site_url, start_date, end_date,
                          dimension, report_json, created_at
                   FROM gsc_syncs WHERE organization_id = ?
                   ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?""",
                (principal.organization_id, limit, offset),
            ).fetchall()
        return [
            {"id": row["id"], "organization_id": row["organization_id"],
             "site_url": row["site_url"], "start_date": row["start_date"],
             "end_date": row["end_date"], "dimension": row["dimension"],
             "created_at": row["created_at"], "report": json.loads(row["report_json"])}
            for row in rows
        ]

    @app.get("/v1/integrations/google-search-console/schedules", dependencies=auth)
    def list_gsc_schedules(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/schedules-read/hour",
            setting="RANKBRIDGE_GSC_SCHEDULE_READS_PER_HOUR",
            default=120,
            window_seconds=3600,
        )
        with _connect(db_path) as db:
            rows = db.execute(
                """SELECT id, site_url, dimension, row_limit, lookback_days,
                          frequency_hours, enabled, next_run_at, last_run_at,
                          last_error, created_at, updated_at
                   FROM gsc_sync_schedules WHERE organization_id = ?
                   ORDER BY created_at DESC""",
                (principal.organization_id,),
            ).fetchall()
        return [
            {**dict(row), "enabled": bool(row["enabled"])}
            for row in rows
        ]

    @app.post("/v1/integrations/google-search-console/schedules", status_code=201, dependencies=auth)
    def create_gsc_schedule(
        payload: GSCScheduleCreate,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/schedule-mutations/hour",
            setting="RANKBRIDGE_GSC_SCHEDULE_MUTATIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        settings = gsc_settings()
        from .google_search_console import get_gsc_refresh_token
        now = _now()
        with _connect(db_path) as db:
            token = get_gsc_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
            if token is None:
                raise HTTPException(status_code=404, detail="Google Search Console is not connected.")
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                """SELECT id, enabled FROM gsc_sync_schedules
                   WHERE organization_id = ? AND site_url = ? AND dimension = ?""",
                (principal.organization_id, payload.site_url, payload.dimension),
            ).fetchone()
            max_schedules = max(1, min(
                50, int(os.getenv("RANKBRIDGE_TENANT_MAX_GSC_SCHEDULES", "5"))
            ))
            active_schedules = db.execute(
                "SELECT COUNT(*) FROM gsc_sync_schedules WHERE organization_id = ? AND enabled = 1",
                (principal.organization_id,),
            ).fetchone()[0]
            if (existing is None or not existing["enabled"]) and active_schedules >= max_schedules:
                raise HTTPException(
                    status_code=429,
                    detail="This workspace has reached its active Search Console schedule limit.",
                )
            schedule_id = existing["id"] if existing else str(uuid.uuid4())
            if existing:
                db.execute(
                    """UPDATE gsc_sync_schedules
                       SET row_limit = ?, lookback_days = ?, frequency_hours = ?,
                           enabled = 1, next_run_at = ?, last_error = NULL,
                           worker_id = NULL, lease_expires_at = NULL,
                           updated_at = ? WHERE id = ? AND organization_id = ?""",
                    (payload.row_limit, payload.lookback_days, payload.frequency_hours,
                     now, now, schedule_id, principal.organization_id),
                )
            else:
                db.execute(
                    """INSERT INTO gsc_sync_schedules
                       (id, organization_id, site_url, dimension, row_limit,
                        lookback_days, frequency_hours, enabled, next_run_at,
                        created_by_user_id, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)""",
                    (schedule_id, principal.organization_id, payload.site_url,
                     payload.dimension, payload.row_limit, payload.lookback_days,
                     payload.frequency_hours, now, principal.actor_user_id, now, now),
                )
            record_tenant_event(
                db, principal, action="integration.google_search_console.schedule_created",
                resource_type="gsc_schedule", resource_id=schedule_id,
                metadata={"site_url": payload.site_url, "dimension": payload.dimension,
                          "frequency_hours": payload.frequency_hours},
            )
            row = db.execute(
                """SELECT id, site_url, dimension, row_limit, lookback_days,
                          frequency_hours, enabled, next_run_at, last_run_at,
                          last_error, created_at, updated_at
                   FROM gsc_sync_schedules WHERE id = ? AND organization_id = ?""",
                (schedule_id, principal.organization_id),
            ).fetchone()
        result = dict(row)
        result["enabled"] = bool(result["enabled"])
        return result

    @app.post("/v1/integrations/google-search-console/schedules/{schedule_id}/pause", dependencies=auth)
    def pause_gsc_schedule(
        schedule_id: str, principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/schedule-mutations/hour",
            setting="RANKBRIDGE_GSC_SCHEDULE_MUTATIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        with _connect(db_path) as db:
            cursor = db.execute(
                """UPDATE gsc_sync_schedules SET enabled = 0, updated_at = ?
                   WHERE id = ? AND organization_id = ?""",
                (_now(), schedule_id, principal.organization_id),
            )
            if cursor.rowcount != 1:
                raise HTTPException(status_code=404, detail="Search Console schedule not found.")
            record_tenant_event(
                db, principal, action="integration.google_search_console.schedule_paused",
                resource_type="gsc_schedule", resource_id=schedule_id,
            )
        return {"id": schedule_id, "enabled": False}

    @app.post("/v1/integrations/google-search-console/schedules/{schedule_id}/resume", dependencies=auth)
    def resume_gsc_schedule(
        schedule_id: str, principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/schedule-mutations/hour",
            setting="RANKBRIDGE_GSC_SCHEDULE_MUTATIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        now = _now()
        with _connect(db_path) as db:
            active = db.execute(
                "SELECT COUNT(*) FROM gsc_sync_schedules WHERE organization_id = ? AND enabled = 1",
                (principal.organization_id,),
            ).fetchone()[0]
            current = db.execute(
                "SELECT enabled FROM gsc_sync_schedules WHERE id = ? AND organization_id = ?",
                (schedule_id, principal.organization_id),
            ).fetchone()
            if current is None:
                raise HTTPException(status_code=404, detail="Search Console schedule not found.")
            max_schedules = max(1, min(
                50, int(os.getenv("RANKBRIDGE_TENANT_MAX_GSC_SCHEDULES", "5"))
            ))
            if not current["enabled"] and active >= max_schedules:
                raise HTTPException(
                    status_code=429,
                    detail="This workspace has reached its active Search Console schedule limit.",
                )
            cursor = db.execute(
                """UPDATE gsc_sync_schedules
                   SET enabled = 1, next_run_at = ?, last_error = NULL, updated_at = ?
                   WHERE id = ? AND organization_id = ?""",
                (now, now, schedule_id, principal.organization_id),
            )
            if cursor.rowcount != 1:
                raise HTTPException(status_code=404, detail="Search Console schedule not found.")
            record_tenant_event(
                db, principal, action="integration.google_search_console.schedule_resumed",
                resource_type="gsc_schedule", resource_id=schedule_id,
            )
        return {"id": schedule_id, "enabled": True, "next_run_at": now}

    @app.delete("/v1/integrations/google-search-console/schedules/{schedule_id}", status_code=204, dependencies=auth)
    def delete_gsc_schedule(
        schedule_id: str, principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/schedule-mutations/hour",
            setting="RANKBRIDGE_GSC_SCHEDULE_MUTATIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        with _connect(db_path) as db:
            cursor = db.execute(
                "DELETE FROM gsc_sync_schedules WHERE id = ? AND organization_id = ?",
                (schedule_id, principal.organization_id),
            )
            if cursor.rowcount != 1:
                raise HTTPException(status_code=404, detail="Search Console schedule not found.")
            record_tenant_event(
                db, principal, action="integration.google_search_console.schedule_deleted",
                resource_type="gsc_schedule", resource_id=schedule_id,
            )
        return None

    @app.delete("/v1/integrations/google-search-console", dependencies=auth)
    def gsc_disconnect(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        require_workspace_admin(principal)
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="google-search-console/disconnect/hour",
            setting="RANKBRIDGE_GSC_DISCONNECTS_PER_HOUR",
            default=5,
            window_seconds=3600,
        )
        from .google_search_console import (
            disconnect_gsc, get_gsc_refresh_token,
        )
        settings = gsc_settings()
        with _connect(db_path) as db:
            refresh_token = get_gsc_refresh_token(
                db, organization_id=principal.organization_id,
                encryption_key=settings["encryption_key"],
            )
        provider_revocation = "not_connected"
        if refresh_token:
            try:
                import httpx
                revoked = httpx.post(
                    "https://oauth2.googleapis.com/revoke",
                    data={"token": refresh_token},
                    headers={"Accept": "application/json"},
                    timeout=10.0,
                    follow_redirects=False,
                )
                revoked.raise_for_status()
                provider_revocation = "confirmed"
            except Exception:
                # Local disconnection must still complete if Google is unreachable.
                # The response tells the user that provider-side revocation needs follow-up.
                provider_revocation = "not_confirmed"
        with _connect(db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            require_workspace_admin(principal, db)
            removed = disconnect_gsc(db, organization_id=principal.organization_id)
            if removed:
                db.execute(
                    """UPDATE gsc_sync_schedules
                       SET enabled = 0, last_error = 'Google Search Console disconnected.',
                           worker_id = NULL, lease_expires_at = NULL, updated_at = ?
                       WHERE organization_id = ?""",
                    (_now(), principal.organization_id),
                )
                record_tenant_event(
                    db, principal, action="integration.google_search_console.disconnected",
                    resource_type="integration", resource_id="google_search_console",
                    metadata={"provider_revocation": provider_revocation},
                )
        return {"disconnected": removed, "provider_revocation": provider_revocation}

    @app.get("/v1/events", dependencies=auth)
    def list_activity_events(
        limit: int = 50, offset: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """List activity visible to the authenticated organization."""
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="activity-events/read-hour",
            setting="RANKBRIDGE_ACTIVITY_EVENT_READS_PER_HOUR",
            default=120,
            window_seconds=3600,
        )
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        sql = (
            "SELECT id, organization_id, actor_user_id, actor_key_id, action, "
            "resource_type, resource_id, metadata_json, created_at "
            "FROM tenant_audit_events"
        )
        params: tuple = ()
        if not principal.operator:
            sql += " WHERE organization_id = ?"
            params = (principal.organization_id,)
        sql += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        params += (limit, offset)
        with _connect(db_path) as db:
            rows = db.execute(sql, params).fetchall()
        return [
            {
                "id": row["id"],
                "organization_id": row["organization_id"],
                "actor_user_id": row["actor_user_id"],
                "actor_key_id": row["actor_key_id"],
                "action": row["action"],
                "resource_type": row["resource_type"],
                "resource_id": row["resource_id"],
                "metadata": json.loads(row["metadata_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    @app.post("/v1/audits/{audit_id}/cancel", status_code=202, dependencies=auth)
    def cancel_audit(
        audit_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="audits/cancel/hour",
            setting="RANKBRIDGE_AUDIT_CANCELLATIONS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        sql = (
            "SELECT a.id, a.status, a.error, p.organization_id, q.status AS queue_status "
            "FROM audits a JOIN projects p ON p.id = a.project_id "
            "LEFT JOIN audit_queue q ON q.audit_id = a.id WHERE a.id = ?"
        )
        params: tuple = (audit_id,)
        if not principal.operator:
            sql += " AND p.organization_id = ?"
            params += (principal.organization_id,)
        with _connect(db_path) as db:
            row = db.execute(sql, params).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Audit not found.")
            if row["status"] == "failed" and row["error"] == "Cancelled by user.":
                return {"audit_id": audit_id, "status": "cancelled"}
            if row["status"] == "running" and row["error"] == "Cancellation requested.":
                return {"audit_id": audit_id, "status": "cancelling"}
            if row["status"] not in ("queued", "running") or row["queue_status"] is None:
                raise HTTPException(status_code=409, detail="Only queued or running audits can be cancelled.")
            now = _now()
            if row["status"] == "queued":
                db.execute(
                    """UPDATE audit_queue SET status = 'failed', cancel_requested = 1,
                       worker_id = NULL, lease_expires_at = NULL, updated_at = ?,
                       last_error = 'Cancelled by user.' WHERE audit_id = ?""",
                    (now, audit_id),
                )
                db.execute(
                    "UPDATE audits SET status = 'failed', finished_at = ?, error = 'Cancelled by user.' WHERE id = ?",
                    (now, audit_id),
                )
                action, status = "audit.cancelled", "cancelled"
            else:
                db.execute(
                    "UPDATE audit_queue SET cancel_requested = 1, updated_at = ? WHERE audit_id = ?",
                    (now, audit_id),
                )
                db.execute(
                    "UPDATE audits SET error = 'Cancellation requested.' WHERE id = ?",
                    (audit_id,),
                )
                action, status = "audit.cancellation_requested", "cancelling"
            record_tenant_event(
                db, principal, action=action, resource_type="audit",
                resource_id=audit_id, metadata={"status": status},
            )
        return {"audit_id": audit_id, "status": status}

    @app.get("/v1/audits/{audit_id}", response_model=AuditRead, dependencies=auth)
    def get_audit(audit_id: str, principal: RequestPrincipal = Depends(authenticate)):
        require_scope(principal, "audits:read")
        sql = (
            "SELECT a.id, a.project_id, a.status, a.created_at, a.finished_at, a.report_json, a.error "
            "FROM audits a JOIN projects p ON p.id = a.project_id WHERE a.id = ?"
        )
        params: tuple = (audit_id,)
        if not principal.operator:
            sql += " AND p.organization_id = ?"
            params += (principal.organization_id,)
        with _connect(db_path) as db:
            row = db.execute(sql, params).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Audit not found.")
        display_status, display_error = _audit_public_state(row["status"], row["error"])
        return AuditRead(
            id=row["id"], project_id=row["project_id"], status=display_status,
            created_at=row["created_at"], finished_at=row["finished_at"],
            report=json.loads(row["report_json"]) if row["report_json"] else None,
            error=display_error,
        )


    def _audit_fix_plan(audit_id: str, principal: RequestPrincipal):
        sql = (
            "SELECT a.id, a.report_json FROM audits a "
            "JOIN projects p ON p.id = a.project_id WHERE a.id = ?"
        )
        params: tuple = (audit_id,)
        if not principal.operator:
            sql += " AND p.organization_id = ?"
            params += (principal.organization_id,)
        with _connect(db_path) as db:
            row = db.execute(sql, params).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Audit not found.")
        if not row["report_json"]:
            raise HTTPException(status_code=409, detail="Audit must be completed before generating a fix plan.")
        report = AuditReport.model_validate_json(row["report_json"])
        return build_fix_plan(report)

    def _fix_proposal_id(audit_id: str, proposal) -> str:
        import hashlib
        identity = audit_id + ":" + proposal.finding_code + ":" + proposal.url
        return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]

    @app.get("/v1/audits/{audit_id}/progress", dependencies=auth)
    def get_audit_progress(
        audit_id: str, principal: RequestPrincipal = Depends(authenticate),
    ):
        """Return the latest durable progress snapshot for an authorized audit."""
        require_scope(principal, "audits:read")
        sql = (
            "SELECT a.status, a.error, p.stage, p.pages_crawled, p.pages_skipped, "
            "p.pages_discovered, p.updated_at FROM audits a "
            "JOIN projects pr ON pr.id = a.project_id "
            "LEFT JOIN audit_progress p ON p.audit_id = a.id WHERE a.id = ?"
        )
        params: tuple = (audit_id,)
        if not principal.operator:
            sql += " AND pr.organization_id = ?"
            params += (principal.organization_id,)
        with _connect(db_path) as db:
            row = db.execute(sql, params).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Audit not found.")
        display_status, _ = _audit_public_state(row["status"], row["error"])
        return {
            "audit_id": audit_id,
            "status": display_status,
            "stage": row["stage"] or display_status,
            "pages_crawled": row["pages_crawled"] or 0,
            "pages_skipped": row["pages_skipped"] or 0,
            "pages_discovered": row["pages_discovered"],
            "updated_at": row["updated_at"],
        }

    @app.get("/v1/audits/{audit_id}/progress/stream", dependencies=auth)
    async def stream_audit_progress(
        audit_id: str, request: Request, after_id: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Stream persisted progress snapshots as server-sent events."""
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="audit-progress/stream/hour",
            setting="RANKBRIDGE_AUDIT_PROGRESS_STREAMS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        if after_id < 0:
            raise HTTPException(status_code=422, detail="after_id must be non-negative.")

        def authorized_clause(alias: str = "pr") -> tuple[str, tuple]:
            if principal.operator:
                return "", ()
            return f" AND {alias}.organization_id = ?", (principal.organization_id,)

        clause, params = authorized_clause()
        with _connect(db_path) as db:
            exists = db.execute(
                "SELECT 1 FROM audits a JOIN projects pr ON pr.id = a.project_id "
                "WHERE a.id = ?" + clause,
                (audit_id, *params),
            ).fetchone()
        if exists is None:
            raise HTTPException(status_code=404, detail="Audit not found.")

        async def event_stream():
            last_id = after_id
            started = time.monotonic()
            heartbeat_at = started
            while time.monotonic() - started < 300:
                if await request.is_disconnected():
                    break
                event_clause, event_params = authorized_clause("p")
                with _connect(db_path) as db:
                    state = db.execute(
                        "SELECT a.status, a.error FROM audits a "
                        "JOIN projects pr ON pr.id = a.project_id WHERE a.id = ?" + clause,
                        (audit_id, *params),
                    ).fetchone()
                    events = db.execute(
                        "SELECT e.id, e.stage, e.pages_crawled, e.pages_skipped, "
                        "e.pages_discovered, e.created_at "
                        "FROM audit_progress_events e "
                        "JOIN audits a ON a.id = e.audit_id "
                        "JOIN projects p ON p.id = a.project_id "
                        "WHERE e.audit_id = ? AND e.id > ?" + event_clause +
                        " ORDER BY e.id ASC LIMIT 100",
                        (audit_id, last_id, *event_params),
                    ).fetchall()
                if state is None:
                    break
                for event in events:
                    payload = {
                        "audit_id": audit_id,
                        "stage": event["stage"],
                        "pages_crawled": event["pages_crawled"],
                        "pages_skipped": event["pages_skipped"],
                        "pages_discovered": event["pages_discovered"],
                        "updated_at": event["created_at"],
                    }
                    last_id = event["id"]
                    yield (
                        f"id: {last_id}\nevent: progress\ndata: "
                        f"{json.dumps(payload, separators=(',', ':'))}\n\n"
                    )
                public_status, _ = _audit_public_state(state["status"], state["error"])
                if not events and public_status in {"completed", "failed", "cancelled"}:
                    break
                now = time.monotonic()
                if now - heartbeat_at >= 15:
                    yield ": keep-alive\n\n"
                    heartbeat_at = now
                await asyncio.sleep(1)
            yield "event: stream_end\ndata: {}\n\n"

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/v1/audits/{audit_id}/fix-plan", dependencies=auth)
    def get_audit_fix_plan(
        audit_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:read")
        plan = _audit_fix_plan(audit_id, principal)
        with _connect(db_path) as db:
            sql = "SELECT proposal_id, decision, comment, updated_at FROM fix_decisions WHERE audit_id = ?"
            params: tuple = (audit_id,)
            if not principal.operator:
                sql += " AND organization_id = ?"
                params += (principal.organization_id,)
            decisions = {
                row["proposal_id"]: dict(row)
                for row in db.execute(sql, params).fetchall()
            }
        proposals = []
        for proposal in plan.proposals:
            proposal_id = _fix_proposal_id(audit_id, proposal)
            decision = decisions.get(proposal_id)
            proposals.append({
                "proposal_id": proposal_id,
                **proposal.model_dump(),
                "decision": decision["decision"] if decision else "pending",
                "decision_comment": decision["comment"] if decision else "",
                "decision_updated_at": decision["updated_at"] if decision else None,
                "execution_status": "not_implemented",
            })
        return {
            "audit_id": audit_id,
            "target": plan.target,
            "generated_at": plan.generated_at,
            "proposals": proposals,
            "unsupported_findings": plan.unsupported_findings,
            "disclaimer": plan.disclaimer,
            "execution_note": "Approvals record human decisions only. No website, CMS, files or metadata are changed.",
        }

    @app.post("/v1/audits/{audit_id}/fix-decisions", dependencies=auth)
    def decide_audit_fix(
        audit_id: str,
        payload: FixDecisionUpdate,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="audits/fix-decisions/hour",
            setting="RANKBRIDGE_AUDIT_FIX_DECISIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        plan = _audit_fix_plan(audit_id, principal)
        proposal_ids = {_fix_proposal_id(audit_id, proposal) for proposal in plan.proposals}
        if payload.proposal_id not in proposal_ids:
            raise HTTPException(status_code=404, detail="Fix proposal not found for this audit.")
        updated_at = _now()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO fix_decisions
                   (proposal_id, audit_id, organization_id, actor_user_id, decision, comment, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(proposal_id) DO UPDATE SET
                     decision = excluded.decision,
                     comment = excluded.comment,
                     actor_user_id = excluded.actor_user_id,
                     updated_at = excluded.updated_at""",
                (payload.proposal_id, audit_id, principal.organization_id,
                 principal.actor_user_id, payload.decision, payload.comment, updated_at),
            )
            record_tenant_event(
                db, principal, action="audit.fix_decision.updated",
                resource_type="fix_proposal", resource_id=payload.proposal_id,
                metadata={"audit_id": audit_id, "decision": payload.decision},
            )
        return {
            "audit_id": audit_id,
            "proposal_id": payload.proposal_id,
            "decision": payload.decision,
            "comment": payload.comment,
            "updated_at": updated_at,
            "execution_status": "not_implemented",
        }

    @app.post("/v1/audits/{audit_id}/analyze-ai", status_code=201, dependencies=auth)
    def analyze_audit_ai(
        audit_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Run explicitly requested, evidence-grounded AI analysis for a completed audit."""
        require_scope(principal, "audits:write")
        sql = (
            "SELECT a.id, a.report_json FROM audits a "
            "JOIN projects p ON p.id = a.project_id WHERE a.id = ?"
        )
        params: tuple = (audit_id,)
        if not principal.operator:
            sql += " AND p.organization_id = ?"
            params += (principal.organization_id,)
        with _connect(db_path) as db:
            row = db.execute(sql, params).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Audit not found.")
        if not row["report_json"]:
            raise HTTPException(status_code=409, detail="Audit must be completed before AI analysis.")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="ai-analysis/hour",
            setting="RANKBRIDGE_AI_ANALYSES_PER_HOUR",
            default=10,
            window_seconds=3600,
        )
        report = AuditReport.model_validate_json(row["report_json"])
        try:
            from .ai_analysis import AIConfigurationError, analyze_report_with_ai
            analysis = analyze_report_with_ai(report)
        except AIConfigurationError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except Exception as exc:
            import httpx
            if isinstance(exc, httpx.HTTPError):
                raise HTTPException(status_code=502, detail="Configured AI provider request failed.") from exc
            if isinstance(exc, ValueError):
                raise HTTPException(status_code=502, detail="AI provider returned an invalid analysis.") from exc
            raise
        analysis_id, created_at = str(uuid.uuid4()), _now()
        serialized = analysis.model_dump_json()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO ai_analyses
                   (id, organization_id, audit_id, analysis_json, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (analysis_id, principal.organization_id, audit_id, serialized, created_at),
            )
            record_tenant_event(
                db, principal, action="audit.ai_analysis.created",
                resource_type="ai_analysis", resource_id=analysis_id,
                metadata={"audit_id": audit_id, "insights_count": len(analysis.insights)},
            )
        return {
            "id": analysis_id,
            "audit_id": audit_id,
            "created_at": created_at,
            "analysis": analysis.model_dump(),
        }

    @app.get("/v1/audits/{audit_id}/ai-analysis", dependencies=auth)
    def get_audit_ai_analysis(
        audit_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_scope(principal, "audits:read")
        audit_sql = (
            "SELECT a.id FROM audits a JOIN projects p ON p.id = a.project_id WHERE a.id = ?"
        )
        audit_params: tuple = (audit_id,)
        if not principal.operator:
            audit_sql += " AND p.organization_id = ?"
            audit_params += (principal.organization_id,)
        with _connect(db_path) as db:
            audit = db.execute(audit_sql, audit_params).fetchone()
            if audit is None:
                raise HTTPException(status_code=404, detail="Audit not found.")
            analysis_sql = "SELECT id, analysis_json, created_at FROM ai_analyses WHERE audit_id = ?"
            analysis_params: tuple = (audit_id,)
            if not principal.operator:
                analysis_sql += " AND organization_id = ?"
                analysis_params += (principal.organization_id,)
            analysis_sql += " ORDER BY created_at DESC, id DESC LIMIT 1"
            row = db.execute(analysis_sql, analysis_params).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="AI analysis not found.")
        return {
            "id": row["id"],
            "audit_id": audit_id,
            "created_at": row["created_at"],
            "analysis": json.loads(row["analysis_json"]),
        }

    def wordpress_staging_write_allowed(site_url: str) -> bool:
        """Require an explicit hostname allowlist before any WordPress mutation."""
        from urllib.parse import urlsplit
        configured = os.getenv("RANKBRIDGE_WORDPRESS_STAGING_HOSTS", "")
        allowed = {host.strip().lower().rstrip(".") for host in configured.split(",") if host.strip()}
        hostname = (urlsplit(site_url).hostname or "").lower().rstrip(".")
        return bool(hostname and hostname in allowed)

    def wordpress_encryption_key() -> str:
        key = os.getenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", "")
        if not key:
            raise HTTPException(
                status_code=503,
                detail="WordPress integration is not configured. Set RANKBRIDGE_TOKEN_ENCRYPTION_KEY.",
            )
        try:
            from .wordpress import _key
            _key(key)
        except ValueError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return key

    def require_workspace_admin(
        principal: RequestPrincipal, db: sqlite3.Connection | None = None,
    ) -> None:
        """Restrict integration credential changes to current workspace owners/admins."""
        if not principal.actor_user_id or not principal.organization_id:
            raise HTTPException(status_code=403, detail="A signed-in workspace administrator is required.")
        if db is None:
            with _connect(db_path) as connection:
                membership = connection.execute(
                    """SELECT role FROM memberships
                       WHERE organization_id = ? AND user_id = ?""",
                    (principal.organization_id, principal.actor_user_id),
                ).fetchone()
        else:
            membership = db.execute(
                """SELECT role FROM memberships
                   WHERE organization_id = ? AND user_id = ?""",
                (principal.organization_id, principal.actor_user_id),
            ).fetchone()
        if membership is None or membership["role"] not in {"owner", "admin"}:
            raise HTTPException(
                status_code=403,
                detail="Only workspace owners and admins can manage integration credentials.",
            )

    @app.post("/v1/integrations/wordpress/connect", status_code=201, dependencies=auth)
    def wordpress_connect(
        payload: WordPressConnect,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        require_workspace_admin(principal)
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="wordpress/connect/hour",
            setting="RANKBRIDGE_WORDPRESS_CONNECTS_PER_HOUR",
            default=5,
            window_seconds=3600,
        )
        if payload.allow_writes and not wordpress_staging_write_allowed(payload.site_url):
            raise HTTPException(status_code=403, detail="WordPress write mode is restricted to explicitly allowlisted staging hosts. Set RANKBRIDGE_WORDPRESS_STAGING_HOSTS to the exact staging hostname.")
        try:
            validate_public_url(payload.site_url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        encryption_key = wordpress_encryption_key()
        import httpx
        try:
            response = httpx.get(
                payload.site_url + "/wp-json/wp/v2/users/me",
                params={"context": "edit"},
                auth=(payload.username, payload.application_password),
                headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
                timeout=10.0,
                follow_redirects=False,
            )
            response.raise_for_status()
            user = response.json()
            user_id = user.get("id")
            user_name = user.get("name")
            roles = user.get("roles", [])
            capabilities = user.get("capabilities", {})
            if not isinstance(user_id, int) or not isinstance(user_name, str):
                raise ValueError("WordPress user profile response is incomplete.")
            if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
                roles = []
            if not isinstance(capabilities, dict):
                capabilities = {}
            capabilities = {
                str(name): bool(value)
                for name, value in capabilities.items()
                if isinstance(name, str) and isinstance(value, (bool, int))
            }
            if not capabilities.get("read", False):
                raise HTTPException(
                    status_code=403,
                    detail="The WordPress account must have the read capability.",
                )
            write_capabilities = (
                "edit_posts", "edit_published_posts", "publish_posts", "delete_posts",
                "publish_posts", "edit_others_posts", "delete_published_posts",
                "delete_private_posts", "delete_others_posts", "edit_pages",
                "delete_pages", "manage_options", "upload_files",
            )
            if payload.allow_writes:
                if not capabilities.get("edit_posts") or not capabilities.get("edit_published_posts"):
                    raise HTTPException(
                        status_code=403,
                        detail="Write mode requires edit_posts and edit_published_posts capabilities.",
                    )
                dangerous = (
                    "publish_posts", "edit_others_posts", "delete_posts",
                    "delete_published_posts", "delete_private_posts", "delete_others_posts",
                    "edit_pages", "delete_pages", "manage_options", "upload_files",
                )
                if any(capabilities.get(name, False) for name in dangerous):
                    raise HTTPException(
                        status_code=422,
                        detail="Use a restricted WordPress role that can edit published posts but cannot delete content or manage the site.",
                    )
            elif any(capabilities.get(name, False) for name in write_capabilities):
                raise HTTPException(
                    status_code=422,
                    detail="This account has write capabilities. Enable the explicit write mode or use a read-only WordPress account.",
                )
            with _connect(db_path) as db:
                db.execute("BEGIN IMMEDIATE")
                require_workspace_admin(principal, db)
                from .wordpress import save_wordpress_connection
                save_wordpress_connection(
                    db, organization_id=principal.organization_id,
                    site_url=payload.site_url, username=payload.username,
                    application_password=payload.application_password,
                    wp_user_id=user_id, wp_user_name=user_name, roles=roles,
                    capabilities=capabilities, encryption_key=encryption_key,
                    write_enabled=payload.allow_writes,
                )
                record_tenant_event(
                    db, principal, action="integration.wordpress.connected",
                    resource_type="integration", resource_id="wordpress",
                    metadata={"site_url": payload.site_url, "wp_user_id": user_id},
                )
            from .wordpress import get_wordpress_connection_metadata
            with _connect(db_path) as db:
                metadata = get_wordpress_connection_metadata(
                    db, organization_id=principal.organization_id,
                )
            return {"connected": True, **metadata}
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(
                status_code=502,
                detail="WordPress connection failed. Verify the site URL, username and Application Password.",
            )

    @app.get("/v1/integrations/wordpress", dependencies=auth)
    def wordpress_status(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        from .wordpress import get_wordpress_connection_metadata
        with _connect(db_path) as db:
            metadata = get_wordpress_connection_metadata(
                db, organization_id=principal.organization_id,
            )
        if metadata is None:
            raise HTTPException(status_code=404, detail="WordPress is not connected.")
        return {"connected": True, **metadata}

    @app.get("/v1/integrations/wordpress/content", dependencies=auth)
    def wordpress_content(
        content_type: Literal["posts", "pages"] = "posts",
        page: int = 1,
        per_page: int = 20,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="wordpress/content-read/hour",
            setting="RANKBRIDGE_WORDPRESS_CONTENT_READS_PER_HOUR",
            default=60,
            window_seconds=3600,
        )
        if page < 1 or page > 1000 or per_page < 1 or per_page > 50:
            raise HTTPException(status_code=422, detail="page must be 1-1000 and per_page must be 1-50.")
        encryption_key = wordpress_encryption_key()
        from .wordpress import get_wordpress_connection
        with _connect(db_path) as db:
            connection = get_wordpress_connection(
                db, organization_id=principal.organization_id,
                encryption_key=encryption_key,
            )
        if connection is None:
            raise HTTPException(status_code=404, detail="WordPress is not connected.")
        try:
            validate_public_url(connection.site_url)
            import httpx
            response = httpx.get(
                connection.site_url + "/wp-json/wp/v2/" + content_type,
                params={
                    "context": "view", "status": "publish",
                    "per_page": per_page, "page": page,
                    "_fields": "id,date,modified,slug,status,link,title,excerpt",
                },
                auth=(connection.username, connection.application_password),
                headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
                timeout=10.0,
                follow_redirects=False,
            )
            response.raise_for_status()
            entries = response.json()
            from bs4 import BeautifulSoup
            items = []
            for entry in entries:
                title_html = entry.get("title", {}).get("rendered", "")
                excerpt_html = entry.get("excerpt", {}).get("rendered", "")
                items.append({
                    "id": entry.get("id"),
                    "date": entry.get("date"),
                    "modified": entry.get("modified"),
                    "slug": entry.get("slug"),
                    "status": entry.get("status"),
                    "link": entry.get("link"),
                    "title": BeautifulSoup(title_html, "html.parser").get_text(" ", strip=True),
                    "excerpt": BeautifulSoup(excerpt_html, "html.parser").get_text(" ", strip=True),
                })
            return {
                "site_url": connection.site_url,
                "content_type": content_type,
                "page": page,
                "per_page": per_page,
                "total": int(response.headers.get("X-WP-Total", "0")),
                "total_pages": int(response.headers.get("X-WP-TotalPages", "0")),
                "items": items,
                "read_only": True,
            }
        except Exception:
            raise HTTPException(status_code=502, detail="Could not read published WordPress content.")

    @app.delete("/v1/integrations/wordpress", dependencies=auth)
    def wordpress_disconnect(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        require_workspace_admin(principal)
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="wordpress/disconnect/hour",
            setting="RANKBRIDGE_WORDPRESS_DISCONNECTS_PER_HOUR",
            default=5,
            window_seconds=3600,
        )
        from .wordpress import disconnect_wordpress
        with _connect(db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            require_workspace_admin(principal, db)
            removed = disconnect_wordpress(db, organization_id=principal.organization_id)
            if removed:
                record_tenant_event(
                    db, principal, action="integration.wordpress.disconnected",
                    resource_type="integration", resource_id="wordpress",
                )
        return {
            "disconnected": removed,
            "provider_revocation": "manual_required" if removed else "not_connected",
        }

    @app.post("/v1/integrations/wordpress/drafts", status_code=201, dependencies=auth)
    def create_wordpress_draft(
        payload: WordPressDraftRequest,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="wordpress-content-draft/hour",
            setting="RANKBRIDGE_WORDPRESS_DRAFTS_PER_HOUR",
            default=10,
            window_seconds=3600,
        )
        encryption_key = wordpress_encryption_key()
        from .wordpress import get_wordpress_connection
        with _connect(db_path) as db:
            connection = get_wordpress_connection(
                db, organization_id=principal.organization_id,
                encryption_key=encryption_key,
            )
        if connection is None:
            raise HTTPException(status_code=404, detail="WordPress is not connected.")
        audit_sql = (
            "SELECT a.id, a.report_json FROM audits a "
            "JOIN projects p ON p.id = a.project_id WHERE a.id = ?"
        )
        audit_params: tuple = (payload.audit_id,)
        if not principal.operator:
            audit_sql += " AND p.organization_id = ?"
            audit_params += (principal.organization_id,)
        with _connect(db_path) as db:
            audit_row = db.execute(audit_sql, audit_params).fetchone()
        if audit_row is None:
            raise HTTPException(status_code=404, detail="Audit not found.")
        if not audit_row["report_json"]:
            raise HTTPException(status_code=409, detail="Audit must be completed before drafting content.")
        report = AuditReport.model_validate_json(audit_row["report_json"])
        from urllib.parse import urlsplit
        site_parts = urlsplit(connection.site_url)
        target_parts = urlsplit(report.target)
        if (site_parts.scheme, site_parts.netloc) != (target_parts.scheme, target_parts.netloc):
            raise HTTPException(status_code=403, detail="The selected audit does not belong to the connected WordPress site.")
        try:
            validate_public_url(connection.site_url)
            import httpx
            import json as json_module
            with httpx.stream(
                "GET",
                connection.site_url + "/wp-json/wp/v2/posts/" + str(payload.post_id),
                params={"context": "edit" if connection.write_enabled else "view",
                        "_fields": "id,link,status,title,excerpt,content"},
                auth=(connection.username, connection.application_password),
                headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
                timeout=10.0,
                follow_redirects=False,
            ) as response:
                response.raise_for_status()
                chunks, total_bytes = [], 0
                for chunk in response.iter_bytes():
                    total_bytes += len(chunk)
                    if total_bytes > 2_000_000:
                        raise HTTPException(status_code=413, detail="WordPress post content exceeds the 2 MB draft limit.")
                    chunks.append(chunk)
            post = json_module.loads(b"".join(chunks))
            if post.get("status") != "publish":
                raise HTTPException(status_code=422, detail="Only published WordPress posts can be drafted.")
            post_link = post.get("link", "")
            post_parts = urlsplit(post_link)
            if (post_parts.scheme, post_parts.netloc) != (site_parts.scheme, site_parts.netloc):
                raise HTTPException(status_code=403, detail="WordPress returned a post URL outside the connected site.")
            from bs4 import BeautifulSoup
            title_field = post.get("title", {})
            excerpt_field = post.get("excerpt", {})
            title_raw = title_field.get("raw") or title_field.get("rendered", "")
            excerpt_raw = excerpt_field.get("raw") or excerpt_field.get("rendered", "")
            title = BeautifulSoup(title_raw, "html.parser").get_text(" ", strip=True)
            excerpt = BeautifulSoup(excerpt_raw, "html.parser").get_text(" ", strip=True)
            content_text = BeautifulSoup(post.get("content", {}).get("rendered", ""), "html.parser").get_text(" ", strip=True)
            def normalized_path(value: str) -> str:
                path = urlsplit(value).path.rstrip("/")
                return path or "/"
            findings = [
                {
                    "code": finding.code,
                    "severity": finding.severity,
                    "title": finding.title,
                    "detail": finding.detail,
                }
                for finding in report.findings
                if normalized_path(finding.url) == normalized_path(post_link)
            ]
            if not findings:
                raise HTTPException(
                    status_code=422,
                    detail="The selected audit contains no findings for this WordPress post URL.",
                )
            from .wordpress_drafts import draft_wordpress_metadata
            draft = draft_wordpress_metadata(
                title=title, excerpt=excerpt, content=content_text, findings=findings,
            )
        except HTTPException:
            raise
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except Exception as exc:
            import httpx
            if isinstance(exc, httpx.HTTPError):
                raise HTTPException(status_code=502, detail="WordPress or AI provider request failed.") from exc
            if isinstance(exc, ValueError):
                raise HTTPException(status_code=502, detail="AI provider returned an invalid WordPress draft.") from exc
            raise
        draft_id, created_at = str(uuid.uuid4()), _now()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO wordpress_drafts
                   (id, organization_id, site_url, post_id, post_link, audit_id,
                    current_title, current_excerpt, proposed_title, proposed_excerpt,
                    rationale, based_on_codes_json, limitations_json, provider_model,
                    decision, decision_comment, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '', ?, ?)""",
                (draft_id, principal.organization_id, connection.site_url, payload.post_id,
                 post_link, payload.audit_id, title_raw, excerpt_raw, draft.proposed_title,
                 draft.proposed_excerpt, draft.rationale,
                 json.dumps(draft.based_on_finding_codes),
                 json.dumps(draft.limitations), draft.provider_model, created_at, created_at),
            )
            record_tenant_event(
                db, principal, action="integration.wordpress.content_draft.created",
                resource_type="wordpress_draft", resource_id=draft_id,
                metadata={"post_id": payload.post_id, "audit_id": payload.audit_id},
            )
        return {
            "id": draft_id, "post_id": payload.post_id, "post_link": post_link,
            "audit_id": payload.audit_id, "current_title": title,
            "current_excerpt": excerpt, "proposed_title": draft.proposed_title,
            "proposed_excerpt": draft.proposed_excerpt, "rationale": draft.rationale,
            "based_on_finding_codes": draft.based_on_finding_codes,
            "limitations": draft.limitations, "provider_model": draft.provider_model,
            "decision": "pending", "execution_status": "not_implemented",
            "created_at": created_at,
        }

    @app.get("/v1/integrations/wordpress/drafts", dependencies=auth)
    def list_wordpress_drafts(
        limit: int = 20, offset: int = 0,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="wordpress-draft-list/hour",
            setting="RANKBRIDGE_WORDPRESS_DRAFT_LISTS_PER_HOUR",
            default=60,
            window_seconds=3600,
        )
        if limit < 1 or limit > 100 or offset < 0:
            raise HTTPException(status_code=422, detail="limit must be 1-100 and offset must be non-negative.")
        with _connect(db_path) as db:
            now = _now()
            db.execute(
                """UPDATE wordpress_post_locks AS l
                   SET status = 'needs_reconciliation', lease_expires_at = NULL,
                       reason = 'A previous WordPress write ended before reconciliation.',
                       updated_at = ?
                   WHERE l.organization_id = ? AND l.status = 'active'
                     AND l.lease_expires_at < ?
                     AND EXISTS (
                       SELECT 1 FROM wordpress_draft_executions e
                       JOIN wordpress_drafts d ON d.id = e.draft_id
                       WHERE e.organization_id = l.organization_id
                         AND d.site_url = l.site_url AND e.post_id = l.post_id
                         AND e.status IN ('applying', 'rolling_back', 'needs_reconciliation')
                     )""",
                (now, principal.organization_id, now),
            )
            rows = db.execute(
                """SELECT d.*, COALESCE(e.status, 'not_implemented') AS execution_status,
                          l.status AS post_lock_status, l.reason AS post_lock_reason
                   FROM wordpress_drafts d
                   LEFT JOIN wordpress_draft_executions e ON e.draft_id = d.id
                   LEFT JOIN wordpress_post_locks l
                     ON l.organization_id = d.organization_id
                    AND l.site_url = d.site_url AND l.post_id = d.post_id
                   WHERE d.organization_id = ?
                   ORDER BY d.created_at DESC, d.id DESC LIMIT ? OFFSET ?""",
                (principal.organization_id, limit, offset),
            ).fetchall()
        from bs4 import BeautifulSoup
        return [
            {
                "id": row["id"], "site_url": row["site_url"], "post_id": row["post_id"],
                "post_link": row["post_link"], "audit_id": row["audit_id"],
                "current_title": BeautifulSoup(row["current_title"], "html.parser").get_text(" ", strip=True),
                "current_excerpt": BeautifulSoup(row["current_excerpt"], "html.parser").get_text(" ", strip=True),
                "proposed_title": row["proposed_title"], "proposed_excerpt": row["proposed_excerpt"],
                "rationale": row["rationale"],
                "based_on_finding_codes": json.loads(row["based_on_codes_json"]),
                "limitations": json.loads(row["limitations_json"]),
                "provider_model": row["provider_model"], "decision": row["decision"],
                "decision_comment": row["decision_comment"], "created_at": row["created_at"],
                "execution_status": row["execution_status"],
                "post_lock_status": row["post_lock_status"],
                "post_lock_reason": row["post_lock_reason"],
            }
            for row in rows
        ]

    @app.post("/v1/integrations/wordpress/drafts/{draft_id}/decision", dependencies=auth)
    def decide_wordpress_draft(
        draft_id: str,
        payload: WordPressDraftDecision,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="wordpress-draft-decision/hour",
            setting="RANKBRIDGE_WORDPRESS_DRAFT_DECISIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        updated_at = _now()
        with _connect(db_path) as db:
            execution = db.execute(
                "SELECT status FROM wordpress_draft_executions WHERE draft_id = ? AND organization_id = ?",
                (draft_id, principal.organization_id),
            ).fetchone()
            if execution is not None:
                raise HTTPException(status_code=409, detail="A draft with an execution record cannot change its approval decision.")
            cursor = db.execute(
                """UPDATE wordpress_drafts
                   SET decision = ?, decision_comment = ?, updated_at = ?
                   WHERE id = ? AND organization_id = ?""",
                (payload.decision, payload.comment, updated_at, draft_id, principal.organization_id),
            )
            if cursor.rowcount != 1:
                raise HTTPException(status_code=404, detail="WordPress draft not found.")
            record_tenant_event(
                db, principal, action="integration.wordpress.content_draft.decision_updated",
                resource_type="wordpress_draft", resource_id=draft_id,
                metadata={"decision": payload.decision},
            )
        return {
            "id": draft_id, "decision": payload.decision,
            "comment": payload.comment, "updated_at": updated_at,
            "execution_status": "not_implemented",
        }

    def _verify_wordpress_write_capabilities(connection):
        import httpx
        validate_public_url(connection.site_url)
        response = httpx.get(
            connection.site_url + "/wp-json/wp/v2/users/me",
            params={"context": "edit"},
            auth=(connection.username, connection.application_password),
            headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
            timeout=10.0,
            follow_redirects=False,
        )
        response.raise_for_status()
        capabilities = response.json().get("capabilities", {})
        required = ("edit_posts", "edit_published_posts")
        forbidden = (
            "publish_posts", "edit_others_posts", "delete_posts",
            "delete_published_posts", "delete_private_posts", "delete_others_posts",
            "edit_pages", "delete_pages", "manage_options", "upload_files",
        )
        if (not isinstance(capabilities, dict)
                or not all(capabilities.get(name) is True for name in required)
                or any(capabilities.get(name, False) for name in forbidden)):
            raise HTTPException(
                status_code=403,
                detail="Current WordPress capabilities no longer satisfy the restricted write policy.",
            )

    def _read_wordpress_post_for_write(connection, post_id: int):
        import httpx
        from bs4 import BeautifulSoup
        validate_public_url(connection.site_url)
        response = httpx.get(
            connection.site_url + "/wp-json/wp/v2/posts/" + str(post_id),
            params={"context": "edit", "_fields": "id,link,status,author,title,excerpt"},
            auth=(connection.username, connection.application_password),
            headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
            timeout=10.0,
            follow_redirects=False,
        )
        response.raise_for_status()
        post = response.json()
        def raw_value(field):
            value = post.get(field, {})
            if not isinstance(value, dict):
                return ""
            return value.get("raw") or value.get("rendered") or ""
        return post, raw_value("title"), raw_value("excerpt")

    def _update_wordpress_post(connection, post_id: int, title: str, excerpt: str):
        import httpx
        response = httpx.post(
            connection.site_url + "/wp-json/wp/v2/posts/" + str(post_id),
            json={"title": title, "excerpt": excerpt},
            auth=(connection.username, connection.application_password),
            headers={"Accept": "application/json", "User-Agent": "RankBridgeAI/0.2"},
            timeout=15.0,
            follow_redirects=False,
        )
        response.raise_for_status()

    @app.post("/v1/integrations/wordpress/drafts/{draft_id}/apply", dependencies=auth)
    def apply_approved_wordpress_draft(
        draft_id: str,
        payload: WordPressExecutionConfirmation,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="wordpress-content-apply/hour",
            setting="RANKBRIDGE_WORDPRESS_WRITES_PER_HOUR",
            default=10,
            window_seconds=3600,
        )
        if not payload.confirm:
            raise HTTPException(status_code=400, detail="Explicit confirmation is required before updating WordPress.")
        encryption_key = wordpress_encryption_key()
        from .wordpress import get_wordpress_connection
        with _connect(db_path) as db:
            connection = get_wordpress_connection(
                db, organization_id=principal.organization_id,
                encryption_key=encryption_key,
            )
            draft = db.execute(
                "SELECT * FROM wordpress_drafts WHERE id = ? AND organization_id = ?",
                (draft_id, principal.organization_id),
            ).fetchone()
            execution = db.execute(
                "SELECT status FROM wordpress_draft_executions WHERE draft_id = ?",
                (draft_id,),
            ).fetchone()
        if connection is None:
            raise HTTPException(status_code=404, detail="WordPress is not connected.")
        if not connection.write_enabled:
            raise HTTPException(status_code=403, detail="WordPress write mode is not enabled for this connection.")
        if not wordpress_staging_write_allowed(connection.site_url):
            raise HTTPException(status_code=403, detail="WordPress writes are blocked because this host is not in RANKBRIDGE_WORDPRESS_STAGING_HOSTS.")
        if draft is None:
            raise HTTPException(status_code=404, detail="WordPress draft not found.")
        if draft["decision"] != "approved":
            raise HTTPException(status_code=409, detail="Approve the draft before applying it.")
        if draft["site_url"] != connection.site_url:
            raise HTTPException(status_code=409, detail="Draft site does not match the active WordPress connection.")
        connection_hostname = (urlsplit(connection.site_url).hostname or "").rstrip(".").lower()
        with _connect(db_path) as db:
            project = db.execute(
                """SELECT p.id FROM audits a
                   JOIN projects p ON p.id = a.project_id
                   WHERE a.id = ? AND p.organization_id = ?""",
                (draft["audit_id"], principal.organization_id),
            ).fetchone()
            verified_domain = None if project is None else db.execute(
                """SELECT 1 FROM domain_verifications
                   WHERE project_id = ? AND organization_id = ?
                     AND hostname = ? AND status = 'verified'
                   LIMIT 1""",
                (project["id"], principal.organization_id, connection_hostname),
            ).fetchone()
        if verified_domain is None:
            raise HTTPException(
                status_code=403,
                detail="Verify this project's exact WordPress hostname before applying a content update.",
            )
        if execution is not None:
            raise HTTPException(status_code=409, detail="This draft already has an execution record; create a new draft for another attempt.")
        from .wordpress import (
            acquire_wordpress_post_lock, release_wordpress_post_lock,
            mark_wordpress_post_lock_needs_reconciliation,
        )
        lock_token = str(uuid.uuid4())
        lock_now = _now()
        lock_expiry = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        with _connect(db_path) as db:
            lock_result = acquire_wordpress_post_lock(
                db, organization_id=principal.organization_id,
                site_url=connection.site_url, post_id=draft["post_id"],
                lock_token=lock_token, now=lock_now,
                lease_expires_at=lock_expiry,
            )
        if lock_result != "acquired":
            detail = (
                "This WordPress post needs manual reconciliation before another RankBridge write."
                if lock_result == "needs_reconciliation"
                else "Another RankBridge write is already in progress for this WordPress post."
            )
            raise HTTPException(status_code=409, detail=detail)
        try:
            _verify_wordpress_write_capabilities(connection)
            post, current_title, current_excerpt = _read_wordpress_post_for_write(
                connection, draft["post_id"],
            )
            if post.get("author") != connection.wp_user_id:
                raise HTTPException(status_code=403, detail="Restricted write mode can edit only posts owned by the connected WordPress user.")
            if post.get("status") != "publish" or post.get("link") != draft["post_link"]:
                raise HTTPException(status_code=409, detail="WordPress post status or URL changed since the draft was created.")
            if current_title != draft["current_title"] or current_excerpt != draft["current_excerpt"]:
                raise HTTPException(status_code=409, detail="WordPress content changed since this draft was created. Generate a fresh draft.")
        except HTTPException:
            with _connect(db_path) as db:
                release_wordpress_post_lock(
                    db, organization_id=principal.organization_id,
                    site_url=connection.site_url, post_id=draft["post_id"],
                    lock_token=lock_token,
                )
            raise
        except Exception as exc:
            with _connect(db_path) as db:
                release_wordpress_post_lock(
                    db, organization_id=principal.organization_id,
                    site_url=connection.site_url, post_id=draft["post_id"],
                    lock_token=lock_token,
                )
            import httpx
            if isinstance(exc, httpx.HTTPError):
                raise HTTPException(status_code=502, detail="Could not verify the current WordPress post before applying the draft.") from exc
            raise HTTPException(status_code=502, detail="Could not verify the current WordPress post.") from exc

        applied_at = _now()
        with _connect(db_path) as db:
            db.execute(
                """INSERT INTO wordpress_draft_executions
                   (draft_id, organization_id, post_id, before_title, before_excerpt,
                    after_title, after_excerpt, status, applied_at, rolled_back_at, actor_user_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 'applying', ?, NULL, ?)""",
                (draft_id, principal.organization_id, draft["post_id"], current_title,
                 current_excerpt, draft["proposed_title"], draft["proposed_excerpt"],
                 applied_at, principal.actor_user_id),
            )
        try:
            _update_wordpress_post(
                connection, draft["post_id"], draft["proposed_title"], draft["proposed_excerpt"],
            )
            _, verified_title, verified_excerpt = _read_wordpress_post_for_write(
                connection, draft["post_id"],
            )
            if verified_title != draft["proposed_title"] or verified_excerpt != draft["proposed_excerpt"]:
                raise RuntimeError("WordPress did not return the requested title/excerpt after update.")
            with _connect(db_path) as db:
                db.execute(
                    "UPDATE wordpress_draft_executions SET status = 'applied' WHERE draft_id = ?",
                    (draft_id,),
                )
                record_tenant_event(
                    db, principal, action="integration.wordpress.content_draft.applied",
                    resource_type="wordpress_draft", resource_id=draft_id,
                    metadata={"post_id": draft["post_id"]},
                )
                release_wordpress_post_lock(
                    db, organization_id=principal.organization_id,
                    site_url=connection.site_url, post_id=draft["post_id"],
                    lock_token=lock_token,
                )
        except Exception as exc:
            with _connect(db_path) as db:
                db.execute(
                    "UPDATE wordpress_draft_executions SET status = 'needs_reconciliation' WHERE draft_id = ?",
                    (draft_id,),
                )
                mark_wordpress_post_lock_needs_reconciliation(
                    db, organization_id=principal.organization_id,
                    site_url=connection.site_url, post_id=draft["post_id"],
                    lock_token=lock_token,
                    reason="WordPress update could not be verified; inspect the post manually.",
                    now=_now(),
                )
            raise HTTPException(
                status_code=502,
                detail="WordPress update could not be verified. Inspect the post before retrying; RankBridge has blocked automatic retries.",
            ) from exc
        return {
            "draft_id": draft_id, "post_id": draft["post_id"],
            "status": "applied", "execution_status": "applied",
            "before": {"title": current_title, "excerpt": current_excerpt},
            "after": {"title": draft["proposed_title"], "excerpt": draft["proposed_excerpt"]},
            "applied_at": applied_at,
            "note": "Only the WordPress title and excerpt were updated. A rollback is available if the post has not changed since.",
        }

    @app.post("/v1/integrations/wordpress/drafts/{draft_id}/rollback", dependencies=auth)
    def rollback_wordpress_draft(
        draft_id: str,
        payload: WordPressExecutionConfirmation,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="wordpress-content-rollback/hour",
            setting="RANKBRIDGE_WORDPRESS_WRITES_PER_HOUR",
            default=10,
            window_seconds=3600,
        )
        if not payload.confirm:
            raise HTTPException(status_code=400, detail="Explicit confirmation is required before rolling back WordPress.")
        encryption_key = wordpress_encryption_key()
        from .wordpress import get_wordpress_connection
        with _connect(db_path) as db:
            connection = get_wordpress_connection(
                db, organization_id=principal.organization_id,
                encryption_key=encryption_key,
            )
            execution = db.execute(
                """SELECT e.*, d.site_url, d.post_link
                   FROM wordpress_draft_executions e
                   JOIN wordpress_drafts d ON d.id = e.draft_id
                   WHERE e.draft_id = ? AND e.organization_id = ? AND d.organization_id = ?""",
                (draft_id, principal.organization_id, principal.organization_id),
            ).fetchone()
        if connection is None:
            raise HTTPException(status_code=404, detail="WordPress is not connected.")
        if not connection.write_enabled:
            raise HTTPException(status_code=403, detail="WordPress write mode is not enabled for this connection.")
        if execution is None or execution["status"] != "applied":
            raise HTTPException(status_code=409, detail="Only a verified applied draft can be rolled back.")
        if execution["site_url"] != connection.site_url:
            raise HTTPException(status_code=409, detail="Reconnect to the original WordPress site before rollback.")
        if not wordpress_staging_write_allowed(connection.site_url):
            raise HTTPException(status_code=403, detail="WordPress rollback is blocked because this host is not in RANKBRIDGE_WORDPRESS_STAGING_HOSTS.")
        from .wordpress import (
            acquire_wordpress_post_lock, release_wordpress_post_lock,
            mark_wordpress_post_lock_needs_reconciliation,
        )
        lock_token = str(uuid.uuid4())
        lock_now = _now()
        lock_expiry = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        with _connect(db_path) as db:
            lock_result = acquire_wordpress_post_lock(
                db, organization_id=principal.organization_id,
                site_url=connection.site_url, post_id=execution["post_id"],
                lock_token=lock_token, now=lock_now,
                lease_expires_at=lock_expiry,
            )
        if lock_result != "acquired":
            detail = (
                "This WordPress post needs manual reconciliation before another RankBridge write."
                if lock_result == "needs_reconciliation"
                else "Another RankBridge write is already in progress for this WordPress post."
            )
            raise HTTPException(status_code=409, detail=detail)
        try:
            _verify_wordpress_write_capabilities(connection)
            post, current_title, current_excerpt = _read_wordpress_post_for_write(
                connection, execution["post_id"],
            )
            if post.get("author") != connection.wp_user_id:
                raise HTTPException(status_code=403, detail="Restricted write mode can roll back only posts owned by the connected WordPress user.")
            if post.get("link") != execution["post_link"]:
                raise HTTPException(status_code=409, detail="The WordPress post URL changed; rollback is blocked.")
            if current_title != execution["after_title"] or current_excerpt != execution["after_excerpt"]:
                raise HTTPException(
                    status_code=409,
                    detail="The WordPress post changed after RankBridge applied the draft. Rollback is blocked to avoid overwriting newer edits.",
                )
        except HTTPException:
            with _connect(db_path) as db:
                release_wordpress_post_lock(
                    db, organization_id=principal.organization_id,
                    site_url=connection.site_url, post_id=execution["post_id"],
                    lock_token=lock_token,
                )
            raise
        except Exception as exc:
            with _connect(db_path) as db:
                release_wordpress_post_lock(
                    db, organization_id=principal.organization_id,
                    site_url=connection.site_url, post_id=execution["post_id"],
                    lock_token=lock_token,
                )
            raise HTTPException(status_code=502, detail="Could not verify the current WordPress post before rollback.") from exc

        with _connect(db_path) as db:
            db.execute(
                "UPDATE wordpress_draft_executions SET status = 'rolling_back' WHERE draft_id = ?",
                (draft_id,),
            )
        try:
            _update_wordpress_post(
                connection, execution["post_id"],
                execution["before_title"], execution["before_excerpt"],
            )
            _, verified_title, verified_excerpt = _read_wordpress_post_for_write(
                connection, execution["post_id"],
            )
            if verified_title != execution["before_title"] or verified_excerpt != execution["before_excerpt"]:
                raise RuntimeError("WordPress rollback did not restore the original title/excerpt.")
            rolled_back_at = _now()
            with _connect(db_path) as db:
                db.execute(
                    """UPDATE wordpress_draft_executions
                       SET status = 'rolled_back', rolled_back_at = ?
                       WHERE draft_id = ?""",
                    (rolled_back_at, draft_id),
                )
                record_tenant_event(
                    db, principal, action="integration.wordpress.content_draft.rolled_back",
                    resource_type="wordpress_draft", resource_id=draft_id,
                    metadata={"post_id": execution["post_id"]},
                )
                release_wordpress_post_lock(
                    db, organization_id=principal.organization_id,
                    site_url=connection.site_url, post_id=execution["post_id"],
                    lock_token=lock_token,
                )
        except Exception as exc:
            with _connect(db_path) as db:
                db.execute(
                    "UPDATE wordpress_draft_executions SET status = 'needs_reconciliation' WHERE draft_id = ?",
                    (draft_id,),
                )
                mark_wordpress_post_lock_needs_reconciliation(
                    db, organization_id=principal.organization_id,
                    site_url=connection.site_url, post_id=execution["post_id"],
                    lock_token=lock_token,
                    reason="WordPress rollback could not be verified; inspect the post manually.",
                    now=_now(),
                )
            raise HTTPException(
                status_code=502,
                detail="WordPress rollback could not be verified. Inspect the post manually; RankBridge has blocked automatic retries.",
            ) from exc
        return {
            "draft_id": draft_id, "post_id": execution["post_id"],
            "status": "rolled_back", "execution_status": "rolled_back",
            "restored": {"title": execution["before_title"], "excerpt": execution["before_excerpt"]},
            "rolled_back_at": rolled_back_at,
        }

    @app.post(
        "/v1/integrations/wordpress/posts/{post_id}/resolve-lock",
        dependencies=auth,
    )
    def resolve_wordpress_post_lock(
        post_id: int, payload: WordPressLockResolution,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        """Clear a blocked post lock only after explicit manual inspection."""
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        require_workspace_admin(principal)
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="wordpress-lock-resolution/hour",
            setting="RANKBRIDGE_WORDPRESS_LOCK_RESOLUTIONS_PER_HOUR",
            default=10,
            window_seconds=3600,
        )
        if not payload.confirm_manual_review:
            raise HTTPException(
                status_code=400,
                detail="Confirm that the WordPress post was manually inspected before resolving the lock.",
            )
        from .wordpress import get_wordpress_connection
        connection = None
        with _connect(db_path) as db:
            connection = get_wordpress_connection(
                db, organization_id=principal.organization_id,
                encryption_key=wordpress_encryption_key(),
            )
        if connection is None:
            raise HTTPException(status_code=404, detail="WordPress is not connected.")
        if not connection.write_enabled:
            raise HTTPException(status_code=403, detail="WordPress write mode is not enabled.")
        with _connect(db_path) as db:
            # Serialize role validation and lock mutation so a concurrent demotion
            # cannot authorize a stale manual-reconciliation request.
            db.execute("BEGIN IMMEDIATE")
            require_workspace_admin(principal, db)
            lock = db.execute(
                """SELECT status, reason FROM wordpress_post_locks
                   WHERE organization_id = ? AND site_url = ? AND post_id = ?""",
                (principal.organization_id, connection.site_url, post_id),
            ).fetchone()
            if lock is None:
                raise HTTPException(status_code=404, detail="No RankBridge write lock exists for this post.")
            if lock["status"] != "needs_reconciliation":
                raise HTTPException(
                    status_code=409,
                    detail="The post lock is not awaiting manual reconciliation.",
                )
            db.execute(
                """UPDATE wordpress_draft_executions
                   SET status = 'needs_reconciliation'
                   WHERE organization_id = ? AND post_id = ?
                     AND status IN ('applying', 'rolling_back')""",
                (principal.organization_id, post_id),
            )
            deleted = db.execute(
                """DELETE FROM wordpress_post_locks
                   WHERE organization_id = ? AND site_url = ? AND post_id = ?
                     AND status = 'needs_reconciliation'""",
                (principal.organization_id, connection.site_url, post_id),
            )
            if deleted.rowcount != 1:
                raise HTTPException(status_code=409, detail="The post lock changed; inspect it again before resolving.")
            record_tenant_event(
                db, principal, action="integration.wordpress.post_lock.manually_resolved",
                resource_type="wordpress_post", resource_id=str(post_id),
                metadata={"comment": payload.comment, "previous_reason": lock["reason"]},
            )
        return {
            "post_id": post_id,
            "status": "resolved",
            "note": "RankBridge write lock cleared after manual review. Create a fresh draft before any new update.",
        }

    def oidc_settings():
        keys = {
            "issuer": "RANKBRIDGE_OIDC_ISSUER",
            "audience": "RANKBRIDGE_OIDC_AUDIENCE",
            "jwks_uri": "RANKBRIDGE_OIDC_JWKS_URI",
            "authorization_endpoint": "RANKBRIDGE_OIDC_AUTHORIZATION_ENDPOINT",
            "token_endpoint": "RANKBRIDGE_OIDC_TOKEN_ENDPOINT",
            "client_id": "RANKBRIDGE_OIDC_CLIENT_ID",
            "client_secret": "RANKBRIDGE_OIDC_CLIENT_SECRET",
            "redirect_uri": "RANKBRIDGE_OIDC_REDIRECT_URI",
        }
        values = {name: os.getenv(env_name, "") for name, env_name in keys.items()}
        if not all(values.values()):
            raise HTTPException(
                status_code=503,
                detail="OIDC login is not configured. Set all RANKBRIDGE_OIDC_* settings.",
            )
        from .egress import validate_https_endpoint
        endpoint_names = ("issuer", "jwks_uri", "authorization_endpoint", "token_endpoint", "redirect_uri")
        for name in endpoint_names:
            try:
                validate_https_endpoint(values[name], name=f"OIDC {name}")
            except ValueError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
        if os.getenv("RANKBRIDGE_REQUIRE_EGRESS_PROXY", "").strip().lower() in {"1", "true", "yes"}:
            from .crawler import validate_public_url
            for name in endpoint_names:
                try:
                    validate_public_url(values[name])
                except ValueError as exc:
                    raise HTTPException(
                        status_code=503,
                        detail=f"OIDC {name} must resolve only to public IP addresses.",
                    ) from exc
        return values

    def session_cookie_settings():
        return {
            "httponly": True,
            "secure": os.getenv("RANKBRIDGE_COOKIE_SECURE", "true").lower() != "false",
            "samesite": "lax",
            "path": "/",
            "max_age": 60 * 60 * 24 * 7,
        }

    @app.get("/auth/login", include_in_schema=False)
    def auth_login(request: Request):
        _apply_oidc_rate_limit(
            request, bucket="oidc/login/minute",
            setting="RANKBRIDGE_OIDC_LOGIN_RATE_LIMIT_PER_MINUTE", default=10,
        )
        from .browser_auth import create_login_transaction
        settings = oidc_settings()
        with _connect(db_path) as db:
            transaction = create_login_transaction(
                db,
                authorization_endpoint=settings["authorization_endpoint"],
                client_id=settings["client_id"],
                redirect_uri=settings["redirect_uri"],
            )
        from fastapi.responses import RedirectResponse
        response = RedirectResponse(transaction.authorization_url, status_code=302)
        response.set_cookie(
            "rb_oidc_state", transaction.state,
            httponly=True,
            secure=os.getenv("RANKBRIDGE_COOKIE_SECURE", "true").lower() != "false",
            samesite="lax", path="/auth/callback", max_age=600,
        )
        return response

    @app.get("/auth/callback", include_in_schema=False)
    def auth_callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        state_cookie: str | None = Header(default=None, alias="Cookie"),
    ):
        from fastapi.responses import RedirectResponse
        from .browser_auth import consume_login_transaction, create_browser_session
        _apply_oidc_rate_limit(
            request, bucket="oidc/callback/minute",
            setting="RANKBRIDGE_OIDC_CALLBACK_RATE_LIMIT_PER_MINUTE", default=20,
        )
        if error or not code or not state:
            raise HTTPException(status_code=400, detail="OIDC login was not completed.")
        # The browser cookie binds the callback to the initiating browser; parse
        # only the exact cookie name rather than trusting a query parameter alone.
        from http.cookies import SimpleCookie
        cookie = SimpleCookie()
        try:
            cookie.load(state_cookie or "")
            cookie_state = cookie["rb_oidc_state"].value
        except (KeyError, Exception):
            raise HTTPException(status_code=400, detail="Login state cookie is missing.")
        if not hmac.compare_digest(cookie_state, state):
            raise HTTPException(status_code=400, detail="Login state does not match this browser.")
        settings = oidc_settings()
        with _connect(db_path) as db:
            transaction = consume_login_transaction(db, state=state)
        if transaction is None:
            raise HTTPException(status_code=400, detail="Login state is invalid, expired, or already used.")
        import httpx
        try:
            token_response = httpx.post(
                settings["token_endpoint"],
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": settings["redirect_uri"],
                    "client_id": settings["client_id"],
                    "client_secret": settings["client_secret"],
                    "code_verifier": transaction.code_verifier,
                },
                headers={"Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            token_response.raise_for_status()
            token_payload = token_response.json()
            id_token = token_payload.get("id_token")
            if not isinstance(id_token, str) or not id_token:
                raise ValueError("Token response did not contain an ID token.")
            from .oidc import OIDCConfig, verify_id_token
            identity = verify_id_token(
                id_token,
                OIDCConfig(
                    issuer=settings["issuer"],
                    audience=settings["audience"],
                    jwks_uri=settings["jwks_uri"],
                ),
                expected_nonce=transaction.nonce,
            )
        except Exception:
            raise HTTPException(status_code=401, detail="Identity provider authentication failed.")
        with _connect(db_path) as db:
            user = db.execute(
                "SELECT id FROM users WHERE identity_provider = ? AND external_subject = ?",
                (identity.issuer, identity.subject),
            ).fetchone()
            if user is None:
                organization_id, user_id = create_organization(
                    db,
                    name="Personal workspace",
                    identity_provider=identity.issuer,
                    external_subject=identity.subject,
                    email=identity.email if identity.email_verified else None,
                )
            else:
                user_id = user["id"]
                membership = db.execute(
                    """SELECT organization_id FROM memberships
                       WHERE user_id = ? ORDER BY created_at LIMIT 1""",
                    (user_id,),
                ).fetchone()
                if membership is None:
                    organization_id = str(uuid.uuid4())
                    db.execute(
                        "INSERT INTO organizations (id, name, created_at) VALUES (?, ?, ?)",
                        (organization_id, "Personal workspace", _now()),
                    )
                    db.execute(
                        """INSERT INTO memberships
                           (organization_id, user_id, role, created_at)
                           VALUES (?, ?, 'owner', ?)""",
                        (organization_id, user_id, _now()),
                    )
                else:
                    organization_id = membership["organization_id"]
            session, raw_session_token = create_browser_session(
                db, user_id=user_id, organization_id=organization_id,
            )
        response = RedirectResponse("/dashboard", status_code=303)
        response.set_cookie("rb_session", raw_session_token, **session_cookie_settings())
        response.set_cookie(
            "rb_csrf", session.csrf_token,
            httponly=False,
            secure=os.getenv("RANKBRIDGE_COOKIE_SECURE", "true").lower() != "false",
            samesite="lax", path="/", max_age=60 * 60 * 24 * 7,
        )
        response.delete_cookie("rb_oidc_state", path="/auth/callback")
        return response

    @app.get("/auth/me")
    def auth_me(
        request: Request,
        rb_session: str | None = Header(default=None, alias="Cookie"),
    ):
        from http.cookies import SimpleCookie
        from .browser_auth import authenticate_browser_session, verify_session_csrf
        cookie = SimpleCookie()
        try:
            cookie.load(rb_session or "")
            token = cookie["rb_session"].value
            csrf = cookie["rb_csrf"].value
        except Exception:
            _apply_oidc_rate_limit(
                request, bucket="api/auth-failure/minute",
                setting="RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", default=30,
            )
            raise HTTPException(status_code=401, detail="Browser session is missing.")
        with _connect(db_path) as db:
            session = authenticate_browser_session(db, token=token)
            if session is None or not verify_session_csrf(
                db, session_id=session.session_id, csrf_token=csrf,
            ):
                _apply_oidc_rate_limit(
                    request, bucket="api/auth-failure/minute",
                    setting="RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", default=30,
                )
                raise HTTPException(status_code=401, detail="Browser session is invalid or expired.")
            user = db.execute(
                "SELECT email FROM users WHERE id = ?", (session.user_id,)
            ).fetchone()
        return {
            "user_id": session.user_id,
            "organization_id": session.organization_id,
            "role": session.role,
            "email": user["email"] if user else None,
            "csrf_token": csrf,
        }

    @app.post("/auth/logout")
    def auth_logout(
        request: Request,
        cookie_header: str | None = Header(default=None, alias="Cookie"),
        csrf_header: str | None = Header(default=None, alias="X-CSRF-Token"),
    ):
        from http.cookies import SimpleCookie
        from .browser_auth import authenticate_browser_session, revoke_browser_session, verify_session_csrf
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header or "")
            token = cookie["rb_session"].value
            csrf_cookie = cookie["rb_csrf"].value
        except Exception:
            _apply_oidc_rate_limit(
                request, bucket="api/auth-failure/minute",
                setting="RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", default=30,
            )
            raise HTTPException(status_code=401, detail="Browser session is missing.")
        if not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
            _apply_oidc_rate_limit(
                request, bucket="api/auth-failure/minute",
                setting="RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", default=30,
            )
            raise HTTPException(status_code=403, detail="CSRF token is invalid.")
        with _connect(db_path) as db:
            session = authenticate_browser_session(db, token=token)
            if session is None or not verify_session_csrf(
                db, session_id=session.session_id, csrf_token=csrf_cookie,
            ):
                _apply_oidc_rate_limit(
                    request, bucket="api/auth-failure/minute",
                    setting="RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", default=30,
                )
                raise HTTPException(status_code=401, detail="Browser session is invalid or expired.")
            revoke_browser_session(db, session_id=session.session_id)
        response = JSONResponse({"logged_out": True})
        response.delete_cookie("rb_session", path="/")
        response.delete_cookie("rb_csrf", path="/")
        return response

    @app.get("/v1/team/members", dependencies=auth)
    def get_team_members(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        _apply_scoped_rate_limit(
            subject_type="organization",
            subject_id=principal.organization_id,
            bucket="team/members-read/hour",
            setting="RANKBRIDGE_TEAM_MEMBER_READS_PER_HOUR",
            default=120,
            window_seconds=3600,
        )
        from .team_management import list_team_members
        try:
            with _connect(db_path) as db:
                members = list_team_members(
                    db, organization_id=principal.organization_id,
                    actor_user_id=principal.actor_user_id,
                )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return {"members": members}

    @app.post("/v1/team/invitations", status_code=201, dependencies=auth)
    def invite_team_member(
        payload: TeamInvitationCreate,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        _apply_scoped_rate_limit(
            subject_type="organization",
            subject_id=principal.organization_id,
            bucket="team/invitations-create/hour",
            setting="RANKBRIDGE_TEAM_INVITATION_CREATES_PER_HOUR",
            default=10,
            window_seconds=3600,
        )
        from .team_management import create_invitation
        try:
            with _connect(db_path) as db:
                invitation_id, token = create_invitation(
                    db, organization_id=principal.organization_id,
                    actor_user_id=principal.actor_user_id,
                    email=payload.email, role=payload.role,
                )
                invitation = db.execute(
                    "SELECT expires_at FROM organization_invitations WHERE id = ?",
                    (invitation_id,),
                ).fetchone()
                record_tenant_event(
                    db, principal, action="team.invitation.created",
                    resource_type="team_invitation", resource_id=invitation_id,
                    metadata={"role": payload.role},
                )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        # The raw token is returned exactly once for delivery by the trusted
        # workspace administrator; it is never stored in the database.
        return {
            "invitation_id": invitation_id,
            "email": payload.email.strip().casefold(),
            "role": payload.role,
            "token": token,
            "expires_at": invitation["expires_at"],
            "delivery": "manual",
        }

    @app.post("/v1/team/invitations/{invitation_id}/resend", dependencies=auth)
    def resend_team_invitation(
        invitation_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        from .team_management import rotate_invitation_token
        try:
            with _connect(db_path) as db:
                token, email, role, expires_at = rotate_invitation_token(
                    db, organization_id=principal.organization_id,
                    actor_user_id=principal.actor_user_id,
                    invitation_id=invitation_id,
                )
                record_tenant_event(
                    db, principal, action="team.invitation.resent",
                    resource_type="team_invitation", resource_id=invitation_id,
                    metadata={"role": role},
                )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "invitation_id": invitation_id,
            "email": email,
            "role": role,
            "token": token,
            "expires_at": expires_at,
            "delivery": "manual",
        }

    @app.delete("/v1/team/invitations/{invitation_id}", dependencies=auth)
    def cancel_team_invitation(
        invitation_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        _apply_scoped_rate_limit(
            subject_type="organization",
            subject_id=principal.organization_id,
            bucket="team/invitations-cancel/hour",
            setting="RANKBRIDGE_TEAM_INVITATION_CANCELLATIONS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        from .team_management import revoke_invitation
        try:
            with _connect(db_path) as db:
                revoked = revoke_invitation(
                    db, organization_id=principal.organization_id,
                    actor_user_id=principal.actor_user_id,
                    invitation_id=invitation_id,
                )
                if revoked:
                    record_tenant_event(
                        db, principal, action="team.invitation.revoked",
                        resource_type="team_invitation", resource_id=invitation_id,
                    )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if not revoked:
            raise HTTPException(status_code=404, detail="Pending invitation not found.")
        return {"revoked": True}

    @app.post("/auth/invitations/accept", dependencies=auth)
    def accept_team_invitation(
        payload: TeamInvitationAccept,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        _apply_scoped_rate_limit(
            subject_type="user",
            subject_id=principal.actor_user_id,
            bucket="team/invitations-accept/hour",
            setting="RANKBRIDGE_TEAM_INVITATION_ACCEPT_ATTEMPTS_PER_HOUR",
            default=10,
            window_seconds=3600,
        )
        from .team_management import accept_invitation
        from .browser_auth import create_browser_session
        with _connect(db_path) as db:
            user = db.execute(
                "SELECT email FROM users WHERE id = ?", (principal.actor_user_id,)
            ).fetchone()
            if user is None or not user["email"]:
                raise HTTPException(
                    status_code=403,
                    detail="A verified account email is required to accept an invitation.",
                )
            try:
                organization_id = accept_invitation(
                    db, token=payload.token, verified_email=user["email"],
                    user_id=principal.actor_user_id,
                )
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            session, raw_token = create_browser_session(
                db, user_id=principal.actor_user_id,
                organization_id=organization_id,
            )
            record_tenant_event(
                db,
                RequestPrincipal(
                    organization_id=organization_id, scopes=principal.scopes,
                    actor_user_id=principal.actor_user_id,
                ),
                action="team.invitation.accepted",
                resource_type="organization_membership",
                resource_id=principal.actor_user_id,
            )
        response = JSONResponse({
            "accepted": True,
            "organization_id": organization_id,
            "role": session.role,
        })
        response.set_cookie("rb_session", raw_token, **session_cookie_settings())
        response.set_cookie(
            "rb_csrf", session.csrf_token, httponly=False,
            secure=os.getenv("RANKBRIDGE_COOKIE_SECURE", "true").lower() != "false",
            samesite="lax", path="/", max_age=60 * 60 * 24 * 7,
        )
        return response

    @app.patch("/v1/team/members/{target_user_id}", dependencies=auth)
    def update_team_member_role(
        target_user_id: str,
        payload: TeamMemberRoleUpdate,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        _apply_scoped_rate_limit(
            subject_type="organization",
            subject_id=principal.organization_id,
            bucket="team/member-role-changes/hour",
            setting="RANKBRIDGE_TEAM_MEMBER_ROLE_CHANGES_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        from .team_management import change_member_role
        try:
            with _connect(db_path) as db:
                changed = change_member_role(
                    db, organization_id=principal.organization_id,
                    actor_user_id=principal.actor_user_id,
                    target_user_id=target_user_id, new_role=payload.role,
                )
                if changed:
                    record_tenant_event(
                        db, principal, action="team.member.role_changed",
                        resource_type="organization_membership",
                        resource_id=target_user_id, metadata={"role": payload.role},
                    )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if not changed:
            raise HTTPException(status_code=404, detail="Organization member not found.")
        return {"updated": True, "user_id": target_user_id, "role": payload.role}

    @app.delete("/v1/team/members/{target_user_id}", dependencies=auth)
    def remove_team_member(
        target_user_id: str,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        _apply_scoped_rate_limit(
            subject_type="organization",
            subject_id=principal.organization_id,
            bucket="team/member-removals/hour",
            setting="RANKBRIDGE_TEAM_MEMBER_REMOVALS_PER_HOUR",
            default=20,
            window_seconds=3600,
        )
        from .team_management import remove_member
        try:
            with _connect(db_path) as db:
                removed = remove_member(
                    db, organization_id=principal.organization_id,
                    actor_user_id=principal.actor_user_id,
                    target_user_id=target_user_id,
                )
                if removed:
                    record_tenant_event(
                        db, principal, action="team.member.removed",
                        resource_type="organization_membership",
                        resource_id=target_user_id,
                    )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if not removed:
            raise HTTPException(status_code=404, detail="Organization member not found.")
        return {"removed": True, "user_id": target_user_id}

    return app


def run() -> None:
    """Run the local API server; configure RANKBRIDGE_API_KEY first."""
    import uvicorn

    host = os.getenv("RANKBRIDGE_HOST", "127.0.0.1")
    port = int(os.getenv("RANKBRIDGE_PORT", "8000"))
    uvicorn.run("rankbridge.api:app", host=host, port=port)


app = create_app()
