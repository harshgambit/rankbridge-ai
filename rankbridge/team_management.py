"""Organization invitations and membership administration.

Invitation acceptance must be called only after the identity provider has
verified the user's email. Raw invitation tokens are returned once and never
persisted. These primitives do not send email or implement HTTP authorization.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

ROLES = {"owner", "admin", "member", "viewer"}
INVITATION_TTL_DAYS = 7


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.isoformat()


def _email(value: str) -> str:
    normalized = value.strip().casefold()
    if len(normalized) > 254 or normalized.count("@") != 1:
        raise ValueError("A valid invitation email address is required.")
    local, domain = normalized.split("@", 1)
    if not local or not domain or "." not in domain or any(c.isspace() for c in normalized):
        raise ValueError("A valid invitation email address is required.")
    return normalized


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def initialize_team_schema(db: sqlite3.Connection) -> None:
    """Create invitation storage; tenant identity tables must already exist."""
    db.executescript("""
        CREATE TABLE IF NOT EXISTS organization_invitations (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            email TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'member', 'viewer')),
            token_hash TEXT NOT NULL UNIQUE,
            invited_by_user_id TEXT NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            accepted_at TEXT,
            accepted_by_user_id TEXT REFERENCES users(id),
            revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_org_invitations_org
            ON organization_invitations(organization_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_org_invitations_email
            ON organization_invitations(email, expires_at);
    """)


def _actor_role(db: sqlite3.Connection, *, organization_id: str, actor_user_id: str) -> str:
    row = db.execute(
        "SELECT role FROM memberships WHERE organization_id = ? AND user_id = ?",
        (organization_id, actor_user_id),
    ).fetchone()
    if row is None:
        raise PermissionError("You are not a member of this organization.")
    return row["role"]


def _authorize_role_assignment(actor_role: str, target_role: str) -> None:
    if actor_role not in {"owner", "admin"}:
        raise PermissionError("Only organization owners and admins can manage the team.")
    if target_role not in ROLES:
        raise ValueError("Unsupported organization role.")
    if actor_role == "admin" and target_role in {"owner", "admin"}:
        raise PermissionError("Only an owner can grant owner or admin privileges.")


def create_invitation(
    db: sqlite3.Connection,
    *,
    organization_id: str,
    actor_user_id: str,
    email: str,
    role: str = "member",
    ttl_days: int = INVITATION_TTL_DAYS,
) -> tuple[str, str]:
    """Create a pending invitation and return its ID and one-time raw token."""
    normalized_email = _email(email)
    if not 1 <= ttl_days <= INVITATION_TTL_DAYS:
        raise ValueError("Invitation lifetime must be between 1 and 7 days.")
    actor_role = _actor_role(
        db, organization_id=organization_id, actor_user_id=actor_user_id
    )
    _authorize_role_assignment(actor_role, role)
    existing_user = db.execute(
        "SELECT id FROM users WHERE lower(email) = ?", (normalized_email,)
    ).fetchone()
    if existing_user and db.execute(
        "SELECT 1 FROM memberships WHERE organization_id = ? AND user_id = ?",
        (organization_id, existing_user["id"]),
    ).fetchone():
        raise ValueError("This user is already a member of the organization.")
    pending = db.execute(
        """SELECT 1 FROM organization_invitations
           WHERE organization_id = ? AND email = ? AND accepted_at IS NULL
             AND revoked_at IS NULL AND expires_at > ?""",
        (organization_id, normalized_email, _stamp(_now())),
    ).fetchone()
    if pending:
        raise ValueError("A pending invitation already exists for this email.")
    invitation_id = str(uuid.uuid4())
    token = secrets.token_urlsafe(32)
    now = _now()
    # Keep authorization, duplicate checks, and insertion in one conditional
    # write. SQLite serializes writers, so a competing invite cannot pass the
    # pending-invitation predicate after the first insert commits.
    with db:
        cursor = db.execute(
            """INSERT INTO organization_invitations
               (id, organization_id, email, role, token_hash, invited_by_user_id,
                created_at, expires_at)
               SELECT ?, ?, ?, ?, ?, ?, ?, ?
               WHERE EXISTS (
                   SELECT 1 FROM memberships AS actor
                   WHERE actor.organization_id = ?
                     AND actor.user_id = ?
                     AND actor.role IN ('owner', 'admin')
                     AND (actor.role = 'owner' OR ? NOT IN ('owner', 'admin'))
               )
               AND NOT EXISTS (
                   SELECT 1 FROM organization_invitations AS pending
                   WHERE pending.organization_id = ?
                     AND pending.email = ?
                     AND pending.accepted_at IS NULL
                     AND pending.revoked_at IS NULL
                     AND pending.expires_at > ?
               )
               AND NOT EXISTS (
                   SELECT 1 FROM users AS existing
                   JOIN memberships AS member
                     ON member.user_id = existing.id
                   WHERE member.organization_id = ?
                     AND lower(existing.email) = ?
               )""",
            (invitation_id, organization_id, normalized_email, role,
             _token_hash(token), actor_user_id, _stamp(now),
             _stamp(now + timedelta(days=ttl_days)),
             organization_id, actor_user_id, role,
             organization_id, normalized_email, _stamp(now),
             organization_id, normalized_email),
        )
    if cursor.rowcount != 1:
        current_actor = db.execute(
            "SELECT role FROM memberships WHERE organization_id = ? AND user_id = ?",
            (organization_id, actor_user_id),
        ).fetchone()
        if current_actor is None or current_actor["role"] not in {"owner", "admin"}:
            raise PermissionError("Only organization owners and admins can manage the team.")
        if current_actor["role"] == "admin" and role in {"owner", "admin"}:
            raise PermissionError("Only an owner can grant owner or admin privileges.")
        existing_member = db.execute(
            """SELECT 1 FROM users u JOIN memberships m ON m.user_id = u.id
               WHERE m.organization_id = ? AND lower(u.email) = ?""",
            (organization_id, normalized_email),
        ).fetchone()
        if existing_member:
            raise ValueError("This user is already a member of the organization.")
        raise ValueError("A pending invitation already exists or invitation state changed.")
    return invitation_id, token


def accept_invitation(
    db: sqlite3.Connection, *, token: str, verified_email: str, user_id: str
) -> str:
    """Accept a single-use invitation for an identity-provider-verified email."""
    if not isinstance(token, str) or not token or len(token) > 512:
        raise ValueError("Invitation is invalid, expired, or already used.")
    normalized_email = _email(verified_email)
    user = db.execute(
        "SELECT email FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if user is None or not user["email"] or _email(user["email"]) != normalized_email:
        raise PermissionError("Verified email does not match the account email.")
    now = _stamp(_now())
    with db:
        invitation = db.execute(
            """SELECT id, organization_id, email, role FROM organization_invitations
               WHERE token_hash = ? AND accepted_at IS NULL AND revoked_at IS NULL
                 AND expires_at > ?""",
            (_token_hash(token), now),
        ).fetchone()
        if invitation is None or invitation["email"] != normalized_email:
            raise ValueError("Invitation is invalid, expired, or already used.")
        updated = db.execute(
            """UPDATE organization_invitations SET accepted_at = ?, accepted_by_user_id = ?
               WHERE id = ? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > ?""",
            (now, user_id, invitation["id"], now),
        )
        if updated.rowcount != 1:
            raise ValueError("Invitation is invalid, expired, or already used.")
        try:
            db.execute(
                """INSERT INTO memberships (organization_id, user_id, role, created_at)
                   VALUES (?, ?, ?, ?)""",
                (invitation["organization_id"], user_id, invitation["role"], now),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError("This account is already a member of the organization.") from exc
    return invitation["organization_id"]


def revoke_invitation(
    db: sqlite3.Connection, *, organization_id: str, actor_user_id: str,
    invitation_id: str,
) -> bool:
    """Revoke a pending invitation within the actor's own organization."""
    actor_role = _actor_role(
        db, organization_id=organization_id, actor_user_id=actor_user_id
    )
    if actor_role not in {"owner", "admin"}:
        raise PermissionError("Only organization owners and admins can revoke invitations.")
    with db:
        cursor = db.execute(
            """UPDATE organization_invitations SET revoked_at = ?
               WHERE id = ? AND organization_id = ? AND accepted_at IS NULL
                 AND revoked_at IS NULL
                 AND EXISTS (
                     SELECT 1 FROM memberships AS actor
                     WHERE actor.organization_id = ?
                       AND actor.user_id = ? AND actor.role IN ('owner', 'admin')
                 )""",
            (_stamp(_now()), invitation_id, organization_id,
             organization_id, actor_user_id),
        )
    if cursor.rowcount != 1:
        current_actor = db.execute(
            "SELECT role FROM memberships WHERE organization_id = ? AND user_id = ?",
            (organization_id, actor_user_id),
        ).fetchone()
        if current_actor is None or current_actor["role"] not in {"owner", "admin"}:
            raise PermissionError("Only organization owners and admins can revoke invitations.")
    return cursor.rowcount == 1


def list_team_members(
    db: sqlite3.Connection, *, organization_id: str, actor_user_id: str
) -> list[dict[str, str]]:
    """Return only the current organization's member identities and roles."""
    _actor_role(db, organization_id=organization_id, actor_user_id=actor_user_id)
    rows = db.execute(
        """SELECT u.id AS user_id, u.email, m.role, m.created_at
           FROM memberships m JOIN users u ON u.id = m.user_id
           WHERE m.organization_id = ? ORDER BY m.created_at, u.id""",
        (organization_id,),
    ).fetchall()
    return [
        {"user_id": row["user_id"], "email": row["email"] or "",
         "role": row["role"], "created_at": row["created_at"]}
        for row in rows
    ]


def change_member_role(
    db: sqlite3.Connection, *, organization_id: str, actor_user_id: str,
    target_user_id: str, new_role: str,
) -> bool:
    """Change a member role without allowing admins to promote privileged roles."""
    actor_role = _actor_role(
        db, organization_id=organization_id, actor_user_id=actor_user_id
    )
    _authorize_role_assignment(actor_role, new_role)
    target = db.execute(
        "SELECT role FROM memberships WHERE organization_id = ? AND user_id = ?",
        (organization_id, target_user_id),
    ).fetchone()
    if target is None:
        return False
    if target["role"] == "owner" and actor_role != "owner":
        raise PermissionError("Only an owner can change another owner's role.")
    # Recheck the actor's authority and last-owner invariant in the UPDATE
    # itself. SQLite serializes writers, so concurrent demotions cannot both
    # observe the same pre-update owner count and remove the final owner.
    with db:
        cursor = db.execute(
            """UPDATE memberships
               SET role = ?
               WHERE organization_id = ? AND user_id = ?
                 AND EXISTS (
                     SELECT 1 FROM memberships AS actor
                     WHERE actor.organization_id = ?
                       AND actor.user_id = ? AND actor.role = ?
                 )
                 AND (? = 'owner' OR memberships.role NOT IN ('owner', 'admin'))
                 AND (
                     memberships.role <> 'owner'
                     OR ? = 'owner'
                     OR (SELECT COUNT(*) FROM memberships AS owners
                         WHERE owners.organization_id = memberships.organization_id
                           AND owners.role = 'owner') > 1
                 )""",
            (new_role, organization_id, target_user_id,
             organization_id, actor_user_id, actor_role, actor_role, new_role),
        )
    if cursor.rowcount != 1:
        raise ValueError(
            "Membership changed or the organization must retain at least one owner."
        )
    return True


def remove_member(
    db: sqlite3.Connection, *, organization_id: str, actor_user_id: str,
    target_user_id: str,
) -> bool:
    """Remove a member while preserving the last owner and role boundaries."""
    actor_role = _actor_role(
        db, organization_id=organization_id, actor_user_id=actor_user_id
    )
    if actor_role not in {"owner", "admin"}:
        raise PermissionError("Only organization owners and admins can remove members.")
    target = db.execute(
        "SELECT role FROM memberships WHERE organization_id = ? AND user_id = ?",
        (organization_id, target_user_id),
    ).fetchone()
    if target is None:
        return False
    if target["role"] in {"owner", "admin"} and actor_role != "owner":
        raise PermissionError("Only an owner can remove an owner or admin.")
    # Apply actor authorization and the last-owner rule atomically with DELETE.
    with db:
        cursor = db.execute(
            """DELETE FROM memberships
               WHERE organization_id = ? AND user_id = ?
                 AND EXISTS (
                     SELECT 1 FROM memberships AS actor
                     WHERE actor.organization_id = ?
                       AND actor.user_id = ? AND actor.role = ?
                 )
                 AND (? = 'owner' OR memberships.role NOT IN ('owner', 'admin'))
                 AND (
                     memberships.role <> 'owner'
                     OR (SELECT COUNT(*) FROM memberships AS owners
                         WHERE owners.organization_id = memberships.organization_id
                           AND owners.role = 'owner') > 1
                 )""",
            (organization_id, target_user_id,
             organization_id, actor_user_id, actor_role, actor_role),
        )
    if cursor.rowcount != 1:
        raise ValueError(
            "Membership changed or the organization must retain at least one owner."
        )
    return True



def rotate_invitation_token(
    db: sqlite3.Connection, *, organization_id: str, actor_user_id: str,
    invitation_id: str,
) -> tuple[str, str, str, str]:
    """Rotate an active invitation token without extending its original expiry.

    The previous token hash is replaced atomically. The raw replacement token
    is returned once and is never persisted.
    """
    actor_role = _actor_role(
        db, organization_id=organization_id, actor_user_id=actor_user_id
    )
    if actor_role not in {"owner", "admin"}:
        raise PermissionError("Only organization owners and admins can resend invitations.")
    now = _stamp(_now())
    token = secrets.token_urlsafe(32)
    with db:
        invitation = db.execute(
            """SELECT email, role, expires_at, token_hash FROM organization_invitations
               WHERE id = ? AND organization_id = ? AND accepted_at IS NULL
                 AND revoked_at IS NULL AND expires_at > ?""",
            (invitation_id, organization_id, now),
        ).fetchone()
        if invitation is None:
            raise ValueError("Invitation is invalid, expired, revoked, or already used.")
        if actor_role == "admin" and invitation["role"] in {"owner", "admin"}:
            raise PermissionError("Only an owner can resend an owner or admin invitation.")
        updated = db.execute(
            """UPDATE organization_invitations SET token_hash = ?
               WHERE id = ? AND organization_id = ? AND token_hash = ?
                 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > ?
                 AND EXISTS (
                     SELECT 1 FROM memberships AS actor
                     WHERE actor.organization_id = ?
                       AND actor.user_id = ?
                       AND actor.role IN ('owner', 'admin')
                       AND (actor.role = 'owner' OR organization_invitations.role NOT IN ('owner', 'admin'))
                 )""",
            (_token_hash(token), invitation_id, organization_id,
             invitation["token_hash"], now, organization_id, actor_user_id),
        )
        if updated.rowcount != 1:
            current_actor = db.execute(
                "SELECT role FROM memberships WHERE organization_id = ? AND user_id = ?",
                (organization_id, actor_user_id),
            ).fetchone()
            if current_actor is None or current_actor["role"] not in {"owner", "admin"}:
                raise PermissionError("Only organization owners and admins can resend invitations.")
            if current_actor["role"] == "admin" and invitation["role"] in {"owner", "admin"}:
                raise PermissionError("Only an owner can resend an owner or admin invitation.")
            raise ValueError("Invitation is invalid, expired, revoked, or already used.")
    return token, invitation["email"], invitation["role"], invitation["expires_at"]
