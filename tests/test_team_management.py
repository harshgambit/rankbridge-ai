import sqlite3

import rankbridge.team_management as team_management

import pytest

from rankbridge.team_management import (
    accept_invitation,
    change_member_role,
    create_invitation,
    initialize_team_schema,
    list_team_members,
    remove_member,
    revoke_invitation,
    rotate_invitation_token,
)
from rankbridge.tenancy import create_organization, initialize_tenant_schema


@pytest.fixture
def db(tmp_path):
    connection = sqlite3.connect(tmp_path / "team.sqlite3")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("""
        CREATE TABLE projects (
            id TEXT PRIMARY KEY, name TEXT NOT NULL,
            base_url TEXT NOT NULL, created_at TEXT NOT NULL
        )
    """)
    initialize_tenant_schema(connection)
    initialize_team_schema(connection)
    yield connection
    connection.close()


def make_user(db, subject, email):
    from datetime import datetime, timezone
    user_id = f"user-{subject}"
    db.execute(
        "INSERT INTO users (id, identity_provider, external_subject, email, created_at) "
        "VALUES (?, 'test', ?, ?, ?)",
        (user_id, subject, email, datetime.now(timezone.utc).isoformat()),
    )
    return user_id


def setup_org(db):
    org_id, owner_id = create_organization(
        db, name="Example", identity_provider="test",
        external_subject="owner-subject", email="owner@example.com",
    )
    admin_id = make_user(db, "admin", "admin@example.com")
    member_id = make_user(db, "member", "member@example.com")
    viewer_id = make_user(db, "viewer", "viewer@example.com")
    db.executemany(
        "INSERT INTO memberships (organization_id,user_id,role,created_at) "
        "VALUES (?, ?, ?, 'now')",
        [(org_id, admin_id, "admin"), (org_id, member_id, "member"),
         (org_id, viewer_id, "viewer")],
    )
    return org_id, owner_id, admin_id, member_id, viewer_id


def test_invitation_token_is_hashed_and_acceptance_is_single_use(db):
    org, owner, _, _, _ = setup_org(db)
    invitee = make_user(db, "invitee", "new@example.com")
    invitation_id, token = create_invitation(
        db, organization_id=org, actor_user_id=owner,
        email=" New@Example.com ", role="member",
    )
    row = db.execute(
        "SELECT token_hash, email FROM organization_invitations WHERE id=?",
        (invitation_id,),
    ).fetchone()
    assert token not in row["token_hash"]
    assert row["email"] == "new@example.com"
    assert accept_invitation(
        db, token=token, verified_email="NEW@example.com", user_id=invitee
    ) == org
    with pytest.raises(ValueError, match="invalid"):
        accept_invitation(db, token=token, verified_email="new@example.com", user_id=invitee)


def test_invitation_requires_matching_verified_account_email(db):
    org, owner, _, _, _ = setup_org(db)
    invitee = make_user(db, "invitee", "different@example.com")
    _, token = create_invitation(
        db, organization_id=org, actor_user_id=owner, email="invited@example.com"
    )
    with pytest.raises(PermissionError, match="Verified email"):
        accept_invitation(
            db, token=token, verified_email="invited@example.com", user_id=invitee
        )
    assert db.execute(
        "SELECT accepted_at FROM organization_invitations WHERE token_hash != ''"
    ).fetchone()["accepted_at"] is None


def test_admin_can_invite_members_but_cannot_grant_admin_or_owner(db):
    org, _, admin, _, _ = setup_org(db)
    _, token = create_invitation(
        db, organization_id=org, actor_user_id=admin, email="person@example.com",
        role="viewer",
    )
    assert token
    for role in ("admin", "owner"):
        with pytest.raises(PermissionError):
            create_invitation(
                db, organization_id=org, actor_user_id=admin,
                email=f"{role}@example.com", role=role,
            )


def test_members_cannot_invite_or_list_team(db):
    org, _, _, member, _ = setup_org(db)
    with pytest.raises(PermissionError):
        create_invitation(
            db, organization_id=org, actor_user_id=member,
            email="person@example.com",
        )
    with pytest.raises(PermissionError):
        list_team_members(db, organization_id=org, actor_user_id="not-a-member")


def test_revocation_is_organization_scoped_and_blocks_acceptance(db):
    org, owner, _, _, _ = setup_org(db)
    invitee = make_user(db, "invitee", "person@example.com")
    invitation_id, token = create_invitation(
        db, organization_id=org, actor_user_id=owner, email="person@example.com"
    )
    with pytest.raises(PermissionError):
        revoke_invitation(
            db, organization_id="another-org", actor_user_id=owner,
            invitation_id=invitation_id,
        )
    assert revoke_invitation(
        db, organization_id=org, actor_user_id=owner, invitation_id=invitation_id
    )
    with pytest.raises(ValueError):
        accept_invitation(db, token=token, verified_email="person@example.com", user_id=invitee)


def test_invitation_insert_rechecks_actor_role_atomically(db, monkeypatch):
    org, _, admin, _, _ = setup_org(db)
    # Simulate the actor being demoted after the preliminary authorization read.
    monkeypatch.setattr(team_management, "_actor_role", lambda *args, **kwargs: "owner")
    db.execute(
        "UPDATE memberships SET role = 'member' WHERE organization_id = ? AND user_id = ?",
        (org, admin),
    )
    with pytest.raises(PermissionError, match="Only organization owners"):
        create_invitation(
            db, organization_id=org, actor_user_id=admin,
            email="race@example.com", role="member",
        )
    assert db.execute(
        "SELECT 1 FROM organization_invitations WHERE email = 'race@example.com'"
    ).fetchone() is None


def test_invitation_revocation_rechecks_actor_role_atomically(db, monkeypatch):
    org, owner, admin, _, _ = setup_org(db)
    invitation_id, _ = create_invitation(
        db, organization_id=org, actor_user_id=owner, email="revoke-race@example.com"
    )
    monkeypatch.setattr(team_management, "_actor_role", lambda *args, **kwargs: "owner")
    db.execute(
        "UPDATE memberships SET role = 'member' WHERE organization_id = ? AND user_id = ?",
        (org, admin),
    )
    with pytest.raises(PermissionError, match="Only organization owners"):
        revoke_invitation(
            db, organization_id=org, actor_user_id=admin, invitation_id=invitation_id
        )
    assert db.execute(
        "SELECT revoked_at FROM organization_invitations WHERE id = ?", (invitation_id,)
    ).fetchone()["revoked_at"] is None


def test_invitation_rotation_rechecks_actor_role_atomically(db, monkeypatch):
    org, owner, admin, _, _ = setup_org(db)
    invitation_id, original_token = create_invitation(
        db, organization_id=org, actor_user_id=owner, email="rotate-race@example.com"
    )
    original_hash = db.execute(
        "SELECT token_hash FROM organization_invitations WHERE id = ?", (invitation_id,)
    ).fetchone()["token_hash"]
    monkeypatch.setattr(team_management, "_actor_role", lambda *args, **kwargs: "owner")
    db.execute(
        "UPDATE memberships SET role = 'member' WHERE organization_id = ? AND user_id = ?",
        (org, admin),
    )
    with pytest.raises(PermissionError, match="Only organization owners"):
        rotate_invitation_token(
            db, organization_id=org, actor_user_id=admin, invitation_id=invitation_id
        )
    current_hash = db.execute(
        "SELECT token_hash FROM organization_invitations WHERE id = ?", (invitation_id,)
    ).fetchone()["token_hash"]
    assert current_hash == original_hash
    assert original_token not in current_hash


def test_duplicate_pending_invites_and_existing_members_are_rejected(db):
    org, owner, _, member, _ = setup_org(db)
    with pytest.raises(ValueError, match="already a member"):
        create_invitation(
            db, organization_id=org, actor_user_id=owner,
            email="member@example.com",
        )
    create_invitation(
        db, organization_id=org, actor_user_id=owner, email="new@example.com"
    )
    with pytest.raises(ValueError, match="pending invitation"):
        create_invitation(
            db, organization_id=org, actor_user_id=owner, email="NEW@example.com"
        )


def test_owner_and_admin_role_boundaries_and_last_owner_invariant(db):
    org, owner, admin, member, viewer = setup_org(db)
    with pytest.raises(PermissionError):
        change_member_role(
            db, organization_id=org, actor_user_id=admin,
            target_user_id=member, new_role="admin",
        )
    with pytest.raises(PermissionError):
        remove_member(
            db, organization_id=org, actor_user_id=admin, target_user_id=admin,
        )
    assert change_member_role(
        db, organization_id=org, actor_user_id=owner,
        target_user_id=member, new_role="admin",
    )
    with pytest.raises(ValueError, match="at least one owner"):
        change_member_role(
            db, organization_id=org, actor_user_id=owner,
            target_user_id=owner, new_role="member",
        )
    # Promote another member to owner, then safely demote the original owner.
    assert change_member_role(
        db, organization_id=org, actor_user_id=owner,
        target_user_id=viewer, new_role="owner",
    )
    assert change_member_role(
        db, organization_id=org, actor_user_id=owner,
        target_user_id=owner, new_role="member",
    )


def test_team_listing_and_removal_are_tenant_scoped(db):
    org, owner, _, member, _ = setup_org(db)
    rows = list_team_members(db, organization_id=org, actor_user_id=owner)
    assert {row["user_id"] for row in rows} == {owner, member, "user-admin", "user-viewer"}
    assert remove_member(
        db, organization_id=org, actor_user_id=owner, target_user_id=member
    )
    with pytest.raises(PermissionError):
        remove_member(
            db, organization_id="other-org", actor_user_id=owner, target_user_id=member
        )
