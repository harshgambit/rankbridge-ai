from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.browser_auth import create_browser_session
from rankbridge.tenancy import create_organization


API_KEY = "team-management-test-key-with-at-least-24"


def make_client(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "validate_public_url", lambda value: value)
    app = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "team-api.sqlite3"),
    )
    return TestClient(app)


def add_user(db, subject, email, organization_id=None, role="member"):
    user_id = f"user-{subject}"
    db.execute(
        "INSERT INTO users (id, identity_provider, external_subject, email, created_at) "
        "VALUES (?, 'test-idp', ?, ?, 'now')",
        (user_id, subject, email),
    )
    if organization_id:
        db.execute(
            "INSERT INTO memberships (organization_id,user_id,role,created_at) "
            "VALUES (?, ?, ?, 'now')",
            (organization_id, user_id, role),
        )
    return user_id


def make_session(client, user_id, organization_id):
    with api._connect(client.app.state.database_path) as db:
        session, token = create_browser_session(
            db, user_id=user_id, organization_id=organization_id,
        )
    return session, {"rb_session": token, "rb_csrf": session.csrf_token}


def setup_workspace(client):
    with api._connect(client.app.state.database_path) as db:
        org, owner = create_organization(
            db, name="Team workspace", identity_provider="test-idp",
            external_subject="owner", email="owner@example.test",
        )
        admin = add_user(db, "admin", "admin@example.test", org, "admin")
        member = add_user(db, "member", "member@example.test", org, "member")
    return org, owner, admin, member


def test_team_invitation_acceptance_switches_to_invited_workspace(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    org, owner, _, _ = setup_workspace(client)
    owner_session, owner_cookies = make_session(client, owner, org)
    created = client.post(
        "/v1/team/invitations", cookies=owner_cookies,
        headers={"X-CSRF-Token": owner_session.csrf_token},
        json={"email": "new-member@example.test", "role": "viewer"},
    )
    assert created.status_code == 201
    body = created.json()
    assert body["delivery"] == "manual"
    assert body["token"]

    with api._connect(client.app.state.database_path) as db:
        personal_org, invitee = create_organization(
            db, name="Personal", identity_provider="test-idp",
            external_subject="invitee", email="new-member@example.test",
        )
    invitee_session, invitee_cookies = make_session(client, invitee, personal_org)
    accepted = client.post(
        "/auth/invitations/accept", cookies=invitee_cookies,
        headers={"X-CSRF-Token": invitee_session.csrf_token},
        json={"token": body["token"]},
    )
    assert accepted.status_code == 200
    assert accepted.json() == {
        "accepted": True, "organization_id": org, "role": "viewer"
    }
    switched_cookies = {
        "rb_session": accepted.cookies.get("rb_session"),
        "rb_csrf": accepted.cookies.get("rb_csrf"),
    }
    members = client.get("/v1/team/members", cookies=switched_cookies)
    assert members.status_code == 200
    assert any(row["user_id"] == invitee and row["role"] == "viewer"
               for row in members.json()["members"])
    replay = client.post(
        "/auth/invitations/accept", cookies=invitee_cookies,
        headers={"X-CSRF-Token": invitee_session.csrf_token},
        json={"token": body["token"]},
    )
    assert replay.status_code == 400


def test_team_api_enforces_role_permissions_and_csrf(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    org, owner, admin, member = setup_workspace(client)
    owner_session, owner_cookies = make_session(client, owner, org)
    admin_session, admin_cookies = make_session(client, admin, org)
    member_session, member_cookies = make_session(client, member, org)

    no_csrf = client.post(
        "/v1/team/invitations", cookies=owner_cookies,
        json={"email": "person@example.test"},
    )
    assert no_csrf.status_code == 403

    admin_invite = client.post(
        "/v1/team/invitations", cookies=admin_cookies,
        headers={"X-CSRF-Token": admin_session.csrf_token},
        json={"email": "person@example.test", "role": "member"},
    )
    assert admin_invite.status_code == 201

    admin_promotion = client.patch(
        f"/v1/team/members/{member}", cookies=admin_cookies,
        headers={"X-CSRF-Token": admin_session.csrf_token},
        json={"role": "admin"},
    )
    assert admin_promotion.status_code == 403

    member_invite = client.post(
        "/v1/team/invitations", cookies=member_cookies,
        headers={"X-CSRF-Token": member_session.csrf_token},
        json={"email": "another@example.test"},
    )
    assert member_invite.status_code == 403

    promoted = client.patch(
        f"/v1/team/members/{member}", cookies=owner_cookies,
        headers={"X-CSRF-Token": owner_session.csrf_token},
        json={"role": "admin"},
    )
    assert promoted.status_code == 200
    removed = client.delete(
        f"/v1/team/members/{member}", cookies=owner_cookies,
        headers={"X-CSRF-Token": owner_session.csrf_token},
    )
    assert removed.status_code == 200


def test_team_api_does_not_expose_other_organizations(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    org, owner, _, _ = setup_workspace(client)
    with api._connect(client.app.state.database_path) as db:
        other_org, other_owner = create_organization(
            db, name="Other workspace", identity_provider="test-idp",
            external_subject="other-owner", email="other@example.test",
        )
    session, cookies = make_session(client, owner, org)
    hidden = client.patch(
        f"/v1/team/members/{other_owner}", cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"role": "viewer"},
    )
    assert hidden.status_code == 404
    listed = client.get("/v1/team/members", cookies=cookies)
    assert listed.status_code == 200
    assert all(row["user_id"] != other_owner for row in listed.json()["members"])


def test_team_invitation_creation_is_rate_limited_per_organization(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_TEAM_INVITATIONS_PER_HOUR", "2")
    client = make_client(tmp_path, monkeypatch)
    org, owner, _, _ = setup_workspace(client)
    session, cookies = make_session(client, owner, org)
    headers = {"X-CSRF-Token": session.csrf_token}

    for address in ("first@example.test", "second@example.test"):
        response = client.post(
            "/v1/team/invitations", cookies=cookies, headers=headers,
            json={"email": address},
        )
        assert response.status_code == 201
        assert response.headers["X-Team-Invitation-RateLimit-Limit"] == "2"

    blocked = client.post(
        "/v1/team/invitations", cookies=cookies, headers=headers,
        json={"email": "third@example.test"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0



def test_team_invitation_resend_rotates_token_without_extending_expiry(tmp_path, monkeypatch):
    import hashlib

    client = make_client(tmp_path, monkeypatch)
    org, owner, _, _ = setup_workspace(client)
    session, cookies = make_session(client, owner, org)
    headers = {"X-CSRF-Token": session.csrf_token}

    created = client.post(
        "/v1/team/invitations", cookies=cookies, headers=headers,
        json={"email": "resend@example.test"},
    )
    assert created.status_code == 201
    original = created.json()

    resent = client.post(
        f"/v1/team/invitations/{original['invitation_id']}/resend",
        cookies=cookies, headers=headers,
    )
    assert resent.status_code == 200
    replacement = resent.json()
    assert replacement["token"] != original["token"]
    assert replacement["email"] == original["email"]
    assert replacement["role"] == original["role"]
    assert replacement["expires_at"] == original["expires_at"]
    assert replacement["delivery"] == "manual"

    with api._connect(client.app.state.database_path) as db:
        row = db.execute(
            "SELECT token_hash, expires_at FROM organization_invitations WHERE id = ?",
            (original["invitation_id"],),
        ).fetchone()
    assert row["token_hash"] == hashlib.sha256(
        replacement["token"].encode("utf-8")
    ).hexdigest()
    assert row["token_hash"] != hashlib.sha256(
        original["token"].encode("utf-8")
    ).hexdigest()
    assert row["expires_at"] == original["expires_at"]


def test_team_invitation_resend_is_rate_limited(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_TEAM_INVITATIONS_PER_HOUR", "1")
    client = make_client(tmp_path, monkeypatch)
    org, owner, _, _ = setup_workspace(client)
    session, cookies = make_session(client, owner, org)
    headers = {"X-CSRF-Token": session.csrf_token}
    created = client.post(
        "/v1/team/invitations", cookies=cookies, headers=headers,
        json={"email": "limited-resend@example.test"},
    )
    assert created.status_code == 201

    blocked = client.post(
        f"/v1/team/invitations/{created.json()['invitation_id']}/resend",
        cookies=cookies, headers=headers,
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0

def test_team_invitation_resend_rejects_a_concurrent_token_rotation(tmp_path, monkeypatch):
    from rankbridge.team_management import rotate_invitation_token

    client = make_client(tmp_path, monkeypatch)
    org, owner, _, _ = setup_workspace(client)
    session, cookies = make_session(client, owner, org)
    created = client.post(
        "/v1/team/invitations", cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"email": "race-resend@example.test"},
    )
    assert created.status_code == 201
    invitation_id = created.json()["invitation_id"]
    database_path = client.app.state.database_path
    # WAL lets the competing writer commit while this connection holds its read snapshot.
    with api._connect(database_path) as setup_db:
        setup_db.execute("PRAGMA journal_mode = WAL")

    class ConcurrentRotation:
        def __init__(self, connection):
            self.connection = connection
            self.rotated = False

        def __enter__(self):
            self.connection.__enter__()
            return self

        def __exit__(self, *args):
            return self.connection.__exit__(*args)

        def execute(self, sql, parameters=()):
            result = self.connection.execute(sql, parameters)
            if (
                not self.rotated
                and "SELECT email, role, expires_at, token_hash" in sql
            ):
                self.rotated = True
                with api._connect(database_path) as competing_db:
                    competing_db.execute(
                        "UPDATE organization_invitations SET token_hash = ? WHERE id = ?",
                        ("concurrent-rotation", invitation_id),
                    )
            return result

    with api._connect(database_path) as db:
        racing_db = ConcurrentRotation(db)
        import pytest
        with pytest.raises(ValueError, match="invalid, expired, revoked, or already used"):
            rotate_invitation_token(
                racing_db,
                organization_id=org,
                actor_user_id=owner,
                invitation_id=invitation_id,
            )

    with api._connect(database_path) as db:
        row = db.execute(
            "SELECT token_hash FROM organization_invitations WHERE id = ?",
            (invitation_id,),
        ).fetchone()
    assert row["token_hash"] == "concurrent-rotation"


def test_team_member_role_changes_are_rate_limited(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_TEAM_MEMBER_ROLE_CHANGES_PER_HOUR", "1")
    client = make_client(tmp_path, monkeypatch)
    org, owner, _, member = setup_workspace(client)
    session, cookies = make_session(client, owner, org)
    headers = {"X-CSRF-Token": session.csrf_token}

    first = client.patch(
        f"/v1/team/members/{member}", cookies=cookies, headers=headers,
        json={"role": "viewer"},
    )
    assert first.status_code == 200

    blocked = client.patch(
        f"/v1/team/members/{member}", cookies=cookies, headers=headers,
        json={"role": "member"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


def test_team_member_removals_are_rate_limited(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_TEAM_MEMBER_REMOVALS_PER_HOUR", "1")
    client = make_client(tmp_path, monkeypatch)
    org, owner, _, member = setup_workspace(client)
    with api._connect(client.app.state.database_path) as db:
        second_member = add_user(
            db, "second-removal-target", "second-removal@example.test",
            org, "member",
        )
    session, cookies = make_session(client, owner, org)
    headers = {"X-CSRF-Token": session.csrf_token}

    first = client.delete(
        f"/v1/team/members/{member}", cookies=cookies, headers=headers,
    )
    assert first.status_code == 200

    blocked = client.delete(
        f"/v1/team/members/{second_member}", cookies=cookies, headers=headers,
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0

def test_team_invitation_accept_attempts_are_rate_limited_per_user(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_TEAM_INVITATION_ACCEPT_ATTEMPTS_PER_HOUR", "1")
    client = make_client(tmp_path, monkeypatch)
    org, owner, _, _ = setup_workspace(client)
    with api._connect(client.app.state.database_path) as db:
        personal_org, invitee = create_organization(
            db, name="Personal", identity_provider="test-idp",
            external_subject="rate-limited-invitee",
            email="rate-limited-invitee@example.test",
        )
    session, cookies = make_session(client, invitee, personal_org)
    headers = {"X-CSRF-Token": session.csrf_token}

    first = client.post(
        "/auth/invitations/accept", cookies=cookies, headers=headers,
        json={"token": "invalid-invitation-token"},
    )
    assert first.status_code == 400

    blocked = client.post(
        "/auth/invitations/accept", cookies=cookies, headers=headers,
        json={"token": "another-invalid-invitation-token"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0

def test_team_invitation_cancellations_are_rate_limited_per_organization(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_TEAM_INVITATION_CANCELLATIONS_PER_HOUR", "1")
    client = make_client(tmp_path, monkeypatch)
    org, owner, _, _ = setup_workspace(client)
    session, cookies = make_session(client, owner, org)
    headers = {"X-CSRF-Token": session.csrf_token}
    created = client.post(
        "/v1/team/invitations", cookies=cookies, headers=headers,
        json={"email": "cancel-limit@example.test"},
    )
    assert created.status_code == 201
    invitation_id = created.json()["invitation_id"]

    first = client.delete(
        f"/v1/team/invitations/{invitation_id}", cookies=cookies, headers=headers,
    )
    assert first.status_code == 200

    blocked = client.delete(
        f"/v1/team/invitations/{invitation_id}", cookies=cookies, headers=headers,
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0

