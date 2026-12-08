# Organization team management

RankBridge exposes organization-scoped team operations to authenticated browser
sessions. These endpoints require the session cookie and, for every unsafe
request, the matching `X-CSRF-Token` header.

## Invitation flow

1. An organization owner or admin creates an invitation with
   `POST /v1/team/invitations`.
2. RankBridge stores only a SHA-256 token hash. The raw token is returned once
   in the response and expires within seven days.
3. The trusted administrator delivers the token to the invitee. Email delivery
   is not built in; the API response explicitly reports `delivery: manual`.
   If the message is lost, an owner or admin can call
   `POST /v1/team/invitations/{invitation_id}/resend`. This rotates the token,
   immediately invalidates the previous token, and preserves the original
   expiry timestamp. Resending is covered by the same per-organization hourly
   invitation limit as creation.
4. The invitee signs in through the configured OIDC provider and submits the
   token to `POST /auth/invitations/accept`.
5. Acceptance checks the verified email already stored for the authenticated
   OIDC account, consumes the invitation once, creates the membership, and
   replaces the browser session with one scoped to the invited organization.

A token is invalid if it is expired, revoked, already accepted, or presented
by an account with a different verified email.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/v1/team/members` | List members in the current organization |
| POST | `/v1/team/invitations` | Create an invitation |
| POST | `/v1/team/invitations/{invitation_id}/resend` | Rotate and reissue a pending invitation token |
| DELETE | `/v1/team/invitations/{invitation_id}` | Revoke a pending invitation |
| POST | `/auth/invitations/accept` | Accept an invitation and switch workspace |
| PATCH | `/v1/team/members/{user_id}` | Change a member's role |
| DELETE | `/v1/team/members/{user_id}` | Remove a member |

Invitation creation accepts `email` and an optional `role` (defaults to
`member`). The response includes the invitation ID, one-time token, expiry
timestamp, role, and the manual-delivery status. Treat the token like a
password: do not put it in logs, public issue trackers, or analytics.

## Role boundaries

- Owners can invite any supported role, change roles, and remove admins/owners.
- Admins can invite and manage members/viewers, but cannot grant or remove
  owner/admin privileges.
- Members and viewers cannot manage the team.
- An organization must retain at least one owner.
- All membership operations are scoped to the authenticated session's
  organization; foreign organization resources are not disclosed.

## Operational limitation

This is the invitation and membership API foundation, not a complete hosted
onboarding service. There is no email provider integration; resend is a manual token-rotation
workflow, not automatic email delivery. Invitation creation is additionally throttled per organization using the
`RANKBRIDGE_TEAM_INVITATIONS_PER_HOUR` fixed-window limit (default: 10). The
limit is enforced by the configured SQLite or Redis rate-limit backend and
returns HTTP 429 with `Retry-After` when exceeded. Hosted deployments should
still add a trusted delivery provider and operational monitoring before public
launch.
