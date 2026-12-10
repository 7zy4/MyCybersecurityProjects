"""The client team's say over a provider's access. Linking is recorded in both teams; a person the client withdrew cannot
simply be granted again by the provider until the server operator links the two teams again; unlinking ends every grant;
and each client team learns, at most once an hour per person, that a provider member read its overview."""

import json

import pytest

from socify import mssp
from socify.db import get_db, transaction
from tests.security import test_mssp_isolation as isolation
from tests.security.test_mssp_isolation import _grant, _sign_in

# The provider and client teams of the isolation tests, shared as the same fixture.
mssp_setup = isolation.mssp_setup


def _audits(database, action, workspace):
    return [
        json.loads(row[0])
        for row in database.execute(
            "SELECT details FROM security_audit_logs WHERE action = ? AND resource_type = 'mssp_tenant' AND workspace_id = ? ORDER BY id", (action, workspace)
        )
    ]


def _withdraw_by_client(app, grant_id):
    with app.app_context(), transaction():
        grant = get_db().execute("SELECT * FROM tenant_grants WHERE id = ?", (grant_id,)).fetchone()
        mssp.revoke(grant, None, origin="client", reason="Withdrawn by the client team")


def test_linking_is_recorded_in_both_teams(mssp_setup, database):
    for workspace in (mssp_setup["provider"], 1):
        assert _audits(database, "link", workspace) == [{"provider_workspace_id": mssp_setup["provider"]}]


def test_a_person_the_client_withdrew_is_granted_again_only_after_the_operator_links_again(app, client, mssp_setup, database):
    grant_id = _grant(client, app, mssp_setup).json["id"]
    _withdraw_by_client(app, grant_id)
    assert database.execute("SELECT withdrawn_by_client FROM tenant_grants WHERE id = ?", (grant_id,)).fetchone()[0] == 1
    refused = _grant(client, app, mssp_setup)
    assert refused.status_code == 409 and refused.json["error"]["code"] == "GRANT_WITHDRAWN_BY_CLIENT"
    # The operator links the two teams again: the client's withdrawal is lifted, and both teams see that it was.
    with app.app_context():
        mssp.link(get_db(), mssp_setup["provider"], 1)
        get_db().commit()
    assert _audits(database, "link", 1)[-1] == {"provider_workspace_id": mssp_setup["provider"], "client_withdrawals_cleared": 1}
    assert _grant(client, app, mssp_setup).status_code == 201


@pytest.mark.parametrize("origin", ["provider", "member_deactivated", "unlink"])
def test_a_grant_ended_on_the_provider_side_can_be_granted_again(app, client, mssp_setup, database, origin):
    grant_id = _grant(client, app, mssp_setup).json["id"]
    with app.app_context(), transaction():
        mssp.revoke(get_db().execute("SELECT * FROM tenant_grants WHERE id = ?", (grant_id,)).fetchone(), mssp_setup["manager"], origin=origin)
    assert database.execute("SELECT withdrawn_by_client FROM tenant_grants WHERE id = ?", (grant_id,)).fetchone()[0] == 0
    assert _grant(client, app, mssp_setup).status_code == 201


def test_unlinking_ends_every_grant_and_is_recorded_in_both_teams(app, client, mssp_setup, database):
    grant_id = _grant(client, app, mssp_setup).json["id"]
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert client.post("/api/mssp/switch", json={"workspace_id": 1}).status_code == 200
    with app.app_context(), transaction():
        assert mssp.unlink(mssp_setup["provider"], 1) == 1
    # The linked account's session ended with its grant.
    assert client.get("/api/cases").status_code == 401
    row = database.execute("SELECT revoked_at, withdrawn_by_client FROM tenant_grants WHERE id = ?", (grant_id,)).fetchone()
    assert row["revoked_at"] is not None and row["withdrawn_by_client"] == 0
    assert database.execute("SELECT COUNT(*) FROM mssp_tenants WHERE provider_workspace_id = ?", (mssp_setup["provider"],)).fetchone()[0] == 0
    for workspace in (mssp_setup["provider"], 1):
        assert _audits(database, "unlink", workspace) == [{"provider_workspace_id": mssp_setup["provider"], "grants_revoked": 1}]
        assert [details["origin"] for details in _audits(database, "revoke", workspace)] == ["unlink"]
    # The provider team serves no client any more, so its manager has no grants to hand out.
    refused = _grant(client, app, mssp_setup)
    assert refused.status_code == 403 and refused.json["error"]["code"] == "PERMISSION_DENIED"
    with app.app_context(), transaction(), pytest.raises(ValueError):
        mssp.unlink(mssp_setup["provider"], 1)


def test_the_client_learns_once_an_hour_that_a_provider_member_read_its_overview(app, client, mssp_setup, database):
    grant_id = _grant(client, app, mssp_setup).json["id"]
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    for _ in range(3):
        assert client.get("/api/mssp/overview").status_code == 200
    rows = database.execute(
        "SELECT actor_id, workspace_id, details FROM security_audit_logs WHERE action = 'overview' AND resource_type = 'mssp_tenant'"
    ).fetchall()
    assert [(row["actor_id"], row["workspace_id"], json.loads(row["details"])) for row in rows] == [
        (mssp_setup["analyst"], 1, {"home_user_id": mssp_setup["analyst"], "grant_id": grant_id})
    ]
    database.execute("UPDATE security_audit_logs SET created_at = '2020-01-01T00:00:00.000000Z' WHERE action = 'overview'")
    assert client.get("/api/mssp/overview").status_code == 200
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'overview'").fetchone()[0] == 2
