import pytest


def test_own_display_names_follow_language_without_changing_identity(client, login_as, database, user_ids, app):
    login_as("soc_manager")
    actor = user_ids["soc_manager"]
    original = dict(database.execute("SELECT id,name,email,role FROM users WHERE id=?", (actor,)).fetchone())
    assert client.put("/api/profile/display-name", json={"name_ar": "نورة", "name_en": "Noura"}).status_code == 200
    for language, name in (("ar", "نورة"), ("en", "Noura")):
        headers = {"X-SOCify-Language": language}
        profile = client.get("/api/auth/me", headers=headers).json["user"]
        assert profile["name"] == name and profile["id"] == actor
        assert profile["account_name"] == original["name"]
        case = client.post("/api/cases", json={"title": "Name display check"}, headers=headers).json
        monitored = client.get("/api/cases", headers=headers).json["items"]
        assert next(item for item in monitored if item["id"] == case["id"])["assignee_name"] == name
    assert dict(database.execute("SELECT id,name,email,role FROM users WHERE id=?", (actor,)).fetchone()) == original
    login_as("analyst")
    # Seeded accounts carry a display name in each language (a person and the role's SCyWF title); cleared, the
    # account name is shown in both.
    assert client.get("/api/auth/me", headers={"X-SOCify-Language": "en"}).json["user"]["name"] == "Khalid - Cybersecurity Defense Analyst"
    assert client.get("/api/auth/me", headers={"X-SOCify-Language": "ar"}).json["user"]["name"] == "خالد - محلل دفاع الأمن السيبراني"
    assert client.put("/api/profile/display-name", json={"name_ar": "", "name_en": ""}).status_code == 200
    assert client.get("/api/auth/me").json["user"]["name_ar"] == ""
    assert (
        client.get("/api/auth/me", headers={"X-SOCify-Language": "en"}).json["user"]["name"]
        == database.execute("SELECT name FROM users WHERE id=?", (user_ids["analyst"],)).fetchone()[0]
    )


@pytest.mark.parametrize(
    "data",
    [
        None,
        {},
        {"name_ar": "A", "name_en": "B", "user_id": 1},
        {"name_ar": 4, "name_en": "B"},
        {"name_ar": "x" * 101, "name_en": "B"},
        {"name_ar": "A\u202eB", "name_en": "B"},
    ],
)
def test_invalid_display_names_cannot_change_accounts(client, login_as, data):
    login_as("analyst")
    assert client.put("/api/profile/display-name", json=data).status_code == 422


def test_display_name_requires_authentication(client):
    assert client.put("/api/profile/display-name", json={"name_ar": "أ", "name_en": "A"}).status_code == 401


@pytest.mark.parametrize("name", ["A", "Noura‮iwerdna", "Noura\u0000Harbi", "Noura​Harbi", "N" * 121])
def test_registration_refuses_a_name_with_hidden_characters_or_out_of_bounds(client, invite, database, name):
    account = {"email": "noura@example.test", "name": name, "password": "Harbor-Lantern-Quartz-2026!", "invitation_token": invite("noura@example.test")}
    refused = client.post("/api/auth/register", json=account)
    assert refused.status_code == 422 and refused.json["error"]["code"] == "INVALID_REGISTRATION"
    assert database.execute("SELECT COUNT(*) FROM users WHERE email = 'noura@example.test'").fetchone()[0] == 0


def test_registration_refuses_a_password_built_from_the_team_name(client, invite, database):
    team = database.execute("SELECT name FROM workspaces WHERE id = 1").fetchone()[0]
    word = max(team.split(), key=len)
    account = {
        "email": "noura@example.test",
        "name": "Noura Harbi",
        "password": f"{word}-Lantern-Quartz-2026!",
        "invitation_token": invite("noura@example.test"),
    }
    refused = client.post("/api/auth/register", json=account)
    assert refused.status_code == 422 and refused.json["error"]["code"] == "WEAK_PASSWORD"
    assert client.post("/api/auth/register", json={**account, "password": "Harbor-Lantern-Quartz-2026!"}).status_code == 201
