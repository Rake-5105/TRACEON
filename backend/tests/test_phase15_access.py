"""Verify role gates without live credentials or providers."""

from test_connectors import PASS, api, app_state, finish, get_id, signin, start

_FIXTURE = app_state


def test_roles_preserve_ownership_and_block_viewer_writes(app_state):
    svc, adapter, client = app_state
    csrf = signin(client)
    finish(client, start(client, csrf), code="fixture")
    mailbox = get_id(client)
    svc.config.owner_roles["owner-a"] = "VIEWER"
    assert get_id(client) == mailbox
    assert client.get(api("operations/audit")).status_code == 403
    headers = {"x-mailbox-csrf": csrf}
    for path in (f"{mailbox}/disconnect", f"evidence/{mailbox}/{'a' * 32}/export"):
        response = client.post(
            api(path), json={"reason": "fixture"} if "export" in path else {}, headers=headers
        )
        assert response.status_code == 403, response.json()
        assert response.json()["error"]["code"] == "permission_denied"
    assert client.post(api("logout"), json={}, headers=headers).status_code == 200
    assert not client.get(api("session")).json()["authenticated"]
    svc.config.owner_roles["owner-b"] = "SECURITY_ANALYST"
    csrf = signin(client, "owner-b")
    assert client.get(api("operations/audit")).status_code == 403
    assert (
        client.post(
            api(f"{mailbox}/disconnect"), json={}, headers={"x-mailbox-csrf": csrf}
        ).status_code
        == 404
    )
    assert start(client, csrf)
    assert adapter.exchanges == 1


def test_audit_and_configured_login_limit(app_state):
    svc, _, client = app_state
    svc.config.login_attempts_per_minute = 2
    signin(client)
    marker = "fixture-password-must-not-appear"
    bad = {"username": "owner-a", "password": marker}
    assert client.post(api("login"), json=bad).status_code == 401
    throttled = client.post(api("login"), json=bad)
    assert throttled.status_code == 429 and int(throttled.headers["Retry-After"]) >= 1
    assert client.get(api("operations/audit?limit=101")).status_code == 422
    audited = client.get(api("operations/audit"))
    assert audited.status_code == 200
    assert marker not in audited.text and PASS not in audited.text
    assert any(
        item["route"].endswith("/login") and item["outcome"] == "success"
        for item in audited.json()["items"]
    )
