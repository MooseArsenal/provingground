"""The HTTP surface: grading, what is and is not disclosed, and the guards."""
import importlib
import json

import pytest
from fastapi.testclient import TestClient

from provingground import content, detect

J = {"Content-Type": "application/json"}


@pytest.fixture()
def client():
    from server import app as app_module, store
    with TestClient(app_module.app) as c:
        store.reset()
        for lim in (app_module._grade_limiter, app_module._api_limiter, app_module._token_limiter):
            lim._hits.clear()
        yield c


def test_deep_condition_is_refused_not_crashed():
    with pytest.raises(detect.RuleError):
        detect.parse_rule("detection:\n  s: {verb: x}\n  condition: " + "(" * 150 + "s" + ")" * 150)


def test_health_and_overview(client):
    assert client.get("/api/health").json()["status"] == "ok"
    o = client.get("/api/overview").json()
    assert len(o["scenarios"]) == 10 and len(o["puzzles"]) == 7
    assert o["score"] == {"earned": 0, "total": 10 * 300 + 7 * 100}


def test_security_headers_on_pages_and_api(client):
    for path in ("/", "/api/health", "/app.js", "/api/nope"):
        r = client.get(path)
        assert "default-src 'self'" in r.headers["content-security-policy"], path
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
    assert client.get("/api/health").headers["cache-control"] == "no-store"
    assert client.get("/api/nope").status_code == 404
    assert client.get("/docs").status_code == 404 and client.get("/openapi.json").status_code == 404


def test_nothing_is_disclosed_before_it_is_earned(client):
    for sid, doc in content.scenarios().items():
        text = client.get(f"/api/scenarios/{sid}").text
        view = json.loads(text)
        assert "debrief" not in view and view["detect"]["hints"] == [] and view["fix"]["hints"] == []
        for secret in (doc["fix"]["reference"], doc["detect"]["reference"], doc["debrief"]):
            assert json.dumps(secret)[1:-1] not in text
        for q in doc["recon"]["questions"]:
            if q.get("explain"):
                assert json.dumps(q["explain"])[1:-1] not in text
    for pid, doc in content.puzzles().items():
        text = client.get(f"/api/puzzles/{pid}").text
        assert json.dumps(doc["debrief"])[1:-1] not in text
        for h in doc["hints"]:
            assert json.dumps(h)[1:-1] not in text
        if doc.get("reference"):
            assert json.dumps(doc["reference"])[1:-1] not in text


def test_full_scenario_run_with_hints_and_score(client):
    sid = "rbac-wildcard"
    doc = content.scenarios()[sid]
    wrong = client.post(f"/api/scenarios/{sid}/recon", json={"answers": {"scope": 0, "prize": 0, "need": 0}}).json()
    assert not wrong["passed"] and all(r["explain"] == "" for r in wrong["results"])
    right = {q["id"]: q["answer"] for q in doc["recon"]["questions"]}
    r = client.post(f"/api/scenarios/{sid}/recon", json={"answers": right}).json()
    assert r["passed"] and r["solved"] == ["recon"] and "debrief" not in r

    r = client.post(f"/api/scenarios/{sid}/detect", json={"rule": doc["detect"]["starter"]}).json()
    assert not r["passed"] and r["false_positives"] and "reference" not in r
    h1 = client.post(f"/api/scenarios/{sid}/hint", json={"stage": "detect"}).json()
    assert h1["number"] == 1 and h1["hint"] == doc["detect"]["hints"][0]
    assert client.get(f"/api/scenarios/{sid}").json()["detect"]["hints"] == [h1["hint"]]
    r = client.post(f"/api/scenarios/{sid}/detect", json={"rule": doc["detect"]["reference"]}).json()
    assert r["passed"] and r["reference"]

    r = client.post(f"/api/scenarios/{sid}/fix", json={"manifest": doc["manifest"]}).json()
    assert not r["passed"] and "reference" not in r and "debrief" not in r
    r = client.post(f"/api/scenarios/{sid}/fix", json={"manifest": doc["fix"]["reference"]}).json()
    assert r["passed"] and r["debrief"] == doc["debrief"] and r["solved"] == ["detect", "fix", "recon"]

    card = next(s for s in client.get("/api/overview").json()["scenarios"] if s["id"] == sid)
    assert card["stages"] == {"recon": True, "detect": True, "fix": True}
    assert card["points"] == 100 + 80 + 100          # one hint on detect
    view = client.get(f"/api/scenarios/{sid}").json()
    assert view["debrief"] and view["fix"]["reference"] and view["recon"]["answers"]

    # Hints run out, and a later wrong answer does not un-solve a stage.
    for _ in range(2):
        assert client.post(f"/api/scenarios/{sid}/hint", json={"stage": "detect"}).status_code == 200
    assert client.post(f"/api/scenarios/{sid}/hint", json={"stage": "detect"}).status_code == 404
    client.post(f"/api/scenarios/{sid}/fix", json={"manifest": doc["manifest"]})
    assert "fix" in client.get(f"/api/scenarios/{sid}").json()["solved"]
    assert client.post(f"/api/scenarios/{sid}/hint", json={"stage": "recon"}).status_code == 422


def test_bad_submissions_get_a_message_not_a_500(client):
    sid = "privileged-escape"
    for body, path in (({"rule": "detection:\n  s: {verb|re: x}\n  condition: s"}, "detect"),
                       ({"rule": "::: not yaml :::\n\t- x"}, "detect"),
                       ({"manifest": "a: &a [1]\nb: *a\nkind: Pod"}, "fix"),
                       ({"manifest": "just some text"}, "fix")):
        r = client.post(f"/api/scenarios/{sid}/{path}", json=body)
        assert r.status_code == 422 and isinstance(r.json()["detail"], str), (path, r.text)
    assert client.post(f"/api/scenarios/{sid}/fix", json={"manifest": "x" * 70000}).status_code == 422
    assert client.post(f"/api/scenarios/{sid}/recon", json={"answers": {"why": "one"}}).status_code == 422
    assert client.post(f"/api/scenarios/{sid}/recon", json={}).status_code == 422
    assert client.get("/api/scenarios/nope").status_code == 404
    assert client.post("/api/scenarios/nope/fix", json={"manifest": "kind: Pod"}).status_code == 404
    assert client.get("/api/scenarios/..%2f..%2fetc").status_code == 404


def test_puzzles_over_http(client):
    doc = content.puzzles()["find-passrole"]
    r = client.post("/api/puzzles/find-passrole/answer", json={"principals": ["user/intern-zoe"]}).json()
    assert not r["passed"] and "paths" not in r and "debrief" not in r
    r = client.post("/api/puzzles/find-passrole/answer",
                    json={"principals": ["user/ci-deployer", "user/helpdesk-omar"]}).json()
    assert r["passed"] and r["debrief"] == doc["debrief"] and len(r["paths"]["user/helpdesk-omar"]) == 2
    assert client.get("/api/puzzles/find-passrole").json()["solved"] is True

    lp = content.puzzles()["least-privilege"]
    r = client.post("/api/puzzles/least-privilege/answer", json={"policy": "{oops"}).json()
    assert not r["passed"] and "JSON" in r["error"]
    r = client.post("/api/puzzles/least-privilege/answer", json={"policy": lp["reference"]}).json()
    assert r["passed"] and r["reference"]
    h = client.post("/api/puzzles/least-privilege/hint", json={}).json()
    assert h["number"] == 1
    assert client.get("/api/puzzles/nope").status_code == 404


def test_sandbox(client):
    pol = json.dumps({"Statement": [{"Sid": "A", "Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                                    {"Sid": "D", "Effect": "Deny", "Action": "s3:Delete*", "Resource": "*"}]})
    r = client.post("/api/sandbox/iam", json={"policy": pol, "action": "s3:DeleteObject", "resource": "x"}).json()
    assert r["allowed"] is False and r["reason"] == "explicit_deny" and r["sid"] == "D"
    assert r["breadth"] == {"wildcard_action": 0, "service_wide_action": 1, "wildcard_resource": 1}
    assert client.post("/api/sandbox/iam", json={"policy": "{}", "action": "s3:Get"}).status_code == 422


def test_reset_needs_confirmation(client):
    sid = "open-console"
    doc = content.scenarios()[sid]
    client.post(f"/api/scenarios/{sid}/fix", json={"manifest": doc["fix"]["reference"]})
    assert client.post("/api/reset", json={"confirm": False}).status_code == 422
    assert client.get(f"/api/scenarios/{sid}").json()["solved"] == ["fix"]
    assert client.post("/api/reset", json={"confirm": True}).json() == {"status": "cleared"}
    assert client.get(f"/api/scenarios/{sid}").json()["solved"] == []


# ── guards ───────────────────────────────────────────────────────

def test_unknown_host_is_refused(client):
    r = client.get("/api/health", headers={"Host": "attacker.example"})
    assert r.status_code == 421
    assert client.get("/", headers={"Host": "127.0.0.1.attacker.example:8040"}).status_code == 421
    assert client.get("/api/health", headers={"Host": "localhost:8040"}).status_code == 200


def test_cross_site_writes_are_refused(client):
    body = json.dumps({"confirm": True})
    assert client.post("/api/reset", content=body, headers=J | {"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/reset", content=body, headers=J | {"Origin": "null"}).status_code == 403
    assert client.post("/api/reset", content=body, headers=J | {"Sec-Fetch-Site": "cross-site"}).status_code == 403
    # A form post needs no preflight, so it must not be accepted as JSON.
    for ctype in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"):
        assert client.post("/api/reset", content=body, headers={"Content-Type": ctype}).status_code == 415
    ok = client.post("/api/reset", content=json.dumps({"confirm": False}),
                     headers=J | {"Origin": "http://localhost:8040", "Host": "localhost:8040"})
    assert ok.status_code == 422       # reached the handler


def test_body_limits(client):
    big = json.dumps({"manifest": "x" * 200_000})
    assert client.post("/api/scenarios/open-console/fix", content=big, headers=J).status_code == 413
    def chunks():
        yield b'{"confirm": true}'
    assert client.post("/api/reset", content=chunks(), headers=J).status_code == 411


def test_submission_rate_limit(client):
    codes = [client.post("/api/sandbox/iam", json={"policy": "{}", "action": "s3:Get"}).status_code
             for _ in range(95)]
    assert codes[:90] == [422] * 90 and codes[90:] == [429] * 5


def test_access_token_mode(monkeypatch):
    monkeypatch.setenv("PROVINGGROUND_ACCESS_TOKEN", "t" * 32)
    from server import app as app_module
    mod = importlib.reload(app_module)
    try:
        with TestClient(mod.app) as c:
            assert c.get("/api/health").json()["token_required"] is True
            assert c.get("/api/overview").status_code == 401
            assert c.get("/api/overview", headers={"Authorization": "Bearer nope"}).status_code == 401
            assert c.post("/api/reset", json={"confirm": True}).status_code == 401
            assert c.get("/api/overview", headers={"Authorization": "Bearer " + "t" * 32}).status_code == 200
            assert c.get("/").status_code == 200          # the page itself holds no data
            codes = {c.get("/api/overview", headers={"Authorization": "Bearer x"}).status_code for _ in range(25)}
            assert 429 in codes
    finally:
        monkeypatch.delenv("PROVINGGROUND_ACCESS_TOKEN")
        importlib.reload(app_module)


def test_bind_rules():
    from server.__main__ import check_bind
    assert check_bind("127.0.0.1", False, {}) is None and check_bind("localhost", False, {}) is None
    assert check_bind("::1", False, {}) is None
    assert "access token" in check_bind("0.0.0.0", True, {})
    assert "access token" in check_bind("0.0.0.0", True, {"PROVINGGROUND_ACCESS_TOKEN": "short"})
    tok = {"PROVINGGROUND_ACCESS_TOKEN": "t" * 24}
    assert "plaintext" in check_bind("192.168.1.5", False, tok)
    assert check_bind("192.168.1.5", True, tok) is None
    assert check_bind("192.168.1.5", False, tok | {"PROVINGGROUND_ALLOW_INSECURE": "1"}) is None


def test_ui_never_builds_html_from_text():
    from pathlib import Path
    js = (Path(__file__).resolve().parents[1] / "web" / "app.js").read_text(encoding="utf-8")
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert banned not in js, banned
