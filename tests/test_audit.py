"""Detection rules against the live cluster's audit log, with a simulated cluster.

The simulation writes the audit events a real API server would: one per
request, with the caller, the verb and the object, including the replay
tool's own discovery and identity requests and the cluster's background noise.
"""
import json

import pytest
import yaml
from fastapi.testclient import TestClient

from provingground import content
from server import live
from test_replay import RESOURCE_OF, WITH_REPLAY, ReplayCluster

CATCH_ALL = "title: t\nlogsource: {product: kubernetes}\ndetection:\n  sel:\n    verb|exists: true\n  condition: sel\n"
CATCH_NONE = ("title: t\nlogsource: {product: kubernetes}\ndetection:\n  sel:\n"
              "    user.username: nobody-at-all\n  condition: sel\n")


def event(who, verb, resource=None, group="", namespace=None, name=None, code=200, impersonated=None):
    ev = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "stage": "ResponseComplete",
          "auditID": "x", "verb": verb, "requestURI": "/api",
          "user": {"username": who, "groups": ["system:authenticated"], "extra": {"credential-id": ["JTI=1"]}},
          "sourceIPs": ["172.18.0.1"], "userAgent": "kubectl", "responseStatus": {"metadata": {}, "code": code},
          "annotations": {"authorization.k8s.io/decision": "allow"}}
    if resource:
        ref = {"resource": resource, "apiVersion": "v1"}
        if group:
            ref["apiGroup"] = group
        if namespace:
            ref["namespace"] = namespace
        if name:
            ref["name"] = name
        ev["objectRef"] = ref
    if impersonated:
        ev["impersonatedUser"] = impersonated
    return ev


class AuditCluster(ReplayCluster):
    def __init__(self):
        super().__init__()
        self.audit: list[dict] = []
        self.has_audit = True

    def __call__(self, args, stdin, timeout):
        if args[:2] == ["docker", "exec"]:
            self.calls.append((list(args), stdin))
            assert args[2] == "provingground-control-plane" and args[-1] == "/var/log/kubernetes/audit/audit.log"
            if not self.has_audit:
                return 1, "", "wc: /var/log/kubernetes/audit/audit.log: No such file or directory"
            if args[3] == "wc":
                return 0, f"{len(self.audit)} {args[-1]}\n", ""
            assert args[3:5] == ["tail", "-n"]
            lines = [json.dumps(e) for e in self.audit[int(args[5]) - 1:]]
            return 0, "\n".join(lines) + '\n{"kind":"Event","verb":"get","user":{"usern', ""
        if args[0] == "kubectl" and args[2] == str(live.kubeconfig_path()) and args[5] == "apply":
            # The administrator's own requests and the cluster's chatter are in the log too.
            self.audit.append(event("kubernetes-admin", "patch", "configmaps", namespace="shop", name="x"))
            self.audit.append(event("system:kube-controller-manager", "list", "secrets"))
            self.audit.append(event("system:serviceaccount:kube-system:generic-garbage-collector", "get"))
        return super().__call__(args, stdin, timeout)

    def as_attacker(self, args, stdin):
        rc, out, err = super().as_attacker(args, stdin)
        cfg = json.loads(live._replay_kubeconfig().read_text(encoding="utf-8"))
        _, ns, name = cfg["users"][0]["user"]["token"].split(".")
        who, cmd, code = f"system:serviceaccount:{ns}:{name}", args[6:], 200 if rc == 0 else 403
        imp = None
        if "--as" in cmd:
            imp = {"username": cmd[cmd.index("--as") + 1],
                   "groups": [cmd[i + 1] for i, a in enumerate(cmd) if a == "--as-group"]}
        scope = cmd[cmd.index("--namespace") + 1] if "--namespace" in cmd else None
        self.audit.append(event(who, "get", impersonated=imp))            # API discovery
        if cmd[:2] == ["auth", "whoami"]:
            self.audit.append(event(who, "create", "selfsubjectreviews", "authentication.k8s.io"))
        elif cmd[0] == "create":
            resource, group = RESOURCE_OF[json.loads(stdin)["kind"]]
            self.audit.append(event(who, "create", resource, group, scope, code=code, impersonated=imp))
        else:
            resource, _, group = cmd[1].partition(".")
            obj = cmd[2] if not cmd[2].startswith("-") else None
            self.audit.append(event(who, "get" if obj else "list", resource, group, scope, obj, code, imp))
        return rc, out, err


@pytest.fixture()
def cluster(monkeypatch):
    fake = AuditCluster()
    monkeypatch.setattr(live, "_runner", fake)
    monkeypatch.setattr(live, "_status_cache", None)
    monkeypatch.setattr(live.time, "sleep", lambda s: None)
    monkeypatch.setenv("PROVINGGROUND_LIVE", "1")
    live._job.update(action="", state="idle", message="")
    live.kubeconfig_path().unlink(missing_ok=True)
    live.start("create", background=False)
    fake.calls.clear()
    yield fake
    live.kubeconfig_path().unlink(missing_ok=True)


@pytest.fixture()
def client():
    from server import app as app_module
    with TestClient(app_module.app) as c:
        for lim in (app_module._grade_limiter, app_module._api_limiter, app_module._live_limiter):
            lim._hits.clear()
        yield c


def scenario(sid):
    return content.scenarios()[sid]


def test_new_clusters_keep_a_metadata_only_audit_log(cluster):
    config = yaml.safe_load(live.kubeconfig_path().with_name("kind-config.yaml").read_text(encoding="utf-8"))
    node = config["nodes"][0]
    policy = live.kubeconfig_path().with_name("audit-policy.yaml")
    assert node["extraMounts"] == [{"hostPath": policy.as_posix(), "readOnly": True,
                                    "containerPath": "/etc/kubernetes/audit/policy.yaml"}]
    assert len(node["kubeadmConfigPatches"]) == 1, "no cgroup patch on a cgroup v2 host"
    patch = yaml.safe_load(node["kubeadmConfigPatches"][0])
    assert patch["apiServer"]["extraArgs"]["audit-log-path"] == "/var/log/kubernetes/audit/audit.log"
    rules = yaml.safe_load(policy.read_text(encoding="utf-8"))["rules"]
    levels = {r["level"] for r in rules}
    assert levels == {"None", "Metadata"}, "request and response bodies are never logged"


@pytest.mark.parametrize("sid", WITH_REPLAY)
def test_the_reference_rule_holds_up_on_the_real_log(cluster, sid):
    doc = scenario(sid)
    res = live.detect_live(sid, doc, doc["detect"]["reference"])
    assert res["ok"] and res["recorded"] and res["false_positives"] == 0, res
    assert all(s["recorded"] and s["caught"] for s in res["steps"])
    assert [s["id"] for s in res["steps"]] == [s["id"] for s in doc["replay"]["steps"] if s["role"] == "attack"]
    assert res["benign_events"] >= 3 and res["ignored_events"] >= 2
    assert res["attack_events"] == len(res["steps"])
    assert not live._replay_kubeconfig().exists()


def test_a_noisy_rule_and_a_blind_rule_both_fail(cluster):
    doc = scenario("rbac-wildcard")
    noisy = live.detect_live("rbac-wildcard", doc, CATCH_ALL)
    assert noisy["ok"] is False and noisy["false_positives"] >= 3
    assert all(s["caught"] for s in noisy["steps"])
    assert 1 <= len(noisy["false_positive_examples"]) <= 5
    blind = live.detect_live("rbac-wildcard", doc, CATCH_NONE)
    assert blind["ok"] is False and blind["false_positives"] == 0
    assert not any(s["caught"] for s in blind["steps"])


def test_the_attack_runs_against_the_scenario_as_shipped(cluster):
    doc = scenario("open-console")
    live.detect_live("open-console", doc, doc["detect"]["reference"])
    applied = [(o["kind"], o["metadata"]["name"]) for c in cluster.calls
               if c[0][0] == "kubectl" and c[0][5] == "apply" and "--dry-run=server" not in c[0]
               for o in json.loads(c[1])["items"]]
    from provingground import manifests
    shipped = {(o["kind"], o["metadata"]["name"]) for o in manifests.load(doc["manifest"])}
    assert applied and set(applied) <= shipped, "only objects from the shipped manifest are applied"
    assert len(applied) == len(set(applied)), "and only once"


def test_events_shown_to_the_page_are_trimmed(cluster):
    doc = scenario("impersonation")
    res = live.detect_live("impersonation", doc, CATCH_ALL)
    shown = [s["example"] for s in res["steps"]] + res["false_positive_examples"]
    for ev in shown:
        assert "annotations" not in ev and "auditID" not in ev
        assert set(ev["user"]) <= {"username", "groups"}
        assert set(ev["responseStatus"]) == {"code"}
    assert all(s["example"]["impersonatedUser"]["username"] == "admin" for s in res["steps"])


def test_labelling_separates_attack_normal_use_and_housekeeping():
    spec = live.replay_spec(scenario("rbac-wildcard"))
    me = "system:serviceaccount:shop:storefront"
    legit = next(s for s in spec["steps"] if s["role"] == "legit")
    events = [
        event(me, "list", "secrets"),                                           # attack
        event(me, legit["verb"], legit["resource"], namespace=legit.get("namespace"), name=legit.get("name")),
        event(me, "get"),                                                       # discovery
        event(me, "create", "selfsubjectreviews", "authentication.k8s.io"),     # whoami
        event("system:serviceaccount:shop:other", "list", "secrets"),           # someone else
    ]
    attack, benign, ignored = live.label_events(spec, events)
    assert sum(len(v) for v in attack.values()) == 1 and len(attack["dump-secrets"]) == 1
    assert len(benign) == 2 and ignored == 2


def test_a_cluster_without_an_audit_log_says_what_to_do(cluster):
    cluster.has_audit = False
    doc = scenario("rbac-wildcard")
    with pytest.raises(live.LiveError) as err:
        live.detect_live("rbac-wildcard", doc, doc["detect"]["reference"])
    assert "create it again" in str(err.value)
    assert not [c for c in cluster.calls if c[0][0] == "kubectl"], "nothing was applied"
    assert live._lock.acquire(blocking=False)
    live._lock.release()


def test_a_step_missing_from_the_log_is_never_counted_as_caught(cluster, monkeypatch):
    doc = scenario("rbac-wildcard")
    real = live._audit_since
    monkeypatch.setattr(live, "_audit_since", lambda n: [
        e for e in real(n) if (e.get("objectRef") or {}).get("resource") != "secrets"])
    res = live.detect_live("rbac-wildcard", doc, doc["detect"]["reference"])
    by = {s["id"]: s for s in res["steps"]}
    assert by["dump-secrets"] == {"id": "dump-secrets", "title": by["dump-secrets"]["title"], "recorded": 0,
                                  "caught": False, "example": None}
    assert res["ok"] is False and res["recorded"] is False


def test_route_and_refusals(client, cluster, monkeypatch):
    doc = scenario("borrowed-identity")
    url = "/api/scenarios/borrowed-identity/live/detect"
    r = client.post(url, json={"rule": doc["detect"]["reference"]})
    assert r.status_code == 200 and r.json()["ok"] is True
    assert "reference" not in r.json() and "solved" not in r.json(), "live results never score or reveal"
    cluster.calls.clear()
    assert client.post(url, json={"rule": "detection: ["}).status_code == 422
    assert client.post(url, json={"rule": "title: t\ndetection:\n  condition: nothing\n"}).status_code == 422
    assert cluster.calls == [], "a rule that does not parse never reaches the cluster"
    assert client.post("/api/scenarios/flat-network/live/detect",
                       json={"rule": scenario("flat-network")["detect"]["reference"]}).status_code == 404
    monkeypatch.delenv("PROVINGGROUND_LIVE")
    assert client.post(url, json={"rule": doc["detect"]["reference"]}).status_code == 403
    assert cluster.calls == []


def test_the_page_is_told_which_scenarios_have_an_audit_trail(client):
    assert client.get("/api/scenarios/rbac-wildcard").json()["replay"]["audit"] is True
    assert client.get("/api/scenarios/flat-network").json()["replay"] is None
