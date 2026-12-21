"""The live attack replay, against a simulated cluster.

The simulation authorises each attacker request with the offline RBAC
evaluator over the objects that were applied, so these tests are about what
the replay sends, as whom, and how it reads the answers.
"""
import copy
import json

import pytest
from fastapi.testclient import TestClient

from provingground import content, manifests
from server import live
from test_live import FakeCluster

RESOURCE_OF = {"Pod": ("pods", ""), "RoleBinding": ("rolebindings", "rbac.authorization.k8s.io"),
               "ClusterRoleBinding": ("clusterrolebindings", "rbac.authorization.k8s.io")}
WITH_REPLAY = [sid for sid, d in content.scenarios().items() if d.get("replay")]


class ReplayCluster(FakeCluster):
    def __init__(self):
        super().__init__()
        self.attacker_calls: list[list[str]] = []
        self.whoami = None                      # set to lie about the identity
        self.kubeconfigs: list[dict] = []

    def __call__(self, args, stdin, timeout):
        if args[0] == "kubectl" and args[5:7] == ["create", "token"]:
            self.calls.append((list(args), stdin))
            name, ns = args[7], args[args.index("--namespace") + 1]
            assert "--duration=600s" in args
            if not [o for o in self.objects if o["kind"] == "ServiceAccount"
                    and o["metadata"]["name"] == name and o["metadata"].get("namespace") == ns]:
                return 1, "", f'error: failed to create token: serviceaccounts "{name}" not found'
            return 0, f"tok.{ns}.{name}\n", ""
        if args[0] == "kubectl" and args[2] == str(live._replay_kubeconfig()):
            return self.as_attacker(args, stdin)
        return super().__call__(args, stdin, timeout)

    def as_attacker(self, args, stdin):
        assert args[1] == "--kubeconfig" and args[3:6] == ["--context", "replay", "--request-timeout=20s"]
        cfg = json.loads(live._replay_kubeconfig().read_text(encoding="utf-8"))
        self.kubeconfigs.append(cfg)
        _, ns, name = cfg["users"][0]["user"]["token"].split(".")
        who = f"system:serviceaccount:{ns}:{name}"
        cmd = args[6:]
        self.attacker_calls.append(cmd)
        if cmd[:2] == ["auth", "whoami"]:
            return 0, self.whoami or who, ""
        scope = cmd[cmd.index("--namespace") + 1] if "--namespace" in cmd else None
        if cmd[0] == "create":
            assert "--dry-run=server" in cmd, "a replay must never create anything for real"
            assert "--validate=false" in cmd, "client-side validation hides the server's verdict"
            resource, group = RESOURCE_OF[json.loads(stdin)["kind"]]
            verb, obj_name = "create", None
        else:
            assert cmd[0] == "get"
            resource, _, group = cmd[1].partition(".")
            obj_name = cmd[2] if not cmd[2].startswith("-") else None
            verb = "get" if obj_name else "list"

        def can(verb, resource, group="", namespace=None, name=None):
            return manifests.rbac_can(self.objects, who, verb, resource, namespace=namespace,
                                      group=group, name=name)["allowed"]
        if "--as" in cmd:
            groups = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--as-group"]
            if not (can("impersonate", "users") and (not groups or can("impersonate", "groups"))):
                return 1, "", 'Error from server (Forbidden): users "admin" is forbidden: cannot impersonate'
            allowed = "system:masters" in groups
        else:
            allowed = can(verb, resource, group, scope, obj_name)
        if not allowed:
            return 1, "", f'Error from server (Forbidden): {resource} is forbidden: User "{who}" cannot {verb}'
        return 0, f"{resource}/thing\n", ""


@pytest.fixture()
def cluster(monkeypatch):
    fake = ReplayCluster()
    monkeypatch.setattr(live, "_runner", fake)
    monkeypatch.setattr(live, "_status_cache", None)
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


def test_which_scenarios_can_be_replayed():
    assert set(WITH_REPLAY) == {"rbac-wildcard", "secrets-in-plain-sight", "open-console",
                                "borrowed-identity", "impersonation"}
    for sid in WITH_REPLAY:
        spec = live.replay_spec(scenario(sid))
        assert any(s["role"] == "attack" for s in spec["steps"])
        assert len({s["id"] for s in spec["steps"]}) == len(spec["steps"])
        # The stolen identity is one of the scenario's own service accounts.
        ident = spec["identity"]
        assert ident["namespace"] in live.scenario_namespaces(scenario(sid))
        assert manifests.find(manifests.load(scenario(sid)["manifest"]), "ServiceAccount",
                              ident["name"], ident["namespace"])


@pytest.mark.parametrize("sid", WITH_REPLAY)
def test_reference_fix_stops_the_attack_and_the_shipped_manifest_does_not(cluster, sid):
    doc = scenario(sid)
    fixed = live.replay(sid, doc, doc["fix"]["reference"])
    assert fixed["ok"] and fixed["attack_worked_before"] and fixed["errors"] == [], fixed
    for step in fixed["steps"]:
        assert step["before"] == "allowed", step
        assert step["after"] == ("denied" if step["role"] == "attack" else "allowed"), step
    unfixed = live.replay(sid, doc, doc["manifest"])
    assert unfixed["ok"] is False
    assert all(s["after"] == "allowed" and not s["good"] for s in unfixed["steps"] if s["role"] == "attack")


def test_the_attacker_never_holds_the_administrators_credentials(cluster):
    doc = scenario("rbac-wildcard")
    live.replay("rbac-wildcard", doc, doc["fix"]["reference"])
    assert len(cluster.kubeconfigs) > 4
    for cfg in cluster.kubeconfigs:
        user = cfg["users"][0]["user"]
        assert set(user) == {"token"} and user["token"] == "tok.shop.storefront"
        assert cfg["clusters"][0]["cluster"]["server"].startswith("https://127.0.0.1")
    assert not live._replay_kubeconfig().exists(), "the token file is removed afterwards"
    # Every request the attacker made went through the token-only kubeconfig.
    admin = [c[0] for c in cluster.calls if c[0][0] == "kubectl"]
    assert all(a[1:3] == ["--kubeconfig", str(live.kubeconfig_path())] for a in admin)
    assert not any(a[5:7] in (["get", "secrets"], ["auth", "whoami"]) for a in admin)


def test_nothing_is_created_and_only_scenario_steps_are_sent(cluster):
    doc = scenario("rbac-wildcard")
    live.replay("rbac-wildcard", doc, doc["fix"]["reference"])
    kinds = {c[0] for c in cluster.attacker_calls}
    assert kinds == {"auth", "get", "create"}
    for cmd in cluster.attacker_calls:
        if cmd[0] == "create":
            assert "--dry-run=server" in cmd
    assert not [o for o in cluster.objects if o["metadata"]["name"] == "replay-probe"]
    # Two runs (before and after), each: one identity check plus the scenario's four steps.
    assert len(cluster.attacker_calls) == 2 * (1 + 4)


def test_a_wrong_identity_stops_the_replay_before_any_step(cluster):
    cluster.whoami = "kubernetes-admin"
    doc = scenario("rbac-wildcard")
    with pytest.raises(live.LiveError) as err:
        live.replay("rbac-wildcard", doc, doc["fix"]["reference"])
    assert "could not confirm" in str(err.value)
    assert [c[0] for c in cluster.attacker_calls] == ["auth"]
    assert not live._replay_kubeconfig().exists()
    assert live._lock.acquire(blocking=False), "the cluster lock was released"
    live._lock.release()


def test_deleting_the_service_account_ends_the_attack_but_breaks_normal_use(cluster):
    doc = scenario("open-console")
    objs = [o for o in manifests.load(doc["fix"]["reference"]) if o["kind"] != "ServiceAccount"]
    text = "\n---\n".join(json.dumps(o) for o in objs)
    res = live.replay("open-console", doc, text)
    by = {s["id"]: s for s in res["steps"]}
    assert by["system-secrets"]["after"] == "denied" and "no longer exists" in by["system-secrets"]["after_detail"]
    assert by["view-pods"]["after"] == "error" and res["ok"] is False


def test_impersonation_is_sent_as_headers_on_the_stolen_token(cluster):
    doc = scenario("impersonation")
    res = live.replay("impersonation", doc, doc["fix"]["reference"])
    assert res["identity"] == "system:serviceaccount:support:helpdesk-bot"
    imp = [c for c in cluster.attacker_calls if "--as" in c]
    assert imp and all(c[c.index("--as") + 1] == "admin" and "system:masters" in c for c in imp)
    assert {s["id"]: s["after"] for s in res["steps"]} == {
        "list-pods": "allowed", "masters-secrets": "denied", "masters-bind": "denied"}


@pytest.mark.parametrize("change", [
    lambda s: s["steps"][0].update(verb="delete"),
    lambda s: s["steps"][0].update(verb="patch"),
    lambda s: s["steps"][0].update(resource="secrets; rm -rf /"),
    lambda s: s["steps"][0].update(namespace="kube-system --all"),
    lambda s: s["steps"][0].update(name="--token=x"),
    lambda s: s["steps"][0].update(role="other"),
    lambda s: s["steps"][0].update(impersonate={"user": "--as-group=x y"}),
    lambda s: s["steps"][0].update(verb="create", object=None),
    lambda s: s["identity"].update(name="Not A Name"),
    lambda s: s.update(steps=[]),
])
def test_a_replay_step_outside_the_allowed_shape_is_refused(cluster, change):
    doc = copy.deepcopy(scenario("rbac-wildcard"))
    change(doc["replay"])
    with pytest.raises(live.LiveError):
        live.replay("rbac-wildcard", doc, doc["fix"]["reference"])
    assert cluster.calls == [] and cluster.attacker_calls == []


def test_route_and_refusals(client, cluster, monkeypatch):
    doc = scenario("borrowed-identity")
    r = client.post("/api/scenarios/borrowed-identity/live/replay", json={"manifest": doc["fix"]["reference"]})
    assert r.status_code == 200 and r.json()["ok"] is True
    assert client.post("/api/scenarios/flat-network/live/replay",
                       json={"manifest": scenario("flat-network")["manifest"]}).status_code == 404
    assert client.post("/api/scenarios/borrowed-identity/live/replay", json={"manifest": "a: ["}).status_code == 422
    escape = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, namespace: kube-system}\n"
    assert client.post("/api/scenarios/borrowed-identity/live/replay", json={"manifest": escape}).status_code == 422
    before = len(cluster.calls)
    monkeypatch.delenv("PROVINGGROUND_LIVE")
    assert client.post("/api/scenarios/borrowed-identity/live/replay",
                       json={"manifest": doc["manifest"]}).status_code == 403
    assert len(cluster.calls) == before


def test_the_page_learns_a_replay_exists_but_not_its_steps(client):
    view = client.get("/api/scenarios/rbac-wildcard").json()
    assert set(view["replay"]) == {"intro", "audit"}
    assert client.get("/api/scenarios/flat-network").json()["replay"] is None
    assert "replay-probe" not in json.dumps(view)


def test_answers_are_read_conservatively(cluster, monkeypatch):
    step = {"id": "a", "title": "t", "role": "attack", "verb": "get", "resource": "configmaps",
            "name": "x", "namespace": "shop"}
    for answer, want in (((0, "configmap/x\n", ""), "allowed"),
                         ((1, "", 'Error from server (Forbidden): configmaps "x" is forbidden'), "denied"),
                         ((1, "", 'Error from server (NotFound): configmaps "x" not found'), "allowed"),
                         ((1, "", "Unable to connect to the server: dial tcp"), "error"),
                         ((124, "", "Timed out after 40 seconds"), "error")):
        monkeypatch.setattr(live, "_as_attacker", lambda args, stdin=None, a=answer: a)
        assert live._replay_step(step)["outcome"] == want
