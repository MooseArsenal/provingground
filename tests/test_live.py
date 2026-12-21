"""Live mode, driven against a simulated kind and kubectl.

The simulation answers `auth can-i` with the offline RBAC evaluator over the
objects that were really applied, so these tests check what is sent to the
cluster tools and what is never sent, not Kubernetes itself.
"""
import json
import subprocess

import pytest
from fastapi.testclient import TestClient

from provingground import content, manifests
from server import live

SID = "rbac-wildcard"


class FakeCluster:
    def __init__(self, server="https://127.0.0.1:6443"):
        self.calls: list[tuple[list[str], str | None]] = []
        self.exists = False
        self.objects: list[dict] = []
        self.dry_run: list[dict] = []
        self.server = server
        self.cgroup = "2"

    def __call__(self, args, stdin, timeout):
        self.calls.append((list(args), stdin))
        tool, rest = args[0], args[1:]
        if tool == "docker":
            if rest[0] == "exec":
                return 1, "", "no audit log in this simulation"
            return 0, (self.cgroup if "{{.CgroupVersion}}" in rest else "27.0.0") + "\n", ""
        if tool == "kind":
            if rest[:2] == ["get", "clusters"]:
                return 0, ("provingground\n" if self.exists else ""), ""
            path = rest[rest.index("--kubeconfig") + 1]
            if rest[:2] == ["create", "cluster"]:
                self.exists = True
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("clusters:\n- name: kind-provingground\n  cluster: {server: '%s'}\n"
                             "contexts:\n- name: kind-provingground\n" % self.server)
                return 0, "", ""
            self.exists = False
            return 0, "", ""
        assert tool == "kubectl"
        assert rest[0] == "--kubeconfig" and rest[2:4] == ["--context", "kind-provingground"], rest
        cmd = rest[4:]
        if cmd[0] == "delete":
            if cmd[1] == "namespace":
                gone = set(cmd[2:cmd.index("--ignore-not-found")])
                self.objects = [o for o in self.objects if o["metadata"].get("namespace") not in gone]
            else:
                self.objects = [o for o in self.objects if o["kind"] not in ("ClusterRole", "ClusterRoleBinding")]
            return 0, "", ""
        if cmd[0] == "apply":
            items = json.loads(stdin)["items"]
            if "--dry-run=server" in cmd:
                self.dry_run.extend(items)
                return 0, "", 'Warning: would violate PodSecurity "restricted:latest": seccompProfile\n'
            self.objects.extend(items)
            return 0, "", ""
        if cmd[:2] == ["auth", "can-i"]:
            verb, target = cmd[2], cmd[3]
            who = cmd[cmd.index("--as") + 1]
            ns = cmd[cmd.index("--namespace") + 1] if "--namespace" in cmd else None
            resource, _, name = target.partition("/")
            resource, _, group = resource.partition(".")
            grant = manifests.rbac_can(self.objects, who, verb, resource, namespace=ns, group=group,
                                       name=name or None)
            allowed = bool(grant.get("allowed")) if isinstance(grant, dict) else bool(grant)
            return (0, "yes\n", "") if allowed else (1, "no\n", "")
        raise AssertionError(f"unexpected kubectl call: {cmd}")


@pytest.fixture()
def cluster(monkeypatch):
    fake = FakeCluster()
    monkeypatch.setattr(live, "_runner", fake)
    monkeypatch.setattr(live, "_status_cache", None)
    monkeypatch.setenv("PROVINGGROUND_LIVE", "1")
    live._job.update(action="", state="idle", message="")
    live.kubeconfig_path().unlink(missing_ok=True)
    yield fake
    live.kubeconfig_path().unlink(missing_ok=True)


@pytest.fixture()
def client():
    from server import app as app_module
    with TestClient(app_module.app) as c:
        for lim in (app_module._grade_limiter, app_module._api_limiter, app_module._live_limiter):
            lim._hits.clear()
        yield c


def _doc():
    return content.scenarios()[SID]


def test_off_by_default_and_starts_nothing(client, monkeypatch):
    calls = []
    monkeypatch.setattr(live, "_runner", lambda *a: calls.append(a) or (0, "", ""))
    monkeypatch.delenv("PROVINGGROUND_LIVE", raising=False)
    assert client.get("/api/health").json()["live"] is False
    st = client.get("/api/live").json()
    assert st["enabled"] is False and "PROVINGGROUND_LIVE=1" in st["reason"]
    assert client.post("/api/live/cluster", json={"action": "create", "confirm": True}).status_code == 403
    assert client.post(f"/api/scenarios/{SID}/live", json={"manifest": _doc()["manifest"]}).status_code == 403
    assert calls == []


def test_refused_on_a_network_bind_even_when_switched_on(client, cluster, monkeypatch):
    monkeypatch.setenv("PROVINGGROUND_HOST", "192.168.1.20")
    assert live.enabled() is False
    assert client.post("/api/live/cluster", json={"action": "create", "confirm": True}).status_code == 403
    assert not any(c[0][0] == "kind" for c in cluster.calls)


def test_cluster_needs_confirmation_and_uses_its_own_kubeconfig(client, cluster):
    assert client.post("/api/live/cluster", json={"action": "create", "confirm": False}).status_code == 422
    assert client.post("/api/live/cluster", json={"action": "nuke", "confirm": True}).status_code == 422
    assert cluster.calls == []
    live.start("create", background=False)
    args = next(c[0] for c in cluster.calls if c[0][:3] == ["kind", "create", "cluster"])
    assert args[args.index("--name") + 1] == "provingground"
    assert args[args.index("--kubeconfig") + 1] == str(live.kubeconfig_path())
    st = client.get("/api/live").json()
    assert st["enabled"] and st["cluster"] and st["job"]["state"] == "done"
    live.start("delete", background=False)
    assert not live.kubeconfig_path().exists()


def test_verify_needs_a_cluster(client, cluster):
    r = client.post(f"/api/scenarios/{SID}/live", json={"manifest": _doc()["manifest"]})
    assert r.status_code == 409 and "Create it first" in r.json()["detail"]
    assert not any(c[0][0] == "kubectl" for c in cluster.calls)


def test_reference_fix_agrees_and_shipped_manifest_does_not(client, cluster):
    live.start("create", background=False)
    doc = _doc()
    bad = client.post(f"/api/scenarios/{SID}/live", json={"manifest": doc["manifest"]}).json()
    assert bad["ok"] is False and any(not c["agrees"] for c in bad["checks"])
    good = client.post(f"/api/scenarios/{SID}/live", json={"manifest": doc["fix"]["reference"]}).json()
    assert good["ok"] is True and good["errors"] == []
    assert {c["id"] for c in good["checks"]} == {c["id"] for c in doc["fix"]["checks"] if c["kind"].startswith("rbac_")}
    assert good["pod_security"] and good["dry_run"] >= 1
    # The second run started clean: nothing from the vulnerable manifest survived.
    assert not [o for o in cluster.objects if o["kind"] == "ClusterRoleBinding"]


def test_no_workload_is_ever_created(client, cluster):
    live.start("create", background=False)
    client.post(f"/api/scenarios/{SID}/live", json={"manifest": _doc()["manifest"]})
    assert not [o for o in cluster.objects if o["kind"] in live.DRY_RUN_KINDS]
    assert [o for o in cluster.dry_run if o["kind"] == "Deployment"]
    for args, stdin in cluster.calls:
        if args[0] == "kubectl" and "apply" in args and "--dry-run=server" not in args:
            assert not [i for i in json.loads(stdin)["items"] if i["kind"] in live.DRY_RUN_KINDS]


def test_every_kubectl_call_is_pinned_to_the_private_cluster(client, cluster):
    live.start("create", background=False)
    client.post(f"/api/scenarios/{SID}/live", json={"manifest": _doc()["fix"]["reference"]})
    kubectl = [c[0] for c in cluster.calls if c[0][0] == "kubectl"]
    assert len(kubectl) > 5
    for args in kubectl:
        assert args[1:5] == ["--kubeconfig", str(live.kubeconfig_path()), "--context", "kind-provingground"]


def test_a_kubeconfig_pointing_elsewhere_is_refused(client, cluster):
    cluster.server = "https://prod.example.com:6443"
    live.start("create", background=False)
    r = client.post(f"/api/scenarios/{SID}/live", json={"manifest": _doc()["manifest"]})
    assert r.status_code == 409 and "does not point at this machine" in r.json()["detail"]
    assert not any(c[0][0] == "kubectl" for c in cluster.calls)


MINE = """
apiVersion: v1
kind: ConfigMap
metadata: {name: x, namespace: %s, finalizers: [stuck], ownerReferences: [{name: y}]}
data: {a: b}
"""


def test_objects_are_confined_and_rebuilt(client, cluster):
    live.start("create", background=False)
    r = client.post(f"/api/scenarios/{SID}/live", json={"manifest": MINE % "kube-system"})
    assert r.status_code == 422 and "only works in this scenario's namespaces" in r.json()["detail"]
    for name in ("cluster-admin", "system:node", "view"):
        text = f"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {{name: '{name}'}}\nrules: []\n"
        r = client.post(f"/api/scenarios/{SID}/live", json={"manifest": text})
        assert r.status_code == 422 and "built-in" in r.json()["detail"], name
    assert not any(c[0][0] == "kubectl" for c in cluster.calls)      # refused before touching the cluster

    odd = MINE % "shop" + "---\napiVersion: admissionregistration.k8s.io/v1\nkind: MutatingWebhookConfiguration\nmetadata: {name: hook}\n" \
        "---\napiVersion: v1\nkind: Namespace\nmetadata: {name: kube-system}\n"
    r = client.post(f"/api/scenarios/{SID}/live", json={"manifest": odd}).json()
    assert any("MutatingWebhookConfiguration" in s for s in r["skipped"])
    cm = next(o for o in cluster.objects if o["kind"] == "ConfigMap")
    assert set(cm["metadata"]) == {"name", "namespace", "labels"}
    assert cm["metadata"]["labels"][live.LABEL] == SID
    made = [o["metadata"]["name"] for o in cluster.objects if o["kind"] == "Namespace"]
    assert "kube-system" not in made and "shop" in made


def test_busy_cluster_and_rate_limit(client, cluster):
    live.start("create", background=False)
    assert live._lock.acquire(blocking=False)
    try:
        r = client.post(f"/api/scenarios/{SID}/live", json={"manifest": _doc()["manifest"]})
        assert r.status_code == 409 and "busy" in r.json()["detail"]
        assert client.post("/api/live/cluster", json={"action": "delete", "confirm": True}).status_code == 409
    finally:
        live._lock.release()
    codes = [client.post(f"/api/scenarios/{SID}/live", json={"manifest": "x: ["}).status_code for _ in range(14)]
    assert 429 in codes and 422 in codes


def test_every_scenario_reference_passes_live_and_stays_in_bounds(cluster):
    live.start("create", background=False)
    for sid, doc in content.scenarios().items():
        assert not set(live.scenario_namespaces(doc)) & live.PROTECTED_NAMESPACES
        result = live.verify(sid, doc, doc["fix"]["reference"])
        assert result["ok"] is (True if result["checks"] else None), (sid, result)
        assert result["errors"] == []


def test_programs_start_without_a_shell(monkeypatch):
    seen = {}

    def fake_run(args, **kw):
        seen.update(kw, args=args)
        return subprocess.CompletedProcess(args, 0, "ok", "")
    monkeypatch.setattr(subprocess, "run", fake_run)
    rc, out, _ = live._default_runner(["kubectl", "get", "pods; rm -rf /"], None, 5)
    assert rc == 0 and seen["shell"] is False and isinstance(seen["args"], list)
    assert seen["env"]["KUBECONFIG"] == str(live.kubeconfig_path())


def test_cgroup_v1_hosts_get_a_kubelet_patch(cluster):
    live.start("create", background=False)
    args = next(c[0] for c in cluster.calls if c[0][:2] == ["kind", "create"])
    assert "failCgroupV1" not in open(args[args.index("--config") + 1], encoding="utf-8").read()
    live.start("delete", background=False)
    cluster.calls.clear()
    cluster.cgroup = "1"
    live.start("create", background=False)
    args = next(c[0] for c in cluster.calls if c[0][:2] == ["kind", "create"])
    config = args[args.index("--config") + 1]
    assert "failCgroupV1: false" in open(config, encoding="utf-8").read()
