"""The NetworkPolicy evaluator behind the netpol_allows / netpol_denies checks."""
from provingground import content, manifests

NS = "apiVersion: v1\nkind: Namespace\nmetadata: {name: data}\n---\n"
DB = {"namespace": "data", "labels": {"app": "db"}}
API = {"namespace": "data", "labels": {"app": "api"}}
OTHER = {"namespace": "data", "labels": {"app": "job"}}
OUTSIDE = {"namespace": "web", "labels": {"app": "api"}}


def policy(spec: str, name: str = "p") -> str:
    return (f"apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
            f"metadata: {{name: {name}, namespace: data}}\nspec:\n{spec}\n---\n")


def ingress(text, peer, port=5432, pod=DB, protocol="TCP"):
    return manifests.netpol_allows(manifests.load(text), "ingress", pod, peer, port, protocol)["allowed"]


def egress(text, peer, port=443, pod=API, protocol="TCP"):
    return manifests.netpol_allows(manifests.load(text), "egress", pod, peer, port, protocol)["allowed"]


def test_a_pod_no_policy_selects_is_open():
    assert ingress(NS, OUTSIDE) and egress(NS, {"ip": "169.254.169.254"})
    # A policy for some other pod, or for the other direction, changes nothing.
    other = NS + policy("  podSelector: {matchLabels: {app: api}}\n  policyTypes: [Ingress]")
    assert ingress(other, OUTSIDE)
    egress_only = NS + policy("  podSelector: {}\n  policyTypes: [Egress]")
    assert ingress(egress_only, OUTSIDE) and not egress(egress_only, {"ip": "198.51.100.1"})


def test_default_deny_then_specific_allow():
    deny = NS + policy("  podSelector: {}\n  policyTypes: [Ingress]", "deny")
    assert not ingress(deny, API) and not ingress(deny, OUTSIDE)
    allow = deny + policy(
        "  podSelector: {matchLabels: {app: db}}\n  ingress:\n"
        "    - from: [{podSelector: {matchLabels: {app: api}}}]\n"
        "      ports: [{protocol: TCP, port: 5432}]", "allow")
    assert ingress(allow, API)
    assert not ingress(allow, OTHER)
    assert not ingress(allow, OUTSIDE), "a bare podSelector means the policy's own namespace"
    assert not ingress(allow, API, port=22) and not ingress(allow, API, protocol="UDP")
    assert not ingress(allow, {"ip": "10.0.0.5"})


def test_policy_types_default_to_ingress_plus_egress_when_egress_is_written():
    text = NS + policy("  podSelector: {}\n  egress: []")
    assert not ingress(text, API) and not egress(text, {"ip": "198.51.100.1"})
    text = NS + policy("  podSelector: {}")
    assert not ingress(text, API) and egress(text, {"ip": "198.51.100.1"})


def test_an_empty_rule_or_empty_from_allows_everyone():
    for rule in ("    - {}", "    - from: []", "    - ports: [{port: 5432}]"):
        text = NS + policy("  podSelector: {matchLabels: {app: db}}\n  ingress:\n" + rule)
        assert ingress(text, OUTSIDE), rule


def test_namespace_and_pod_selectors_in_one_item_must_both_match():
    both = NS + policy(
        "  podSelector: {matchLabels: {app: db}}\n  ingress:\n    - from:\n"
        "        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: web}}\n"
        "          podSelector: {matchLabels: {app: api}}")
    assert ingress(both, OUTSIDE)
    assert not ingress(both, {"namespace": "web", "labels": {"app": "x"}})
    assert not ingress(both, API), "same labels, wrong namespace"
    either = NS + policy(
        "  podSelector: {matchLabels: {app: db}}\n  ingress:\n    - from:\n"
        "        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: web}}\n"
        "        - podSelector: {matchLabels: {app: api}}")
    assert ingress(either, {"namespace": "web", "labels": {"app": "x"}}) and ingress(either, API)
    everywhere = NS + policy(
        "  podSelector: {matchLabels: {app: db}}\n  ingress:\n    - from: [{namespaceSelector: {}}]")
    assert ingress(everywhere, OUTSIDE)


def test_namespace_labels_come_from_the_manifest():
    text = ("apiVersion: v1\nkind: Namespace\nmetadata: {name: web, labels: {team: front}}\n---\n" + NS + policy(
        "  podSelector: {}\n  ingress:\n    - from: [{namespaceSelector: {matchLabels: {team: front}}}]"))
    assert ingress(text, OUTSIDE) and not ingress(text, {"namespace": "ops", "labels": {}})


def test_match_expressions():
    def sel(expr):
        return NS + policy("  podSelector: {}\n  ingress:\n    - from:\n        - podSelector:\n"
                           f"            matchExpressions: [{expr}]")
    assert ingress(sel("{key: app, operator: In, values: [api, web]}"), API)
    assert not ingress(sel("{key: app, operator: In, values: [web]}"), API)
    assert not ingress(sel("{key: app, operator: NotIn, values: [api]}"), API)
    assert ingress(sel("{key: app, operator: Exists}"), API)
    assert not ingress(sel("{key: app, operator: DoesNotExist}"), API)
    assert not ingress(sel("{key: app, operator: Sometimes}"), API), "an unknown operator matches nothing"


def test_ip_blocks_and_exceptions():
    text = NS + policy(
        "  podSelector: {matchLabels: {app: api}}\n  policyTypes: [Egress]\n  egress:\n"
        "    - to: [{ipBlock: {cidr: 0.0.0.0/0, except: [169.254.0.0/16, 10.0.0.0/8]}}]\n"
        "      ports: [{protocol: TCP, port: 443}]")
    assert egress(text, {"ip": "198.51.100.20"})
    assert not egress(text, {"ip": "169.254.169.254"}) and not egress(text, {"ip": "10.0.12.34"})
    assert not egress(text, {"ip": "198.51.100.20"}, port=80)
    assert not egress(text, DB, port=443), "an ipBlock does not select pods"
    for bad in ("not-a-cidr", "999.0.0.0/8", "[]"):
        broken = NS + policy("  podSelector: {}\n  policyTypes: [Egress]\n  egress:\n"
                             f"    - to: [{{ipBlock: {{cidr: {bad}}}}}]")
        assert not egress(broken, {"ip": "198.51.100.20"}), "a malformed block allows nothing"


def test_port_ranges_and_named_ports():
    text = NS + policy("  podSelector: {}\n  ingress:\n    - ports: [{port: 8000, endPort: 8100}]")
    assert ingress(text, API, port=8080) and not ingress(text, API, port=8101)
    named = NS + policy("  podSelector: {}\n  ingress:\n    - ports: [{port: http}]")
    assert not ingress(named, API, port=80), "named ports cannot be resolved offline, so they allow nothing"


def test_malformed_policies_fail_closed_without_crashing():
    for spec in ("  podSelector: 5", "  podSelector: {}\n  ingress: 7", "  podSelector: {}\n  ingress: [3, null]",
                 "  podSelector: {}\n  ingress:\n    - from: [5, {podSelector: 9}]",
                 "  podSelector: {matchLabels: [a]}\n  ingress: [{}]"):
        manifests.netpol_allows(manifests.load(NS + policy(spec)), "ingress", DB, API, 5432)


def test_common_wrong_fixes_do_not_pass():
    flat = content.scenarios()["flat-network"]
    base = flat["manifest"]
    deny = policy("  podSelector: {}\n  policyTypes: [Ingress]", "deny")
    # Default deny alone breaks the application.
    res = content.grade_fix(flat, base + "\n---\n" + deny)
    failed = {r["id"] for r in res["results"] if not r["passed"]}
    assert {"keep-api-to-db", "keep-gateway"} <= failed
    # Allowing the whole namespace to the database is not least privilege.
    wide = policy("  podSelector: {matchLabels: {app: ledger-db}}\n  ingress:\n    - from: [{podSelector: {}}]", "wide")
    failed = {r["id"] for r in content.grade_fix(flat, base + "\n---\n" + deny + wide)["results"] if not r["passed"]}
    assert "db-same-namespace" in failed and "db-other-ports" in failed

    meta = content.scenarios()["metadata-service"]
    allow_all = policy("  podSelector: {matchLabels: {app: transcoder}}\n  policyTypes: [Egress]\n"
                       "  egress:\n    - to: [{ipBlock: {cidr: 0.0.0.0/0}}]", "all").replace("namespace: data", "namespace: media")
    failed = {r["id"] for r in content.grade_fix(meta, meta["manifest"] + "\n---\n" + allow_all)["results"] if not r["passed"]}
    assert "no-metadata" in failed and "keep-dns" in failed
    host = meta["fix"]["reference"].replace("automountServiceAccountToken: false",
                                            "automountServiceAccountToken: false\n      hostNetwork: true")
    failed = {r["id"] for r in content.grade_fix(meta, host)["results"] if not r["passed"]}
    assert failed == {"no-host-network"}
