"""The evaluators, on the edges that matter for safety and correctness."""
import pytest

from provingground import detect, iam, manifests


# ── IAM ──────────────────────────────────────────────────────────

def P(*statements):
    return iam.parse_policy({"Statement": list(statements)})


def test_explicit_deny_beats_allow_in_any_order():
    allow = {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"}
    for pol in (P(allow, deny), P(deny, allow)):
        assert iam.evaluate([("p", pol)], "s3:DeleteObject", "arn:aws:s3:::b/k").reason == "explicit_deny"
        assert iam.evaluate([("p", pol)], "s3:GetObject", "arn:aws:s3:::b/k").allowed


def test_actions_ignore_case_resources_do_not():
    pol = P({"Effect": "Allow", "Action": "S3:getobject", "Resource": "arn:aws:s3:::Bucket/*"})
    assert iam.evaluate([("p", pol)], "s3:GetObject", "arn:aws:s3:::Bucket/a").allowed
    assert not iam.evaluate([("p", pol)], "s3:GetObject", "arn:aws:s3:::bucket/a").allowed


def test_wildcards_are_literal_about_everything_else():
    pol = P({"Effect": "Allow", "Action": "s3:Get*", "Resource": "arn:aws:s3:::a.b/(x)+/*"})
    assert iam.evaluate([("p", pol)], "s3:GetObject", "arn:aws:s3:::a.b/(x)+/k").allowed
    assert not iam.evaluate([("p", pol)], "s3:GetObject", "arn:aws:s3:::aXb/(x)+/k").allowed
    assert not iam.evaluate([("p", pol)], "s3:PutObject", "arn:aws:s3:::a.b/(x)+/k").allowed
    q = P({"Effect": "Allow", "Action": "ec2:Describe?nstances", "Resource": "*"})
    assert iam.evaluate([("p", q)], "ec2:DescribeInstances", "*").allowed


def test_boundary_never_grants():
    ident = P({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})
    wide = P({"Effect": "Allow", "Action": "*", "Resource": "*"})
    assert not iam.evaluate([("i", ident)], "iam:CreateUser", "*", boundary=("b", wide)).allowed
    assert iam.evaluate([("i", ident)], "s3:GetObject", "x", boundary=("b", wide)).allowed
    assert iam.evaluate([("i", wide)], "iam:CreateUser", "*", boundary=("b", ident)).reason == "boundary"


@pytest.mark.parametrize("bad", [
    "[]", "{}", '{"Statement": []}', '{"Statement": [{"Effect": "Maybe", "Action": "s3:*", "Resource": "*"}]}',
    '{"Statement": [{"Effect": "Allow", "Resource": "*"}]}',
    '{"Statement": [{"Effect": "Allow", "Action": "s3:*", "NotAction": "s3:*", "Resource": "*"}]}',
    '{"Statement": [{"Effect": "Allow", "Action": "not an action", "Resource": "*"}]}',
    '{"Statement": [{"Effect": "Allow", "Action": "s3:*"}]}',
    '{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Surprise": 1}]}',
    '{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Condition": {"NumericLessThan": {"a": "1"}}}]}',
    '{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Principal": "*"}]}',
    "{" * 5000, '{"Statement": ' + "[" * 3000 + "]" * 3000 + "}", "x" * (iam.MAX_POLICY_BYTES + 1),
    '{"Statement": [' + ",".join(['{"Effect":"Allow","Action":"s3:*","Resource":"*"}'] * 41) + "]}",
])
def test_bad_policies_are_refused_not_guessed(bad):
    with pytest.raises(iam.PolicyError):
        iam.parse_policy(bad)


def test_hostile_glob_is_fast():
    import time
    pol = P({"Effect": "Allow", "Action": "s3:*", "Resource": "a" + "*a" * 200})
    start = time.perf_counter()
    iam.evaluate([("p", pol)], "s3:GetObject", "a" * 2000 + "b")
    assert time.perf_counter() - start < 2.0


# ── manifests ────────────────────────────────────────────────────

def test_aliases_and_oversize_manifests_are_refused():
    bomb = "a: &a [x, x]\nb: &b [*a, *a]\nkind: Pod\n"
    with pytest.raises(manifests.ManifestError, match="aliases"):
        manifests.load(bomb)
    with pytest.raises(manifests.ManifestError, match="larger"):
        manifests.load("kind: Pod\n# " + "x" * manifests.MAX_MANIFEST_BYTES)
    with pytest.raises(manifests.ManifestError, match="More than"):
        manifests.load("---\n".join(["kind: Pod\n"] * (manifests.MAX_DOCUMENTS + 1)))
    for junk in ("", "   ", "- 1\n- 2\n", "just text", "kind: [unterminated", "!!python/object/apply:os.system ['echo hi']"):
        with pytest.raises(manifests.ManifestError):
            manifests.load(junk)
    deep = "kind: Pod\nx: " + "{a: " * 40 + "1" + "}" * 40
    with pytest.raises(manifests.ManifestError, match="deep"):
        manifests.load(deep)


POD = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: app, namespace: ns}
spec:
  template:
    spec:
      %s
      containers:
        - name: c
          image: %s
          %s
"""


def _pod(rule, pod_extra="", image="r/app:1.0", container_extra="", **check):
    objs = manifests.load(POD % (pod_extra, image, container_extra))
    return manifests.run_check({"kind": "pod", "rule": rule, **check}, objs)["passed"]


def test_pod_rules_fail_closed_on_missing_settings():
    # A setting that is absent is not a setting that is safe.
    for rule in ("run_as_non_root", "no_privilege_escalation", "drop_all_capabilities",
                 "read_only_root", "no_token_automount", "resource_limits"):
        assert not _pod(rule), rule
    assert _pod("not_privileged") and _pod("no_host_namespaces") and _pod("image_pinned")
    assert not _pod("image_pinned", image="r/app:latest") and not _pod("image_pinned", image="r/app")
    assert not _pod("image_pinned", image="localhost:5000/app")       # a port is not a tag
    assert _pod("image_by_digest", image="r/app@sha256:" + "a" * 64) and not _pod("image_by_digest")
    assert not _pod("not_privileged", container_extra="securityContext: {privileged: true}")
    assert _pod("run_as_non_root", pod_extra="securityContext: {runAsNonRoot: true}")
    assert not _pod("run_as_non_root", pod_extra="securityContext: {runAsNonRoot: true}",
                    container_extra="securityContext: {runAsUser: 0}")
    assert not _pod("drop_all_capabilities",
                    container_extra="securityContext: {capabilities: {drop: [ALL], add: [SYS_ADMIN]}}")
    assert not _pod("no_literal_secrets", container_extra="env: [{name: API_TOKEN, value: abc}]")
    assert _pod("no_literal_secrets",
                container_extra="env: [{name: API_TOKEN, valueFrom: {secretKeyRef: {name: s, key: k}}}]")


def test_init_containers_are_checked_too():
    text = """
kind: Pod
metadata: {name: p}
spec:
  initContainers:
    - {name: setup, image: r/s:1, securityContext: {privileged: true}}
  containers:
    - {name: main, image: r/m:1}
"""
    assert not manifests.run_check({"kind": "pod", "rule": "not_privileged"}, manifests.load(text))["passed"]


def test_rbac_scope_and_subjects():
    objs = manifests.load("""
kind: ClusterRole
metadata: {name: reader}
rules:
  - {apiGroups: [""], resources: [pods, pods/log], verbs: [get, list]}
---
kind: RoleBinding
metadata: {name: b, namespace: a}
subjects: [{kind: ServiceAccount, name: sa}]
roleRef: {kind: ClusterRole, name: reader}
""")
    sa = "system:serviceaccount:a:sa"       # subject namespace defaults to the binding's
    can = lambda *a, **k: manifests.rbac_can(objs, *a, **k)["allowed"]  # noqa: E731
    assert can(sa, "get", "pods", namespace="a") and can(sa, "get", "pods/log", namespace="a")
    assert not can(sa, "get", "pods", namespace="b") and not can(sa, "get", "pods", namespace=None)
    assert not can(sa, "delete", "pods", namespace="a") and not can(sa, "get", "pods/exec", namespace="a")
    assert not can(sa, "get", "pods", namespace="a", group="apps")
    assert not can("system:serviceaccount:b:sa", "get", "pods", namespace="a")
    # Malformed RBAC objects deny rather than crash.
    junk = manifests.load("kind: ClusterRoleBinding\nmetadata: {name: x}\nsubjects: nope\nroleRef: 7\n")
    assert not manifests.rbac_can(junk, sa, "get", "pods")["allowed"]


# ── detection rules ──────────────────────────────────────────────

EVENT = {"verb": "create", "user": {"username": "SA:One", "groups": ["g1", "g2"]},
         "objectRef": {"resource": "pods"},
         "requestObject": {"spec": {"containers": [{"image": "a:1"}, {"image": "evil/b:2",
                                                                      "securityContext": {"privileged": True}}]}}}


def fires(body):
    return detect.parse_rule(body).matches(EVENT)


def test_matching_semantics():
    assert fires("detection:\n  s: {verb: CREATE}\n  condition: s")                       # case-insensitive
    assert fires("detection:\n  s: {user.groups: g2}\n  condition: s")                     # list field
    assert fires("detection:\n  s: {requestObject.spec.containers.image|startswith: evil/}\n  condition: s")
    assert fires("detection:\n  s: {requestObject.spec.containers.securityContext.privileged: true}\n  condition: s")
    assert not fires("detection:\n  s: {verb: create, objectRef.resource: secrets}\n  condition: s")
    assert fires("detection:\n  s:\n    - {verb: delete}\n    - {verb: create}\n  condition: s")
    assert fires("detection:\n  s: {user.username|contains|all: [sa, one]}\n  condition: s")
    assert not fires("detection:\n  s: {user.username|contains|all: [sa, two]}\n  condition: s")
    assert fires("detection:\n  s: {nope|exists: false}\n  condition: s")
    assert not fires("detection:\n  s: {nope: x}\n  condition: s")
    assert fires("detection:\n  a: {verb: create}\n  b: {verb: x}\n  condition: a and not b")
    assert fires("detection:\n  sel_a: {verb: x}\n  sel_b: {verb: create}\n  condition: 1 of sel_*")
    assert not fires("detection:\n  sel_a: {verb: x}\n  sel_b: {verb: create}\n  condition: all of them")
    assert fires("detection:\n  a: {verb: x}\n  b: {verb: create}\n  c: {verb: y}\n  condition: a or (b and not c)")


@pytest.mark.parametrize("bad", [
    "", "detection: 5", "detection:\n  s: {verb: x}", "detection:\n  condition: s",
    "detection:\n  s: {verb: x}\n  condition: t", "detection:\n  s: {verb: x}\n  condition: s and",
    "detection:\n  s: {verb: x}\n  condition: (s", "detection:\n  s: {verb|re: '(a+)+$'}\n  condition: s",
    "detection:\n  s: {verb: {a: 1}}\n  condition: s", "detection:\n  s: []\n  condition: s",
    "detection:\n  s: {verb: x}\n  condition: s; import os", "detection:\n  s: &a {verb: x}\n  t: *a\n  condition: s",
    "detection:\n  s: {verb: x}\n  condition: 1 of nothing*", "x" * (detect.MAX_RULE_BYTES + 1),
    "detection:\n  s: {verb: x}\n  condition: " + "(" * 500 + "s" + ")" * 500,
])
def test_bad_rules_are_refused(bad):
    with pytest.raises(detect.RuleError):
        detect.parse_rule(bad)


def test_a_rule_that_fires_on_everything_does_not_pass():
    samples = [{"id": "a", "label": "attack", "event": {"verb": "x"}},
               {"id": "b", "label": "benign", "event": {"verb": "y"}}]
    res = detect.grade("detection:\n  s: {verb|exists: true}\n  condition: s", samples)
    assert not res["passed"] and res["false_positives"] == ["b"]
    assert not detect.grade("detection:\n  s: {verb: z}\n  condition: s", samples)["passed"]
    assert detect.grade("detection:\n  s: {verb: x}\n  condition: s", samples)["passed"]
