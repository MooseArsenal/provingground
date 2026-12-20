"""
Read Kubernetes manifests and answer questions about them, offline.

Four things live here:

  * a strict YAML reader for learner-supplied manifests (size- and
    count-limited, no anchors or aliases, plain mappings only);
  * an RBAC evaluator: "may this subject do this verb on this resource?",
    worked out from the Roles, ClusterRoles and bindings in the manifests;
  * a NetworkPolicy evaluator: "would this traffic be let through?";
  * the checks a scenario uses to decide whether a fix really closes the hole
    (and still leaves the workload running).

Nothing here contacts a cluster.
"""
from __future__ import annotations

import ipaddress

import yaml

MAX_MANIFEST_BYTES = 65_536
MAX_DOCUMENTS = 40
MAX_DEPTH = 24

_POD_PATHS = {
    "Pod": ("spec",),
    "Deployment": ("spec", "template", "spec"),
    "DaemonSet": ("spec", "template", "spec"),
    "StatefulSet": ("spec", "template", "spec"),
    "ReplicaSet": ("spec", "template", "spec"),
    "Job": ("spec", "template", "spec"),
    "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
}


class ManifestError(ValueError):
    pass


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that also refuses aliases, so a small file cannot expand
    into a very large object (the "billion laughs" shape)."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ManifestError("YAML aliases (*name) are not accepted here")
        return super().compose_node(parent, index)


def _depth(node, level=0) -> int:
    if level > MAX_DEPTH:
        raise ManifestError("Manifest is nested too deeply")
    if isinstance(node, dict):
        return max([_depth(v, level + 1) for v in node.values()] or [level])
    if isinstance(node, list):
        return max([_depth(v, level + 1) for v in node] or [level])
    return level


def load(text: str) -> list[dict]:
    """Parse multi-document YAML into a list of Kubernetes objects."""
    if not isinstance(text, str) or not text.strip():
        raise ManifestError("The manifest is empty")
    if len(text.encode("utf-8")) > MAX_MANIFEST_BYTES:
        raise ManifestError(f"The manifest is larger than {MAX_MANIFEST_BYTES} bytes")
    try:
        docs = []
        for doc in yaml.load_all(text, Loader=_StrictLoader):  # noqa: S506 - SafeLoader subclass
            if doc is None:
                continue
            docs.append(doc)
            if len(docs) > MAX_DOCUMENTS:
                raise ManifestError(f"More than {MAX_DOCUMENTS} documents")
    except ManifestError:
        raise
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1})" if mark else ""
        raise ManifestError(f"Not valid YAML{where}: {str(getattr(exc, 'problem', exc))[:120]}") from None
    except RecursionError:
        raise ManifestError("Manifest is nested too deeply") from None
    out = []
    for n, doc in enumerate(docs, 1):
        if not isinstance(doc, dict) or not isinstance(doc.get("kind"), str):
            raise ManifestError(f"Document {n} is not a Kubernetes object (no kind)")
        _depth(doc)
        if doc["kind"] == "List" and isinstance(doc.get("items"), list):
            out.extend(i for i in doc["items"] if isinstance(i, dict) and "kind" in i)
        else:
            out.append(doc)
    if not out:
        raise ManifestError("No Kubernetes objects found")
    return out


# ── helpers ──────────────────────────────────────────────────────

def _meta(obj: dict, key: str, default: str = "") -> str:
    meta = obj.get("metadata")
    value = meta.get(key) if isinstance(meta, dict) else None
    return value if isinstance(value, str) else default


def namespace_of(obj: dict) -> str:
    return _meta(obj, "namespace", "default")


def find(objs: list[dict], kind: str, name: str | None = None,
         namespace: str | None = None) -> list[dict]:
    return [o for o in objs if o.get("kind") == kind
            and (name is None or _meta(o, "name") == name)
            and (namespace is None or namespace_of(o) == namespace)]


def pod_spec(obj: dict) -> dict | None:
    node = obj
    for key in _POD_PATHS.get(obj.get("kind"), ()):
        node = node.get(key) if isinstance(node, dict) else None
    return node if isinstance(node, dict) and obj.get("kind") in _POD_PATHS else None


def containers(spec: dict) -> list[dict]:
    out = []
    for key in ("initContainers", "containers", "ephemeralContainers"):
        items = spec.get(key)
        if isinstance(items, list):
            out.extend(c for c in items if isinstance(c, dict))
    return out


def _sc(obj: dict) -> dict:
    sc = obj.get("securityContext")
    return sc if isinstance(sc, dict) else {}


def _workloads(objs: list[dict], target: dict | None) -> list[tuple[dict, dict]]:
    out = []
    for o in objs:
        spec = pod_spec(o)
        if spec is None:
            continue
        if target:
            if target.get("kind") and o.get("kind") != target["kind"]:
                continue
            if target.get("name") and _meta(o, "name") != target["name"]:
                continue
        out.append((o, spec))
    return out


def _label(obj: dict) -> str:
    return f"{obj.get('kind')}/{_meta(obj, 'name', '?')}"


# ── RBAC ─────────────────────────────────────────────────────────

def _matches(patterns, value: str) -> bool:
    return isinstance(patterns, list) and ("*" in patterns or value in patterns)


def _rule_allows(rule: dict, verb: str, group: str, resource: str, name: str | None) -> bool:
    if not isinstance(rule, dict) or not _matches(rule.get("verbs"), verb):
        return False
    if not _matches(rule.get("apiGroups"), group):
        return False
    resources = rule.get("resources")
    if not isinstance(resources, list):
        return False
    base = resource.split("/", 1)[0]
    if not ("*" in resources or resource in resources
            or ("/" in resource and f"*/{resource.split('/', 1)[1]}" in resources)
            or (resource == base and base in resources)):
        return False
    names = rule.get("resourceNames")
    if isinstance(names, list) and names:
        # A rule limited to names cannot grant list/watch/create on the collection.
        return name is not None and name in names
    return True


def _subject_matches(subject: dict, who: str, binding_ns: str) -> bool:
    if not isinstance(subject, dict):
        return False
    kind, name = subject.get("kind"), subject.get("name")
    if kind == "ServiceAccount":
        ns = subject.get("namespace") or binding_ns
        return who == f"system:serviceaccount:{ns}:{name}"
    if kind == "User":
        return who == name
    if kind == "Group":
        if name == "system:authenticated":
            return who != "system:anonymous"
        if name == "system:unauthenticated":
            return who == "system:anonymous"
        if name == "system:serviceaccounts":
            return who.startswith("system:serviceaccount:")
        if isinstance(name, str) and name.startswith("system:serviceaccounts:"):
            return who.startswith(f"system:serviceaccount:{name.split(':', 2)[2]}:")
    return False


# Built-in ClusterRoles a manifest may bind without defining.
_BUILTIN = {
    "cluster-admin": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
    "admin": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
    "edit": [{"apiGroups": ["", "apps", "batch"], "resources": ["*"],
              "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}],
    "view": [{"apiGroups": ["", "apps", "batch"],
              "resources": ["pods", "pods/log", "services", "configmaps", "deployments",
                            "replicasets", "jobs", "endpoints", "events"],
              "verbs": ["get", "list", "watch"]}],
}


def rbac_can(objs: list[dict], who: str, verb: str, resource: str, *,
             namespace: str | None = "default", group: str = "",
             name: str | None = None) -> dict:
    """Does RBAC in these manifests let `who` do this? Returns the grant, if any.

    `namespace=None` asks about the cluster scope (all namespaces).
    """
    cluster_roles = {_meta(o, "name"): o.get("rules") or [] for o in find(objs, "ClusterRole")}
    roles = {(namespace_of(o), _meta(o, "name")): o.get("rules") or [] for o in find(objs, "Role")}

    def rules_for(ref: dict, binding_ns: str | None):
        if not isinstance(ref, dict):
            return []
        if ref.get("kind") == "ClusterRole":
            return cluster_roles.get(ref.get("name"), _BUILTIN.get(ref.get("name"), []))
        if ref.get("kind") == "Role" and binding_ns is not None:
            return roles.get((binding_ns, ref.get("name")), [])
        return []

    bindings = [(b, None) for b in find(objs, "ClusterRoleBinding")]
    if namespace is not None:
        bindings += [(b, namespace_of(b)) for b in find(objs, "RoleBinding", namespace=namespace)]
    for binding, ns in bindings:
        subjects = binding.get("subjects")
        if not isinstance(subjects, list) or not any(
                _subject_matches(s, who, ns or "default") for s in subjects):
            continue
        for rule in rules_for(binding.get("roleRef"), ns):
            if _rule_allows(rule, verb, group, resource, name):
                ref = binding.get("roleRef", {})
                return {"allowed": True,
                        "via": f"{binding.get('kind')}/{_meta(binding, 'name')} -> "
                               f"{ref.get('kind')}/{ref.get('name')}"}
    return {"allowed": False, "via": None}


# ── network policy ───────────────────────────────────────────────

def _selects(selector, labels: dict) -> bool:
    """A Kubernetes label selector. An empty selector selects everything."""
    if selector is None:
        return True
    if not isinstance(selector, dict):
        return False
    want = selector.get("matchLabels")
    if isinstance(want, dict) and any(str(labels.get(k)) != str(v) or k not in labels
                                      for k, v in want.items()):
        return False
    exprs = selector.get("matchExpressions")
    for e in exprs if isinstance(exprs, list) else []:
        if not isinstance(e, dict):
            return False
        key, op = e.get("key"), e.get("operator")
        values = [str(v) for v in e.get("values") or []] if isinstance(e.get("values"), list) else []
        have = key in labels
        if op == "In" and not (have and str(labels[key]) in values):
            return False
        if op == "NotIn" and have and str(labels[key]) in values:
            return False
        if op == "Exists" and not have:
            return False
        if op == "DoesNotExist" and have:
            return False
        if op not in ("In", "NotIn", "Exists", "DoesNotExist"):
            return False
    return True


def _namespace_labels(objs: list[dict], name: str) -> dict:
    labels = {"kubernetes.io/metadata.name": name}
    for ns in find(objs, "Namespace", name):
        extra = (ns.get("metadata") or {}).get("labels")
        if isinstance(extra, dict):
            labels.update(extra)
    return labels


def _ip_in_block(block, ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        if addr not in ipaddress.ip_network(str(block.get("cidr")), strict=False):
            return False
        return not any(addr in ipaddress.ip_network(str(x), strict=False)
                       for x in (block.get("except") or []))
    except (ValueError, TypeError, AttributeError):
        return False


def _port_allowed(ports, port: int | None, protocol: str) -> bool:
    if not isinstance(ports, list) or not ports:
        return True                                   # no ports listed: every port
    if port is None:
        return False                                  # asked about all ports, rule names some
    for p in ports:
        if not isinstance(p, dict) or str(p.get("protocol", "TCP")).upper() != protocol:
            continue
        first = p.get("port")
        if first is None:
            return True
        last = p.get("endPort", first)
        if isinstance(first, int) and isinstance(last, int) and not isinstance(first, bool):
            if first <= port <= last:
                return True
    return False


def netpol_allows(objs: list[dict], direction: str, pod: dict, peer: dict,
                  port: int | None = None, protocol: str = "TCP") -> dict:
    """Would NetworkPolicy let this traffic through? Returns {allowed, via}.

    `pod` is the workload the policies are attached to ({namespace, labels}).
    `peer` is the other end: another pod ({namespace, labels}) or an address
    ({ip}). As in Kubernetes, a pod that no policy selects is open, and once
    any policy selects it only what a rule allows gets through. An ipBlock is
    matched against address peers only.
    """
    kind = "Ingress" if direction == "ingress" else "Egress"
    ns = pod.get("namespace", "default")
    labels = pod.get("labels") or {}
    selecting = []
    for np in find(objs, "NetworkPolicy", namespace=ns):
        spec = np.get("spec") if isinstance(np.get("spec"), dict) else {}
        types = spec.get("policyTypes")
        if not isinstance(types, list) or not types:
            types = ["Ingress"] + (["Egress"] if "egress" in spec else [])
        if kind in types and _selects(spec.get("podSelector") or {}, labels):
            selecting.append((np, spec))
    if not selecting:
        return {"allowed": True, "via": "no NetworkPolicy selects these pods"}
    for np, spec in selecting:
        rules = spec.get(direction)
        for rule in rules if isinstance(rules, list) else []:
            rule = rule if isinstance(rule, dict) else {}
            if not _port_allowed(rule.get("ports"), port, protocol.upper()):
                continue
            peers = rule.get("from" if direction == "ingress" else "to")
            if not isinstance(peers, list) or not peers:
                return {"allowed": True, "via": f"NetworkPolicy/{_meta(np, 'name')} (any peer)"}
            for pr in peers:
                if not isinstance(pr, dict):
                    continue
                if "ip" in peer:
                    ok = isinstance(pr.get("ipBlock"), dict) and _ip_in_block(pr["ipBlock"], peer["ip"])
                elif "ipBlock" in pr:
                    ok = False
                else:
                    peer_ns = peer.get("namespace", "default")
                    if "namespaceSelector" in pr:
                        ok = _selects(pr.get("namespaceSelector") or {}, _namespace_labels(objs, peer_ns))
                    else:
                        ok = peer_ns == ns
                    ok = ok and ("podSelector" not in pr
                                 or _selects(pr.get("podSelector") or {}, peer.get("labels") or {}))
                if ok:
                    return {"allowed": True, "via": f"NetworkPolicy/{_meta(np, 'name')}"}
    return {"allowed": False, "via": None}


# ── checks ───────────────────────────────────────────────────────

_SECRET_WORDS = ("password", "passwd", "secret", "token", "apikey", "api_key",
                 "access_key", "private_key", "credential")


def _check_pod_rule(rule: str, obj: dict, spec: dict, check: dict | None = None) -> str | None:
    """Return a problem description, or None when this workload passes."""
    cs = containers(spec)
    label = _label(obj)
    if rule == "not_privileged":
        bad = [c.get("name") for c in cs if _sc(c).get("privileged") is True]
        return f"{label}: container {bad[0]!r} is still privileged" if bad else None
    if rule == "no_host_path":
        vols = spec.get("volumes") if isinstance(spec.get("volumes"), list) else []
        bad = [v.get("name") for v in vols if isinstance(v, dict) and "hostPath" in v]
        return f"{label}: volume {bad[0]!r} still mounts a hostPath" if bad else None
    if rule == "host_path_limited":
        # Some agents do need a slice of the node (logs). Allow only the listed
        # paths, and only read-only.
        allowed = [str(p).rstrip("/") for p in (check or {}).get("allow", [])]
        vols = spec.get("volumes") if isinstance(spec.get("volumes"), list) else []
        host = {}
        for v in vols:
            if isinstance(v, dict) and isinstance(v.get("hostPath"), dict):
                path = str(v["hostPath"].get("path", "")).rstrip("/") or "/"
                if path not in allowed:
                    return (f"{label}: volume {v.get('name')!r} mounts {path} from the node; "
                            f"only {', '.join(allowed) or 'nothing'} is needed")
                host[v.get("name")] = path
        for c in cs:
            for m in (c.get("volumeMounts") if isinstance(c.get("volumeMounts"), list) else []):
                if isinstance(m, dict) and m.get("name") in host and m.get("readOnly") is not True:
                    return (f"{label}: container {c.get('name')!r} mounts the node's "
                            f"{host[m['name']]} writable; set readOnly: true")
        return None
    if rule == "no_host_namespaces":
        bad = [k for k in ("hostPID", "hostNetwork", "hostIPC") if spec.get(k) is True]
        return f"{label}: {bad[0]} is still true" if bad else None
    if rule == "run_as_non_root":
        pod_ok = _sc(spec).get("runAsNonRoot") is True
        for c in cs:
            sc = _sc(c)
            if sc.get("runAsUser") == 0 or _sc(spec).get("runAsUser") == 0 and "runAsUser" not in sc:
                return f"{label}: container {c.get('name')!r} runs as user 0 (root)"
            if not (sc.get("runAsNonRoot") is True or (pod_ok and sc.get("runAsNonRoot") is not False)):
                return f"{label}: container {c.get('name')!r} does not set runAsNonRoot: true"
        return None
    if rule == "no_privilege_escalation":
        bad = [c.get("name") for c in cs if _sc(c).get("allowPrivilegeEscalation") is not False]
        return (f"{label}: container {bad[0]!r} does not set allowPrivilegeEscalation: false"
                if bad else None)
    if rule == "drop_all_capabilities":
        for c in cs:
            caps = _sc(c).get("capabilities")
            drop = caps.get("drop") if isinstance(caps, dict) else None
            if not (isinstance(drop, list) and any(str(d).upper() == "ALL" for d in drop)):
                return f"{label}: container {c.get('name')!r} does not drop ALL capabilities"
            add = caps.get("add") if isinstance(caps, dict) else None
            if isinstance(add, list) and any(str(a).upper() in ("SYS_ADMIN", "ALL", "SYS_PTRACE",
                                                              "SYS_MODULE", "DAC_READ_SEARCH")
                                             for a in add):
                return f"{label}: container {c.get('name')!r} adds a dangerous capability back"
        return None
    if rule == "read_only_root":
        bad = [c.get("name") for c in cs if _sc(c).get("readOnlyRootFilesystem") is not True]
        return f"{label}: container {bad[0]!r} has a writable root filesystem" if bad else None
    if rule == "no_token_automount":
        return (None if spec.get("automountServiceAccountToken") is False
                else f"{label}: the service account token is still mounted into the pod")
    if rule == "no_literal_secrets":
        for c in cs:
            env = c.get("env") if isinstance(c.get("env"), list) else []
            for e in env:
                if not isinstance(e, dict):
                    continue
                name = str(e.get("name", "")).lower()
                if "value" in e and e.get("value") not in (None, "") \
                        and any(w in name for w in _SECRET_WORDS):
                    return (f"{label}: env {e.get('name')!r} still holds its value in the "
                            "manifest; reference a Secret with valueFrom.secretKeyRef")
        return None
    if rule == "image_pinned":
        for c in cs:
            image = str(c.get("image", ""))
            if "@sha256:" in image:
                continue
            tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
            if not tag or tag == "latest":
                return f"{label}: image {image!r} is not pinned to a version or digest"
        return None
    if rule == "image_by_digest":
        bad = [c.get("image") for c in cs if "@sha256:" not in str(c.get("image", ""))]
        return f"{label}: image {bad[0]!r} is not pinned by digest" if bad else None
    if rule == "resource_limits":
        for c in cs:
            lim = (c.get("resources") or {}).get("limits") if isinstance(c.get("resources"), dict) else None
            if not (isinstance(lim, dict) and "memory" in lim):
                return f"{label}: container {c.get('name')!r} has no memory limit"
        return None
    raise ManifestError(f"Unknown pod rule {rule!r}")


POD_RULES = ("not_privileged", "no_host_path", "host_path_limited", "no_host_namespaces", "run_as_non_root",
             "no_privilege_escalation", "drop_all_capabilities", "read_only_root",
             "no_token_automount", "no_literal_secrets", "image_pinned", "image_by_digest",
             "resource_limits")


def run_check(check: dict, objs: list[dict]) -> dict:
    """Run one scenario check. Returns {id, passed, message}."""
    kind = check["kind"]
    cid = check.get("id", kind)
    ok_msg = check.get("pass", "OK")

    def result(problem: str | None):
        return {"id": cid, "title": check.get("title", cid), "passed": problem is None,
                "message": ok_msg if problem is None else problem}

    if kind == "pod":
        work = _workloads(objs, check.get("target"))
        if not work:
            return result("The workload this check looks at is no longer in the manifest")
        for obj, spec in work:
            problem = _check_pod_rule(check["rule"], obj, spec, check)
            if problem:
                return result(problem)
        return result(None)
    if kind == "exists":
        want = check["target"]
        found = find(objs, want["kind"], want.get("name"), want.get("namespace"))
        return result(None if found else
                      f"{want['kind']}/{want.get('name', '*')} must still be there: the fix has "
                      "to keep the application running, not delete it")
    if kind in ("rbac_denies", "rbac_allows"):
        got = rbac_can(objs, check["subject"], check["verb"], check["resource"],
                       namespace=check.get("namespace", "default"), group=check.get("group", ""),
                       name=check.get("name"))
        what = f"{check['verb']} {check['resource']}" + (
            f" in {check['namespace']}" if check.get("namespace") else " cluster-wide")
        short = check["subject"].rsplit(":", 1)[-1]
        if kind == "rbac_denies":
            return result(f"{short} can still {what} (via {got['via']})" if got["allowed"] else None)
        return result(None if got["allowed"] else
                      f"{short} can no longer {what}, which the application needs")
    if kind in ("netpol_allows", "netpol_denies"):
        direction = check.get("direction", "ingress")
        pod, peer, port = check["pod"], check["peer"], check.get("port")
        got = netpol_allows(objs, direction, pod, peer, port, check.get("protocol", "TCP"))
        what = check.get("describe") or (
            f"{'reach' if direction == 'egress' else 'be reached by'} "
            f"{peer.get('ip') or peer.get('name') or 'that peer'}" + (f" on port {port}" if port else ""))
        who = pod.get("name", "the workload")
        if kind == "netpol_denies":
            return result(f"{who} can still {what} ({got['via']})" if got["allowed"] else None)
        return result(None if got["allowed"] else
                      f"{who} can no longer {what}, which the application needs")
    if kind == "no_external_service":
        for svc in find(objs, "Service", check.get("name")):
            stype = (svc.get("spec") or {}).get("type", "ClusterIP")
            if stype in ("NodePort", "LoadBalancer"):
                return result(f"Service/{_meta(svc, 'name')} is still type {stype}, reachable "
                              "from outside the cluster")
        return result(None)
    if kind == "no_container_arg":
        for obj, spec in _workloads(objs, check.get("target")):
            for c in containers(spec):
                words = [str(a) for key in ("command", "args")
                         for a in (c.get(key) if isinstance(c.get(key), list) else [])]
                if any(check["arg"] in w for w in words):
                    return result(f"{_label(obj)}: container {c.get('name')!r} still starts "
                                  f"with {check['arg']}")
        return result(None)
    if kind == "default_deny_ingress":
        ns = check.get("namespace", "default")
        for np in find(objs, "NetworkPolicy", namespace=ns):
            spec = np.get("spec") or {}
            types = spec.get("policyTypes") or ["Ingress"]
            if spec.get("podSelector") in ({}, {"matchLabels": {}}) and "Ingress" in types \
                    and not spec.get("ingress"):
                return result(None)
        return result(f"No NetworkPolicy in {ns} selects every pod and denies ingress by default")
    if kind == "secret_referenced":
        name = check["name"]
        for obj, spec in _workloads(objs, check.get("target")):
            for c in containers(spec):
                for e in (c.get("env") if isinstance(c.get("env"), list) else []):
                    ref = ((e or {}).get("valueFrom") or {}).get("secretKeyRef") or {}
                    if ref.get("name") == name:
                        return result(None)
                for ef in (c.get("envFrom") if isinstance(c.get("envFrom"), list) else []):
                    if ((ef or {}).get("secretRef") or {}).get("name") == name:
                        return result(None)
        return result(f"No container takes its credentials from Secret {name!r}")
    if kind == "no_plain_configmap_secrets":
        for cm in find(objs, "ConfigMap"):
            data = cm.get("data") if isinstance(cm.get("data"), dict) else {}
            for key in data:
                if any(w in str(key).lower() for w in _SECRET_WORDS):
                    return result(f"ConfigMap/{_meta(cm, 'name')} still holds {key!r}; "
                                  "ConfigMaps are not for credentials")
        return result(None)
    raise ManifestError(f"Unknown check kind {kind!r}")


def grade(checks: list[dict], text: str) -> dict:
    """Run every check against a learner's manifest."""
    objs = load(text)
    results = [run_check(c, objs) for c in checks]
    return {"passed": all(r["passed"] for r in results), "results": results,
            "objects": len(objs)}
