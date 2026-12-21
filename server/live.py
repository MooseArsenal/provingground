"""
Live mode: check a fix against a real API server on a local `kind` cluster.

Off unless PROVINGGROUND_LIVE=1 and the server is bound to loopback. When on,
this module is the only code in Proving Ground that starts another program.
The rules it keeps:

  * It only ever talks to a kind cluster named "provingground" that it created
    itself, through a kubeconfig file in its own data directory. It never reads
    or writes the user's ~/.kube/config and never uses their current context.
  * Before every use it checks that the kubeconfig still points at a loopback
    address, so a swapped file cannot aim it at a real cluster.
  * Programs are started with an argument list, never through a shell. Learner
    text reaches kubectl only as JSON on standard input, after it has been
    parsed by the same strict loader the offline grader uses and rebuilt here.
  * No container is ever started from a learner's manifest. RBAC and other
    passive objects are applied; anything that would run a pod (Deployment,
    DaemonSet, Pod, Job ...) is sent as a server-side dry run only, which asks
    the API server and its admission checks for a verdict and creates nothing.
  * Learner objects are confined to the scenario's own namespaces and may not
    touch built-in cluster roles.
  * The audit log is read from the cluster's own node container with a fixed
    `docker exec`. It holds request metadata only.
  * The attack replay sends only requests written in the scenario file, as a
    service account of the scenario, with a token that lasts ten minutes. It
    reads, and it dry-runs anything that would write. It checks who it is
    before it sends anything, and never uses the administrator's credentials.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from provingground import detect, manifests

CLUSTER = "provingground"
CONTEXT = f"kind-{CLUSTER}"
LABEL = "provingground.local/scenario"

APPLY_KINDS = {"ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding",
               "ConfigMap", "Secret", "Service", "NetworkPolicy"}
DRY_RUN_KINDS = {"Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob"}
CLUSTER_SCOPED = {"ClusterRole", "ClusterRoleBinding"}
PROTECTED_NAMESPACES = {"default", "kube-system", "kube-public", "kube-node-lease", "local-path-storage"}
BUILTIN_ROLES = {"cluster-admin", "admin", "edit", "view"}

_NAME = re.compile(r"^[a-z0-9]([a-z0-9.:-]{0,251}[a-z0-9])?$")
_NS = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_WORD = re.compile(r"^[a-z*][a-z0-9.*-]{0,62}$")
_SUBJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:@_-]{0,252}$")
_MAX_OUTPUT = 600


class LiveError(Exception):
    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.status = status


# ── running programs ─────────────────────────────────────────────

def _default_runner(args: list[str], stdin: str | None, timeout: float) -> tuple[int, str, str]:
    env = dict(os.environ)
    env["KUBECONFIG"] = str(kubeconfig_path())     # never the user's own config
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        done = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout,
                              shell=False, env=env, creationflags=flags, encoding="utf-8",
                              errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "", f"Timed out after {int(timeout)} seconds"
    except OSError as exc:
        return 127, "", f"Could not start {Path(args[0]).name}: {exc.strerror or exc}"
    return done.returncode, done.stdout or "", done.stderr or ""


_runner = _default_runner      # tests replace this


def _run(tool: str, args: list[str], stdin: str | None = None, timeout: float = 120) -> tuple[int, str, str]:
    path = shutil.which(tool) if _runner is _default_runner else tool
    if not path:
        return 127, "", f"{tool} is not installed"
    return _runner([path, *args], stdin, timeout)


def _clip(text: str) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= _MAX_OUTPUT else text[:_MAX_OUTPUT] + " …"


def _tail(text: str) -> str:
    """The end of a long tool error, which is where the cause is."""
    text = " ".join((text or "").split())
    return text if len(text) <= _MAX_OUTPUT else "… " + text[-_MAX_OUTPUT:]


# ── configuration ────────────────────────────────────────────────

def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def disabled_reason() -> str | None:
    if os.environ.get("PROVINGGROUND_LIVE") != "1":
        return "Live mode is off. Start the server with PROVINGGROUND_LIVE=1 to turn it on."
    if not _is_loopback(os.environ.get("PROVINGGROUND_HOST", "127.0.0.1")):
        return "Live mode only works when the server is bound to this machine (loopback)."
    return None


def enabled() -> bool:
    return disabled_reason() is None


def kubeconfig_path() -> Path:
    base = Path(os.environ.get("PROVINGGROUND_DATA_DIR", "data")).resolve()
    return base / "live" / "kubeconfig"


def _require_enabled() -> None:
    reason = disabled_reason()
    if reason:
        raise LiveError(reason, 403)


def _require_local_cluster() -> None:
    """The kubeconfig must exist and its only cluster must be on loopback."""
    path = kubeconfig_path()
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        clusters = doc["clusters"]
        servers = [c["cluster"]["server"] for c in clusters]
        contexts = [c["name"] for c in doc["contexts"]]
    except (OSError, yaml.YAMLError, KeyError, TypeError):
        raise LiveError("There is no live cluster yet. Create it first.") from None
    if contexts != [CONTEXT] or len(servers) != 1:
        raise LiveError("The live kubeconfig is not the one Proving Ground wrote. Delete the cluster and create it again.")
    if not _is_loopback(urlsplit(servers[0]).hostname or ""):
        raise LiveError("The live kubeconfig does not point at this machine. Refusing to use it.")


def _kubectl(args: list[str], stdin: str | None = None, timeout: float = 120) -> tuple[int, str, str]:
    return _run("kubectl", ["--kubeconfig", str(kubeconfig_path()), "--context", CONTEXT, *args],
                stdin, timeout)


# ── cluster lifecycle ────────────────────────────────────────────

_lock = threading.Lock()                 # one cluster operation at a time
_job = {"action": "", "state": "idle", "message": ""}
_status_cache: tuple[float, dict] | None = None


# Recent Kubernetes refuses to start on cgroup v1 unless told otherwise, and
# Docker Desktop on some WSL 2 kernels still runs cgroup v1.
_CGROUP_V1_PATCH = "kind: KubeletConfiguration\nfailCgroupV1: false\n"

# The cluster keeps an API-server audit log, so a detection rule can be tried
# against the requests a replayed attack really made. Metadata only: who did
# what to which object, never request or response bodies.
NODE = f"{CLUSTER}-control-plane"
_AUDIT_DIR = "/etc/kubernetes/audit"
_AUDIT_LOG = "/var/log/kubernetes/audit/audit.log"
_AUDIT_POLICY = """apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
  - level: None
    nonResourceURLs: ["/healthz*", "/livez*", "/readyz*", "/metrics", "/version"]
  - level: None
    verbs: ["watch"]
  - level: None
    resources:
      - group: coordination.k8s.io
        resources: ["leases"]
  - level: Metadata
"""
_AUDIT_PATCH = f"""kind: ClusterConfiguration
apiServer:
  extraArgs:
    audit-policy-file: {_AUDIT_DIR}/policy.yaml
    audit-log-path: {_AUDIT_LOG}
    audit-log-maxsize: "50"
    audit-log-maxbackup: "1"
  extraVolumes:
    - name: audit-policy
      hostPath: {_AUDIT_DIR}
      mountPath: {_AUDIT_DIR}
      readOnly: true
      pathType: DirectoryOrCreate
    - name: audit-logs
      hostPath: /var/log/kubernetes/audit
      mountPath: /var/log/kubernetes/audit
      readOnly: false
      pathType: DirectoryOrCreate
"""


def _kind_config(policy: Path, cgroup_v1: bool) -> str:
    node = {"role": "control-plane",
            "extraMounts": [{"hostPath": policy.as_posix(), "containerPath": f"{_AUDIT_DIR}/policy.yaml",
                             "readOnly": True}],
            "kubeadmConfigPatches": ([_CGROUP_V1_PATCH] if cgroup_v1 else []) + [_AUDIT_PATCH]}
    return yaml.safe_dump({"kind": "Cluster", "apiVersion": "kind.x-k8s.io/v1alpha4", "nodes": [node]},
                          sort_keys=False)


def _docker_cgroup_v1() -> bool:
    rc, out, _ = _run("docker", ["info", "--format", "{{.CgroupVersion}}"], timeout=10)
    return rc == 0 and out.strip() == "1"


def _cluster_exists() -> bool:
    rc, out, _ = _run("kind", ["get", "clusters"], timeout=20)
    return rc == 0 and CLUSTER in out.split()


def status() -> dict:
    global _status_cache
    reason = disabled_reason()
    if reason:
        return {"enabled": False, "reason": reason}
    now = time.monotonic()
    if _status_cache and now - _status_cache[0] < 4 and _job["state"] != "running":
        return _status_cache[1] | {"job": dict(_job)}
    tools = {t: bool(shutil.which(t)) if _runner is _default_runner else True
             for t in ("docker", "kind", "kubectl")}
    docker_up = False
    if tools["docker"]:
        rc, _, _ = _run("docker", ["info", "--format", "{{.ServerVersion}}"], timeout=10)
        docker_up = rc == 0
    cluster = bool(tools["kind"] and docker_up and _job["state"] != "running" and _cluster_exists())
    result = {"enabled": True, "tools": tools, "docker_running": docker_up, "cluster": cluster,
              "cluster_name": CLUSTER}
    _status_cache = (now, result)
    return result | {"job": dict(_job)}


def _work(action: str) -> None:
    global _status_cache
    try:
        path = kubeconfig_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        if action == "create":
            policy = path.with_name("audit-policy.yaml")
            policy.write_text(_AUDIT_POLICY, encoding="utf-8")
            config = path.with_name("kind-config.yaml")
            config.write_text(_kind_config(policy, _docker_cgroup_v1()), encoding="utf-8")
            rc, _, err = _run("kind", ["create", "cluster", "--name", CLUSTER, "--kubeconfig", str(path),
                                       "--config", str(config), "--wait", "120s"], timeout=900)
        else:
            rc, _, err = _run("kind", ["delete", "cluster", "--name", CLUSTER, "--kubeconfig", str(path)],
                              timeout=180)
            if rc == 0:
                path.unlink(missing_ok=True)
        _job.update(state="done" if rc == 0 else "error",
                    message="" if rc == 0 else _tail(err) or f"kind exited with {rc}")
    except Exception as exc:  # noqa: BLE001 - the thread must always release the lock
        _job.update(state="error", message=_clip(str(exc)))
    finally:
        _status_cache = None
        _lock.release()


def start(action: str, background: bool = True) -> dict:
    _require_enabled()
    if action not in ("create", "delete"):
        raise LiveError("Unknown action", 422)
    for tool in ("docker", "kind"):
        if _runner is _default_runner and not shutil.which(tool):
            raise LiveError(f"{tool} is not installed on this machine.")
    if not _lock.acquire(blocking=False):
        raise LiveError("The live cluster is busy. Wait for the current step to finish.")
    _job.update(action=action, state="running", message="")
    if background:
        threading.Thread(target=_work, args=(action,), daemon=True, name=f"live-{action}").start()
    else:
        _work(action)
    return dict(_job)


# ── verifying a fix ──────────────────────────────────────────────

def scenario_namespaces(doc: dict) -> list[str]:
    names = set()
    for obj in manifests.load(doc["manifest"]):
        meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
        ns = meta.get("name") if obj.get("kind") == "Namespace" else meta.get("namespace")
        if isinstance(ns, str) and _NS.match(ns) and ns not in PROTECTED_NAMESPACES:
            names.add(ns)
    return sorted(names)


def _prepare(objs: list[dict], sid: str, allowed_ns: set[str]) -> tuple[list[dict], list[dict], list[str]]:
    """Split learner objects into (apply, dry-run, skipped notes), rebuilt and confined."""
    apply, dry, skipped = [], [], []
    for obj in objs:
        kind = obj.get("kind")
        meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
        name = meta.get("name")
        label = f"{kind}/{name}"
        if kind == "Namespace":
            continue                                  # namespaces are managed here
        if kind not in APPLY_KINDS and kind not in DRY_RUN_KINDS:
            skipped.append(f"{label}: this kind is not sent to the cluster in live mode")
            continue
        if not isinstance(obj.get("apiVersion"), str) or not isinstance(name, str) or not _NAME.match(name):
            raise LiveError(f"{label} needs an apiVersion and a valid lowercase name", 422)
        clean_meta: dict = {"name": name, "labels": {LABEL: sid}}
        if isinstance(meta.get("labels"), dict):
            clean_meta["labels"] = {str(k): str(v) for k, v in meta["labels"].items()} | {LABEL: sid}
        if kind in CLUSTER_SCOPED:
            if name in BUILTIN_ROLES or name.startswith("system:") or name.startswith("kubeadm:") \
                    or name.startswith("kindnet") or name.startswith("local-path"):
                raise LiveError(f"{label}: live mode will not change a built-in cluster role or binding. "
                                "Give it another name.", 422)
        else:
            ns = meta.get("namespace", "default")
            if ns not in allowed_ns:
                raise LiveError(f"{label}: live mode only works in this scenario's namespaces "
                                f"({', '.join(sorted(allowed_ns))}), not \"{ns}\"", 422)
            clean_meta["namespace"] = ns
        clean = {k: v for k, v in obj.items() if k not in ("metadata", "status")}
        clean["metadata"] = clean_meta                # drops finalizers, owner references and the rest
        (dry if kind in DRY_RUN_KINDS else apply).append(clean)
    return apply, dry, skipped


def _as_list(items: list[dict]) -> str:
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": items})


def _can_i(check: dict) -> tuple[str | None, str]:
    subject, verb, resource = check.get("subject", ""), check.get("verb", ""), check.get("resource", "")
    group, name, ns = check.get("group") or "", check.get("name"), check.get("namespace")
    if not (_SUBJECT.match(str(subject)) and _WORD.match(str(verb)) and _WORD.match(str(resource))):
        return None, "This check cannot be asked of a live cluster"
    target = resource + (f".{group}" if group else "") + (f"/{name}" if name else "")
    args = ["auth", "can-i", verb, target, "--as", subject]
    parts = subject.split(":")
    if len(parts) == 4 and parts[:2] == ["system", "serviceaccount"]:
        args += ["--as-group", "system:serviceaccounts", "--as-group", f"system:serviceaccounts:{parts[2]}",
                 "--as-group", "system:authenticated"]
    args += ["--namespace", ns] if ns else ["--all-namespaces"]
    rc, out, err = _kubectl(args, timeout=30)
    answer = out.strip().split("\n")[0].strip().lower() if out.strip() else ""
    if answer.startswith("yes"):
        return "yes", ""
    if answer.startswith("no"):
        return "no", ""
    return None, _clip(err) or f"kubectl exited with {rc}"


def _deploy(sid: str, namespaces: list[str], apply: list[dict], dry: list[dict]) -> tuple[list[str], list[str]]:
    """Reset the scenario's corner of the cluster and put these objects in it."""
    errors: list[str] = []
    # 1. clear what the last run of this scenario left behind
    if namespaces:
        rc, _, err = _kubectl(["delete", "namespace", *namespaces, "--ignore-not-found",
                               "--wait=true", "--timeout=120s"], timeout=150)
        if rc != 0:
            raise LiveError("Could not reset the scenario's namespaces: " + _clip(err))
    _kubectl(["delete", "clusterrolebinding,clusterrole", "--selector", f"{LABEL}={sid}",
              "--ignore-not-found"], timeout=60)
    # 2. namespaces, labelled so admission reports what the restricted profile would flag
    ns_objs = [{"apiVersion": "v1", "kind": "Namespace",
                "metadata": {"name": ns, "labels": {LABEL: sid, "pod-security.kubernetes.io/warn": "restricted"}}}
               for ns in namespaces]
    rc, _, err = _kubectl(["apply", "-f", "-"], _as_list(ns_objs), timeout=60)
    if rc != 0:
        raise LiveError("Could not create the scenario's namespaces: " + _clip(err))
    # 3. passive objects for real
    if apply:
        rc, _, err = _kubectl(["apply", "-f", "-"], _as_list(apply), timeout=90)
        if rc != 0:
            errors.append("The API server rejected part of the manifest: " + _clip(err))
    # 4. workloads as a server-side dry run: validated and admitted, never created
    pod_security: list[str] = []
    if dry:
        rc, _, err = _kubectl(["apply", "--dry-run=server", "-f", "-"], _as_list(dry), timeout=90)
        for line in err.splitlines():
            if line.startswith("Warning:"):
                pod_security.append(_clip(line[len("Warning:"):]))
        if rc != 0:
            rest = " ".join(l for l in err.splitlines() if not l.startswith("Warning:"))
            errors.append("The API server would not accept a workload: " + _clip(rest))
    return errors, pod_security


def verify(sid: str, doc: dict, text: str) -> dict:
    """Apply a learner's fix to the live cluster and ask the API server about it."""
    _require_enabled()
    objs = manifests.load(text)                        # ManifestError on bad input
    namespaces = scenario_namespaces(doc)
    apply, dry, skipped = _prepare(objs, sid, set(namespaces))
    if not _lock.acquire(blocking=False):
        raise LiveError("The live cluster is busy. Wait for the current step to finish.")
    try:
        _require_local_cluster()
        errors, pod_security = _deploy(sid, namespaces, apply, dry)
        # 5. ask the API server the scenario's RBAC questions
        checks = []
        for check in doc["fix"]["checks"]:
            if check.get("kind") not in ("rbac_denies", "rbac_allows"):
                continue
            want = "yes" if check["kind"] == "rbac_allows" else "no"
            got, note = _can_i(check)
            checks.append({"id": check["id"], "title": check["title"], "expected": want,
                           "answer": got, "agrees": got == want, "note": note})
        # With no access checks there is nothing for the cluster to agree with: report neither pass nor fail.
        ok = False if errors else (all(c["agrees"] for c in checks) if checks else None)
        return {"ok": ok, "applied": len(apply), "dry_run": len(dry), "skipped": skipped,
                "checks": checks, "pod_security": pod_security[:20], "errors": errors,
                "namespaces": namespaces}
    finally:
        _lock.release()


# ── replaying the attack ─────────────────────────────────────────
#
# A scenario may ship a `replay`: the requests its attacker makes with a
# stolen service account token. Live mode mints a real, short-lived token for
# that account and sends those requests to the API server, once against the
# scenario as shipped and once against the learner's fix.
#
# The requests come from the scenario file, never from the learner. Reads are
# sent as they are; anything that would change the cluster is sent as a
# server-side dry run, which is still authorised (or refused) for real.

REPLAY_VERBS = ("get", "list", "create")
_TOKEN_SECONDS = 600                     # the shortest lifetime the API server accepts


def replay_spec(doc: dict) -> dict | None:
    """The scenario's replay, checked. None when it has none."""
    spec = doc.get("replay")
    if spec is None:
        return None
    ident = spec.get("identity") if isinstance(spec, dict) else None
    if not (isinstance(ident, dict) and _NS.match(str(ident.get("namespace", "")))
            and _NS.match(str(ident.get("name", "")))):
        raise LiveError("This scenario's replay does not name a service account", 500)
    steps = spec.get("steps")
    if not isinstance(steps, list) or not steps:
        raise LiveError("This scenario's replay has no steps", 500)
    for step in steps:
        ok = (isinstance(step, dict) and step.get("role") in ("attack", "legit")
              and step.get("verb") in REPLAY_VERBS and _WORD.match(str(step.get("resource", "")))
              and isinstance(step.get("id"), str) and isinstance(step.get("title"), str)
              and (step.get("namespace") is None or _NS.match(str(step["namespace"])))
              and (step.get("name") is None or _NAME.match(str(step["name"])))
              and (not step.get("group") or _WORD.match(str(step["group"])))
              and (step["verb"] != "create" or isinstance(step.get("object"), dict)))
        imp = step.get("impersonate") if isinstance(step, dict) else None
        if imp is not None:
            ok = ok and isinstance(imp, dict) and _SUBJECT.match(str(imp.get("user", ""))) is not None \
                and all(_SUBJECT.match(str(g)) for g in imp.get("groups") or [])
        if not ok:
            raise LiveError("This scenario's replay has a step live mode will not run", 500)
    return spec


def _replay_kubeconfig() -> Path:
    return kubeconfig_path().with_name("replay-kubeconfig")


def _write_attacker_kubeconfig(token: str) -> None:
    """A kubeconfig that holds only the stolen token: no client certificate.

    kubectl prefers a client certificate over --token when a kubeconfig has
    both, which would quietly run the replay as the cluster administrator.
    """
    admin = yaml.safe_load(kubeconfig_path().read_text(encoding="utf-8"))
    cluster = admin["clusters"][0]["cluster"]
    doc = {"apiVersion": "v1", "kind": "Config", "current-context": "replay",
           "clusters": [{"name": "replay", "cluster": {
               "server": cluster["server"],
               "certificate-authority-data": cluster.get("certificate-authority-data", "")}}],
           "users": [{"name": "replay", "user": {"token": token}}],
           "contexts": [{"name": "replay", "context": {"cluster": "replay", "user": "replay"}}]}
    path = _replay_kubeconfig()
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)


def _as_attacker(args: list[str], stdin: str | None = None) -> tuple[int, str, str]:
    return _run("kubectl", ["--kubeconfig", str(_replay_kubeconfig()), "--context", "replay",
                            "--request-timeout=20s", *args], stdin, 40)


def _replay_step(step: dict) -> dict:
    target = step["resource"] + (f".{step['group']}" if step.get("group") else "")
    scope = ["--namespace", step["namespace"]] if step.get("namespace") else []
    if step["verb"] == "create":
        # --validate=false: kubectl otherwise fetches the API schema first, and when that
        # fetch is refused it gives up without ever sending the request we want judged.
        # The API server still validates the object as part of the dry run.
        args, stdin = ["create", "--dry-run=server", "--validate=false", "-o", "name", "-f", "-",
                       *scope], json.dumps(step["object"])
    else:
        args, stdin = ["get", target, *([step["name"]] if step.get("name") else []), "-o", "name",
                       *(scope or ([] if step.get("name") else ["--all-namespaces"]))], None
    imp = step.get("impersonate")
    if imp:
        args += ["--as", imp["user"]]
        for group in imp.get("groups") or []:
            args += ["--as-group", group]
    rc, out, err = _as_attacker(args, stdin)
    low = err.lower()
    if rc == 0:
        found = len([l for l in out.splitlines() if l.strip()])
        detail = ("The API server accepted it (dry run: nothing was created)" if step["verb"] == "create"
                  else f"The API server answered with {found} object{'' if found == 1 else 's'}")
        return {"outcome": "allowed", "detail": detail}
    if "forbidden" in low:
        return {"outcome": "denied", "detail": "The API server refused: Forbidden"}
    if "notfound" in low or "not found" in low:
        return {"outcome": "allowed", "detail": "Authorised, though there is no such object to return"}
    return {"outcome": "error", "detail": _clip(err) or f"kubectl exited with {rc}"}


def _replay_once(spec: dict) -> dict:
    """Mint a token for the scenario's service account and make the attacker's requests."""
    ident = spec["identity"]
    who = f"system:serviceaccount:{ident['namespace']}:{ident['name']}"
    rc, token, err = _kubectl(["create", "token", ident["name"], "--namespace", ident["namespace"],
                               f"--duration={_TOKEN_SECONDS}s"], timeout=30)
    token = token.strip()
    if rc != 0 or not token:
        gone = "not found" in err.lower() or "notfound" in err.lower()
        note = ("The service account no longer exists, so there is no token to steal" if gone
                else "Could not get a token for the service account: " + _clip(err))
        return {"token": False, "note": note, "missing": gone, "steps": {}}
    try:
        _write_attacker_kubeconfig(token)
        rc, out, err = _as_attacker(["auth", "whoami", "-o", "jsonpath={.status.userInfo.username}"])
        if rc != 0 or out.strip() != who:
            # Never report an attack as succeeding unless it ran as the stolen identity.
            raise LiveError("The replay could not confirm it was running as the service account, so it "
                            "was stopped: " + (_clip(err) or _clip(out) or "no answer"))
        return {"token": True, "note": "", "missing": False,
                "steps": {step["id"]: _replay_step(step) for step in spec["steps"]}}
    finally:
        _replay_kubeconfig().unlink(missing_ok=True)


def replay(sid: str, doc: dict, text: str) -> dict:
    """Replay the scenario's attack against the shipped manifest, then against the learner's fix."""
    _require_enabled()
    spec = replay_spec(doc)
    if spec is None:
        raise LiveError("This scenario has no attack that can be replayed on a live cluster.", 404)
    namespaces = scenario_namespaces(doc)
    allowed_ns = set(namespaces)
    fixed = _prepare(manifests.load(text), sid, allowed_ns)             # ManifestError on bad input
    shipped = _prepare(manifests.load(doc["manifest"]), sid, allowed_ns)
    if not _lock.acquire(blocking=False):
        raise LiveError("The live cluster is busy. Wait for the current step to finish.")
    try:
        _require_local_cluster()
        _deploy(sid, namespaces, shipped[0], shipped[1])
        before = _replay_once(spec)
        errors, _ = _deploy(sid, namespaces, fixed[0], fixed[1])
        after = _replay_once(spec)
    finally:
        _lock.release()

    def outcome(run: dict, step: dict) -> dict:
        if not run["token"]:
            if run["missing"]:
                return {"outcome": "denied" if step["role"] == "attack" else "error", "detail": run["note"]}
            return {"outcome": "error", "detail": run["note"]}
        return run["steps"][step["id"]]

    steps = []
    for step in spec["steps"]:
        b, a = outcome(before, step), outcome(after, step)
        want = "denied" if step["role"] == "attack" else "allowed"
        steps.append({"id": step["id"], "title": step["title"], "role": step["role"],
                      "before": b["outcome"], "before_detail": b["detail"],
                      "after": a["outcome"], "after_detail": a["detail"], "good": a["outcome"] == want})
    ident = spec["identity"]
    return {"ok": not errors and all(s["good"] for s in steps),
            "identity": f"system:serviceaccount:{ident['namespace']}:{ident['name']}",
            "intro": spec.get("intro", ""), "steps": steps, "errors": errors,
            # If the attack did not work against the shipped manifest, the replay proves nothing.
            "attack_worked_before": all(s["before"] == "allowed" for s in steps if s["role"] == "attack")}


# ── a rule against the real audit log ────────────────────────────
#
# The replayed attack leaves real events in the API server's audit log. A
# learner's rule is run over them: the attack's requests, the application's
# ordinary requests, and whatever else the cluster did in the meantime.

_MAX_AUDIT_EVENTS = 6000
_EVENT_KEYS = ("verb", "user", "impersonatedUser", "userAgent", "sourceIPs", "objectRef", "requestURI",
               "responseStatus", "stage", "requestReceivedTimestamp")


def _audit_line_count() -> int:
    rc, out, _ = _run("docker", ["exec", NODE, "wc", "-l", _AUDIT_LOG], timeout=20)
    try:
        return int(out.split()[0]) if rc == 0 else -1
    except (ValueError, IndexError):
        return -1


def _audit_since(line: int) -> list[dict]:
    rc, out, err = _run("docker", ["exec", NODE, "tail", "-n", f"+{line + 1}", _AUDIT_LOG], timeout=40)
    if rc != 0:
        raise LiveError("Could not read the cluster's audit log: " + _clip(err))
    events = []
    for text in out.splitlines()[-_MAX_AUDIT_EVENTS:]:
        try:
            event = json.loads(text)
        except ValueError:
            continue                                   # a line still being written
        if isinstance(event, dict) and isinstance(event.get("user"), dict):
            events.append(event)
    return events


def _step_made(step: dict, event: dict) -> bool:
    """Is this audit event the request this replay step sends?"""
    ref = event.get("objectRef") if isinstance(event.get("objectRef"), dict) else {}
    return (event.get("verb") == step["verb"] and ref.get("resource") == step["resource"]
            and (ref.get("apiGroup") or "") == (step.get("group") or "")
            and (not step.get("namespace") or ref.get("namespace") == step["namespace"])
            and (step["verb"] != "get" or not step.get("name") or ref.get("name") == step["name"])
            and bool(event.get("impersonatedUser")) == bool(step.get("impersonate")))


def _trim(event: dict) -> dict:
    out = {k: event[k] for k in _EVENT_KEYS if k in event}
    if isinstance(out.get("user"), dict):
        out["user"] = {k: v for k, v in out["user"].items() if k in ("username", "groups")}
    if isinstance(out.get("responseStatus"), dict):
        out["responseStatus"] = {"code": out["responseStatus"].get("code")}
    return out


def label_events(spec: dict, events: list[dict]) -> tuple[dict[str, list[dict]], list[dict], int]:
    """Sort audit events into (attack events per step, benign events, ignored count).

    Requests from the stolen account that match an attack step are the attack.
    Its requests that match a normal-use step are benign, and so is everything
    every other identity did. The account's remaining requests are the replay
    tool's own housekeeping (API discovery, the identity check); they are left
    out, since a rule should be neither required to catch them nor blamed for it.
    """
    ident = spec["identity"]
    who = f"system:serviceaccount:{ident['namespace']}:{ident['name']}"
    attack: dict[str, list[dict]] = {s["id"]: [] for s in spec["steps"] if s["role"] == "attack"}
    benign, ignored = [], 0
    for event in events:
        if event["user"].get("username") != who:
            benign.append(event)
            continue
        step = next((s for s in spec["steps"] if _step_made(s, event)), None)
        if step is None:
            ignored += 1
        elif step["role"] == "attack":
            attack[step["id"]].append(event)
        else:
            benign.append(event)
    return attack, benign, ignored


def detect_live(sid: str, doc: dict, rule_text: str) -> dict:
    """Replay the attack on the shipped scenario and run a rule over the audit log it leaves."""
    _require_enabled()
    spec = replay_spec(doc)
    if spec is None:
        raise LiveError("This scenario has no attack that can be replayed on a live cluster.", 404)
    rule = detect.parse_rule(rule_text)                 # RuleError on bad input
    namespaces = scenario_namespaces(doc)
    shipped = _prepare(manifests.load(doc["manifest"]), sid, set(namespaces))
    if not _lock.acquire(blocking=False):
        raise LiveError("The live cluster is busy. Wait for the current step to finish.")
    try:
        _require_local_cluster()
        start_line = _audit_line_count()
        if start_line < 0:
            raise LiveError("This cluster has no audit log. Delete the cluster and create it again; "
                            "clusters made by this version keep one.")
        _deploy(sid, namespaces, shipped[0], shipped[1])
        run = _replay_once(spec)
        if not run["token"]:
            raise LiveError("The attack could not be replayed: " + run["note"])
        time.sleep(1.0)                                # let the last events reach the log
        events = _audit_since(start_line)
    finally:
        _lock.release()

    attack, benign, ignored = label_events(spec, events)
    steps = []
    for step in spec["steps"]:
        if step["role"] != "attack":
            continue
        made = attack[step["id"]]
        steps.append({"id": step["id"], "title": step["title"], "recorded": len(made),
                      "caught": any(rule.matches(e) for e in made),
                      "example": _trim(made[0]) if made else None})
    noisy = [e for e in benign if rule.matches(e)]
    recorded = all(s["recorded"] for s in steps)
    ident = spec["identity"]
    return {"ok": recorded and all(s["caught"] for s in steps) and not noisy,
            "identity": f"system:serviceaccount:{ident['namespace']}:{ident['name']}",
            "steps": steps, "recorded": recorded,
            "false_positives": len(noisy), "false_positive_examples": [_trim(e) for e in noisy[:5]],
            "attack_events": sum(s["recorded"] for s in steps), "benign_events": len(benign),
            "ignored_events": ignored}
