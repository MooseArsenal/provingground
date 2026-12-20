# Proving Ground

A cloud and Kubernetes security range that runs on your own machine. Each
scenario is a misconfigured workload that you take through three stages:

1. **Recon**: read the manifest the way an attacker would and work out what it gives away.
2. **Detect**: write a Sigma-style rule that catches the abuse in sample audit or runtime events, without firing on normal activity.
3. **Fix**: edit the manifest until automated checks agree the hole is closed and the workload still runs.

Alongside the scenarios is an **identity trainer** for cloud IAM and
Kubernetes RBAC: decide whether requests are allowed, find the identities that
can escalate to administrator, close an escalation path, and write a
least-privilege policy. A **policy sandbox** evaluates any IAM policy you paste
and explains the decision.

Proving Ground grades documents. It never connects to a cluster or a cloud
account, needs no Docker or cloud credentials, and nothing you submit is
executed or stored.

Part of the MooseArsenal suite; it shares the suite's theme and conventions.

## What is in the range

| Scenario | The mistake | ATT&CK |
| --- | --- | --- |
| The over-trusted service account | Wildcard ClusterRole bound to an app | T1552.007, T1078.004 |
| Out of the container, onto the node | Privileged pod with the node's filesystem | T1611, T1610 |
| Credentials in plain sight | Secrets in env values and a ConfigMap | T1552.007, T1552.001 |
| The open door | Unauthenticated admin console on a NodePort | T1133, T1190, T1098 |
| Borrowed identity | SSRF reaches an unneeded service account token | T1528, T1552.001 |
| Latest is not a version | Unpinned third-party image, root, writable | T1525, T1204.003, T1496 |

| Identity puzzle | Skill |
| --- | --- |
| Deny always wins | Evaluation order: explicit deny, allow, implicit deny |
| Boundaries, NotAction and MFA | Permissions boundaries, NotAction, `IfExists` conditions, policy variables |
| Who can become administrator? | `iam:PassRole` escalation and chains through other users |
| Role chains and trust policies | `sts:AssumeRole`, trust policies, self-editing permissions |
| Close the pipeline's path to administrator | Fixing a policy; graded by re-running the path search |
| Write the smallest policy that does the job | Least privilege; graded against requests the job must never make |
| Read the bindings, not the role names | Kubernetes RBAC scope, resourceNames, subresources, groups |

## Run it

Requires Python 3.10 or newer.

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -e .        # Windows
# .venv/bin/python -m pip install -e .          # macOS / Linux
.venv/Scripts/python -m server
```

Open http://127.0.0.1:8040. Progress is kept in `data/provingground.db`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROVINGGROUND_HOST` | `127.0.0.1` | Bind address |
| `PROVINGGROUND_PORT` | `8040` | Bind port |
| `PROVINGGROUND_DATA_DIR` | `./data` | Where progress is stored |
| `PROVINGGROUND_ACCESS_TOKEN` | unset | Bearer token required on `/api`; mandatory (24+ characters) for any non-loopback bind |
| `PROVINGGROUND_TLS_CERT` / `_KEY` | unset | Serve HTTPS |
| `PROVINGGROUND_BEHIND_TLS` | unset | Set to `1` behind an HTTPS reverse proxy |
| `PROVINGGROUND_PUBLIC_HOST` | unset | Extra `host[:port]` the app is reached at |
| `PROVINGGROUND_ALLOW_INSECURE` | unset | Set to `1` to allow a non-loopback bind without TLS |

## How grading works

- **Recon** answers are checked on the server. A wrong answer learns only that it is wrong.
- **Detection rules** are parsed with a small Sigma subset (`contains`, `startswith`, `endswith`, `all`, `exists`; `and` / `or` / `not` / `1 of name*`). A rule passes when it fires on every attack event and on no benign one. Regular expressions are not supported, by design.
- **Fixes** are graded by checks over the parsed manifest: pod security settings, an RBAC evaluator ("can this service account still list Secrets?"), Service exposure, NetworkPolicy, and "the workload must still exist", so deleting everything is not a fix.
- **IAM answers** are computed by the evaluator, not written into the content. The escalation puzzles re-run the path search against your policy.
- Each stage is worth 100 points, less 20 per hint, with a floor of 40.

Reference rules, reference fixes, debriefs and hints are released by the server
only when earned. They are not in the page before then.

## Limits

- This is not a cluster. Fix checks reason about the manifest; they do not prove a workload would start. Admission control, CNI behaviour and image contents are out of scope.
- The IAM evaluator covers identity policies, permissions boundaries and role trust. It does not model resource policies, SCPs, session policies or cross-account access, and it refuses policy elements it does not understand rather than guessing.
- The RBAC evaluator covers Roles, ClusterRoles and their bindings. It models four built-in ClusterRoles approximately (`cluster-admin`, `admin`, `edit`, `view`) and ignores aggregation.
- There is no live-cluster mode yet. Every scenario's manifest is written so one can be added on a local `kind` cluster.

## Adding content

Scenarios live in `provingground/content/scenarios/*.yml` and puzzles in
`provingground/content/iam/*.yml`. `tests/test_content.py` requires every
scenario to be vulnerable as shipped, solvable by its reference fix and rule,
and not solved by its starter rule or by deleting the workload.

```bash
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m pytest
```

## Licence

MIT. See [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md).
