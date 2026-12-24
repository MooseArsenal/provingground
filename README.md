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

Proving Ground grades documents. By default it never connects to a cluster or a
cloud account, needs no Docker or cloud credentials, and nothing you submit is
executed or stored. An optional [live mode](#live-mode-optional) checks a fix
against a local `kind` cluster on your own machine.

Part of the MooseArsenal suite; it shares the suite's theme and conventions.

![The range: ten Kubernetes scenarios and seven identity puzzles](docs/screenshots/range.png)

| | |
|---|---|
| ![Fix stage: the manifest editor beside the checks it must pass](docs/screenshots/scenario-fix.png) | ![Detect stage: a rule tested against labelled events](docs/screenshots/scenario-detect.png) |
| **Fix**: edit the manifest until every check passes | **Detect**: write a rule that catches the abuse and nothing else |
| ![An identity puzzle on IAM policy evaluation](docs/screenshots/iam-puzzle.png) | ![The range in dark mode](docs/screenshots/range-dark.png) |
| **Identity trainer**: decide what a policy really allows | Light by default, with a dark mode |

## What is in the range

| Scenario | The mistake | ATT&CK |
| --- | --- | --- |
| The over-trusted service account | Wildcard ClusterRole bound to an app | T1552.007, T1078.004 |
| Out of the container, onto the node | Privileged pod with the node's filesystem | T1611, T1610 |
| Credentials in plain sight | Secrets in env values and a ConfigMap | T1552.007, T1552.001 |
| The open door | Unauthenticated admin console on a NodePort | T1133, T1190, T1098 |
| Borrowed identity | SSRF reaches an unneeded service account token | T1528, T1552.001 |
| Latest is not a version | Unpinned third-party image, root, writable | T1525, T1204.003, T1496 |
| Every pod is a neighbour | No NetworkPolicy in front of a database | T1046, T1210 |
| The build agent that owns the node | Container runtime socket mounted into a CI pod | T1610, T1611 |
| The pod that asked the cloud who it was | Unrestricted egress to the cloud metadata service | T1552.005, T1078.004 |
| The helpdesk bot that can be anyone | The `impersonate` verb on users and groups | T1548, T1078.004 |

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

Requires Python 3.11 or newer.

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
| `PROVINGGROUND_LIVE` | unset | Set to `1` to turn on live mode (loopback binds only) |

## How grading works

- **Recon** answers are checked on the server. A wrong answer learns only that it is wrong.
- **Detection rules** are parsed with a small Sigma subset (`contains`, `startswith`, `endswith`, `all`, `exists`; `and` / `or` / `not` / `1 of name*`). A rule passes when it fires on every attack event and on no benign one. Regular expressions are not supported, by design.
- **Fixes** are graded by checks over the parsed manifest: pod security settings, an RBAC evaluator ("can this service account still list Secrets?"), Service exposure, a NetworkPolicy evaluator ("can this pod still reach that one, or that address?"), and "the workload must still exist", so deleting everything is not a fix.
- **IAM answers** are computed by the evaluator, not written into the content. The escalation puzzles re-run the path search against your policy.
- Each stage is worth 100 points, less 20 per hint, with a floor of 40.

Reference rules, reference fixes, debriefs and hints are released by the server
only when earned. They are not in the page before then.

## Live mode (optional)

The offline fix checks reason about your manifest. Live mode asks a real
Kubernetes API server instead. It needs [Docker](https://docs.docker.com/get-docker/)
running, [`kind`](https://kind.sigs.k8s.io/docs/user/quick-start/#installation)
and `kubectl`, and it is off unless you start the server with:

```bash
PROVINGGROUND_LIVE=1 .venv/Scripts/python -m server
```

On Windows, `winget install Kubernetes.kind` installs kind; open a new terminal afterwards so it is on your PATH. Docker hosts that still use cgroup v1 (some Docker Desktop and WSL 2 setups) are detected, and the cluster is created with the kubelet setting that lets current Kubernetes start there.

The Fix tab of every scenario then shows a **Live cluster** panel:

1. **Create cluster** starts a kind cluster named `provingground` inside Docker. The first time, kind downloads its node image.
2. **Verify on the cluster** resets the scenario's namespaces, applies your manifest, and runs `kubectl auth can-i` for each of the scenario's access checks, impersonating the service account in question. You see the API server's own yes or no next to what the scenario expects.
3. **Delete cluster** removes it.

### Replaying the attack

Five scenarios turn on a stolen service account token: the over-trusted
service account, credentials in plain sight, the open door, borrowed identity
and the helpdesk bot. On those, the panel also has **Replay the attack**.

It applies the scenario as shipped, asks the cluster for a real token for the
scenario's service account, and sends the attacker's requests to the API
server with it. Then it applies your fix and sends the same requests again.
You see each step twice: what the original manifest allowed, and what yours
does. A fix passes when every attack step is refused and the steps the
application needs still succeed.

- The requests are written in the scenario file. Nothing you type is sent as a command.
- Reads are sent as they are. Anything that would change the cluster (starting a pod, creating a binding) is sent as a server-side dry run, which the API server still authorises or refuses for real.
- The token lasts ten minutes, is kept in a file of its own with no administrator credentials beside it, and is deleted when the replay ends. Before sending anything, the replay asks the API server who it is and stops unless the answer is the scenario's service account.

The other five scenarios are about what a running pod can do to its node or
its network, and cannot be replayed without running a workload.

### Testing a rule on the real audit log

The live cluster keeps an API-server audit log. On the same five scenarios,
the Detect tab gains **Try it on a real attack** while the cluster is up. It
replays the attack against the scenario as shipped, reads the audit events
the API server wrote, and runs your rule over them.

- The attacker's requests must each fire the rule.
- Everything else in the log must not: the application's own requests, and the hundred or so events a real control plane produces in a few seconds.
- The replay tool's own housekeeping as the stolen account (API discovery, the identity check) is left out of the verdict.

You see the real event for each attack step and up to five real events your
rule fired on by mistake.

The log records metadata only: who did what to which object, never request or
response bodies, so no Secret values are in it. It lives inside the cluster's
node container and goes when the cluster is deleted. A cluster created by an
earlier version has no audit log; delete it and create it again.

What live mode does and does not do:

- **Nothing from your manifest ever runs.** RBAC objects, ConfigMaps, Secrets, Services and NetworkPolicies are applied. Anything that would start a pod (Deployment, DaemonSet, Pod, Job and so on) is sent as a server-side dry run: the API server validates and admits it, and nothing is created. The scenario images are fictional and would not pull anyway.
- **It also reports Pod Security.** The dry run is made in namespaces labelled to warn at the `restricted` Pod Security level, so you see what that profile would still flag. This is information, not a pass or fail.
- **It only touches its own cluster.** It uses a kubeconfig in `data/live/`, never `~/.kube/config` or your current context, and refuses to proceed if that file points anywhere but this machine.
- **Your objects are confined.** They must sit in the scenario's namespaces, and built-in cluster roles cannot be changed.
- Live results are a second opinion. Points and progress still come from the offline checks.

## Limits

- This is not a cluster. Fix checks reason about the manifest; they do not prove a workload would start. Admission control, CNI behaviour and image contents are out of scope.
- The IAM evaluator covers identity policies, permissions boundaries and role trust. It does not model resource policies, SCPs, session policies or cross-account access, and it refuses policy elements it does not understand rather than guessing.
- The RBAC evaluator covers Roles, ClusterRoles and their bindings. It models four built-in ClusterRoles approximately (`cluster-admin`, `admin`, `edit`, `view`) and ignores aggregation.
- The NetworkPolicy evaluator covers pod, namespace and ipBlock peers, ports and port ranges. It cannot resolve named ports, and it assumes a network plugin that enforces policy.
- Live mode checks that the API server accepts NetworkPolicy objects but does not test connectivity; the network answers come from the offline evaluator.
- A rule that passes on the real audit log has only been tested on what a quiet lab cluster did in a few seconds. The sample events include cases it never sees (an engineer legitimately impersonating a user, for one), so the live result does not replace them or score.
- The attack replay covers attacks made through the Kubernetes API with a stolen token. No workload runs in live mode, so node escapes and network attacks are not replayed.

## Adding content

Scenarios live in `provingground/content/scenarios/*.yml` and puzzles in
`provingground/content/iam/*.yml`. `tests/test_content.py` requires every
scenario to be vulnerable as shipped, solvable by its reference fix and rule,
and not solved by its starter rule or by deleting the workload.

```bash
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m pytest
```

CI installs the exact versions in `requirements.lock.txt` and checks every
download against its recorded hash. To get the same set locally:

```bash
python -m pip install --require-hashes -r requirements.lock.txt
python -m pip install --no-deps -e .
```

The header of that file says how to regenerate it after changing
`pyproject.toml`.

## Licence

MIT. See [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md).
