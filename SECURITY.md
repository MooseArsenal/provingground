# Security

## Reporting a vulnerability

Please report privately through GitHub's "Report a vulnerability" on the
repository's Security tab rather than in a public issue. Include what you did,
what happened, and what you expected.

## What Proving Ground is

A single-user training tool that runs on the learner's machine. It contains
deliberately insecure Kubernetes manifests and IAM policies **as text to be
read and corrected**. It does not deploy them, and it does not connect to any
cluster, cloud account or other system, unless the operator turns on live mode
(below). The credentials that appear in scenarios are placeholders written for
the exercise.

Do not apply the "as deployed" manifests to a cluster you care about.

## Security baseline

| Area | Baseline |
| --- | --- |
| **Network exposure** | Binds `127.0.0.1` by default. A non-loopback bind is refused without `PROVINGGROUND_ACCESS_TOKEN` (24+ characters) and without TLS, unless explicitly overridden. |
| **Browser-borne attacks** | Requests are refused unless the `Host` header is one the server was started for (DNS rebinding). State-changing requests must be same-origin and `application/json`, so another site cannot submit through the learner's browser. |
| **Response headers** | `Content-Security-Policy: default-src 'self'` with no inline script or style, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`; API responses are `no-store`. No API docs endpoint. |
| **Untrusted input** | Manifests and rules are parsed with a safe YAML loader that also refuses aliases; policies with plain JSON. Everything is size-, count- and depth-limited. Wildcards are matched with a linear-time walk; no regular expression is built from learner input. Unknown policy elements and rule modifiers are errors. |
| **No execution** | By default nothing a learner submits is run, applied or sent anywhere. Submissions are graded and discarded; only progress (solved stages, attempt and hint counts) is stored. |
| **Live mode (opt-in)** | Off unless `PROVINGGROUND_LIVE=1`, and refused on any non-loopback bind. It talks only to a kind cluster named `provingground` that it created, through its own kubeconfig, and checks before every use that the kubeconfig points at loopback. Programs are started with argument lists, never a shell; learner text reaches `kubectl` only as JSON on standard input after strict parsing and rebuilding (metadata reduced to name, namespace and labels). Workload kinds are server-side dry runs only, so no container is started from learner input. Objects are confined to the scenario's namespaces; built-in cluster roles and system namespaces are refused. One cluster operation at a time, rate limited. |
| **Attack replay (live mode)** | Sends only requests defined in the scenario file, checked against a fixed shape (get, list or create; validated names). Runs as a service account of the scenario with a ten-minute token minted by the cluster, held in a token-only kubeconfig that is deleted afterwards; the administrator credentials are never used for attacker requests. The replay confirms its identity with the API server first and stops if it is not that service account. Writes are server-side dry runs. Learner input is only the manifest, handled exactly as in live verify. |
| **Audit log (live mode)** | The cluster's API server logs at `Metadata` level only: no request or response bodies, so no Secret values. The log is read with a fixed `docker exec` on the cluster's own node container; nothing from the learner reaches that command. A learner's rule is parsed by the same restricted rule engine as offline, before the cluster is touched, and only the shipped scenario is applied. Events shown in the page are trimmed to a fixed set of fields and rendered as text. |
| **Rendering** | The interface writes text with `textContent` only. It never builds HTML from server or learner text. |
| **Answer disclosure** | Quiz answers, reference rules, reference fixes, hints and debriefs stay on the server until earned. |
| **Rate limiting** | Per client address, in process: submissions and wrong access tokens. |
| **Dependencies** | FastAPI, Uvicorn and PyYAML. Fonts are bundled; the page makes no third-party request. |
