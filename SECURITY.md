# Security

## Reporting a vulnerability

Please report privately through GitHub's "Report a vulnerability" on the
repository's Security tab rather than in a public issue. Include what you did,
what happened, and what you expected.

## What Proving Ground is

A single-user training tool that runs on the learner's machine. It contains
deliberately insecure Kubernetes manifests and IAM policies **as text to be
read and corrected**. It does not deploy them, and it does not connect to any
cluster, cloud account or other system. The credentials that appear in
scenarios are placeholders written for the exercise.

Do not apply the "as deployed" manifests to a cluster you care about.

## Security baseline

| Area | Baseline |
| --- | --- |
| **Network exposure** | Binds `127.0.0.1` by default. A non-loopback bind is refused without `PROVINGGROUND_ACCESS_TOKEN` (24+ characters) and without TLS, unless explicitly overridden. |
| **Browser-borne attacks** | Requests are refused unless the `Host` header is one the server was started for (DNS rebinding). State-changing requests must be same-origin and `application/json`, so another site cannot submit through the learner's browser. |
| **Response headers** | `Content-Security-Policy: default-src 'self'` with no inline script or style, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`; API responses are `no-store`. No API docs endpoint. |
| **Untrusted input** | Manifests and rules are parsed with a safe YAML loader that also refuses aliases; policies with plain JSON. Everything is size-, count- and depth-limited. Wildcards are matched with a linear-time walk; no regular expression is built from learner input. Unknown policy elements and rule modifiers are errors. |
| **No execution** | Nothing a learner submits is run, applied or sent anywhere. Submissions are graded and discarded; only progress (solved stages, attempt and hint counts) is stored. |
| **Rendering** | The interface writes text with `textContent` only. It never builds HTML from server or learner text. |
| **Answer disclosure** | Quiz answers, reference rules, reference fixes, hints and debriefs stay on the server until earned. |
| **Rate limiting** | Per client address, in process: submissions and wrong access tokens. |
| **Dependencies** | FastAPI, Uvicorn and PyYAML. Fonts are bundled; the page makes no third-party request. |
