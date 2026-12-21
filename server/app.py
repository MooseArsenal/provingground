"""
Proving Ground: FastAPI application.

A training range for cloud and Kubernetes security that runs entirely on the
learner's machine. It grades documents: manifests, detection rules and IAM
policies. By default it never connects to a cluster, a cloud account or any
other system, and nothing a learner submits is executed or stored.

The one exception is opt-in live mode (server/live.py, PROVINGGROUND_LIVE=1),
which checks a fix against a local kind cluster that Proving Ground created.

Security posture (see server/security.py):
  * loopback by default; a network bind needs an access token and TLS;
  * Host header allow-list (DNS rebinding) and same-origin, JSON-only writes;
  * strict Content-Security-Policy; the UI renders text, never HTML;
  * every submission is size-limited and parsed with safe, alias-free YAML or
    plain JSON, with no regular expressions built from learner input;
  * answers, reference solutions and hints are released by the server only
    when earned, never shipped to the browser up front.
"""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from provingground import __version__, content, detect, iam, manifests

from . import live, store
from .security import (BodyLimitMiddleware, HostCheckMiddleware, RateLimiter,
                       SecurityHeadersMiddleware, token_matches)

_WEB_DIR = Path(__file__).resolve().parent.parent / "web"
_MAX_BODY = 131_072
_TOKEN = os.environ.get("PROVINGGROUND_ACCESS_TOKEN", "")
_BEHIND_TLS = os.environ.get("PROVINGGROUND_BEHIND_TLS") == "1" or bool(
    os.environ.get("PROVINGGROUND_TLS_CERT"))

_grade_limiter = RateLimiter(limit=90, window_seconds=60)     # submissions / minute
_api_limiter = RateLimiter(limit=900, window_seconds=60)
_token_limiter = RateLimiter(limit=20, window_seconds=300)    # wrong tokens / 5 min
_live_limiter = RateLimiter(limit=12, window_seconds=60)      # live cluster operations / minute


def _allowed() -> tuple[set[str], set[str]]:
    host = os.environ.get("PROVINGGROUND_HOST", "127.0.0.1")
    port = os.environ.get("PROVINGGROUND_PORT", "8040")
    names = {"127.0.0.1", "localhost", "[::1]", host}
    hosts = {f"{n}:{port}" for n in names} | {"testserver"}
    extra = os.environ.get("PROVINGGROUND_PUBLIC_HOST", "").strip()
    if extra:
        hosts.add(extra)
    origins = {f"{scheme}://{h}" for h in hosts for scheme in ("http", "https")}
    return hosts, origins


@asynccontextmanager
async def _lifespan(app: FastAPI):
    store.configure()
    content.scenarios()
    content.puzzles()       # fail at start-up, not mid-lesson, if content is broken
    yield


app = FastAPI(title="Proving Ground", version=__version__, lifespan=_lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(BodyLimitMiddleware, max_bytes=_MAX_BODY)
app.add_middleware(HostCheckMiddleware, allowed_hosts=_allowed()[0], allowed_origins=_allowed()[1])
app.add_middleware(SecurityHeadersMiddleware, hsts=_BEHIND_TLS)   # outermost: on every response


@app.exception_handler(Exception)
async def _unhandled(request: Request, exc: Exception):
    return JSONResponse({"detail": "Internal error"}, status_code=500)


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


async def guard(request: Request) -> None:
    ip = _client(request)
    if _TOKEN:
        if not token_matches(_TOKEN, request.headers.get("authorization")):
            if not _token_limiter.allow(ip):
                raise HTTPException(429, "Too many attempts; wait a few minutes")
            raise HTTPException(401, "Access token required",
                                headers={"WWW-Authenticate": "Bearer"})
    if not _api_limiter.allow(ip):
        raise HTTPException(429, "Too many requests")


async def grading(request: Request) -> None:
    if not _grade_limiter.allow(_client(request)):
        raise HTTPException(429, "Slow down: too many submissions in a minute")


def _scenario(sid: str) -> dict:
    doc = content.scenarios().get(sid)
    if not doc:
        raise HTTPException(404, "No such scenario")
    return doc


def _puzzle(pid: str) -> dict:
    doc = content.puzzles().get(pid)
    if not doc:
        raise HTTPException(404, "No such puzzle")
    return doc


# ── models ───────────────────────────────────────────────────────

class ReconIn(BaseModel):
    answers: dict[str, int] = Field(max_length=20)


class RuleIn(BaseModel):
    rule: str = Field(min_length=1, max_length=detect.MAX_RULE_BYTES)


class ManifestIn(BaseModel):
    manifest: str = Field(min_length=1, max_length=manifests.MAX_MANIFEST_BYTES)


class HintIn(BaseModel):
    stage: str = Field(default="puzzle", pattern="^(detect|fix|puzzle)$")


class PuzzleIn(BaseModel):
    answers: dict[str, bool] | None = Field(default=None, max_length=40)
    principals: list[str] | None = Field(default=None, max_length=60)
    policy: str | None = Field(default=None, max_length=iam.MAX_POLICY_BYTES)


class SandboxIn(BaseModel):
    policy: str = Field(min_length=2, max_length=iam.MAX_POLICY_BYTES)
    boundary: str | None = Field(default=None, max_length=iam.MAX_POLICY_BYTES)
    action: str = Field(min_length=3, max_length=128)
    resource: str = Field(default="*", min_length=1, max_length=512)
    context: dict[str, str] = Field(default_factory=dict, max_length=20)


class ResetIn(BaseModel):
    confirm: bool


class ClusterIn(BaseModel):
    action: str = Field(pattern="^(create|delete)$")
    confirm: bool


# ── routes ───────────────────────────────────────────────────────

@app.get("/api/health")
async def health():
    return {"status": "ok", "version": __version__, "token_required": bool(_TOKEN),
            "live": live.enabled()}


@app.get("/api/overview", dependencies=[Depends(guard)])
async def overview():
    rows = store.rows()
    out = content.overview()
    total = earned = 0
    for card in out["scenarios"]:
        stages = {s: rows.get((card["id"], s), {}) for s in content.STAGES}
        card["stages"] = {s: bool(r.get("solved")) for s, r in stages.items()}
        card["points"] = sum(store.points(r) for r in stages.values())
        card["max_points"] = store.FULL_POINTS * len(content.STAGES)
        total += card["max_points"]
        earned += card["points"]
    for card in out["puzzles"]:
        row = rows.get((card["id"], "puzzle"), {})
        card["solved"] = bool(row.get("solved"))
        card["points"] = store.points(row)
        card["max_points"] = store.FULL_POINTS
        total += card["max_points"]
        earned += card["points"]
    out["score"] = {"earned": earned, "total": total}
    return out


@app.get("/api/scenarios/{sid}", dependencies=[Depends(guard)])
async def scenario(sid: str):
    doc = _scenario(sid)
    view = content.scenario_view(doc, store.solved_stages(sid))
    for stage in ("detect", "fix"):
        used = store.hints_used(sid, stage)
        view[stage]["hints"] = doc[stage].get("hints", [])[:used]
    return view


@app.post("/api/scenarios/{sid}/recon", dependencies=[Depends(guard), Depends(grading)])
async def submit_recon(sid: str, body: ReconIn):
    doc = _scenario(sid)
    result = content.grade_recon(doc, body.answers)
    store.record_attempt(sid, "recon", result["passed"])
    return result | _unlock(doc, sid)


@app.post("/api/scenarios/{sid}/detect", dependencies=[Depends(guard), Depends(grading)])
async def submit_detect(sid: str, body: RuleIn):
    doc = _scenario(sid)
    try:
        result = content.grade_detect(doc, body.rule)
    except detect.RuleError as exc:
        store.record_attempt(sid, "detect", False)
        raise HTTPException(422, str(exc)) from None
    store.record_attempt(sid, "detect", result["passed"])
    if result["passed"]:
        result["reference"] = doc["detect"].get("reference", "")
    return result | _unlock(doc, sid)


@app.post("/api/scenarios/{sid}/fix", dependencies=[Depends(guard), Depends(grading)])
async def submit_fix(sid: str, body: ManifestIn):
    doc = _scenario(sid)
    try:
        result = content.grade_fix(doc, body.manifest)
    except manifests.ManifestError as exc:
        store.record_attempt(sid, "fix", False)
        raise HTTPException(422, str(exc)) from None
    store.record_attempt(sid, "fix", result["passed"])
    if result["passed"]:
        result["reference"] = doc["fix"].get("reference", "")
    return result | _unlock(doc, sid)


def _unlock(doc: dict, sid: str) -> dict:
    solved = store.solved_stages(sid)
    out = {"solved": sorted(solved)}
    if set(content.STAGES) <= solved:
        out["debrief"] = doc["debrief"]
    return out


@app.post("/api/scenarios/{sid}/hint", dependencies=[Depends(guard)])
async def scenario_hint(sid: str, body: HintIn):
    doc = _scenario(sid)
    if body.stage not in ("detect", "fix"):
        raise HTTPException(422, "Hints exist for the detect and fix stages")
    hints = doc[body.stage].get("hints", [])
    index = store.next_hint_index(sid, body.stage, len(hints))
    if index is None:
        raise HTTPException(404, "No more hints for this stage")
    return {"hint": hints[index], "number": index + 1, "of": len(hints)}


@app.get("/api/puzzles/{pid}", dependencies=[Depends(guard)])
async def puzzle(pid: str):
    doc = _puzzle(pid)
    view = content.puzzle_view(doc, "puzzle" in store.solved_stages(pid))
    view["hints"] = doc.get("hints", [])[:store.hints_used(pid, "puzzle")]
    return view


@app.post("/api/puzzles/{pid}/answer", dependencies=[Depends(guard), Depends(grading)])
async def submit_puzzle(pid: str, body: PuzzleIn):
    doc = _puzzle(pid)
    try:
        result = content.grade_puzzle(doc, body.model_dump(exclude_none=True))
    except iam.PolicyError as exc:
        raise HTTPException(422, str(exc)) from None
    store.record_attempt(pid, "puzzle", result["passed"])
    if result["passed"]:
        result["debrief"] = doc.get("debrief", "")
        if doc.get("reference"):
            result["reference"] = doc["reference"]
    return result


@app.post("/api/puzzles/{pid}/hint", dependencies=[Depends(guard)])
async def puzzle_hint(pid: str):
    doc = _puzzle(pid)
    hints = doc.get("hints", [])
    index = store.next_hint_index(pid, "puzzle", len(hints))
    if index is None:
        raise HTTPException(404, "No more hints for this puzzle")
    return {"hint": hints[index], "number": index + 1, "of": len(hints)}


@app.post("/api/sandbox/iam", dependencies=[Depends(guard), Depends(grading)])
async def sandbox(body: SandboxIn):
    """Evaluate one request against a policy the learner pastes. Stores nothing."""
    try:
        policy = iam.parse_policy(body.policy)
        boundary = ("boundary", iam.parse_policy(body.boundary)) if body.boundary else None
    except iam.PolicyError as exc:
        raise HTTPException(422, str(exc)) from None
    decision = iam.evaluate([("policy", policy)], body.action, body.resource,
                            dict(body.context), boundary)
    return decision.to_dict() | {"breadth": iam.breadth(policy)}


# ── live mode (opt-in; see server/live.py) ───────────────────────
# Plain `def` routes: they wait on other programs, so they run in the thread pool.

def live_ops(request: Request) -> None:
    if not _live_limiter.allow(_client(request)):
        raise HTTPException(429, "Slow down: too many live cluster operations in a minute")


@app.get("/api/live", dependencies=[Depends(guard)])
def live_status():
    return live.status()


@app.post("/api/live/cluster", dependencies=[Depends(guard), Depends(live_ops)], status_code=202)
def live_cluster(body: ClusterIn):
    if not body.confirm:
        raise HTTPException(422, "Set confirm to true to create or delete the live cluster")
    try:
        return live.start(body.action)
    except live.LiveError as exc:
        raise HTTPException(exc.status, str(exc)) from None


@app.post("/api/scenarios/{sid}/live", dependencies=[Depends(guard), Depends(live_ops)])
def live_verify(sid: str, body: ManifestIn):
    doc = _scenario(sid)
    try:
        return live.verify(sid, doc, body.manifest)
    except manifests.ManifestError as exc:
        raise HTTPException(422, str(exc)) from None
    except live.LiveError as exc:
        raise HTTPException(exc.status, str(exc)) from None


@app.post("/api/scenarios/{sid}/live/replay", dependencies=[Depends(guard), Depends(live_ops)])
def live_replay(sid: str, body: ManifestIn):
    doc = _scenario(sid)
    try:
        return live.replay(sid, doc, body.manifest)
    except manifests.ManifestError as exc:
        raise HTTPException(422, str(exc)) from None
    except live.LiveError as exc:
        raise HTTPException(exc.status, str(exc)) from None


@app.post("/api/scenarios/{sid}/live/detect", dependencies=[Depends(guard), Depends(live_ops)])
def live_detect(sid: str, body: RuleIn):
    doc = _scenario(sid)
    try:
        return live.detect_live(sid, doc, body.rule)
    except detect.RuleError as exc:
        raise HTTPException(422, str(exc)) from None
    except live.LiveError as exc:
        raise HTTPException(exc.status, str(exc)) from None


@app.post("/api/reset", dependencies=[Depends(guard)])
async def reset(body: ResetIn):
    if not body.confirm:
        raise HTTPException(422, "Set confirm to true to clear all progress")
    store.reset()
    return {"status": "cleared"}


@app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
               include_in_schema=False)
async def _no_such_api(rest: str):
    raise HTTPException(404, "Not found")


app.mount("/", StaticFiles(directory=str(_WEB_DIR), html=True), name="web")
