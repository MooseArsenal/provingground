"""
Load the scenarios and IAM puzzles, hand out the learner's view of them, and
grade answers.

Two rules shape this module:

  * the learner's view never contains an answer. Quiz answers, reference rules
    and reference fixes stay on the server until the stage is solved;
  * wherever possible the right answer is computed by the engine (the IAM
    evaluator, the RBAC evaluator, the manifest checks) rather than written
    down in the content, so content and engine cannot drift apart.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

from . import detect, iam, manifests

CONTENT_DIR = Path(__file__).resolve().parent / "content"
STAGES = ("recon", "detect", "fix")


class ContentError(RuntimeError):
    pass


def _read(folder: str) -> list[dict]:
    out = []
    for path in sorted((CONTENT_DIR / folder).glob("*.yml")):
        with path.open(encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        if not isinstance(doc, dict) or "id" not in doc:
            raise ContentError(f"{path.name}: not a content document")
        doc["_file"] = path.name
        out.append(doc)
    return out


@lru_cache(maxsize=1)
def scenarios() -> dict[str, dict]:
    out = {}
    for doc in _read("scenarios"):
        for key in ("title", "summary", "briefing", "manifest", "recon", "detect", "fix", "debrief"):
            if key not in doc:
                raise ContentError(f"{doc['_file']}: missing {key}")
        manifests.load(doc["manifest"])
        for q in doc["recon"]["questions"]:
            if not 0 <= q["answer"] < len(q["options"]):
                raise ContentError(f"{doc['_file']}: question {q['id']} has no valid answer")
        out[doc["id"]] = doc
    return out


@lru_cache(maxsize=1)
def puzzles() -> dict[str, dict]:
    out = {}
    for doc in _read("iam"):
        if doc.get("kind") not in ("decide", "find", "fix", "least", "rbac"):
            raise ContentError(f"{doc['_file']}: unknown kind {doc.get('kind')!r}")
        if doc["kind"] == "rbac":
            manifests.load(doc["manifest"])
        else:
            iam.Account.load(doc["account"])
        out[doc["id"]] = doc
    return out


# ── learner views ────────────────────────────────────────────────

def scenario_card(doc: dict) -> dict:
    return {"id": doc["id"], "title": doc["title"], "summary": doc["summary"],
            "difficulty": doc.get("difficulty", 1), "attack": doc.get("attack", []),
            "track": doc.get("track", "Kubernetes")}


def scenario_view(doc: dict, solved: set[str]) -> dict:
    """Everything the learner may see. Answers appear only for solved stages."""
    recon, det, fix = doc["recon"], doc["detect"], doc["fix"]
    view = scenario_card(doc) | {
        "briefing": doc["briefing"],
        "manifest": doc["manifest"],
        "recon": {
            "intro": recon.get("intro", ""),
            "questions": [{"id": q["id"], "prompt": q["prompt"], "options": q["options"]}
                          for q in recon["questions"]],
        },
        "detect": {
            "intro": det.get("intro", ""),
            "log_source": det.get("log_source", "Kubernetes audit log"),
            "starter": det.get("starter", ""),
            "hint_count": len(det.get("hints", [])),
            # Labels are part of the exercise: the learner sees which events
            # are the attack, as an analyst would after scoping an incident.
            "samples": det["samples"],
        },
        "fix": {
            "intro": fix.get("intro", ""),
            "hint_count": len(fix.get("hints", [])),
            "checks": [{"id": c.get("id", c["kind"]), "title": c.get("title", c.get("id", c["kind"]))}
                       for c in fix["checks"]],
        },
        "solved": sorted(solved),
        # Whether live mode can replay this scenario's attack. The steps themselves
        # are shown only when it runs.
        "replay": {"intro": doc["replay"].get("intro", ""),
                   "audit": det.get("log_source", "Kubernetes audit log") == "Kubernetes audit log"}
        if doc.get("replay") else None,
    }
    if "recon" in solved:
        view["recon"]["answers"] = {q["id"]: {"answer": q["answer"], "explain": q.get("explain", "")}
                                    for q in recon["questions"]}
    if "detect" in solved:
        view["detect"]["reference"] = det.get("reference", "")
    if "fix" in solved:
        view["fix"]["reference"] = fix.get("reference", "")
    if set(STAGES) <= solved:
        view["debrief"] = doc["debrief"]
    return view


def hint(doc: dict, stage: str, index: int) -> str | None:
    hints = doc.get(stage, {}).get("hints", []) if stage in ("detect", "fix") else doc.get("hints", [])
    return hints[index] if 0 <= index < len(hints) else None


# ── grading scenarios ────────────────────────────────────────────

def grade_recon(doc: dict, answers: dict) -> dict:
    results = []
    for q in doc["recon"]["questions"]:
        given = answers.get(q["id"])
        right = isinstance(given, int) and not isinstance(given, bool) and given == q["answer"]
        # A wrong answer learns only that it is wrong, not which option is right.
        results.append({"id": q["id"], "correct": right,
                        "explain": q.get("explain", "") if right else ""})
    return {"passed": all(r["correct"] for r in results), "results": results}


def grade_detect(doc: dict, rule_text: str) -> dict:
    return detect.grade(rule_text, doc["detect"]["samples"])


def grade_fix(doc: dict, manifest_text: str) -> dict:
    return manifests.grade(doc["fix"]["checks"], manifest_text)


# ── IAM puzzles ──────────────────────────────────────────────────

def puzzle_card(doc: dict) -> dict:
    return {"id": doc["id"], "title": doc["title"], "summary": doc["summary"],
            "difficulty": doc.get("difficulty", 1), "kind": doc["kind"],
            "track": "Kubernetes RBAC" if doc["kind"] == "rbac" else "Cloud IAM"}


def _account_view(spec: dict) -> dict:
    return {"id": str(spec.get("id", "111122223333")), "policies": spec.get("policies", {}),
            "users": spec.get("users", {}), "roles": spec.get("roles", {})}


def puzzle_view(doc: dict, solved: bool) -> dict:
    kind = doc["kind"]
    view = puzzle_card(doc) | {"briefing": doc["briefing"], "hint_count": len(doc.get("hints", [])),
                               "solved": solved}
    if kind == "rbac":
        view["manifest"] = doc["manifest"]
        view["questions"] = [_rbac_question_text(q) | {"id": q["id"]} for q in doc["questions"]]
    else:
        view["account"] = _account_view(doc["account"])
    if kind == "decide":
        view["questions"] = [{"id": q["id"], "principal": q["principal"], "action": q["action"],
                              "resource": q.get("resource", "*"), "context": q.get("context", {})}
                             for q in doc["questions"]]
    elif kind == "find":
        acct = iam.Account.load(doc["account"])
        view["principals"] = [p for p in acct.principals() if not acct.is_admin(p)]
    elif kind == "fix":
        view["editable"] = doc["editable"]
        view["requirements"] = {"keep_working": doc.get("must_allow", []),
                                "close_paths_from": doc["close_paths_from"]}
    elif kind == "least":
        view["editable"] = doc["editable"]
        view["requirements"] = {"must_allow": doc["must_allow"],
                                "must_deny_count": len(doc.get("must_deny", []))}
        view["starter"] = doc.get("starter", "")
    if solved:
        view["debrief"] = doc.get("debrief", "")
        if doc.get("reference"):
            view["reference"] = doc["reference"]
    return view


def _rbac_question_text(q: dict) -> dict:
    return {"subject": q["subject"], "verb": q["verb"], "resource": q["resource"],
            "namespace": q.get("namespace")}


def _req(acct: iam.Account, item: dict) -> iam.Decision:
    return acct.can(item["principal"], item["action"], item.get("resource", "*"),
                    item.get("context"))


def _describe(item: dict) -> str:
    return f"{item['principal']} -> {item['action']} on {item.get('resource', '*')}"


def grade_puzzle(doc: dict, answer: dict) -> dict:
    kind = doc["kind"]
    if kind == "decide":
        acct = iam.Account.load(doc["account"])
        results = []
        for q in doc["questions"]:
            truth = _req(acct, q)
            given = (answer.get("answers") or {}).get(q["id"])
            right = isinstance(given, bool) and given == truth.allowed
            results.append({"id": q["id"], "correct": right,
                            "explain": truth.explanation if right else ""})
        return {"passed": all(r["correct"] for r in results), "results": results}

    if kind == "rbac":
        objs = manifests.load(doc["manifest"])
        results = []
        for q in doc["questions"]:
            truth = manifests.rbac_can(objs, q["subject"], q["verb"], q["resource"],
                                       namespace=q.get("namespace"), group=q.get("group", ""),
                                       name=q.get("name"))
            given = (answer.get("answers") or {}).get(q["id"])
            right = isinstance(given, bool) and given == truth["allowed"]
            explain = ""
            if right:
                explain = (f"Allowed through {truth['via']}." if truth["allowed"]
                           else "Denied: no binding grants it to this subject in this scope.")
            results.append({"id": q["id"], "correct": right, "explain": explain})
        return {"passed": all(r["correct"] for r in results), "results": results}

    if kind == "find":
        acct = iam.Account.load(doc["account"])
        candidates = [p for p in acct.principals() if not acct.is_admin(p)]
        truth = {p for p in candidates if acct.paths_to_admin(p)}
        picked = answer.get("principals")
        picked = {p for p in picked if isinstance(p, str)} if isinstance(picked, list) else set()
        passed = picked == truth
        out = {"passed": passed, "selected": len(picked),
               # On a miss, say how far off without naming names.
               "missed": len(truth - picked), "wrong": len(picked - truth)}
        if passed:
            out["paths"] = {p: acct.paths_to_admin(p)[0] for p in sorted(truth)}
        return out

    # fix and least both grade a learner-written policy placed into the account
    try:
        policy = iam.parse_policy(answer.get("policy", ""))
    except iam.PolicyError as exc:
        return {"passed": False, "error": str(exc)}
    spec = dict(doc["account"])
    spec["policies"] = dict(spec.get("policies") or {}) | {doc["editable"]: policy}
    acct = iam.Account.load(spec)
    results = []
    for item in doc.get("must_allow", []):
        d = _req(acct, item)
        results.append({"title": f"Still works: {_describe(item)}", "passed": d.allowed,
                        "message": "OK" if d.allowed else d.explanation})
    if kind == "fix":
        for start in doc["close_paths_from"]:
            paths = acct.paths_to_admin(start)
            msg = "No path to administrator remains"
            if paths:
                msg = "Still reaches administrator: " + " then ".join(
                    f"{s['technique']} to {s['to']}" for s in paths[0])
            results.append({"title": f"No escalation from {start}", "passed": not paths,
                            "message": msg})
    else:
        leaks = [i for i in doc.get("must_deny", []) if _req(acct, i).allowed]
        results.append({"title": "Grants nothing beyond the job", "passed": not leaks,
                        # Count only: naming the probes would turn this into trial and error.
                        "message": "OK" if not leaks else
                        f"{len(leaks)} action(s) the job does not need are still allowed"})
        b = iam.breadth(policy)
        limit = doc.get("max_wildcards", 0)
        wild = b["wildcard_action"] + b["service_wide_action"]
        results.append({"title": "No wildcard actions", "passed": wild <= limit,
                        "message": "OK" if wild <= limit else
                        "The policy uses * or service:* as an action; name the actions"})
    return {"passed": all(r["passed"] for r in results), "results": results}


def overview() -> dict:
    return {"scenarios": [scenario_card(d) for d in scenarios().values()],
            "puzzles": [puzzle_card(d) for d in puzzles().values()]}
