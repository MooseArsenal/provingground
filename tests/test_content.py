"""Every scenario and puzzle must be solvable, and not already solved.

These tests are the guard against content and engine drifting apart: the
reference answers in the content are graded by the same code learners face.
"""
import pytest

from provingground import content, iam, manifests

SCENARIOS = content.scenarios()
PUZZLES = content.puzzles()


def test_the_catalogue_loads():
    assert len(SCENARIOS) == 10 and len(PUZZLES) == 7
    assert {p["kind"] for p in PUZZLES.values()} == {"decide", "find", "fix", "least", "rbac"}


@pytest.mark.parametrize("sid", SCENARIOS)
def test_scenario_is_vulnerable_as_shipped_and_its_reference_fix_passes(sid):
    doc = SCENARIOS[sid]
    before = content.grade_fix(doc, doc["manifest"])
    assert not before["passed"]
    # The shipped manifest must still pass the "application keeps running"
    # checks: only the security checks should fail.
    assert all(r["passed"] for r in before["results"] if r["id"].startswith("keep"))
    after = content.grade_fix(doc, doc["fix"]["reference"])
    assert after["passed"], [r for r in after["results"] if not r["passed"]]


@pytest.mark.parametrize("sid", SCENARIOS)
def test_deleting_everything_is_not_a_fix(sid):
    doc = SCENARIOS[sid]
    ns = manifests.load(doc["manifest"])[0]
    assert ns["kind"] == "Namespace"
    only_ns = f"apiVersion: v1\nkind: Namespace\nmetadata:\n  name: {ns['metadata']['name']}\n"
    assert not content.grade_fix(doc, only_ns)["passed"]


@pytest.mark.parametrize("sid", SCENARIOS)
def test_scenario_reference_rule_passes_and_the_starter_does_not(sid):
    det = SCENARIOS[sid]["detect"]
    labels = [s["label"] for s in det["samples"]]
    assert labels.count("attack") >= 2 and labels.count("benign") >= 3
    assert len({s["id"] for s in det["samples"]}) == len(det["samples"])
    ref = content.grade_detect(SCENARIOS[sid], det["reference"])
    assert ref["passed"], ref
    starter = content.grade_detect(SCENARIOS[sid], det["starter"])
    assert not starter["passed"], "the starter rule must leave work to do"


@pytest.mark.parametrize("sid", SCENARIOS)
def test_recon_grading_and_no_answer_leak(sid):
    doc = SCENARIOS[sid]
    right = {q["id"]: q["answer"] for q in doc["recon"]["questions"]}
    assert content.grade_recon(doc, right)["passed"]
    wrong = {k: (v + 1) % 4 for k, v in right.items()}
    res = content.grade_recon(doc, wrong)
    assert not res["passed"] and all(r["explain"] == "" for r in res["results"])
    assert not content.grade_recon(doc, {})["passed"]
    assert not content.grade_recon(doc, {k: True for k in right})["passed"]   # bool is not an index

    view = content.scenario_view(doc, set())
    blob = repr(view)
    assert "answers" not in view["recon"] and "reference" not in view["detect"]
    assert "reference" not in view["fix"] and "debrief" not in view
    assert all("answer" not in q and "explain" not in q for q in view["recon"]["questions"])
    for secret in (doc["fix"]["reference"], doc["detect"]["reference"], doc["debrief"]):
        assert secret.strip() not in blob
    for h in doc["detect"]["hints"] + doc["fix"]["hints"]:
        assert h not in blob
    done = content.scenario_view(doc, set(content.STAGES))
    assert done["debrief"] and done["fix"]["reference"] and done["recon"]["answers"]


@pytest.mark.parametrize("pid", [p for p, d in PUZZLES.items() if d["kind"] in ("decide", "rbac")])
def test_decide_puzzles_have_both_answers_and_grade(pid):
    doc = PUZZLES[pid]
    if doc["kind"] == "decide":
        acct = iam.Account.load(doc["account"])
        truth = {q["id"]: acct.can(q["principal"], q["action"], q.get("resource", "*"),
                                   q.get("context")).allowed for q in doc["questions"]}
    else:
        objs = manifests.load(doc["manifest"])
        truth = {q["id"]: manifests.rbac_can(objs, q["subject"], q["verb"], q["resource"],
                                             namespace=q.get("namespace"), name=q.get("name"))["allowed"]
                 for q in doc["questions"]}
    assert set(truth.values()) == {True, False}
    assert content.grade_puzzle(doc, {"answers": truth})["passed"]
    flipped = dict(truth)
    first = next(iter(flipped))
    flipped[first] = not flipped[first]
    res = content.grade_puzzle(doc, {"answers": flipped})
    assert not res["passed"] and res["results"][0]["explain"] == ""
    assert not content.grade_puzzle(doc, {})["passed"]


def test_expected_decisions_spelled_out():
    """Pin the teaching points, so an engine change cannot quietly flip them."""
    acct = iam.Account.load(PUZZLES["deny-wins"]["account"])
    got = [acct.can("user/ana", q["action"], q["resource"]).reason for q in PUZZLES["deny-wins"]["questions"]]
    assert got == ["allowed", "explicit_deny", "implicit_deny", "allowed", "explicit_deny"]

    doc = PUZZLES["boundaries-and-conditions"]
    acct = iam.Account.load(doc["account"])
    got = {q["id"]: acct.can(q["principal"], q["action"], q["resource"], q.get("context")).reason
           for q in doc["questions"]}
    assert got == {"q1": "allowed", "q2": "boundary", "q3": "boundary", "q4": "allowed",
                   "q5": "implicit_deny", "q6": "allowed", "q7": "explicit_deny",
                   "q8": "explicit_deny", "q9": "implicit_deny"}

    objs = manifests.load(PUZZLES["rbac-reading"]["manifest"])
    got = [manifests.rbac_can(objs, q["subject"], q["verb"], q["resource"],
                              namespace=q.get("namespace"), name=q.get("name"))["allowed"]
           for q in PUZZLES["rbac-reading"]["questions"]]
    assert got == [True, False, False, True, False, True, True, False]


def test_find_puzzles():
    acct = iam.Account.load(PUZZLES["find-passrole"]["account"])
    reach = {p for p in acct.principals() if not acct.is_admin(p) and acct.paths_to_admin(p)}
    assert reach == {"user/ci-deployer", "user/helpdesk-omar"}
    path = acct.paths_to_admin("user/helpdesk-omar")[0]
    assert [s["to"] for s in path] == ["user/ci-deployer", "role/lambda-admin"]

    acct = iam.Account.load(PUZZLES["find-chains"]["account"])
    reach = {p for p in acct.principals() if not acct.is_admin(p) and acct.paths_to_admin(p)}
    assert reach == {"user/dev-sam", "user/sec-admin-ito", "user/support-li", "role/deploy"}

    for pid, truth in (("find-passrole", ["user/ci-deployer", "user/helpdesk-omar"]),):
        doc = PUZZLES[pid]
        ok = content.grade_puzzle(doc, {"principals": truth})
        assert ok["passed"] and set(ok["paths"]) == set(truth)
        miss = content.grade_puzzle(doc, {"principals": truth[:1] + ["user/intern-zoe"]})
        assert not miss["passed"] and miss["missed"] == 1 and miss["wrong"] == 1 and "paths" not in miss
        assert not content.grade_puzzle(doc, {"principals": "user/ci-deployer"})["passed"]
    view = content.puzzle_view(PUZZLES["find-passrole"], False)
    assert "role/lambda-admin" not in view["principals"]      # already admin, not a candidate
    assert "debrief" not in view and "reference" not in view


def test_fix_puzzle():
    doc = PUZZLES["fix-passrole"]
    original = iam.Account.load(doc["account"])
    assert original.paths_to_admin("user/ci-deployer")
    import json
    as_shipped = json.dumps(doc["account"]["policies"]["ci-deploy"])
    assert not content.grade_puzzle(doc, {"policy": as_shipped})["passed"]
    assert content.grade_puzzle(doc, {"policy": doc["reference"]})["passed"]
    # Removing everything closes the path but breaks the pipeline.
    empty = '{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}'
    res = content.grade_puzzle(doc, {"policy": empty})
    assert not res["passed"] and any("Still works" in r["title"] and not r["passed"] for r in res["results"])
    # An explicit deny on the admin role is an accepted alternative.
    deny = json.loads(as_shipped)
    deny["Statement"].append({"Effect": "Deny", "Action": "iam:PassRole",
                              "Resource": "arn:aws:iam::111122223333:role/lambda-admin"})
    assert content.grade_puzzle(doc, {"policy": json.dumps(deny)})["passed"]
    bad = content.grade_puzzle(doc, {"policy": "{not json"})
    assert not bad["passed"] and "JSON" in bad["error"]


def test_least_privilege_puzzle():
    doc = PUZZLES["least-privilege"]
    assert not content.grade_puzzle(doc, {"policy": doc["starter"]})["passed"]
    assert content.grade_puzzle(doc, {"policy": doc["reference"]})["passed"]
    sloppy = doc["reference"].replace("sales-raw/*", "sales-raw*")
    res = content.grade_puzzle(doc, {"policy": sloppy})
    assert not res["passed"]
    leak = next(r for r in res["results"] if r["title"].startswith("Grants nothing"))
    assert "1 action" in leak["message"] and "backup" not in leak["message"]
    wild = doc["reference"].replace('"s3:PutObject"', '"s3:Put*"')
    res = content.grade_puzzle(doc, {"policy": wild})
    assert not res["passed"]
