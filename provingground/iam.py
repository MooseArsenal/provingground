"""
A small, offline evaluator for AWS-style IAM policies.

It answers "may this principal perform this action on this resource?" for a
modelled account, explains which statement decided it, and searches for
privilege-escalation paths. It never talks to AWS: the account is a document.

Evaluation order (the part people get wrong, so it is spelled out):

  1. an explicit Deny in any applicable policy wins;
  2. otherwise the identity policies must Allow the request;
  3. and, if the principal has a permissions boundary, the boundary must Allow
     it too (a boundary never grants anything by itself);
  4. otherwise the request is implicitly denied.

Supported: Effect, Action/NotAction, Resource/NotResource, ``*`` and ``?``
wildcards, the ``${aws:username}`` and ``${aws:PrincipalTag/..}`` variables,
and the String*, Arn*, Bool and Null condition operators (with ``IfExists``).
Anything else in a policy is a validation error rather than silently ignored,
because a trainer that guesses is worse than one that refuses.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

MAX_POLICY_BYTES = 16_384
MAX_STATEMENTS = 40
MAX_LIST = 60

_ACTION_RE = re.compile(r"^(\*|[A-Za-z0-9\-]+:[A-Za-z0-9*?]+)$")
_STRING_OPS = {"StringEquals", "StringNotEquals", "StringLike", "StringNotLike",
               "StringEqualsIgnoreCase", "ArnEquals", "ArnLike", "ArnNotEquals",
               "ArnNotLike", "Bool", "Null"}
_STATEMENT_KEYS = {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource",
                   "Condition", "Principal"}


class PolicyError(ValueError):
    """A policy document that cannot be evaluated."""


# ── parsing and validation ───────────────────────────────────────

def _as_list(value, what: str) -> list[str]:
    items = value if isinstance(value, list) else [value]
    if not items or len(items) > MAX_LIST:
        raise PolicyError(f"{what} must list between 1 and {MAX_LIST} values")
    for item in items:
        if not isinstance(item, str) or not item or len(item) > 512:
            raise PolicyError(f"{what} values must be non-empty strings")
    return items


def parse_policy(source, *, trust: bool = False) -> dict:
    """Validate a policy given as JSON text or an already-parsed object."""
    if isinstance(source, (str, bytes)):
        raw = source.encode("utf-8") if isinstance(source, str) else source
        if len(raw) > MAX_POLICY_BYTES:
            raise PolicyError(f"Policy is larger than {MAX_POLICY_BYTES} bytes")
        try:
            doc = json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise PolicyError(f"Policy is not valid JSON: {str(exc)[:120]}") from None
    else:
        doc = source
    if not isinstance(doc, dict):
        raise PolicyError("A policy is a JSON object")
    statements = doc.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise PolicyError("A policy needs a Statement list")
    if len(statements) > MAX_STATEMENTS:
        raise PolicyError(f"At most {MAX_STATEMENTS} statements")
    clean = []
    for n, st in enumerate(statements, 1):
        where = f"Statement {n}"
        if not isinstance(st, dict):
            raise PolicyError(f"{where} must be an object")
        unknown = set(st) - _STATEMENT_KEYS
        if unknown:
            raise PolicyError(f"{where}: unsupported element {sorted(unknown)[0]!r}")
        if st.get("Effect") not in ("Allow", "Deny"):
            raise PolicyError(f"{where}: Effect must be Allow or Deny")
        if ("Action" in st) == ("NotAction" in st):
            raise PolicyError(f"{where}: give exactly one of Action or NotAction")
        actions = _as_list(st.get("Action", st.get("NotAction")), f"{where} Action")
        for a in actions:
            if not _ACTION_RE.match(a):
                raise PolicyError(f"{where}: {a[:60]!r} is not a service:Action name")
        out = {"Sid": str(st.get("Sid", f"statement-{n}"))[:64], "Effect": st["Effect"],
               "NotAction" if "NotAction" in st else "Action": actions}
        if trust:
            if "Principal" not in st:
                raise PolicyError(f"{where}: a trust policy statement needs a Principal")
            out["Principal"] = _parse_principal(st["Principal"], where)
            if "Resource" in st or "NotResource" in st:
                raise PolicyError(f"{where}: a trust policy has no Resource")
        else:
            if "Principal" in st:
                raise PolicyError(f"{where}: an identity policy has no Principal")
            if ("Resource" in st) == ("NotResource" in st):
                raise PolicyError(f"{where}: give exactly one of Resource or NotResource")
            key = "NotResource" if "NotResource" in st else "Resource"
            out[key] = _as_list(st[key], f"{where} {key}")
        if "Condition" in st:
            out["Condition"] = _parse_condition(st["Condition"], where)
        clean.append(out)
    return {"Version": "2012-10-17", "Statement": clean}


def _parse_principal(value, where: str) -> dict:
    if value == "*":
        return {"AWS": ["*"]}
    if not isinstance(value, dict) or not value:
        raise PolicyError(f"{where}: Principal must be \"*\" or an object")
    out = {}
    for kind, items in value.items():
        if kind not in ("AWS", "Service"):
            raise PolicyError(f"{where}: unsupported principal type {str(kind)[:30]!r}")
        out[kind] = _as_list(items, f"{where} Principal")
    return out


def _parse_condition(cond, where: str) -> dict:
    if not isinstance(cond, dict) or not cond:
        raise PolicyError(f"{where}: Condition must be an object")
    out = {}
    for op, block in cond.items():
        base = op[:-8] if isinstance(op, str) and op.endswith("IfExists") else op
        if base not in _STRING_OPS:
            raise PolicyError(f"{where}: unsupported condition operator {str(op)[:40]!r}")
        if not isinstance(block, dict) or not block:
            raise PolicyError(f"{where}: condition {op} needs key/value pairs")
        out[op] = {}
        for key, values in block.items():
            if not isinstance(key, str) or len(key) > 128:
                raise PolicyError(f"{where}: bad condition key")
            vals = values if isinstance(values, list) else [values]
            if not vals or len(vals) > MAX_LIST:
                raise PolicyError(f"{where}: condition {key} needs 1-{MAX_LIST} values")
            out[op][key] = [str(v).lower() if isinstance(v, bool) else str(v)[:512] for v in vals]
    return out


# ── matching ─────────────────────────────────────────────────────

def glob_match(pattern: str, value: str, *, ignore_case: bool = False) -> bool:
    """Match with ``*`` (any run of characters) and ``?`` (one character).

    Written as the two-pointer walk rather than a translated regular
    expression: a pattern such as ``a*a*a*...`` makes a backtracking regex
    engine take exponential time, and patterns here are learner input. This
    walk is at worst len(pattern) x len(value) steps, and both are capped.
    """
    if len(pattern) > 512 or len(value) > 2048:
        return False
    if ignore_case:
        pattern, value = pattern.lower(), value.lower()
    p = v = 0
    star, mark = -1, 0
    while v < len(value):
        if p < len(pattern) and (pattern[p] == "?" or pattern[p] == value[v]):
            p += 1
            v += 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark = p, v
            p += 1
        elif star != -1:
            p = star + 1
            mark += 1
            v = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def _substitute(text: str, ctx: dict) -> str:
    def repl(m):
        return str(ctx.get(m.group(1), m.group(0)))
    return re.sub(r"\$\{([A-Za-z0-9:/_\-]+)\}", repl, text)


def _condition_holds(cond: dict | None, ctx: dict) -> bool:
    if not cond:
        return True
    for op, block in cond.items():
        if_exists = op.endswith("IfExists")
        base = op[:-8] if if_exists else op
        for key, wanted in block.items():
            present = key in ctx
            if base == "Null":
                want_null = wanted[0].lower() == "true"
                if want_null == present:
                    return False
                continue
            if not present:
                if if_exists or base in ("StringNotEquals", "StringNotLike",
                                         "ArnNotEquals", "ArnNotLike"):
                    continue
                return False
            actual = str(ctx[key]).lower() if isinstance(ctx[key], bool) else str(ctx[key])
            wanted = [_substitute(w, ctx) for w in wanted]
            if base in ("StringEquals", "ArnEquals"):
                ok = actual in wanted
            elif base == "StringEqualsIgnoreCase":
                ok = actual.lower() in [w.lower() for w in wanted]
            elif base == "Bool":
                ok = actual.lower() in [w.lower() for w in wanted]
            elif base in ("StringLike", "ArnLike"):
                ok = any(glob_match(w, actual) for w in wanted)
            elif base in ("StringNotEquals", "ArnNotEquals"):
                ok = actual not in wanted
            else:  # StringNotLike / ArnNotLike
                ok = not any(glob_match(w, actual) for w in wanted)
            if not ok:
                return False
    return True


def _statement_matches(st: dict, action: str, resource: str, ctx: dict) -> bool:
    if "Action" in st:
        if not any(glob_match(a, action, ignore_case=True) for a in st["Action"]):
            return False
    elif any(glob_match(a, action, ignore_case=True) for a in st["NotAction"]):
        return False
    if "Resource" in st:
        if not any(glob_match(_substitute(r, ctx), resource) for r in st["Resource"]):
            return False
    elif "NotResource" in st:
        if any(glob_match(_substitute(r, ctx), resource) for r in st["NotResource"]):
            return False
    return _condition_holds(st.get("Condition"), ctx)


# ── decisions ────────────────────────────────────────────────────

@dataclass
class Decision:
    allowed: bool
    reason: str            # explicit_deny | allowed | implicit_deny | boundary
    policy: str | None = None
    sid: str | None = None

    @property
    def explanation(self) -> str:
        where = f"statement \"{self.sid}\" of policy \"{self.policy}\"" if self.policy else ""
        return {
            "explicit_deny": f"Denied: {where} is an explicit Deny, and an explicit Deny always wins.",
            "allowed": f"Allowed by {where}; nothing denies it.",
            "boundary": "Denied: an identity policy allows it, but the permissions boundary "
                        "does not, and both must allow.",
            "implicit_deny": "Denied: no statement allows it (implicit deny).",
        }[self.reason]

    def to_dict(self) -> dict:
        return {"allowed": self.allowed, "reason": self.reason, "policy": self.policy,
                "sid": self.sid, "explanation": self.explanation}


def evaluate(policies: list[tuple[str, dict]], action: str, resource: str,
             ctx: dict | None = None, boundary: tuple[str, dict] | None = None) -> Decision:
    """Decide one request against named identity policies (and a boundary)."""
    ctx = ctx or {}
    everything = policies + ([boundary] if boundary else [])
    for name, doc in everything:
        for st in doc["Statement"]:
            if st["Effect"] == "Deny" and _statement_matches(st, action, resource, ctx):
                return Decision(False, "explicit_deny", name, st["Sid"])
    allow = None
    for name, doc in policies:
        for st in doc["Statement"]:
            if st["Effect"] == "Allow" and _statement_matches(st, action, resource, ctx):
                allow = (name, st["Sid"])
                break
        if allow:
            break
    if not allow:
        return Decision(False, "implicit_deny")
    if boundary:
        bname, bdoc = boundary
        if not any(st["Effect"] == "Allow" and _statement_matches(st, action, resource, ctx)
                   for st in bdoc["Statement"]):
            return Decision(False, "boundary", bname)
    return Decision(True, "allowed", *allow)


# ── an account, and escalation paths through it ──────────────────

@dataclass
class Account:
    id: str
    policies: dict[str, dict]
    users: dict[str, dict]
    roles: dict[str, dict]
    _trust: dict[str, dict] = field(default_factory=dict)

    @classmethod
    def load(cls, spec: dict) -> "Account":
        if not isinstance(spec, dict):
            raise PolicyError("Account must be an object")
        acct = str(spec.get("id", "111122223333"))
        policies = {str(n): parse_policy(d) for n, d in (spec.get("policies") or {}).items()}
        users, roles, trust = {}, {}, {}
        for name, u in (spec.get("users") or {}).items():
            users[str(name)] = {"policies": list(u.get("policies") or []),
                                "boundary": u.get("boundary"), "tags": dict(u.get("tags") or {})}
        for name, r in (spec.get("roles") or {}).items():
            roles[str(name)] = {"policies": list(r.get("policies") or []),
                                "boundary": r.get("boundary"), "note": r.get("note", "")}
            trust[str(name)] = parse_policy(r["trust"], trust=True)
        out = cls(acct, policies, users, roles, trust)
        for kind, group in (("user", users), ("role", roles)):
            for name, ent in group.items():
                for p in ent["policies"] + ([ent["boundary"]] if ent["boundary"] else []):
                    if p not in policies:
                        raise PolicyError(f"{kind} {name} refers to unknown policy {p!r}")
        return out

    def arn(self, principal: str) -> str:
        kind, name = principal.split("/", 1)
        return f"arn:aws:iam::{self.id}:{kind}/{name}"

    def principals(self) -> list[str]:
        return [f"user/{n}" for n in self.users] + [f"role/{n}" for n in self.roles]

    def _entity(self, principal: str) -> dict:
        kind, name = principal.split("/", 1)
        try:
            return (self.users if kind == "user" else self.roles)[name]
        except KeyError:
            raise PolicyError(f"Unknown principal {principal!r}") from None

    def can(self, principal: str, action: str, resource: str = "*",
            ctx: dict | None = None) -> Decision:
        ent = self._entity(principal)
        base = {"aws:PrincipalArn": self.arn(principal), "aws:PrincipalAccount": self.id}
        if principal.startswith("user/"):
            base["aws:username"] = principal.split("/", 1)[1]
            for k, v in ent.get("tags", {}).items():
                base[f"aws:PrincipalTag/{k}"] = v
        base.update(ctx or {})
        named = [(p, self.policies[p]) for p in ent["policies"]]
        boundary = (ent["boundary"], self.policies[ent["boundary"]]) if ent.get("boundary") else None
        return evaluate(named, action, resource, base, boundary)

    def is_admin(self, principal: str) -> bool:
        """Only a wildcard action can match a made-up one, so this is "has *:*"."""
        return self.can(principal, "provingground:AnythingAtAll", "*").allowed

    # trust ------------------------------------------------------
    def trusts(self, role: str, *, principal: str | None = None, service: str | None = None) -> bool:
        ok = False
        for st in self._trust[role]["Statement"]:
            if not any(glob_match(a, "sts:AssumeRole", ignore_case=True) for a in st["Action"]):
                continue
            who = st["Principal"]
            hit = False
            if service:
                hit = service in who.get("Service", [])
            elif principal:
                arn = self.arn(principal)
                hit = any(p in ("*", arn, f"arn:aws:iam::{self.id}:root", self.id)
                          for p in who.get("AWS", []))
                hit = hit and _condition_holds(st.get("Condition"), {"aws:PrincipalArn": arn})
            if hit and st["Effect"] == "Deny":
                return False
            ok = ok or (hit and st["Effect"] == "Allow")
        return ok

    # escalation -------------------------------------------------
    def moves(self, principal: str) -> list[dict]:
        """Every single step that turns `principal` into something stronger."""
        out = []

        def add(technique, to, why):
            out.append({"from": principal, "to": to, "technique": technique, "why": why})

        me = self.arn(principal)
        kind, my_name = principal.split("/", 1)
        can = lambda action, resource="*": self.can(principal, action, resource).allowed  # noqa: E731

        # Rewriting your own permissions is the shortest road to admin.
        self_edit = (("iam:AttachUserPolicy", "iam:PutUserPolicy") if kind == "user"
                     else ("iam:AttachRolePolicy", "iam:PutRolePolicy"))
        for action in self_edit:
            if can(action, me):
                add(action, "admin", f"{action} on itself lets it attach or write an "
                                     "administrator policy to its own identity.")
        for pname in self._entity(principal)["policies"]:
            parn = f"arn:aws:iam::{self.id}:policy/{pname}"
            if can("iam:CreatePolicyVersion", parn):
                add("iam:CreatePolicyVersion", "admin",
                    f"It can publish a new default version of {pname}, a policy attached "
                    "to itself, and make that version allow everything.")

        for role in self.roles:
            rarn, target = self.arn(f"role/{role}"), f"role/{role}"
            if target == principal:
                continue
            if can("sts:AssumeRole", rarn) and self.trusts(role, principal=principal):
                add("sts:AssumeRole", target,
                    f"Its policy allows sts:AssumeRole on {role} and that role's trust "
                    "policy accepts it.")
            if can("iam:UpdateAssumeRolePolicy", rarn):
                add("iam:UpdateAssumeRolePolicy", target,
                    f"It can rewrite {role}'s trust policy to trust itself, then assume it.")
            for action in ("iam:AttachRolePolicy", "iam:PutRolePolicy"):
                if can(action, rarn) and can("sts:AssumeRole", rarn) \
                        and self.trusts(role, principal=principal):
                    add(action, "admin", f"It can add an administrator policy to {role}, "
                                         "a role it is able to assume.")
            if can("iam:PassRole", rarn):
                for service, needs, label in _LAUNCHERS:
                    if self.trusts(role, service=service) and all(can(a) for a in needs):
                        add("iam:PassRole + " + needs[0], target,
                            f"It can pass {role} to {label} it creates; that code then "
                            f"runs with {role}'s permissions.")
                        break
        for user in self.users:
            uarn, target = self.arn(f"user/{user}"), f"user/{user}"
            if target == principal:
                continue
            for action, how in (("iam:CreateAccessKey", "mint a new access key for"),
                                ("iam:CreateLoginProfile", "set a console password for"),
                                ("iam:UpdateLoginProfile", "reset the console password of")):
                if can(action, uarn):
                    add(action, target, f"It can {how} {user} and sign in as them.")
                    break
        return out

    def paths_to_admin(self, start: str, max_depth: int = 6) -> list[list[dict]]:
        """Shortest escalation paths from `start` to administrator access."""
        if self.is_admin(start):
            return []
        found, frontier, seen = [], [(start, [])], {start}
        for _ in range(max_depth):
            nxt = []
            for node, path in frontier:
                for mv in self.moves(node):
                    step = path + [mv]
                    if mv["to"] == "admin" or self.is_admin(mv["to"]):
                        found.append(step)
                    elif mv["to"] not in seen:
                        seen.add(mv["to"])
                        nxt.append((mv["to"], step))
            if found:
                return found
            frontier = nxt
        return found


# (service that must be trusted, actions the caller needs, what it launches)
_LAUNCHERS = (
    ("lambda.amazonaws.com", ("lambda:CreateFunction", "lambda:InvokeFunction"), "a Lambda function"),
    ("ec2.amazonaws.com", ("ec2:RunInstances",), "an EC2 instance"),
    ("cloudformation.amazonaws.com", ("cloudformation:CreateStack",), "a CloudFormation stack"),
    ("ecs-tasks.amazonaws.com", ("ecs:RegisterTaskDefinition", "ecs:RunTask"), "an ECS task"),
    ("glue.amazonaws.com", ("glue:CreateDevEndpoint",), "a Glue dev endpoint"),
)


# ── grading a learner-written policy ─────────────────────────────

def breadth(doc: dict) -> dict:
    """How broad a policy is: the things a reviewer would circle."""
    star_action = star_resource = service_wide = 0
    for st in doc["Statement"]:
        if st["Effect"] != "Allow":
            continue
        actions = st.get("Action", [])
        if "NotAction" in st or "*" in actions:
            star_action += 1
        service_wide += sum(1 for a in actions if a.endswith(":*"))
        if "NotResource" in st or "*" in st.get("Resource", []):
            star_resource += 1
    return {"wildcard_action": star_action, "service_wide_action": service_wide,
            "wildcard_resource": star_resource}
