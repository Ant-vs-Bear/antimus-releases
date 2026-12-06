"""arch_places: the new-file place check (SPEC-SPEC-STATES-WHERE-CODE-GOES PL-05).

New files must sit inside the place list of the branch's spec: its Touches: line first, then its own plan
(docs/specs/<NAME>.plan.json), then the shared .arch/plan.json. Split out of arch_check.py, which is over its line limit.
"""

from pathlib import Path

import arch_config as ac
import arch_scan as sc


def spec_plan(root, base):
    """(plan file, place list) of the one spec named in this branch's commits that has its own plan, else (None, []).

    Conservative: if the commits name more than one spec with a plan, the choice is ambiguous, so return (None, []) and
    the caller falls back to the shared plan.json (the same fail-closed stance as spec_touches).
    """
    import arch_check as ck

    log = ac.git(root, "log", "--format=%B", f"{base}..HEAD")
    found = {}
    for name in dict.fromkeys(ck.SPEC_NAME_RE.findall(log)):
        rel = f"docs/specs/{name}.plan.json"
        path = Path(root) / rel
        if not path.is_file():
            continue
        place = (ac.load_json(path) or {}).get("place")
        if place:
            found[rel] = place
    if len(found) != 1:
        return None, []
    rel = next(iter(found))
    return rel, found[rel]


def _outside(new, allowed, why):
    return [
        sc.violation("place", f, "", f"{f}: new file outside {why} {allowed}")
        for f in new
        if not ac.matches(f, allowed)
    ]


def check_places(root, canon, base=None):
    """New files must sit inside the spec's place list (or carry an exception)."""
    import arch_check as ck

    b = ac.base_ref(root, base)
    added, _ = ac.changed_files(root, b)
    auto = canon.get("place_auto", ck.AUTO_PLACE)
    new = [
        f
        for f in added
        if not ac.matches(f, ac.DEFAULT_IGNORE) and not ac.matches(f, auto)
    ]
    if not new:
        return []
    spec, touches = ck.spec_touches(root, b)
    if touches:
        return _outside(new, touches, f"the Touches: line of {spec}")
    plan_file, place = spec_plan(root, b)
    if place:
        return _outside(new, place, f"the place list of {plan_file}")
    plan = ac.load_json(ac.arch_path(root, "plan.json"))
    if plan and plan.get("place"):
        return _outside(new, plan["place"], "the plan's place list")
    log = ac.git(root, "log", "--format=%B", f"{b}..HEAD")
    if not ck.SPEC_NAME_RE.search(log):
        return []  # no spec and no shared plan: this branch is not affected
    return [
        sc.violation(
            "place",
            f,
            "",
            f"{f}: new file but there is no spec Touches: line and no architecture plan (docs/specs/<NAME>.plan.json or .arch/plan.json with a place list)",
        )
        for f in new
    ]
