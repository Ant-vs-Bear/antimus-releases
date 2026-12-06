"""Measure how often merged PRs add source files outside the places the register names.

SPEC-SPEC-STATES-WHERE-CODE-GOES box PL-01. Pure functions plus a thin gh-backed
main(); the pure paths never touch the network.
"""

import argparse
import datetime as dt
import json
import posixpath
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import arch_config

SOURCE_EXTS = (".py", ".ts", ".tsx", ".js", ".sh")
# Conservative: a path is a test when it sits in a tests dir or its file name is test-shaped.
TEST_MARKERS = (
    "/tests/",
    "/test/",
    "/test_",
    "_test.",
    ".test.",
    ".spec.",
    "/__tests__/",
    "/conftest.py",
)
DOC_PREFIXES = ("docs/", ".worktrees/")


def _canonical_paths(canon):
    out = []
    for cap in (canon or {}).get("capabilities", {}).values():
        c = (cap or {}).get("canonical")
        if isinstance(c, str):
            out.append(c)
        elif isinstance(c, list):
            out.extend(x for x in c if isinstance(x, str))
    return out


def places_from_canon(canon):
    """The parent directory of every capability's canonical path."""
    places = set()
    for p in _canonical_paths(canon):
        d = posixpath.dirname(p.strip("/"))
        if d:
            places.add(d)
    return places


def is_source_file(path):
    """True for product source files; false for tests, docs and anything under docs/ or .worktrees/."""
    p = (path or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    if p.startswith(DOC_PREFIXES):
        return False
    if not p.endswith(SOURCE_EXTS):
        return False
    low = "/" + p.lower()
    return not any(m in low for m in TEST_MARKERS)


def _under(d, place):
    return d == place or d.startswith(place.rstrip("/") + "/")


def classify(added_files, places):
    """Count source files added and list those whose directory is outside every place."""
    src = [f for f in (added_files or []) if is_source_file(f)]
    outside = []
    for f in src:
        d = posixpath.dirname(f.replace("\\", "/").lstrip("./"))
        if not any(_under(d, pl) for pl in places):
            outside.append(f)
    return {"added": len(src), "outside": outside}


def summarise(prs, places=None):
    """Aggregate per-PR added files; a PR whose files are None counts as unknown, never as zero.

    `places` is the register's place set (from places_from_canon); it is a second
    argument because classify needs it and the spec's one-argument form cannot
    decide "outside" without it.
    """
    places = places or set()
    res = {
        "prs_adding_source": 0,
        "source_files_added": 0,
        "outside_count": 0,
        "examples": [],
        "unknown": 0,
    }
    for pr in prs or []:
        files = pr.get("files")
        if files is None:
            res["unknown"] += 1
            continue
        c = classify(files, places)
        if c["added"]:
            res["prs_adding_source"] += 1
        res["source_files_added"] += c["added"]
        res["outside_count"] += len(c["outside"])
        for f in c["outside"]:
            if len(res["examples"]) < 5:
                res["examples"].append({"pr": pr.get("number"), "file": f})
    return res


def _cell(v):
    return "Unknown" if v is None else str(v)


def render_markdown(repo_summaries):
    """A markdown table; a cell for unreadable data says Unknown."""
    lines = [
        "| Repo | PRs adding source | Source files added | Outside places | Unknown |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in repo_summaries or []:
        s = row.get("summary") or {}
        lines.append(
            "| {} | {} | {} | {} | {} |".format(
                row.get("repo", "?"),
                _cell(s.get("prs_adding_source")),
                _cell(s.get("source_files_added")),
                _cell(s.get("outside_count")),
                _cell(s.get("unknown")),
            )
        )
    return "\n".join(lines) + "\n"


def _merged_prs(owner, name, days):
    since = (
        dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=days)
    ).isoformat()
    r = subprocess.run(
        [
            "gh",
            "pr",
            "list",
            "--repo",
            f"{owner}/{name}",
            "--state",
            "merged",
            "--limit",
            "200",
            "--json",
            "number,mergedAt",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0:
        print(
            f"gh pr list failed for {owner}/{name} (exit {r.returncode}): "
            f"{r.stderr.strip()}",
            file=sys.stderr,
        )
        raise SystemExit(1)
    try:
        data = json.loads(r.stdout)
    except ValueError as e:
        print(
            f"gh pr list returned unreadable JSON for {owner}/{name}: {e}",
            file=sys.stderr,
        )
        raise SystemExit(1) from e
    return [p for p in data if (p.get("mergedAt") or "")[:10] >= since]


def _pr_files(owner, name, number):
    # A failed call returns None, which summarise() counts as unknown (never as
    # zero): the conservative choice, so a broken tool is not read as "this PR
    # added nothing". The failure is logged, never swallowed silently.
    try:
        r = subprocess.run(
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/pulls/{number}/files",
                "--paginate",
                "--jq",
                '.[] | select(.status=="added") | .filename',
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as e:
        print(
            f"gh api failed to run for {owner}/{name}#{number}: {e}",
            file=sys.stderr,
        )
        return None
    if r.returncode != 0:
        print(
            f"gh api failed for {owner}/{name}#{number} (exit {r.returncode}): "
            f"{r.stderr.strip()}",
            file=sys.stderr,
        )
        return None
    return [ln for ln in r.stdout.splitlines() if ln.strip()]


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Measure merged PRs adding source files outside the register's places."
    )
    ap.add_argument("repo", help="path to the repository (for its .arch/canon.yaml)")
    ap.add_argument("owner_name", help="OWNER/NAME on GitHub")
    ap.add_argument("--days", type=int, default=30)
    args = ap.parse_args(argv)

    canon = arch_config.load_canon(args.repo)
    places = places_from_canon(canon) if canon else set()
    owner, _, name = args.owner_name.partition("/")

    prs = _merged_prs(owner, name, args.days)
    if prs is None:
        summary = {
            "prs_adding_source": None,
            "source_files_added": None,
            "outside_count": None,
            "unknown": None,
        }
    else:
        rows = [
            {
                "number": p.get("number"),
                "files": _pr_files(owner, name, p.get("number")),
            }
            for p in prs
        ]
        summary = summarise(rows, places)
    print(render_markdown([{"repo": args.owner_name, "summary": summary}]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
