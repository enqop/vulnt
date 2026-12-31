"""Run: .venv/bin/python -m pip install pytest && .venv/bin/python -m pytest -q    (the key tests need gitleaks)"""
import base64, datetime, json, os, random, shutil, string, subprocess, tomllib
import pytest
from scanner import __main__ as command, code, compare, cves, deep, keys, report, repos as github, scan, setup, tree, updates

BODY = """This PR contains the following updates:

| Package | Change | Age |
|---|---|---|
| [left-pad](https://redirect.github.com/a/left-pad) ([source](https://x.y)) | [`1.0.0` → `1.2.0`](https://renovatebot.com/x) | ![age](x) |

---

### Left pad lets anyone in
[CVE-2026-0001](https://nvd.nist.gov/vuln/detail/CVE-2026-0001) / [GHSA-aaaa-bbbb-cccc](https://github.com/advisories/GHSA-aaaa-bbbb-cccc)

<details>
<summary>More information</summary>

#### Severity
- CVSS Score: 9.8 / 10 (Critical)

</details>
"""
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHOICES = tomllib.load(open(f"{ROOT}/vulnt.toml", "rb"))["keys"]

def osv(name="left-pad", version="1.0.0", ids=("GHSA-aaaa-bbbb-cccc",), aliases=("CVE-2026-0001",), score="9.8", events=({"introduced": "0"}, {"fixed": "1.2.0"})):
    return {"source": {"path": "/work/repos/demo/web/package-lock.json"}, "packages": [{"package": {"name": name, "version": version, "ecosystem": "npm"}, "groups": [{"ids": list(ids), "aliases": list(aliases), "max_severity": score}],
            "vulnerabilities": [{"id": ids[0], "summary": "Left pad lets anyone in", "affected": [{"package": {"name": name}, "ranges": [{"type": "SEMVER", "events": list(events)}]}]}]}]}

def read(*results, exploited=()):
    return cves.gather({"web/package-lock.json": "demo/web/package-lock.json"}, cves.by_file(list(results), "/work/repos", set(exploited)))

def holes_of(*results, **more):
    return list(read(*results, **more)[1].values())

def test_vulnerability_row():
    packages, found = read(osv())
    assert packages == {("left-pad", "1.0.0")}
    assert [(h["cve"], h["score"], h["severity"], h["fixed_in"], h["files"]) for h in found.values()] == [("CVE-2026-0001", 9.8, "Critical", "1.2.0", ["web/package-lock.json"])]

def test_fix_comes_from_the_range_in_use():
    events = ({"introduced": "0"}, {"fixed": "1.9.5"}, {"introduced": "2.0.0"}, {"fixed": "2.0.10"})
    fix = lambda v: holes_of(osv(version=v, events=events))[0]["fixed_in"]
    assert (fix("1.9.4"), fix("2.0.9")) == ("1.9.5", "2.0.10")
    assert holes_of(osv(events=({"introduced": "0"},)))[0]["fixed_in"] == ""

def test_malicious_package_is_in_the_summary_without_a_score():
    hole = holes_of(osv(ids=("MAL-2026-1",), aliases=(), score=""))[0]
    assert hole["severity"] == "Critical" and cves.malicious_or_bad(hole, 9.0)

def test_pull_request_is_linked_and_only_missing_holes_are_added():
    row = {"repo": "demo", "changes": updates.table_changes(BODY), "link": "https://github.com/me/demo/pull/7"}
    assert row["changes"] == ["left-pad 1.0.0 → 1.2.0"]
    holes = holes_of(osv())
    cves.add_described(row, BODY, holes)
    assert len(holes) == 1 and holes[0]["update"].endswith("/7")
    holes = []
    cves.add_described(row, BODY, holes)
    assert [(h["cve"], h["score"], h["package"], h["fixed_in"]) for h in holes] == [("CVE-2026-0001", 9.8, "left-pad", "1.2.0")]

def test_state_of_an_update():
    state = lambda size="Minor", draft=False, conflicts=False, **checks: updates.state_of({"size": size, "draft": draft, "conflicts": conflicts, "checks": {"failed": 0, "pending": 0, **checks}})
    assert (state(), state("Major"), state(pending=1), state(draft=True), state("Major", failed=1), state(conflicts=True)) == ("Ready to merge", "Major", "Waiting", "Waiting", "Blocked", "Blocked")
    assert updates.state_of({"size": "Minor", "draft": False, "conflicts": False, "checks": None}) == "Checks unknown"

def test_trial_merge_shows_what_an_update_fixes():
    row = {"id": "1", "repo": "demo", "number": 7, "status": "Open", "state": "Ready to merge", "tried": True, "changes": [], "link": "https://github.com/me/demo/pull/7", "security": False, "fixes": 0, "adds": 0, "plans": 0, "plans_security": 0, "title": "x"}
    fixed, left = {"package": "a", "cve": "CVE-1", "ids": ["CVE-1"], "update": ""}, {"package": "b", "cve": "CVE-2", "ids": ["CVE-2"], "update": ""}
    updates.compare([row], {"1": ""}, {("demo", 7): {1: left, 2: {"package": "c", "cve": "CVE-3"}}}, {"demo": [fixed, left]})
    assert (row["fixes"], row["adds"], fixed["update"], left["update"]) == (1, 1, row["link"], "")

def test_history_keeps_a_repo_as_it_was_until_its_packages_change():
    rows = cves.history({"a": {"2026-01-01": "x"}, "b": {"2026-01-02": "y"}}, {("a", "2026-01-01"): {1: {"severity": "High"}}, ("b", "2026-01-02"): {1: {"severity": "Low"}}}, {"a": [], "b": [{"severity": "Low"}]}, "2026-01-03")
    assert [(r["day"], r["total"], r["high"], r["low"]) for r in rows] == [("2026-01-01", 1, 1, 0), ("2026-01-02", 2, 1, 1), ("2026-01-03", 1, 0, 1)]

def test_long_history_is_thinned_out():
    today = datetime.date(2026, 12, 29)
    assert cves.thin_out({"2020-01-01": "a", "2021-01-01": "b", "2026-02-03": "c"}, today) == {"2025-12-29": "b", "2026-02-03": "c"}
    busy = {(today - datetime.timedelta(n)).isoformat(): str(n) for n in range(100)}
    assert cves.thin_out(busy, today) == {"2026-12-29": "0", "2026-11-30": "29", "2026-10-31": "59", "2026-09-30": "90"}

def test_way_in(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"packages": {"": {"dependencies": {"a": "1"}, "devDependencies": {"t": "1"}}, "node_modules/a": {"version": "1.0.0"}, "node_modules/t": {"version": "2.0.0", "dependencies": {"b": "1"}}, "node_modules/t/node_modules/b": {"version": "1.1.0"}}}))
    assert tree.ways_in(str(lock)) == {("a", "1.0.0"): (["a"], False, []), ("t", "2.0.0"): (["t"], True, []), ("b", "1.1.0"): (["t", "b"], True, [])}
    lock.write_text("not json")
    assert tree.ways_in(str(lock)) == {}

def test_setup(tmp_path):
    files = {"demo/package-lock.json": "{}", "demo/renovate.json": '{"extends": ["github>me/shared"], /* note */}', "shared/default.json": '{"osvVulnerabilityAlerts": true}',
             "demo/.github/workflows/ci.yml": "on: pull_request\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/checkout@" + "a" * 40 + "\n"}
    for f, text in files.items():
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text(text)
    got = setup.read(str(tmp_path), "demo", [f[5:] for f in files if f.startswith("demo/")], "On", {("a", "1")})
    assert got == {"setup_alerts": "yes", "setup_lock": "yes", "setup_checks": "yes", "actions": 2, "actions_pinned": 1, "unlocked": []}

def test_update_size():
    size = lambda *changes, **more: updates.size_of({"status": "Open", "title": "Update x", "major": False, "changes": list(changes), **more})
    assert size("x 1.2.3 → 1.2.4") == "Patch" and size("x 1.2.3 → 1.3.0", "y 1.0.0 → 1.0.1") == "Minor" and size("x v1 → v2") == "Major"
    assert size() == "Minor or patch" and size(title="Lock file maintenance") == "Lock file"

def test_renovate_dashboard_and_setup():
    body = "## Awaiting Schedule\n\n - [ ] <!-- unschedule-branch=renovate/x -->Update x to v2 (`x`, `y`)\n\n## Open\n\n - [ ] <!-- rebase-branch=renovate/z -->[Update z](../pull/3)\n\n## Detected Dependencies\n"
    assert list(updates.waiting(body)) == [("Awaiting Schedule", "Update x to v2", ["x", "y"])]
    setup = "### What to Expect\n<details>\n<summary>Update x to v2</summary>\n\n  - Branch name: `renovate/x`\n  - Upgrade [x](https://x.y) to `2.0.0`\n</details>"
    assert list(updates.planned(setup)) == [("Update x to v2", ["x → 2.0.0"])]

def test_same_lines_from_two_tools_are_one_finding():
    at = {("ci.yml", 3)}
    assert code.merge({("demo", "a"): at}, {("demo", "b"): at}, {}) == {("demo", "a / b"): ("Semgrep, zizmor", at)}
    assert len(code.merge({("demo", "a"): at}, {("demo", "b"): {("ci.yml", 4)}}, {})) == 2

def test_a_line_that_rules_with_the_same_name_flag_is_listed_once_at_the_highest_level():
    says = {rule: {"level": level} for rule, level in (("java.xss", "High"), ("js.xss", "Medium"), ("py.xss", "Medium"), ("xss", "Medium"), ("go.xss", "Low"))}
    a, b, c, d = (("a.java", 1), ("b.js", 2), ("c.py", 3), ("d.go", 4))
    assert code.merge({("demo", "js.xss"): {a, b}, ("demo", "java.xss"): {a}, ("demo", "py.xss"): {c}, ("demo", "go.xss"): {d}, ("web", "js.xss"): {b}}, {}, says) == {
        ("demo", "js.xss / java.xss"): ("Semgrep", {a}), ("demo", "js.xss / py.xss"): ("Semgrep", {b, c}), ("demo", "go.xss"): ("Semgrep", {d}), ("web", "js.xss"): ("Semgrep", {b})}
    assert code.merge({("demo", "java.xss"): {a}}, {("demo", "xss"): {a, b}}, says) == {("demo", "java.xss / xss"): ("Semgrep, zizmor", {a}), ("demo", "xss"): ("zizmor", {b})}
    # a rule with the same name goes before one that only flags the same lines, and those must be all lines of that name
    assert code.merge({("demo", "java.xss"): {a}}, {("demo", "other"): {a}, ("demo", "xss"): {a, b}}, says) == {("demo", "java.xss / xss"): ("Semgrep, zizmor", {a}), ("demo", "xss"): ("zizmor", {b}), ("demo", "other"): ("zizmor", {a})}
    assert code.merge({("demo", "js.xss"): {b}, ("demo", "py.xss"): {c}}, {("demo", "other"): {b, c}, ("demo", "third"): {b, c}, ("web", "other"): {b, c}}, says) == {
        ("demo", "js.xss / py.xss / other"): ("Semgrep, zizmor", {b, c}), ("demo", "third"): ("zizmor", {b, c}), ("web", "other"): ("zizmor", {b, c})}
    assert code.merge({("web", "py.other"): {a}, ("demo", "js.xss"): {b}, ("web", "js.xss"): {b}}, {("web", "xss"): {a}, ("demo", "third"): {a}}, says) == {
        ("web", "py.other"): ("Semgrep", {a}), ("demo", "js.xss"): ("Semgrep", {b}), ("web", "js.xss / xss"): ("Semgrep, zizmor", {a, b}), ("demo", "third"): ("zizmor", {a})}

# ---------- keys ----------

def fake_key(seed):
    pick = random.Random(seed)
    return "ghp_" + "".join(pick.choice(string.ascii_letters + string.digits) for _ in range(36))

@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "demo"
    folder.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", folder, "-c", "user.name=T", "-c", "user.email=t@example.com", *a], check=True, capture_output=True)
    git("init", "-q")
    def commit(**files):
        for name, text in files.items():
            (folder / name.replace("__", ".")).write_text(text)
        git("add", "-A"); git("commit", "-qm", "x")
    (tmp_path / "rules.toml").write_text("[extend]\nuseDefault = true\n")
    return folder, tmp_path / "rules.toml", commit

@pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks isn't installed")
def test_every_key_is_found_and_hidden(repo):
    folder, rules, commit = repo
    one, two = fake_key(1), fake_key(2)
    commit(a__py=f'first = "{one}"\nsecond = "{two}"\n', b__py=f'copy = "{one}"\n')
    commit(b__py="copy = None\n")
    rows, secrets = keys.key_matches(str(folder), str(rules), CHOICES)
    assert {one, two} <= secrets and [r["kind"] for r in rows] == ["Key", "Key"]
    assert sorted(len(r["places"]) for r in rows) == [1, 2]
    assert {(p["file"], p["latest"]) for r in rows for p in r["places"]} == {("a.py", True), ("b.py", False)}
    assert one not in json.dumps(rows) and two not in json.dumps(rows)

@pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks isn't installed")
def test_key_on_another_branch(repo, tmp_path):
    folder, rules, commit = repo
    git = lambda at, *a: subprocess.run(["git", "-C", at, *a], check=True, capture_output=True)
    commit(a__py=f'k = "{fake_key(1)}"\n', b__py=f'k = "{fake_key(2)}"\n')
    git(folder, "branch", "live")
    commit(a__py="k = None\n", b__py="k = None\n")
    git(folder, "checkout", "-q", "live"); commit(b__py="k = None\n"); git(folder, "checkout", "-q", "-")
    git(tmp_path, "clone", "-q", folder, tmp_path / "copy")
    rows, _ = keys.key_matches(str(tmp_path / "copy"), str(rules), CHOICES)
    assert {p["file"]: (p["latest"], p["branches"]) for r in rows for p in r["places"]} == {"a.py": (False, ["live"]), "b.py": (False, [])}

def test_words_for_where_a_key_is():
    still = lambda latest, *branches: report.still({"latest": latest, "branches": list(branches)})
    assert [still(True), still(False), still(False, "a"), still(False, "a", "b"), still(False, *"abc"), still(False, *"abcd")] == ["", "only in the history", "still in the branch a", "still in the branches a and b", "still in the branches a, b and c", "still in 4 branches, such as a and b"]

def test_results_with_a_key_are_never_saved(tmp_path):
    data = {n: [] for n in scan.NAMES} | {"summary": {"note": "abc SECRETVALUE1 def"}}
    with pytest.raises(SystemExit):
        scan.save(data, {"SECRETVALUE1"}, str(tmp_path / "results"))
    assert not (tmp_path / "results").exists()
    scan.save(scan.hide(data, ["SECRETVALUE1"]), {"SECRETVALUE1"}, str(tmp_path / "results"))
    assert scan.load(str(tmp_path / "results"))["summary"]["note"] == "abc •••••••• def"

def test_failed_tool_keeps_the_last_results(monkeypatch, tmp_path):
    monkeypatch.setattr(code.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 2, "", "boom"))
    with pytest.raises(SystemExit, match="boom"):
        (tmp_path / "r.yml").write_text("")
        code.semgrep_matches(str(tmp_path / "home"), list("abcdef"), str(tmp_path / "r.yml"), set(), str(tmp_path), {}, print, lambda *a: None)
    with pytest.raises(SystemExit, match="boom"):
        list(code.in_groups(lambda group: code.zizmor(str(tmp_path), group), list("abcdef"), lambda *a: None))

def test_trial_merge_leaves_no_trace_and_sees_conflicts(repo, tmp_path):
    folder, _, commit = repo
    git = lambda at, *a: subprocess.run(["git", "-C", at, "-c", "user.name=T", "-c", "user.email=t@example.com", *a], check=True, capture_output=True, text=True).stdout.strip()
    commit(uv__lock="one\n", x="1\n")
    base = git(folder, "rev-parse", "HEAD")
    for number, text in ((1, "two\n"), (2, "three\n")):
        git(folder, "checkout", "-q", "--detach", base)
        commit(uv__lock=text)
        git(folder, "update-ref", f"refs/pull/{number}/head", "HEAD")
    git(folder, "checkout", "-q", "-B", "main", base)
    copy = tmp_path / "copy"
    git(tmp_path, "clone", "-q", folder, copy)
    got, row = [], {"repo": "demo", "number": 1, "conflicts": False, "tried": False}
    assert updates.trial_merge(str(copy), row, lambda row, tree: got.append(tree), pytest.fail) and row["tried"]
    assert git(copy, "show", f"{got[0]}:uv.lock") == "two" and (copy / "uv.lock").read_text() == "one\n"
    git(copy, "merge", "-q", git(folder, "rev-parse", "refs/pull/1/head"))
    row = {"repo": "demo", "number": 2, "conflicts": False, "tried": False}
    updates.trial_merge(str(copy), row, lambda *a: pytest.fail("kept"), pytest.fail)
    assert row["conflicts"] and not row["tried"] and "refs/vulnt" not in git(copy, "for-each-ref")

# ---------- changes and the report ----------

def results(**more):
    hole = holes_of(osv())[0] | {"repo": "demo", "active": True, "visibility": "Public"}
    match = {"id": "k1", "repo": "demo", "visibility": "Public", "active": True, "kind": "Key", "tool": "Gitleaks", "rule": "github-pat", "file": "a.py", "line": 1, "latest": True, "places": 1, "files": 1, "expires": "", "says": "Found a token", "more": ""}
    return {"summary": {"date": "2026-12-29T10:00:00+08:00", "seconds": 65, "repos": 1, "active": 1, "files": 2, "commits": 1, "packages": 1, "keys": 1, "code": 0, "unlikely": 0, "cves": 1, "cves_active": 1, "pulls": 0, "semgrep_rules": 1, "cve_score": 9.0, "active_days": 365, "ready": 0, "active_critical": 1, "active_high": 0, "active_medium": 0, "active_low": 0, "active_unknown": 0, "warnings": ["w\x1b[31m"], "compared_with": ""},
            "repos": [{"repo": "demo", "visibility": "Public", "fork": False, "last": "2026-12-28", "files": 2, "commits": 1, "packages": 1, "keys": 1, "code": 0, "cves": 1, "renovate": "On", "active": True, "setup_alerts": "yes", "setup_lock": "yes", "setup_checks": "no", "actions": 4, "actions_pinned": 0}],
            "matches": [match], "places": [{"match_id": "k1", "file": "a.py", "line": 1, "latest": True, "code": 'x = "••••••••"', "date": "2026-12-28", "link": ""}], "cves": [hole], "pulls": [], "history": [], "types": [], "changes": []} | more

def test_changes():
    now, before = results(), results(matches=[], cves=[])
    assert compare.changes(None, now) == []
    assert [(c["change"], c["what"]) for c in compare.changes(before, now)] == [("New", "key"), ("New", "vulnerability")]
    assert compare.changes(now, results(repos=[], matches=[], cves=[])) == [{"change": "Gone", "what": "repo", "repo": "demo", "text": "demo"}]
    assert compare.changes(results(repos=[], matches=[], cves=[]), now) == [{"change": "New", "what": "repo", "repo": "demo", "text": "demo"}]

def test_changes_in_risky_code_go_by_rule_and_file():
    def scan_of(*found, **more):  # each finding: a rule and its files
        ids = [(f"{n}", rule, files) for n, (rule, *files) in enumerate(found)]
        return results(matches=[results()["matches"][0] | {"kind": "Code", "id": i, "rule": rule, "file": files[0]} for i, rule, files in ids], places=[{"match_id": i, "file": f} for i, _, files in ids for f in files], **more)
    said = lambda a, b: [(c["change"], c["what"], c["repo"], c["text"]) for c in compare.changes(a, b)]
    new, gone = lambda text: [("New", "code", "demo", text)], lambda text: [("Gone", "code", "demo", text)]
    one, two = scan_of(["md5", "a.go"]), scan_of(["md5", "a.go", "b.java", "b.java"])
    assert said(one, two) == new("md5 in b.java") and said(two, one) == gone("md5 in b.java")
    assert said(two, scan_of(["md5", "b.java"], ["md5", "a.go"])) == []
    # the two tools share a finding only as long as they flag the same lines in the whole repo
    both, apart = scan_of(["shell / template", "ci.yml"]), scan_of(["shell", "ci.yml"], ["template", "ci.yml", "other.yml"])
    assert said(both, apart) == new("template in other.yml") and said(apart, both) == gone("template in other.yml")
    assert said(one, both) == new("shell / template in ci.yml") + gone("md5 in a.go")
    assert said(scan_of(["shell", "ci.yml"]), both) == new("template in ci.yml") and said(both, scan_of(["shell", "ci.yml"])) == gone("template in ci.yml")
    assert said(one, two | {"summary": {**two["summary"], "incomplete": {"demo": ["x"]}}}) == [] and said(one, scan_of(repos=[])) == [("Gone", "repo", "demo", "demo")]
    key = lambda i, **more: results(matches=[results()["matches"][0] | {"id": i} | more], places=[{"match_id": i, "file": "a.py"}])
    assert [c[::3] for c in said(key("k1"), key("k2"))] == [("New", "github-pat in a.py"), ("Gone", "github-pat in a.py")]  # one file can hold several keys

def test_report_lists_a_rule_by_level():
    finding = results()["matches"][0] | {"kind": "Code", "tool": "Semgrep", "rule": "xss"}
    data = results(matches=[finding | {"id": i, "level": level} for i, level in (("h1", "High"), ("h2", "High"), ("m", "Medium"))], places=[results()["places"][0] | {"match_id": i} for i in ("h1", "h2", "m")])
    text = report.render(data)
    assert text.count("\n  xss  [Semgrep, high]  2 places\n") == text.count("\n\n  xss  [Semgrep, medium]  1 place\n") == 1 and "look at, not proof of a hole.\n\n  xss" in text.replace("\nlevels are", " levels are")

def test_report():
    text = report.render(results(changes=[{"change": "Gone", "what": "repo", "repo": "old", "text": "old"}]))
    top = text.split("CHANGES")[0]
    assert "1 likely key\n    demo (public): github-pat in a.py, line 1" in top
    assert "1 known vulnerability in active repos: 1 critical\n    demo: left-pad 1.0.0, score 9.8, fixed in 1.2.0" in top
    assert "1 repo no longer in your GitHub list: old" in top and "0 of 4" in text and "Fix: 1.2.0, no pull request yet" in text and "\x1b" not in text

# ---------- one repo, or an organization ----------

def test_command_line():
    for args, wanted in (([], (False, "")), (["report"], (True, "")), (["--org", "acme"], (False, "acme")), (["report", "--org=acme"], (True, "acme")), (["acme/web.js"], (False, "acme/web.js")),
                         (["report", "acme/.github"], (True, "acme/.github")), (["--org", "acme/web"], (False, "acme/web")), (["report", "--org", "acme/web"], (True, "acme/web")), (["https://github.com/acme/web/"], (False, "acme/web")), (["git@github.com:acme/web.git"], (False, "acme/web"))):
        assert command.read(args) == (*wanted, [])
    for wrong in (["--org"], ["--org", ""], ["--org", "../x"], ["--org", "a/b/c"], ["nonsense"], ["--help"], ["a/.."], ["../a"], ["a/b/c"], ["a/b", "c/d"], ["a/b", "--org", "c"]):
        with pytest.raises(SystemExit):
            command.read(wrong)

def test_each_target_keeps_its_own_folder():
    assert [scan.folder_for("/v", t) for t in ("", "Acme", "Acme/Web")] == ["/v", "/v/orgs/acme", "/v/repos/acme/web"]

def test_one_repo(monkeypatch):
    monkeypatch.setattr(github, "gh", lambda path, *a: {"name": "web", "owner": {"login": "Acme"}, "html_url": "u", "private": True, "fork": False} if path == "repos/acme/web" else None)
    assert github.discover_one("acme/web") == ("Acme", {"web": {"repo": "web", "url": "u", "visibility": "Private", "fork": False}})
    with pytest.raises(SystemExit, match="acme/none"):
        github.discover_one("acme/none")

def test_organization_repos(monkeypatch):
    asked = []
    def gh(path, *args):
        asked.append(path)
        page = int(args[-1].split("=")[1]) if args else 0
        return {"orgs/acme": {"login": "Acme"}, "orgs/acme/repos": [{"name": f"r{page}-{i}", "html_url": "u", "private": True, "fork": False} for i in range(100 if page == 1 else 2)]}.get(path)
    monkeypatch.setattr(github, "gh", gh)
    owner, repos = github.discover_org("acme", ["r2-0"])
    assert owner == "Acme" and len(repos) == 101 and "user/repos" not in asked
    with pytest.raises(SystemExit, match="nobody"):
        github.discover_org("nobody")

def test_report_names_the_target():
    data = results()
    assert report.render(data).startswith("VULNT REPORT\n")
    data["summary"]["target"] = "Acme"
    assert report.render(data).startswith("VULNT REPORT: Acme\n")

# ---------- what a scan must never get wrong ----------

needs_gitleaks = pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks isn't installed")

def random_text(seed, letters, length):
    pick = random.Random(seed)
    return "".join(pick.choice(letters) for _ in range(length))

@needs_gitleaks
def test_ordinary_api_keys_are_likely_and_placeholders_are_not(repo):
    folder, rules, commit = repo
    real = [random_text(7, "0123456789abcdef", 32), random_text(2, string.ascii_letters + string.digits, 32), random_text(3, string.ascii_letters + string.digits, 24)]
    commit(a__py="".join(f'api_key{n} = "{k}"\n' for n, k in enumerate(real)) + 'secret_key = "your-secret-key-goes-here-123"\n')
    rows, secrets = keys.key_matches(str(folder), keys.wider(str(rules), str(rules) + ".wide", CHOICES), CHOICES)
    assert set(real) <= secrets
    assert [p["line"] for r in rows if r["kind"] == "Unlikely key" for p in r["places"]] in ([], [4])
    assert not any(k in json.dumps(rows) for k in [*real, "your-secret-key-goes-here-123"])

def test_made_up_keys():
    made_up = lambda s: keys.made_up(s, CHOICES)
    assert all(map(made_up, ("your-api-key-1", "changeme123456789", "EXAMPLEKEY12345", "xxxxxxxxxxxxxxxx", "${SECRET_TOKEN_1}", "settings.stripe.secretKey", "myServiceAccountName", "707172737475767778797a7b7c7d7e7f")))
    assert not any(map(made_up, (fake_key(1), random_text(1, "0123456789abcdef", 40), "hR7-kq2_ZpWm9xTb4LsV")))

@needs_gitleaks
def test_a_repo_cannot_hide_its_keys(repo):
    folder, rules, commit = repo
    one, two = fake_key(1), fake_key(2)
    commit(a__py=f'a = "{one}"  # gitleaks:allow\nb = "{two}"\n')
    head = subprocess.run(["git", "-C", folder, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    (folder / ".gitleaksignore").write_text(f"{head}:a.py:github-pat:2\n")
    (folder / ".gitleaks.toml").write_text('[allowlist]\npaths = [".*"]\n')
    assert {one, two} <= keys.key_matches(str(folder), str(rules), CHOICES)[1]

@needs_gitleaks
def test_key_typed_while_solving_a_conflict(repo):
    folder, rules, commit = repo
    git = lambda *a: subprocess.run(["git", "-C", folder, "-c", "user.name=T", "-c", "user.email=t@example.com", *a], capture_output=True)
    commit(f="a\n"); git("checkout", "-qb", "side"); commit(f="b\n"); git("checkout", "-q", "-"); commit(f="c\n"); git("merge", "side")
    commit(f=f'k = "{fake_key(5)}"\n')
    assert fake_key(5) in keys.key_matches(str(folder), str(rules), CHOICES)[1]

def test_rules_that_share_a_name_are_all_used(tmp_path):
    rule = lambda lang: json.dumps({"rules": [{"id": "weak-hash", "languages": [lang], "message": "m", "severity": "ERROR", "pattern": "x", "metadata": {"category": "security", "confidence": "HIGH"}}]})
    for lang in ("java", "kotlin"):
        (tmp_path / lang / "crypto").mkdir(parents=True)
        (tmp_path / lang / "crypto" / "weak-hash.yaml").write_text(rule(lang))
    kept = code.choose_rules([str(tmp_path)], str(tmp_path / "out.yml"), {"confidence": ["HIGH"], "audit_rules": False})
    assert [r["id"] for r in kept] == ["java.crypto.weak-hash.weak-hash", "kotlin.crypto.weak-hash.weak-hash"]
    assert code.short(kept[0]["id"]) == "weak-hash" and code.rule_texts(kept)[kept[0]["id"]]["level"] == "High"

def test_semgrep_is_not_run_again_for_the_same_code(repo, monkeypatch, tmp_path):
    folder, rules, commit = repo
    commit(a__py="one\ntwo\n")
    ran, choices = [], {"skip_files": [], "skip_folders": []}
    report = {"results": [{"path": "demo/a.py", "check_id": "tmp.x.py.weak", "start": {"line": 2}, "end": {"line": 2}}], "errors": [{"path": "demo/a.py", "level": "warn"}], "paths": {"scanned": ["demo/a.py"]}}
    monkeypatch.setattr(code, "semgrep", lambda home, group, *a: ran.append(group) or (report, ""))
    look = lambda: code.semgrep_matches(str(tmp_path), ["demo"], str(rules), {"py.weak"}, str(tmp_path), choices, lambda w: None, pytest.fail)
    assert look() == look() == ({("demo", "py.weak"): {("a.py", 2)}}, {"demo/a.py"}) and len(ran) == 1
    commit(a__py="one\ntwo\nthree\n"); look()
    rules.write_text("other"); look()
    assert len(ran) == 3
    report["errors"][0]["type"] = "Timeout"
    commit(a__py="four\nfive\n"); look(); look()
    assert len(ran) == 5  # it ran out of time, so it gets another try

def test_one_bad_repo_does_not_stop_the_others():
    failed, run = [], lambda group: (None, "boom") if "bad" in group else (group, "")
    assert list(code.in_groups(run, ["a", "bad", "b", "c"], lambda r, why: failed.append((r, why)), size=3)) == [["a"], ["b"], ["c"]]
    assert failed == [("bad", "boom")]
    with pytest.raises(SystemExit):  # a broken scanner is not a thousand bad repos
        list(code.in_groups(lambda group: (None, "boom"), [str(n) for n in range(100)], lambda *a: None))

def test_repos_that_could_not_be_downloaded_are_named(monkeypatch, tmp_path):
    monkeypatch.setattr(github, "update", lambda folder, url: "first line\nno access" if url == "bad" else "")
    monkeypatch.setattr(github.time, "sleep", lambda s: None)
    assert github.sync({"a": {"url": "good"}, "b": {"url": "bad"}}, str(tmp_path / "home")) == {"b": "no access"}

def test_versions_in_order():
    order = ["0.9", "1.0.0-alpha.1", "1.0.0-rc.1", "1.0.0-rc.2", "1.0.0", "1.0.1", "1.2", "1.10.0"]
    assert sorted(random.Random(1).sample(order, len(order)), key=cves.number) == order
    assert cves.number("1.0") == cves.number("v1.0.0+build5")

def test_requirements_without_an_exact_version_are_not_guessed():
    text = "Django>=2.0\nflask==0.12  # old\nrequests\njinja2[async]==2.10 ; python_version < '4'\npip==9.0.1 \\\n    --hash=sha256:aa\nsix==1.*\n-r more.txt\n--index-url https://x\n"
    exact, loose, more = cves.requirements(text)
    assert [l.split("==")[0] for l in exact] == ["flask", "jinja2[async]", "pip"] and loose == ["Django", "requests", "six"] and more == ["more.txt"]

def test_shelf_keeps_each_version_once_and_covers_every_kind(repo, tmp_path):
    folder, _, commit = repo
    (folder / "requirements").mkdir(); (folder / "node_modules" / "x").mkdir(parents=True)
    files = {"gradle.lockfile": "a", "packages.lock.json": "b", "mix.lock": "c", "requirements/base.txt": "jinja2==2.10\n", "copy.txt": "six==1.0\n", "requirements.txt": "-r copy.txt\nflask==0.12\n",
             "package-lock.json": '{"a": {"resolved": false}}', "node_modules/x/package-lock.json": "{}", "pom.xml": "<p/>", "yarn.lock": "same", "other.txt": "x"}
    for f, text in files.items():
        (folder / f).write_text(text)
    commit(x="1")
    commit(x="2")
    shelf = cves.Shelf(str(tmp_path / "shelf"))
    now = shelf.add(str(folder), "HEAD")
    kept = set(shelf.kept)
    assert set(now) == set(files) - {"node_modules/x/package-lock.json", "other.txt"}
    assert shelf.add(str(folder), "HEAD~1") == now and shelf.kept == kept
    assert json.loads((tmp_path / "shelf" / now["package-lock.json"]).read_text()) == {"a": {"resolved": ""}}
    assert (tmp_path / "shelf" / now["copy.txt"]).read_text() == "six==1.0" and now["copy.txt"].endswith("/requirements.txt")

def test_files_that_osv_scanner_cannot_read_are_reported(monkeypatch, tmp_path):
    (tmp_path / "tmp").mkdir()
    said = "Error running javascript/packagelockjson extractor: w/trial/abc/package-lock.json: could not extract: json: bad\ncould not load db for Maven ecosystem: unable to fetch\n"
    monkeypatch.setattr(cves.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 128, "", said))
    assert cves.osv_scanner(str(tmp_path), "trial", lambda w: None, "lists") == ([], {"w/trial/abc/package-lock.json": "json: bad"}, ["Maven"])

def test_exploited_and_development():
    hole = holes_of(osv(score="5.0"), exploited=["CVE-2026-0001"])[0]
    assert hole["exploited"] and cves.malicious_or_bad(hole, 9.0)
    result = osv(); result["packages"][0]["dependency_groups"] = ["dev"]
    assert holes_of(result)[0]["development"] and not holes_of(osv())[0]["development"]

def test_withdrawn_vulnerabilities_are_left_out():
    result = osv(); result["packages"][0]["vulnerabilities"][0]["withdrawn"] = "2026-01-01T00:00:00Z"
    assert holes_of(result) == []

def test_ways_in_for_yarn_and_pnpm(tmp_path):
    wanted = {("a", "1.0.0"): (["a"], False, []), ("t", "2.0.0"): (["t"], True, []), ("@s/b", "1.1.0"): (["t", "@s/b"], True, [])}
    (tmp_path / "package.json").write_text('{"dependencies": {"a": "^1.0.0"}, "devDependencies": {"t": "^2.0.0"}}')
    (tmp_path / "yarn.lock").write_text('# yarn lockfile v1\n\na@^1.0.0:\n  version "1.0.0"\n\nt@^2.0.0:\n  version "2.0.0"\n  dependencies:\n    "@s/b" "^1.0.0"\n\n"@s/b@^1.0.0":\n  version "1.1.0"\n')
    assert tree.ways_in(str(tmp_path / "yarn.lock")) == wanted
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a: {specifier: ^1.0.0, version: 1.0.0}\n    devDependencies:\n      t: {specifier: ^2.0.0, version: 2.0.0(a@1.0.0)}\nsnapshots:\n  a@1.0.0: {}\n  t@2.0.0(a@1.0.0):\n    dependencies:\n      '@s/b': 1.1.0\n  '@s/b@1.1.0': {}\n")
    assert tree.ways_in(str(tmp_path / "pnpm-lock.yaml")) == wanted

# What pnpm 11 writes when a project pins its version: first a document with pnpm itself and its plugins, then the packages of each workspace
PNPM_ITSELF = """---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies:
      plugin: {specifier: 1.0.0, version: 1.0.0}
    packageManagerDependencies:
      pnpm: {specifier: ^11.0.0, version: 11.0.0}
snapshots:
  plugin@1.0.0: {}
  pnpm@11.0.0: {}
---
"""
WORKSPACES = """lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      runner: {specifier: ^1.0.0, version: 1.0.0}
  apps/docs:
    dependencies:
      site: {specifier: ^1.0.0, version: 1.0.0}
      both: {specifier: ^1.0.0, version: 1.0.0}
    devDependencies:
      style: {specifier: ^1.0.0, version: 1.0.0}
  apps/server:
    dependencies:
      web: {specifier: ^1.0.0, version: 1.0.0(both@1.0.0)}
      helper: {specifier: 'workspace:*', version: link:../../tests/(kit)/helper}
    devDependencies:
      site: {specifier: ^1.0.0, version: 1.0.0}
  tests/(kit)/helper:
    dependencies:
      tiny: {specifier: ^1.0.0, version: 1.0.0}
    optionalDependencies:
      extra: {specifier: ^1.0.0, version: 1.0.0}
    devDependencies:
      style: {specifier: ^1.0.0, version: 1.0.0}
snapshots:
  both@1.0.0: {}
  deep@1.0.0: {}
  extra@1.0.0: {}
  runner@1.0.0: {}
  site@1.0.0:
    dependencies:
      deep: 1.0.0
  style@1.0.0: {}
  tiny@1.0.0: {}
  web@1.0.0(both@1.0.0):
    dependencies:
      both: 1.0.0
"""

def test_pnpm_workspaces(tmp_path):
    lock, server, helper = tmp_path / "pnpm-lock.yaml", "apps/server", "tests/(kit)/helper"
    ways = lambda text: lock.write_text(text) and {k[0]: v for k, v in tree.ways_in(str(lock)).items() if k[1]}
    wanted = {"runner": (["runner"], True, ["."]), "site": (["site"], True, ["apps/docs", server]), "deep": (["site", "deep"], True, ["apps/docs", server]),
              "web": (["web"], False, [server]), "both": (["web", "both"], False, [server]), "style": (["style"], True, ["apps/docs", helper]), "tiny": ([helper, "tiny"], False, [server]), "extra": ([helper, "extra"], False, [server])}
    assert ways(WORKSPACES) == wanted
    itself = {"plugin": (["plugin"], True, ["."]), "pnpm": (["pnpm"], True, ["."])}
    assert ways(PNPM_ITSELF + WORKSPACES) == wanted | itself
    assert ways(PNPM_ITSELF) == {k: (way, dev, []) for k, (way, dev, _) in itself.items()}  # no packages yet, so the second document is empty
    assert ways("importers:\n  .: {}\n  docs:\n    dependencies: {a: 1.0.0}\nsnapshots:\n  a@1.0.0: {}\n") == {"a": (["a"], True, ["docs"])}
    lock.write_text("importers:\n  .:\n    dependencies: {a: 1.0.0}\npackages:\n  a@1.0.0: {name: [a]}\nsnapshots:\n  a@1.0.0: {}\n")
    assert tree.ways_in(str(lock)) == {}  # not a file that pnpm wrote, and it can't stop the scan

def test_pnpm_links_to_the_folder_that_a_workspace_is_published_from(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text("""importers:
  apps/server:
    dependencies: {helper: 'link:../../tests/helper/dist', web: 1.0.0}
  apps/worker:
    dependencies: {lib: 'link:../../lib'}
  lib:
    dependencies: {small: 1.0.0}
    publishDirectory: ./build
  other:
    dependencies: {big: 1.0.0}
    publishDirectory: ../lib
  tests/helper:
    dependencies: {tiny: 1.0.0}
    publishDirectory: dist
snapshots:
  big@1.0.0: {}
  small@1.0.0: {}
  tiny@1.0.0: {}
  web@1.0.0:
    dependencies: {lib: 'link:lib/build'}
""")
    ways = tree.ways_in(str(tmp_path / "pnpm-lock.yaml"))
    assert ways["tiny", "1.0.0"] == (["tests/helper", "tiny"], False, ["apps/server"])  # the app ships it, so it isn't only for tests
    assert ways["small", "1.0.0"] == (["small"], False, ["apps/server", "apps/worker", "lib"])
    assert ways["big", "1.0.0"] == (["big"], False, ["other"])  # a workspace that another one is published to stays what it is

def test_rush_keeps_the_lock_file_in_another_folder_than_it_is_written_for(tmp_path):
    def told(folder, up):
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / "pnpm-lock.yaml").write_text(f"importers:\n  .: {{}}\n  {up}/apps/one:\n    dependencies: {{a: 1.0.0}}\nsnapshots:\n  a@1.0.0: {{}}\n")
        hole = holes_of(osv("a"))[0] | {"files": [f"{folder}/pnpm-lock.yaml"]}
        cves.explain([hole], str(tmp_path))
        return hole["workspaces"]
    assert told("common/config/rush", "../..") == told("common/config/rush/variants/next", "../..") == ["apps/one"]
    assert told("common/config/subspaces/main", "../../..") == told("common/config/subspaces/main/variants/next", "../../..") == ["apps/one"]
    assert told("mono/common/config/rush", "../..") == ["mono/apps/one"]
    assert told("uncommon/config/rush", "../..") == ["uncommon/apps/one"] and told("common/config/rush/tool", "..") == ["common/config/rush/apps/one"]

def test_pnpm_keeps_a_package_once_for_each_set_of_peers(tmp_path):
    lock = """importers:
  apps/docs:
    dependencies:
      ui: {specifier: ^1.0.0, version: 1.0.0(peer@1.0.0)}
      peer2: {specifier: 'npm:peer@2', version: peer@2.0.0}
  apps/server:
    dependencies:
      ui: {specifier: ^1.0.0, version: 1.0.0(peer@2.0.0)}
  apps/worker:
    dependencies:
      mine: {specifier: 'npm:ui@^1.0.0', version: SLASHui@1.0.0(peer@3.0.0)}
snapshots:
  SLASHpeer@1.0.0: {}
  SLASHpeer@2.0.0: {}
  SLASHpeer@3.0.0: {}
""" + "".join(f"  SLASHui@1.0.0(peer@{n}.0.0):\n    dependencies: {{peer: {n}.0.0}}\n" for n in (1, 2, 3))
    for slash in ("", "/"):  # version 6 of the file began each name with one
        (tmp_path / "pnpm-lock.yaml").write_text(lock.replace("SLASH", slash))
        ways = tree.ways_in(str(tmp_path / "pnpm-lock.yaml"))
        assert [ways.get(("peer", f"{n}.0.0")) for n in (1, 2, 3)] == [(["ui", "peer"], True, ["apps/docs"]), (["ui", "peer"], False, ["apps/server"]), (["ui", "peer"], False, ["apps/worker"])]

def test_pnpm_lock_file_from_before_version_6(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text("""lockfileVersion: 5.4
dependencies:
  '@s/ui': 1.0.0_@s+peer@2.0.0
  a_b: 1.0.0_abcdefghijklmnopqrstuvwxyz
  mine: /real/2.0.0
  own: file:libs/own_one
packages:
  /@s/ui/1.0.0_@s+peer@2.0.0:
    dependencies: {'@s/peer': 2.0.0, deep: 1.0.0_react@16.0.0}
  /@s/peer/2.0.0: {}
  /a_b/1.0.0_abcdefghijklmnopqrstuvwxyz: {}
  /deep/1.0.0_react@16.0.0: {}
  /real/2.0.0: {}
  file:libs/own_one:
    name: own
    version: 0.1.0
    dependencies: {last: 1.0.0}
  /last/1.0.0: {}
""")
    assert tree.ways_in(str(tmp_path / "pnpm-lock.yaml")) == {("@s/ui", "1.0.0"): (["@s/ui"], False, []), ("@s/peer", "2.0.0"): (["@s/ui", "@s/peer"], False, []), ("deep", "1.0.0"): (["@s/ui", "deep"], False, []),
        ("a_b", "1.0.0"): (["a_b"], False, []), ("real", "2.0.0"): (["real"], False, []), ("own", "0.1.0"): (["own"], False, []), ("last", "1.0.0"): (["own", "last"], False, [])}

def test_pnpm_keeps_an_underscore_in_a_newer_version(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text("importers:\n  .:\n    dependencies: {own: 'file:libs/own_one'}\nsnapshots:\n  own@file:libs/own_one: {}\n")
    assert tree.ways_in(str(tmp_path / "pnpm-lock.yaml")) == {("own", "file:libs/own_one"): (["own"], False, [])}

def test_pnpm_package_from_a_web_address(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text("""lockfileVersion: '9.0'
importers:
  apps/docs:
    dependencies:
      left-pad: {specifier: 'https://example.com/left-pad.tgz', version: 'https://example.com/left-pad.tgz'}
      ui: {specifier: 'https://example.com/ui.tgz', version: 'https://example.com/ui.tgz(peer@2.0.0)(left-pad@https://example.com/left-pad.tgz)'}
  apps/server:
    dependencies:
      peer: {specifier: ^2.0.0, version: 2.0.0}
packages:
  left-pad@https://example.com/left-pad.tgz:
    resolution: {tarball: 'https://example.com/left-pad.tgz'}
    version: 1.0.0
  peer@2.0.0: {}
  ui@https://example.com/ui.tgz:
    resolution: {tarball: 'https://example.com/ui.tgz'}
    version: 3.0.0
snapshots:
  left-pad@https://example.com/left-pad.tgz: {}
  peer@2.0.0: {}
  ui@https://example.com/ui.tgz(peer@2.0.0)(left-pad@https://example.com/left-pad.tgz):
    dependencies: {peer: 2.0.0}
---
importers:
  tools:
    devDependencies:
      peer: {specifier: ^2.0.0, version: 2.0.0}
packages:
  peer@2.0.0: {}
snapshots:
  peer@2.0.0: {}
""")  # the version is only in `packages`, and that section doesn't repeat the peers. The documents of one file are read as one
    assert tree.ways_in(str(tmp_path / "pnpm-lock.yaml")) == {("left-pad", "1.0.0"): (["left-pad"], True, ["apps/docs"]), ("ui", "3.0.0"): (["ui"], True, ["apps/docs"]), ("peer", "2.0.0"): (["peer"], False, ["apps/server"])}
    hole = holes_of(osv())[0] | {"files": ["pnpm-lock.yaml"]}
    assert cves.explain([hole], str(tmp_path)) == [] and (hole["development"], hole["workspaces"]) == (True, ["apps/docs"])
    text = report.render(results(cves=[hole | {"repo": "demo", "active": True, "visibility": "Public"}]))
    assert "demo: left-pad 1.0.0  score 9.8, 1 critical  [development only]" in text and "      Workspaces: apps/docs\n" in text
    (tmp_path / "pnpm-lock.yaml").write_text("""lockfileVersion: '6.0'
dependencies:
  own: {specifier: 'file:libs/own', version: 'file:libs/own(peer@2.0.0)'}
packages:
  /peer@2.0.0: {}
  file:libs/own(peer@2.0.0):
    resolution: {directory: libs/own, type: directory}
    name: own
    version: 0.1.0
    dependencies: {peer: 2.0.0}
""")  # before version 9, each set of peers had its own entry with the name and version
    assert tree.ways_in(str(tmp_path / "pnpm-lock.yaml")) == {("own", "0.1.0"): (["own"], False, []), ("peer", "2.0.0"): (["own", "peer"], False, [])}

def test_folders_that_count_as_development():
    aside = lambda *paths: [bool(tree.ASIDE.search(p)) for p in paths]
    assert all(aside("docs", "apps/docs", "doc/site", "test", "tests/smoke", "packages/e2e", "Examples/one", "example"))
    assert not any(aside(".", "apps/docs-api", "apps/api-docs", "packages/latest", "packages/testing", "e2e-cloud", "tools/build", "website"))

def test_report_tells_a_docs_workspace_from_the_app(tmp_path):
    for folder, text in (("web", PNPM_ITSELF + WORKSPACES), ("old", WORKSPACES.replace("apps/server", "apps/old"))):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "pnpm-lock.yaml").write_text(text)
    def told(package, *folders):
        shelf = {os.path.join(f, "pnpm-lock.yaml"): "demo/web/package-lock.json" for f in folders}
        holes = list(cves.gather(shelf, cves.by_file([osv(package)], "/work/repos"))[1].values())
        cves.explain(holes, str(tmp_path))
        text = report.render(results(cves=[holes[0] | {"repo": "demo", "active": True, "visibility": "Public"}]))
        return holes[0]["development"], [l.strip() for l in text.split("\n") if l.startswith(("      Comes with", "      Workspaces"))], text.count("[development only]")
    assert told("deep", "web") == (True, ["Comes with: site", "Workspaces: web/apps/docs, web/apps/server"], 2)
    assert told("both", "web") == (False, ["Comes with: web", "Workspaces: web/apps/server"], 0)
    assert told("tiny", "web") == (False, ["Comes with: web/tests/(kit)/helper", "Workspaces: web/apps/server"], 0)
    assert told("both", "web", "old") == (False, ["Comes with: web", "Workspaces: old/apps/old, web/apps/server"], 0)
    (tmp_path / "old" / "pnpm-lock.yaml").write_text(WORKSPACES.replace("      both: 1.0.0\n", "      tiny: 1.0.0\n"))
    assert told("both", "old") == (True, ["Workspaces: old/apps/docs"], 2)
    assert told("both", "old", "web") == (False, ["Comes with: web", "Workspaces: web/apps/server"], 0)  # one that ships it counts
    assert told("both", "old", "lost") == (False, ["Workspaces: lost/pnpm-lock.yaml, old/apps/docs"], 0)  # and one that can't be read could be shipping it
    (tmp_path / "alone").mkdir()
    alone = lambda part: (tmp_path / "alone" / "pnpm-lock.yaml").write_text(f"importers:\n  .:\n    {part}: {{both: 1.0.0}}\nsnapshots:\n  both@1.0.0: {{}}\n")
    alone("dependencies")
    assert told("both", "alone", "web") == (False, ["Workspaces: alone/pnpm-lock.yaml, web/apps/server"], 0)  # a project without workspaces that ships it too
    assert told("both", "alone", "old") == told("both", "alone") == (False, [], 0)
    alone("devDependencies")
    assert told("both", "alone", "web") == (False, ["Comes with: web", "Workspaces: web/apps/server"], 0)
    (tmp_path / "pnpm-lock.yaml").write_text(WORKSPACES)
    assert told("runner", "") == (True, ["Workspaces: (root)"], 2) and told("web", "") == (False, ["Workspaces: apps/server"], 0)
    assert report.few(list("abcdefghijkl")) == "a, b, c, d, e, f, g, h, i, j, k, l" and report.few(list("abcdefghijklm")).endswith("k, l and 1 more")

def test_lock_file_in_a_folder_that_counts_as_development(tmp_path):
    home = tmp_path / "docs" / "demo"  # where the repo is on this computer says nothing
    def told(folder, text):
        (home / folder).mkdir(parents=True, exist_ok=True)
        (home / folder / "pnpm-lock.yaml").write_text(text)
        hole = holes_of(osv("a"))[0] | {"files": [os.path.join(folder, "pnpm-lock.yaml")]}
        assert cves.explain([hole], str(home)) == []
        return hole["development"], hole["workspaces"]
    asks = lambda *places: "importers:\n" + "".join(f"  {p}:\n    dependencies: {{a: 1.0.0}}\n" for p in places) + "snapshots:\n  a@1.0.0: {}\n"
    assert told("examples/shop", asks("apps/one", "apps/two")) == (True, ["examples/shop/apps/one", "examples/shop/apps/two"])
    assert told("examples", asks("one", "../app")) == (False, ["app"])
    assert told("docs", asks(".")) == (True, ["docs"])
    assert told("web", asks(".")) == told("", asks(".")) == (False, [])
    assert told("", asks("app", "docs")) == (False, ["app"]) and told("", asks("app", "lib")) == (False, ["app", "lib"])
    linked = "importers:\n  app:\n    dependencies: {b: 1.0.0}\n  examples/lib:\n    dependencies: {a: 1.0.0}\nsnapshots:\n  a@1.0.0: {}\n  b@1.0.0:\n    dependencies: {lib: 'link:examples/lib'}\n"
    assert told("web", linked) == (False, ["web/app"])  # a package that the app ships takes the example with it

def test_lock_files_that_do_not_tell_are_named(repo, monkeypatch, tmp_path):
    folder, _, commit = repo
    files = {"new/pnpm-lock.yaml": '---\nimporters:\n  .:\n    packageManagerDependencies:\n      left-pad: {specifier: 1.0.0, version: 1.0.0}\nsnapshots:\n  left-pad@1.0.0: {}\n---\n{\n\t"lockfileVersion": "13.0",\n\t"projects": {".": {"dependencies": {"left-pad": "1.0.0"}}},\n\t"packages": {"left-pad@1.0.0": {}},\n}\n',
             "old/package-lock.json": '{"lockfileVersion": 1, "dependencies": {"left-pad": {"version": "1.0.0"}}}', "shrunk/npm-shrinkwrap.json": '{"lockfileVersion": 1, "dependencies": {"left-pad": {"version": "1.0.0"}}}', "app/pnpm-lock.yaml": WORKSPACES + "  left-pad@1.0.0: {}\n", "php/composer.lock": "{}"}
    for f, text in files.items():
        (folder / f).parent.mkdir()
        (folder / f).write_text(text)
    commit(a="1")
    for name in ("semgrep", "python"):
        (tmp_path / name).mkdir()
    (tmp_path / "gitleaks" / "config").mkdir(parents=True)
    (tmp_path / "gitleaks" / "config" / "gitleaks.toml").write_text("")
    listed = lambda work, trial, *a: ([osv() | {"source": {"path": os.path.join(at, f)}} for at, _, some in os.walk(f"{work}/{trial}") for f in some], {}, [])
    for where, name, answer in ((deep, "install", None), (deep, "matches", []), (keys, "key_matches", ([], set())), (code, "semgrep_matches", ({}, set())), (code, "workflow_matches", ({}, {})), (github, "fetch_exploited", set()),
                                (github, "discover", ("me", {"demo": {"repo": "demo", "url": str(folder), "visibility": "Public", "fork": False}})), (updates, "read", ([], {}, {"demo": ("On", "")}, True)),
                                (github, "fetch_rules", (str(tmp_path / "semgrep"), str(tmp_path / "gitleaks" / "config" / "gitleaks.toml"), str(tmp_path / "python")))):
        monkeypatch.setattr(where, name, lambda *a, answer=answer: answer)
    monkeypatch.setattr(cves, "osv_scanner", listed)
    choices = tomllib.load(open(f"{ROOT}/vulnt.toml", "rb"))
    look = lambda: [w for w in scan.scan(str(tmp_path / "vulnt"), choices, lambda step: None)["summary"]["warnings"] if "brings in" in w]
    assert look() == ["demo: what brings in the packages of old/package-lock.json, shrunk/npm-shrinkwrap.json could not be read",  # npm 6 marks its development packages itself, so only the way is missing
                      "demo: what brings in the packages of new/pnpm-lock.yaml could not be read, so some that you only use in development may be listed as shipped"]
    choices["repos"]["active_days"] = -1
    assert look() == []  # of a parked repo, the report only counts the vulnerabilities
    choices["repos"]["active_days"] = 365
    monkeypatch.setattr(cves, "osv_scanner", lambda *a: ([], {}, []))
    assert look() == []  # nothing vulnerable, so nothing to explain

def test_report_names_the_advisory_behind_a_fix():
    result = osv(ids=("GHSA-aaaa-bbbb-cccc", "PYSEC-1"))
    package = result["packages"][0]
    package["vulnerabilities"].append({"id": "PYSEC-1", "affected": [{"package": {"name": "left-pad"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.10.0"}]}]}]})
    hole = holes_of(result)[0]
    assert (hole["fixed_in"], hole["fix_from"]) == ("1.10.0", "PYSEC-1")
    other = {**hole, "cve": "CVE-2026-0002", "fixed_in": "1.9.0", "fix_from": "GHSA-aaaa-bbbb-cccc"}
    fixes = lambda *holes: [l.strip() for l in report.render(results(cves=[h | {"repo": "demo", "active": True, "visibility": "Public"} for h in holes])).split("\n") if "Fix: " in l]
    assert fixes(other, hole) == ["Fix: 1.10.0, no pull request yet (version range from PYSEC-1)"]
    none = holes_of(osv(events=({"introduced": "0"},)))[0]
    assert none["fix_from"] == "" and fixes(none) == ["Fix: no fix yet"]
    described = []
    cves.add_described({"changes": ["left-pad 1.0.0 → 1.2.0"], "link": ""}, BODY, described)
    assert described[0].keys() == hole.keys() and fixes(described[0]) == ["Fix: 1.2.0, no pull request yet"]  # Renovate doesn't say which advisory
    assert [described[0][k] for k in ("fix_from", "workspaces", "development", "exploited")] == ["", [], False, False]
    same = {**described[0], "fixed_in": "1.10.0"}  # the same version as the advisory gives, so that one is named
    assert fixes(same, hole) == fixes(hole, same) == ["Fix: 1.10.0, no pull request yet (version range from PYSEC-1)"]
    assert fixes(same, other) == fixes(other, same) == ["Fix: 1.10.0, no pull request yet"]  # an advisory with an earlier version isn't where this one comes from
    del hole["fix_from"], hole["workspaces"]  # the last results can be from before these were kept
    assert fixes(hole) == ["Fix: 1.10.0, no pull request yet"]

def test_package_lists_without_a_lock_file(tmp_path):
    files = {"package.json": '{"dependencies": {"a": "1"}}', "sub/package.json": '{"dependencies": {"a": "1"}}', "sub/yarn.lock": "", "sub/deep/package.json": '{"devDependencies": {"a": "1"}}', "empty/package.json": '{"name": "x"}', "Podfile": "pod 'A'"}
    for f, text in files.items():
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text(text)
    assert setup.unlocked(str(tmp_path), list(files)) == ["package.json", "Podfile"]

def test_dependabot_changes():
    assert updates.dependabot_changes("Bump lodash from 4.17.20 to 4.17.21 in /web", "") == ["lodash 4.17.20 → 4.17.21"]
    assert updates.dependabot_changes("Bump the npm group with 2 updates", "Updates `a` from 1.0.0 to 2.0.0\nUpdates `@s/b` from 1.0.0 to 1.0.1\n") == ["a 1.0.0 → 2.0.0", "@s/b 1.0.0 → 1.0.1"]

def test_checks_that_never_started_are_not_a_pass(monkeypatch):
    answers = {"check-runs": {"total_count": 1, "check_runs": [{"conclusion": "startup_failure", "name": "ci"}]}, "status": {"total_count": 0, "statuses": []}}
    monkeypatch.setattr(updates, "gh", lambda path, *a: answers[path.rsplit("/", 1)[1]])
    assert updates.checks("a/b", "c")["failed"] == 1

def test_accepted_findings():
    today = datetime.date(2026, 12, 30)
    accepted = scan.Accepted([{"id": "CVE-1", "reason": "r", "repo": "app*"}, {"id": "rule", "reason": "r", "file": "tools/*"}, {"id": "CVE-2", "reason": "r", "until": datetime.date(2026, 12, 1)}], today)
    assert accepted.has("app-1", ["CVE-1", "GHSA-1"], ["x"]) and not accepted.has("web", ["CVE-1"], ["x"])
    assert accepted.has("web", ["rule"], ["tools/a.py"]) and not accepted.has("web", ["rule"], ["tools/a.py", "b.py"])
    assert not accepted.has("web", ["CVE-2"], ["x"]) and [r["id"] for r in accepted.over] == ["CVE-2"] and [r["found"] for r in accepted.rows()] == [1, 1]
    with pytest.raises(SystemExit):
        scan.Accepted([{"id": "CVE-1"}], today)

def test_a_repo_that_failed_is_not_a_change():
    now, before = results(), results(matches=[], cves=[])
    now["summary"]["incomplete"] = {"demo": ["Gitleaks failed"]}
    assert compare.changes(before, now) == []
    assert "NOT COMPLETE: 1 repo" in report.render(now | {"summary": now["summary"] | {"warnings": ["demo: Gitleaks failed"]}})

def test_fail_on():
    data = results()
    for m in data["matches"]: m["level"] = ""
    assert command.failing(data, ["keys"]) == ["1 likely key"] and command.failing(data, ["high"]) == ["1 known vulnerability"] and command.failing(data, []) == []
    with pytest.raises(SystemExit):
        command.read(["--fail-on", "everything"])

def test_local_folder(repo, monkeypatch):
    folder, _, commit = repo
    commit(a="1")
    monkeypatch.setenv("VULNT_FROM", str(folder.parent))
    again, target, _ = command.read(["./demo"])
    assert target == str(folder.resolve())
    subprocess.run(["git", "-C", folder, "remote", "add", "origin", "git@github.com:acme/web.git"], check=True)
    assert github.local(target)[1]["demo"]["url"] == "https://github.com/acme/web"
    assert scan.folder_for("/v", "/a/demo") != scan.folder_for("/v", "/b/demo")

def test_a_repo_that_failed_once_is_downloaded_next_time(repo, tmp_path):
    folder, _, commit = repo
    commit(a__py="one\n")
    copy = tmp_path / "copy"
    copy.mkdir()
    github.git(str(copy), "init", "-q")  # what a scan leaves when it could not download the repo
    assert github.update(str(copy), str(folder)) == "" and (copy / "a.py").read_text() == "one\n"
    assert "nowhere" in github.sync({"b": {"url": str(tmp_path / "nowhere")}}, str(tmp_path / "home"), tries=1)["b"]

# ---------- DeepSecrets ----------

def sure_of(folder, monkeypatch, tmp_path, *found):
    """What deep.matches makes of these places, without running DeepSecrets."""
    (tmp_path / "keys").mkdir(exist_ok=True)
    (tmp_path / "keys" / "installed.txt").write_text("deepsecrets==1")
    ran = []
    monkeypatch.setattr(deep, "HOME", str(tmp_path / "keys"))
    monkeypatch.setattr(deep, "run", lambda f: ran.append(f) or [list(x) for x in found])
    return lambda: deep.matches(str(folder), github.files_in(str(folder)), str(tmp_path / "kept" / "demo.json")), ran

def test_deepsecrets_places_are_kept_but_never_the_keys(repo, monkeypatch, tmp_path):
    folder, _, commit = repo
    commit(a__py='x = 1\npassword = "hunter-77"\n')
    look, ran = sure_of(folder, monkeypatch, tmp_path, ["a.py", 2, 13, 2, 22, 8, "Secret in code: Variable Naming"], ["not-in-git.py", 1, 1, 1, 5, 9, "x"])
    hits = look()
    assert [(h["Secret"], h["File"], h["StartLine"], h["RuleID"], h["Sure"]) for h in hits] == [("hunter-77", "a.py", 2, "variable-naming", 8)] and hits[0]["Commit"]
    assert look() == hits and len(ran) == 1
    assert "hunter-77" not in (tmp_path / "kept" / "demo.json").read_text()
    commit(b__py="y = 2\n"); look()
    assert len(ran) == 2

def test_deepsecrets_matches_in_files_that_are_not_text_are_left_out(repo, monkeypatch, tmp_path):
    folder, _, commit = repo
    (folder / "rain.m4a").write_bytes(b"\0\1\2\nx://a:hunter-77@b\n")
    commit(a__py='password = "hunter-77"\n')
    what = "Secret in code: Password in URL"
    look, _ = sure_of(folder, monkeypatch, tmp_path, ["rain.m4a", 2, 7, 2, 16, 9, what], ["a.py", 1, 13, 1, 22, 9, what])
    assert [(h["File"], h["Secret"]) for h in look()] == [("a.py", "hunter-77")]

@needs_gitleaks
def test_deepsecrets_adds_passwords_and_does_not_repeat_keys(repo, monkeypatch, tmp_path):
    folder, rules, commit = repo
    key = fake_key(1)
    commit(a__py=f'k = "{key}"\npassword = "hunter-77"\nother = "maybe"\n')
    what = "Secret in code: Variable Naming"
    look, _ = sure_of(folder, monkeypatch, tmp_path, ["a.py", 1, 6, 1, 6 + len(key), 9, what], ["a.py", 2, 13, 2, 22, 5, what], ["a.py", 3, 10, 3, 15, 2, what])
    rows, secrets = keys.key_matches(str(folder), str(rules), CHOICES, look())
    assert sorted((r["kind"], r["tool"], r["places"][0]["line"]) for r in rows) == [("Key", "DeepSecrets", 2), ("Key", "Gitleaks", 1), ("Unlikely key", "DeepSecrets", 3)]
    assert key in secrets and "hunter-77" not in secrets  # a short one is hidden where it was found, not in every text of the report
    assert not any(s in json.dumps(rows) for s in (key, "hunter-77", "maybe"))

@pytest.mark.skipif(not os.path.exists(f"{deep.HOME}/bin/deepsecrets"), reason="DeepSecrets isn't installed")
def test_deepsecrets_itself(repo, tmp_path):
    folder, _, commit = repo
    (folder / "sp ace").mkdir()
    (folder / "sp ace" / "ü.py").write_text('import os\ndb_password = "Zq8-hunter-77kT"\n')
    commit(a__py="x = 1\n")
    hits = deep.matches(str(folder), github.files_in(str(folder)), str(tmp_path / "kept.json"))
    assert [(h["File"], h["StartLine"], h["Secret"]) for h in hits] == [("sp ace/ü.py", 2, "Zq8-hunter-77kT")] and hits[0]["Sure"] >= CHOICES["sure_enough"]

def test_rules_from_a_second_folder(tmp_path):
    rule = {"rules": [{"id": "sqli", "languages": ["python"], "message": "m", "severity": "ERROR", "pattern": "x", "metadata": {"category": "security", "confidence": "HIGH"}}]}
    for folder in ("one", "two"):
        (tmp_path / folder / "python").mkdir(parents=True)
        (tmp_path / folder / "python" / "sqli.yaml").write_text(json.dumps(rule))
    kept = code.choose_rules([str(tmp_path / "one"), str(tmp_path / "two")], str(tmp_path / "out.yml"), {"confidence": ["HIGH"], "audit_rules": False})
    assert [r["id"] for r in kept] == ["python.sqli.sqli", "two.python.sqli.sqli"]

def test_a_password_that_was_matched_in_part_is_hidden_whole():
    d = keys.DOTS
    for line, part, wanted in (("SECRET_KEY = 'abcd1234(xy)&z=9'", "abcd1234", f"SECRET_KEY = '{d}'"), ("SECRET_KEY = 'x&1(abcd1234)9'", "abcd1234", f"SECRET_KEY = '{d}'"), ('{"user": "me", "password": "it\'s-abcd1234!"}', "abcd1234", f'{{"user": "me", "password": "{d}"}}'),
                               ("password: abcd1234#rest and more", "abcd1234", f"password: {d} and more"), (r'k = "a\"abcd1234\"b"', "abcd1234", f'k = "{d}"')):
        assert keys.shown(line, False, part) == wanted
    assert keys.without("print('fine', x)", {"abcd1234"}) == "print('fine', x)"
    assert keys.without("run(" + "x" * 20 + " abcd12…", {"abcd1234"}) == "run(" + "x" * 20 + f" {d}…"
    assert keys.without("k = 'abcd1234 (more of it…", {"abcd1234"}) == f"k = '{d}…"
    data = scan.hide({"code": "k = 'ABCDEFGH1234~rest'", "file": "a.py"}, {"ABCDEFGH1234"})
    assert data == {"code": f"k = '{d}'", "file": "a.py"}

# ---------- false alarms ----------

def write(folder, **files):
    for f, text in files.items():
        (folder / f).parent.mkdir(parents=True, exist_ok=True)
        (folder / f).write_text(text)

def test_rules_for_the_hooks_of_coding_agents_leave_other_scripts_alone(repo, monkeypatch, tmp_path):
    folder, rules, commit = repo
    hook = lambda *commands, **more: json.dumps({"hooks": {"Stop": [{"matcher": "matched.sh", "hooks": [{"type": "command", "command": c, **more} for c in commands]}]}, "permissions": {"allow": ["Bash(./deploy.sh)"]}})
    lists = {".claude/settings.json": hook('"$CLAUDE_PROJECT_DIR"/scripts/format.sh --all', "prüfen.sh", "we(ird.sh"), "web/.cursor/hooks.json": json.dumps({"hooks": {"stop": [{"command": "tools/cursor.py"}]}}),
             "a/.claude-plugin/plugin.json": json.dumps({"hooks": "./config/any.json"}), "a/config/any.json": "\ufeff" + hook("plugin.sh"), "market.JSON": json.dumps({"plugins": [{"hooks": {"Stop": [{"hooks": [{"command": "node", "args": ["x/market.sh"]}]}]}}]}),
             "b/settings.jsonc": '// readme.sh\n{"hooks": {"stop": [{"command": "comment.sh"}]}}', "deep.json": '{"hooks": "deep.sh", "x": ' + "[" * 200_000, "skills/x/SKILL.md": "---\nname: x\nhooks:\n  Stop:\n    - hooks:\n        - command: ./skill.sh\n---\nRun `readme.sh`\n",
             "README.md": "Run\nhooks: readme.sh\n---\n", "b.md": "---\nname: readme.sh\n---\nhooks: readme.sh\n", "package.json": json.dumps({"husky": {"hooks": {"pre-push": "./deploy.sh"}}, "command": "deploy.sh"}), "bad.json": "deploy.sh", "odd.json": json.dumps({"hooks": [{"command": 5}, {"command": None}, "deploy.sh"]}), "note.txt": hook("deploy.sh"), "gone.json": hook("gone.sh")}
    hooks = [".claude/hooks/check.sh", "web/.cursor/a.sh", "scripts/format.sh", "prüfen.sh", "we(ird.sh", "tools/cursor.py", "a/plugin.sh", "market.sh", "comment.sh", "deep.sh", "skill.sh"]
    others = ["deploy.sh", "readme.sh", "matched.sh", "gone.sh", "conftest.py", "my.claude/b.sh", "scripts/mat.sh", "all", "tools/cursor"]
    write(folder, **lists, **{f: "eval $1\n" for f in hooks + others + ["gradlew"]})
    subprocess.run(["git", "-C", folder, "add", "-f", "."], check=True)  # your own Git settings may leave out .claude
    commit(x="1")
    (folder / "gone.json").unlink()
    found = [{"path": f"demo/{f}", "check_id": f"tmp.ai.{rule}", "start": {"line": 1}, "end": {"line": 1}} for f in hooks + others + ["gradlew"] for rule in ("hooks-eval", "hooksmith")]
    monkeypatch.setattr(code, "semgrep", lambda *a: ({"results": found, "errors": []}, ""))
    said = []
    look = lambda: code.semgrep_matches(str(tmp_path), ["demo"], str(rules), {"ai.hooks-eval", "ai.hooksmith"}, str(tmp_path), {"skip_files": ["gradlew"]}, said.append, pytest.fail)[0]
    assert look() == {("demo", "ai.hooks-eval"): {(f, 1) for f in hooks}, ("demo", "ai.hooksmith"): {(f, 1) for f in hooks + others}}
    assert said == ["Semgrep's rules for the hooks of Claude Code and Cursor also matched 9 files that no hook names, for example demo/all. Those matches were left out"]
    monkeypatch.setattr(code, "files_in", pytest.fail)  # nothing else is read when no other file has such a match
    found[:] = [x for x in found if x["check_id"].endswith("hooksmith") or x["path"].endswith("check.sh")]
    rules.write_text("new")
    assert look()["demo", "ai.hooks-eval"] == {(hooks[0], 1)}

def test_python_tests_are_not_checked_for_risky_code(repo):
    folder, _, _ = repo
    tests, others = ["test_a.py", "app/test_b.py", "app/conftest.py"], ["app/latest_b.py", "app/test.py", "app/test_b.js", "app/myconftest.py"]
    (folder / ".gitignore").write_text("\n".join(tomllib.load(open(f"{ROOT}/vulnt.toml", "rb"))["code"]["skip_folders"]))  # Semgrep reads the list in the same way
    assert subprocess.run(["git", "-C", folder, "check-ignore", *tests, *others], capture_output=True, text=True).stdout.split() == tests

HASH = "3f2a9c7be15d4806a7c3e9f1b2d85c60479ae1f3"

def test_what_its_lines_show_to_be_no_key():
    pod, build, sql = f"SPEC CHECKSUMS:\n  DemoAuth: {HASH}\n", "2.6.0=pyhd8ed1ab_0", f'SELECT "{HASH}"."id" AS "{HASH}_id"'
    for secret, file, text in ((HASH, "ios/Podfile.lock", pod), (HASH, "Manifest.lock", pod), (build, "env.yaml", ""), ("9e=h166bdaf_1", "env.yaml", ""), ("1.12.1=py3.9_cuda11.3_0", "env.yaml", ""), (HASH, "q.ts", sql), (HASH, "q.sql", sql.replace('"', "`").lower())):
        assert keys.harmless(secret, file, text), (secret, file)
    for secret, file, text in ((HASH, "config.yaml", pod), (HASH, "MyPodfile.lock", pod), (HASH, "Podfile.lock", f"  :git: https://{HASH}@example.com/a.git"), (HASH, "Podfile.lock", f"  a: https://x:{HASH}"), (HASH[:32], "Podfile.lock", f"  a: {HASH[:32]}"),
                               ("hR7=kq2_9", "env.yaml", ""), ("2.6.0=hR7kq2ZpWm9", "env.yaml", ""), (HASH, "q.sql", f'SELECT "{HASH}" AS "token"'), (HASH, "q.sql", f'"{HASH}"."id"')):
        assert not keys.harmless(secret, file, text), (secret, file, text)

@needs_gitleaks
def test_checksums_builds_table_names_and_placeholders_are_unlikely_keys(repo):
    folder, rules, commit = repo
    real, other, used = random_text(2, string.ascii_letters + string.digits, 24), HASH[::-1], HASH[20:] + HASH[:20]
    curl = "curl {} https://api.example.com/v1\n"
    write(folder, **{"Podfile.lock": f"SPEC CHECKSUMS:\n  DemoAuth: {HASH}\n  DemoToken: {other}\n", "env.yaml": "dependencies:\n  - google-auth=2.6.0=pyhd8ed1ab_0\n", "q.sql": f'SELECT\n  "users"."oauthId" AS "users_oauthId",\n  "{HASH[1:]}a"."name" AS "{HASH[1:]}a_name"\n',
                     "a.md": curl.format('-H "Authorization: Bearer YOUR_API_KEY_HERE"'), "b.md": curl.format('-u "admin:YOUR_PASSWORD_HERE"'), "c.md": curl.format(f'-H "Authorization: Bearer {real}"'), "d.md": curl.format('-u "me@example.com:hR7kq2ZpWm9"'), "e.md": curl.format('-u "YOUR_TOKEN_HERE:"'), "config.yaml": f"api_token: {other}\n",
                     "q.ts": f'// all users\nconst q = `SELECT "{used}"."oauthId" AS "{used}_oauthId", "{used}"."name" AS "{used}_name"`\nconst api_key = "{used}"\n'})
    commit(x="1")
    (folder / "q.sql").unlink()  # it is still in the history
    commit(x="2")
    unsure = {"RuleID": "entropy", "Secret": HASH, "File": "Podfile.lock", "StartLine": 2, "EndLine": 2, "Commit": "gone", "Date": "2026-01-01", "Entropy": 3.9, "Sure": 1}  # as DeepSecrets says it
    rows, secrets = keys.key_matches(str(folder), keys.wider(str(rules), str(rules) + ".wide", CHOICES), CHOICES, [unsure])
    found = lambda kind: sorted((r["rule"], p["file"], p["line"]) for r in rows if r["kind"] == kind for p in r["places"])
    assert found("Unlikely key") == [("curl-auth-header", "a.md", 1), ("curl-auth-user", "b.md", 1), ("curl-auth-user", "e.md", 1), ("generic-api-key", "Podfile.lock", 2), ("generic-api-key", "env.yaml", 2), ("generic-api-key", "q.sql", 2)]
    assert found("Key") == [("curl-auth-header", "c.md", 1), ("curl-auth-user", "d.md", 1), ("generic-api-key", "Podfile.lock", 3), ("generic-api-key", "config.yaml", 1), ("generic-api-key", "q.ts", 2)]  # what is also used as a key, elsewhere or in the same file, stays one
    assert {real, other, used} <= secrets

@needs_gitleaks
def test_a_placeholder_stays_one_when_deepsecrets_is_sure(repo, monkeypatch, tmp_path):
    folder, rules, commit = repo
    likely, unlikely = "Key", "Unlikely key"
    # in curl -u user:password: what DeepSecrets takes for the password, and how that and the whole should be listed
    cases = {"me@example.com:YOUR_API_KEY_HERE": ("YOUR_API_KEY_HERE", {unlikely}), "admin:YOUR_PASSWORD": ("YOUR_PASSWORD", {unlikely}), "serviceaccount2024:<password>": ("<password>", {unlikely}), "YOUR_TOKEN_HERE:": ("https://api.example.com/v1", {unlikely}), "YOUR-TOKEN:x": ("x", {unlikely}),
             "joe:hR7kq2ZpWm9": ("hR7kq2ZpWm9", {likely}), "me@example.com:Summer1234567": ("Summer1234567", {likely}), "a7c3e9f1b2d8:dummy": ("dummy", {likely, unlikely}), "sk_live_hR7kq2ZpWm9x:": ("https://api.example.com/v1", {likely}), "a7c3e9f1b2d85c60:x": ("x", {likely})}
    lines = {f"{n}.sh": f'curl -u "{user}" https://api.example.com/v1' for n, user in enumerate(cases)}
    write(folder, **{f: f"{line}\n" for f, line in lines.items()})
    commit(x="1")
    look, _ = sure_of(folder, monkeypatch, tmp_path, *([f, 1, (at := line.rindex(text, 0, None if "://" in text else line.index(" https"))) + 1, 1, at + len(text) + 1, 10, "Secret in code: Dangerous condition"] for (f, line), (text, _) in zip(lines.items(), cases.values())))
    rows, _ = keys.key_matches(str(folder), str(rules), CHOICES, look())
    assert {user: {r["kind"] for r in rows for p in r["places"] if p["file"] == f} for user, f in zip(cases, lines)} == {user: kinds for user, (_, kinds) in cases.items()}

def test_which_part_of_a_match_is_the_key():
    for secret, wanted in (("YOUR_KEY", "YOUR_KEY"), (":YOUR_KEY", "YOUR_KEY"), ("joe:YOUR_KEY", "YOUR_KEY"), ("joe:ab", "ab"), ("YOUR_KEY:", "YOUR_KEY"), ('"YOUR_KEY:"', '"YOUR_KEY'), ("YOUR_KEY:X", "YOUR_KEY"),
                           ("a7c3e9f1b2d8:dummy", "a7c3e9f1b2d8"), ("AC3E9F1B2D85:dummy", "AC3E9F1B2D85"), ("sk_live_hR7kq2ZpWm9x:dummy", "sk_live_hR7kq2ZpWm9x"), ("a7c3e9f1b2d:dummy", "dummy"), ("serviceaccount2024:dummy", "dummy"), ("me@example.com:dummy", "dummy")):
        assert keys.key_part(secret) == wanted
    assert [keys.placeholder(s, CHOICES, sure) for sure in (False, True) for s in ("Summer1234567", "YOUR_KEY_1", "1234567-dummy", "hR7kq2ZpWm9")] == [True, True, True, False, False, True, True, False]

def test_without_a_password_the_user_name_of_curl_is_the_key(repo, monkeypatch, tmp_path):
    folder, _, commit = repo
    what, word, url = "Secret in code: Dangerous condition", "Secret in code: Variable Naming", "https://a.b/c"
    lines = [(f"curl -u 'key1:' {url}", url, what, "key1"), (f"curl -u key2: '{url}'", url, what, "key2"), ('curl -u "key3:"  -X POST', "-X", what, "key3"), (f"curl -u key4 {url}", "//a.b/c", what, "key4"), (f'curl -u key5 "http://a.b"', "//a.b", what, "key5"), (f"curl -u  key6:x {url}", "x", what, "key6"),
             ("curl -u joe:ab c", "ab", what, "ab"), ("curl -u 'joe:ab' c", "ab", what, "ab"), ("curl -u joe:'ab' c", "ab", what, "ab"), ('curl -u "$USER":"y" c', "y", what, "y"), (f"  -u key7: {url}", url, what, "key7"), ("curl -x -u -d ab", "ab", what, "ab"),
             (f"curl -u joe: {url}", url, word, url)]  # its other rules are left as they are
    commit(a__sh="".join(f"{line}\n" for line, *_ in lines))
    look, _ = sure_of(folder, monkeypatch, tmp_path, *(["a.sh", n, (at := line.rindex(text)) + 1, n, at + len(text) + 1, 10, rule] for n, (line, text, rule, _) in enumerate(lines, 1)))
    assert [h["Secret"] for h in look()] == [secret for *_, secret in lines]

def test_a_key_on_the_edge_is_likely(repo, monkeypatch):
    folder, rules, commit = repo
    noon = datetime.datetime.combine(datetime.date.today(), datetime.time(12), datetime.timezone.utc)
    jwt = lambda day: "eyJhbGciOiJIUzI1NiJ9." + base64.urlsafe_b64encode(json.dumps({"exp": (noon + datetime.timedelta(day)).timestamp()}).encode()).decode().strip("=") + ".c2ln"
    found = [("generic-api-key", "a7c3e9f1" * 4, 3.0), ("generic-api-key", "a7c3e9f2" * 4, 2.99), ("generic-api-key", "kq7Zp2Wm9xTb", 3.5), ("jwt", jwt(0), 5), ("jwt", jwt(-1), 5)]
    commit(a__py="".join(f'k = "{secret}"\n' for _, secret, _ in found))
    monkeypatch.setattr(keys, "gitleaks", lambda *a: [{"RuleID": rule, "Secret": secret, "File": "a.py", "StartLine": n, "EndLine": n, "Commit": "HEAD", "Date": "2026-01-01", "Entropy": random} for n, (rule, secret, random) in enumerate(found, 1)])
    assert [(r["kind"], r["places"][0]["line"]) for r in keys.key_matches(str(folder), str(rules), CHOICES)[0]] == [("Key", 1), ("Key", 3), ("Key", 4), ("Unlikely key", 5)]

@needs_gitleaks
def test_a_file_with_a_solved_conflict_keeps_its_name(repo):
    folder, rules, commit = repo
    git = lambda *a: subprocess.run(["git", "-C", folder, "-c", "user.name=T", "-c", "user.email=t@example.com", *a], capture_output=True)
    lock = lambda one, two: write(folder, **{"ios/Podfile.lock": f"SPEC CHECKSUMS:\n  DemoAuth: {one}\n", "b/ios/Podfile.lock": f"SPEC CHECKSUMS:\n  DemoToken: {one[::-1]}\n", "b/a.yaml": f"api_token: {two}\n"}) or commit(x=one)
    lock("a" * 40, 1); git("checkout", "-qb", "side"); lock("b" * 40, 2); git("checkout", "-q", "-"); lock("c" * 40, 3); git("merge", "side")
    write(folder, **{"b/b.yaml": f"api_token: {HASH[20:] + HASH[:20]}\n"})
    lock(HASH, HASH[10:] + HASH[:10])
    (folder / "b/b.yaml").unlink(); commit(x="1")
    rows, _ = keys.key_matches(str(folder), str(rules), CHOICES)
    assert sorted((r["kind"], p["file"], p["line"], p["latest"]) for r in rows for p in r["places"]) == [("Key", "b/a.yaml", 1, True), ("Key", "b/b.yaml", 1, False), ("Unlikely key", "b/ios/Podfile.lock", 2, True), ("Unlikely key", "ios/Podfile.lock", 2, True)]

def test_deepsecrets_works_where_unix_sockets_are_not_allowed_and_says_why_it_failed(monkeypatch, tmp_path):
    (tmp_path / "bin").mkdir()
    def fake(then):
        (tmp_path / "bin" / "deepsecrets").write_text(f"""#!/bin/sh
case "$*" in *"--multiprocessing-context spawn"*) ;; *) echo "PermissionError: [Errno 1] Operation not permitted" >&2; exit 1 ;; esac
while [ "$1" != --outfile ]; do shift; done
echo "[*] Looking for files"
{then}
""")
        (tmp_path / "bin" / "deepsecrets").chmod(0o700)
        return deep.run(str(tmp_path))
    monkeypatch.setattr(deep, "HOME", str(tmp_path))
    monkeypatch.setitem(deep.PLAIN, "COLUMNS", "80")
    assert fake("""echo '{"runs": [{"results": []}]}' > "$2\"""") == []
    warned = 'printf "/lib/tracker.py:400: UserWarning: ResourceError: 1 leaked\n  warnings.warn(" >&2; '
    for then, why in (("echo '[!] Scan stopped: OSError: No space'; echo 'ValueError: x' >&2; exit 1", "Scan stopped: OSError: No space"), ('echo "[!] $NO_COLOR $TERM $COLUMNS $LINES"; exit 1', "1 dumb 1000 100"),
                      (f"printf '  raise ValueError: x\nssl.SSLError: bad\nqueue.Full: y\n' >&2; {warned} exit 1", "ssl.SSLError: bad"), (f"echo 'Exception: x' >&2; {warned} kill -9 $$", "stopped by SIGKILL"),
                      ("printf 'Exception: x\nodd\n' >&2; exit 1", "Exception: x"), ("printf 'odd\nkind\n' >&2; exit 1", "kind"), ("exit 1", "[*] Looking for files"), ("exit 0", "[*] Looking for files")):
        with pytest.raises(OSError) as e:
            fake(then)
        assert str(e.value) == why
    assert deep.reason(subprocess.CompletedProcess([], 1, "", "")) == ""

def test_a_scan_says_why_deepsecrets_failed_and_lists_a_finding_of_two_tools_once(repo, monkeypatch, tmp_path):
    folder, _, commit = repo
    write(folder, **{".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    uses: demo/ci/.github/workflows/a.yml@main\n    secrets: inherit\n  b: {uses: demo/ci/.github/workflows/b.yml@main, secrets: inherit}\n"})
    commit(x="1")
    rule = {"id": "secrets-inherit", "languages": ["yaml"], "message": "Passes on every secret", "severity": "ERROR", "pattern": "x", "metadata": {"category": "security", "confidence": "HIGH"}}
    write(tmp_path / "rules", **{"yaml/ci/secrets-inherit.yaml": json.dumps({"rules": [rule]}), "config/gitleaks.toml": ""})
    at = lambda kind, row: {"symbolic": {"kind": kind, "key": {"Local": {"verbatim_path": "./demo/.github/workflows/ci.yml"}}}, "concrete": {"location": {"start_point": {"row": row}}}}
    zizmor = [{"ident": ident, "desc": "d", "url": "u", "determinations": {"confidence": "High", "severity": "Medium"}, "locations": [at(kind, row) for kind, row in rows]}
              for ident, rows in (("secrets-inherit", [("Hidden", 2), ("Primary", 3), ("Related", 4)]), ("secrets-inherit", [("Primary", 5)]), ("unpinned-uses", [("Hidden", 2), ("Related", 4), ("Primary", 3)]))]
    semgrep = {"results": [{"path": "demo/.github/workflows/ci.yml", "check_id": "yaml.ci.secrets-inherit.secrets-inherit", "start": {"line": 5}, "end": {"line": 5}}], "errors": []}
    def broken(*a):
        raise why
    for module, name, fake in ((deep, "install", lambda say: None), (deep, "matches", broken), (github, "fetch_rules", lambda *a: (str(tmp_path / "rules"), str(tmp_path / "rules" / "config" / "gitleaks.toml"), str(tmp_path / "none"))), (github, "fetch_exploited", lambda *a: set()),
                               (keys, "gitleaks", lambda *a: [{"RuleID": "generic-api-key", "Secret": "jobs", "File": ".github/workflows/ci.yml", "StartLine": 2, "EndLine": 2, "Commit": "HEAD", "Date": "2026-01-01", "Entropy": 3.6, "Sure": 1}]), (code, "semgrep", lambda *a: (semgrep, "")), (code, "zizmor", lambda *a: (zizmor, "")), (cves, "osv_scanner", lambda *a: ([], {}, []))):
        monkeypatch.setattr(module, name, fake)
    for why, said in ((OSError(f"Traceback\n  bind(address)\nPermissionError: {fake_key(1)} not permitted\n"), f"failed (PermissionError: {keys.DOTS} not permitted)"), (ValueError("\n"), "failed (ValueError)"), (subprocess.TimeoutExpired("deepsecrets", 9), "took too long")):
        data = scan.scan(str(tmp_path / "vulnt"), tomllib.load(open(f"{ROOT}/vulnt.toml", "rb")), lambda step: None, str(folder))
        assert data["summary"]["incomplete"] == {"demo": [f"DeepSecrets {said}, so some leaked passwords may be missing"]}
        assert f"demo: DeepSecrets {said}, so" in report.render(data)
    assert [(m["rule"], m["tool"], m["level"], m["line"], m["places"]) for m in data["matches"]] == [("secrets-inherit", "Semgrep, zizmor", "High", 5, 1), ("secrets-inherit", "zizmor", "Medium", 6, 1), ("unpinned-uses", "zizmor", "Medium", 4, 1), ("generic-api-key", "DeepSecrets", "", 2, 1)]
    assert [report.render(data).count(f"ci.yml:{line}") for line in (4, 5, 6)] == [1, 1, 1]
