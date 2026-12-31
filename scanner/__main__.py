"""./vulnt                        scans all your GitHub repos, prints every report and saves it in reports/
./vulnt <owner>/<repo>         scans one repo only, and saves its reports in repos/<owner>/<repo>/
./vulnt --org <name>           scans an organization's repos that you can read, and saves its reports in orgs/<name>/
./vulnt ./<folder>             scans the latest commit of a repo on this computer, without asking GitHub. Saves in local/
./vulnt report                 prints the last report again, without scanning. Add <owner>/<repo>, --org <name> or ./<folder> for theirs

  --fail-on <what>             ends with code 3 when the scan finds this in an active repo: keys, exploited, critical, high, medium or low.
                               Separate several with commas. A level is for vulnerabilities and risky code, and includes everything above it
  --help                       shows this

Ends with 0 when everything was checked, 1 when the scan failed or a repo could not be checked in full, 2 when the command is wrong."""
import argparse, fcntl, os, re, shutil, subprocess, sys, tomllib
from datetime import datetime
from . import code, report, scan
from .cves import LEVELS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = {"git": "git", "gh": "gh", "gitleaks": "gitleaks", "osv-scanner": "osv-scanner", "zizmor": ""}

NAME = r"[A-Za-z0-9][A-Za-z0-9_-]*"  # these names become folders, so nothing else is let through
FAIL = ("keys", "exploited", "critical", "high", "medium", "low")

def wrong(text=__doc__):
    print(text, file=sys.stderr)
    sys.exit(2)

def read(args):
    """(whether to only print the last report, what to scan, what to fail on). What to scan: '' for all your repos, 'name' for an organization, 'owner/repo', or a folder's full path"""
    p = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    p.error = lambda _: wrong()
    p.add_argument("words", nargs="*")
    p.add_argument("--org")
    p.add_argument("--fail-on", default="")
    p.add_argument("-h", "--help", action="store_true")
    a = p.parse_args(args)
    if a.help:
        print(__doc__)
        sys.exit(0)
    fail = [f.strip().lower() for f in a.fail_on.split(",") if f.strip()]
    if bad := [f for f in fail if f not in FAIL]:
        wrong(f"--fail-on doesn't know {', '.join(bad)}. Use one or more of: {', '.join(FAIL)}")
    again = a.words[:1] == ["report"]
    words = a.words[again:]
    if len(words) > 1 or (words and a.org is not None):
        p.error("")
    if a.org and "/" in a.org:  # --org owner/repo means that one repo
        words, a.org = [a.org], None
    if a.org is not None:
        if not re.fullmatch(NAME, a.org):
            wrong(f"{a.org!r} isn't the name of a GitHub organization. Use the name from its address, github.com/<name>.")
        return again, a.org, fail
    if words and re.match(r"\.{1,2}(/|$)|/|~", words[0]):
        path = os.path.realpath(os.path.join(os.environ.get("VULNT_FROM", os.getcwd()), os.path.expanduser(words[0])))
        if not os.path.isdir(path):
            wrong(f"There is no folder {path}")
        return again, scan.github.git(path, "rev-parse", "--show-toplevel").strip() or path, fail
    if words:
        repo = re.sub(r"^(https://github\.com/|git@github\.com:)|(\.git)?/?$", "", words[0])  # an address works too
        if not re.fullmatch(NAME + r"/(?!\.{1,2}$)[\w.-]+", repo, re.A):
            p.error("")
        return again, repo, fail
    return again, "", fail

def settings():
    """vulnt.toml, with your own vulnt.local.toml on top."""
    choices = {}
    for name in ("vulnt.toml", "vulnt.local.toml"):
        try:
            with open(f"{ROOT}/{name}", "rb") as f:
                for k, v in tomllib.load(f).items():
                    choices[k] = choices.get(k, {}) | v if isinstance(v, dict) else choices.get(k, []) + v if isinstance(v, list) else v
        except FileNotFoundError:
            pass
        except (tomllib.TOMLDecodeError, TypeError) as e:
            sys.exit(f"{name} has a mistake: {e}")
    return choices

def failing(data, fail):
    """What the scan found of the things that --fail-on names."""
    active = {r["repo"] for r in data["repos"] if r["active"]}
    levels = [f.capitalize() for f in fail if f.capitalize() in LEVELS]
    enough = LEVELS[:LEVELS.index(max(levels, key=LEVELS.index)) + 1] if levels else ()
    keys = "keys" in fail and sum(m["places"] for m in data["matches"] if m["kind"] == "Key" and m["repo"] in active)
    holes = sum(h["severity"] in enough or ("exploited" in fail and h["exploited"]) for h in data["cves"] if h["active"])
    code = sum(m["places"] for m in data["matches"] if m["kind"] == "Code" and m["level"] in enough and m["repo"] in active)
    return [report.n(c, word) for c, word in ((keys, "likely key"), (holes, "known vulnerability"), (code, "place")) if c]

def main(args):
    again, target, fail = read(args)
    base = scan.folder_for(ROOT, target)
    if again:
        data = scan.load(f"{base}/results")
        if not data:
            sys.exit(f"There are no results yet. Run ./vulnt{f' {target}' if '/' in target else target and f' --org {target}'} first.")
        print(report.render(data), end="")
        return 0
    missing = [t for t in TOOLS if not shutil.which(t) and not (t == "gh" and target.startswith("/"))]
    if missing:
        sys.exit(f"Missing: {', '.join(missing)}. On a Mac: brew install {' '.join(TOOLS[t] or t for t in missing)}")
    version = subprocess.run(["gitleaks", "version"], capture_output=True, text=True).stdout
    if (m := re.search(r"(\d+)\.(\d+)", version)) and (int(m[1]), int(m[2])) < (8, 25):  # older ones ignore parts of the newest rules
        sys.exit(f"Gitleaks {version.strip()} is too old for its newest rules. On a Mac: brew upgrade gitleaks")
    os.umask(0o077)  # the copies, results and reports hold private code: only you can open them
    os.makedirs(f"{ROOT}/work", exist_ok=True)
    lock = open(f"{ROOT}/work/lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("Another scan is still running")
    say = lambda step: print(f"{step}...", file=sys.stderr, flush=True)
    code.install(say)  # only here, so a scan itself never downloads a program
    data = scan.scan(ROOT, settings(), say, target)
    text = report.render(data)
    os.makedirs(f"{base}/reports", exist_ok=True)
    path = f"{base}/reports/{datetime.fromisoformat(data['summary']['date']):%Y-%m-%d_%H%M%S}.log"
    with open(path, "w") as f:
        f.write(text)
    print(text, end="", flush=True)
    print(f"\nSaved in {os.path.relpath(path, ROOT)}", file=sys.stderr)
    if found := failing(data, fail):
        print(f"Found {' and '.join(found)} that --fail-on {','.join(fail)} asks about", file=sys.stderr)
        return 3
    return 1 if data["summary"]["incomplete"] else 0

if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit("\nStopped. The last results were kept.")
