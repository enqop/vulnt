"""Finds risky code with Semgrep's public security rules and EyalSec's for Python, and risky GitHub Actions workflows with zizmor, in the latest version of each repo.
The rules run in Opengrep, the open fork of Semgrep, because it follows data from one function into another in the same file."""
import collections, fnmatch, glob, hashlib, json, os, platform, re, subprocess, sys
from collections import defaultdict
import yaml
from .keys import in_tests, shown
from .repos import PLAIN, blame, git

LANGUAGES = {"py": "python", "js": "javascript", "jsx": "javascript", "mjs": "javascript", "cjs": "javascript", "ts": "typescript", "tsx": "typescript", "java": "java", "kt": "kotlin", "php": "php",
             "go": "go", "rb": "ruby", "cs": "csharp", "c": "c", "cpp": "cpp", "rs": "rust", "swift": "swift", "sh": "bash", "scala": "scala", "dart": "dart", "liquid": "liquid", "gd": "gdscript"}
SAME = {"ts": "typescript", "js": "javascript", "kt": "kotlin", "C#": "csharp", "py": "python"}

BARE = re.compile(r"[$\w:]+(\.[$\w?!]+)+")  # a pattern that names a method and no arguments, such as Digest::SHA1.$FUNC

def with_arguments(x):
    """In Ruby, Semgrep matches such a pattern with a call that has arguments too, and the rules are written for that. Opengrep only does without them, so it gets both forms."""
    if isinstance(x, list):
        return [with_arguments(v) for v in x]
    if not isinstance(x, dict):
        return x
    x = {k: with_arguments(v) for k, v in x.items()}
    if BARE.fullmatch(str(x.get("pattern", "")).strip()):
        x["pattern-either"] = [{"pattern": x["pattern"]}, {"pattern": f"{x.pop('pattern').strip()}(...)"}]
    return x

def choose_rules(folders, out, choices):
    """folders: where the rules are. Writes the chosen security rules to one file and returns them. Different rules can share a name, so each one gets its path in front."""
    keep, seen, confidence = [], set(), {c.upper() for c in choices["confidence"]}
    for folder, f in ((folder, f) for folder in folders for f in sorted(glob.glob(f"{folder}/*/**/*.y*ml", recursive=True))):
        path = os.path.relpath(f, os.path.dirname(folder) if folder != folders[0] else folder)  # the second folder's name goes in front, so its names never clash
        if ".test." in f or ".fixed." in f or path.startswith("generic/secrets/"):  # Gitleaks looks for those
            continue
        try:
            rules = (yaml.load(open(f), Loader=LOADER) or {}).get("rules", [])
        except (yaml.YAMLError, AttributeError):
            continue
        for r in rules:
            m = r.get("metadata") or {}
            name = f"{os.path.splitext(path)[0].replace('/', '.')}.{r['id']}"
            if (m.get("category") == "security" and str(m.get("confidence", "")).upper() in confidence and name not in seen
                    and (choices["audit_rules"] or "audit" not in (m.get("subcategory") or []))):
                seen.add(name)
                if "ruby" in r["languages"]:
                    r = with_arguments(r)
                if "python" not in r["languages"]:  # on the OWASP Benchmark for Python that found 7 more holes and flagged 9 more safe cases, so Python rules stay within one function
                    r = {**r, "options": {**(r.get("options") or {}), "taint_intrafile": True}}
                keep.append({**r, "id": name})
    with open(out, "w") as f:
        yaml.dump({"rules": keep}, f, Dumper=DUMPER, allow_unicode=True, sort_keys=False, width=10**6)
    return keep

LOADER, DUMPER = getattr(yaml, "CSafeLoader", yaml.SafeLoader), getattr(yaml, "CSafeDumper", yaml.SafeDumper)
short = lambda rule: rule.rsplit(".", 1)[-1]  # the name that Semgrep's makers gave a rule, without its path
BIG = 1_000_000  # larger files are data or bundles

VERSION = "2.2.0"  # of Opengrep. The sums are the SHA-256 of its release files, so change them together
BUILDS = {("Darwin", "arm64"): ("osx_arm64", "d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618"),
          ("Darwin", "x86_64"): ("osx_x86", "764387bef0eab6ce0ce211c4e7c515530a772c1bd08c28e6863963bbe77035fc"),
          ("Linux", "x86_64"): ("linux_x86", "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"),
          ("Linux", "aarch64"): ("linux_aarch64", "135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca")}
ENGINE = f"{os.path.dirname(os.path.dirname(os.path.abspath(__file__)))}/.venv/bin/opengrep-{VERSION}"

def install(say, path=ENGINE):
    """Downloads the Opengrep that Vulnt was tested with, once. A file that isn't exactly that one is never kept and never run."""
    if os.path.exists(path):
        return
    build = BUILDS.get((platform.system(), platform.machine()))
    if not build:
        sys.exit(f"Opengrep has no build for {platform.system()} on {platform.machine()}, so nothing was scanned")
    say("Downloading Opengrep (only needed once)")
    new = f"{path}.{os.getpid()}"  # its own name, so two first runs at once can't spoil each other's file
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:  # curl, because it trusts the same certificates as the rest of this computer
        p = subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", new, f"https://github.com/opengrep/opengrep/releases/download/v{VERSION}/opengrep_{build[0]}"], capture_output=True, text=True, timeout=1800)
        if p.returncode:
            raise OSError(p.stderr.strip()[-300:])
        with open(new, "rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != build[1]:
                raise OSError("it isn't the file that Vulnt was tested with")
        os.chmod(new, 0o755)
        os.replace(new, path)
    except (subprocess.TimeoutExpired, OSError) as e:
        sys.exit(f"Opengrep could not be downloaded, so nothing was scanned: {e}")
    finally:
        if os.path.exists(new):  # half a file, or another one
            os.remove(new)

def own_ignores(home, repo, files, skip):
    """Opengrep skips what a repo's .semgrepignore says. The copy gets ours in its place, so that a repo can't hide its own code."""
    for f in files:
        if os.path.basename(f) == ".semgrepignore" and os.path.isfile(f"{home}/{repo}/{f}"):
            os.remove(f"{home}/{repo}/{f}")
    with open(f"{home}/{repo}/.semgrepignore", "w") as out:
        out.write("".join(f"{s}\n" for s in [".git/", *skip]))

def semgrep(home, repos, rules, tmp):
    """Opengrep's report, in Semgrep's format, for these repos; None when it failed, and why. A copy holds only what is in Git, so .gitignore has nothing to add."""
    out = f"{tmp}/semgrep.json"
    try:
        p = subprocess.run([ENGINE, "scan", "--disable-nosem", "--no-git-ignore", "--json", "--quiet", "--timeout", "20", "--timeout-threshold", "0", "--max-target-bytes", str(BIG),
                            "--config", rules, "--output", out, "--", *repos], cwd=home, env=PLAIN, capture_output=True, text=True, timeout=3600)
        if p.returncode:
            return None, (p.stderr or p.stdout).strip()[-1500:]
        with open(out) as f:
            return json.load(f), ""
    except (subprocess.TimeoutExpired, OSError, ValueError) as e:
        return None, str(e)[:300]
    finally:
        if os.path.exists(out):
            os.remove(out)

def in_groups(run, repos, failed, size=200):
    """Runs a scanner on groups of repos. When a group fails, each of its repos gets its own try, so one bad repo can't spoil the rest."""
    worked, misses = False, 0
    def one(r, why):
        nonlocal misses
        misses += 1
        if misses >= 5 and not worked:  # the scanner itself is broken, so another thousand tries won't help
            raise SystemExit("A scanner failed on every repo, so the last results were kept:\n" + why)
        failed(r, why)
    for n in range(0, len(repos), size):
        group = repos[n:n + size]
        report, why = run(group)
        if report is not None:
            worked = True
            yield report
        elif len(group) == 1:
            one(group[0], why)
        else:
            for r in group:
                report, why = run([r])
                if report is not None:
                    worked = True
                    yield report
                else:
                    one(r, why)

def by_repo(report, group):
    """{repo: what Opengrep found and read in it}, with only the names of rules, files and lines."""
    split = lambda path: path.removeprefix("./").partition("/")[::2]
    found = {r: {"results": [], "unread": [], "scanned": [], "slow": False} for r in group}
    for x in report["results"]:
        r, f = split(x["path"])
        found[r]["results"].append([x["check_id"], f, x["start"]["line"], x["end"]["line"]])
    for e in report["errors"]:
        r, f = split(e.get("path") or "")
        if r in found and e.get("level") != "info":
            found[r]["unread"].append(f)
            found[r]["slow"] |= "timeout" in str(e.get("type")).lower()
    for p in report.get("paths", {}).get("scanned", []):
        r, f = split(p)
        if r in found:
            found[r]["scanned"].append(f)
    return found

def semgrep_matches(home, ready, rules, names, tmp, choices, warn, failed):
    """({(repo, rule): {(file, line)}}, {the files it read}) from Opengrep. names: the rules' full names.
    What it said about a repo is kept, and used again as long as the repo, the rules and Opengrep are the same."""
    spots, unread, scanned = defaultdict(set), set(), set()
    def full(check):  # Opengrep puts the folder of the rules file in front
        parts = check.split(".")
        return next((n for i in range(len(parts)) if (n := ".".join(parts[i:])) in names), check)
    kept = f"{os.path.dirname(home)}/semgrep"
    os.makedirs(kept, exist_ok=True)
    for old in {f.removesuffix(".json") for f in os.listdir(kept)} - set(ready):
        os.remove(f"{kept}/{old}.json")
    with open(rules, "rb") as f:
        setting = hashlib.sha1(f.read() + repr((VERSION, choices.get("skip_folders"), BIG, 2)).encode()).hexdigest()
    state = {r: f"{setting} {git(f'{home}/{r}', 'rev-parse', 'HEAD').strip()}" for r in ready}
    found = {}
    for r in ready:
        try:
            with open(f"{kept}/{r}.json") as f:
                before = json.load(f)
            if before["state"] == state[r]:
                found[r] = before
        except (OSError, ValueError, KeyError):
            pass
    def run(group):
        report, why = semgrep(home, group, rules, tmp)
        return (None, why) if report is None else (by_repo(report, group), "")
    for part in in_groups(run, [r for r in ready if r not in found], failed):
        for r, about in part.items():
            found[r] = about
            if about["slow"]:  # a busy computer can cause that, so the next scan tries again
                continue
            with open(f"{kept}/{r}.json", "w") as f:
                json.dump({"state": state[r], **about}, f)
    for r, about in found.items():
        unread |= {f"{r}/{f}" for f in about["unread"]}
        scanned |= {f"{r}/{f}" for f in about["scanned"]}
        for check, f, n, end in about["results"]:
            rule = full(check)
            lines = open(f"{home}/{r}/{f}", errors="replace").read().splitlines()
            here = lines[n - 1] if n <= len(lines) else ""
            if any(fnmatch.fnmatch(f, s) for s in choices["skip_files"]) or any(s["rule"] == short(rule) and re.search(s["line"], here) for s in choices.get("skip_lines", [])):
                continue
            if re.fullmatch(r"[\s-]*run:\s*[|>][+-]?\s*", here):  # a workflow script block: point at the line inside it that takes the input
                n = next((i for i in range(n, min(end, len(lines)) + 1) if "${{" in lines[i - 1]), n)
            spots[(r, rule)].add((f, n))
    if unread:
        warn(f"Opengrep could not fully read {len(unread)} file{'s' * (len(unread) != 1)}, for example {min(unread)}")
    return spots, scanned

def zizmor(home, repos):
    try:
        p = subprocess.run(["zizmor", "--offline", "--no-config", "--no-ignores", "--collect=all", "--no-exit-codes", "--quiet", "--format=json-v1", *(f"./{r}" for r in repos)], cwd=home, capture_output=True, text=True, timeout=1800)
        return ([], "") if p.returncode == 3 else (None, p.stderr.strip()[-1500:]) if p.returncode else (json.loads(p.stdout), "")  # 3: no workflows at all
    except (subprocess.TimeoutExpired, ValueError) as e:
        return None, str(e)[:300]

WORKFLOW = re.compile(r"\.github/(workflows/[^/]+|dependabot)\.ya?ml|(.*/)?action\.ya?ml")

def workflow_matches(home, files, choices, warn, failed):
    """({(repo, rule): {(file, line)}}, {rule: what it looks for}) from zizmor, which reads GitHub Actions workflows. files: {repo: [its files]}"""
    spots, says, confidence = defaultdict(set), {}, {c.upper() for c in choices["confidence"]}
    unread = []
    for r, names in files.items():
        for f in filter(WORKFLOW.fullmatch, names):
            try:
                yaml.load(open(f"{home}/{r}/{f}", errors="replace"), Loader=LOADER)
            except yaml.YAMLError:
                unread.append(f"{r}/{f}")
    if unread:
        warn(f"{len(unread)} workflow file{'s are' if len(unread) != 1 else ' is'} not valid YAML and could not be checked, for example {min(unread)}")
    for report in in_groups(lambda group: zizmor(home, group), [r for r in files if any(map(WORKFLOW.fullmatch, files[r]))], failed):
        for x in report:
            place = next(l for l in x["locations"] if l["symbolic"]["kind"] == "Primary")
            path = place["symbolic"]["key"].get("Local", {}).get("verbatim_path")
            if path and x["determinations"]["confidence"].upper() in confidence:  # also when a comment in the file asks to ignore it
                r, f = os.path.normpath(path).split("/", 1)
                spots[(r, x["ident"])].add((f, place["concrete"]["location"]["start_point"]["row"] + 1))
                level = LEVELS.get(x["determinations"]["severity"].upper(), "Low")
                says[x["ident"]] = {"says": x["desc"], "more": x["url"], "level": max(level, says.get(x["ident"], {}).get("level", "Low"), key=ORDER.index)}
    return spots, says

LEVELS = {"ERROR": "High", "CRITICAL": "High", "HIGH": "High", "WARNING": "Medium", "MEDIUM": "Medium"}  # the makers' own words for how serious a finding is
ORDER = ("Low", "Medium", "High")

def rule_texts(rules):
    """What each Semgrep rule looks for and how serious it is, in its makers' words."""
    return {r["id"]: {"says": " ".join(r.get("message", "").split()), "more": next((u for u in (r.get("metadata") or {}).get("references") or [] if str(u).startswith("https://")), ""), "level": LEVELS.get(str(r.get("severity")).upper(), "Low")} for r in rules}

def merge(semgrep, zizmor):
    """{(repo, rule): (tool, places)}. When both tools flag exactly the same lines, that is one finding with both names."""
    found = {k: ("Opengrep", at) for k, at in semgrep.items()}
    for (r, rule), at in zizmor.items():
        same = next((k for k, (tool, there) in found.items() if k[0] == r and tool == "Opengrep" and there == at), None)
        if same:
            del found[same]
            found[(r, f"{same[1]} / {rule}")] = ("Opengrep, zizmor", at)
        else:
            found[(r, rule)] = ("zizmor", at)
    return found

def not_read(files, scanned, rules):
    """How many code files Opengrep left out, because they are tests, copied-in libraries, minified or very large."""
    can = {SAME.get(l, l) for r in rules for l in r["languages"]}
    return sum(LANGUAGES.get(f.rsplit(".", 1)[-1].lower()) in can and f"{r}/{f}" not in scanned for r, names in files.items() for f in names if "." in os.path.basename(f))

def places(home, r, spots):
    """The line, commit and date for each (file, line)."""
    rows = []
    for f, n in sorted(spots):
        commit, date = blame(f"{home}/{r}", f).get(n, ("", ""))
        text = open(f"{home}/{r}/{f}", errors="replace").read().splitlines()[n - 1:n + 1]
        line = text[0] if text and len(text[0].strip()) >= 8 else " ".join(t.strip() for t in text)  # a bare "echo" says nothing without the line after it
        rows.append({"file": f, "line": n, "latest": True, "code": shown(line), "test": in_tests(f), "commit": commit, "date": date})
    return rows

def languages(files, rules):
    """One row per language: its files, the repos that use it, and how many rules read it."""
    reads = collections.Counter(lang for rule in rules for lang in {SAME.get(l, l) for l in rule["languages"]})
    types = defaultdict(lambda: {"files": 0, "repos": set()})
    for r, names in files.items():
        for f in names:
            lang = LANGUAGES.get(f.rsplit(".", 1)[-1].lower()) if "." in os.path.basename(f) else None
            if lang and "node_modules/" not in f:
                types[lang]["files"] += 1
                types[lang]["repos"].add(r)
    return sorted(({"type": t, "files": x["files"], "repos": len(x["repos"]), "rules": reads[t]} for t, x in types.items()), key=lambda x: (x["rules"], -x["files"]))
