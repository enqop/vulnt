"""One scan: update the copies, run every tool, and save the results only when all of it worked."""
import collections, datetime, fnmatch, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.parse
from concurrent.futures import ThreadPoolExecutor
from . import code, compare, cves, deep, keys, repos as github, setup, updates
from .report import few

NAMES = ("summary", "repos", "matches", "places", "cves", "pulls", "history", "types", "changes")

def hide(value, secrets):
    """The same data with every known key taken out, wherever it appears."""
    if not secrets:
        return value
    any_ = re.compile("|".join(map(re.escape, sorted(secrets, key=len, reverse=True))))
    def clean(v):
        if isinstance(v, str):
            return any_.sub(keys.DOTS, v)
        if isinstance(v, dict):
            return {k: keys.whole(clean(x)) if k == "code" and isinstance(x, str) and any_.search(x) else clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v
    return clean(value)

def load(folder):
    try:
        return {n: json.load(open(f"{folder}/{n}.json")) for n in NAMES}
    except FileNotFoundError:
        return None

def save(data, secrets, folder):
    """Swaps in the new results in one step. Stops if a key is still in them."""
    text = {n: json.dumps(data[n], ensure_ascii=False, indent=1) for n in NAMES}
    if any(s in t or json.dumps(s, ensure_ascii=False)[1:-1] in t for s in secrets for t in text.values()):
        sys.exit("A key was still in the results, so they were not saved")
    new = tempfile.mkdtemp(prefix=".results-", dir=os.path.dirname(folder))
    for n in NAMES:
        with open(f"{new}/{n}.json", "w") as f:
            f.write(text[n] + "\n")
    shutil.rmtree(folder, ignore_errors=True)
    os.rename(new, folder)

def folder_for(root, target):
    """Where a scan's copies, results and reports go. Each organization, single repo and local folder has its own."""
    if target.startswith("/"):
        return f"{root}/local/{os.path.basename(target)}-{hashlib.sha1(target.encode()).hexdigest()[:8]}"
    return f"{root}/{'repos' if '/' in target else 'orgs'}/{target.lower()}" if target else root

class Accepted:
    """The findings that you accepted in vulnt.toml, each with a reason and, if you like, a last day."""

    def __init__(self, rules, today):
        for r in rules:
            if not r.get("id") or not r.get("reason"):
                sys.exit("Each [[accept]] in your settings needs an id (a CVE, or the name of a rule) and a reason")
        self.over = [r for r in rules if str(r.get("until", "9999")) < today.isoformat()]
        self.rules, self.used = [r for r in rules if r not in self.over], {}

    def has(self, repo, ids, files):
        for r in self.rules:
            if r["id"] in ids and fnmatch.fnmatch(repo, r.get("repo", "*")) and all(fnmatch.fnmatch(f, r.get("file", "*")) for f in files):
                self.used[id(r)] = self.used.get(id(r), 0) + 1
                return True
        return False

    def rows(self):
        return [{"id": r["id"], "repo": r.get("repo", ""), "file": r.get("file", ""), "reason": r["reason"], "until": str(r.get("until", "")), "found": self.used.get(id(r), 0)} for r in self.rules]

def scan(root, choices, say, target=""):
    """target: '' for all your repos, the name of an organization, 'owner/repo', or the full path of a folder on this computer"""
    began, warnings, one, here = time.time(), [], "/" in target, target.startswith("/")
    base, shared = folder_for(root, target), f"{root}/work"  # every scan shares the downloaded rules and vulnerability lists
    work, home, tmp, results = f"{base}/work", f"{base}/work/repos", f"{base}/work/tmp", f"{base}/results"
    before, today = load(results), datetime.date.today()
    accepted, incomplete = Accepted(choices.get("accept", []), today), {}
    warnings += [f"You accepted {r['id']} until {r['until']}, so it is listed again" for r in accepted.over]
    def failed(r, why):
        incomplete.setdefault(r, []).append(why)

    if not here:
        say(f"Finding {target} on GitHub" if one else f"Listing {target or 'your'} repos on GitHub")
    skip = choices["repos"]["skip"]
    owner, repos = github.local(target) if here else github.discover_one(target) if one else github.discover_org(target, skip) if target else github.discover(skip)
    if not repos:
        sys.exit(f"GitHub shows no repos {f'in {target} that you can read' if target else 'for this sign-in'}")
    if before and before["summary"].get("owner", owner) != owner:
        before = None  # another account's results are no use to compare with
    os.makedirs(tmp, exist_ok=True)
    say(f"Updating the copy of {target}" if one else f"Updating copies of {len(repos)} repos")
    folder = lambda r: f"{home}/{r}"
    unread = github.sync(repos, home)
    if len(unread) == len(repos):
        sys.exit("No repo could be read, so the last results were kept:\n" + "\n".join(f"  {r}: {why}" for r, why in list(unread.items())[:20]))
    for r, why in unread.items():
        os.makedirs(folder(r), exist_ok=True)
        if not os.path.isdir(f"{folder(r)}/.git"):
            github.git(folder(r), "init", "-q")
        failed(r, f"could not be downloaded ({why})" + (", so its last copy was scanned" if github.git(folder(r), "rev-list", "-1", "--all").strip() else ", and there is no earlier copy, so nothing in it was scanned"))
    if here:
        if github.git(target, "status", "--porcelain").strip():
            warnings.append("Changes that aren't committed yet were not scanned")
        if github.git(target, "rev-parse", "--is-shallow-repository").strip() == "true":
            warnings.append("This is a shallow clone, so keys in older commits can't be found. Run: git fetch --unshallow")
    deep.install(say)
    say("Downloading the newest rules")
    semgrep_rules, gitleaks_rules, python_rules = github.fetch_rules(shared, warnings.append)
    exploited = github.fetch_exploited(shared, warnings.append)
    def each(work, some):
        """{repo: result}, for many repos at once"""
        with ThreadPoolExecutor(8) as pool:
            return dict(zip(some, pool.map(work, some)))
    files = each(lambda r: github.files_in(folder(r)), repos)
    ready = [r for r in repos if files[r]]
    last = each(lambda r: github.last_work(folder(r)), repos)
    active = {r: one or bool(last[r]) and (today - datetime.date.fromisoformat(last[r])).days <= choices["repos"]["active_days"] for r in repos}  # a repo that you ask for gets the full report
    matches, places, secrets, says = [], [], set(), keys.rule_texts(gitleaks_rules)
    near = collections.defaultdict(set)  # {(repo, file): the passwords that DeepSecrets found there}, also short ones and ordinary words

    def add(r, kind, tool, rule, found, **more):
        parts = rule.split(" / ")
        about, rule = {"says": "", "more": "", **says.get(parts[0], {})}, " / ".join(dict.fromkeys(map(code.short, parts)))
        found = [p for p in found if not accepted.has(r, {rule, *map(code.short, parts)}, [p["file"]])]
        if not found:
            return
        if kind == "Code":
            about["level"] = max((says.get(p, {}).get("level", "Low") for p in parts), key=code.ORDER.index)
        for p in found:
            p["code"] = keys.without(p["code"], near[r, p["file"]])
            p["link"] = f"{repos[r]['url']}/blob/{'HEAD' if p['latest'] else p['commit']}/{urllib.parse.quote(p['file'])}#L{p['line']}" if repos[r]["url"] else ""
        first = next((p for p in found if not p.get("test")), found[0])
        # a key's id also depends on its commit and line, because one file can hold several keys, and a finding's on its level
        id_ = hashlib.sha1("|".join((r, kind, rule, found[0]["file"], *([found[0]["commit"], str(found[0]["line"])] if kind == "Key" else [about["level"]] if kind == "Code" else []))).encode()).hexdigest()[:10]
        matches.append({"id": id_, "repo": r, "visibility": repos[r]["visibility"], "active": active[r], "kind": kind, "tool": tool, "rule": rule, "level": "", **about, **first, "commit": first["commit"][:7],
                        "latest": any(p["latest"] for p in found), "branches": sorted({b for p in found for b in p.get("branches", [])}), "places": len(found), "files": len({p["file"] for p in found}), "test": all(p.get("test") for p in found), **more})
        places.extend({"match_id": id_, **{k: p[k] for k in ("file", "line", "latest", "code", "commit", "date", "link")}, "commit": p["commit"][:7], "branches": p.get("branches", [])} for p in found)

    trial = f"{work}/trial"  # package files only: as they are, after each update, and on each day they changed
    shutil.rmtree(trial, ignore_errors=True)
    os.makedirs(trial)
    shelf, versions = cves.Shelf(trial), {}
    def keep(row, tree):
        versions[(row["repo"], row["number"])] = shelf.add(folder(row["repo"]), tree)
    if here:
        pulls, texts, state, whole = [], {}, dict.fromkeys(repos, ("Not read", "")), True
    else:
        say("Trying out the open updates")
        pulls, texts, state, whole = updates.read(owner, repos, files, home, keep, warnings.append, f"repo:{owner}/{next(iter(repos))}" if one else f"user:{owner}")
    days = each(lambda r: cves.days_changed(folder(r), today), [r for r in ready if active[r]])
    def keep_all(r):
        for version, tree in {**days.get(r, {}), "now": "HEAD"}.items():
            versions[(r, version)] = shelf.add(folder(r), tree)
    each(keep_all, ready)

    say("Running Gitleaks, DeepSecrets, Semgrep, zizmor and OSV-Scanner")
    for old in set(os.listdir(f"{work}/deepsecrets") if os.path.isdir(f"{work}/deepsecrets") else ()) - {f"{r}.json" for r in ready}:
        os.remove(f"{work}/deepsecrets/{old}")
    key_rules = keys.wider(gitleaks_rules, f"{tmp}/gitleaks.toml", choices["keys"])
    def find_keys(r):
        more = []
        try:
            more = deep.matches(folder(r), files[r], f"{work}/deepsecrets/{r}.json")
        except (subprocess.SubprocessError, OSError, ValueError, LookupError) as e:
            why = keys.shown((str(e).strip() or type(e).__name__).splitlines()[-1])
            failed(r, "DeepSecrets " + ("took too long" if isinstance(e, subprocess.TimeoutExpired) else f"failed ({why})") + ", so some leaked passwords may be missing")
        for x in more:
            near[r, x["File"]] |= {p for p in x["Secret"].split("\n") if len(p.strip()) >= 4}
        try:
            return keys.key_matches(folder(r), key_rules, choices["keys"], more)
        except (subprocess.SubprocessError, OSError, ValueError) as e:
            failed(r, "Gitleaks " + ("took too long" if isinstance(e, subprocess.TimeoutExpired) else "failed") + ", so leaked keys are unknown")
            return [], set()
    with ThreadPoolExecutor(4) as pool:
        rules = code.choose_rules((semgrep_rules, python_rules), f"{tmp}/rules.yml", choices["code"])
        for r in ready:
            code.own_ignores(home, r, files[r], choices["code"].get("skip_folders", []))
        semgrep = pool.submit(code.semgrep_matches, home, ready, f"{tmp}/rules.yml", {x["id"] for x in rules}, tmp, choices["code"], warnings.append, lambda r, why: failed(r, f"Semgrep failed, so risky code is unknown: {why.splitlines()[-1] if why else ''}"))
        zizmor = pool.submit(code.workflow_matches, home, {r: files[r] for r in ready}, choices["code"], warnings.append, lambda r, why: failed(r, f"zizmor failed, so its workflows weren't checked: {why.splitlines()[-1] if why else ''}"))
        osv = pool.submit(cves.osv_scanner, work, "trial", warnings.append, f"{shared}/osv")
        for r, (rows, found) in zip(ready, pool.map(find_keys, ready)):
            secrets |= found
            for t in rows:
                if t["tool"] == "DeepSecrets":
                    says.setdefault(t["rule"], {"says": f"{t['says']}.", "more": ""})
                add(r, t["kind"], t["tool"], t["rule"], t["places"], random=t["random"], expires=t["expires"], test=t["test"])
        flagged, zizmor_says = zizmor.result()
        spots, scanned = semgrep.result()
        says |= zizmor_says | code.rule_texts(rules)
        risky = [(r, rule, tool, at) for (r, rule), (tool, at) in code.merge(spots, flagged, says).items()]
        for (r, rule, tool, _), found in zip(risky, pool.map(lambda x: code.places(home, x[0], x[3]), risky)):
            add(r, "Code", tool, rule, found, random=None, expires="")
        listed, broken, no_list = osv.result()
    read = cves.by_file(listed, trial, exploited)
    shutil.rmtree(trial)
    if no_list:
        warnings.append(f"OSV.dev's vulnerability list for {', '.join(no_list)} could not be loaded, so packages of that kind were not checked")

    packages, found = {}, {}
    for (r, version), at in versions.items():
        some, holes = cves.gather(at, read)
        found[(r, version)] = {k: h for k, h in holes.items() if not accepted.has(r, h["ids"], h["files"])} if accepted.rules else holes
        if version == "now":
            packages[r] = some
            for f, place in at.items():
                if (why := next((w for b, w in broken.items() if b.endswith(f"/trial/{place}")), None)):
                    failed(r, f"OSV-Scanner could not read {f}, so its packages weren't checked ({why})")
    now = {r: list(found.get((r, "now"), {}).values()) for r in repos}
    for r, unclear in each(lambda r: cves.explain(now[r], folder(r)), repos).items():
        marked = [f for f in unclear if os.path.basename(f) in ("package-lock.json", "npm-shrinkwrap.json")]  # npm's lock files say themselves which packages are only for development
        for some, more in ((marked, ""), ([f for f in unclear if f not in marked], ", so some that you only use in development may be listed as shipped")):
            if some and active[r]:
                warnings.append(f"{r}: what brings in the packages of {few(some)} could not be read{more}")
    updates.compare(pulls, texts, found, now)
    if accepted.rules:  # an update's text can name one again
        now = {r: [h for h in now[r] if h["files"] or not accepted.has(r, h["ids"], [])] for r in now}
    holes = [{"repo": r, "visibility": repos[r]["visibility"], "active": active[r], **h} for r in repos for h in now[r]]
    holes.sort(key=lambda h: (not h["active"], not h["cve"].startswith("MAL-"), not h["exploited"], h["development"], -(h["score"] or 0), h["repo"].lower(), h["package"], h["cve"]))
    matches.sort(key=lambda m: (["Key", "Code", "Unlikely key"].index(m["kind"]), m["test"], -code.ORDER.index(m["level"]) if m["level"] else 0, m["visibility"] != "Public", -m["places"], m["repo"], m["rule"], m["file"]))

    rows, commits, counts = [], each(lambda r: int(github.git(folder(r), "rev-list", "--all", "--count") or 0), repos), collections.Counter()
    for x in matches:
        counts[x["repo"], x["kind"]] += x["places"]
    for r, m in repos.items():
        count = lambda kind: counts[r, kind]
        rows.append({**{k: v for k, v in m.items() if k != "from"}, "active": active[r], "last": last[r], "commits": commits[r], "files": len(files[r]), "packages": len(packages.get(r, ())),
                     "keys": count("Key"), "code": count("Code"), "unlikely": count("Unlikely key"), "cves": len(now[r]),
                     **{f"cves_{l.lower()}": sum(h["severity"] == l for h in now[r]) for l in cves.LEVELS},
                     "renovate": state[r][0], "renovate_link": state[r][1], **setup.read(home, r, files[r], state[r][0], packages.get(r)), "loose": sorted({n for place in versions.get((r, "now"), {}).values() for n in shelf.loose.get(place, [])}),
                     "pulls": sum(p["repo"] == r and p["status"] in ("Open", "Setup") for p in pulls)})
    if one and rows[0]["setup_alerts"] == "no" and setup.shares_config(folder(rows[0]["repo"]), files[rows[0]["repo"]]):
        rows[0]["setup_alerts"] = "unknown"  # the shared config is in a repo that this scan doesn't read
    rows.sort(key=lambda r: (-r["keys"], not r["active"], -r["code"], r["repo"].lower()))
    total = lambda k: sum(r[k] for r in rows)
    warnings += [f"{r}: {why}" for r, whys in sorted(incomplete.items()) for why in whys]
    summary = {"owner": owner, "target": f"./{owner}" if here else f"{owner}/{next(iter(repos))}" if one else target and owner, "date": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "seconds": 0, "repos": len(rows), "active": total("active"), "files": total("files"), "commits": total("commits"), "packages": total("packages"),
               "keys": total("keys"), "code": total("code"), **{f"code_{l.lower()}": sum(m["places"] for m in matches if m["kind"] == "Code" and m["level"] == l) for l in code.ORDER}, "code_not_read": code.not_read({r: files[r] for r in ready}, scanned, rules), "unlikely": total("unlikely"),
               "cves": len(holes), "cves_active": sum(h["active"] for h in holes), "exploited": sum(h["active"] and h["exploited"] for h in holes), **{f"active_{l.lower()}": sum(h["active"] and h["severity"] == l for h in holes) for l in cves.LEVELS},
               "ready": sum(p["state"] == "Ready to merge" for p in pulls), "pulls": sum(p["status"] == "Open" for p in pulls), "setups": sum(p["status"] == "Setup" for p in pulls),
               "renovate_on": sum(r["renovate"] == "On" for r in rows), "semgrep_rules": len(rules), "rules_from": {n: github.git(f, "log", "-1", "--format=%h, %cs").strip() for n, f in (("semgrep-rules", semgrep_rules), ("eyalsec-rules", python_rules), ("gitleaks", os.path.dirname(os.path.dirname(gitleaks_rules))))},
               "cve_score": choices["summary"]["cve_score"], "active_days": choices["repos"]["active_days"], "accepted": accepted.rows(), "incomplete": incomplete, "updates_complete": whole, "warnings": warnings}
    data = {"summary": summary, "repos": rows, "matches": matches, "places": places, "cves": holes, "pulls": pulls, "history": cves.history(days, found, now, today.isoformat()), "types": code.languages({r: files[r] for r in ready}, rules)}
    data["changes"] = compare.changes(before, data)
    summary["compared_with"] = before["summary"]["date"] if before else ""
    summary["seconds"] = round(time.time() - began)
    data = hide(data, secrets)
    save(data, secrets, results)
    return data
