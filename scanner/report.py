"""Turns the results into the report log: plain text, the same in the terminal and in the file."""
import datetime, re, textwrap
from itertools import groupby
from .cves import LEVELS, malicious_or_bad, number as version_key
from .updates import STATES

clean = lambda s: re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", str(s))  # text from a repo can't control the terminal
n = lambda count, word: f"{count:,} {word if count == 1 else word[:-1] + 'ies' if re.search('[^aeiou]y$', word) else word + 'es' if word.endswith('ch') else word + 's'}"

def table(heads, rows):
    rows = [[clean(c) for c in r] for r in rows]
    wide = [max(len(r[i]) for r in [heads, *rows]) for i in range(len(heads))]
    number = [all(re.fullmatch(r"[\d,]*", r[i]) for r in rows) for i in range(len(heads))]
    line = lambda r: "  " + "  ".join(c.rjust(w) if num else c.ljust(w) for c, w, num in zip(r, wide, number)).rstrip()
    return [line(heads), "  " + "  ".join("-" * w for w in wide), *map(line, rows)]

def by_package(holes):
    """One row per package version in a repo, worst first."""
    groups = {}
    for h in holes:
        groups.setdefault((h["repo"], h["package"], h["version"]), []).append(h)
    return sorted(groups.values(), key=lambda g: (not any(h["cve"].startswith("MAL-") for h in g), not any(h.get("exploited") for h in g), all(h["development"] for h in g), -max(h["score"] or 0 for h in g), g[0]["repo"].lower(), g[0]["package"]))

def score(group):
    top = max((h["score"] for h in group if h["score"] is not None), default=None)
    return "malicious" if any(h["cve"].startswith("MAL-") for h in group) else "-" if top is None else str(top)

def fix(group):
    fixes = [h["fixed_in"] for h in group]
    return max(fixes, key=version_key) if all(fixes) else "partly, " + max(fixes, key=version_key) if any(fixes) else "no fix yet"

def fix_from(group):
    """The advisory that the version in fix comes from. Its text can say something else than its range, so the report names it."""
    return max(group, key=lambda h: (version_key(h["fixed_in"]), bool(h.get("fix_from")))).get("fix_from", "")  # of two with the same version, the one that names its advisory

few = lambda names: ", ".join(names[:12]) + (f" and {len(names) - 12} more" if len(names) > 12 else "")

def worst(group):
    top = min(group, key=lambda h: (not h["cve"].startswith("MAL-"), not h.get("exploited"), -(h["score"] or 0), h["cve"]))["cve"]
    return top if len(group) == 1 else f"{top} and {len(group) - 1} more"

def still(p):
    """Where a key is, when the main branch no longer has it."""
    some = p.get("branches") or []
    if p["latest"] or not some:
        return "" if p["latest"] else "only in the history"
    return "still in " + (f"{len(some)} branches, such as {some[0]} and {some[1]}" if len(some) > 3 else f"the branch{'es' * (len(some) > 1)} " + " and ".join(filter(None, [", ".join(some[:-1]), some[-1]])))

def number_of(link):
    return "#" + link.rsplit("/", 1)[1] if "/pull/" in link else ""

def mix(counts):
    """'2 high and 1 medium'"""
    parts = [f"{c:,} {l.lower()}" for l, c in zip(LEVELS, counts) if c]
    return " and ".join([", ".join(parts[:-1]), parts[-1]] if len(parts) > 1 else parts)

def checks_in_words(p):
    c = p["checks"]
    if c is None:
        return "checks could not be read"
    return ", ".join(f"{c[w]} {w}" for w in ("failed", "pending", "passed") if c[w]) or "no checks, so nothing has tested it"

ATTACKED = "attackers are using this"

def render(d):
    s, out = d["summary"], []
    here = "" if "/" in s.get("target", "") else "active repos"  # a scan of one repo doesn't need to say where
    when = lambda t: datetime.datetime.fromisoformat(t).strftime("%d %b %Y, %H:%M")
    say = lambda *lines: out.extend(map(clean, lines))
    def wrap(text, indent):
        out.extend(textwrap.wrap(clean(text), 110, initial_indent=indent, subsequent_indent=indent, break_long_words=False, break_on_hyphens=False))
    def section(title, note=""):
        out.extend(["", "", title.upper(), "=" * len(title)])
        if note:
            wrap(note, "")
            out.append("")
    places = {}
    for p in d["places"]:
        places.setdefault(p["match_id"], []).append(p)
    opened = [p for p in d["pulls"] if p["status"] == "Open"]
    by_id = {p["link"]: p for p in opened}

    say("VULNT REPORT" + (f": {s['target']}" if s.get("target") else ""), f"{when(s['date'])}   {n(s['repos'], 'repo')}   took {s['seconds'] // 60}m {s['seconds'] % 60}s")

    keys = [m for m in d["matches"] if m["kind"] == "Key"]
    active = [h for h in d["cves"] if h["active"]]
    bad = [g for g in by_package(active) if any(malicious_or_bad(h, s["cve_score"]) for h in g)]
    lost = [c for c in d["changes"] if c["what"] == "repo" and c["change"] == "Gone"]
    levels = mix([s[f"active_{l.lower()}"] for l in LEVELS])
    section("Summary")
    if s.get("incomplete"):
        say(f"  NOT COMPLETE: {n(len(s['incomplete']), 'repo')} could not be checked in full. See the end of this report.", "")
    tests = [m for m in keys if m.get("test")]
    say(f"  {n(s['keys'], 'likely key')}" + (f", {'all' if len(tests) == len(keys) else 'some'} in tests, examples or docs only" if tests else ""))
    for m in keys:
        if m in tests:
            continue
        say(f"    {m['repo']} ({m['visibility'].lower()}): {m['rule']} in {m['file']}, line {m['line']}" + ("" if m["latest"] else f", commit {m['commit']}, {still(m)}"))
    say(f"  {n(s['cves_active'], 'known vulnerability')}{here and f' in {here}'}" + (f": {levels}" if levels else "") + (f". Attackers are using {s['exploited']} of them" if s.get("exploited") else ""))
    for g in bad:
        update = number_of(g[0]["update"])
        say(f"    {g[0]['repo']}: {g[0]['package']} {g[0]['version']}, score {score(g)}, {'fixed in ' if any(h['fixed_in'] for h in g) else ''}{fix(g)}" + (f", in pull request {update}" if update else "") + (f" [{ATTACKED}]" if any(h.get("exploited") for h in g) else "") + (" [development only]" if all(h["development"] for h in g) else ""))
    if blind := [r for r in d["repos"] if r["active"] and (r.get("unlocked") or r.get("loose"))]:
        say(f"  {n(len(blind), 'repo')} with packages that could not be checked, because no exact versions are written down")
    say(f"  {n(s['ready'], 'update')} ready to merge")
    for p in opened:
        if p["state"] == "Ready to merge" or p["fixes"] or p["security"]:
            say(f"    {p['repo']} #{p['number']}: {p['title']}" + (" [security]" if p["security"] else "") + (f", fixes {n(p['fixes'], 'vulnerability')}" if p["fixes"] else "") + ((" (no checks ran)" if p["checks"] and not p["checks"]["passed"] else "") if p["state"] == "Ready to merge" else f" ({p['state'].lower()})"))
    danger = mix([0, *(s.get(f"code_{l}", 0) for l in ("high", "medium", "low")), 0])
    say(f"  {n(s['code'], 'place')} with risky code" + (f": {danger}" if danger else ""))
    if lost:
        say(f"  {n(len(lost), 'repo')} no longer in your GitHub list: {', '.join(c['repo'] for c in lost)}")
    say("", f"  Read {n(s['files'], 'file')}, {n(s['commits'], 'commit')} and {n(s['packages'], 'package')}." + ("" if "/" in s.get("target", "") else f" {s['active']} of {s['repos']} repos are active: a person committed in the last {s['active_days']} days."))

    section("Changes" + (f" since {when(s['compared_with'])}" if s["compared_with"] else ""))
    if not s["compared_with"]:
        say("  This is the first scan, so there is nothing to compare with.")
    elif not d["changes"]:
        say("  Nothing changed.")
    for c in d["changes"]:
        say(f"  {c['change'].upper():<5}{c['what']:<14}{c['repo']}" + (f": {c['text']}" if c["what"] != "repo" else ""))

    for title, kind, note in (("Likely keys", "Key", "Found by Gitleaks in all files and the full history, and by DeepSecrets in the latest version. The values are hidden. A key that was ever committed can still be read from the history, so revoke it even if the file is gone."),
                              ("Risky code", "Code", "Found by Semgrep and zizmor in the latest version of each repo, most serious first. The descriptions and levels are theirs. These are places to look at, not proof of a hole." + (f" {n(s['code_not_read'], 'code file')} left out: tests, copied-in libraries, minified and very large files." if s.get("code_not_read") else "")),
                              ("Unlikely keys", "Unlikely key", "These look a bit like a key, but the text looks like a placeholder or a checksum, or isn't random enough, DeepSecrets isn't sure, or the token has expired.")):
        section(title, note)
        found = {}
        for m in d["matches"]:
            if m["kind"] == kind:
                found.setdefault((m["rule"], m.get("level")), []).append(m)
        for (rule, _), ms in found.items():
            level = f", {ms[0]['level'].lower()}" if ms[0].get("level") else ""
            say(*[""] * (ms is not next(iter(found.values()))), f"  {rule}  [{ms[0]['tool']}{level}]  {n(sum(m['places'] for m in ms), 'place')}")
            wrap(ms[0]["says"], "  ")
            if ms[0]["more"]:
                say(f"  {ms[0]['more']}")
            for m in ms:
                say(f"    {m['repo']} ({m['visibility'].lower()})" + (f", expired {m['expires']}" if m["expires"] and kind == "Unlikely key" else "") + ("  [tests, examples or docs]" if m.get("test") else ""))
                for p in places[m["id"]]:
                    say(f"      {p['file']}:{p['line']}  {p['date']}" + ("" if p["latest"] else f"  commit {p.get('commit', '')}, {still(p)}"), *([f"        {p['code']}"] if p["code"].strip() else []))
        if not found:
            say("  None found.")

    section("Vulnerabilities" + (here and f" in {here}"), "One entry per package: malicious ones and those that attackers use first, then what you ship before what you only use in development, then by score. Found by OSV-Scanner. Attacks are from CISA's list. Every CVE is listed in results/cves.json.")
    for g in by_package(active):
        first, update = g[0], by_id.get(next((h["update"] for h in g if h["update"]), ""))
        count = mix([sum(h["severity"] == l for h in g) for l in LEVELS])
        say(f"  {first['repo']}: {first['package']} {first['version']}  score {score(g)}, {count}" + ("  [development only]" if first["development"] else "") + (f"  [{ATTACKED}]" if any(h.get("exploited") for h in g) else ""))
        say(f"      {worst(g)}" + (f": {clean(first['title'])}" if len(g) == 1 and first["title"] else ""))
        fixes = fix(g)
        say(f"      Fix: {fixes}" + (f", in pull request #{update['number']}" if update else "" if fixes == "no fix yet" else ", no pull request yet") + (f" (version range from {fix_from(g)})" if fix_from(g) else ""))
        if len(first["way"]) > 1:
            say(f"      Comes with: {' > '.join(first['way'][:-1])}")
        if first.get("workspaces"):
            say(f"      Workspaces: {few(['(root)' if w == '.' else w for w in first['workspaces']])}")
    if not active:
        say("  None found." if not blind else "  None found in the packages that could be checked.")
    if blind:
        section("Packages that could not be checked", "These have no lock file, or no exact version, so the repo doesn't say which versions are in use. Commit a lock file to have them checked.")
        for r in blind:
            for f in r.get("unlocked", []):
                say(f"  {r['repo']}: {f}")
            if r.get("loose"):
                say(f"  {r['repo']}: {few(r['loose'])} in a requirements file")
    if len(d["history"]) > 1:
        section("Vulnerabilities over time", (f"{here.capitalize()} over the last year, on days" if here else "Over the last year, on days") + " their packages changed, judged by what is known today.")
        out.extend(table(["Day", "Total", *LEVELS], [[h["day"], f"{h['total']:,}", *(f"{h[l.lower()]:,}" for l in LEVELS)] for h in d["history"]]))
    parked = [r for r in d["repos"] if not r["active"] and r["cves"]]
    if parked:
        section("Vulnerabilities in parked repos", f"No person has committed to these in the last {s['active_days']} days.")
        out.extend(table(["Repo", "Total", *LEVELS], [[r["repo"], f"{r['cves']:,}", *(f"{r['cves_' + l.lower()]:,}" for l in LEVELS)] for r in sorted(parked, key=lambda r: -r["cves"])]))

    section("Updates from Renovate and Dependabot")
    for state in STATES:
        mine = [p for p in opened if p["state"] == state]
        if mine:
            say(f"  {state}")
        for p in mine:
            say(f"    {p['repo']} #{p['number']}: {p['title']}" + (" [security]" if p["security"] else ""))
            about = [p["size"], checks_in_words(p), f"opened {p['opened']}"] + (["draft"] if p["draft"] else []) + (["conflicts with the main branch"] if p["conflicts"] else [])
            say(f"      {', '.join(about)}")
            if p["fixes"] or p["adds"]:
                say("      " + ", ".join([f"fixes {n(p['fixes'], 'vulnerability')}"] * bool(p["fixes"]) + [f"adds {n(p['adds'], 'vulnerability')}"] * bool(p["adds"])))
            if p["checks"] and p["checks"]["failing"]:
                say(f"      Failed: {', '.join(p['checks']['failing'])}")
            elif p["checks"] and p["checks"]["waits_for"]:
                say(f"      Waits for: {p['checks']['waits_for']}")
    if not opened:
        say("  No open updates." if any(r["renovate"] != "Not read" for r in d["repos"]) else "  Not read when you scan a folder. Scan owner/repo to see them.")
    setups = [p for p in d["pulls"] if p["status"] == "Setup"]
    if setups:
        say("", "  Setup pull request not merged")
        for p in setups:
            say(f"    {p['repo']} #{p['number']}: then opens {n(p['plans'], 'update')}" + (f", {p['plans_security']} for security" if p["plans_security"] else ""))
    later = [p for p in d["pulls"] if p["status"] not in ("Open", "Setup", "After setup")]
    if later:
        say("", "  No pull request yet")
        for p in later:
            say(f"    {p['repo']}: {p['title']} ({p['status'].lower()})")

    section("Set-up" + (here and f" of {here}"), "CVE alerts is Renovate's osvVulnerabilityAlerts setting. Pinned actions use a fixed commit. A dash means the repo doesn't need it." + (" Unknown means that it may be set in a shared config in another repo." if any(r["setup_alerts"] == "unknown" for r in d["repos"]) else ""))
    out.extend(table(["Repo", "Renovate", "CVE alerts", "Lock file", "Checks on changes", "Pinned actions"],
                     [[r["repo"], r["renovate"], r["setup_alerts"], r["setup_lock"], r["setup_checks"], f"{r['actions_pinned']} of {r['actions']}" if r["actions"] else "-"] for r in d["repos"] if r["active"]]))

    section("Repos")
    for title, wanted in (("Active", True), ("Parked", False)):
        mine = [r for r in d["repos"] if r["active"] == wanted]
        if mine:
            say(f"  {title}", "")
            out.extend(table(["Repo", "Visibility", "Last work", "Files", "Commits", "Packages", "Keys", "Risky code", "CVEs", "Renovate"],
                             [[r["repo"] + (" (fork)" if r["fork"] else ""), r["visibility"], r["last"] or "-", *(f"{r[k]:,}" for k in ("files", "commits", "packages", "keys", "code", "cves")), r["renovate"]] for r in mine]))
            say("")
    out.pop()
    section("Languages", f"Semgrep used {n(s['semgrep_rules'], 'security rule')}. A language with 0 rules isn't checked for risky code.")
    out.extend(table(["Language", "Files", "Repos", "Rules"], [[t["type"], f"{t['files']:,}", str(t["repos"]), str(t["rules"])] for t in d["types"]]))
    if s.get("accepted"):
        section("Accepted in your settings", "Left out of this report, for the reason that you gave.")
        out.extend(table(["Id", "Repo", "File", "Until", "Left out", "Reason"], [[a["id"], a["repo"] or "any", a["file"] or "any", a["until"] or "-", str(a["found"]), a["reason"]] for a in s["accepted"]]))
    if s["warnings"]:
        section("Could not be checked in full")
        say(*(f"  - {w}" for w in s["warnings"]))
    return "\n".join(out) + "\n"
