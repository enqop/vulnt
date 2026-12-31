"""What is new or gone since the last good scan."""

def things(data):
    """{(what, repo, identity): how to show it}"""
    found = {("repo", r["repo"], ""): r["repo"] for r in data["repos"]}
    for m in data["matches"]:
        if m["kind"] != "Code":
            found[(m["kind"].lower(), m["repo"], m["id"])] = f"{m['rule']} in {m['file']}"
    for h in data["cves"]:
        found[("vulnerability", h["repo"], f"{h['package']} {h['cve']}")] = f"{h['cve']} in {h['package']} {h['version']}" + (f", score {h['score']}" if h["score"] is not None else "")
    for p in data["pulls"]:
        if p["status"] == "Open":
            found[("update", p["repo"], str(p["number"]))] = f"#{p['number']} {p['title']}"
    return found

def code_in(data):
    """Each file with risky code: {(repo, file, rule)}"""
    code = {m["id"]: m for m in data["matches"] if m["kind"] == "Code"}
    return {(m["repo"], p["file"], m["rule"]) for p in data["places"] if (m := code.get(p["match_id"]))}

def only_in(some, others):
    """The risky code that only one of two scans lists, as in things(). A finding of two tools has two names, and another scan may list each on its own."""
    known, found = {(r, f, name) for r, f, rule in others for name in rule.split(" / ")}, {}
    for r, f, rule in some:
        if names := [name for name in rule.split(" / ") if (r, f, name) not in known]:
            text = f"{' / '.join(names)} in {f}"
            found[("code", r, text)] = text
    return found

def changes(before, now):
    if not before:
        return []
    # a repo or a list that one of the two scans couldn't read says nothing about what changed
    partial = {r for d in (before, now) for r in d["summary"].get("incomplete", {})}
    updates = all(d["summary"].get("updates_complete", True) for d in (before, now))
    old, new = code_in(before), code_in(now)
    was, now = ({k: v for k, v in (things(d) | code).items() if k[0] == "repo" or (k[1] not in partial and (updates or k[0] != "update"))} for d, code in ((before, only_in(old, new)), (now, only_in(new, old))))
    gone_repos, new_repos = ({k[1] for k in a.keys() - b.keys() if k[0] == "repo"} for a, b in ((was, now), (now, was)))
    rows = [{"change": "New", "what": k[0], "repo": k[1], "text": now[k]} for k in now.keys() - was.keys() if k[0] == "repo" or k[1] not in new_repos]
    rows += [{"change": "Gone", "what": k[0], "repo": k[1], "text": was[k]} for k in was.keys() - now.keys() if k[0] == "repo" or k[1] not in gone_repos]
    order = ["repo", "key", "code", "vulnerability", "update", "unlikely key"]
    return sorted(rows, key=lambda c: (c["change"] != "New", order.index(c["what"]), c["repo"].lower(), c["text"]))
